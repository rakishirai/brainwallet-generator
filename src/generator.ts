import { createHash, pbkdf2Sync } from "node:crypto";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import type {
  BatchScanSummary,
  DerivationMode,
  DerivationOptions,
  DerivedWalletRecord,
  MnemonicCheckResult,
} from "./types.ts";

const BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const SECP256K1_ORDER = (1n << 256n) - 432420386565659656852420866394968145599n;
const VALID_WORD_COUNTS = new Set([12, 15, 18, 21, 24]);

export function encodeBase58(payload: Uint8Array): string {
  let leadingZeros = 0;
  while (leadingZeros < payload.length && payload[leadingZeros] === 0) {
    leadingZeros += 1;
  }
  let num = 0n;
  for (const byte of payload) {
    num = (num << 8n) + BigInt(byte);
  }
  const chars: string[] = [];
  while (num > 0n) {
    const rem = Number(num % 58n);
    num = num / 58n;
    chars.push(BASE58_ALPHABET[rem]);
  }
  for (let i = 0; i < leadingZeros; i += 1) {
    chars.push("1");
  }
  return chars.reverse().join("");
}

export function doubleSha256(data: Uint8Array): Buffer {
  const first = createHash("sha256").update(data).digest();
  return createHash("sha256").update(first).digest();
}

export class BrainwalletGenerator {
  private readonly wordlist: Map<string, number> | null;

  constructor(wordlistEntries?: readonly string[]) {
    if (wordlistEntries && wordlistEntries.length > 0) {
      this.wordlist = new Map<string, number>();
      wordlistEntries.forEach((word, idx) => {
        this.wordlist!.set(word.trim().toLowerCase(), idx);
      });
    } else {
      this.wordlist = null;
    }
  }

  static fromWordlistFile(baseDir: string, relativeFile: string): BrainwalletGenerator {
    const fullPath = resolve(baseDir, relativeFile);
    const raw = readFileSync(fullPath, "utf8");
    const words = raw
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter((line) => line.length > 0);
    return new BrainwalletGenerator(words);
  }

  normalizePhrase(phrase: string): string {
    return phrase.normalize("NFKD").trim().replace(/\s+/g, " ");
  }

  deriveEntropy(phrase: string, options: DerivationOptions): Buffer {
    const normalized = this.normalizePhrase(phrase);
    if (normalized.length === 0) {
      throw new Error("Phrase must not be empty");
    }
    const inputBytes = Buffer.from(normalized, "utf8");
    let raw: Buffer;

    if (options.mode === "sha256") {
      raw = createHash("sha256").update(inputBytes).digest();
    } else if (options.mode === "double-sha256") {
      raw = doubleSha256(inputBytes);
    } else {
      const salt = Buffer.from(options.salt ?? "mnemonic", "utf8");
      const iterations = options.iterations ?? 2048;
      if (iterations < 1) {
        throw new Error("Iterations must be at least 1");
      }
      const stretched = pbkdf2Sync(inputBytes, salt, iterations, 64, "sha512");
      raw = stretched.subarray(0, 32);
    }

    const scalar = BigInt("0x" + raw.toString("hex"));
    if (scalar === 0n || scalar >= SECP256K1_ORDER) {
      throw new Error("Derived scalar falls outside valid secp256k1 range");
    }
    return Buffer.from(raw);
  }

  encodeWif(entropy: Uint8Array, compressed = true, networkVersion = 128): string {
    if (entropy.length !== 32) {
      throw new Error("Entropy buffer must be 32 bytes");
    }
    const bodyLen = compressed ? 34 : 33;
    const body = new Uint8Array(bodyLen);
    body[0] = networkVersion & 255;
    body.set(entropy, 1);
    if (compressed) {
      body[33] = 1;
    }
    const checksum = doubleSha256(body).subarray(0, 4);
    const full = new Uint8Array(body.length + 4);
    full.set(body, 0);
    full.set(checksum, body.length);
    return encodeBase58(full);
  }

  deriveRecord(phrase: string, options: DerivationOptions): DerivedWalletRecord {
    const compressed = options.compressed ?? true;
    const networkVersion = options.networkVersion ?? 128;
    const entropy = this.deriveEntropy(phrase, options);
    const wifEncoded = this.encodeWif(entropy, compressed, networkVersion);
    const fingerprintHash = createHash("sha256").update(entropy).digest("hex");
    const phraseId = createHash("sha256")
      .update(Buffer.from(this.normalizePhrase(phrase), "utf8"))
      .digest("hex")
      .slice(0, 12);

    return {
      phraseDigestId: phraseId,
      mode: options.mode,
      entropyHex: entropy.toString("hex"),
      wifEncoded,
      keyFingerprint: fingerprintHash.slice(0, 16),
      compressed,
    };
  }

  validateMnemonic(phrase: string): MnemonicCheckResult {
    const normalized = this.normalizePhrase(phrase).toLowerCase();
    if (!normalized) {
      return {
        validFormat: false,
        wordCount: 0,
        validWordCount: false,
        unknownWords: [],
        checksumMatches: null,
        reason: "Empty mnemonic phrase",
      };
    }
    const words = normalized.split(" ");
    const validWordCount = VALID_WORD_COUNTS.has(words.length);
    const unknownWords: string[] = [];

    if (!this.wordlist) {
      for (const word of words) {
        if (!/^[a-z]{3,8}$/.test(word)) {
          unknownWords.push(word);
        }
      }
      const ok = validWordCount && unknownWords.length === 0;
      return {
        validFormat: ok,
        wordCount: words.length,
        validWordCount,
        unknownWords,
        checksumMatches: null,
        reason: ok ? "Structural format valid (no dictionary loaded)" : "Invalid word count or token characters",
      };
    }

    const indices: number[] = [];
    for (const word of words) {
      const idx = this.wordlist.get(word);
      if (idx === undefined) {
        unknownWords.push(word);
      } else {
        indices.push(idx);
      }
    }

    if (!validWordCount || unknownWords.length > 0) {
      return {
        validFormat: false,
        wordCount: words.length,
        validWordCount,
        unknownWords,
        checksumMatches: false,
        reason: unknownWords.length > 0 ? "Unknown dictionary words present" : "Unsupported BIP39 word count",
      };
    }

    if (this.wordlist.size !== 2048) {
      return {
        validFormat: true,
        wordCount: words.length,
        validWordCount: true,
        unknownWords: [],
        checksumMatches: null,
        reason: "Words verified against custom dictionary subset",
      };
    }

    let bitStream = "";
    for (const idx of indices) {
      bitStream += idx.toString(2).padStart(11, "0");
    }
    const checksumBitsLen = words.length / 3;
    const entropyBitsLen = bitStream.length - checksumBitsLen;
    const entropyBytes = new Uint8Array(entropyBitsLen / 8);
    for (let i = 0; i < entropyBytes.length; i += 1) {
      entropyBytes[i] = Number.parseInt(bitStream.slice(i * 8, i * 8 + 8), 2);
    }
    const digestByte = createHash("sha256").update(entropyBytes).digest()[0];
    const expectedChecksum = digestByte.toString(2).padStart(8, "0").slice(0, checksumBitsLen);
    const actualChecksum = bitStream.slice(entropyBitsLen);
    const checksumMatches = expectedChecksum === actualChecksum;

    return {
      validFormat: checksumMatches,
      wordCount: words.length,
      validWordCount: true,
      unknownWords: [],
      checksumMatches,
      reason: checksumMatches ? "Valid BIP39 mnemonic and checksum" : "BIP39 checksum mismatch",
    };
  }

  scanLines(
    lines: readonly string[],
    mode: DerivationMode,
    targetFingerprints?: ReadonlySet<string>,
  ): BatchScanSummary {
    const records: DerivedWalletRecord[] = [];
    const matchedFingerprints: string[] = [];
    let evaluatedCount = 0;

    for (const rawLine of lines) {
      const trimmed = rawLine.trim();
      if (trimmed.length === 0 || trimmed.startsWith("#")) {
        continue;
      }
      evaluatedCount += 1;
      const rec = this.deriveRecord(trimmed, { mode });
      if (!targetFingerprints || targetFingerprints.has(rec.keyFingerprint)) {
        records.push(rec);
        if (targetFingerprints?.has(rec.keyFingerprint)) {
          matchedFingerprints.push(rec.keyFingerprint);
        }
      }
    }

    return {
      totalLines: lines.length,
      evaluatedCount,
      matchedFingerprints,
      records,
    };
  }
}
