export type DerivationMode = "sha256" | "double-sha256" | "pbkdf2-sha512";

export interface DerivationOptions {
  mode: DerivationMode;
  salt?: string;
  iterations?: number;
  compressed?: boolean;
  networkVersion?: number;
}

export interface DerivedWalletRecord {
  phraseDigestId: string;
  mode: DerivationMode;
  entropyHex: string;
  wifEncoded: string;
  keyFingerprint: string;
  compressed: boolean;
}

export interface MnemonicCheckResult {
  validFormat: boolean;
  wordCount: number;
  validWordCount: boolean;
  unknownWords: string[];
  checksumMatches: boolean | null;
  reason: string;
}

export interface BatchScanSummary {
  totalLines: number;
  evaluatedCount: number;
  matchedFingerprints: string[];
  records: DerivedWalletRecord[];
}
