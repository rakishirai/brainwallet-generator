import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { BrainwalletGenerator } from "../src/generator.ts";

const SAMPLE_WORDS = [
  "abandon", "ability", "able", "about", "above", "absent", "absorb", "abstract",
  "absurd", "abuse", "access", "accident", "account", "accuse", "achieve", "acid",
  "acoustic", "acquire", "across", "act", "action", "actor", "actress", "actual",
];

describe("BrainwalletGenerator", () => {
  it("derives deterministic WIF records and normalizes whitespace", () => {
    const gen = new BrainwalletGenerator();
    const recA = gen.deriveRecord("  alpha   beta  gamma ", { mode: "sha256", compressed: true });
    const recB = gen.deriveRecord("alpha beta gamma", { mode: "sha256", compressed: true });

    assert.equal(recA.entropyHex, recB.entropyHex);
    assert.equal(recA.wifEncoded, recB.wifEncoded);
    assert.equal(recA.entropyHex.length, 64);
    assert.ok(recA.wifEncoded.startsWith("K") || recA.wifEncoded.startsWith("L"));

    const expectedHex = createHash("sha256").update("alpha beta gamma", "utf8").digest("hex");
    assert.equal(recA.entropyHex, expectedHex);

    const uncompressed = gen.deriveRecord("alpha beta gamma", {
      mode: "sha256",
      compressed: false,
    });
    assert.ok(uncompressed.wifEncoded.startsWith("5"));
  });

  it("validates mnemonic phrases and scans candidate backup lines", () => {
    const gen = new BrainwalletGenerator(SAMPLE_WORDS);
    const twelveValid = SAMPLE_WORDS.slice(0, 12).join(" ");
    const okResult = gen.validateMnemonic(twelveValid);
    assert.equal(okResult.validFormat, true);
    assert.equal(okResult.wordCount, 12);
    assert.equal(okResult.unknownWords.length, 0);

    const badResult = gen.validateMnemonic("abandon ability unknownword");
    assert.equal(badResult.validFormat, false);
    assert.deepEqual(badResult.unknownWords, ["unknownword"]);

    const targetRec = gen.deriveRecord("backup phrase two", { mode: "double-sha256" });
    const summary = gen.scanLines(
      ["# comment header", "backup phrase one", "", "  backup phrase two  ", "backup phrase three"],
      "double-sha256",
      new Set([targetRec.keyFingerprint]),
    );

    assert.equal(summary.totalLines, 5);
    assert.equal(summary.evaluatedCount, 3);
    assert.deepEqual(summary.matchedFingerprints, [targetRec.keyFingerprint]);
    assert.equal(summary.records.length, 1);
    assert.equal(summary.records[0].wifEncoded, targetRec.wifEncoded);
  });
});
