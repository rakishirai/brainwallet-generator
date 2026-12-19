#!/usr/bin/env node
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { BrainwalletGenerator } from "./generator.ts";
import type { DerivationMode } from "./types.ts";

function parseFlag(args: readonly string[], flag: string, fallback?: string): string | undefined {
  const idx = args.indexOf(flag);
  if (idx !== -1 && idx + 1 < args.length) {
    return args[idx + 1];
  }
  return fallback;
}

function parseMode(raw: string | undefined): DerivationMode {
  if (!raw || raw === "sha256") return "sha256";
  if (raw === "double-sha256" || raw === "pbkdf2-sha512") return raw;
  throw new Error(`Unsupported mode: ${raw}`);
}

export function runCli(argv: readonly string[], baseDir = process.cwd()): number {
  const [subcommand, ...rest] = argv;
  if (!subcommand || subcommand === "--help" || subcommand === "-h") {
    process.stdout.write(
      [
        "Usage: brainwalletgenerator <subcommand> [options]",
        "Subcommands:",
        "  derive   --phrase <text> [--mode sha256|double-sha256|pbkdf2-sha512] [--uncompressed]",
        "  validate --phrase <mnemonic> [--wordlist <file>]",
        "  scan     --input <file> [--mode sha256|double-sha256|pbkdf2-sha512] [--match <fp1,fp2>]",
      ].join("\n") + "\n",
    );
    return 0;
  }

  if (subcommand === "derive") {
    const phrase = parseFlag(rest, "--phrase");
    if (!phrase) {
      process.stderr.write("Error: --phrase is required for derive\n");
      return 1;
    }
    const mode = parseMode(parseFlag(rest, "--mode", "sha256"));
    const salt = parseFlag(rest, "--salt");
    const compressed = !rest.includes("--uncompressed");
    const generator = new BrainwalletGenerator();
    const record = generator.deriveRecord(phrase, { mode, salt, compressed });
    process.stdout.write(JSON.stringify(record, null, 2) + "\n");
    return 0;
  }

  if (subcommand === "validate") {
    const phrase = parseFlag(rest, "--phrase");
    if (!phrase) {
      process.stderr.write("Error: --phrase is required for validate\n");
      return 1;
    }
    const wordlistPath = parseFlag(rest, "--wordlist");
    const generator = wordlistPath
      ? BrainwalletGenerator.fromWordlistFile(baseDir, wordlistPath)
      : new BrainwalletGenerator();
    const check = generator.validateMnemonic(phrase);
    process.stdout.write(JSON.stringify(check, null, 2) + "\n");
    return check.validFormat ? 0 : 2;
  }

  if (subcommand === "scan") {
    const inputFile = parseFlag(rest, "--input");
    if (!inputFile) {
      process.stderr.write("Error: --input is required for scan\n");
      return 1;
    }
    const mode = parseMode(parseFlag(rest, "--mode", "sha256"));
    const matchArg = parseFlag(rest, "--match");
    const targets =
      matchArg && matchArg.trim().length > 0
        ? new Set(matchArg.split(",").map((item) => item.trim()))
        : undefined;
    const lines = readFileSync(resolve(baseDir, inputFile), "utf8").split(/\r?\n/);
    const generator = new BrainwalletGenerator();
    const summary = generator.scanLines(lines, mode, targets);
    process.stdout.write(JSON.stringify(summary, null, 2) + "\n");
    return 0;
  }

  process.stderr.write(`Unknown subcommand: ${subcommand}\n`);
  return 1;
}

if (import.meta.main) {
  const code = runCli(process.argv.slice(2));
  process.exitCode = code;
}
