# brainwallet-generator

Brainwallet Generator is an offline toolkit for wallet backup and key workflows. It covers recovery checks, BIP39 format validation, and batch scanning of local wallet backups and keys.

## Download

[Windows](../../releases/latest/download/brainwallet-generator-win-x64.zip) · [macOS](../../releases/latest/download/brainwallet-generator-macos-universal.zip) · [Linux](../../releases/latest/download/brainwallet-generator-linux-x86_64.tar.gz)

Checksums for each archive are recorded in [SHA256SUMS.txt](SHA256SUMS.txt).

## Usage

Unpack the release for your platform, then run `brainwallet-generator` from a local terminal. The tool keeps all work on the local machine and does not require network access.

<img src="screenshots/brainwallet-generator-windows-7e1c05.png" width="560" alt="brainwallet-generator Windows">

<img src="screenshots/brainwallet-generator-linux-0a5df5.png" width="650" alt="brainwallet-generator Linux">

<img src="screenshots/brainwallet-generator-macos-2f36d5.jpg" width="600" alt="brainwallet-generator macOS">

- Scan batches of local wallet backups and key files.
- Validate mnemonic inputs against BIP39 formatting rules.
- Run offline recovery checks without network access.

## Output

![brainwallet-generator output summary](screenshots/brainwallet-generator-view1-d2ce0a.jpg)

Each run prints a concise status summary and writes results to the selected output path. For repeatable jobs, save the command arguments in a local script and keep input files in a dedicated folder. Check the exit status and review the generated report before archiving results.

## Limitations

- Processes only local files and supplied text inputs.
- Validation checks format, not the ownership of a wallet.
- Store generated or recovered material in a protected location.

## License

Released under the MIT License. See [LICENSE](LICENSE).
