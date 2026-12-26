# RPM Encrypter

[![CI](https://github.com/RPM147/RPM-Encrypter/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/RPM147/RPM-Encrypter/actions/workflows/ci.yml)

**Language / Dil:** **English** (default) · [Türkçe](README.tr.md)

RPM Encrypter is a **Pure-Rust, local-only** file encryption utility using **Chunked AES-256-GCM** (`Vault Format v5`), **Argon2id** key derivation, optional **keyfile two-factor binding**, and deterministic in-memory secret scrubbing (`zeroize` + `VirtualLock`/`mlock`).

Everything runs locally with zero telemetry, cloud accounts, or network dependencies. The retired Python + Flet (Vault Format v4) codebase is preserved in earlier Git history.

[User Guide (English)](docs/USER_GUIDE.md) ([Türkçe](docs/USER_GUIDE.tr.md)) · [Changelog (English)](CHANGELOG.md) ([Türkçe](CHANGELOG.tr.md))

<p align="center">
  <img src="https://raw.githubusercontent.com/RPM147/RPM-Encrypter/main/docs/images/start-en.png" width="49%" alt="Start screen: drop files or folders">
  <img src="https://raw.githubusercontent.com/RPM147/RPM-Encrypter/main/docs/images/encrypt-en.png" width="49%" alt="Encrypt page with a folder and a password">
  <img src="https://raw.githubusercontent.com/RPM147/RPM-Encrypter/main/docs/images/inspect-en.png" width="49%" alt="Vault page with the files of a vault">
  <img src="https://raw.githubusercontent.com/RPM147/RPM-Encrypter/main/docs/images/tools-en.png" width="49%" alt="Tools page with the password generator">
</p>

## Key Features

- **Chunked Authenticated Encryption & Multi-Core Pipeline (Vault Format v5):** Plaintext streams are encrypted and authenticated in independent `1 MiB` AEAD chunks bound to per-vault context, chunk index, final-chunk flag, and plain length, accelerated by a bounded-memory (`8 MiB` buffer cap) multi-core AEAD & Reed-Solomon pipeline (`--threads <0..=64>` in CLI or **Settings** in GUI). Every chunk is authenticated in RAM before entering the unpacking stream, and decrypted files are staged in a hidden sibling directory (`.rpm_unpack_*.part`) and promoted atomically only after the final chunk authenticates (wiped and removed on error or cancellation).
- **Zero Plaintext Temp Files:** Packing and unpacking stream over a bounded in-memory pipe directly into/out of the Chunked AEAD stream — no intermediate plaintext `.zip`/`.tar` file is created on disk.
- **Deterministic Memory Scrubbing:** Passwords, keyfile hashes, DEKs, and chunk buffers are zeroized on drop (`zeroize`) and pinned best-effort against swapping (`VirtualLock` on Windows, `mlock` on Unix).
- **Optional Keyfile Two-Factor Unlock:** Bind a vault to any non-empty keyfile (streamed through SHA-256 and mixed via HKDF with the Argon2id key).
- **24-Word BIP-39 Recovery Phrases, Shamir `M-of-N` Shares & Offline Printable Cards (with SVG QR):** Emergency recovery key slot stored separately from the password slot, with a self-contained, zero-JavaScript, CSP-locked printable HTML recovery sheet (`--recovery-sheet` / `recovery-sheet`) embedding an offline pure-Rust `<svg>` QR code (single-page A4 & US Letter print layout) and optional pure-Rust **Shamir's Secret Sharing (`M-of-N`)** recovery shares (`recovery-shares split` / `combine`, `encrypt --recovery-shares 2/3`, or GUI **Tools → Recovery shares (Shamir)**) emitting individual offline printable HTML share cards with embedded `<svg>` QR codes. Paste `M` shares directly into **Decrypt**, **Inspect**, **Update**, or **Diff** to unlock without reconstructing the 24-word phrase on disk.
- **Zero-Plaintext Streaming Vault Update & Folder Sync (`update`):** Add, replace, or remove files, folders, and globs inside existing non-padded vaults, or make a folder in the vault equal to a local one (`update --sync`, shown before it is applied), via a bounded two-pipe streaming repack engine (`rpm-encrypter-cli update` or GUI **Vault → Inspect → Add, delete or sync files**) without writing plaintext to disk, minting a fresh DEK and `vault_id` with crash-safe atomic/split-journal replacement and verified recovery rotation or `--keep-recovery`.
- **`.rpmignore` / Glob Exclude Filters, `--only` Globs & Verified RAM `cat`:** Filter build/OS junk (`target/`, `node_modules/`, `.git/`, `.DS_Store`, etc.) via `.rpmignore`, `--exclude`, `--exclude-dev-junk`, or GUI **Encrypt → Options** (also supported in local-folder `diff`), extract by glob patterns (`decrypt --only "*.pdf"`), and stream a single authenticated file directly to `stdout` in RAM with `rpm-encrypter-cli cat` (verifying the final AEAD chunk and EOF before releasing any bytes).
- **Device KDF Auto-Tune, Keyfile/Diceware Generators & Audit/Diff Report Export:** Calibrate Argon2id parameters to your CPU (`bench-kdf` / GUI **Settings**), generate CSPRNG keyfiles (`keyfile`, `0o600`/owner-only DACL) and BIP-39 Diceware passphrases (`password --diceware` / GUI **Tools**), and export GUI **Folder check** and **Compare vaults** results to JSON, formula-safe CSV, or offline CSP-locked HTML.
- **O(1) Re-Key & Full Re-Encryption:** Rotate passwords and/or keyfiles by re-wrapping only the 32-byte DEK envelope without decrypting gigabytes of payload chunks. After a leak, `rekey --full` encrypts the contents again under a new DEK and a new recovery phrase, without writing plaintext to disk.
- **Native Desktop GUI + OS Drag-and-Drop (`rpm-encrypter`):** Built with `eframe`/`egui` and `rfd`, so that encrypting takes a drop, a password and one button. Turkish and English, dark and light theme, 80–150% scale. Copied passwords leave the clipboard after 30 seconds.
- **Operational Safety, Presets & Batch Workflow (GUI):** Includes clipboard-safe idle auto-lock & manual session clear (`Ctrl+L`, leaving the OS clipboard untouched), built-in and custom **profiles** that never store passwords, a warning before the start if the files do not fit into a fixed size, **Show in folder** / **Verify** buttons after a job, and a job queue in the **Activity** panel.
- **Vault Explorer, Selective Extraction & Enhanced RAM-Only Preview:** Browse unlocked manifests on the GUI page **Vault → Inspect** as a tree or a list with tri-state folder checkboxes, type/size filters, and selective extraction (or repeatable `decrypt --only <PATH>` flags in the CLI, guarded by stage-and-swap authentication). Preview files up to `16 MiB` purely in RAM without touching disk — including UTF-8 text with line numbers and `Ctrl+F` search, images with zoom and lossless `90°` rotation, and a read-only Hex + ASCII viewer for binary files.
- **Split / Join Multi-Part Volumes (Virtual Read + Seek):** Split large vaults into numbered parts (`.vault.001`, `.vault.002`, ...) for FAT32 (`4000 MiB`) or upload limits via CLI `--split-mb` / `split` / `join` or GUI **Encrypt → Options** and **Tools**. `decrypt`, selective extract, RAM preview, `inspect`, `diff`, `rekey`, and Reed-Solomon `repair` read split volumes virtually using at most one open file handle and zero temporary merged files on disk.
- **Headless CLI (`rpm-encrypter-cli`):** Scriptable encryption, decryption, inspection, re-keying, password generation, and Windows shell integration without passing passwords on the command line.
- **Container Padding & Hidden Vault (Plausible Deniability):** Pad vaults to fixed MiB container sizes with `OsRng` random bytes (`--container-mb` or GUI **Fixed vault size**) and optionally embed an indistinguishable secondary hidden compartment (`--hidden` or GUI **Hidden vault**) with independent credentials.
- **Optional Stealth Mode (Encrypted Header):** Encrypt the outer password/recovery slots and frame prefixes with no plaintext `RPMV` header (`--stealth` or GUI **Encrypt → Options**), using a fixed OWASP Argon2id profile (`64 MiB / 3 / 4`) so the entire file appears indistinguishable from uniform random bytes regardless of extension.
- **Optional Reed-Solomon Bit-Rot Protection & Repair:** Add ~7% interleaved `RS(255, 239)` parity (`--reed-solomon` in CLI or GUI **Encrypt → Options**; mutually exclusive with Stealth) to tolerate and transparently repair up to `512` contiguous corrupted bytes (one disk sector) per `16,320`-byte block, with passwordless atomic repair via CLI `repair` or GUI **Vault → Inspect → More actions (⋯)**.
- **Header-Only Vault Diff (Vault ↔ Vault & Vault ↔ Local Folder):** Compare two vaults' authenticated file manifests — or compare a vault directly against a live local directory (`diff ./archive.vault ./folder`, with optional `--ignore-mtime`) — in GUI **Tools → Compare vaults** or CLI `diff` without decrypting payload chunks.
- **Cold-Storage Vault Health Auditor (`audit`):** Recursively scan folders of `.vault` and multi-part `.vault.NNN` archives (plus `--all-files` for renamed Stealth containers) in CLI `audit` or GUI **Tools → Folder check** to detect missing split parts, leftover split crash journals, header corruption, and Reed-Solomon bit-rot — with optional safe in-place atomic RS repair (`--auto-repair`) and post-repair verification.
- **Windows Shell Integration (User-Scoped HKCU):** Optional right-click **"Encrypt with RPM Encrypter"** menu and `.vault` double-click opening (reversible, zero administrator rights required).

## Building & Running (Pure Rust)

Prerequisites: Rust stable toolchain (`rustc` + `cargo`). On Linux, install GTK3/X11/OpenGL development packages (`libgtk-3-dev`, `libxcb-*`, `libxkbcommon-dev`, `libxkbcommon-x11-0`, `libgl1-mesa-dev`).

```bash
# Run tests & lints
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings

# Launch native desktop GUI
cargo run --release -p rpm-gui

# Or build release binaries under target/release/
cargo build --release --workspace
```

### Package a Windows release locally

From the repository root, run the packaging script in PowerShell. It uses the workspace version and writes the portable ZIP and `SHA256SUMS.txt` to `dist/`.

```powershell
.\scripts\package-release.ps1
```

### CLI Usage

Passwords are never accepted as CLI flags; interactive secure prompts or `--password-stdin` / `--recovery-stdin` are used instead:

```bash
cargo run -p rpm-cli -- encrypt ./folder --keyfile ./my.key --recovery-sheet recovery-sheet.html --recovery-sheet-lang en
cargo run -p rpm-cli -- encrypt ./folder --reed-solomon --threads 4
cargo run -p rpm-cli -- encrypt ./folder --split-mb 4000
cargo run -p rpm-cli -- encrypt ./folder --stealth --container-mb 50
cargo run -p rpm-cli -- encrypt ./decoy --container-mb 50 --hidden ./secret --hidden-keyfile ./hidden.key
cargo run -p rpm-cli -- recovery-sheet -o recovery-sheet.html --vault-name folder.vault --lang en
cargo run -p rpm-cli -- recovery-shares split --threshold 2 --shares 3 --sheet-dir ./shares --lang en
cargo run -p rpm-cli -- recovery-shares combine
cargo run -p rpm-cli -- split ./folder.vault --part-mb 100
cargo run -p rpm-cli -- join ./folder.vault.001 -o ./folder.joined.vault
cargo run -p rpm-cli -- repair ./folder.vault --threads 4
cargo run -p rpm-cli -- audit ./cold-storage --auto-repair --threads 4
cargo run -p rpm-cli -- encrypt ./folder --exclude-dev-junk --exclude "*.log"
cargo run -p rpm-cli -- update ./folder.vault --add ./new.pdf --remove "*.tmp" --threads 4
cargo run -p rpm-cli -- update ./folder.vault --sync ./folder --dry-run
cargo run -p rpm-cli -- cat ./folder.vault folder/notes.txt
cargo run -p rpm-cli -- decrypt ./folder.vault --keyfile ./my.key -o ./restored --threads 4
cargo run -p rpm-cli -- inspect ./folder.vault --integrity-only --json --threads 4
cargo run -p rpm-cli -- diff ./vault-a.vault ./vault-b.vault --threads 4
cargo run -p rpm-cli -- diff ./vault-a.vault ./local-folder --ignore-mtime --exclude-dev-junk
cargo run -p rpm-cli -- rekey ./folder.vault --keyfile ./my.key
cargo run -p rpm-cli -- rekey ./folder.vault --keyfile ./my.key --full
cargo run -p rpm-cli -- bench-kdf --target-ms 1000
cargo run -p rpm-cli -- keyfile -o ./my.key --bytes 4096
cargo run -p rpm-cli -- password --length 24
cargo run -p rpm-cli -- password --diceware --words 6
cargo run -p rpm-cli -- shell-integration install   # Windows HKCU only
```

To restore selected entries from a single vault, use the paths shown by `inspect`. Repeat `--only` for each file or folder. This example restores one file and the entire `photos` folder into a fresh output directory.

```bash
cargo run -p rpm-cli -- inspect ./folder.vault --keyfile ./my.key
mkdir ./selected
cargo run -p rpm-cli -- decrypt ./folder.vault --keyfile ./my.key -o ./selected --only folder/notes.txt --only folder/photos
```

## Architecture & Security

- Architecture overview and wire formats: [ARCHITECTURE.md](ARCHITECTURE.md) ([Türkçe](ARCHITECTURE.tr.md))
- Non-negotiable design invariants: [docs/DESIGN_INVARIANTS.md](docs/DESIGN_INVARIANTS.md) ([Türkçe](docs/DESIGN_INVARIANTS.tr.md))
- Threat model, swap/OS limitations, and SSD wipe caveats: [SECURITY.md](SECURITY.md) ([Türkçe](SECURITY.tr.md))
- Combinatorial valid-feature test kit: [docs/TEST_KIT.md](docs/TEST_KIT.md) ([Türkçe](docs/TEST_KIT.tr.md))

## License

This project is dual-licensed under either of:

- MIT License ([LICENSE-MIT](LICENSE-MIT))
- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))

at your option.
