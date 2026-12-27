# Changelog

> **English** (default) · [Türkçe](CHANGELOG.tr.md)

## v4.12.1

Fixes for folder sync and the full key change, which are new in v4.12.0. If you use folder sync, please update. Vault Format v5 is unchanged.

**Changes that may affect scripts**

- `update --sync` with `--recovery-shares`, but without a folder for the shares, now writes only the shares to stdout. The list of changes and the result go to stderr, so the shares can be piped into `recovery-shares combine`.

**Sync a vault with a folder**

- On Windows, a file that you had excluded could be deleted from the vault if it was no longer in the folder and only the upper and lower case of a folder name had changed. The deletion was in the list of changes that you confirm. Excluded files now always stay.
- On Windows, a few names with special letters were taken for the same name, for example `k` and the Kelvin sign `K`. Sync could then delete an excluded file from the vault or refuse the folder.
- If a file gets other contents of the same size while you read the list of changes, the vault now stays as it was.

**Recovery words in the app**

- **Change key** with **Encrypt the contents again too** checks the files that you chose before it shows 24 new words. Sync tells you that a Stealth vault needs a new file before it shows the changes.
- If an update or a full key change fails or is cancelled after the new words were shown, the message says that they are not valid.

**Other fixes**

- `rekey --full` also works for a vault that contains only empty folders.
- The app now always says when a vault holds more than 64 GiB and older versions cannot open it.
- A manipulated vault could keep an update busy with up to 16 TiB of empty data. The limit is now the same as when you decrypt it.

**Known issue on Linux**

- The app window uses the library `zbus`, which has a known weakness (RUSTSEC-2026-0724). Another program of the same user can cut the window off from the file dialog and the screen reader. According to the advisory it cannot read or change data. There is no fixed version yet that works with the other libraries. The command line and Windows are not affected.

## v4.12.0

A vault can now be kept in step with a folder, and after a leaked password its contents can be encrypted again without decrypting them to the disk first. Vaults can also hold more than 64 GiB. Vault Format v5 is unchanged and existing vaults keep opening.

**Changes that may affect scripts**

- A vault with more than 64 GiB of contents cannot be opened by versions before 4.12.0. The program says so when it creates one. Smaller vaults open in the earlier versions as before.
- The JSON output of `update` has a new `written` field.

**Sync a vault with a folder**

- `update --sync <folder>` and **Sync with a folder** in **Vault → Inspect** make a folder in the vault the same as a folder on your computer. New files are added, changed ones replaced, and files that no longer exist are deleted from the vault.
- You see all changes and confirm them before the vault is written. `--dry-run` only shows them, and `--yes` skips the question in scripts.
- Excluded files, links and everything outside of the folder stay in the vault. An empty or missing folder is refused, so a drive that is not connected cannot empty a backup.
- If nothing changed, the vault is not written and its 24 words stay the same.

**Change the key completely**

- `rekey --full` and **Encrypt the contents again too** in **Vault → Change key** encrypt all files again with a new key and issue 24 new words. Nothing is written to the disk unencrypted. Use this if the password or the words leaked.
- It also works for vaults with Reed-Solomon, and for Stealth vaults into a new file. Their key could not be changed before. Fixed-size and hidden vaults still have to be decrypted and encrypted again.
- Copies of the vault that you made earlier still open with the old password, so delete them.

**Large vaults**

- The contents of a vault can be up to 16 TiB instead of 64 GiB. The limit of a fixed-size vault stays at 64 GiB.
- Above 64 GiB, extraction stops if a vault contains more data than its own file list says.

**Security**

- Known vulnerabilities in the libraries are now looked for every week, not only when the code changes.
- Libraries were updated to their latest compatible versions.

## v4.11.0

The app has a new interface with less text: drop your files, enter a password and click one button. Everything it could do before is still there. Vault Format v5 and the command line are unchanged.

**New look**

- The app opens with a vault dial. It says what will happen to the files that you drag over the window, shows the progress of a job and closes or opens its lock at the end.
- The bar on the left has three sections: **Encrypt**, **Vault** and **Tools**. **Decrypt**, **Inspect** and **Change key** (formerly **Re-Key**) are now parts of **Vault**.
- Long explanations moved behind a **?** next to the option. Rare options stay closed until you need them.
- Messages appear in a card at the bottom and leave by themselves. Errors and results stay until you close them. The queue and the earlier messages are in the new **Activity** panel.
- The dark and the light theme are new. Icon buttons have names for screen readers.

**Encrypt and Vault**

- The **Encrypt** page shows the files, the password and the main button. All other settings are under **Options**. Profiles are in a menu at the top right.
- **Inspect** shows the files of a vault first. Adding and deleting files uses the vault and the password that you already entered.
- The file preview opens in the middle of the window.

**Tools**

- Recovery shares, comparing vaults, the folder check, and splitting and joining moved from **Inspect** to **Tools**.
- The password generator makes a new password when you change an option. You can also type your own password to see how strong it is. It is never replaced.
- Reports are saved from one menu as HTML, CSV or JSON.

**Settings**

- Changes are saved at once. The save button is gone.
- The theme is now chosen in **Settings**. The language button stays in the bar on the left.
- Values that the Argon2id measurement suggests are saved when you click **Apply**.

**Keyboard**

- `Esc` closes an open menu or the **Activity** panel without stopping the running job.

## v4.10.4

This release fixes a data loss in split vault recovery, vaults that could not be created, changed or extracted on some systems, and results in the app that hid a problem. Vault Format v5 is unchanged and existing vaults keep opening.

**Changes that can affect scripts**

- `split-recover` keeps the new version of a split vault if every new part is in place. The vault then opens with the password of the interrupted command. It used to go back to the previous version. The output says which version you have, and no part is deleted.
- `encrypt` stops with an error if only links are selected. It used to create an empty vault.
- A file name that the system cannot create is refused before encryption starts, together with its path.
- `--password-stdin` ignores an invisible byte order mark in front of the first password. Windows PowerShell can add one. Vaults whose password was set with the mark still open with the same script, and a note suggests `rekey`.

**Split vaults**

- `split-recover` and **Recover parts** no longer delete a new split vault that was already complete. This could happen if the computer stopped in the short time between the last part and the removal of the journal.

**Creating, changing and extracting vaults**

- On Windows 11, vaults with names such as `aux.c` or `con.txt` can be extracted again. The program now asks Windows which names are allowed.
- `update` no longer refuses a vault because of names that are already in it. The rules apply only to the files you add.
- On Linux, `update`, `rekey` and `repair` work on NFS drives. Recovery of a split vault on a network drive takes about three seconds longer, because it checks that the restored parts stay in place.
- On Linux, vaults can be created on network drives that do not support hard links.
- If a source cannot be read, the error names the file. If a vault changed during an operation, the error names the part and the difference.

**App**

- The result of an encryption shows how many entries were skipped, such as links.
- Files that you add while an encryption runs stay in the list.
- The recovery cards show the real name of the vault, also if a vault with the usual name exists or waits in the queue.
- **Decrypt** and **Inspect** no longer fill in the folder of the first vault. If the output folder is empty, each vault is extracted into its own folder.
- If the settings file cannot be read, the app says so and does not write to it in that session. Your saved profiles used to be replaced with the defaults.
- Comparing a vault with a folder respects `.rpmignore`, like the command line does. A new checkbox turns this off.

**Security**

- Closing the console window during a large `decrypt` no longer leaves decrypted files behind. Windows ends the program after about five seconds, and overwriting the files before deleting them could take longer. They are now deleted at once in this case.
- **Re-Key** in the app no longer lowers the Argon2id values of a vault if the values in **Settings** are weaker.
- The published programs are built without a build cache, and every third-party build step is pinned to an exact version.

## v4.10.3

This release shows problems that used to stay hidden: files left by a stopped program, an app window that cannot open, and a disk that is too small. Vault Format v5 is unchanged and existing vaults keep opening.

**Changes that can affect scripts**

- `audit` now reports `.rpm_tmp_*` files that a stopped program left behind. If such a file may hold unencrypted recovery words or a key, it is listed as `LeftoverPlaintext` and the command exits with 1. Unfinished encrypted copies and part lists are listed as `LeftoverEncrypted` and do not change the exit code. `audit` never deletes these files. The JSON output has a new `leftover_encrypted_count` field.

**Disk space**

- `encrypt`, `decrypt`, `update`, `rekey`, `repair`, `split` and `join` warn before writing if the target disk may be too small. The app shows the warning in the status bar while the job runs, so you can cancel it. The operation is not blocked, because some disks compress data or report wrong numbers.

**App**

- On Windows, a message box now explains why the app window could not open, or that the app closed because of an unexpected error. The app used to disappear without a message.

## v4.10.2

This release fixes split vault recovery on removable and network drives and a display error in the app. Vault Format v5 is unchanged and existing vaults keep opening.

**Split vaults**

- `split-recover` and **Recover parts** now work on FAT32, exFAT and network drives, and after a disk was disconnected. They used to refuse with "Split set changed", because these drives can give a renamed file a new identity. An interrupted `update`, `rekey` or `repair` then left the vault closed. On a network drive, recovery can take a few seconds longer, because it retries while the drive still shows old file names. This does not help with a replacement that v4.10.1 or older already left unfinished on such a drive.
- Backup parts left by an interrupted cleanup no longer block every later `update`, `rekey` and `repair` of that vault. The next replacement deletes them, and `audit` mentions them, because they still open with the previous password.
- A vault copy whose name ends in a date, such as `a.vault.20241231`, opens again. It was taken for a missing part, and also blocked a split vault with the same name in that folder.

**App and extraction**

- The status bar no longer grows until it covers the whole window after a job finishes.
- A file with an impossible modification date inside a vault no longer stops the extraction.
- On Linux, extraction now fails if a network drive reports only at the end that a file could not be written. It used to be ignored.
- A failed in-place `repair` no longer suggests `--force`, which does not apply there.

## v4.10.1

This release fixes data loss, recovery and privacy problems. Vault Format v5 is unchanged and existing vaults keep opening.

**Changes that can affect scripts**

- `join` and `repair -o` refuse an existing output file. Pass `--force` to replace it.
- `update --recovery` on a vault with a keyfile needs `--new-keyfile <PATH>` or `--clear-keyfile`. It used to remove the keyfile silently.
- `encrypt --wipe` and `update --wipe` exit with 1 if a source file could not be wiped. A command stopped with Ctrl+C exits with 130.
- On Windows, a backslash in `--exclude` separates folders. `.rpmignore` files keep their escaping rules.
- Names for `cat`, `decrypt --only` and `update --remove` are used exactly as given, including leading and trailing spaces.
- `audit` lists leftover decrypted folders as a finding, and its JSON has a new `leftover_count` field.

**Vault safety**

- Cancelling a secure wipe no longer leaves a half-overwritten file. The current file is finished and deleted, later files stay untouched.
- Two operations on the same vault can no longer overwrite each other's changes. The second one stops, and a vault that changed during the run is never replaced.
- A locked backup part no longer hides the new recovery words after a split vault was updated.
- `encrypt` prints the recovery words before `--wipe` starts. `update --json` never writes them to stdout.
- An interrupted split vault update can be undone with the new `split-recover` command or the **Recover parts** button in the audit results.
- `update`, `rekey` and `repair` keep the vault's file permissions, and follow a symbolic link to the real vault instead of replacing the link.

**Privacy**

- Ctrl+C, closing the console window or closing the app stops the running job and removes decrypted temporary files first. A second Ctrl+C or close exits immediately.
- A hidden vault is refused if a hard link would store the same file in both compartments, because the outer password could open it.
- Private files on Windows are created with owner-only access from the start. Clearing the session hides all password fields again.

**App and checks**

- The app reports finished work as finished, even if you pressed cancel at the last moment.
- Exclusions that match nothing produce a warning.
- Integrity checks report damaged key slots that can never be opened.
- **Show in Folder** works for names with commas. The clipboard is reported as cleared only if it was.
- The queue rejects a job that would wipe a folder another queued job still has to encrypt.
- On Linux, file names with a backslash are rejected early with a clear message.

## v4.10.0

- **Zero-Plaintext Streaming Vault Update (`update` — Repack, `rpm-core`, `rpm-storage`, `rpm-cli`, `rpm-gui`):** Added a pure-Rust `#![forbid(unsafe_code)]` two-pipe streaming vault repack engine (`repack.rs`) that adds, replaces, or removes files/folders/globs inside existing vaults without writing a single plaintext byte to disk (`INV-02`/`INV-03`). Always mints a fresh DEK, `vault_id`, KDF salt, and `payload_ctx` to guarantee zero AEAD nonce reuse; preserves GNU long names (`>100 B`), PAX sizes (`>8 GiB`), and valid v5 chunk sizes (`16 KiB..=16 MiB`); rejects padded/hidden containers (`INV-06`) and in-place Stealth updates (`INV-05`, supporting Stealth to `-o <new_path>`); supports crash-safe atomic in-place updates for single and growing/shrinking multi-part split volumes (`.rpm_split_journal_*.json`); never silently drops recovery slots (generates a fresh 24-word recovery key by default or verifies and re-wraps existing recovery via `--keep-recovery` / `--keep-recovery-stdin`); and runs post-commit AEAD readback verification before optional `--wipe` of newly added local files. Available via CLI `update` and GUI **Inspect → Update Vault** (with a Vault Explorer **Send Selected to Update** shortcut, pre-update recovery confirmation modal, and interactive expensive-KDF consent).
- **`.rpmignore` / Glob Exclude Filters, `--only` Globs & Verified RAM `cat` (`rpm-storage`, `rpm-cli`, `rpm-gui`):** Added a pure-Rust `#![forbid(unsafe_code)]`, linear-time ReDoS-safe glob and `.rpmignore` filter engine (`filter.rs`) supporting `*`, `?`, `**`, character classes, `/anchored`, `dir/`, `!negation`, UTF-8 BOM stripping, escaped trailing spaces, bounded rule/file caps (`256 KiB` / `4096` rules), no-symlink/no-parent-climb scoping, Pass 1↔Pass 2 frozen rule snapshots, and a built-in `DEV_OS_EXCLUDE_PRESET` (`target/`, `node_modules/`, `.git/`, `.DS_Store`, `Thumbs.db`, etc.). Wired into CLI `encrypt` & local-folder `diff` (`--exclude`, `--exclude-dev-junk`, `--no-rpmignore`), `decrypt --only` glob patterns (`*.pdf`, `docs/**`), GUI **Encrypt** profiles & preflight estimator (isolated excluded-subtree counting showing estimated savings), and GUI single-vault **Decrypt** `--only` filter. Added verified RAM `cat` (`rpm-encrypter-cli cat`, `VerifiedEntryStream` using fixed non-reallocating `<= 1 MiB` `Zeroizing` chunks) that authenticates the final AEAD chunk and EOF before writing a single raw byte to `stdout` (`INV-02`).
- **Device KDF Auto-Tune, CSPRNG Keyfile & BIP-39 Diceware Generators, 24-Word Recovery QR & Report Exports (`rpm-core`, `rpm-storage`, `rpm-cli`, `rpm-gui`):** Added real-Argon2id device KDF calibration (`autotune_kdf_params`, CLI `bench-kdf`, GUI **Settings → Calibrate KDF for this PC** within OWASP floor and `ExpensiveKdf` ceiling, plus `512 MiB` option), zero-modulo-bias BIP-39 2048-word Diceware passphrases (`generate_diceware_passphrase`, CLI `password --diceware`, GUI **Password Gen**), atomic private CSPRNG keyfile generation (`keyfile.rs`, `0o600` / Windows owner-only DACL, no-clobber default, CLI `keyfile`, GUI **Password Gen → Keyfile Generator**), offline pure-Rust Alphanumeric `<svg>` QR codes on standard 24-word HTML recovery sheets (`recovery_sheet.rs`, zero-`BufWriter` secret path, single-page A4 & US Letter print layout), and offline JSON / formula-injection-neutralized CSV / CSP-locked HTML report exports (`report_export.rs`) in GUI **Inspect** for both `Audit` and `Diff`. Vault Format v5 and zero external crate additions remain unchanged.

## v4.9.0

- **Shamir's Secret Sharing (`M-of-N` Recovery Shares), Offline SVG QR Cards & Direct Multi-Share Unlock (`rpm-core`, `rpm-storage`, `rpm-cli`, `rpm-gui`):** Added pure-Rust `#![forbid(unsafe_code)]` constant-time GF(256) (`0x11b`) Shamir splitting/combining (`2 <= M <= N <= 255`) over the existing 32-byte `Auth::RecoveryKey` entropy with zero Vault Format v5 changes (`INV-01`) and zero new crates (`INV-07`). Encodes shares as `RPM-S1-...` (45 bytes → 72 RFC-4648 Base32 chars with a 40-bit SHA-256 per-share checksum, 32-bit random `set_id`, and strict polynomial consistency checks for extra shares while preserving information-theoretic `M-1` secrecy). Added a pure-Rust ISO/IEC 18004 QR encoder (`qr.rs`) embedding offline CSP-safe `<svg>` QR codes into printable TR/EN A4 HTML share cards (`recovery_sheet.rs`, enforcing `INV-06` hidden-leakage checks including Turkish `'İ'` normalization). Added CLI `recovery-shares split` / `combine`, direct `encrypt --recovery-shares <M/N>` (`--recovery-shares-dir`, `--recovery-shares-sheets-dir` with pre/post conflict checks and `--wipe` emergency fallback), direct multi-share unlock across `decrypt`, `inspect`, `diff`, and all 5 GUI recovery paths (`parse_recovery_secret`), Encrypt modal share-card export, and a collapsible **Inspect → Shamir Recovery Shares** tool with `1600`-byte pre-allocated recovery buffers and full `clear_sensitive_session` zeroization.
- **Cold-Storage Vault Health Auditor (`audit`) & Safe RS Auto-Repair (`rpm-storage`, `rpm-cli`, `rpm-gui`):** Added a streaming, symlink-safe recursive vault health scanner (`audit.rs`, `#![forbid(unsafe_code)]`) supporting single-part and multi-part `.vault` / `.vault.NNN` archives (and optional `--all-files` for renamed Stealth containers). Deduplicates both complete and orphan/incomplete split sets, detects leftover `.rpm_split_journal_*.json` crash journals (`InterruptedSplitJournal`), explicitly classifies Stealth/unrecognized/damaged-magic files as `OpaqueOrStealth` rather than verified standard vaults, validates Windows reparse tags so OneDrive cloud folders are preserved while junctions/symlinks are blocked, runs read-only by default, and optionally repairs `DegradedRepairable` Reed-Solomon vaults atomically in place (`--auto-repair` / GUI **Auto-Repair Degraded RS**) with post-repair re-verification. Available via CLI `audit` (buffered zeroizing `--json`, `--threads`, exit code `0`/`1`) and GUI **Inspect → Cold-Storage Vault Health Auditor**.
- **Vault ↔ Local Folder Comparison & `--ignore-mtime` (`rpm-core`, `rpm-storage`, `rpm-cli`, `rpm-gui`):** Extended `diff` to compare any unlocked vault header against a live local directory in either direction (`diff archive.vault ./folder` or `diff ./folder archive.vault`) with deterministic root-prefix overlap alignment (`align_vault_and_folder_manifests`, handling renamed folders, parent directories, batch vaults, and same-named nested folders like `app/app/main.rs`), upfront real-directory validation before password/KDF prompts, capped skipped-symlink notices on `stderr`, and `--ignore-mtime` / GUI **Ignore modification time** support (`diff_metadata_with_options`) alongside a Target B `Vault | Local Folder` selector in **Inspect → Vault Comparison**. Vault Format v5 remains unchanged.

## v4.8.2

- **Reed-Solomon & AEAD Core Throughput (`rpm-core`):** Replaced scalar 256-byte LUT Reed-Solomon loops with portable 64-bit bitsliced GF(256) encoding and single-pass syndrome evaluation (`#![forbid(unsafe_code)]`), 8×8 cache-tiled transposes, zero-error early exits, slab capacity reuse, coalesced reads, and zero-deinterleave skipping during passwordless integrity checks and RS repair — roughly doubling RS encryption throughput (`~2.1×`) and accelerating RS repair (`~1.6×`) and RS decryption (`~1.3×`) while preserving bit-identical Vault Format v5 output and 8 MiB AEAD heap bounds. Added aligned chunk read-ahead (retaining 2-worker parallelism on 4 MiB chunks), per-stream HKDF frame-mask extraction (`Zeroizing`), reduced `Condvar` wakeups, `256 KiB` `OsRng` padding buffers, O(1) seekable size checks for non-RS padded decryption, in-place metadata encryption, and sorted-slice `diff_metadata`.
- **Zero-Allocation Streaming Pipe, Pack/Unpack & Wiper I/O (`rpm-storage`):** Replaced per-chunk channel allocations with a fixed-size `Zeroizing` ring buffer (`pipe.rs`); added buffered tar/gzip streaming (`256 KiB` reusable file-read buffer, `64 KiB` write/drain buffers, `flate2::bufread::GzDecoder`), bounded (`<= 4096`) directory-creation caching, `O(N * depth)` ancestor-prefix selective extraction, shared `Arc<VaultMetadata>`, lazy non-UTF-8 collision checks, revision-tracked `OutputExclusion` negative caching, Windows `long_fs_path` O(1) fast path, active-part fast path + `seek_relative` in `SplitVolumeReader`, and per-pass `OsRng`-seeded `StdRng` with reusable `1 MiB` overwrite and `256 KiB` hash buffers in `SecureWiper` (preserving `sync_all`, hard-link protection, and ACL guards).
- **GUI Explorer Virtualization, Idle Efficiency & CLI Buffering (`rpm-gui`, `rpm-cli`):** Precomputed manifest filter/sort/category metadata and cached filtered rows, folder trees, selection counts, and byte totals in `ExplorerCache` (fully scrubbed on manifest reset and session clear); virtualized Flat/Tree Explorer and Encrypt/Decrypt file lists with `ScrollArea::show_rows`, stable `push_id`, and exact row heights; cached `Zeroizing` hex pages and text `LayoutJob`s in RAM Preview; replaced 1 s idle and off-tab 500 ms repaint polling with exact deadline scheduling; throttled CLI/GUI progress EWMA calculations before locking/formatting and added buffered streaming JSON output for CLI `diff` and `inspect --json`. Vault Format v5 remains unchanged.

## v4.8.1

- **Vault creation and recovery.** Reject oversized encrypted metadata before publishing a vault. Prevent concurrent writers from overwriting new vaults or replacing another split set. Validate recovery journal paths and retain backups and the journal if rollback fails.
- **Keyfiles and passwords.** Recheck outer and hidden keyfiles before wiping sources. Reject the vault and its parts as new keyfiles during rekey. CLI password rotation raises inherited weak Argon2id settings to the production minimum. GUI approval for high KDF costs applies to the displayed vault header only.
- **Extraction and desktop integration.** Restrict access to staging files and bound TAR extension reads during extraction and RAM preview. Explorer integration preserves other applications’ associations and restores the previous default when available.
- **CLI and releases.** Fix a terminal progress deadlock and enforce locked dependencies in release tests and builds. Vault Format v5 remains unchanged.

## v4.8.0

- **Dual Licensing (`MIT OR Apache-2.0`):** Relicensed the project from GPL-3.0-only to permissive dual `MIT OR Apache-2.0` (`LICENSE-MIT`, `LICENSE-APACHE`) across workspace manifests, release packaging, and documentation.
- **Pre-Wipe AEAD Verification, Recovery No-Clobber & Crash-Safe Unwind (`rpm-core`, `rpm-storage`, `rpm-cli`, `rpm-gui`):** Switched release builds to `panic = "unwind"` with RAII temp/staging cleanup guards so worker panic guards and zeroizing drops execute in production; required full on-disk AEAD/RS/hidden readback verification (reusing in-memory zeroized DEKs without re-running Argon2id) before any irreversible `--wipe` / `secure_wipe`; added atomic no-replace writes (`atomic_write_private_new`) refusing to overwrite existing `--recovery-out`, `--recovery-sheet`, and `recovery-sheet -o` targets unless `--force` is passed, with pre-encryption destination validation, mandatory 24-word fallback output on post-encrypt write failure, and GUI recovery-sheet source/wipe-target protection; fixed Explorer shell integration to fail clearly instead of falling back to the CLI binary when `rpm-encrypter.exe` is missing.
- **KDF DoS Ceiling, Stealth KDF Enforcement, Safe Tar Unpack, Clipboard & Queue Integrity (`rpm-core`, `rpm-storage`, `rpm-cli`, `rpm-gui`):** Added a default unconfirmed header KDF ceiling (`1 GiB / 16 iter / 16 lanes`, `CryptoError::ExpensiveKdf`) with CLI `--allow-expensive-kdf` and a GUI confirmation modal (including padded 2× cost warning); enforced canonical `STEALTH_KDF_PARAMS` on public Stealth encryption APIs; hardened tar extraction with `create_new(true)`, Windows reserved-device/invalid-char/trailing-dot rejection, intra-directory non-UTF-8 lossy collision rejection, best-effort wipe of failed/cancelled decrypt staging directories, and cleanup of all newly created intermediate directories; surfaced CLI skipped symlinks/special files via `stderr` warnings and `--strict`; implemented `eframe::App::logic()` and `on_exit()` with SHA-256-verified OS clipboard clearing and Windows history/cloud/monitor exclusion flags via `arboard`; pre-hashed queued keyfiles at enqueue time and blocked cross-job `secure_wipe` conflicts on enqueue and reorder.
- **Wipe/ACL/Journal Hardening, OWASP Encryption KDF Floor, Weak-Password Policy & Dependency Updates (`rpm-core`, `rpm-storage`, `rpm-cli`, `rpm-gui`):** Added original-stem split backup naming and atomic `.rpm_split_journal_<hex>.json` recovery (`recover_split_journal()`); upgraded Windows wipe identity to 128-bit `FileIdInfo`, omitted `FILE_SHARE_DELETE` on writable wipe handles, and deleted files via open handle (`SetFileInformationByHandle`); detected mid-read file growth and Pass 1 ↔ Pass 2 packing drift; restored regular-file `mtime` on unpack; added `rename_noreplace` retry promotion, Unix parent-directory `fsync`, Windows owner-only protected DACLs on private recovery files, and corrupt `config.json` backup with GUI startup warning; raised the encryption Argon2id floor to OWASP `19 MiB / 2 iter / 1 lane` (retaining `8 MiB / 1 / 1` decryption compatibility) and required explicit confirmation for weak passwords (`zxcvbn < 2`: CLI `--allow-weak-password`, GUI confirmation checkbox); documented DEK/recovery persistence across `rekey`, clarified passwordless structural check wording, cached `zxcvbn` checks, set Explorer `MultiSelectModel = "Single"`, hardened password buffer capacity/undoer clearing and `VaultHeader::payload_context() -> Result`, made the recovery-sheet hidden-leakage test deterministic, and patched `serde_json` RustSec advisories (`RUSTSEC-2026-0649`, `RUSTSEC-2026-0650`, `RUSTSEC-2026-0659`) plus yanked `serde`/`pin-project-lite` crates.

## v4.7.9

- **Fail-Closed Directory Iteration During Packing & Wiping (`rpm-storage`):** Replaced silent `.filter_map(Result::ok)` skips in `collect_recursive` and `append_recursive` (`packager.rs`) with a shared `sorted_children` helper so any mid-iteration `read_dir` error aborts encryption cleanly before publishing a partial vault; aligned `SecureWiper::wipe_packed_plan` (`wiper.rs`) so entry-read errors during directory cleanup skip `remove_dir`, record errors consistently, and honor cancellation in `DirectoryNotEmpty` race inspection.
- **Test Suite & Combinatorial Runner Hardening (`rpm-core`, `rpm-storage`, `rpm-cli`, `rpm-gui`, `scripts`):** Updated GUI wipe cancellation tests to exercise the real production `wipe_packed_plan_for_gui` path (removing the test-only `wipe_sources` duplicate and joining background threads before assertions); replaced sleep/sum checks in bounded-pipe memory tests with deterministic channel synchronization and byte-for-byte slice verification; strengthened `diff_metadata` symmetry/inequality checks, CLI container-overflow progress checks, and position-dependent `PatternReader` throughput verification; fixed `scripts/run-combinatorial-tests.ps1` so `-FullWorkspace -Release` tests the full workspace in release mode with clean summary table output.

## v4.7.8

- Encryption now stops if a source file ends before its declared archive size. The incomplete vault is discarded and source wiping is skipped. This applies to both compressed and uncompressed archives.

## v4.7.7

- **Inspect-First Read-Only Wipe Verification & Concurrent-Writer Classification (`rpm-storage`, `rpm-cli`, `rpm-gui`):** Refactored `SecureWiper` (`wipe_file_detailed`, `wipe_packed_plan`) to inspect file identity, length, and `nlink` read-only with read+write+delete sharing before requesting write access, preventing sharing/permission errors on peer-read-locked Windows hard links and Unix `0o444` hard links, and classifying live concurrent same-size modifications as `Preserved (ContentChanged)` rather than wipe errors.
- **Source-Directory Recovery Overwrite Guard & Private Atomic Recovery Creation (`rpm-storage`, `rpm-cli`):** Extended `check_encrypt_output_conflicts` to check directory containment (`path_is_within_dir`) across all source and hidden source directories even when `--wipe` is disabled; added `atomic_write_private` creating staging files with `0o600` on Unix before writing secret recovery phrases or HTML sheets.
- **Windows Symlink/Reparse-Point & Relative Long-Path Hardening (`rpm-storage`):** Added `FILE_FLAG_OPEN_REPARSE_POINT` + reparse-tag verification (`open_regular_file` / `open_regular_nofollow_readonly`) and Unix `O_NOFOLLOW` across packager and wiper; resolved Windows relative paths before applying `\\?\` extended-length prefixing in `long_fs_path` and resolved NTFS junction reparse points in `resolve_path_best_effort`; fixed non-Windows `clippy::needless_bool` in `split::is_link_metadata`.
- **Hidden-Vault Progress Timer & GUI Wipe Status Polish (`rpm-cli`, `rpm-gui`):** Started `CliProgressReporter` after hidden password/keyfile prompts so interactive input time does not skew throughput/ETA; aligned GUI `is_final` check for 0-byte transfers and refined localized TR/EN wipe notice suffixes to distinguish preserved sources, hard-link-only overwrite skips, and wipe warnings.

## v4.7.6

- **Enforced Pack/Unpack Archive Path & Limit Parity (`rpm-storage`, `rpm-cli`, `rpm-gui`):** Enforced `UnpackLimits::default()` (`max_path_depth = 128`, `max_file_count = 500_000`, `max_total_bytes = 64 GiB`) and `sanitize_archive_path` in both `collect_manifest` and the live tar packer (`append_recursive`) so encryption can never succeed and publish a vault (or wipe sources) for an archive that extraction would reject. Added Windows extended-length (`\\?\`) path handling so valid 128-component trees pack, unpack, and clean up reliably regardless of `LongPathsEnabled`.
- **Blocked Vault/Recovery Output Collisions & Reordered `--wipe` After All Outputs Succeed (`rpm-storage`, `rpm-cli`):** Added canonical symlink- and platform-case-aware conflict validation (`check_encrypt_output_conflicts`, `check_recovery_targets_against_outputs`, `path_is_within_dir`) across the output vault, split volume parts (`.001`..`.9999`), `--recovery-out`, `--recovery-sheet`, keyfiles, and direct source files; switched `--recovery-out` to crash-safe `atomic_write` (with `0o600` on Unix); and moved `--wipe` strictly after all requested recovery outputs have been written successfully so a recovery write failure never destroys source data.
- **Snapshot-Verified Source Wiping & Hard-Link Overwrite Protection (`rpm-storage`, `rpm-cli`, `rpm-gui`):** Replaced post-encryption directory re-walking with a cryptographically verified `PackedWipePlan` capturing each archived file's OS identity (Windows volume serial + NTFS file index / Unix `dev` + `ino`), exact byte size, and SHA-256 digest during streaming pack. Files added, modified, or atomically replaced after packing—and any directory containing them—are preserved untouched and reported clearly in CLI `stderr` and localized TR/EN GUI logs. Before overwriting, `SecureWiper` inspects the open file handle's hard-link count (`nNumberOfLinks` / `nlink`) and skips overwriting when `nlink > 1`, unlinking only the selected path so sibling hard links remain byte-for-byte intact while notifying the user.
- **Fixed Compressed Transfer Progress Units, Finalizing Cap & Completion ETA (`rpm-storage`, `rpm-cli`, `rpm-gui`):** Measured encryption and decryption/preview transfer progress in uncompressed file bytes matching `VaultMetadata.original_size` instead of compressed tar/gzip stream bytes, capped in-flight progress strictly below `100%` until atomic commit/promotion succeeds, omitted lingering positive ETAs on completion, and ensured failed or cancelled transfers never report `100%` completion.
- **Added Deterministic Acceptance & Regression Tests (`rpm-storage`, `rpm-cli`, `rpm-gui`):** Added acceptance tests covering exact 128- vs 129-component depth parity (including `--wipe` and direct `pack_sources`), vault/split/recovery path collisions and unwritable recovery failure preservation, deterministic pre-wipe folder mutation (new file + in-place edit + atomic replacement), hard-link sibling preservation + single-link overwrite proof, and 8 MiB compressible vs incompressible progress and failure/cancel guards.

## v4.7.5

- **Adaptive Overflow-Proof Form Symmetry & Control Alignment (`rpm-gui`):** Introduced `FormLayout` (`with_action_button`, `for_controls`), `styled_singleline_edit`, and `keyfile_row` so every form group aligns cleanly at normal widths and stacks labels above controls on narrow/scaled viewports (`860 px @ 150%`, `720 px`) without clipping or overflowing. Unified **Settings** Appearance & Cryptography control columns, **Encrypt** Container Size / Split Volume controls, **Inspect** top & selective-extract label columns, inline filter/custom-MiB/search/generated-password field heights, and the bottom status bar.
- **Fixed Manifest Explorer & Long-Path Horizontal Overflow (`rpm-gui`):** Truncated long filenames and directory names with right-anchored sizes/counts and full-path hover tooltips in **Vault Explorer** (both Flat List and Folder Tree), and truncated long keyfile paths across all tabs so 250-character paths never expand `CentralPanel` off-screen.
- **Fixed Emergency 24-Word Recovery Blocked by Missing Keyfiles (`rpm-gui`, `rpm-cli`):** Guarded `load_optional_keyfile` on `!use_recovery` across GUI `Decrypt`, `Inspect`, and `Selective Extract` workers and UI handlers, and added `conflicts_with_all = ["recovery", "recovery_stdin"]` to CLI `decrypt --keyfile` and `inspect --keyfile` (matching `diff`) so a stale or disconnected keyfile never blocks emergency recovery.
- **Fixed Whitespace-Password Lockout, Premature Credential Wipe, Turkish `İ`/`ı` Case Folding & `Ctrl+L` Preflight State (`rpm-gui`, `rpm-storage`):** Aligned GUI Decrypt/Inspect/Preview/Extract/Diff password presence validation with Encrypt/Re-Key/CLI (`.is_empty()` for passwords, `.trim().is_empty()` for recovery phrases); validated `extract_output_dir` and both Vault Diff sides before zeroizing user credentials; normalized Turkish dotted/dotless `İ`/`ı` and NFD combining dot above (`U+0307`) across profile deduplication (`config.rs`, `state.rs`, `encrypt.rs`), RAM preview `Ctrl+F` search (`preview.rs`), and Folder Tree sorting (`explorer.rs`); cleared cached `preflight_outer`/`preflight_hidden` summaries on `Clear Session (Ctrl+L)`.
- **Expanded Stress & Regression Test Coverage (`rpm-gui`, `rpm-cli`, `rpm-storage`):** Fixed the headless layout test's `CentralPanel` overflow assertion to check against viewport logical width (`logical_w - 214 px`), added `Settings` / `Encrypt` control-column and inline-input height assertions, added narrow/scaled/HiDPI + 250-char path + Tree/Flat manifest + recovery-mode layout stress tests, and added end-to-end regression tests for recovery with a missing keyfile, whitespace-only passwords, Turkish `İ`/`ı` profile/preview folding, and CLI `--keyfile` + `--recovery` rejection.

## v4.7.4

- **Unified Input Field & Action Button Symmetry Across All Tabs (`rpm-gui`):** Added reusable form-row layout helpers (`form_label_width`, `form_field_width`, `form_row`, `form_text_edit`, `form_action_button`) with consistent label columns, identical single-line input widths/heights, and full-height uniform trailing buttons (`Browse...` / `Show` / `Hide`, `Gözat...` / `Göster` / `Gizle`) across **Inspect & Integrity Check**, **Selective Extract**, **Vault Comparison (A/B)**, **Split / Join**, **Decrypt**, **Re-Key**, and **Encrypt** (outer & hidden compartments).
- **Fixed Narrow-Viewport Overflow & Long-Path Clipping (`rpm-gui`):** Replaced the overflowing **Re-Key** new-keyfile grid with wrapping layout matching **Current Keyfile**, and anchored right-side action buttons with truncated hover-tooltip path labels in source/vault lists, the status bar quick-action banner, and the batch queue.
- **Fixed Turkish/Unicode Filtering, Profile Case Deduplication, Language Placeholders, Preflight Reset & Archive Selectors (`rpm-gui`, `rpm-storage`):** Fixed Turkish/Unicode case-insensitive manifest search (`Ö`, `Ş`, `Ç`, `Ğ`, `Ü`, `İ`, `I`/`ı`); aligned profile save/delete/select case folding with `config.rs` reload semantics so non-ASCII profile names never duplicate and vanish on restart; refreshed untouched **Inspect** / **Vault Diff** default placeholders on `TR`/`EN` switches; reset `preflight_scanned_key` on `Clear Session (Ctrl+L)` so remaining sources re-scan cleanly; fixed `normalize_archive_selector` for `/./` and redundant `.` segments.
- **Hardened Test Suite & Headless Widget-Rect Symmetry Guard (`rpm-gui`, `rpm-storage`):** Added a pixel-precision headless widget-geometry regression test verifying input/button alignment, heights, non-overlap, and zero overflow across all six tabs, TR/EN, Dark/Light, real Windows system fonts, `860–1920 px` viewports, `80%–150%` UI scales, and populated/expanded states; hardened the mid-flight cancel/wipe test with incompressible test data so `--release` runs never race gzip compression; added regression tests for all discovered edge cases.

## v4.7.3

- **Fixed Sidebar Runaway Expansion & Rightward Drift (`rpm-gui`):** Locked the left sidebar to an exact `214 px` width (`Panel::exact_size(214.0)`) and fixed the bottom `TR/EN` + `Light/Dark` button spacing calculation so the sidebar can no longer grow `+2 px` per frame and push the central workspace off the right edge of the window.
- **Fixed Action Row Wrapping & Horizontal Overflow Across All Tabs (`rpm-gui`):** Replaced nested `add_enabled_ui` scopes inside `horizontal_wrapped` rows (which caused vertical gaps on **Inspect**) with direct `ui.add_enabled` widgets; enforced exact `min_width` and `max_width` inside `section_card` and `dropzone_frame`; removed double-gap spacing in 2-column **Encrypt** and **Vault Diff** layouts; tightened `TextEdit + Show/Hide` margins and responsive strength meter width so all six tabs render with zero horizontal overflow in both Turkish and English from `860 px` to `1920 px`.
- **Multi-Frame Headless Layout Regression Guard (`rpm-gui`):** Added a 15-frame-per-tab headless layout test across all six tabs, Dark/Light themes, TR/EN locales, expanded Hidden Vault mode, and `860 / 1080 / 1280 / 1920 px` viewports asserting pinned sidebar width and zero content overflow.

## v4.7.2

- **Pure-Rust UI Restoration — Black, Graphite Grey & Cobalt Blue Theme (`rpm-gui`):** Replaced the legacy neon teal-green palette with a cohesive matte obsidian (`#0B0D10`), graphite grey (`#161A22`), and cobalt blue (`#3B82F6` dark / `#2563EB` light) theme across both Dark and Light modes with zero new crates and zero changes to Vault Format v5 or cryptographic/storage layers.
- **Full-Width Aligned Layout & Edge-Pinned Floating Scrollbars (`rpm-gui`):** Eliminated the floating mid-window white scrollbar and empty right-side gutter by pinning thin floating scrollbars to the window edge (`ScrollArea::auto_shrink([false, false])`) and aligning every section card flush across the full content width.
- **Responsive Two-Column Encrypt Workspace & Polished Controls (`rpm-gui`):** Reorganized **Encrypt** into a responsive 2-column layout (`>= 780 px`, single-column fallback below) so **Encrypt Now** and **Add to Queue** stay visible above the fold; added a flat left-indicator sidebar navigation (`214 px`), custom 4-segment password strength meter, aligned `egui::Grid` forms across all six tabs (**Encrypt**, **Decrypt**, **Inspect**, **Re-Key**, **Password Gen**, **Settings**), side-by-side Vault Diff A/B panels, and a slim status progress bar that stays hidden while idle.
- **Repository & Documentation Branding (`RPM147/RPM-Encrypter`):** Updated repository links, release checklists, and WinGet packaging manifests from `RPM147/File-Encrypter` to `RPM147/RPM-Encrypter`.

## v4.7.1

*(First published `4.7.x` GitHub Release, superseding the unpublished `v4.7.0` tag and bundling both the Multi-Core Parallel AEAD + Reed-Solomon Pipeline and Offline Printable Recovery Sheet together with the concurrency, memory, and cancellation hardening pass below.)*

- **GUI Session Fencing, Panic Lock (`Ctrl+L`) & Cancellation Hardening (`rpm-gui`):** Scoped every GUI background worker with `WorkerScope { epoch, job_id }`, per-job cancellation tokens, and `catch_unwind` recovery; `Ctrl+L` / **Clear Session** now cancels active workers, bumps `session_epoch`, clears active queue tracking, and drops stale in-flight updates while continuing to leave the OS clipboard untouched; blocked duplicate concurrent encrypt launches from the 24-word recovery modal while busy; paused pending/active batch queues on `Cancel`/`Esc` and suppressed red error banners/logs on normal cancellation; fixed single-frame chorded `Ctrl+L`/`Ctrl+1..6` shortcut handling.
- **Bounded-Pipe Memory Cap & End-to-End Cancellation (`rpm-storage`, `rpm-core`):** Capped `PipeWriter::write` messages at `64 KiB` (`PIPE_MAX_CHUNK_BYTES`) to eliminate `10×` decrypt/preview heap amplification (keeping pipe memory `<= 640 KiB` across `1 MiB–16 MiB` chunks); threaded cancellation through `check_integrity`, `inspect`, `diff`, `wipe_sources`, RAM preview reads, `RsSeekableReader::load_window`, and post-`unlock_seekable` / `skip_exact` / `rs.finish()` paths so cancellations consistently return `Cancelled` and clean up staging directories.
- **Parallel AEAD/RS & Memory-Lock Hardening (`rpm-core`):** Added nested AEAD+RS thread budget partitioning (`split_nested_threads`), balanced RS slab partitioning (`threads = 17..=64`), lazy worker capping on 2-chunk streams, explicit `ScopedJoinHandle::join` guard (`JoinWorkersGuard`), sticky `poisoned` protection on `RsEncoderWriter`, pre-dispatch helper panic checks on `RsWorkerPool`, sticky `io_failed` on `Scan`, and closed the `unlock_key_page` OS page-lock TOCTOU race in `mem.rs` (holding the page-lock mutex across `unlock_memory`).
- **CI/Release Reliability:** Removed unused third-party `packages.microsoft.com` apt sources and enabled `Acquire::Retries=3` in Ubuntu GitHub Actions workflows.

## v4.7.0

- **Multi-Core Bounded-Memory Parallel AEAD & Reed-Solomon Pipeline (`rpm-core`, `rpm-storage`, CLI, GUI):** Added a `#![forbid(unsafe_code)]`, zero-new-dependency sliding-window parallel AES-256-GCM chunk pipeline (`pipeline.rs`, strict `8 MiB` pooled buffer budget) and an on-demand scaling parallel `RS(255, 239)` slab encoder/reader/scanner (`rs.rs`) with zero changes to Vault Format v5 (`INV-01`). Preserves strict ordered chunk emission with zero unverified plaintext release (`INV-02`), deterministic `Zeroizing` scrubbing (`INV-07`), zero thread spawning on single-chunk or `--threads 1` streams, partial-worker failure/unwind safety, and OS `io::Error` preservation. Exposed via CLI `--threads <0..=64>` across `encrypt`, `decrypt`, `inspect`, `repair`, and `diff`, plus a persistent bilingual **AEAD / Reed-Solomon Threads** selector (`pipeline_threads`, `0` = auto) in GUI **Settings**.
- **Offline Printable Recovery Sheet (`.html`) (`rpm-storage`, CLI, GUI):** Added a self-contained, zero-JavaScript, print-ready A4/Letter HTML recovery card generator (`recovery_sheet.rs`) with strict CSP (`default-src 'none'; style-src 'unsafe-inline';`), zero external URLs/fonts, upfront BIP-39 mnemonic validation, full HTML escaping, `Zeroizing<String>` rendering, atomic writes (`0o600` on Unix), and strict `INV-06` plausible deniability preservation (hidden-compartment metadata or `keyfile_hash` is never included or disclosed). Integrated in CLI (`encrypt --recovery-sheet <PATH> [--recovery-sheet-lang <en|tr>]` with `--wipe` collision guards, plus standalone `recovery-sheet -o <PATH> [--vault-name <NAME>] [--has-keyfile] [--lang <en|tr>] [--recovery-stdin]`) and in the GUI 24-word confirmation modal (**Save Printable Sheet (.html)...**).

## v4.6.0

- **Split / Join Multi-Part Volumes & Zero-Temp-Merge Virtual Reader (`rpm-storage`, CLI, GUI):** Added streaming multi-part volume splitting (`.vault.001`, `.vault.002`, ...) with zero changes to Vault Format v5 and zero new external crates. Supports CLI `encrypt --split-mb <MiB>`, standalone `split --part-mb <MiB>` and `join` subcommands, GUI **Split Volume** presets (`25 / 100 / 500 / 2000 / 4000 MiB (FAT32 Safe)` and custom MiB), saved **Encryption Profile** persistence (`split_part_mib`), pre-flight part count estimation, drag-and-drop `.001/.002` deduplication, and a collapsible **Split / Join Vault Volumes** utility in **Inspect**. `decrypt`, selective extraction, RAM-only preview, `inspect`, `diff`, `rekey`, and Reed-Solomon `repair` read split volumes transparently via a single-file-handle virtual `Read + Seek` reader (`SplitVolumeReader`) without writing temporary merged files to disk.
- **Vault Explorer Folder Tree & Filters (GUI Inspect):** Replaced the flat manifest checklist with an interactive **Folder Tree / Flat List** explorer featuring tri-state folder checkboxes, recursive file counts and byte totals, **Expand All / Collapse All**, file-type filters (`Text`, `Image`, `Archive`, `Media`, `Other`) with monospace type badges, and size filters (`<= 16 MiB Previewable`, `< 1 MiB`, `1–16 MiB`, `> 16 MiB`).
- **Enhanced RAM-Only Preview (Text Search, Image Zoom/Rotate & Hex Viewer):** Upgraded the zero-disk RAM preview window with line-snapped UTF-8 pagination, toggleable line numbers, Unicode/Turkish-safe `Ctrl+F` search with match highlighting and cross-page navigation, lossless `90°` CW/CCW image rotation and zoom (`25%–400%` / `100%` / `Fit`) with pixel scrubbing on drop, and a paginated `4 KiB` read-only Hex + ASCII viewer for binary files.
- **Storage Layer Hardening & Audit Fixes:** Hardened multi-part commits with two-phase backup/rollback swap (`ReadOnly` and locked-file protection without split-brain corruption), run-scoped `OutputExclusion` so non-Stealth temp files are never packed into source directories and pre-existing `<base>.NNN` user files are never silently dropped in Stealth mode, split-set overwrite guards in `join` and `repair -o`, NTFS-consistent Unicode case folding (`Ş/ş`, `Ö/ö`, `Ü/ü`, `Ç/ç`, `Ğ/ğ`), full chunk-frame + `final_flag == 1` + EOF verification in `rekey_stream`, `O(N)` split deduplication, short `.rpm_tmp_` staging filenames within 255-byte limits, and GUI `secure_wipe` / hidden-compartment overlap protections matching the CLI.

## v4.5.0

- **Clipboard-Safe Idle Auto-Lock & Manual Panic Clear (`Ctrl+L`):** Added configurable idle timeout (`Off`, `1`, `5`, `15`, `30` min; default `5` min) in **Settings** plus a sidebar **Clear Session (`Ctrl+L`)** action that zeroizes all in-app passwords, recovery phrases, RAM previews, loaded manifests, Vault Diff outputs, generated passwords, activity logs, post-op banners, and pending queued credentials while **never touching or overwriting the OS clipboard**. Active non-preview transfers automatically defer the idle timer.
- **Saved Encryption Profiles (Built-In Presets & Custom Profiles):** Added 3 built-in encryption presets (**Daily Backup**, **Long-Term Archive (RS)**, **Maximum Privacy (Stealth)**) and up to 32 user-defined profiles stored in `config.json` with zero secrets, preserving Stealth/Reed-Solomon mutual exclusion and automatically clamping `Auto` containers to `50 MiB` when **Hidden Vault** is active.
- **Pre-Flight Size, Reed-Solomon Overhead & Container Fit Estimator:** Added non-blocking background source scanning (with cancellation and symlink skipping matching `packager.rs`), exact `RS(255, 239)` wire overhead calculation (`~6.7%`), and live container capacity indicators (**Fits**, **Compression-Dependent**, or **Exceeds Container** with minimum MiB guidance) on the **Encrypt** tab before starting encryption.
- **Post-Operation Quick Actions, Unfocused Completion Alert & Zeroizing Batch Queue:** Added a persistent bottom quick-action strip with one-click **Show in Folder** and **Verify Now**, optional taskbar attention notification when background work completes unfocused, and a sequential zeroizing job queue (**Add to Queue** on **Encrypt**, **Decrypt**, and **Inspect** Repair/Integrity Check) with reorder, pause/resume, cancel-auto-pause, and redacted debug output.
- **Upfront GUI Constraint Clarity, Reliability Hardening & Security Maintenance:** Disabled conflicting Stealth/Reed-Solomon toggles with tooltips and added upfront Re-Key, SSD wipe, non-`.vault` Stealth drop, and `16 MiB` RAM-preview limit notes; hardened gzip CRC32 trailer draining and cross-platform tar path sanitization; updated `url` to `2.5.9` (`RUSTSEC-2026-0592`); fixed edge-case bugs (preview cancel/switch busy-lock release, Windows font fallback, Stealth salt `RPMR` collision avoidance); and added frozen `v4.4.0` golden vault compatibility tests, deterministic fuzzers, and peak-RAM/single-pass I/O regression guards.

## v4.4.0

- **Optional Reed-Solomon Bit-Rot Protection (`RS(255, 239)`):** Added `--reed-solomon` in CLI and **Reed-Solomon Bit-Rot Protection (~7% parity)** in GUI Encrypt across standard, padded, and hidden Vault Format v5 containers. Implemented in pure Rust (`#![forbid(unsafe_code)]`, zero new crates) with 64-way byte interleaving (`15,292 B` inner → `16,320 B` wire blocks), repairing up to `512` contiguous corrupted bytes per block (one disk sector), plus a triplicated CRC32-protected `RPMR` outer header.
- **Transparent Recovery & Passwordless Atomic Repair:** `decrypt`, selective extraction, RAM-only preview, `inspect`, `diff`, and `integrity` checks transparently decode and count repaired bytes without double-counting the final seek block. Added passwordless atomic repair via `rpm-encrypter-cli repair` (in place or `-o <PATH>`) and GUI **Inspect → Repair (Reed-Solomon)** (`repair_vault_v5`).
- **Cryptographic Boundaries & UX Polish:** Reed-Solomon parity is strictly mutually exclusive with Stealth Mode (unencrypted parity syndromes distinguish encoded data from random noise), repairs accidental storage corruption strictly *before* AES-256-GCM verification (valid parity never authenticates tampered ciphertext), preserves intact hidden-compartment recovery when unrelated outer decoy blocks are damaged beyond repair, and rejects in-place `rekey` with neutral `CryptoError::UnsupportedOperation`.

## v4.3.0

- **Optional Stealth Mode (Encrypted Outer Header):** Added `--stealth` in CLI and **Stealth Mode (Encrypted Header)** in GUI Encrypt across unpadded, padded, and hidden-vault containers. Stealth containers omit plaintext `RPMV` magic bytes and JSON headers cleanly, encrypting fixed-size outer password and 24-word recovery slots plus HKDF XOR-masked chunk frame headers with a fixed OWASP Argon2id profile (`64 MiB / 3 iterations / 4 lanes`).
- **Indistinguishable Failures & Digest-Only Integrity Check:** Wrong passwords or missing/wrong keyfiles on Stealth containers uniformly return `CryptoError::AuthenticationFailed` without leaking `KeyfileRequired`. Passwordless integrity checks on non-`RPMV` files return size and SHA-256 digest only (`sha256_only: true`), and `rekey` uniformly refuses in-place rotation with `CryptoError::UnsupportedOperation`.
- **Stealth Storage & UX Polish:** Stealth encryption streams directly to an exclusive new destination file (eliminating `.rpm_tmp_` sibling traces) while excluding any output path inside selected folders; GUI file pickers and Decrypt drag-and-drop accept arbitrary file extensions (`All Files`), and Inspect reports display aligned header mode details (`is_stealth`).

## v4.2.0

- **RAM-Only Zero-Disk Preview:** Added in-memory file inspection (`extract_entry_to_memory_v5` in `rpm-storage` and the **Inspect → Preview** window in `rpm-gui`) across standard, padded, and hidden compartments. Previewed entries up to `16 MiB` are held in zeroized buffers without writing temporary plaintext files to disk, wait until full compartment AEAD authentication completes before display, support paginated UTF-8 text and bounded `PNG/JPEG/WebP/GIF/BMP` image rendering, and clear immediately on close, `Esc`, tab switch, or vault change.
- **Neutral Re-Key Error Reporting:** Unavailable in-place `rekey` on fixed-size containers now returns `CryptoError::UnsupportedOperation` with neutral, localized wording instead of disclosing container padding details.

## v4.1.0

- **Container Padding:** Padded `.vault` containers (`--container-mb` in CLI and **Container Size (Padding)** presets or custom MiB in GUI Encrypt) conceal true archive size with `OsRng` random padding while using the same public `VaultHeader` layout (`container_size` + `container_salt`) and enforcing exact-size integrity checks.
- **Hidden Vault (Plausible Deniability):** Embed a separately encrypted hidden compartment inside any fixed-size container (`--hidden`, `--hidden-keyfile`, `--hidden-no-compress` in CLI; collapsible **Hidden Vault** panel in GUI) with a trailing 108-byte AES-GCM mini-header, randomized pre-gap offset, and HKDF XOR-masked frame prefixes indistinguishable from random padding.
- **Compartment-Aware Operations & Security Boundaries:** `decrypt`, selective extract, `inspect`, and `diff` transparently select the outer or hidden compartment based on the supplied credentials via `inspect_header_seekable` / `unlock_seekable`. `rekey` is uniformly rejected on padded containers to preserve plausible deniability, and the 24-word recovery phrase unlocks only the outer decoy vault.
- **Documentation & Repository Cleanup:** Added bilingual English and Turkish documentation (`docs/USER_GUIDE.md`, `docs/USER_GUIDE.tr.md`, `docs/RELEASE_CHECKLIST.md`, `docs/RELEASE_CHECKLIST.tr.md`), expanded the threat model in `SECURITY.md` for container padding and hidden compartments, and removed the retired Python `legacy/` directory from Git tracking.

## v4.0.2

- Vault Diff compares authenticated file lists from two vault headers. The core API, CLI `diff` command and desktop Inspect tab report added, removed, changed and unchanged paths using file sizes and modification times.
- Upgraded the desktop GUI from eframe 0.31 to 0.37 and removed the obsolete RustSec exceptions for `quick-xml 0.30.0`.
- Settings now expose Argon2id iterations and parallelism and save the interface scale (`ui_scale_percent`, 80–150%).
- The desktop password generator lets you select uppercase letters, lowercase letters, digits and symbols, and exclude visually ambiguous characters.

## v4.0.1

- The desktop app and CLI show live throughput and an estimated time remaining during encryption and decryption. The CLI adds `--progress auto|always|never`.
- Selective extraction counts skipped entries toward the archive’s total unpacked size limit.
- CI checks RustSec advisories, dependency licenses, and dependency sources with `cargo-deny`. GitHub Releases use notes from this changelog and include signed build provenance for the Windows and Linux archives.
- Added a WinGet manifest generator for the portable Windows ZIP.
- Added resilience tests for malformed vault inputs, chunk boundaries, fragmented I/O, and cleanup after late streaming failures.

## v4.0.0

- **Rust migration.** The desktop app and CLI now share a pure Rust implementation. Vault Format v5 is intentionally not backward-compatible with v4; the former Python/Flet app is archived in [legacy/](legacy/README.md) for legacy Vault Format v4 files.
- **Vault Format v5.** Chunked AEAD encrypts and authenticates file contents in 1 MiB AES-256-GCM chunks. Each chunk is bound to its vault and position in the stream.
- **Desktop app.** The native GUI supports Turkish and English, plus drag-and-drop encryption and decryption. Windows builds can embed the application icon, product name and file version in the executable.
- **Selective extraction.** Choose files in the GUI’s Inspect tab, or repeat `decrypt --only` in the CLI to restore individual files or subfolders from one vault.
- **Safer extraction.** Tar-bomb limits cap expanded size, entry count and path depth. Stage-and-swap extraction holds output in a temporary directory until the complete vault stream passes authentication, including during selective restores.
- **Portable releases.** The release workflow tests and builds Windows and Linux packages, then publishes a ZIP, a tar.gz and a shared `SHA256SUMS.txt`. Windows users can also create the ZIP locally with [the packaging script](scripts/package-release.ps1).
