# RPM Encrypter User Guide

> **English** (default) · [Türkçe](USER_GUIDE.tr.md)

RPM Encrypter encrypts files and folders locally on your computer and saves them into a `.vault` archive. This guide covers Vault Format v5.

## Launching the application

On Windows, extract the downloaded ZIP archive into a folder and double-click `rpm-encrypter.exe`. If the window cannot open, a message box gives the reason. Updating the graphics driver usually helps, and `rpm-encrypter-cli.exe` also works without a window. On Linux, extract the `.tar.gz` archive, open a terminal in that folder, and run `./rpm-encrypter`. If it reports that `libxkbcommon-x11.so` could not be loaded, install `libxkbcommon-x11-0` (Debian, Ubuntu) or `libxkbcommon-x11` (Fedora, Arch).

The application opens in Turkish by default; switch language (`TR / EN`) and theme (**Dark / Light**) anytime from the bottom of the left sidebar or in **Settings**. On Windows, **Settings** also lets standard (non-admin) users install or remove user-scoped (`HKCU`) Explorer right-click **Encrypt with RPM Encrypter** integration and `.vault` double-click association.

## Encrypting files

During encryption and decryption, live throughput (e.g., `MiB/s`) and an estimated time remaining (ETA) appear next to the progress bar.

1. Drag and drop files or folders onto the window (or use **Add Files...** / **Add Folder...**). Verify the source list and destination directory on the **Encrypt** tab. Optionally choose a built-in **Encryption Profile** (*Daily Backup*, *Long-Term Archive (RS)*, *Maximum Privacy (Stealth)*) or save your own non-secret preset; once sources are added, review the **Pre-Flight Size & Fit Estimate** card for total size, RS parity overhead, and fixed-container fit before starting.
2. Enter and confirm a strong, unique password. Optionally bind a non-empty **keyfile** as a second factor; if bound, that exact file is required alongside the password on every unlock, so back it up safely outside the vault.
3. Click **Encrypt Now** (or **Add to Queue** to enqueue after another running job). Write down the **24-word BIP-39 recovery phrase** in order — or click **Save Printable Sheet (.html)...** for a single offline A4/Letter card, or choose `M` / `N` (`2..=16`) and click **Save Shamir Share Cards (.html)...** to split the recovery key into `N` independent printable cards with embedded offline SVG QR codes (any `M` shares unlock the vault; `M-1` shares reveal zero information; print offline via `Ctrl+P`, then delete the `.html` files from disk) — store copies separately from the vault, and confirm to start. Anyone holding the 24 words (or `M` shares) can unlock the outer vault without the password or keyfile.
4. Once finished, use **Verify Now** or **Show in Folder** in the bottom quick-action strip (and test decrypting the new `.vault` into a separate folder) before deleting or wiping the originals.

## Container Size (Padding) & Hidden Vault (Plausible Deniability)

Use a fixed-size padded container to hide the true size of your payload or to embed a second, cryptographically indistinguishable hidden compartment inside the same `.vault` file:

- **Container Size (Padding):** In the **Encrypt** tab, change **Container Size (Padding)** from `Auto (Content Size)` to `10 MiB`, `50 MiB`, `100 MiB`, `500 MiB`, or `Custom (MiB)` (1–65536 MiB), or pass `--container-mb <MiB>` in the CLI. Unused space is filled with random `OsRng` bytes, while keeping the exact same public header format.
- **Hidden Vault (Plausible Deniability):** Expand **Hidden Vault (Plausible Deniability)** on the **Encrypt** tab and enable embedding a secondary hidden vault. Select separate hidden sources, a hidden password that **differs** from the outer password, and an optional hidden keyfile. Unlocking with the outer password reveals only the decoy vault; unlocking with the hidden password transparently reveals only the hidden vault.
- **Stealth Mode (Encrypted Header):** Check **Stealth Mode (Encrypted Header)** on the **Encrypt** tab (or pass `--stealth` in CLI) to omit the plaintext `RPMV` magic bytes and JSON header so the entire file looks like uniform random data and can be renamed to any extension (`.bin`, `.dat`, etc.). Stealth containers always use a fixed OWASP Argon2id profile (`64 MiB / 3 iterations / 4 lanes`) regardless of Settings, report only file size and SHA-256 on passwordless integrity checks, and still support padding, Hidden Vault, and the 24-word recovery phrase for the outer vault.
- **Reed-Solomon Bit-Rot Protection (~7% parity):** Check **Reed-Solomon Bit-Rot Protection (~7% parity)** on the **Encrypt** tab (or pass `--reed-solomon` in CLI) to guard standard, padded, or Hidden Vault archives against silent media corruption up to `512` contiguous bytes per `16,320`-byte block. Reed-Solomon cannot be combined with Stealth Mode (unencrypted parity syndromes distinguish RS blocks from random noise), and in-place `rekey` is disabled on RS containers.
- **Important constraints:**
  - Hidden vaults require a fixed container size (`Auto` cannot be used).
  - **The 24-word recovery phrase unlocks only the outer (decoy) vault;** by design, no recovery phrase is generated for the hidden compartment.
  - To prevent distinguishing padded decoy containers from hidden-vault containers, **Re-Key (`rekey`) is disabled** on all fixed-size padded containers.
  - **Decrypt**, **Inspect**, selective extraction, and **Vault Diff** automatically choose the decoy or hidden compartment based on the credentials provided.

```sh
# Create a 50 MiB container holding an outer decoy vault and an inner hidden vault
./rpm-encrypter-cli encrypt ./DecoyDocs --container-mb 50 --hidden ./SecretDocs --hidden-keyfile ./hidden.key

# Non-interactive scripts: line 1 is outer password, line 2 is hidden password
printf "OuterPass!\nHiddenPass!\n" | ./rpm-encrypter-cli encrypt ./DecoyDocs --container-mb 10 --hidden ./SecretDocs --password-stdin
```

To decrypt or inspect the hidden compartment in `decrypt`, `inspect`, or `diff`, pass the hidden password (and `--keyfile ./hidden.key` if a hidden keyfile was bound).

## Decrypting a vault

Drag and drop `.vault` files onto the window. On the **Decrypt** tab, enter the password and select any bound keyfile (or enter the hidden password and hidden keyfile to unlock a hidden compartment). If you lost the outer password or keyfile, check **Use 24-word recovery phrase instead of password** and enter either all 24 words in order or `M` Shamir recovery shares (`RPM-S1-...`, one per line). Click **Decrypt Now**. If the output folder is empty, each vault is extracted into its own folder. To collect the files elsewhere, choose a folder.

## Inspecting a vault and selective extraction

Use the **Inspect** tab to verify integrity or restore specific files without writing the whole archive to disk:

- **Integrity Check (No Password) & Repair:** Click **Integrity Check (No Password)** to verify the vault header, chunk framing, exact EOF/container-size boundary, Reed-Solomon repairable bytes (if enabled), and full-file SHA-256 digest without needing credentials. For Reed-Solomon protected vaults with disk damage, click **Repair (Reed-Solomon)** (or run `rpm-encrypter-cli repair <vault> [-o <copy>]`) to atomically write corrected blocks without a password.
- **Inspect Metadata, Vault Explorer, RAM-Only Preview & Extract Selected:** Unlock the encrypted manifest with a password or recovery phrase to browse files in **Folder Tree** or **Flat List** view with tri-state folder checkboxes, category/size filters, and search. Click **Preview** beside any file (up to `16 MiB`) to view UTF-8 text (with line numbers and `Ctrl+F` search), images (`PNG/JPEG/WebP/GIF/BMP` with zoom and `90°` rotation), or a read-only Hex + ASCII view for binary files purely in RAM after full AEAD authentication completes with zero temporary files on disk (closing, `Esc`, switching tabs, or changing vaults scrubs the preview buffer), or check files/folders and click **Extract Selected**. *(Every chunk in that compartment is still authenticated before anything is returned or written to disk.)*
- **Split / Join Multi-Part Volumes:** Select a **Split Volume** size on the **Encrypt** tab (including `4000 MiB (FAT32 Safe)` or custom MiB, savable in profiles) or pass `--split-mb <MiB>` in CLI to write `.vault.001`, `.vault.002`, ... directly. Use **Inspect → Split / Join Vault Volumes** (or CLI `split` / `join`) to split an existing `.vault` or reassemble parts. Opening any `.vault.001` part in **Decrypt**, **Inspect**, **Vault Diff**, **Re-Key**, or **Repair** reads all parts virtually with zero temporary merged files on disk. Joining keeps an existing output file unless you confirm it in the save dialog (CLI: `--force`).
- **Recovering an Interrupted Split Vault:** If the computer stops while a split vault is being updated, repaired or re-keyed, its parts can end up incomplete. Scan the folder with **Cold-Storage Vault Health Auditor** and click **Recover parts** next to the interrupted entry (or run `rpm-encrypter-cli split-recover <any part>`). If the new version was not complete, this restores the previous vault, which opens with its previous password. If every new part was already in place, the new version stays and opens with the password of the interrupted command. The message tells you which one you have. In the second case the old parts stay beside it as `.rpm_bak_*` files. They still open with the previous password, and the next change to the vault deletes them.
- **Shamir Recovery Shares (Split / Combine):** Expand **Inspect → Shamir Recovery Shares** (or run `rpm-encrypter-cli recovery-shares split` / `combine`) to split any existing 24-word recovery phrase into `M-of-N` `RPM-S1-...` shares + offline printable SVG QR HTML cards, or recombine `M` shares back into the 24-word phrase.
- **Cold-Storage Vault Health Auditor:** Expand **Inspect → Cold-Storage Vault Health Auditor** (or run `rpm-encrypter-cli audit <dir>`) to recursively check `.vault` and multi-part `.vault.NNN` archives (plus optional **Include all files** / `--all-files` for renamed Stealth containers) for missing split parts, leftover split journals, leftover `.rpm_unpack_*` folders that may hold decrypted files, leftover `.rpm_tmp_*` files, structural corruption, and Reed-Solomon bit-rot — read-only by default, with an explicit **Auto-Repair Degraded RS** action (`--auto-repair`) that atomically repairs degraded RS vaults and re-verifies zero remaining damaged bytes. A leftover `.rpm_tmp_*` file is either an unfinished encrypted copy or its part list, which only takes up space, or a file that may hold unencrypted recovery words or a key. The audit names the kind and never deletes the file. If no operation is running, delete it yourself. Empty the Recycle Bin too if it may hold recovery words or a key.

## Comparing vaults & local folders (Vault Diff)

Under **Inspect → Vault Comparison (Vault Diff)**, pick **Vault A** and choose whether Target B is **Vault B** or a **Local Folder**, provide credentials (password + optional keyfile, 24-word recovery phrase, or `M` Shamir shares) for the vault side(s), optionally check **Ignore modification time (mtime)**, and click **Compare Vaults**. For a local folder, **Respect .rpmignore** (on by default) leaves out the files that encryption leaves out as well. Only headers are read (no payload decryption). Added and removed paths are reported directionally from A to B; you can also compare the outer and hidden compartments of the same `.vault` file by giving different credentials for A and B, or check what changed in a local folder since an earlier encrypted backup. “Unchanged” indicates matching metadata (path, size, and modification timestamp unless ignored) — it does not prove identical file bytes.

Terminal equivalent (supports `--json`, `--ignore-mtime`, `--no-rpmignore`, `--keyfile-a`, `--keyfile-b`, `--recovery-a`, `--recovery-b`; works in both `vault -> folder` and `folder -> vault` directions):

```sh
./rpm-encrypter-cli diff ./previous.vault ./current.vault
./rpm-encrypter-cli diff ./previous.vault ./local-folder --ignore-mtime
```

## Settings, Idle Auto-Lock, Batch Queue & Password Generator

- **Idle Auto-Lock & Clear Session (`Ctrl+L`):** Click **Clear Session (Ctrl+L)** at the bottom of the left sidebar (or press `Ctrl+L`) anytime to scrub all in-app passwords, recovery phrases, RAM previews, loaded manifests, diff results, logs, and pending queued credentials. **Settings → Auto-Clear Idle Session** triggers the same cleanup automatically after `1–30` minutes of inactivity (default `5 min`; active background transfers defer the timer). This cleanup **never touches or overwrites your OS clipboard**.
- **Batch Job Queue & Quick Actions:** Click **Add to Queue** on **Encrypt** / **Decrypt** (or **+ Queue** beside Repair / Integrity Check on **Inspect**) to run multiple operations sequentially with reorder/pause/cancel-pause support. After Encrypt, Decrypt, Repair, or Re-Key finishes, use **Show in Folder** or **Verify Now** in the bottom quick-action strip; if unfocused, the window can request taskbar attention (configurable in **Settings**).
- **Settings:** Configure Argon2id memory (`19–256 MiB`, OWASP minimum `19 MiB`), iterations (`2–10`), parallelism (`1–16`), **AEAD / Reed-Solomon Threads** (`Auto` / `1` / `2..=64` for the bounded-memory multi-core pipeline), default gzip compression, secure wipe passes, idle auto-clear duration, unfocused completion alerts, and persistent UI scale (`80–150%`). Click **Save Preferences** to persist settings across restarts.
- **Password Gen:** Independently toggle uppercase letters, lowercase letters, digits, and symbols, and optionally exclude visually ambiguous characters (`0`, `O`, `1`, `l`, `I`).

## Changing a password (Re-Key)

On the **Re-Key** tab, select a standard (non-padded) `.vault` file, enter the current password and any bound keyfile, enter and confirm the new password, choose whether to keep or change the keyfile binding, and click **Re-Key Vault**.

Re-keying only re-wraps the DEK under the new credentials (`O(1)` cryptographic cost) while rewriting the container cleanly on disk. The new password uses the Argon2id values from **Settings**. If the vault's own memory or iteration value is higher, the vault keeps its values and the log says so. *(Fixed-size padded containers and containers holding a hidden vault reject `rekey` by design.)*

> **Security note:** `rekey` does **not** rotate the underlying Data Encryption Key (DEK) or the 24-word recovery slot. If an attacker already holds both an older copy of the vault and the old password — or holds a leaked 24-word recovery phrase — they can still decrypt the rekeyed vault. After a credential compromise, **decrypt the vault and re-encrypt into a fresh vault** instead.

## Quick CLI usage

Examples below assume a terminal opened in the extracted release folder with `./Docs` and `./my.key` nearby. On Windows PowerShell, replace `./rpm-encrypter-cli` with `.\rpm-encrypter-cli.exe`. Save the 24-word recovery phrase printed by `encrypt`. With `--wipe` it is printed before any source file is deleted.

```sh
# Encrypt a folder with password + keyfile and write an offline printable HTML recovery sheet
./rpm-encrypter-cli encrypt ./Docs --keyfile ./my.key --recovery-sheet ./Docs-recovery.html --recovery-sheet-lang en

# Generate an offline printable HTML recovery sheet from an existing 24-word phrase
./rpm-encrypter-cli recovery-sheet -o ./Docs-recovery.html --vault-name Docs.vault --has-keyfile --lang en

# Encrypt and emit 2-of-3 Shamir printable SVG QR HTML share cards directly
./rpm-encrypter-cli encrypt ./Docs --recovery-shares 2/3 --recovery-shares-sheets-dir ./shares --recovery-sheet-lang en

# Split an existing 24-word phrase into 2-of-3 Shamir shares (and combine M shares back)
./rpm-encrypter-cli recovery-shares split --threshold 2 --shares 3 --sheet-dir ./shares --lang en
./rpm-encrypter-cli recovery-shares combine

# Audit a cold-storage folder of vaults (read-only by default; add --auto-repair for degraded RS vaults)
./rpm-encrypter-cli audit ./ColdStorage --threads 4
./rpm-encrypter-cli audit ./ColdStorage --auto-repair --json --threads 4

# Pad to a fixed 25 MiB container
./rpm-encrypter-cli encrypt ./Docs --container-mb 25

# Encrypt a folder with encrypted header (Stealth Mode) + 25 MiB padding
./rpm-encrypter-cli encrypt ./Docs --stealth --container-mb 25

# Encrypt a folder with Reed-Solomon bit-rot protection (~7% parity) using 4 pipeline threads
./rpm-encrypter-cli encrypt ./Docs --reed-solomon --threads 4

# Encrypt and split into FAT32-safe 4000 MiB volumes (.vault.001, .002, ...)
./rpm-encrypter-cli encrypt ./Docs --split-mb 4000

# Split an existing vault or join split parts back into a single .vault
./rpm-encrypter-cli split ./Docs.vault --part-mb 100
./rpm-encrypter-cli join ./Docs.vault.001 -o ./Docs.joined.vault   # add --force to replace an existing file

# Recover a split vault after an interrupted update, repair or rekey
./rpm-encrypter-cli split-recover ./Docs.vault.001

# Repair a damaged Reed-Solomon vault without a password (in place or to a copy)
./rpm-encrypter-cli repair ./Docs.vault --threads 4
./rpm-encrypter-cli repair ./Docs.vault -o ./Docs.repaired.vault

# Create an outer + hidden vault (uncompressed hidden compartment + hidden keyfile)
./rpm-encrypter-cli encrypt ./Decoy --container-mb 50 --hidden ./Secret --hidden-keyfile ./hidden.key --hidden-no-compress

# Decrypt the vault (supports --threads 0..=64; 0 = auto, 1 = single-threaded)
./rpm-encrypter-cli decrypt ./Docs.vault --keyfile ./my.key --threads 4

# Decrypt with the 24-word recovery phrase (outer compartment only)
./rpm-encrypter-cli decrypt ./Docs.vault --recovery

# Extract only specific file(s), folder(s), or glob patterns (--only is repeatable)
./rpm-encrypter-cli decrypt ./Docs.vault --only Docs/notes.txt --only "*.pdf"

# Stream one verified file directly to stdout in RAM (zero plaintext on disk, default 16 MiB cap)
./rpm-encrypter-cli cat ./Docs.vault Docs/notes.txt

# Encrypt excluding dev/OS junk and custom globs (respects .rpmignore unless --no-rpmignore)
./rpm-encrypter-cli encrypt ./Project --exclude-dev-junk --exclude "*.log"

# Update a non-padded vault in place with zero plaintext on disk (add, replace, remove globs)
./rpm-encrypter-cli update ./Docs.vault --add ./2026-receipt.pdf --remove "old/*.tmp" --threads 4

# Update with the recovery phrase and set a new password (a vault with a keyfile needs one of the last two options)
./rpm-encrypter-cli update ./Docs.vault --add ./2026-receipt.pdf --recovery --new-keyfile ./new.key   # or --clear-keyfile

# Calibrate Argon2id KDF parameters for this machine, generate a CSPRNG keyfile, or a Diceware passphrase
./rpm-encrypter-cli bench-kdf --target-ms 1000
./rpm-encrypter-cli keyfile -o ./my.key --bytes 4096
./rpm-encrypter-cli password --diceware --words 6

# Passwordless structural integrity + SHA-256 verification (supports --threads for RS vaults)
./rpm-encrypter-cli inspect ./Docs.vault --integrity-only --threads 4

# Rotate password keeping the same keyfile (non-padded vaults only)
./rpm-encrypter-cli rekey ./Docs.vault --keyfile ./my.key
```

For `encrypt`, `decrypt`, `inspect`, `repair`, and `diff`, `--threads <0..=64>` controls worker threads for the bounded-memory AEAD and Reed-Solomon pipeline (`0` = auto-detect logical CPUs, `1` = single-threaded). For `encrypt` and `decrypt`, `--progress` controls live throughput and ETA on `stderr`: `auto` (default, TTY only), `always`, or `never`.

```sh
./rpm-encrypter-cli decrypt ./Docs.vault --keyfile ./my.key --progress always
```

On Windows, `--exclude` accepts both `sub/file.txt` and `sub\file.txt`. In `.rpmignore` files only `/` separates folders and `\` escapes the next character. An exclusion that matches nothing produces a warning.

**Piped passwords:** `--password-stdin` reads one line per password. Windows PowerShell can put an invisible byte order mark in front of piped text. The program ignores it. Versions before 4.10.4 made it part of a new password. Such a vault still opens with the same script, and a note suggests setting the password again with `rekey`.

**Links and file names:** Links inside a folder are skipped with a warning. If you select nothing but links, encryption stops, so select the real folder. A name that your system cannot create, such as `nul` on Windows, is refused before encryption starts. A vault made on Linux can hold names that Windows cannot create, such as `a:b.txt`. Read such a file with `cat`, or extract the vault on Linux.

**Free space:** Before writing, the program warns if the target disk may be too small, and then continues. Changing a vault in place needs room for a complete new copy, because the old vault stays until the new one is finished. If the disk fills up, the command fails and the old vault and your files stay as they were.

**Stopping a command:** Press Ctrl+C once to stop. The command removes its temporary files and exits with `130`. Press it again to exit immediately, which can leave a `.rpm_unpack_*` folder with decrypted files. Unfinished decrypted files are overwritten before they are deleted. If you close the console window instead, they are only deleted, because Windows allows just a few seconds. If you stop `--wipe`, the file being overwritten is still deleted and the remaining source files stay intact. Exit codes: `0` success, `1` error (including a source that could not be wiped), `2` wrong credentials or arguments, `130` stopped with Ctrl+C.

## Generating WinGet manifests (Windows)

Place the Windows ZIP package and `SHA256SUMS.txt` into `dist/`, then run from the repository root in PowerShell to emit manifests under `dist/winget/RPM147.RPMEncrypter/4.10.4/`:

```powershell
.\packaging\winget\generate-manifests.ps1 -Version 4.10.4
winget validate --manifest .\dist\winget\RPM147.RPMEncrypter\4.10.4
```

See [WinGet packaging guide](../packaging/winget/README.md) for submission details.

## SSDs and secure wipe caveats

On SSDs and USB flash drives, **secure wipe** cannot guarantee physical erasure of prior blocks due to wear leveling, and backups or synced folders may retain unencrypted copies. Use full-disk encryption from the start for sensitive workloads. See [SECURITY.md](../SECURITY.md).
