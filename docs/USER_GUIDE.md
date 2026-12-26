# RPM Encrypter User Guide

> **English** (default) · [Türkçe](USER_GUIDE.tr.md)

RPM Encrypter encrypts files and folders on your computer and puts them into a vault, a file with the ending `.vault`. This guide covers Vault Format v5.

## Opening the app

**Windows:** Extract the downloaded ZIP archive into a folder and double-click `rpm-encrypter.exe`. If the window cannot open, a message box gives the reason. Updating the graphics driver usually helps. `rpm-encrypter-cli.exe` also works without a window.

**Linux:** Extract the `.tar.gz` archive, open a terminal in that folder and run `./rpm-encrypter`. If it reports that `libxkbcommon-x11.so` could not be loaded, install `libxkbcommon-x11-0` (Debian, Ubuntu) or `libxkbcommon-x11` (Fedora, Arch).

The app opens in Turkish. Switch the language with the **EN / TR** button at the bottom left.

## The window

The bar on the left has three sections:

- **Encrypt** makes a new vault.
- **Vault** works with an existing one. The switch at the top has **Decrypt**, **Inspect** and **Change key**.
- **Tools** generates passwords and keyfiles, makes recovery shares, compares vaults, checks folders and splits vaults.

Below them are the buttons for **Activity**, **Clear session**, the language and **Settings**. You can drop files onto the window. While you drag them, the window says what will happen. The **?** next to an option explains it.

| Shortcut | What it does |
|---|---|
| `Ctrl+1` … `Ctrl+6` | Encrypt, Decrypt, Inspect, Change key, Tools, Settings |
| `Ctrl+L` | Clears the session |
| `Esc` | Closes the open dialog. If none is open, it stops the running job |

## Encrypting files

1. Drop files or folders onto the **Encrypt** page.
2. Enter a long password that you use nowhere else, and repeat it.
3. Click **Encrypt**.
4. The app shows the **24-word recovery phrase**. Write the words down in order, or save them with **Printable card...** and print the card. Confirm that you saved them and click **Start encrypting**.
5. When the vault is ready, click **Verify**. Before you delete the originals, decrypt the vault into another folder and check that you can open your files.

Anyone who knows these 24 words can open the vault without the password and without the keyfile. Keep the paper in a safe place away from the vault. If you saved the card as HTML, delete the file after printing.

You can also share the words between people instead of writing them on one sheet: open **Split into shares (Shamir)** in the same dialog. For example, any 2 of 3 shares open the vault, and a single share reveals nothing.

### Options

They are under **Options** at the bottom of the form. While the section is closed, the options that are on are listed next to its title.

| Option | What it does | Good to know |
|---|---|---|
| Save to | Folder for the vault | If empty, the vault is saved next to the first file. |
| Keyfile | A second key next to the password | Opening the vault with the password needs this file too. Keep a backup outside the vault. |
| Compress | Makes the vault smaller | |
| Reed-Solomon protection | Repairs data that decays on the disk (up to 512 contiguous bytes in every block of 16,320 bytes) | The vault grows by ~7%. Not available with Stealth mode. |
| Stealth mode | Encrypts the header of the vault too. The file looks like random bytes and can have any name. | Argon2id is fixed at 64 MiB, 3 iterations and 4 lanes. |
| Fixed vault size | Fills the vault with random data up to the chosen size, so nobody can tell how much is inside | 1–65536 MiB. The contents must fit. |
| Split into parts | Writes the vault as `.vault.001`, `.vault.002` … | Choose 4000 MiB for FAT32 drives. |
| Exclude | Skips files that match patterns such as `*.log` or `cache/` | The rules in `.rpmignore` files apply as well. |
| Hidden vault | Keeps a second vault inside the same file | Needs a fixed vault size. See the next section. |
| Wipe originals after encrypting | Overwrites and deletes the original files | Physical erasure is not guaranteed on SSDs. |

The key of a vault with Reed-Solomon or Stealth mode can only be changed later by encrypting its contents again, see [Changing the password](#changing-the-password). The key of a vault with a fixed size cannot be changed.

**Large vaults:** A vault can hold up to 16 TiB in at most 500,000 files. Versions before 4.12.0 cannot open a vault with more than 64 GiB of contents, and the program says so when you create one.

**Profiles:** The **Profile** menu at the top right of the page sets several options at once. *Daily backup*, *Long-term archive* and *Maximum privacy* are built in, and you can save your own options under a name. Passwords and recovery phrases are never part of a profile.

## Hidden vault

A hidden vault is a second vault inside the same `.vault` file. The normal password opens only the visible files, the hidden password opens only the hidden files. Nobody can tell from the file whether it contains a hidden vault.

1. Turn on **Hidden vault** under **Options** and choose a fixed vault size. Both parts together must fit into it.
2. Add the hidden files and enter a hidden password that **differs** from the normal one. You can also choose a separate keyfile.

The 24 words open only the visible vault. The hidden vault has no recovery phrase, so its files are lost if you forget the hidden password. **Decrypt**, **Inspect** and **Compare vaults** pick the right part from the password you enter.

```sh
# A vault with a fixed size of 50 MiB, with a visible and a hidden part
./rpm-encrypter-cli encrypt ./Docs --container-mb 50 --hidden ./SecretDocs --hidden-keyfile ./hidden.key

# In scripts: line 1 is the normal password, line 2 is the hidden password
printf "NormalPass!\nHiddenPass!\n" | ./rpm-encrypter-cli encrypt ./Docs --container-mb 10 --hidden ./SecretDocs --password-stdin
```

## Decrypting a vault

Drop the vault onto **Vault → Decrypt**, enter the password and click **Decrypt**. If the vault was encrypted with a keyfile, choose that file too. The files go into the folder of the vault. Open **Options** to choose another place or to extract only some of the files.

- **If you forgot the password,** click **Use the 24 words** and enter the words in order. If you use shares, enter one share (`RPM-S1-...`) per line.
- **For a split vault,** choose the file `.vault.001`. All parts must be in the same folder.
- **Several vaults** can be opened together. The same password is used for all of them.

The extracted files are not encrypted.

## Looking into a vault

**Vault → Inspect** shows what is inside without extracting everything.

- **Show contents:** Enter the password and click it. Browse the files as a tree or a list, and filter them by name, type and size.
- **Preview:** The button next to a file shows text, images and binary files up to 16 MiB. The file is opened in memory only and is not written to the disk.
- **Extract selected:** Extracts the files and folders that you checked.
- **Check structure:** Needs no password. It checks the structure of the vault, damage that can be repaired, and the SHA-256. It does not authenticate the contents.
- **More actions (⋯):** Repairs a vault with Reed-Solomon protection without the password, and puts a check or a repair into the queue.

## Adding, deleting or syncing files in a vault

Open **Add, delete or sync files** on **Vault → Inspect**. Choose the files to add, write the ones to delete one per line, and click **Update vault**. **Delete from vault...** copies the files that you checked in the list into this section.

No file is written to the disk unencrypted. Every update gives the vault a new key and 24 new words. Turn on **Keep the old 24 words** if the old ones should stay valid. Vaults with a fixed size and hidden vaults cannot be updated. A Stealth vault needs a new file.

### Syncing with a folder

**Sync with a folder** makes a folder in the vault the same as a folder on your computer. This is handy for a backup that you renew regularly. Choose the folder and click **Show changes**. You see which files will be added, replaced and deleted. The vault changes only after you confirm.

- The folder in the vault with the same name is used. If it has another name, write it into **Folder in the vault**. A single dot (`.`) stands for the whole vault.
- Size and date tell whether a file changed. Only new and changed files are read from the folder.
- Excluded files, links and everything outside that folder stay in the vault. An empty or missing folder is refused, so a drive that is not connected cannot empty your backup.
- The whole vault is written again, so a large vault takes a while even for a small change.

## Changing the password

Choose the vault on **Vault → Change key**, enter the current and the new password, and click **Change key**. You can keep, replace or remove the keyfile.

Without further options this works only for standard vaults. The contents are not encrypted again, but the file is copied, so the disk needs about as much free space as the vault. The new password uses the Argon2id values from **Settings**. If the vault has higher values, it keeps them.

> **Security note:** The key that encrypts the contents (DEK) and the 24 words stay the same. Someone who has an old copy of the vault and the old password, or the 24 words, can still open it.

**If the password or the 24 words leaked**, turn on **Encrypt the contents again too**. All files are encrypted again with a new key, the vault gets 24 new words, and nothing is written to the disk unencrypted. Copies of the vault that you made earlier still open with the old password, so delete them. This also works for vaults with Reed-Solomon, and for Stealth vaults if you choose a new file. A vault with a fixed size or a hidden vault has to be decrypted and encrypted again.

## Tools

**Password generator:** Makes a random password or one that consists of words. If you type your own password into the field, you see how strong it is. A copied password is removed from the clipboard after 30 seconds. **Use in Encrypt** hands it over directly.

**Keyfile generator:** Saves a random keyfile. It never overwrites an existing file.

**Recovery shares (Shamir):** Splits your 24 words into shares, saves a printable card with a QR code for each one, or combines shares into the 24 words again. Every run makes a new set. Shares of different sets do not work together.

**Compare vaults:** Shows the differences between two vaults, or between a vault and a folder. Click **Compare with a folder** to choose a folder. Added and removed files are listed from A to B. Only names, sizes and dates are compared, so “unchanged” does not prove that the contents are the same. You can also compare the visible and the hidden part of one vault.

```sh
./rpm-encrypter-cli diff ./previous.vault ./current.vault
./rpm-encrypter-cli diff ./previous.vault ./local-folder --ignore-mtime
```

The command also accepts `--json`, `--no-rpmignore`, `--keyfile-a`, `--keyfile-b`, `--recovery-a` and `--recovery-b`. The vault and the folder can be given in either order.

**Folder check:** Looks at all vaults in a folder without a password. It lists missing parts, damage, interrupted jobs and leftover temporary files. **Check** changes nothing. **Check and repair** only repairs vaults that Reed-Solomon can restore. Turn on **Check all files** for Stealth vaults with other names. Entries named `.rpm_tmp_*` and `.rpm_unpack_*` may contain unencrypted data. The check names their kind but never deletes them. If no job is running, delete them yourself and empty the Recycle Bin.

**Split or join a vault:** Cuts an existing vault into parts or joins the parts into one file. You do not need to join a split vault to open it.

**Save report** stores the result of a comparison or a check as HTML, CSV or JSON. The report contains the file paths in plain text.

### Recovering an interrupted split vault

If the computer stops while a split vault is being updated, repaired or getting a new key, its parts can end up incomplete. Check the folder with **Folder check** and click **Recover parts** next to the interrupted entry (on the command line: `rpm-encrypter-cli split-recover <any part>`).

- If the new version was not complete, the previous vault comes back and opens with its previous password.
- If every new part was already in place, the new version stays and opens with the password of the interrupted job. The old parts stay beside it as `.rpm_bak_*` files. They still open with the previous password, and the next change to the vault deletes them.

The message tells you which version you have.

## Queue and clearing the session

While a job is running, **Add to queue** puts more jobs in line. **Activity** shows the waiting jobs and the latest messages. You can change the order of the jobs there and pause the queue.

**Clear session** (`Ctrl+L`) removes the passwords, the 24 words, the preview, the file lists, the results and the waiting jobs from the app. The app also does this by itself when it is idle (after 5 minutes by default), but never while a job is running. The clipboard is not touched.

## Settings

Changes are saved at once. There is no save button.

- **General:** Theme, language, size of text and buttons (80–150%), the time after which an idle session is cleared, and a signal in the taskbar when a job is done.
- **Encryption:** Whether new vaults are compressed, how often deleted originals are overwritten, and the processor use.
- **Password protection (Argon2id):** Memory (19–256 MiB), iterations (2–10) and lanes (1–16). Higher values make guessing the password harder, and opening the vault slower. **Measure** finds the values that open a vault in the time you choose. They are used only after you click **Apply**, and they do not affect existing vaults.
- **Windows right-click menu:** Adds **Encrypt with RPM Encrypter** to the menu of files and folders, and opens `.vault` files with a double-click. It needs no administrator, and the same row removes it.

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

# Make the folder in the vault the same as a local folder: look first, then apply (--yes skips the question)
./rpm-encrypter-cli update ./Docs.vault --sync ./Docs --dry-run
./rpm-encrypter-cli update ./Docs.vault --sync ./Docs
./rpm-encrypter-cli update ./Docs.vault --sync ./Docs-2026 --vault-folder Docs --exclude "*.tmp"

# Update with the recovery phrase and set a new password (a vault with a keyfile needs one of the last two options)
./rpm-encrypter-cli update ./Docs.vault --add ./2026-receipt.pdf --recovery --new-keyfile ./new.key   # or --clear-keyfile

# Calibrate Argon2id KDF parameters for this machine, generate a CSPRNG keyfile, or a Diceware passphrase
./rpm-encrypter-cli bench-kdf --target-ms 1000
./rpm-encrypter-cli keyfile -o ./my.key --bytes 4096
./rpm-encrypter-cli password --diceware --words 6

# Passwordless structural integrity + SHA-256 verification (supports --threads for RS vaults)
./rpm-encrypter-cli inspect ./Docs.vault --integrity-only --threads 4

# Rotate password keeping the same keyfile (standard vaults only)
./rpm-encrypter-cli rekey ./Docs.vault --keyfile ./my.key

# After a leak: encrypt the contents again with a new key and 24 new words (a Stealth vault needs -o)
./rpm-encrypter-cli rekey ./Docs.vault --full --recovery-sheet ./new-words.html
```

For `encrypt`, `decrypt`, `inspect`, `repair`, and `diff`, `--threads <0..=64>` controls worker threads for the bounded-memory AEAD and Reed-Solomon pipeline (`0` = auto-detect logical CPUs, `1` = single-threaded). For `encrypt` and `decrypt`, `--progress` controls live throughput and ETA on `stderr`: `auto` (default, TTY only), `always`, or `never`.

```sh
./rpm-encrypter-cli decrypt ./Docs.vault --keyfile ./my.key --progress always
```

On Windows, `--exclude` accepts both `sub/file.txt` and `sub\file.txt`. In `.rpmignore` files only `/` separates folders and `\` escapes the next character. An exclusion that matches nothing produces a warning.

**Piped passwords:** `--password-stdin` reads one line per password. Windows PowerShell can put an invisible byte order mark in front of piped text. The program ignores it. Versions before 4.10.4 made it part of a new password. Such a vault still opens with the same script, and a note suggests setting the password again with `rekey`.

**Scripts with `--sync`:** With `--password-stdin` the program cannot ask, so add `--yes` or `--dry-run`. If nothing changed, the vault is not written and keeps its 24 words. Changes of empty folders alone do not count.

**Links and file names:** Links inside a folder are skipped with a warning. If you select nothing but links, encryption stops, so select the real folder. A name that your system cannot create, such as `nul` on Windows, is refused before encryption starts. A vault made on Linux can hold names that Windows cannot create, such as `a:b.txt`. Read such a file with `cat`, or extract the vault on Linux.

**Free space:** Before writing, the program warns if the target disk may be too small, and then continues. Changing a vault in place needs room for a complete new copy, because the old vault stays until the new one is finished. If the disk fills up, the command fails and the old vault and your files stay as they were.

**Stopping a command:** Press Ctrl+C once to stop. The command removes its temporary files and exits with `130`. Press it again to exit immediately, which can leave a `.rpm_unpack_*` folder with decrypted files. Unfinished decrypted files are overwritten before they are deleted. If you close the console window instead, they are only deleted, because Windows allows just a few seconds. If you stop `--wipe`, the file being overwritten is still deleted and the remaining source files stay intact. Exit codes: `0` success, `1` error (including a source that could not be wiped), `2` wrong credentials or arguments, `130` stopped with Ctrl+C.

## Generating WinGet manifests (Windows)

Place the Windows ZIP package and `SHA256SUMS.txt` into `dist/`, then run from the repository root in PowerShell to emit manifests under `dist/winget/RPM147.RPMEncrypter/4.12.0/`:

```powershell
.\packaging\winget\generate-manifests.ps1 -Version 4.12.0
winget validate --manifest .\dist\winget\RPM147.RPMEncrypter\4.12.0
```

See [WinGet packaging guide](../packaging/winget/README.md) for submission details.

## SSDs and secure wipe caveats

On SSDs and USB flash drives, **secure wipe** cannot guarantee physical erasure of prior blocks due to wear leveling, and backups or synced folders may retain unencrypted copies. Use full-disk encryption from the start for sensitive workloads. See [SECURITY.md](../SECURITY.md).
