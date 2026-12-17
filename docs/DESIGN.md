# pwv design

`pwv` is a local-only command-line password manager. This document records what it does, what it deliberately does not do, and exactly how a vault is stored.

## Goals

- Keep a list of site credentials in one encrypted file that only the master password can open.
- Detect any change to the file: a wrong password and a modified file are both refused.
- Use only vetted primitives (Argon2id, XChaCha20-Poly1305, the OS random number generator) through well-reviewed Rust crates.
- Keep secrets out of arguments, environment variables, logs, `Debug` output and error messages, and wipe them from memory where the language allows.
- Be small enough to read and explain end to end.

## Non-goals

- Sync, cloud storage or any network access (the only exception is the opt-in `audit` command planned for v1.x).
- Sharing vaults between users, or multiple master passwords.
- Browser integration or autofill.
- Protection against malware or an administrator on the same machine while the vault is unlocked.
- Hiding that a file is a `pwv` vault, or hiding its approximate size.

## Vault file format v1

All integers are little-endian.

| Offset | Size | Field | Value |
| --- | --- | --- | --- |
| 0 | 4 | `magic` | `b"PWVF"` |
| 4 | 1 | `format_version` | `1` |
| 5 | 1 | `kdf_id` | `1` = Argon2id v0x13 |
| 6 | 4 | `m_cost_kib` | u32 |
| 10 | 4 | `t_cost` | u32 |
| 14 | 4 | `p_cost` | u32 |
| 18 | 16 | `salt` | random |
| 34 | 1 | `cipher_id` | `1` = XChaCha20-Poly1305 |
| 35 | 24 | `nonce` | random, fresh on **every** save |
| 59 | n + 16 | `ciphertext ‖ tag` | AEAD output |

- `HEADER_LEN = 59`. The associated data (AAD) is bytes `[0..59)`, the entire header. Changing any header byte, including the KDF parameters, makes decryption fail, so an attacker cannot downgrade the parameters without detection.
- The key is Argon2id(master password, salt, parameters from the header), 32 bytes.
- The plaintext is the UTF-8 JSON of the vault:

  ```json
  {"schema_version":1,"entries":[{"id":"<uuid v4>","site":"","username":"","password":"","notes":"","created_at":"<RFC 3339>","updated_at":"<RFC 3339>"}]}
  ```

- Before encryption the JSON is padded with trailing spaces to a multiple of 1024 bytes (`PAD_BLOCK`). XChaCha20-Poly1305 is a stream cipher, so without padding the file size would track the JSON length exactly; with it, every vault this version saves is `59 + 1024·k + 16` bytes and the size reveals the amount stored only to within one block (a few typical entries). JSON allows trailing whitespace, so reading needs no unpadding step and vaults written by v0.5 and earlier, which are unpadded, still load (the `.bak` left by the first save after upgrading is one). The padding is inside the ciphertext, so the header and `format_version` are unchanged.
- The **salt** changes only on `init` and `change-master`. The **nonce** is generated with the OS random number generator on every save; 24 random bytes make a repeat negligible.
- Saving writes a temporary file in the same directory and renames it over the vault, so a crash never leaves a half-written vault. The previous version is kept as `<vault>.bak`.
- `change-master` re-encrypts under a new salt and the current default KDF parameters, so it also upgrades vaults made with older defaults. Its `.bak` is the previous file, still under the old password.
- Any change to this layout bumps `format_version` and needs a new ADR.

### Parsing order

1. Check the length is at least `HEADER_LEN + 16`, the magic, `format_version`, `kdf_id` and `cipher_id`. Fail with `Format` or `UnsupportedVersion`.
2. Check the KDF parameters against the floor and ceiling below **before** running Argon2. Fail with `ParamsOutOfRange`.
3. Derive the key, then decrypt with the header as AAD. Any failure is `Decrypt`.

## KDF parameters

| Profile | m_cost | t_cost | p_cost | Notes |
| --- | --- | --- | --- | --- |
| Default (production) | 262 144 KiB (256 MiB) | 3 | 4 | About 0.6 s unlock on an Apple M1; see the calibration below and ADR 0002 |
| Floor (reject below) | 19 456 KiB | 2 | 1 | OWASP minimum |
| Ceiling (reject above) | 4 194 304 KiB (4 GiB) | 10 | 16 | Stops a malicious header from exhausting memory or time |
| Test-only | 8 KiB-scale values | 1 | 1 | Only with the cargo feature `insecure-test-kdf`, never on by default |

The values used are always the values written to the header, so a vault created with one default still opens after the default changes.

### Calibration

The target is an unlock of 0.5–1 s. `cargo run --release --example kdf_bench` times `derive_key` for several profiles. Results on the owner's laptop (Apple M1, 8 GiB RAM, rustc 1.99.1, `argon2` 0.6.0), fastest and slowest of 3 runs:

| Profile | m_cost | t_cost | p_cost | Time |
| --- | --- | --- | --- | --- |
| Floor (OWASP) | 19 MiB | 2 | 1 | 24–25 ms |
| RFC 9106 second option | 64 MiB | 3 | 4 | 142–201 ms |
| RFC 9106 second option, one lane | 64 MiB | 3 | 1 | 133–136 ms |
| | 128 MiB | 3 | 4 | 283–315 ms |
| **Default** | 256 MiB | 3 | 4 | 582–633 ms |
| | 512 MiB | 2 | 4 | 808–1 065 ms |

- The `argon2` crate's `parallel` feature is off, so the four lanes run one after another and four lanes take about as long as one.
- RFC 9106's first option (2 GiB, t = 1) is below the floor's `t_cost` of 2 and is not offered.

[ADR 0002](decisions/0002-kdf-default-parameters.md) records why 256 MiB was chosen.

## Error policy

`pwv-core::Error` has these variants: `Format` (bad magic or length), `UnsupportedVersion`, `ParamsOutOfRange`, `Decrypt`, `Io` and `Serde`.

- `Decrypt` always reads **"wrong password or corrupted vault"**. The two cases are never distinguished, so the tool gives no oracle about which one happened.
- No error message, `Debug` output or panic includes secret material: passwords, keys or plaintext.
- CLI exit codes: `0` success, `1` general or user error, `2` usage error, `3` authentication or integrity failure.
  Every `pwv-core` error except `Io` exits with `3`: a vault that cannot be parsed, has out-of-range parameters or fails authentication is treated as an integrity failure. A missing or unreadable file exits with `1`.
- Generator option errors (`pwv-core::generator::GenError`) are a separate type, not `pwv-core::Error`, so a bad `pwv gen` option exits with `1`, not `3`.

## Password generator

`pwv-core::generator` draws from the OS random number generator (`rand::rngs::SysRng`).

- **Passwords:** each character is picked with `rand`'s `IndexedRandom::choose`, a uniform index with no modulo bias, from the union of the enabled classes: `a-z`, `A-Z`, `0-9` and the 32 ASCII punctuation characters (94 in total). `--no-ambiguous` removes `0 O 1 l I`. Length defaults to 20, from 8 to 256.
- **Every enabled class appears.** The whole password is redrawn until it does (rejection sampling), so every position stays uniform. Patching a missing class into a random position would not.
- **Entropy** is reported exactly: `log2` of the number of passwords that contain every class, by inclusion–exclusion. That is slightly below `length · log2(alphabet)`.
- **Passphrases:** 4 to 64 words from the EFF large wordlist (7776 words, about 12.9 bits each), joined with `-`. Four list words contain a hyphen (`drop-down`, `felt-tip`, `t-shirt`, `yo-yo`), which costs a negligible amount of entropy.
- A chi-squared test over 1 024 000 characters (seeded, so deterministic) checks the selection is uniform at p > 0.001.

## Clipboard

- `pwv get` copies the password and counts down on stderr (30 s, `--timeout`). `--show` also prints it; `--show --no-clipboard` only prints. The clipboard is opened before the master password is asked for, so a machine without one fails before any KDF work.
- **Clear only if unchanged.** At copy time `pwv` keeps the SHA-256 fingerprint (`pwv_core::crypto::fingerprint`) and wipes the vault. At the end it reads the clipboard and clears it only if the fingerprint still matches, so anything the user copied since is left alone. If the clipboard can't be read (empty, or holding an image), it is left alone too.
- **Ctrl-C** (and SIGTERM or SIGHUP) clears at once. The handler only sets a flag, and the countdown checks it every 100 ms. The handler is installed after the prompts, so Ctrl-C at a prompt still just quits. `kill -9`, a crash or a power cut leave the password on the clipboard.
- **History.** The copy carries each platform's "don't record this" hint: the nspasteboard.org concealed type on macOS, exclude-from-monitoring (history and cloud clipboard) on Windows, and KDE's `x-kde-passwordManagerHint` on Linux. These are conventions that a history tool may ignore. Wayland-only sessions without XWayland are not supported.
- Tests use an in-memory `Clipboard` and an injected sleep; no test touches the real clipboard.

## Runtime hardening

- **Core dumps** are disabled at startup on Unix by setting `RLIMIT_CORE` to 0, soft and hard, so the kernel does not write the decrypted vault into a core file if `pwv` crashes. Release builds abort on panic, which would otherwise produce one wherever core dumps are enabled. Failure to set the limit is a warning, not an error.
  - On Linux, when `core_pattern` pipes dumps to a crash handler, the kernel hands the dump over whatever the limit. `systemd-coredump` reads the limit and discards it; other handlers may keep it.
  - On Windows, Windows Error Reporting may save a minidump of a crashed `pwv`, which holds the thread stacks and can include the vault key, and may send it to Microsoft depending on the diagnostic-data settings. `pwv` does not opt out: the Windows API calls that would (such as `WerAddExcludedApplication`) need `unsafe` code.
- **File permissions.** The vault and `<vault>.bak` are written with mode 0600 on Unix. If the vault has any group or other permission bits when it is opened, `pwv` warns on stderr before asking for the password; the next save writes it back as 0600. On Windows, `pwv` neither sets nor checks ACLs: the default location under the user profile inherits ACLs that exclude other ordinary users, but a vault placed in a shared folder gets that folder's permissions.
- **Not done:**
  - Locking memory pages (`mlock`) so secrets never reach swap. It needs `unsafe` code.
  - Linux's `PR_SET_DUMPABLE`, which would also keep piped crash handlers and same-user debuggers away. `rustix` could set it without `unsafe`, and is already in the dependency tree through `tempfile`, but it would become a direct dependency for a defence that root, or malware running as the user, can still get around. Left for the owner to decide.
