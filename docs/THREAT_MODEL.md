# pwv threat model

What `pwv` protects, from whom, and what it does not try to stop. Each mitigation names the test that checks it; the tests run in CI on Linux, macOS and Windows. [DESIGN.md](DESIGN.md) has the file format and the reasoning behind each choice.

## Assets

- Entry passwords and notes.
- Site names and usernames. They are encrypted in the file, but `pwv list` prints them.
- The master password.
- The derived 256-bit vault key.
- Metadata: that a vault exists, roughly how much it holds, and when it last changed.

## Adversaries and mitigations

| Adversary | Can do | Mitigation | Status | Tested by |
| --- | --- | --- | --- | --- |
| File thief | Copy the vault, its `.bak` or a backup, and guess master passwords offline | Argon2id with 256 MiB, 3 passes and 4 lanes, and a random 16-byte salt per vault. The master password needs at least 12 characters and a zxcvbn score of 3 or more. | In scope | [`argon2id_rfc9106_known_answer`][kdf], [`production_default_meets_production_floor`][kdf], [`weak_passwords_are_rejected_without_echoing_them`][init], [`init_rejects_mismatched_or_weak_passwords_without_echoing_them`][cli] |
| File tamperer | Change, cut or extend any part of the file | XChaCha20-Poly1305 authenticates the ciphertext and the whole 59-byte header as associated data. Any change fails with exit code 3 and the same message a wrong password gets, and the parser never panics on malformed input. | In scope | [`flipping_any_byte_is_rejected`][tamper], [`truncated_empty_and_extended_files_are_rejected`][tamper], [`changing_any_header_byte_fails`][crypto], [`tampered_truncated_or_foreign_files_exit_3`][cli], [`arbitrary_bytes_never_panic`][header], plus the [header fuzzer][fuzz] |
| Header downgrade | Lower the KDF parameters to speed up guessing, or raise them to exhaust memory or time | The parameters are inside the associated data, and are checked against a floor and a ceiling before Argon2 runs | In scope | [`memory_cost_downgrade_is_rejected`][tamper], [`out_of_range_params_are_rejected`][header], [`params_outside_floor_and_ceiling_are_rejected`][kdf] |
| Rollback | Replace the vault with an older valid copy, such as its own `.bak` | None: an older copy is a genuine vault, and spotting it needs state kept outside the file | Known limitation | |
| Shoulder-surfer | Watch the screen or read terminal output | Hidden password prompts. `get` copies to the clipboard; `--show` is opt-in and refuses to print when stdout is not a terminal unless `--force` is given. `list` shows site and username only. | In scope | [`full_lifecycle_never_prints_a_secret_unasked`][cli], [`added_entries_are_listed_without_secrets`][cli], [`get_edit_and_delete_choose_among_matching_entries`][cli] (the `--show` refusal) |
| Clipboard reader | Read the clipboard, or clipboard history, after `get` | The clipboard is cleared after 30 s, or at once on Ctrl-C, but only if it still holds the copied password (compared by SHA-256). Each copy carries the platform's exclude-from-history hint. | Partly mitigated | [`clears_after_the_timeout_when_unchanged`][clip], [`leaves_a_changed_clipboard_alone`][clip], [`ctrl_c_clears_without_waiting_out_the_timeout`][clip] |
| Other local user | Read the vault on a shared machine | The vault and `.bak` are written with mode 0600 on Unix, and `pwv` warns before unlocking if the mode was widened | In scope on Unix | [`vault_and_bak_are_owner_only`][storage], [`warns_when_other_users_can_read_the_vault`][cli] |
| Metadata observer | See the file's size and modification time | The plaintext is padded to a multiple of 1 KiB, so the size shows the amount stored only to within a block. The modification time is visible. | Partly mitigated | [`small_vaults_have_the_same_file_size`][roundtrip] |
| Crash-dump reader | Read a core file or crash report written while the vault was unlocked | Core dumps are disabled at startup on Unix | Partly mitigated | [`core_dumps_are_disabled`][main] |
| Local malware or keylogger | Run as the user while the vault is unlocked | None | Out of scope | |
| Root or OS compromise | Read memory, swap or the terminal | None | Out of scope | |

## In scope

- **Confidentiality and integrity of the vault at rest.** Every save uses a fresh random nonce and keeps the salt ([`two_saves_produce_different_nonces_and_ciphertexts`][roundtrip]); the cipher matches the draft-irtf-cfrg-xchacha test vector ([`xchacha20_poly1305_known_answer`][crypto]).
- **No oracle.** A wrong password and a corrupted file get the same message, "wrong password or corrupted vault", and leave the file untouched ([`wrong_key_fails_with_generic_message`][crypto], [`wrong_password_fails_and_leaves_files_unchanged`][tamper], [`wrong_password_exits_3_and_changes_nothing`][cli]).
- **No half-written vaults.** A save goes to a temporary file that is renamed over the vault, so a crash or a full disk leaves the old vault intact ([`failure_before_rename_leaves_original_intact`][storage]).
- **Changing the master password re-keys the vault** under a new salt, and the old password stops opening it ([`change_password_rekeys_with_a_new_salt`][storage], [`change_master_switches_the_password`][cli]).
- **No secrets in arguments, environment variables, logs, `Debug` output or errors.** Secrets are only ever read from prompts or stdin; `PWV_VAULT` holds a path. Entries print `<redacted>` in `Debug` output, and parse errors do not echo their input ([`debug_output_never_contains_password_text`][model], [`malformed_json_error_does_not_echo_input`][model]).
- **Generated passwords are uniform.** They come from the OS random number generator, with no modulo bias ([`characters_are_uniformly_distributed`][gen]).
- **Wiping secrets from memory where Rust allows**, with `zeroize` and `secrecy`.

## Out of scope

- A compromised machine, user account or terminal, including malware running as the user while the vault is unlocked.
- Side channels such as timing or power analysis of the underlying crates.
- Weak master passwords that still pass the strength check.
- Backups or copies of the vault the user makes, and where they keep them.
- Sync between machines, and sharing a vault with other people.

## Assumptions

- The operating system's random number generator is sound.
- The RustCrypto `argon2` and `chacha20poly1305` crates are implemented correctly.
- The user picks a strong master password and keeps it secret.
- The machine is not compromised while the vault is unlocked.
- `--password-stdin` is used only for automation and tests, from a source no one else can read.

## Known limitations

- **Rollback.** Swapping the vault for an older valid copy, including `<vault>.bak`, cannot be detected.
- **Clipboard.** Any program can read the clipboard during the countdown. Clipboard history and clipboard managers may keep copies: the exclude-from-history hints are conventions, not enforced. Killing `pwv` with `SIGKILL`, a crash or a power cut during the countdown leaves the password on the clipboard.
- **Memory.** Copies of secrets made by `serde_json`, the terminal, the clipboard or the OS cannot all be wiped. Secrets can reach swap or a hibernation file; `pwv` does not lock memory pages.
- **Terminal.** Output printed by `get --show` or `pwv gen` stays in the terminal's scrollback.
- **Metadata.** The modification time is visible, and the file size reveals how much is stored to within 1 KiB.
- **Crash dumps.** On Linux, a crash handler that `core_pattern` pipes dumps to receives the dump despite the zero core-size limit. `systemd-coredump` honours the limit; other handlers may not. On Windows, `pwv` does not opt out of Windows Error Reporting, which may save a crash dump holding the vault key and send it to Microsoft.
- **Windows permissions.** `pwv` does not set or check ACLs. A vault in the user profile inherits ACLs that exclude other ordinary users; one placed in a shared folder gets that folder's permissions.
- **Old copies after `change-master`.** Changing the master password does not re-encrypt older copies. `<vault>.bak` still opens with the old password until the next save, and so do any copies the user made. `pwv change-master` says so; delete them if the old password may have leaked.

[kdf]: ../crates/pwv-core/src/kdf.rs
[header]: ../crates/pwv-core/src/header.rs
[crypto]: ../crates/pwv-core/src/crypto.rs
[model]: ../crates/pwv-core/src/model.rs
[storage]: ../crates/pwv-core/src/storage.rs
[gen]: ../crates/pwv-core/src/generator.rs
[tamper]: ../crates/pwv-core/tests/tamper.rs
[roundtrip]: ../crates/pwv-core/tests/roundtrip.rs
[cli]: ../crates/pwv-cli/tests/cli.rs
[init]: ../crates/pwv-cli/src/commands/init.rs
[clip]: ../crates/pwv-cli/src/clipboard.rs
[main]: ../crates/pwv-cli/src/main.rs
[fuzz]: ../fuzz/fuzz_targets/parse_header.rs
