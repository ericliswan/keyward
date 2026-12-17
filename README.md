# keyward

A local command-line password manager in Rust. One file, encrypted with Argon2id and XChaCha20-Poly1305, that refuses to open if any byte of it has been changed. The command is `pwv`.

[![CI](https://github.com/ericliswan/keyward/actions/workflows/ci.yml/badge.svg)](https://github.com/ericliswan/keyward/actions/workflows/ci.yml)
[![Coverage](https://github.com/ericliswan/keyward/actions/workflows/coverage.yml/badge.svg)](https://github.com/ericliswan/keyward/actions/workflows/coverage.yml)
[![Licence: MIT OR Apache-2.0](https://img.shields.io/badge/licence-MIT%20OR%20Apache--2.0-blue.svg)](#licence)

![pwv demo: create a vault, add a generated password, list it, copy it, then corrupt one byte and watch it refuse to open](docs/demo.gif)

> ⚠️ **Educational project, not independently audited.** It is built to show how a small password manager can be designed, tested and documented. Do not rely on it to protect real secrets without your own review.

## Features

- **One encrypted file.** The master password is stretched with Argon2id (256 MiB, 3 passes, random salt) into a 256-bit key; the whole vault is encrypted with XChaCha20-Poly1305 and a fresh random nonce on every save.
- **Tamper-evident.** The plaintext header, including the KDF parameters, is authenticated as associated data. A changed byte anywhere fails with the same message as a wrong password.
- **Clipboard by default.** `pwv get` copies the password and clears the clipboard after 30 seconds, or at once on Ctrl-C, but only if it still holds that password. Each copy asks clipboard history to skip it.
- **No secrets on the command line.** Passwords and notes are only ever read from hidden prompts, never from arguments or environment variables, and `list` shows site and username only.
- **Generator.** Random passwords from chosen character classes with no modulo bias, or passphrases from the EFF wordlist, with an entropy estimate.
- **Safe saves.** Every save goes to a temporary file that replaces the vault in one rename, and keeps the previous version as `<vault>.bak`, readable only by you on Unix.
- **Local only.** No network access, telemetry or sync.

## Install

With Rust 1.99 or later ([rustup](https://rustup.rs)):

```sh
cargo install --locked --git https://github.com/ericliswan/keyward pwv-cli
```

or, from a clone, `cargo install --locked --path crates/pwv-cli`. Either installs the `pwv` binary into `~/.cargo/bin`.

From v1.0, each [GitHub release](https://github.com/ericliswan/keyward/releases) has prebuilt binaries for Linux (x86_64, aarch64), macOS (x86_64, Apple silicon) and Windows (x86_64), with SHA-256 checksums.

## Quick start

```console
$ pwv init
New master password:
Repeat master password:
Created vault at /Users/you/Library/Application Support/pwv/vault.pwv

$ pwv add github.com --generate
Master password:
Username: alice@example.com
Notes (hidden, optional):
Added github.com with a generated password (131 bits)

$ pwv list
Master password:
SITE        USERNAME
github.com  alice@example.com

$ pwv get github.com
Master password:
Copied the password for github.com to the clipboard.
Clipboard clears in  30 s (Ctrl-C clears now)
```

The master password needs at least 12 characters and a [zxcvbn](https://github.com/shssoichiro/zxcvbn-rs) score of 3 or more. There is no way to recover a vault whose master password is lost.

## Command reference

| Command | What it does |
| --- | --- |
| `pwv init [--force]` | Create an empty vault. Refuses to overwrite one unless `--force` is given, which keeps the old file as `.bak`. |
| `pwv add <SITE> [--generate]` | Add an entry. Prompts for username, password and notes. `--generate` creates the password instead and takes the `gen` options below. |
| `pwv get <SITE>` | Copy the password to the clipboard and clear it after `--timeout <SECONDS>` (default 30). `--show` also prints it, and refuses when stdout is not a terminal unless `--force` is given. `--show --no-clipboard` only prints. |
| `pwv list [--search <TEXT>]` | List sites and usernames, sorted. `--search` matches either, ignoring case. |
| `pwv edit <SITE> --username \| --password \| --notes` | Prompt for a new value of one field. |
| `pwv delete <SITE> [--yes]` | Remove an entry after asking to confirm. `--yes` skips the question. |
| `pwv change-master` | Ask for the current and a new master password, and re-encrypt the vault under a new salt. |
| `pwv gen` | Print a generated password on stdout and its estimated entropy on stderr. |

When several entries share a site name, `get`, `edit` and `delete` list them by number and ask which one.

`gen` and `add --generate` options: `--length <N>` (8 to 256, default 20), `--no-lower`, `--no-upper`, `--no-digits`, `--no-symbols`, `--no-ambiguous` (leaves out `0 O 1 l I`), or `--passphrase <WORDS>` for 4 to 64 words from the EFF wordlist.

**Global options**

- `--vault <PATH>`: the vault file. The environment variable `PWV_VAULT` can hold the path, and only the path. The default is `vault.pwv` in the OS data directory:
  - Linux: `~/.local/share/pwv/vault.pwv`
  - macOS: `~/Library/Application Support/pwv/vault.pwv`
  - Windows: `%APPDATA%\pwv\data\vault.pwv`
- `--password-stdin`: read the master password, and every other answer, one line each from stdin. It exists for automation and tests; anything that can read that stdin can read the password.

**Exit codes**

| Code | Meaning |
| --- | --- |
| `0` | Success |
| `1` | General or user error, such as a missing vault or an entry that does not exist |
| `2` | Usage error: an unknown command or a bad option |
| `3` | Wrong master password, or a vault that is corrupted, tampered with or not a `pwv` vault |

## Cryptographic design

The full reasoning is in [docs/DESIGN.md](docs/DESIGN.md), with the choices recorded as decisions: [ADR 0001](docs/decisions/0001-xchacha20-poly1305.md) (XChaCha20-Poly1305 over AES-GCM) and [ADR 0002](docs/decisions/0002-kdf-default-parameters.md) (the Argon2id parameters).

- **Key:** Argon2id(master password, salt, parameters from the header) gives 32 bytes. The default is 256 MiB of memory, 3 passes and 4 lanes, about 0.6 s on an Apple M1. Parameters below the OWASP floor (19 MiB, 2 passes) or above a ceiling (4 GiB, 10 passes, 16 lanes) are refused before Argon2 runs.
- **Encryption:** XChaCha20-Poly1305 with a random 24-byte nonce, new on every save. The salt changes only on `init` and `change-master`.
- **Integrity:** the 59-byte header is the associated data, so changing any of it, including the KDF parameters, makes decryption fail.
- **Plaintext:** the vault's JSON, padded with spaces to a multiple of 1 KiB so the file size shows the amount stored only roughly.

Vault file format v1 (integers are little-endian):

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
| 35 | 24 | `nonce` | random, fresh on every save |
| 59 | n + 16 | `ciphertext ‖ tag` | AEAD output |

All cryptography goes through the RustCrypto crates and lives in two modules, [`kdf.rs`](crates/pwv-core/src/kdf.rs) and [`crypto.rs`](crates/pwv-core/src/crypto.rs). There is no custom cryptography and no `unsafe` code.

## Threat model

[docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) covers the assets, the adversaries and the assumptions in full. In short, each claim with the test that checks it:

| Claim | Tested by |
| --- | --- |
| Changing, cutting or extending any byte of the vault is detected | [`flipping_any_byte_is_rejected`](crates/pwv-core/tests/tamper.rs), [`truncated_empty_and_extended_files_are_rejected`](crates/pwv-core/tests/tamper.rs), [`tampered_truncated_or_foreign_files_exit_3`](crates/pwv-cli/tests/cli.rs) |
| Lowering the KDF parameters in the header is detected | [`memory_cost_downgrade_is_rejected`](crates/pwv-core/tests/tamper.rs), [`params_outside_floor_and_ceiling_are_rejected`](crates/pwv-core/src/kdf.rs) |
| A wrong password and a corrupted file look the same, and neither changes the file | [`wrong_key_fails_with_generic_message`](crates/pwv-core/src/crypto.rs), [`wrong_password_fails_and_leaves_files_unchanged`](crates/pwv-core/tests/tamper.rs) |
| Every save uses a new nonce | [`two_saves_produce_different_nonces_and_ciphertexts`](crates/pwv-core/tests/roundtrip.rs) |
| The primitives match published test vectors | [`argon2id_rfc9106_known_answer`](crates/pwv-core/src/kdf.rs), [`xchacha20_poly1305_known_answer`](crates/pwv-core/src/crypto.rs) |
| A crash during a save leaves the old vault intact | [`failure_before_rename_leaves_original_intact`](crates/pwv-core/src/storage.rs) |
| `change-master` re-keys the vault and the old password stops working | [`change_password_rekeys_with_a_new_salt`](crates/pwv-core/src/storage.rs), [`change_master_switches_the_password`](crates/pwv-cli/tests/cli.rs) |
| Secrets never appear in output or `Debug` text unless asked for | [`full_lifecycle_never_prints_a_secret_unasked`](crates/pwv-cli/tests/cli.rs), [`debug_output_never_contains_password_text`](crates/pwv-core/src/model.rs) |
| The clipboard is cleared only if it still holds the password | [`clears_after_the_timeout_when_unchanged`](crates/pwv-cli/src/clipboard.rs), [`leaves_a_changed_clipboard_alone`](crates/pwv-cli/src/clipboard.rs) |
| Generated passwords are uniform | [`characters_are_uniformly_distributed`](crates/pwv-core/src/generator.rs) |
| The vault and its backup are readable only by their owner on Unix | [`vault_and_bak_are_owner_only`](crates/pwv-core/src/storage.rs), [`warns_when_other_users_can_read_the_vault`](crates/pwv-cli/tests/cli.rs) |

Out of scope: malware running as you while the vault is unlocked, and a compromised operating system or administrator.

## Testing

```sh
cargo test --workspace --all-features
```

The `insecure-test-kdf` feature, enabled by `--all-features`, lowers the Argon2 cost so the tests run in seconds. It is off by default, a test checks that the default parameters meet the production floor without it, and CI builds the release binary without it.

- **Known-answer tests** for Argon2id (RFC 9106) and XChaCha20-Poly1305 (draft-irtf-cfrg-xchacha, Appendix A.3.1).
- **A tamper suite** that flips every byte of a vault, truncates and extends it, and lowers its memory cost.
- **A property test** (`proptest`) that random vaults survive a save and unlock. A seeded random test and the fuzzer check that the header parser never panics on any input.
- **A chi-squared test** over about a million generated characters, plus checks of length, classes and look-alikes.
- **End-to-end tests** (`assert_cmd`) that drive the real `pwv` binary through every command, including wrong passwords and tampered files.
- **Clipboard tests** against an in-memory clipboard with an injected clock, so no test touches the real clipboard or waits 30 seconds.

CI runs formatting, Clippy with warnings as errors, and the tests on Linux, macOS and Windows, and `cargo deny` checks advisories and licences. Two more workflows:

- **Coverage:** `cargo llvm-cov --workspace --all-features` must report at least 90% line coverage on `kdf.rs`, `header.rs`, `crypto.rs` and `storage.rs`. The lcov report is kept as a build artifact.
- **Fuzzing:** pull requests that touch the header parser fuzz it with `cargo-fuzz` for 60 seconds. Run it locally with `cargo +nightly fuzz run parse_header` (see [CONTRIBUTING.md](CONTRIBUTING.md#fuzzing)).

## Limitations

The [threat model](docs/THREAT_MODEL.md#known-limitations) lists these in full.

- Replacing the vault with an older valid copy, such as its own `.bak`, cannot be detected.
- Any program can read the clipboard during the countdown, and clipboard managers may ignore the request to skip history. Killing `pwv` with `SIGKILL`, or a crash, leaves the password on the clipboard.
- Copies of secrets made by `serde_json`, the terminal, the clipboard and the operating system cannot all be wiped, and secrets can reach swap.
- `get --show` and `pwv gen` leave their output in the terminal's scrollback.
- The file's modification time is visible, and its size shows how much it holds to within 1 KiB.
- Core dumps are disabled on Unix, but a Linux crash handler may still receive one, and Windows Error Reporting may save one.
- On Windows, `pwv` does not set or check file permissions (ACLs).
- After `change-master`, `<vault>.bak` and any copies you made still open with the old password.

## Development process

This project is built with AI-agent assistance (Claude Code) under the owner's design and review. The agent follows a written build plan ([AGENTS.md](AGENTS.md)): one issue, branch and pull request per change, with CI and a self-review on every pull request. The owner approves the design, the file format, the cryptographic choices and the KDF parameters at checkpoints before that work is merged.

## Acknowledgements

Passphrases use the [EFF large wordlist](https://www.eff.org/dice) by the Electronic Frontier Foundation, licensed under [CC BY 3.0 US](https://creativecommons.org/licenses/by/3.0/us/). It is included unmodified in `crates/pwv-core/src/wordlist/eff_large.txt`.

The cryptography comes from the [RustCrypto](https://github.com/RustCrypto) project. Direct dependencies of `pwv-core`, as locked in `Cargo.lock`:

| Crate | Version | Used for |
| --- | --- | --- |
| `argon2` | 0.6.0 | Argon2id key derivation |
| `chacha20poly1305` | 0.11.0 | XChaCha20-Poly1305 encryption |
| `rand` | 0.10.5 | OS random number generator, password generator |
| `secrecy` | 0.10.3 | Master password handling |
| `zeroize` | 1.9.2 | Wiping keys and plaintext from memory |
| `serde` / `serde_json` | 1.0.230 / 1.0.157 | Vault serialisation |
| `uuid` | 1.29.3 | Entry IDs |
| `time` | 0.3.55 | Entry timestamps |
| `thiserror` | 2.0.21 | Error type |
| `directories` | 6.0.0 | Default vault path |
| `sha2` | 0.11.3 | Clipboard fingerprint (SHA-256) |
| `tempfile` | 3.27.0 | Atomic saves |

Tests also use `proptest` 1.12.0 and `hex-literal` 1.1.0. The header parser is fuzzed with `cargo-fuzz` 0.13.2 and `libfuzzer-sys` 0.4.13.

Direct dependencies of `pwv-cli` (the `pwv` binary), besides `pwv-core`:

| Crate | Version | Used for |
| --- | --- | --- |
| `clap` | 4.6.10 | Command-line parsing |
| `rpassword` | 7.5.5 | Hidden password prompts |
| `zxcvbn` | 3.1.2 | Master-password strength check |
| `arboard` | 3.7.0 | Clipboard access |
| `ctrlc` | 3.5.4 | Clearing the clipboard on Ctrl-C |
| `rlimit` | 0.12.0 | Disabling core dumps (Unix only) |
| `secrecy` / `zeroize` | 0.10.3 / 1.9.2 | Secret handling |
| `time` | 0.3.55 | Entry timestamps |
| `anyhow` | 1.0.105 | Error reporting |

CLI tests also use `assert_cmd` 2.2.2, `predicates` 3.1.4 and `tempfile` 3.27.0.

## Licence

Licensed under either of [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE) at your option.
