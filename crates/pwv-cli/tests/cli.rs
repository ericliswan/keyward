//! Runs the real `pwv` binary.
#![allow(clippy::unwrap_used)]

use std::fs;
use std::path::Path;

use assert_cmd::Command;
use predicates::prelude::*;
use secrecy::SecretString;

const MASTER: &str = "glacier trombone pickle verdict";

fn pwv() -> Command {
    Command::cargo_bin("pwv").unwrap()
}

/// `pwv <args>` on `vault`, answering the prompts with `answers`, one per line.
fn run(vault: &Path, args: &[&str], answers: &[&str]) -> assert_cmd::assert::Assert {
    pwv()
        .arg("--vault")
        .arg(vault)
        .arg("--password-stdin")
        .args(args)
        .write_stdin(answers.join("\n") + "\n")
        .assert()
}

fn init(vault: &Path, answers: &[&str], extra: &[&str]) -> assert_cmd::assert::Assert {
    run(vault, &[&["init"], extra].concat(), answers)
}

#[test]
fn help_lists_every_command() {
    let assert = pwv().arg("--help").assert().success();
    let mut out = predicate::str::contains("init").boxed();
    for cmd in [
        "add",
        "get",
        "list",
        "edit",
        "delete",
        "change-master",
        "gen",
    ] {
        out = out.and(predicate::str::contains(cmd)).boxed();
    }
    assert.stdout(out);
}

#[test]
fn help_marks_password_stdin_as_automation_only() {
    pwv().arg("--help").assert().success().stdout(
        predicate::str::contains("--password-stdin").and(predicate::str::contains("automation")),
    );
}

#[test]
fn version_prints_the_crate_version() {
    pwv()
        .arg("--version")
        .assert()
        .success()
        .stdout(format!("pwv {}\n", env!("CARGO_PKG_VERSION")));
}

#[test]
fn usage_errors_exit_2() {
    pwv().arg("frobnicate").assert().code(2);
    pwv().assert().code(2);
    // edit takes exactly one field flag.
    pwv().args(["edit", "mail"]).assert().code(2);
    pwv()
        .args(["edit", "mail", "--username", "--notes"])
        .assert()
        .code(2);
    pwv().args(["get", "mail", "--force"]).assert().code(2);
    // --no-clipboard only makes sense with --show, and then there is nothing to time out.
    pwv()
        .args(["get", "mail", "--no-clipboard"])
        .assert()
        .code(2);
    for args in [
        ["get", "mail", "--show", "--no-clipboard", "--timeout", "5"],
        ["get", "mail", "--timeout", "0", "--show", "--no-clipboard"],
    ] {
        pwv().args(args).assert().code(2);
    }
}

#[test]
#[cfg_attr(
    not(feature = "insecure-test-kdf"),
    ignore = "slow production KDF; run with --features insecure-test-kdf"
)]
fn init_creates_a_vault_that_unlocks_with_the_master_password() {
    let dir = tempfile::tempdir().unwrap();
    let vault = dir.path().join("vault.pwv");
    init(&vault, &[MASTER, MASTER], &[]).success().stdout("");
    let unlocked = pwv_core::storage::unlock(&vault, &SecretString::from(MASTER)).unwrap();
    assert!(unlocked.vault.entries.is_empty());
}

#[test]
#[cfg_attr(
    not(feature = "insecure-test-kdf"),
    ignore = "slow production KDF; run with --features insecure-test-kdf"
)]
fn init_refuses_to_overwrite_without_force() {
    let dir = tempfile::tempdir().unwrap();
    let vault = dir.path().join("vault.pwv");
    init(&vault, &[MASTER, MASTER], &[]).success();
    let original = fs::read(&vault).unwrap();

    init(&vault, &[], &[])
        .code(1)
        .stderr(predicate::str::contains("--force"));
    assert_eq!(fs::read(&vault).unwrap(), original);

    init(&vault, &[MASTER, MASTER], &["--force"]).success();
    assert_ne!(fs::read(&vault).unwrap(), original);
    assert_eq!(
        fs::read(dir.path().join("vault.pwv.bak")).unwrap(),
        original
    );
}

#[test]
#[cfg_attr(
    not(feature = "insecure-test-kdf"),
    ignore = "slow production KDF; run with --features insecure-test-kdf"
)]
fn init_rejects_mismatched_or_weak_passwords_without_echoing_them() {
    let dir = tempfile::tempdir().unwrap();
    let vault = dir.path().join("vault.pwv");
    let other = "glacier trombone pickle verdicts";
    init(&vault, &[MASTER, other], &[]).code(1).stderr(
        predicate::str::contains("do not match").and(predicate::str::contains("glacier").not()),
    );
    init(&vault, &["letmeinletmein", "letmeinletmein"], &[])
        .code(1)
        .stderr(
            predicate::str::contains("too weak").and(predicate::str::contains("letmein").not()),
        );
    assert!(!vault.exists());
}

#[test]
#[cfg_attr(
    not(feature = "insecure-test-kdf"),
    ignore = "slow production KDF; run with --features insecure-test-kdf"
)]
fn added_entries_are_listed_without_secrets() {
    let dir = tempfile::tempdir().unwrap();
    let vault = dir.path().join("vault.pwv");
    init(&vault, &[MASTER, MASTER], &[]).success();
    let no_secrets = || {
        predicate::str::contains("s3cret")
            .or(predicate::str::contains("4321"))
            .not()
    };

    run(
        &vault,
        &["add", "mail.example"],
        &[MASTER, "alice", "s3cret-mail", "pin 4321"],
    )
    .success()
    .stdout("")
    .stderr(no_secrets());
    run(
        &vault,
        &["add", "Bank"],
        &[MASTER, "bob", "s3cret-bank", ""],
    )
    .success();
    run(&vault, &["add", "empty"], &[MASTER, "carol", ""])
        .code(1)
        .stderr(predicate::str::contains("must not be empty"));

    run(&vault, &["list"], &[MASTER])
        .success()
        .stdout("SITE          USERNAME\nBank          bob\nmail.example  alice\n")
        .stderr(no_secrets());
    run(&vault, &["list", "--search", "MAIL"], &[MASTER])
        .success()
        .stdout("SITE          USERNAME\nmail.example  alice\n");
    run(&vault, &["list", "--search", "nothing"], &[MASTER])
        .success()
        .stdout("");

    let unlocked = pwv_core::storage::unlock(&vault, &SecretString::from(MASTER)).unwrap();
    let mail = unlocked.vault.find("mail.example");
    assert_eq!(mail[0].password.expose(), "s3cret-mail");
    assert_eq!(mail[0].notes.expose(), "pin 4321");
}

#[test]
#[cfg_attr(
    not(feature = "insecure-test-kdf"),
    ignore = "slow production KDF; run with --features insecure-test-kdf"
)]
fn get_edit_and_delete_choose_among_matching_entries() {
    let dir = tempfile::tempdir().unwrap();
    let vault = dir.path().join("vault.pwv");
    init(&vault, &[MASTER, MASTER], &[]).success();
    run(
        &vault,
        &["add", "mail"],
        &[MASTER, "alice", "s3cret-alice", ""],
    )
    .success();
    run(&vault, &["add", "Mail"], &[MASTER, "bob", "s3cret-bob", ""]).success();
    let contains = predicate::str::contains;

    // stdout is a pipe here, so this is refused before the master password is read.
    run(&vault, &["get", "mail", "--show"], &[])
        .code(1)
        .stdout("")
        .stderr(contains("--force"));
    run(
        &vault,
        &["get", "mail", "--show", "--force", "--no-clipboard"],
        &[MASTER, "2"],
    )
    .success()
    .stdout("s3cret-bob\n")
    .stderr(
        contains("1) mail  alice")
            .and(contains("2) Mail  bob"))
            .and(contains("s3cret").not()),
    );
    run(
        &vault,
        &["get", "web", "--show", "--force", "--no-clipboard"],
        &[MASTER],
    )
    .code(1)
    .stderr(contains("no entry for web"));

    run(
        &vault,
        &["edit", "mail", "--password"],
        &[MASTER, "1", "n3w-alice"],
    )
    .success()
    .stderr(contains("n3w").not());
    run(
        &vault,
        &["edit", "mail", "--notes"],
        &[MASTER, "1", "pin 9876"],
    )
    .success()
    .stderr(contains("9876").not());
    run(
        &vault,
        &["edit", "mail", "--username"],
        &[MASTER, "2", "robert"],
    )
    .success();
    run(&vault, &["edit", "mail", "--password"], &[MASTER, "1", ""])
        .code(1)
        .stderr(contains("must not be empty"));
    let unlocked = pwv_core::storage::unlock(&vault, &SecretString::from(MASTER)).unwrap();
    let found = unlocked.vault.find("mail");
    let (alice, robert) = (found[0], found[1]);
    assert_eq!(alice.password.expose(), "n3w-alice");
    assert_eq!(alice.notes.expose(), "pin 9876");
    assert!(alice.updated_at > alice.created_at);
    assert_eq!(robert.username, "robert");
    assert_eq!(robert.password.expose(), "s3cret-bob");

    let both = "SITE  USERNAME\nmail  alice\nMail  robert\n";
    run(&vault, &["delete", "mail"], &[MASTER, "1", "n"])
        .success()
        .stderr(contains("Nothing deleted"));
    run(&vault, &["list"], &[MASTER]).stdout(both);
    run(&vault, &["delete", "mail"], &[MASTER, "1", "YES"]).success();
    run(&vault, &["list"], &[MASTER]).stdout("SITE  USERNAME\nMail  robert\n");
    // One match left, so --yes deletes it without asking which or whether.
    run(&vault, &["delete", "mail", "--yes"], &[MASTER]).success();
    run(&vault, &["list"], &[MASTER]).stdout("");
}

/// Proves: `change-master` needs the current password, rejects weak or mismatched new ones
/// without touching the file, and afterwards only the new password opens the vault.
#[test]
#[cfg_attr(
    not(feature = "insecure-test-kdf"),
    ignore = "slow production KDF; run with --features insecure-test-kdf"
)]
fn change_master_switches_the_password() {
    const NEW: &str = "lantern quiver orchard basalt";
    let dir = tempfile::tempdir().unwrap();
    let vault = dir.path().join("vault.pwv");
    init(&vault, &[MASTER, MASTER], &[]).success();
    run(&vault, &["add", "mail"], &[MASTER, "alice", "s3cret", ""]).success();
    let before = fs::read(&vault).unwrap();
    let contains = predicate::str::contains;

    run(&vault, &["change-master"], &["wrong password", NEW, NEW]).code(3);
    run(&vault, &["change-master"], &[MASTER, "short", "short"])
        .code(1)
        .stderr(contains("at least 12"));
    run(&vault, &["change-master"], &[MASTER, NEW, "lantern quiver"])
        .code(1)
        .stderr(contains("do not match"));
    assert_eq!(fs::read(&vault).unwrap(), before);

    run(&vault, &["change-master"], &[MASTER, NEW, NEW])
        .success()
        .stdout("")
        .stderr(contains(".bak").and(contains("lantern").not()));

    run(&vault, &["list"], &[MASTER])
        .code(3)
        .stderr(contains("wrong password or corrupted vault"));
    run(&vault, &["list"], &[NEW])
        .success()
        .stdout("SITE  USERNAME\nmail  alice\n");
    let bak = dir.path().join("vault.pwv.bak");
    assert_eq!(fs::read(&bak).unwrap(), before);
    pwv_core::storage::unlock(&bak, &SecretString::from(MASTER)).unwrap();
}

#[test]
fn gen_prints_only_the_password_on_stdout() {
    let out = pwv().arg("gen").assert().success();
    let out = out.get_output();
    let stdout = String::from_utf8(out.stdout.clone()).unwrap();
    let password = stdout.strip_suffix('\n').unwrap();
    assert_eq!(password.len(), 20);
    assert!(!password.contains('\n'));
    let stderr = String::from_utf8(out.stderr.clone()).unwrap();
    assert!(stderr.contains("Estimated entropy: 131 bits"), "{stderr}");
    assert!(!stderr.contains(password));

    let out = pwv()
        .args(["gen", "--length", "40", "--no-upper", "--no-symbols"])
        .assert()
        .success();
    let stdout = String::from_utf8(out.get_output().stdout.clone()).unwrap();
    let password = stdout.trim_end();
    assert_eq!(password.len(), 40);
    assert!(
        password
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
    );

    let out = pwv().args(["gen", "--passphrase", "5"]).assert().success();
    let stdout = String::from_utf8(out.get_output().stdout.clone()).unwrap();
    assert!(stdout.trim_end().split('-').count() >= 5);
}

#[test]
fn gen_rejects_bad_options() {
    pwv()
        .args(["gen", "--length", "4"])
        .assert()
        .code(1)
        .stdout("")
        .stderr(predicate::str::contains("between 8 and 256"));
    pwv()
        .args([
            "gen",
            "--no-lower",
            "--no-upper",
            "--no-digits",
            "--no-symbols",
        ])
        .assert()
        .code(1);
    pwv().args(["gen", "--passphrase", "3"]).assert().code(1);
    pwv()
        .args(["gen", "--passphrase", "5", "--length", "30"])
        .assert()
        .code(2);
}

#[test]
#[cfg_attr(
    not(feature = "insecure-test-kdf"),
    ignore = "slow production KDF; run with --features insecure-test-kdf"
)]
fn add_generate_stores_a_generated_password() {
    let dir = tempfile::tempdir().unwrap();
    let vault = dir.path().join("vault.pwv");
    init(&vault, &[MASTER, MASTER], &[]).success();

    // Generator options without --generate are refused before anything is asked.
    run(&vault, &["add", "mail", "--length", "32"], &[])
        .code(1)
        .stderr(predicate::str::contains("need --generate"));

    // Only master password, username and notes are asked for.
    let out = run(
        &vault,
        &[
            "add",
            "mail",
            "--generate",
            "--length",
            "32",
            "--no-symbols",
        ],
        &[MASTER, "alice", ""],
    )
    .success()
    .stdout("")
    .stderr(predicate::str::contains("generated password"));
    let stderr = String::from_utf8(out.get_output().stderr.clone()).unwrap();

    let unlocked = pwv_core::storage::unlock(&vault, &SecretString::from(MASTER)).unwrap();
    let entry = unlocked.vault.find("mail")[0];
    let password = entry.password.expose();
    assert_eq!(entry.username, "alice");
    assert_eq!(password.len(), 32);
    assert!(password.bytes().all(|b| b.is_ascii_alphanumeric()));
    assert!(!stderr.contains(password));
}

/// Fails if stdout or stderr contains any of `secrets`. The message names only the stream, so a
/// failure does not print the secret either.
fn assert_quiet(assert: &assert_cmd::assert::Assert, secrets: &[&str]) {
    let out = assert.get_output();
    for (name, bytes) in [("stdout", &out.stdout), ("stderr", &out.stderr)] {
        let text = String::from_utf8_lossy(bytes);
        assert!(
            !secrets.iter().any(|s| text.contains(s)),
            "{name} contains a secret"
        );
    }
}

/// Proves: across the whole command set, a secret reaches the terminal only through
/// `get --show`, and only on stdout.
#[test]
#[cfg_attr(
    not(feature = "insecure-test-kdf"),
    ignore = "slow production KDF; run with --features insecure-test-kdf"
)]
fn full_lifecycle_never_prints_a_secret_unasked() {
    const NEW: &str = "lantern quiver orchard basalt";
    let secrets = [MASTER, NEW, "s3cret-mail", "n3w-mail", "pin 4321"];
    let dir = tempfile::tempdir().unwrap();
    let vault = dir.path().join("vault.pwv");
    let quiet = |args: &[&str], answers: &[&str]| {
        let assert = run(&vault, args, answers).success();
        assert_quiet(&assert, &secrets);
        assert
    };
    let get = ["get", "mail", "--show", "--force", "--no-clipboard"];
    let shown = |answers: &[&str], password: &str| {
        let assert = run(&vault, &get, answers)
            .success()
            .stdout(format!("{password}\n"));
        let stderr = String::from_utf8_lossy(&assert.get_output().stderr).into_owned();
        assert!(
            !secrets.iter().any(|s| stderr.contains(s)),
            "stderr contains a secret"
        );
    };

    quiet(&["init"], &[MASTER, MASTER]);
    quiet(
        &["add", "mail"],
        &[MASTER, "alice", "s3cret-mail", "pin 4321"],
    );
    quiet(&["list"], &[MASTER]).stdout("SITE  USERNAME\nmail  alice\n");
    shown(&[MASTER], "s3cret-mail");
    quiet(&["edit", "mail", "--password"], &[MASTER, "n3w-mail"]);
    shown(&[MASTER], "n3w-mail");
    quiet(&["change-master"], &[MASTER, NEW, NEW]);
    let old = run(&vault, &["list"], &[MASTER]).code(3);
    assert_quiet(&old, &secrets);
    shown(&[NEW], "n3w-mail");
    quiet(&["delete", "mail", "--yes"], &[NEW]);
    quiet(&["list"], &[NEW]).stdout("");
}

/// Proves: a wrong master password exits 3 with the generic message from every command that
/// unlocks, prints nothing on stdout and leaves the vault and its `.bak` byte for byte unchanged.
#[test]
#[cfg_attr(
    not(feature = "insecure-test-kdf"),
    ignore = "slow production KDF; run with --features insecure-test-kdf"
)]
fn wrong_password_exits_3_and_changes_nothing() {
    const NEW: &str = "lantern quiver orchard basalt";
    let dir = tempfile::tempdir().unwrap();
    let vault = dir.path().join("vault.pwv");
    let bak = dir.path().join("vault.pwv.bak");
    init(&vault, &[MASTER, MASTER], &[]).success();
    run(&vault, &["add", "mail"], &[MASTER, "alice", "s3cret", ""]).success();
    let before = (fs::read(&vault).unwrap(), fs::read(&bak).unwrap());

    let commands: [&[&str]; 6] = [
        &["list"],
        &["get", "mail", "--show", "--force", "--no-clipboard"],
        &["add", "bank"],
        &["edit", "mail", "--notes"],
        &["delete", "mail", "--yes"],
        &["change-master"],
    ];
    for args in commands {
        // The later answers would be read as the entry fields or new password if unlock let through.
        run(&vault, args, &["wrong password", NEW, NEW, NEW])
            .code(3)
            .stdout("")
            .stderr(predicate::str::contains(
                "wrong password or corrupted vault",
            ));
    }
    assert_eq!((fs::read(&vault).unwrap(), fs::read(&bak).unwrap()), before);
}

/// Proves: a tampered, truncated, extended or foreign file exits 3 and prints nothing on stdout.
/// Damage after the header gets the same message as a wrong password.
#[test]
#[cfg_attr(
    not(feature = "insecure-test-kdf"),
    ignore = "slow production KDF; run with --features insecure-test-kdf"
)]
fn tampered_truncated_or_foreign_files_exit_3() {
    let dir = tempfile::tempdir().unwrap();
    let vault = dir.path().join("vault.pwv");
    init(&vault, &[MASTER, MASTER], &[]).success();
    run(&vault, &["add", "mail"], &[MASTER, "alice", "s3cret", ""]).success();
    let good = fs::read(&vault).unwrap();
    let flip = |i: usize| {
        let mut bytes = good.clone();
        bytes[i] ^= 0x01;
        bytes
    };
    let generic = "wrong password or corrupted vault";

    let cases: Vec<(&str, Vec<u8>, Option<&str>)> = vec![
        ("m_cost byte", flip(6), None),
        ("nonce byte", flip(40), Some(generic)),
        ("ciphertext byte", flip(60), Some(generic)),
        ("tag byte", flip(good.len() - 1), Some(generic)),
        (
            "cut by one byte",
            good[..good.len() - 1].to_vec(),
            Some(generic),
        ),
        (
            "one byte appended",
            [&good[..], &[0]].concat(),
            Some(generic),
        ),
        ("header only", good[..59].to_vec(), None),
        ("cut inside the header", good[..58].to_vec(), None),
        ("empty", Vec::new(), None),
        ("foreign file", b"not a vault".to_vec(), None),
    ];
    for (name, bytes, message) in cases {
        fs::write(&vault, bytes).unwrap();
        let assert = run(&vault, &["list"], &[MASTER]);
        let out = assert.get_output();
        assert_eq!(out.status.code(), Some(3), "{name}");
        assert!(out.stdout.is_empty(), "{name}");
        if let Some(message) = message {
            assert!(
                String::from_utf8_lossy(&out.stderr).contains(message),
                "{name}"
            );
        }
    }
}

/// Proves: `pwv` warns before unlocking when other users can read the vault, and every save
/// writes the file back as owner-only (0600).
#[cfg(unix)]
#[test]
#[cfg_attr(
    not(feature = "insecure-test-kdf"),
    ignore = "slow production KDF; run with --features insecure-test-kdf"
)]
fn warns_when_other_users_can_read_the_vault() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    // A space in the name: the hint must not be a command that breaks when pasted.
    let vault = dir.path().join("my vault.pwv");
    let mode = || fs::metadata(&vault).unwrap().permissions().mode() & 0o777;
    let warning = format!(
        "warning: other users can access {}; restrict it with `chmod 600`\n",
        vault.display()
    );
    init(&vault, &[MASTER, MASTER], &[]).success();
    assert_eq!(mode(), 0o600);
    run(&vault, &["list"], &[MASTER])
        .success()
        .stderr(predicate::str::contains("warning").not());

    fs::set_permissions(&vault, fs::Permissions::from_mode(0o644)).unwrap();
    run(&vault, &["list"], &[MASTER])
        .success()
        .stderr(predicate::str::starts_with(warning.as_str()));
    run(&vault, &["add", "mail"], &[MASTER, "alice", "s3cret", ""]).success();
    assert_eq!(mode(), 0o600);
}
