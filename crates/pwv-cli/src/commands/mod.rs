//! Subcommand implementations, one module each.

mod add;
mod change_master;
mod delete;
mod edit;
mod r#gen;
mod get;
mod init;
mod list;

use std::io::BufRead;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use pwv_core::model::{Entry, SecretText, Vault};
use pwv_core::storage::UnlockedVault;
use secrecy::{ExposeSecret, SecretString};

use crate::cli::{Cli, Command, GenArgs};

use crate::prompt::Prompter;

/// Runs the parsed command line.
pub fn run(cli: Cli) -> Result<()> {
    let Cli {
        vault,
        password_stdin,
        command,
    } = cli;
    // `gen` needs no vault.
    if let Command::Gen(args) = &command {
        return r#gen::run(args);
    }
    let vault = vault_path(vault)?;
    let mut prompt = Prompter::stdin(password_stdin);
    match command {
        Command::Init { force } => init::run(&vault, force, &mut prompt),
        Command::Add {
            site,
            generate,
            gen_args,
        } => {
            let generate = generate.then_some(&gen_args);
            if generate.is_none() && gen_args != GenArgs::default() {
                bail!("generator options need --generate");
            }
            add::run(&vault, site, generate, &mut prompt)
        }
        Command::Get {
            site,
            show,
            force,
            timeout,
            no_clipboard,
        } => {
            let clear_after = (!no_clipboard).then(|| Duration::from_secs(timeout));
            get::run(&vault, &site, show, force, clear_after, &mut prompt)
        }
        Command::List { search } => list::run(&vault, search.as_deref(), &mut prompt),
        Command::Edit { site, field } => edit::run(&vault, &site, &field, &mut prompt),
        Command::Delete { site, yes } => delete::run(&vault, &site, yes, &mut prompt),
        Command::ChangeMaster => change_master::run(&vault, &mut prompt),
        Command::Gen(_) => unreachable!("handled above"),
    }
}

/// `--vault` or `PWV_VAULT` if given, otherwise the OS default.
fn vault_path(flag: Option<PathBuf>) -> Result<PathBuf> {
    flag.or_else(pwv_core::storage::default_path)
        .context("no home directory found; pass --vault <PATH>")
}

/// Asks for the master password and opens the vault at `path`.
fn unlock(path: &Path, prompt: &mut Prompter<impl BufRead>) -> Result<UnlockedVault> {
    if !path.try_exists()? {
        bail!("no vault at {}; run `pwv init` first", path.display());
    }
    warn_if_shared(path);
    let password = prompt.secret("Master password")?;
    Ok(pwv_core::storage::unlock(path, &password)?)
}

/// Warns on stderr when other users have any access to the vault file. `pwv` always writes it
/// as 0600, so a wider mode means something else changed or copied it.
#[cfg(unix)]
fn warn_if_shared(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    // An unreadable file is reported by the unlock that follows.
    let Ok(meta) = std::fs::metadata(path) else {
        return;
    };
    if meta.permissions().mode() & 0o077 != 0 {
        // No ready-made command: pasting a path with spaces or quotes into a shell would break.
        eprintln!(
            "warning: other users can access {}; restrict it with `chmod 600`",
            path.display()
        );
    }
}

/// Windows restricts files under the user profile through its ACLs; see `docs/THREAT_MODEL.md`.
#[cfg(not(unix))]
fn warn_if_shared(_: &Path) {}

/// A non-empty entry password from a hidden prompt.
fn new_password(prompt: &mut Prompter<impl BufRead>, label: &str) -> Result<SecretText> {
    let password = prompt.secret(label)?;
    if password.expose_secret().is_empty() {
        bail!("password must not be empty");
    }
    Ok(secret_text(&password))
}

fn secret_text(secret: &SecretString) -> SecretText {
    SecretText::from(secret.expose_secret().to_owned())
}

/// The entry for `site`. When several match, lists them by number on stderr and asks which one.
fn choose<'v>(
    vault: &'v Vault,
    site: &str,
    prompt: &mut Prompter<impl BufRead>,
) -> Result<&'v Entry> {
    let matches = vault.find(site);
    match matches.as_slice() {
        [] => bail!("no entry for {site}"),
        [entry] => Ok(*entry),
        _ => {
            eprintln!("Several entries match {site}:");
            for (n, e) in (1..).zip(&matches) {
                eprintln!("  {n}) {}  {}", e.site, e.username);
            }
            let count = matches.len();
            let answer = prompt.line(&format!("Which one? [1-{count}]"))?;
            // The answer is not echoed back: a misaligned --password-stdin line could be a secret.
            answer
                .trim()
                .parse::<usize>()
                .ok()
                .and_then(|n| n.checked_sub(1))
                .and_then(|i| matches.get(i).copied())
                .with_context(|| format!("answer must be a number from 1 to {count}"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pwv_core::model::SecretText;
    use time::OffsetDateTime;

    fn vault(entries: &[(&str, &str)]) -> Vault {
        let mut vault = Vault::default();
        for (site, username) in entries {
            let secret = SecretText::from("hunter2".to_owned());
            let now = OffsetDateTime::UNIX_EPOCH;
            let notes = SecretText::default();
            vault.insert(Entry::new(
                (*site).into(),
                (*username).into(),
                secret,
                notes,
                now,
            ));
        }
        vault
    }

    fn choose_with(vault: &Vault, site: &str, input: &str) -> Result<String> {
        let mut prompt = Prompter::new(input.as_bytes(), true);
        Ok(choose(vault, site, &mut prompt)?.username.clone())
    }

    #[test]
    fn single_match_is_chosen_without_asking() {
        let v = vault(&[("mail", "alice"), ("bank", "bob")]);
        assert_eq!(choose_with(&v, "MAIL", "").unwrap(), "alice");
    }

    #[test]
    fn several_matches_are_chosen_by_number() {
        let v = vault(&[("mail", "alice"), ("bank", "bob"), ("Mail", "carol")]);
        assert_eq!(choose_with(&v, "mail", "2\n").unwrap(), "carol");
        assert_eq!(choose_with(&v, "mail", " 1 \n").unwrap(), "alice");
    }

    #[test]
    fn bad_answers_and_missing_sites_are_errors() {
        let v = vault(&[("mail", "alice"), ("mail", "carol")]);
        for answer in ["0\n", "3\n", "carol\n", "\n"] {
            let err = choose_with(&v, "mail", answer).unwrap_err().to_string();
            assert_eq!(err, "answer must be a number from 1 to 2");
        }
        let err = choose_with(&v, "bank", "").unwrap_err().to_string();
        assert_eq!(err, "no entry for bank");
    }
}
