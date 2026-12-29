//! Local/offline secret backends: `keyring` (`fido2-keyring`/`passage`) and
//! generic `command` execution with optional keyring-fed stdin and scoped env.

use crate::keyring;
use crate::secret::SecretString;
use anyhow::{anyhow, bail, Context, Result};
use std::collections::BTreeMap;
use std::io::{ErrorKind, Write};
use std::process::{Command, Stdio};
use zeroize::{Zeroize, Zeroizing};

/// Minimal parent environment passed through to `command` slots.
const PASSTHROUGH_ENV: &[&str] = &["PATH", "HOME", "XDG_RUNTIME_DIR", "XDG_CONFIG_HOME", "USER"];

/// Fetch a single entry via the configured keyring helper (stderr inherited so
/// FIDO2 PIN/touch prompts remain visible). Errors cleanly if the helper is
/// missing, fails, or returns empty output.
pub fn fetch_keyring(get_bin: &str, entry: &str) -> Result<SecretString> {
    if get_bin.is_empty() {
        bail!("backend.keyring.get_bin is empty");
    }
    if entry.is_empty() || entry == "REPLACE-ME" {
        bail!("keyring entry cannot be empty or REPLACE-ME");
    }
    let out = keyring::fetch(get_bin, entry, true).ok_or_else(|| {
        anyhow!("keyring helper '{get_bin}' failed or is missing for entry '{entry}'")
    })?;
    if out.raw.is_empty() {
        bail!("keyring entry '{entry}' returned empty content");
    }
    Ok(out.raw)
}

/// Execute `command` directly (argv array, no shell) with a minimal controlled
/// environment and optional keyring-fed stdin and child-only env vars.
pub fn fetch_command(
    get_bin: &str,
    command: &[String],
    stdin_keyring_entry: Option<&str>,
    env_keyring: &BTreeMap<String, String>,
) -> Result<SecretString> {
    let prog = command
        .first()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow!("command slot has empty command"))?;

    let stdin_secret = match stdin_keyring_entry {
        Some(entry) => Some(fetch_keyring(get_bin, entry).with_context(|| {
            format!("failed to fetch stdin_keyring_entry '{entry}' for command '{prog}'")
        })?),
        None => None,
    };

    let mut env_secrets: Vec<(&str, SecretString)> = Vec::with_capacity(env_keyring.len());
    for (var, entry) in env_keyring {
        if !crate::config::is_valid_env_var(var) {
            bail!("invalid env_keyring var name '{var}'");
        }
        let secret = fetch_keyring(get_bin, entry).with_context(|| {
            format!("failed to fetch env_keyring['{var}'] entry '{entry}' for command '{prog}'")
        })?;
        env_secrets.push((var.as_str(), secret));
    }

    let mut cmd = Command::new(prog);
    cmd.args(&command[1..]);
    cmd.env_clear();
    for var in PASSTHROUGH_ENV {
        if let Some(val) = std::env::var_os(var) {
            cmd.env(var, val);
        }
    }
    for (var, secret) in &env_secrets {
        cmd.env(var, secret.as_str());
    }
    cmd.stdin(if stdin_secret.is_some() {
        Stdio::piped()
    } else {
        Stdio::null()
    });
    cmd.stdout(Stdio::piped());
    cmd.stderr(Stdio::inherit());

    let mut child = cmd
        .spawn()
        .with_context(|| format!("cannot execute command '{prog}'"))?;
    drop(env_secrets);

    if let Some(secret) = stdin_secret {
        if let Some(mut stdin) = child.stdin.take() {
            match stdin.write_all(secret.as_bytes()) {
                Ok(()) => {}
                // Let wait_with_output report exit status if child closed stdin early.
                Err(e) if e.kind() == ErrorKind::BrokenPipe => {}
                Err(e) => {
                    drop(stdin);
                    drop(secret);
                    let _ = child.wait();
                    return Err(e)
                        .with_context(|| format!("failed to write stdin to command '{prog}'"));
                }
            }
        }
    }

    let mut output = child
        .wait_with_output()
        .with_context(|| format!("command '{prog}' wait failed"))?;
    if !output.status.success() {
        output.stdout.zeroize();
        bail!("command '{prog}' exited with {}", output.status);
    }
    let stdout = Zeroizing::new(String::from_utf8_lossy(&output.stdout).into_owned());
    output.stdout.zeroize();
    if stdout.is_empty() {
        bail!("command '{prog}' returned empty output");
    }
    Ok(stdout)
}
