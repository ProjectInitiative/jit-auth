//! External keyring helper invocation and credential line-format parsing.
//!
//! The helper (`fido2-keyring-get <entry>`, or whatever is configured) is
//! invoked exactly once per credential lookup. Its stderr is inherited so
//! FIDO2 PIN / touch prompts remain visible; stdout is captured into a
//! zeroizing buffer.

use crate::secret::{secret_string, SecretString};
use anyhow::{bail, Result};
use std::process::{Command, Stdio};
use zeroize::Zeroize;

/// One-shot invocation result of the keyring helper.
#[derive(Debug)]
pub struct KeyringOutput {
    /// Zeroizing raw stdout (trailing newline removed).
    pub raw: SecretString,
}

/// Invoke `<bin> <entry>` once and capture stdout. Returns `None` when the
/// helper is unavailable or exits non-zero (callers fall back to interactive).
pub fn fetch(bin: &str, entry: &str, enabled: bool) -> Option<KeyringOutput> {
    if !enabled || entry.is_empty() {
        return None;
    }
    if !command_exists(bin) {
        return None;
    }
    let output = Command::new(bin)
        .arg(entry)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let mut stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    // Strip a single trailing newline (helper prints one line per field).
    if stdout.ends_with('\n') {
        stdout.pop();
    }
    Some(KeyringOutput {
        raw: secret_string(stdout),
    })
}

fn command_exists(bin: &str) -> bool {
    if bin.contains('/') {
        return std::path::Path::new(bin).is_file();
    }
    std::env::var_os("PATH")
        .map(|paths| {
            std::env::split_paths(&paths).any(|dir| {
                let candidate = dir.join(bin);
                candidate.is_file()
            })
        })
        .unwrap_or(false)
}

/// Split the raw helper output into up to four lines, each zeroized on drop.
pub fn lines(raw: &str) -> Vec<SecretString> {
    let mut out: Vec<SecretString> = raw
        .split('\n')
        .take(4)
        .map(|l| secret_string(l.trim_end_matches('\r').to_string()))
        .collect();
    while out.len() < 4 {
        out.push(secret_string(String::new()));
    }
    out
}

/// Bitwarden credentials parsed from the keyring helper.
#[derive(Debug, Default)]
pub struct BitwardenCredentials {
    pub client_id: Option<SecretString>,
    pub client_secret: Option<SecretString>,
    pub email: Option<SecretString>,
    pub password: Option<SecretString>,
}

/// Parse Bitwarden formats:
/// - API key mode: line 1 starts with `user.`:
///   l1=client_id, l2=client_secret, l3=master_password, l4=optional email.
/// - Legacy: l1=email, l2=password.
///
/// Returns `None` when no password is present.
pub fn parse_bitwarden(raw: &str) -> Option<BitwardenCredentials> {
    let l = lines(raw);
    let l1 = l[0].as_str();
    let l2 = l[1].as_str();
    let l3 = l[2].as_str();
    let l4 = l[3].as_str();
    if l1.starts_with("user.") {
        if l3.is_empty() {
            return None;
        }
        Some(BitwardenCredentials {
            client_id: nonempty(l1),
            client_secret: nonempty(l2),
            password: nonempty(l3),
            email: nonempty(l4),
        })
    } else {
        if l2.is_empty() {
            return None;
        }
        Some(BitwardenCredentials {
            client_id: None,
            client_secret: None,
            email: nonempty(l1),
            password: nonempty(l2),
        })
    }
}

fn nonempty(s: &str) -> Option<SecretString> {
    if s.is_empty() {
        None
    } else {
        Some(secret_string(s.to_string()))
    }
}

/// OpenBao auth material parsed from the keyring helper.
#[derive(Debug)]
pub enum OpenbaoAuth {
    AppRole {
        role_id: SecretString,
        secret_id: SecretString,
        mount: String,
    },
    Userpass {
        username: SecretString,
        password: SecretString,
        mount: String,
    },
    Token(SecretString),
}

/// Parse OpenBao formats:
/// - `approle`: l1=approle, l2=role_id, l3=secret_id, l4=optional mount.
/// - `userpass`: l1=userpass, l2=username, l3=password, l4=optional mount.
/// - `token`: l1=token, l2=token.
/// - raw single line: l1=token.
///
/// `default_mount` is `backend.openbao.auth_mount` (may be empty).
pub fn parse_openbao(raw: &str, default_mount: &str) -> Option<OpenbaoAuth> {
    let l = lines(raw);
    let l1 = l[0].as_str();
    let l2 = l[1].as_str();
    let l3 = l[2].as_str();
    let l4 = l[3].as_str();
    match l1 {
        "approle" => {
            if l2.is_empty() || l3.is_empty() {
                return None;
            }
            let mount = if !l4.is_empty() {
                l4.to_string()
            } else if !default_mount.is_empty() {
                default_mount.to_string()
            } else {
                "approle".to_string()
            };
            Some(OpenbaoAuth::AppRole {
                role_id: secret_string(l2.to_string()),
                secret_id: secret_string(l3.to_string()),
                mount,
            })
        }
        "userpass" => {
            if l2.is_empty() || l3.is_empty() {
                return None;
            }
            let mount = if !l4.is_empty() {
                l4.to_string()
            } else if !default_mount.is_empty() {
                default_mount.to_string()
            } else {
                "userpass".to_string()
            };
            Some(OpenbaoAuth::Userpass {
                username: secret_string(l2.to_string()),
                password: secret_string(l3.to_string()),
                mount,
            })
        }
        "token" => {
            if l2.is_empty() {
                return None;
            }
            Some(OpenbaoAuth::Token(secret_string(l2.to_string())))
        }
        "" => None,
        other => Some(OpenbaoAuth::Token(secret_string(other.to_string()))),
    }
}

/// Infisical auth material parsed from the keyring helper.
#[derive(Debug)]
pub enum InfisicalAuth {
    UniversalAuth {
        client_id: SecretString,
        client_secret: SecretString,
    },
    Token(SecretString),
}

/// Parse Infisical formats:
/// - `universal-auth` / `universal_auth`: l1=kind, l2=client_id, l3=client_secret.
/// - `token`: l1=token, l2=token.
/// - raw single line: l1=token.
pub fn parse_infisical(raw: &str) -> Option<InfisicalAuth> {
    let l = lines(raw);
    let l1 = l[0].as_str();
    let l2 = l[1].as_str();
    let l3 = l[2].as_str();
    match l1 {
        "universal-auth" | "universal_auth" => {
            if l2.is_empty() || l3.is_empty() {
                return None;
            }
            Some(InfisicalAuth::UniversalAuth {
                client_id: secret_string(l2.to_string()),
                client_secret: secret_string(l3.to_string()),
            })
        }
        "token" => {
            if l2.is_empty() {
                return None;
            }
            Some(InfisicalAuth::Token(secret_string(l2.to_string())))
        }
        "" => None,
        other => Some(InfisicalAuth::Token(secret_string(other.to_string()))),
    }
}

/// Interactive hidden token prompt. Reads hidden from `/dev/tty` when stderr
/// is a tty and `/dev/tty` is readable, otherwise reads a line from stdin
/// (tests / piped input).
fn prompt_secret_token(label: &str) -> Result<SecretString> {
    let tty_available = unsafe { libc::isatty(libc::STDERR_FILENO) == 1 }
        && std::fs::OpenOptions::new()
            .read(true)
            .open("/dev/tty")
            .is_ok();
    let token = if tty_available {
        eprint!("{label} token (hidden): ");
        let cfg = rpassword::ConfigBuilder::new()
            .input_file_path("/dev/tty")
            .output_discard()
            .build();
        let token = rpassword::read_password_with_config(cfg)?;
        eprintln!();
        token
    } else {
        let mut line = String::new();
        std::io::stdin().read_line(&mut line)?;
        line
    };
    let mut trimmed = token.trim_end_matches(['\r', '\n']).to_string();
    if trimmed.is_empty() {
        bail!("no {label} token provided");
    }
    let out = secret_string(trimmed.clone());
    trimmed.zeroize();
    Ok(out)
}

/// Interactive hidden token prompt for OpenBao.
pub fn prompt_openbao_token() -> Result<SecretString> {
    prompt_secret_token("OpenBao")
}

/// Interactive hidden token prompt for Infisical.
pub fn prompt_infisical_token() -> Result<SecretString> {
    prompt_secret_token("Infisical")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_bitwarden_api_key() {
        let c = parse_bitwarden("user.abc\nsecret\nmasterpw\nme@example.com").unwrap();
        assert_eq!(c.client_id.as_deref().map(String::as_str), Some("user.abc"));
        assert_eq!(
            c.client_secret.as_deref().map(String::as_str),
            Some("secret")
        );
        assert_eq!(c.password.as_deref().map(String::as_str), Some("masterpw"));
        assert_eq!(
            c.email.as_deref().map(String::as_str),
            Some("me@example.com")
        );
    }

    #[test]
    fn parse_bitwarden_legacy() {
        let c = parse_bitwarden("me@example.com\nmasterpw").unwrap();
        assert!(c.client_id.is_none());
        assert_eq!(
            c.email.as_deref().map(String::as_str),
            Some("me@example.com")
        );
        assert_eq!(c.password.as_deref().map(String::as_str), Some("masterpw"));
    }

    #[test]
    fn parse_openbao_approle_default_mount() {
        let a = parse_openbao("approle\nrole\nsecret", "").unwrap();
        match a {
            OpenbaoAuth::AppRole { mount, .. } => assert_eq!(mount, "approle"),
            _ => panic!("wrong variant"),
        }
    }

    #[test]
    fn parse_openbao_userpass_mount_override() {
        let a = parse_openbao("userpass\nu\np\nmy-mount", "ignored").unwrap();
        match a {
            OpenbaoAuth::Userpass { mount, .. } => assert_eq!(mount, "my-mount"),
            _ => panic!("wrong variant"),
        }
    }

    #[test]
    fn parse_openbao_token_forms() {
        assert!(matches!(
            parse_openbao("token\nabc", "").unwrap(),
            OpenbaoAuth::Token(t) if t.as_str() == "abc"
        ));
        assert!(matches!(
            parse_openbao("raw-token", "").unwrap(),
            OpenbaoAuth::Token(t) if t.as_str() == "raw-token"
        ));
    }

    #[test]
    fn parse_infisical_forms() {
        assert!(matches!(
            parse_infisical("universal-auth\nid\nsecret").unwrap(),
            InfisicalAuth::UniversalAuth { client_id, client_secret }
                if client_id.as_str() == "id" && client_secret.as_str() == "secret"
        ));
        assert!(matches!(
            parse_infisical("universal_auth\nid\nsecret").unwrap(),
            InfisicalAuth::UniversalAuth { client_id, client_secret }
                if client_id.as_str() == "id" && client_secret.as_str() == "secret"
        ));
        assert!(parse_infisical("universal-auth\nonly-id").is_none());
        assert!(matches!(
            parse_infisical("token\nabc").unwrap(),
            InfisicalAuth::Token(t) if t.as_str() == "abc"
        ));
        assert!(parse_infisical("token\n").is_none());
        assert!(matches!(
            parse_infisical("raw-token").unwrap(),
            InfisicalAuth::Token(t) if t.as_str() == "raw-token"
        ));
        assert!(parse_infisical("").is_none());
    }
}
