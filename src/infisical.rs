//! Infisical HTTP backend: direct blocking HTTP via `reqwest` (rustls-tls),
//! auth auto-detect (Universal Auth / static token / interactive prompt),
//! raw secret v3 reads, and opt-in PATCH writeback.

use crate::config::InfisicalConfig;
use crate::keyring::{self, InfisicalAuth};
use crate::secret::{secret_string, SecretString};
use anyhow::{bail, Context, Result};
use serde_json::{json, Value};
use std::time::Duration;

const OP_TIMEOUT: Duration = Duration::from_secs(10);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// Authenticated Infisical client.
pub struct InfisicalClient {
    base: String,
    workspace_id: String,
    environment: String,
    secret_path: String,
    token: SecretString,
    minted: bool,
    http: reqwest::blocking::Client,
}

impl InfisicalClient {
    fn build(
        addr: &str,
        workspace_id: &str,
        environment: &str,
        secret_path: &str,
        token: SecretString,
        minted: bool,
    ) -> Result<Self> {
        let http = reqwest::blocking::Client::builder()
            .timeout(OP_TIMEOUT)
            .connect_timeout(CONNECT_TIMEOUT)
            .build()
            .context("cannot build Infisical HTTP client")?;
        let effective_path = if secret_path.is_empty() {
            "/"
        } else {
            secret_path
        };
        Ok(InfisicalClient {
            base: addr.trim_end_matches('/').to_string(),
            workspace_id: workspace_id.to_string(),
            environment: environment.to_string(),
            secret_path: effective_path.to_string(),
            token,
            minted,
            http,
        })
    }

    /// True when the access token was minted via Universal Auth login.
    /// Static tokens and interactive tokens are never marked minted.
    pub fn minted(&self) -> bool {
        self.minted
    }

    pub fn token(&self) -> &str {
        self.token.as_str()
    }

    pub fn addr(&self) -> &str {
        &self.base
    }

    pub fn workspace_id(&self) -> &str {
        &self.workspace_id
    }

    pub fn environment(&self) -> &str {
        &self.environment
    }

    pub fn secret_path(&self) -> &str {
        &self.secret_path
    }

    /// Reconstruct an authenticated client from already-minted credentials.
    pub fn from_parts(
        addr: &str,
        workspace_id: &str,
        environment: &str,
        secret_path: &str,
        token: SecretString,
        minted: bool,
    ) -> Result<Self> {
        Self::build(addr, workspace_id, environment, secret_path, token, minted)
    }

    fn effective_secret_path<'a>(&'a self, secret_path: &'a str) -> &'a str {
        if secret_path.is_empty() {
            &self.secret_path
        } else {
            secret_path
        }
    }

    /// Fetch a raw secret (`GET /api/v3/secrets/raw/{name}`).
    pub fn fetch_secret(&self, name: &str, secret_path: &str) -> Result<SecretString> {
        let sp = self.effective_secret_path(secret_path);
        let url = format!(
            "{}/api/v3/secrets/raw/{}?workspaceId={}&environment={}&secretPath={}",
            self.base,
            percent_encode(name),
            percent_encode(&self.workspace_id),
            percent_encode(&self.environment),
            percent_encode(sp),
        );
        let resp = self
            .http
            .get(&url)
            .bearer_auth(self.token.as_str())
            .send()
            .with_context(|| format!("Infisical GET {name} failed"))?;
        let status = resp.status();
        if !status.is_success() {
            bail!("Infisical GET {name} returned HTTP {status}");
        }
        let body: Value = resp
            .json()
            .with_context(|| format!("Infisical GET {name} returned invalid JSON"))?;
        parse_secret_value(&body)
    }

    /// Update an existing raw secret (`PATCH /api/v3/secrets/raw/{name}`).
    pub fn write_secret(&self, name: &str, secret_path: &str, value: &str) -> Result<()> {
        let sp = self.effective_secret_path(secret_path);
        let url = format!("{}/api/v3/secrets/raw/{}", self.base, percent_encode(name));
        let body = json!({
            "workspaceId": self.workspace_id,
            "environment": self.environment,
            "secretPath": sp,
            "secretValue": value,
        });
        let resp = self
            .http
            .patch(&url)
            .bearer_auth(self.token.as_str())
            .json(&body)
            .send()
            .with_context(|| format!("Infisical PATCH {name} failed"))?;
        let status = resp.status();
        if !status.is_success() {
            bail!("Infisical PATCH {name} returned HTTP {status}");
        }
        Ok(())
    }
}

/// RFC 3986 unreserved percent-encoding for URL path segments and query values.
pub(crate) fn percent_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(hex_upper(b >> 4));
            out.push(hex_upper(b & 0x0f));
        }
    }
    out
}

fn hex_upper(nibble: u8) -> char {
    match nibble {
        0..=9 => (b'0' + nibble) as char,
        10..=15 => (b'A' + (nibble - 10)) as char,
        _ => unreachable!(),
    }
}

fn extract_access_token(body: &Value) -> Result<SecretString> {
    match body
        .get("accessToken")
        .and_then(|t| t.as_str())
        .filter(|t| !t.is_empty())
    {
        Some(tok) => Ok(secret_string(tok.to_string())),
        None => bail!("Infisical login response missing accessToken"),
    }
}

fn parse_secret_value(body: &Value) -> Result<SecretString> {
    match body
        .get("secret")
        .and_then(|s| s.get("secretValue"))
        .and_then(|v| v.as_str())
    {
        Some(val) => Ok(secret_string(val.to_string())),
        None => bail!("Infisical secret response missing secret.secretValue"),
    }
}

fn login_universal_auth(
    http: &reqwest::blocking::Client,
    cfg: &InfisicalConfig,
    client_id: &str,
    client_secret: &str,
) -> Result<SecretString> {
    let url = format!(
        "{}/api/v1/auth/universal-auth/login",
        cfg.addr.trim_end_matches('/')
    );
    let body = json!({
        "clientId": client_id,
        "clientSecret": client_secret,
    });
    let resp = http
        .post(&url)
        .json(&body)
        .send()
        .context("Infisical Universal Auth login failed")?;
    let status = resp.status();
    if !status.is_success() {
        bail!("Infisical Universal Auth login returned HTTP {status}");
    }
    let body: Value = resp
        .json()
        .context("Infisical Universal Auth login returned invalid JSON")?;
    extract_access_token(&body)
}

/// Authenticate to Infisical once for the session.
///
/// Keyring auto-detect: Universal Auth / static token. Any failure or missing
/// keyring entry falls back to an interactive hidden token prompt. Only
/// Universal Auth access tokens are marked minted.
pub fn authenticate(cfg: &InfisicalConfig) -> Result<InfisicalClient> {
    if cfg.addr.is_empty() {
        bail!("backend.infisical.addr is not set (required for Infisical slots)");
    }
    let http = reqwest::blocking::Client::builder()
        .timeout(OP_TIMEOUT)
        .connect_timeout(CONNECT_TIMEOUT)
        .build()
        .context("cannot build Infisical HTTP client")?;

    if cfg.keyring_enable {
        if let Some(output) = keyring::fetch(&cfg.keyring_get_bin, &cfg.keyring_entry, true) {
            match keyring::parse_infisical(&output.raw) {
                Some(InfisicalAuth::UniversalAuth {
                    client_id,
                    client_secret,
                }) => {
                    eprintln!("🔑 keyring: logging in to Infisical with Universal Auth");
                    match login_universal_auth(&http, cfg, &client_id, &client_secret) {
                        Ok(token) => {
                            return InfisicalClient::build(
                                &cfg.addr,
                                &cfg.workspace_id,
                                &cfg.environment,
                                &cfg.secret_path,
                                token,
                                true,
                            );
                        }
                        Err(_) => eprintln!(
                            "⚠️  Infisical Universal Auth login failed — falling back to interactive token prompt..."
                        ),
                    }
                }
                Some(InfisicalAuth::Token(token)) => {
                    eprintln!("🔑 keyring: using stored Infisical token");
                    return InfisicalClient::build(
                        &cfg.addr,
                        &cfg.workspace_id,
                        &cfg.environment,
                        &cfg.secret_path,
                        token,
                        false,
                    );
                }
                None => {}
            }
        }
    }

    // Interactive fallback: hidden prompt on /dev/tty (or stdin when piped).
    let token = keyring::prompt_infisical_token()?;
    InfisicalClient::build(
        &cfg.addr,
        &cfg.workspace_id,
        &cfg.environment,
        &cfg.secret_path,
        token,
        false,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn percent_encode_unreserved_and_reserved() {
        assert_eq!(percent_encode("abc-XYZ_0.9~"), "abc-XYZ_0.9~");
        assert_eq!(percent_encode("/"), "%2F");
        assert_eq!(percent_encode("/k8s/prod app"), "%2Fk8s%2Fprod%20app");
        assert_eq!(percent_encode("a+b=c&d?e"), "a%2Bb%3Dc%26d%3Fe");
    }

    #[test]
    fn parse_access_token_ok_and_errors() {
        let ok = json!({"accessToken": "inf-tok-123", "expiresIn": 7200});
        assert_eq!(extract_access_token(&ok).unwrap().as_str(), "inf-tok-123");

        let empty = json!({"accessToken": ""});
        assert!(extract_access_token(&empty).is_err());

        let missing = json!({"token": "wrong-key"});
        assert!(extract_access_token(&missing).is_err());
    }

    #[test]
    fn parse_secret_value_ok_and_errors() {
        let ok = json!({
            "secret": {
                "secretKey": "KUBECONFIG",
                "secretValue": "apiVersion: v1\nkind: Config\n"
            }
        });
        assert_eq!(
            parse_secret_value(&ok).unwrap().as_str(),
            "apiVersion: v1\nkind: Config\n"
        );

        let empty = json!({"secret": {"secretValue": ""}});
        assert_eq!(parse_secret_value(&empty).unwrap().as_str(), "");

        let null_val = json!({"secret": {"secretValue": null}});
        assert!(parse_secret_value(&null_val).is_err());

        let missing = json!({"data": {"secretValue": "nope"}});
        assert!(parse_secret_value(&missing).is_err());
    }

    #[test]
    fn parse_infisical_keyring_formats() {
        assert!(matches!(
            keyring::parse_infisical("universal-auth\ncid\ncsec").unwrap(),
            InfisicalAuth::UniversalAuth { client_id, client_secret }
                if client_id.as_str() == "cid" && client_secret.as_str() == "csec"
        ));
        assert!(matches!(
            keyring::parse_infisical("universal_auth\ncid2\ncsec2").unwrap(),
            InfisicalAuth::UniversalAuth { client_id, client_secret }
                if client_id.as_str() == "cid2" && client_secret.as_str() == "csec2"
        ));
        assert!(matches!(
            keyring::parse_infisical("token\ntok-val").unwrap(),
            InfisicalAuth::Token(t) if t.as_str() == "tok-val"
        ));
        assert!(matches!(
            keyring::parse_infisical("raw-tok").unwrap(),
            InfisicalAuth::Token(t) if t.as_str() == "raw-tok"
        ));
    }
}
