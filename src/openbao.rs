//! OpenBao HTTP backend: direct blocking HTTP via `reqwest` (rustls-tls),
//! auth auto-detect (AppRole/userpass/static token/interactive), KV v1 & v2
//! reads without preflight, opt-in KV v2 CAS writeback, and token self-revoke.

use crate::config::OpenbaoConfig;
use crate::keyring::{self, OpenbaoAuth};
use crate::secret::{secret_string, SecretString};
use anyhow::{bail, Context, Result};
use serde_json::{json, Map, Value};
use std::time::Duration;

const OP_TIMEOUT: Duration = Duration::from_secs(10);
const REVOKE_TIMEOUT: Duration = Duration::from_secs(5);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// A fetched OpenBao slot: the field value plus the full logical data map and
/// KV v2 version (absent for KV v1) needed for writeback.
#[derive(Debug)]
pub struct FetchedSlot {
    pub value: SecretString,
    pub data: Map<String, Value>,
    pub version: Option<u64>,
}

/// Authenticated OpenBao client.
pub struct OpenbaoClient {
    base: String,
    namespace: String,
    token: SecretString,
    minted: bool,
    http: reqwest::blocking::Client,
    http_short: reqwest::blocking::Client,
}

impl OpenbaoClient {
    fn build(addr: &str, namespace: &str, token: SecretString, minted: bool) -> Result<Self> {
        let http = reqwest::blocking::Client::builder()
            .timeout(OP_TIMEOUT)
            .connect_timeout(CONNECT_TIMEOUT)
            .build()
            .context("cannot build OpenBao HTTP client")?;
        let http_short = reqwest::blocking::Client::builder()
            .timeout(REVOKE_TIMEOUT)
            .connect_timeout(CONNECT_TIMEOUT)
            .build()
            .context("cannot build OpenBao HTTP client")?;
        Ok(OpenbaoClient {
            base: addr.trim_end_matches('/').to_string(),
            namespace: namespace.to_string(),
            token,
            minted,
            http,
            http_short,
        })
    }

    /// True when the token was minted via AppRole/userpass login (eligible for
    /// revoke on exit). Static tokens and interactive tokens are never minted.
    pub fn minted(&self) -> bool {
        self.minted
    }

    pub fn token(&self) -> &str {
        self.token.as_str()
    }

    pub fn addr(&self) -> &str {
        &self.base
    }

    pub fn namespace(&self) -> &str {
        &self.namespace
    }

    /// Reconstruct an authenticated client from already-minted credentials.
    pub fn from_parts(
        addr: &str,
        namespace: &str,
        token: SecretString,
        minted: bool,
    ) -> Result<Self> {
        Self::build(addr, namespace, token, minted)
    }

    fn url(&self, path: &str) -> String {
        format!("{}/v1/{}", self.base, path.trim_start_matches('/'))
    }

    fn add_headers(
        &self,
        req: reqwest::blocking::RequestBuilder,
    ) -> reqwest::blocking::RequestBuilder {
        let req = req.header("X-Vault-Token", self.token.as_str());
        if self.namespace.is_empty() {
            req
        } else {
            req.header("X-Vault-Namespace", &self.namespace)
        }
    }

    /// `GET /v1/<path>` returning the raw JSON body.
    pub fn get_raw(&self, path: &str) -> Result<Value> {
        let url = self.url(path);
        let req = self.add_headers(self.http.get(&url));
        let resp = req
            .send()
            .with_context(|| format!("OpenBao GET {path} failed"))?;
        let status = resp.status();
        if !status.is_success() {
            bail!("OpenBao GET {path} returned HTTP {status}");
        }
        resp.json::<Value>()
            .with_context(|| format!("OpenBao GET {path} returned invalid JSON"))
    }

    /// Fetch a field from a KV v1 or v2 path, capturing the logical data map
    /// and KV v2 version for writeback.
    pub fn fetch_field(&self, path: &str, field: &str) -> Result<FetchedSlot> {
        let root = self.get_raw(path)?;
        parse_slot(&root, field)
    }

    /// Opt-in writeback: KV v2 uses CAS with the captured version and preserves
    /// sibling keys; KV v1 posts the merged map directly.
    pub fn write_field(
        &self,
        path: &str,
        field: &str,
        new_value: &str,
        data: &Map<String, Value>,
        version: Option<u64>,
    ) -> Result<()> {
        let url = self.url(path);
        let mut merged = data.clone();
        merged.insert(field.to_string(), Value::String(new_value.to_string()));
        let body = match version {
            Some(ver) => json!({
                "options": {"cas": ver},
                "data": Value::Object(merged),
            }),
            None => Value::Object(merged),
        };
        let req = self.add_headers(self.http.post(&url)).json(&body);
        let resp = req
            .send()
            .with_context(|| format!("OpenBao write {path} failed"))?;
        let status = resp.status();
        if !status.is_success() {
            bail!("OpenBao write {path} returned HTTP {status}");
        }
        Ok(())
    }

    /// Best-effort token self-revoke (`POST /v1/auth/token/revoke-self`).
    pub fn revoke_self(&self) -> Result<()> {
        let url = self.url("auth/token/revoke-self");
        let req = self.add_headers(self.http_short.post(&url));
        let resp = req.send().context("OpenBao revoke-self request failed")?;
        let status = resp.status();
        if !status.is_success() {
            bail!("OpenBao revoke-self returned HTTP {status}");
        }
        Ok(())
    }
}

/// Extract the logical data map from a KV v1/v2 response:
/// `(.data.data // .data)`.
fn extract_logical(root: &Value) -> Option<&Map<String, Value>> {
    let data = root.get("data")?;
    let logical = match data.get("data") {
        Some(v) if !v.is_null() => v,
        _ => data,
    };
    logical.as_object()
}

/// Extract KV v2 version from `.data.metadata.version` (absent for v1).
fn extract_version(root: &Value) -> Option<u64> {
    root.get("data")?
        .get("metadata")?
        .get("version")
        .and_then(|v| {
            v.as_u64()
                .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
        })
}

/// Parse a fetched JSON response into a `FetchedSlot`. Errors with
/// `missing field: <field>` when the field is absent or null.
fn parse_slot(root: &Value, field: &str) -> Result<FetchedSlot> {
    let map = extract_logical(root).cloned().unwrap_or_default();
    let value = match map.get(field) {
        Some(v) if !v.is_null() => match v {
            Value::String(s) => s.clone(),
            other => serde_json::to_string(other)?,
        },
        _ => bail!("missing field: {field}"),
    };
    Ok(FetchedSlot {
        value: secret_string(value),
        data: map,
        version: extract_version(root),
    })
}

fn base_headers(
    cfg: &OpenbaoConfig,
    req: reqwest::blocking::RequestBuilder,
) -> reqwest::blocking::RequestBuilder {
    if cfg.namespace.is_empty() {
        req
    } else {
        req.header("X-Vault-Namespace", &cfg.namespace)
    }
}

fn login_approle(
    http: &reqwest::blocking::Client,
    cfg: &OpenbaoConfig,
    mount: &str,
    role_id: &str,
    secret_id: &str,
) -> Result<SecretString> {
    let url = format!("{}/v1/auth/{}/login", cfg.addr.trim_end_matches('/'), mount);
    let body = json!({"role_id": role_id, "secret_id": secret_id});
    let resp = base_headers(cfg, http.post(&url))
        .json(&body)
        .send()
        .with_context(|| format!("OpenBao AppRole login failed ({mount})"))?;
    let status = resp.status();
    if !status.is_success() {
        bail!("OpenBao AppRole login returned HTTP {status}");
    }
    let body: Value = resp
        .json()
        .context("OpenBao AppRole login returned invalid JSON")?;
    extract_client_token(&body)
}

fn login_userpass(
    http: &reqwest::blocking::Client,
    cfg: &OpenbaoConfig,
    mount: &str,
    username: &str,
    password: &str,
) -> Result<SecretString> {
    let url = format!(
        "{}/v1/auth/{}/login/{}",
        cfg.addr.trim_end_matches('/'),
        mount,
        username
    );
    let body = json!({"password": password});
    let resp = base_headers(cfg, http.post(&url))
        .json(&body)
        .send()
        .with_context(|| format!("OpenBao userpass login failed ({mount})"))?;
    let status = resp.status();
    if !status.is_success() {
        bail!("OpenBao userpass login returned HTTP {status}");
    }
    let body: Value = resp
        .json()
        .context("OpenBao userpass login returned invalid JSON")?;
    extract_client_token(&body)
}

fn extract_client_token(body: &Value) -> Result<SecretString> {
    match body
        .get("auth")
        .and_then(|a| a.get("client_token"))
        .and_then(|t| t.as_str())
        .filter(|t| !t.is_empty())
    {
        Some(tok) => Ok(secret_string(tok.to_string())),
        None => bail!("OpenBao login response missing auth.client_token"),
    }
}

/// Authenticate to OpenBao once for the session.
///
/// Keyring auto-detect: AppRole / userpass / static token. Any failure or
/// missing keyring entry falls back to an interactive hidden token prompt.
/// Only AppRole/userpass tokens are marked minted.
pub fn authenticate(cfg: &OpenbaoConfig) -> Result<OpenbaoClient> {
    if cfg.addr.is_empty() {
        bail!("backend.openbao.addr is not set (required for OpenBao slots)");
    }
    let http = reqwest::blocking::Client::builder()
        .timeout(OP_TIMEOUT)
        .connect_timeout(CONNECT_TIMEOUT)
        .build()
        .context("cannot build OpenBao HTTP client")?;

    if cfg.keyring_enable {
        if let Some(output) = keyring::fetch(&cfg.keyring_get_bin, &cfg.keyring_entry, true) {
            match keyring::parse_openbao(&output.raw, &cfg.auth_mount) {
                Some(OpenbaoAuth::AppRole {
                    role_id,
                    secret_id,
                    mount,
                }) => {
                    eprintln!("🔑 keyring: logging in to OpenBao with AppRole ({mount})");
                    match login_approle(&http, cfg, &mount, &role_id, &secret_id) {
                        Ok(token) => return OpenbaoClient::build(&cfg.addr, &cfg.namespace, token, true),
                        Err(_) => eprintln!(
                            "⚠️  OpenBao AppRole login failed — falling back to interactive token prompt..."
                        ),
                    }
                }
                Some(OpenbaoAuth::Userpass {
                    username,
                    password,
                    mount,
                }) => {
                    eprintln!("🔑 keyring: logging in to OpenBao with userpass ({mount})");
                    match login_userpass(&http, cfg, &mount, &username, &password) {
                        Ok(token) => return OpenbaoClient::build(&cfg.addr, &cfg.namespace, token, true),
                        Err(_) => eprintln!(
                            "⚠️  OpenBao userpass login failed — falling back to interactive token prompt..."
                        ),
                    }
                }
                Some(OpenbaoAuth::Token(token)) => {
                    eprintln!("🔑 keyring: using stored OpenBao token");
                    return OpenbaoClient::build(&cfg.addr, &cfg.namespace, token, false);
                }
                None => {}
            }
        }
    }

    // Interactive fallback: hidden prompt on /dev/tty (or stdin when piped).
    let token = keyring::prompt_openbao_token()?;
    OpenbaoClient::build(&cfg.addr, &cfg.namespace, token, false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_kv_v2_field_and_version() {
        let root = json!({
            "data": {
                "data": {"config": "hello", "keep": "yes"},
                "metadata": {"version": 7}
            }
        });
        let slot = parse_slot(&root, "config").unwrap();
        assert_eq!(slot.value.as_str(), "hello");
        assert_eq!(slot.version, Some(7));
        assert_eq!(slot.data.get("keep").and_then(|v| v.as_str()), Some("yes"));
    }

    #[test]
    fn parse_kv_v1_field_no_version() {
        let root = json!({"data": {"config": "v1-config", "other": 1}});
        let slot = parse_slot(&root, "config").unwrap();
        assert_eq!(slot.value.as_str(), "v1-config");
        assert_eq!(slot.version, None);
        assert_eq!(slot.data.len(), 2);
    }

    #[test]
    fn missing_field_errors() {
        let root = json!({"data": {"data": {"config": "x"}, "metadata": {"version": 1}}});
        let err = parse_slot(&root, "absent").unwrap_err();
        assert!(err.to_string().contains("missing field: absent"));
    }

    #[test]
    fn null_field_errors() {
        let root = json!({"data": {"config": null}});
        let err = parse_slot(&root, "config").unwrap_err();
        assert!(err.to_string().contains("missing field: config"));
    }

    #[test]
    fn non_string_field_serialized() {
        let root = json!({"data": {"n": 42}});
        let slot = parse_slot(&root, "n").unwrap();
        assert_eq!(slot.value.as_str(), "42");
    }
}
