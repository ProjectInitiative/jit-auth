//! Bitwarden backend: `bw` CLI wrapper with minimal environment, tmpfs cache
//! handling, keyring 3-tier login, warm-cache reuse/unlock, fetch, and opt-in
//! `.notes` writeback.

use crate::config::BitwardenConfig;
use crate::keyring;
use crate::secret::{secret_string, SecretString};
use anyhow::{bail, Context, Result};
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use zeroize::Zeroize;

/// Authenticated Bitwarden session for one `jit-auth run` invocation.
pub struct Bitwarden {
    cfg: BitwardenConfig,
    appdata_dir: PathBuf,
    session: SecretString,
}

impl Bitwarden {
    /// Authenticate once for the session: cache guards, warm-cache reuse or
    /// unlock, hollow-cache / empty-unlock full-login fallback, optional
    /// `--sync`, and post-login sanity read.
    ///
    /// `first_slot_item` is the item of the lexicographically first Bitwarden
    /// slot, used for the positive vault-read sanity checks.
    pub fn authenticate(
        cfg: &BitwardenConfig,
        first_slot_item: &str,
        force_sync: bool,
    ) -> Result<Self> {
        let appdata_dir = appdata_dir(cfg)?;
        prepare_appdata_dir(&appdata_dir)?;
        ensure_bw_available(&cfg.bw_bin)?;

        // Hollow-cache guard: data.json without a locked/unlocked account is
        // stale; remove it so we take the full-login path.
        let data_json = appdata_dir.join("data.json");
        if data_json.exists() && !cache_has_account(cfg, &appdata_dir) {
            let _ = std::fs::remove_file(&data_json);
        }

        let session = if !data_json.exists() {
            ensure_server_url(cfg, &appdata_dir)?;
            eprintln!("📥 No vault cache yet — full login (2FA may prompt)...");
            let session = login_once(cfg, &appdata_dir).context("bw login failed")?;
            // Positive sanity read of the first Bitwarden slot.
            if !sanity_read(cfg, &appdata_dir, &session, first_slot_item) {
                eprintln!("⚠️  login produced an empty vault cache — forcing sync...");
                let _ = run_bw(
                    cfg,
                    &appdata_dir,
                    &["sync", "--session", &session],
                    &[],
                    true,
                );
                if !sanity_read(cfg, &appdata_dir, &session, first_slot_item) {
                    bail!(
                        "vault cache still empty after login+sync (check bw login / server status)"
                    );
                }
            }
            session
        } else if let Some(parent) = parent_unlocked_session(cfg, &appdata_dir) {
            // Parent already had an unlocked vault session; reuse it.
            parent
        } else {
            match unlock_once(cfg, &appdata_dir) {
                Ok(Some(s)) if !s.is_empty() => s,
                _ => {
                    eprintln!("⚠️  unlock failed — falling back to full login (2FA may prompt)...");
                    let _ = std::fs::remove_file(&data_json);
                    ensure_server_url(cfg, &appdata_dir)?;
                    login_once(cfg, &appdata_dir).context("bw login failed")?
                }
            }
        };

        if session.is_empty() {
            bail!("failed to unlock Bitwarden");
        }

        if force_sync {
            eprintln!("🔄 Syncing Bitwarden vault...");
            run_bw(
                cfg,
                &appdata_dir,
                &["sync", "--session", &session],
                &[],
                true,
            )
            .map_err(|_| anyhow::anyhow!("Bitwarden sync failed"))?;
            if !sanity_read(cfg, &appdata_dir, &session, first_slot_item) {
                bail!("vault empty after sync (sync did not populate the vault)");
            }
        }

        Ok(Bitwarden {
            cfg: cfg.clone(),
            appdata_dir,
            session,
        })
    }

    /// Reconstruct an authenticated Bitwarden client from an existing session.
    pub fn from_parts(cfg: BitwardenConfig, appdata_dir: PathBuf, session: SecretString) -> Self {
        Bitwarden {
            cfg,
            appdata_dir,
            session,
        }
    }

    pub fn config(&self) -> &BitwardenConfig {
        &self.cfg
    }

    pub fn appdata_dir(&self) -> &Path {
        &self.appdata_dir
    }

    pub fn session(&self) -> &str {
        self.session.as_str()
    }

    /// Fetch one Bitwarden slot's notes once. Empty output is fatal.
    pub fn fetch_notes(&self, item: &str) -> Result<SecretString> {
        let out = run_bw(
            &self.cfg,
            &self.appdata_dir,
            &["get", "notes", item, "--session", &self.session],
            &[],
            false,
        )
        .with_context(|| format!("failed to retrieve item from Bitwarden ({item})"))?;
        if out.is_empty() {
            bail!("failed to retrieve item from Bitwarden (empty): {item}");
        }
        Ok(secret_string(out))
    }

    /// Opt-in writeback: replace `.notes` on the item and edit it. Failures
    /// warn and leave the remote unchanged.
    pub fn write_notes(&self, item: &str, new_content: &str) -> bool {
        match self.try_write_notes(item, new_content) {
            Ok(()) => {
                eprintln!("💾 writeback: updated item in Bitwarden ({item})");
                true
            }
            Err(e) => {
                eprintln!(
                    "⚠️  writeback: Bitwarden edit failed for item '{item}' ({e}) — remote left unchanged"
                );
                false
            }
        }
    }

    fn try_write_notes(&self, item: &str, new_content: &str) -> Result<()> {
        let item_json = run_bw(
            &self.cfg,
            &self.appdata_dir,
            &["get", "item", item, "--session", &self.session],
            &[],
            true,
        )
        .context("could not load Bitwarden item")?;
        let mut value: serde_json::Value =
            serde_json::from_str(&item_json).context("invalid Bitwarden item JSON")?;
        let item_id = value
            .get("id")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .ok_or_else(|| anyhow::anyhow!("Bitwarden item has no id"))?;
        value
            .as_object_mut()
            .ok_or_else(|| anyhow::anyhow!("Bitwarden item is not an object"))?
            .insert(
                "notes".to_string(),
                serde_json::Value::String(new_content.to_string()),
            );
        let updated = serde_json::to_string(&value)?;
        let encoded = run_bw_with_stdin(
            &self.cfg,
            &self.appdata_dir,
            &["encode"],
            &[],
            &updated,
            true,
        )
        .context("bw encode failed")?;
        let encoded = encoded.trim_end_matches(['\r', '\n']);
        run_bw_with_stdin(
            &self.cfg,
            &self.appdata_dir,
            &["edit", "item", &item_id, "--session", &self.session],
            &[],
            encoded,
            true,
        )
        .context("bw edit item failed")?;
        Ok(())
    }
}

/// Default appdata dir: `/run/user/<uid>/bitwarden`.
fn default_appdata_dir() -> PathBuf {
    let uid = unsafe { libc::getuid() };
    PathBuf::from(format!("/run/user/{uid}/bitwarden"))
}

fn appdata_dir(cfg: &BitwardenConfig) -> Result<PathBuf> {
    match &cfg.appdata_dir {
        Some(dir) if !dir.is_empty() => Ok(PathBuf::from(dir)),
        _ => Ok(default_appdata_dir()),
    }
}

fn prepare_appdata_dir(dir: &Path) -> Result<()> {
    std::fs::create_dir_all(dir).with_context(|| {
        format!(
            "cannot create tmpfs vault cache dir {} (is /run/user/<uid> mounted?)",
            dir.display()
        )
    })?;
    let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
    Ok(())
}

fn ensure_server_url(cfg: &BitwardenConfig, appdata_dir: &Path) -> Result<()> {
    if cfg.server_url.is_empty() {
        return Ok(());
    }
    run_bw(
        cfg,
        appdata_dir,
        &["config", "server", &cfg.server_url],
        &[],
        true,
    )
    .with_context(|| {
        format!(
            "failed to configure Bitwarden server URL ({})",
            cfg.server_url
        )
    })?;
    Ok(())
}

fn ensure_bw_available(bw_bin: &str) -> Result<()> {
    if bw_bin.contains('/') {
        if Path::new(bw_bin).is_file() {
            return Ok(());
        }
        bail!("bitwarden CLI (bw) not found: {bw_bin}");
    }
    let found = std::env::var_os("PATH")
        .map(|paths| std::env::split_paths(&paths).any(|d| d.join(bw_bin).is_file()))
        .unwrap_or(false);
    if found {
        Ok(())
    } else {
        bail!("bitwarden CLI (bw) not found in PATH")
    }
}

/// Minimal environment for `bw` children: PATH, HOME, appdata dir, plus
/// scoped credential variables. `env_clear`-then-explicit.
fn base_command(cfg: &BitwardenConfig, appdata_dir: &Path) -> Command {
    let mut cmd = Command::new(&cfg.bw_bin);
    cmd.env_clear();
    if let Some(path) = std::env::var_os("PATH") {
        cmd.env("PATH", path);
    }
    if let Some(home) = std::env::var_os("HOME") {
        cmd.env("HOME", home);
    }
    cmd.env("BITWARDENCLI_APPDATA_DIR", appdata_dir);
    cmd
}

fn run_bw(
    cfg: &BitwardenConfig,
    appdata_dir: &Path,
    args: &[&str],
    extra_env: &[(&str, &str)],
    quiet_stderr: bool,
) -> Result<String> {
    run_bw_with_stdin(cfg, appdata_dir, args, extra_env, "", quiet_stderr)
}

fn run_bw_with_stdin(
    cfg: &BitwardenConfig,
    appdata_dir: &Path,
    args: &[&str],
    extra_env: &[(&str, &str)],
    stdin_data: &str,
    quiet_stderr: bool,
) -> Result<String> {
    let mut cmd = base_command(cfg, appdata_dir);
    cmd.args(args);
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    cmd.stdin(Stdio::piped());
    cmd.stdout(Stdio::piped());
    if quiet_stderr {
        cmd.stderr(Stdio::null());
    } else {
        cmd.stderr(Stdio::inherit());
    }
    let mut child = cmd.spawn().context("cannot spawn bw")?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(stdin_data.as_bytes())?;
    }
    let output = child.wait_with_output().context("bw wait failed")?;
    if !output.status.success() {
        bail!("bw {} exited with {}", args.join(" "), output.status);
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// True when `data.json` exists and `bw status` reports locked/unlocked.
fn cache_has_account(cfg: &BitwardenConfig, appdata_dir: &Path) -> bool {
    let status = match run_bw(cfg, appdata_dir, &["status"], &[], true) {
        Ok(s) => s,
        Err(_) => return false,
    };
    status_is_account(&status)
}

fn status_is_account(status_json: &str) -> bool {
    if let Ok(v) = serde_json::from_str::<serde_json::Value>(status_json) {
        if let Some(s) = v.get("status").and_then(|s| s.as_str()) {
            return s == "locked" || s == "unlocked";
        }
    }
    status_json.contains("\"locked\"") || status_json.contains("\"unlocked\"")
}

/// Reuse a parent `BW_SESSION` when `bw status --session` says unlocked.
fn parent_unlocked_session(cfg: &BitwardenConfig, appdata_dir: &Path) -> Option<SecretString> {
    let parent = std::env::var("BW_SESSION").ok()?;
    if parent.is_empty() {
        return None;
    }
    let parent = secret_string(parent);
    let status = run_bw(
        cfg,
        appdata_dir,
        &["status", "--session", &parent],
        &[],
        true,
    )
    .ok()?;
    if status_is_unlocked(&status) {
        Some(parent)
    } else {
        None
    }
}

fn status_is_unlocked(status_json: &str) -> bool {
    if let Ok(v) = serde_json::from_str::<serde_json::Value>(status_json) {
        return v.get("status").and_then(|s| s.as_str()) == Some("unlocked");
    }
    status_json.contains("\"unlocked\"")
}

/// Positive vault-read sanity check for the first Bitwarden slot.
fn sanity_read(cfg: &BitwardenConfig, appdata_dir: &Path, session: &str, item: &str) -> bool {
    if item.is_empty() {
        return true;
    }
    matches!(
        run_bw(
            cfg,
            appdata_dir,
            &["get", "notes", item, "--session", session],
            &[],
            true,
        ),
        Ok(out) if !out.is_empty()
    )
}

/// One-shot login with 3-tier fallback from a single keyring call.
fn login_once(cfg: &BitwardenConfig, appdata_dir: &Path) -> Result<SecretString> {
    if cfg.keyring_enable {
        if let Some(output) = keyring::fetch(&cfg.keyring_get_bin, &cfg.keyring_entry, true) {
            if let Some(creds) = keyring::parse_bitwarden(&output.raw) {
                if let (Some(cid), Some(csec)) =
                    (creds.client_id.as_ref(), creds.client_secret.as_ref())
                {
                    eprintln!("🔑 keyring: logging in with Bitwarden API key (no 2FA)");
                    let login_ok = run_bw(
                        cfg,
                        appdata_dir,
                        &["login", "--apikey"],
                        &[("BW_CLIENTID", cid), ("BW_CLIENTSECRET", csec)],
                        true,
                    )
                    .is_ok();
                    if login_ok {
                        if let Some(pw) = creds.password.as_ref() {
                            let unlocked = run_bw(
                                cfg,
                                appdata_dir,
                                &["unlock", "--passwordenv", "BW_PASSWORD", "--raw"],
                                &[("BW_PASSWORD", pw)],
                                false,
                            );
                            if let Ok(session) = unlocked {
                                let trimmed = session.trim_end_matches(['\r', '\n']).to_string();
                                if !trimmed.is_empty() {
                                    return Ok(secret_string(trimmed));
                                }
                            }
                        }
                        eprintln!(
                            "⚠️  unlock after API key login failed — falling back to interactive login..."
                        );
                        return interactive_login(cfg, appdata_dir);
                    }
                    eprintln!("⚠️  API key login failed — trying email/password + 2FA fallback...");
                }
                if let (Some(email), Some(pw)) = (creds.email.as_ref(), creds.password.as_ref()) {
                    eprintln!("🔑 keyring: using stored Bitwarden email/password (2FA may prompt)");
                    let result = run_bw(
                        cfg,
                        appdata_dir,
                        &["login", email, "--passwordenv", "BW_PASSWORD", "--raw"],
                        &[("BW_PASSWORD", pw)],
                        false,
                    );
                    if let Ok(session) = result {
                        let trimmed = session.trim_end_matches(['\r', '\n']).to_string();
                        if !trimmed.is_empty() {
                            return Ok(secret_string(trimmed));
                        }
                    }
                    eprintln!(
                        "⚠️  keyring email/password login failed — falling back to interactive login..."
                    );
                }
            }
        }
    }
    interactive_login(cfg, appdata_dir)
}

fn interactive_login(cfg: &BitwardenConfig, appdata_dir: &Path) -> Result<SecretString> {
    let session = run_bw(cfg, appdata_dir, &["login", "--raw"], &[], false)?;
    let trimmed = session.trim_end_matches(['\r', '\n']).to_string();
    if trimmed.is_empty() {
        bail!("bw login produced no session key");
    }
    Ok(secret_string(trimmed))
}

/// One-shot unlock: keyring password via `--passwordenv`, else interactive.
/// Returns `Ok(None)` on an empty session key (rc=0, no stdout).
fn unlock_once(cfg: &BitwardenConfig, appdata_dir: &Path) -> Result<Option<SecretString>> {
    if cfg.keyring_enable {
        if let Some(output) = keyring::fetch(&cfg.keyring_get_bin, &cfg.keyring_entry, true) {
            if let Some(creds) = keyring::parse_bitwarden(&output.raw) {
                if let Some(pw) = creds.password.as_ref() {
                    eprintln!("🔑 keyring: using stored Bitwarden password");
                    let result = run_bw(
                        cfg,
                        appdata_dir,
                        &["unlock", "--passwordenv", "BW_PASSWORD", "--raw"],
                        &[("BW_PASSWORD", pw)],
                        false,
                    );
                    if let Ok(session) = result {
                        let trimmed = session.trim_end_matches(['\r', '\n']).to_string();
                        if !trimmed.is_empty() {
                            return Ok(Some(secret_string(trimmed)));
                        }
                        return Ok(None);
                    }
                    eprintln!(
                        "⚠️  keyring unlock attempt failed — falling back to interactive unlock..."
                    );
                }
            }
        }
    }
    let session = run_bw(cfg, appdata_dir, &["unlock", "--raw"], &[], false)?;
    let mut trimmed = session.trim_end_matches(['\r', '\n']).to_string();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let out = secret_string(trimmed.clone());
    trimmed.zeroize();
    Ok(Some(out))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_locked_or_unlocked_is_account() {
        assert!(status_is_account(r#"{"status":"locked"}"#));
        assert!(status_is_account(r#"{"status":"unlocked"}"#));
        assert!(!status_is_account(r#"{"status":"unauthenticated"}"#));
    }

    #[test]
    fn status_unlocked_detection() {
        assert!(status_is_unlocked(r#"{"status":"unlocked"}"#));
        assert!(!status_is_unlocked(r#"{"status":"locked"}"#));
    }
}
