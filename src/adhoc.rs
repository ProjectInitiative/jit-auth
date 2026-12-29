//! Ad-hoc one-off credential commands: `jit-auth get` and `jit-auth exec`.
//!
//! Fetches individual secrets by spec without requiring configured `[slots]`
//! or `[apps]`, reusing the existing `config`, `secret`, `broker`,
//! `bitwarden`, `openbao`, and `infisical` modules.

use crate::bitwarden::Bitwarden;
use crate::broker::{harden_process, MemfdStore, SecretStore};
use crate::config::{self, load_config, resolve_config_path, Config};
use crate::infisical::{self, InfisicalClient};
use crate::local;
use crate::openbao::{self, OpenbaoClient};
use crate::secret::{secret_string, strip_trailing_newlines, SecretString};
use crate::session::FORBIDDEN_ENV;
use anyhow::{anyhow, bail, Context, Result};
use std::io::Write;
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::os::unix::process::ExitStatusExt;
use std::path::PathBuf;
use std::process::Command;

const VALID_SPEC_FORMATS: &str = "valid formats: bw:<item>, bao:<path>#<field>, bao-self, infisical:<name>, infisical:<secretPath>#<name>, infisical-self, keyring:<entry>, passage:<entry>, fido2-keyring:<entry>";

/// Parsed ad-hoc secret specification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdhocSpec {
    Bitwarden {
        item: String,
    },
    Openbao {
        path: String,
        field: String,
    },
    OpenbaoSelf,
    Infisical {
        secret_path: Option<String>,
        name: String,
    },
    InfisicalSelf,
    Keyring {
        entry: String,
    },
}

/// Options for `jit-auth get`.
#[derive(Debug, Clone, Default)]
pub struct GetOptions {
    pub config_path: Option<PathBuf>,
    pub sync: bool,
}

/// Options for `jit-auth exec`.
#[derive(Debug, Clone, Default)]
pub struct ExecOptions {
    pub env: Vec<String>,
    pub fd: Vec<String>,
    pub config_path: Option<PathBuf>,
    pub sync: bool,
}

/// Parse an ad-hoc secret spec string.
pub fn parse_spec(raw: &str) -> Result<AdhocSpec> {
    if raw == "bao-self" {
        return Ok(AdhocSpec::OpenbaoSelf);
    }
    if raw == "infisical-self" {
        return Ok(AdhocSpec::InfisicalSelf);
    }
    if let Some(item) = raw.strip_prefix("bw:") {
        if item.is_empty() || item == "REPLACE-ME" {
            bail!("invalid Bitwarden spec '{raw}': item cannot be empty or REPLACE-ME ({VALID_SPEC_FORMATS})");
        }
        return Ok(AdhocSpec::Bitwarden {
            item: item.to_string(),
        });
    }
    if let Some(rest) = raw.strip_prefix("bao:") {
        let Some((path, field)) = rest.split_once('#') else {
            bail!("invalid OpenBao spec '{raw}': missing '#<field>' ({VALID_SPEC_FORMATS})");
        };
        if path.is_empty() || path == "REPLACE-ME" {
            bail!("invalid OpenBao spec '{raw}': path cannot be empty or REPLACE-ME ({VALID_SPEC_FORMATS})");
        }
        if field.is_empty() || field == "REPLACE-ME" {
            bail!("invalid OpenBao spec '{raw}': field cannot be empty or REPLACE-ME ({VALID_SPEC_FORMATS})");
        }
        return Ok(AdhocSpec::Openbao {
            path: path.to_string(),
            field: field.to_string(),
        });
    }
    if let Some(rest) = raw.strip_prefix("infisical:") {
        if let Some((secret_path, name)) = rest.split_once('#') {
            if secret_path.is_empty() || secret_path == "REPLACE-ME" {
                bail!("invalid Infisical spec '{raw}': secret path cannot be empty or REPLACE-ME ({VALID_SPEC_FORMATS})");
            }
            if name.is_empty() || name == "REPLACE-ME" {
                bail!("invalid Infisical spec '{raw}': secret name cannot be empty or REPLACE-ME ({VALID_SPEC_FORMATS})");
            }
            return Ok(AdhocSpec::Infisical {
                secret_path: Some(secret_path.to_string()),
                name: name.to_string(),
            });
        }
        if rest.is_empty() || rest == "REPLACE-ME" {
            bail!("invalid Infisical spec '{raw}': secret name cannot be empty or REPLACE-ME ({VALID_SPEC_FORMATS})");
        }
        return Ok(AdhocSpec::Infisical {
            secret_path: None,
            name: rest.to_string(),
        });
    }
    if let Some(entry) = raw
        .strip_prefix("keyring:")
        .or_else(|| raw.strip_prefix("passage:"))
        .or_else(|| raw.strip_prefix("fido2-keyring:"))
    {
        if entry.is_empty() || entry == "REPLACE-ME" {
            bail!("invalid keyring spec '{raw}': entry cannot be empty or REPLACE-ME ({VALID_SPEC_FORMATS})");
        }
        return Ok(AdhocSpec::Keyring {
            entry: entry.to_string(),
        });
    }
    bail!("invalid secret spec '{raw}' ({VALID_SPEC_FORMATS})")
}

/// Parse a `VAR=SPEC` binding used by `jit-auth exec --env` / `--fd`.
pub fn parse_binding(raw: &str) -> Result<(String, AdhocSpec)> {
    let (var, spec_raw) = raw.split_once('=').ok_or_else(|| {
        anyhow!("invalid binding '{raw}': expected VAR=SPEC ({VALID_SPEC_FORMATS})")
    })?;
    if !config::is_valid_env_var(var) {
        bail!("invalid env var name '{var}' (must match ^[A-Za-z_][A-Za-z0-9_]*$)");
    }
    let spec = parse_spec(spec_raw)?;
    Ok((var.to_string(), spec))
}

/// Validate only the backend config required by `spec` (unrelated slots or
/// unconfigured backends in `config.toml` do not block ad-hoc calls).
fn validate_backend_for_spec(cfg: &Config, spec: &AdhocSpec) -> Result<()> {
    match spec {
        AdhocSpec::Bitwarden { .. } => {
            if cfg.backend.bitwarden.bw_bin.is_empty() {
                bail!("backend.bitwarden.bw_bin is empty");
            }
        }
        AdhocSpec::Openbao { .. } | AdhocSpec::OpenbaoSelf => {
            if cfg.backend.openbao.addr.is_empty() || cfg.backend.openbao.addr == "REPLACE-ME" {
                bail!("backend.openbao.addr is not set (required for OpenBao specs)");
            }
        }
        AdhocSpec::Infisical { .. } => {
            if cfg.backend.infisical.addr.is_empty() || cfg.backend.infisical.addr == "REPLACE-ME" {
                bail!("backend.infisical.addr is not set (required for Infisical specs)");
            }
            if cfg.backend.infisical.workspace_id.is_empty()
                || cfg.backend.infisical.workspace_id == "REPLACE-ME"
            {
                bail!("backend.infisical.workspace_id is not set (required for Infisical specs)");
            }
            if cfg.backend.infisical.environment.is_empty()
                || cfg.backend.infisical.environment == "REPLACE-ME"
            {
                bail!("backend.infisical.environment is not set (required for Infisical specs)");
            }
        }
        AdhocSpec::InfisicalSelf => {
            if cfg.backend.infisical.addr.is_empty() || cfg.backend.infisical.addr == "REPLACE-ME" {
                bail!("backend.infisical.addr is not set (required for Infisical specs)");
            }
        }
        AdhocSpec::Keyring { .. } => {
            if cfg.backend.keyring.get_bin.is_empty() {
                bail!("backend.keyring.get_bin is empty");
            }
        }
    }
    Ok(())
}

/// Lazily authenticated backends for one ad-hoc command. Revokes any minted
/// OpenBao token on drop so error/spawn-failure paths still clean up.
struct AuthCache {
    bitwarden: Option<Bitwarden>,
    openbao: Option<OpenbaoClient>,
    infisical: Option<InfisicalClient>,
    revoke_on_exit: bool,
}

impl AuthCache {
    fn new(revoke_on_exit: bool) -> Self {
        AuthCache {
            bitwarden: None,
            openbao: None,
            infisical: None,
            revoke_on_exit,
        }
    }

    fn ensure_bitwarden(
        &mut self,
        cfg: &Config,
        first_item: &str,
        sync: bool,
    ) -> Result<&Bitwarden> {
        if self.bitwarden.is_none() {
            self.bitwarden = Some(Bitwarden::authenticate(
                &cfg.backend.bitwarden,
                first_item,
                sync,
            )?);
        }
        Ok(self.bitwarden.as_ref().expect("bitwarden authenticated"))
    }

    fn ensure_openbao(&mut self, cfg: &Config) -> Result<&OpenbaoClient> {
        if self.openbao.is_none() {
            self.openbao = Some(openbao::authenticate(&cfg.backend.openbao)?);
        }
        Ok(self.openbao.as_ref().expect("openbao authenticated"))
    }

    fn ensure_infisical(&mut self, cfg: &Config) -> Result<&InfisicalClient> {
        if self.infisical.is_none() {
            self.infisical = Some(infisical::authenticate(&cfg.backend.infisical)?);
        }
        Ok(self.infisical.as_ref().expect("infisical authenticated"))
    }

    fn fetch(
        &mut self,
        cfg: &Config,
        spec: &AdhocSpec,
        first_bw_item: &str,
        sync: bool,
    ) -> Result<SecretString> {
        match spec {
            AdhocSpec::Bitwarden { item } => {
                let bw = self.ensure_bitwarden(cfg, first_bw_item, sync)?;
                bw.fetch_notes(item)
            }
            AdhocSpec::Openbao { path, field } => {
                let bao = self.ensure_openbao(cfg)?;
                let fetched = bao.fetch_field(path, field).with_context(|| {
                    format!("failed to retrieve field '{field}' from OpenBao ({path})")
                })?;
                Ok(fetched.value)
            }
            AdhocSpec::OpenbaoSelf => {
                let bao = self.ensure_openbao(cfg)?;
                Ok(secret_string(bao.token().to_string()))
            }
            AdhocSpec::Infisical { secret_path, name } => {
                let inf = self.ensure_infisical(cfg)?;
                let sp = secret_path
                    .as_deref()
                    .unwrap_or(cfg.backend.infisical.secret_path.as_str());
                inf.fetch_secret(name, sp).with_context(|| {
                    format!("failed to retrieve secret '{name}' from Infisical ({sp})")
                })
            }
            AdhocSpec::InfisicalSelf => {
                let inf = self.ensure_infisical(cfg)?;
                Ok(secret_string(inf.token().to_string()))
            }
            AdhocSpec::Keyring { entry } => {
                local::fetch_keyring(&cfg.backend.keyring.get_bin, entry)
            }
        }
    }
}

impl Drop for AuthCache {
    fn drop(&mut self) {
        if let Some(bao) = &self.openbao {
            if bao.minted() && self.revoke_on_exit {
                if let Err(e) = bao.revoke_self() {
                    eprintln!("⚠️  OpenBao token revoke failed: {e}");
                }
            }
        }
    }
}

fn clear_cloexec(fd: RawFd) -> Result<()> {
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    if flags < 0 {
        return Err(std::io::Error::last_os_error()).context("failed to read fd flags");
    }
    if unsafe { libc::fcntl(fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC) } < 0 {
        return Err(std::io::Error::last_os_error()).context("failed to clear FD_CLOEXEC");
    }
    Ok(())
}

/// `jit-auth get <spec>`: fetch one secret and write its raw bytes to stdout.
pub fn get(spec_raw: &str, opts: &GetOptions) -> Result<()> {
    harden_process()?;
    let spec = parse_spec(spec_raw)?;
    let config_path = resolve_config_path(opts.config_path.as_deref())?;
    let cfg = load_config(&config_path)?;
    validate_backend_for_spec(&cfg, &spec)?;

    let first_bw_item = match &spec {
        AdhocSpec::Bitwarden { item } => item.as_str(),
        _ => "",
    };

    let mut auth = AuthCache::new(cfg.backend.openbao.revoke_on_exit);
    let val = auth.fetch(&cfg, &spec, first_bw_item, opts.sync)?;

    let stdout = std::io::stdout();
    let mut out = stdout.lock();
    out.write_all(val.as_bytes())
        .context("cannot write secret to stdout")?;
    out.flush().context("cannot flush stdout")?;

    drop(val);
    drop(auth);
    Ok(())
}

/// `jit-auth exec`: lazily fetch `--env` and `--fd` secrets, spawn `<cmd>`,
/// wait for it, drop memfds, revoke any minted OpenBao token, and return its
/// exact exit code.
pub fn exec(opts: &ExecOptions, cmd_args: &[String]) -> Result<i32> {
    harden_process()?;
    if cmd_args.is_empty() {
        bail!("exec requires -- <command>");
    }
    if opts.env.is_empty() && opts.fd.is_empty() {
        bail!("exec requires at least one --env or --fd binding");
    }

    // Parse and validate every binding before touching any backend.
    let mut env_bindings: Vec<(String, AdhocSpec)> = Vec::with_capacity(opts.env.len());
    for raw in &opts.env {
        env_bindings.push(parse_binding(raw)?);
    }
    let mut fd_bindings: Vec<(String, AdhocSpec)> = Vec::with_capacity(opts.fd.len());
    for raw in &opts.fd {
        fd_bindings.push(parse_binding(raw)?);
    }

    let config_path = resolve_config_path(opts.config_path.as_deref())?;
    let cfg = load_config(&config_path)?;
    for (_, spec) in env_bindings.iter().chain(fd_bindings.iter()) {
        validate_backend_for_spec(&cfg, spec)?;
    }

    let first_bw_item = env_bindings
        .iter()
        .chain(fd_bindings.iter())
        .find_map(|(_, spec)| match spec {
            AdhocSpec::Bitwarden { item } => Some(item.as_str()),
            _ => None,
        })
        .unwrap_or("");

    let mut auth = AuthCache::new(cfg.backend.openbao.revoke_on_exit);

    let mut env_values: Vec<(String, SecretString)> = Vec::with_capacity(env_bindings.len());
    for (var, spec) in &env_bindings {
        let mut val = auth.fetch(&cfg, spec, first_bw_item, opts.sync)?;
        let trimmed_len = strip_trailing_newlines(&val).len();
        val.truncate(trimmed_len);
        env_values.push((var.clone(), val));
    }

    let store = MemfdStore;
    let mut owned_fds: Vec<OwnedFd> = Vec::with_capacity(fd_bindings.len());
    let mut fd_paths: Vec<(String, String)> = Vec::with_capacity(fd_bindings.len());
    for (var, spec) in &fd_bindings {
        let val = auth.fetch(&cfg, spec, first_bw_item, opts.sync)?;
        let memfd = store.create(val.as_bytes())?;
        drop(val);
        let raw_fd = memfd.as_raw_fd();
        clear_cloexec(raw_fd)?;
        fd_paths.push((var.clone(), format!("/proc/self/fd/{raw_fd}")));
        owned_fds.push(memfd);
    }

    let mut cmd = Command::new(&cmd_args[0]);
    cmd.args(&cmd_args[1..]);
    for var in FORBIDDEN_ENV {
        cmd.env_remove(var);
    }
    for (var, val) in &env_values {
        cmd.env(var, val.as_str());
    }
    for (var, path) in &fd_paths {
        cmd.env(var, path);
    }

    let mut child = cmd
        .spawn()
        .with_context(|| format!("cannot execute {}", cmd_args[0]))?;
    drop(env_values);

    let status = child.wait().context("failed to wait for command")?;
    drop(owned_fds);
    drop(auth);

    let code = match status.code() {
        Some(c) => c,
        None => 128 + status.signal().unwrap_or(0),
    };
    Ok(code)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_spec_valid_variants() {
        assert_eq!(
            parse_spec("bw:my-k8s-item").unwrap(),
            AdhocSpec::Bitwarden {
                item: "my-k8s-item".into()
            }
        );
        assert_eq!(
            parse_spec("bao:k8s/data/kubeconfig#kubeconfig").unwrap(),
            AdhocSpec::Openbao {
                path: "k8s/data/kubeconfig".into(),
                field: "kubeconfig".into()
            }
        );
        assert_eq!(parse_spec("bao-self").unwrap(), AdhocSpec::OpenbaoSelf);
        assert_eq!(
            parse_spec("infisical:API_KEY").unwrap(),
            AdhocSpec::Infisical {
                secret_path: None,
                name: "API_KEY".into()
            }
        );
        assert_eq!(
            parse_spec("infisical:/k8s/prod#KUBECONFIG").unwrap(),
            AdhocSpec::Infisical {
                secret_path: Some("/k8s/prod".into()),
                name: "KUBECONFIG".into()
            }
        );
        assert_eq!(
            parse_spec("infisical-self").unwrap(),
            AdhocSpec::InfisicalSelf
        );
        assert_eq!(
            parse_spec("keyring:k8s/kubeconfig").unwrap(),
            AdhocSpec::Keyring {
                entry: "k8s/kubeconfig".into()
            }
        );
        assert_eq!(
            parse_spec("passage:db/password").unwrap(),
            AdhocSpec::Keyring {
                entry: "db/password".into()
            }
        );
        assert_eq!(
            parse_spec("fido2-keyring:sops/age").unwrap(),
            AdhocSpec::Keyring {
                entry: "sops/age".into()
            }
        );
    }

    #[test]
    fn parse_spec_rejects_invalid_and_placeholders() {
        for bad in [
            "",
            "unknown:foo",
            "bw:",
            "bw:REPLACE-ME",
            "bao:",
            "bao:k8s/data/foo",
            "bao:#field",
            "bao:k8s/data/foo#",
            "bao:REPLACE-ME#field",
            "bao:k8s/data/foo#REPLACE-ME",
            "infisical:",
            "infisical:REPLACE-ME",
            "infisical:#KEY",
            "infisical:/path#",
            "infisical:REPLACE-ME#KEY",
            "infisical:/path#REPLACE-ME",
            "bao-self:extra",
            "infisical-self:extra",
            "keyring:",
            "keyring:REPLACE-ME",
            "passage:",
            "passage:REPLACE-ME",
            "fido2-keyring:",
            "fido2-keyring:REPLACE-ME",
        ] {
            let err = parse_spec(bad).expect_err(&format!("should reject {bad:?}"));
            let msg = err.to_string();
            assert!(
                msg.contains("valid formats:"),
                "missing valid formats hint for {bad:?}: {msg}"
            );
        }
    }

    #[test]
    fn parse_binding_valid_and_invalid() {
        assert_eq!(
            parse_binding("KUBECONFIG=bao:k8s/data/kubeconfig#kubeconfig").unwrap(),
            (
                "KUBECONFIG".into(),
                AdhocSpec::Openbao {
                    path: "k8s/data/kubeconfig".into(),
                    field: "kubeconfig".into()
                }
            )
        );
        assert_eq!(
            parse_binding("_BAO_1=bao-self").unwrap(),
            ("_BAO_1".into(), AdhocSpec::OpenbaoSelf)
        );
        assert_eq!(
            parse_binding("MY_SECRET=bw:item=with=equals").unwrap(),
            (
                "MY_SECRET".into(),
                AdhocSpec::Bitwarden {
                    item: "item=with=equals".into()
                }
            )
        );

        assert!(parse_binding("MISSING_EQUALS").is_err());
        assert!(parse_binding("=bao-self").is_err());
        assert!(parse_binding("1BAD=bao-self").is_err());
        assert!(parse_binding("BAD-NAME=bao-self").is_err());
        assert!(parse_binding("GOOD=invalid").is_err());
    }
}
