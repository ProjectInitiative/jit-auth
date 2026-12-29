//! TOML config schema, validation, and app/slot/binding resolution.

use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::env;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

/// `source` values allowed for a slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SlotSource {
    Bitwarden,
    Openbao,
    #[serde(rename = "openbao_self")]
    OpenbaoSelf,
    Infisical,
    #[serde(rename = "infisical_self")]
    InfisicalSelf,
    #[serde(rename = "keyring", alias = "passage", alias = "fido2_keyring")]
    Keyring,
    Command,
}
impl SlotSource {
    pub fn as_str(self) -> &'static str {
        match self {
            SlotSource::Bitwarden => "bitwarden",
            SlotSource::Openbao => "openbao",
            SlotSource::OpenbaoSelf => "openbao_self",
            SlotSource::Infisical => "infisical",
            SlotSource::InfisicalSelf => "infisical_self",
            SlotSource::Keyring => "keyring",
            SlotSource::Command => "command",
        }
    }
}

/// Binding delivery mode: `fd` -> `/proc/self/fd/N`; `value` -> literal content;
/// `tmpfile` -> `0600` file in a private `0700` RAM-backed (`$XDG_RUNTIME_DIR`) dir,
/// synced back into the broker memfd on exit so atomic-rename writers (e.g. `rclone`) work.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum BindingMode {
    #[default]
    Fd,
    Value,
    Tmpfile,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct SessionConfig {
    pub shell: Option<String>,
    pub runtime_dir: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct BitwardenConfig {
    pub appdata_dir: Option<String>,
    pub server_url: String,
    pub bw_bin: String,
    pub keyring_enable: bool,
    pub keyring_entry: String,
    pub keyring_get_bin: String,
}

impl Default for BitwardenConfig {
    fn default() -> Self {
        BitwardenConfig {
            appdata_dir: None,
            server_url: String::new(),
            bw_bin: "bw".to_string(),
            keyring_enable: false,
            keyring_entry: "bitwarden/credentials".to_string(),
            keyring_get_bin: "fido2-keyring-get".to_string(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct OpenbaoConfig {
    pub addr: String,
    pub namespace: String,
    pub keyring_enable: bool,
    pub keyring_entry: String,
    pub keyring_get_bin: String,
    pub auth_mount: String,
    pub revoke_on_exit: bool,
}

impl Default for OpenbaoConfig {
    fn default() -> Self {
        OpenbaoConfig {
            addr: String::new(),
            namespace: String::new(),
            keyring_enable: false,
            keyring_entry: "openbao/credentials".to_string(),
            keyring_get_bin: "fido2-keyring-get".to_string(),
            auth_mount: String::new(),
            revoke_on_exit: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct InfisicalConfig {
    pub addr: String,
    pub workspace_id: String,
    pub environment: String,
    pub secret_path: String,
    pub keyring_enable: bool,
    pub keyring_entry: String,
    pub keyring_get_bin: String,
}

impl Default for InfisicalConfig {
    fn default() -> Self {
        InfisicalConfig {
            addr: "https://app.infisical.com".to_string(),
            workspace_id: String::new(),
            environment: String::new(),
            secret_path: "/".to_string(),
            keyring_enable: false,
            keyring_entry: "infisical/credentials".to_string(),
            keyring_get_bin: "fido2-keyring-get".to_string(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct KeyringConfig {
    pub get_bin: String,
}

impl Default for KeyringConfig {
    fn default() -> Self {
        KeyringConfig {
            get_bin: "fido2-keyring-get".to_string(),
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct BackendConfig {
    #[serde(default)]
    pub bitwarden: BitwardenConfig,
    #[serde(default)]
    pub openbao: OpenbaoConfig,
    #[serde(default)]
    pub infisical: InfisicalConfig,
    #[serde(default)]
    pub keyring: KeyringConfig,
}

#[derive(Debug, Clone, Deserialize)]
pub struct SlotConfig {
    pub source: SlotSource,
    #[serde(default)]
    pub item: String,
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub field: String,
    #[serde(default)]
    pub writeback: bool,
    #[serde(default)]
    pub command: Vec<String>,
    #[serde(default)]
    pub stdin_keyring_entry: Option<String>,
    #[serde(default)]
    pub env_keyring: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct BindingConfig {
    pub cmd: String,
    pub var: String,
    pub slot: String,
    #[serde(default)]
    pub mode: BindingMode,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct AppConfig {
    #[serde(default)]
    pub slots: Vec<String>,
    #[serde(default)]
    pub wrappers: BTreeMap<String, String>,
    #[serde(default)]
    pub required_env: Vec<String>,
    #[serde(default)]
    pub static_env: BTreeMap<String, String>,
    #[serde(default)]
    pub bindings: Vec<BindingConfig>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct Config {
    #[serde(default)]
    pub session: SessionConfig,
    #[serde(default)]
    pub backend: BackendConfig,
    #[serde(default)]
    pub slots: BTreeMap<String, SlotConfig>,
    #[serde(default)]
    pub apps: BTreeMap<String, AppConfig>,
}

/// A resolved, validated session view.
#[derive(Debug, Clone)]
pub struct ResolvedSession {
    pub name: String,
    pub apps: Vec<String>,
    pub slots: BTreeMap<String, SlotConfig>,
    pub wrappers: BTreeMap<String, Wrapper>,
    pub static_env: BTreeMap<String, String>,
    pub required_env: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct Wrapper {
    pub name: String,
    pub bin: String,
    pub slot: String,
    pub env_fd: Vec<String>,
    pub env_value: Vec<String>,
    pub env_tmpfile: Vec<String>,
}

/// Default config path: `$XDG_CONFIG_HOME/jit-auth/config.toml` or
/// `$HOME/.config/jit-auth/config.toml`.
pub fn default_config_path() -> Result<PathBuf> {
    if let Some(xdg) = env::var_os("XDG_CONFIG_HOME").filter(|s| !s.is_empty()) {
        return Ok(PathBuf::from(xdg).join("jit-auth").join("config.toml"));
    }
    let home = env::var_os("HOME")
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow!("neither XDG_CONFIG_HOME nor HOME is set"))?;
    Ok(PathBuf::from(home)
        .join(".config")
        .join("jit-auth")
        .join("config.toml"))
}

/// Resolve the config path: explicit override or the default.
pub fn resolve_config_path(explicit: Option<&Path>) -> Result<PathBuf> {
    match explicit {
        Some(p) => Ok(p.to_path_buf()),
        None => default_config_path(),
    }
}

/// Read and parse a config file. Validation is separate so callers can decide
/// when to run it (e.g. `ls` tolerates some runtime-only issues).
pub fn load_config(path: &Path) -> Result<Config> {
    let text = fs::read_to_string(path)
        .with_context(|| format!("cannot read config file {}", path.display()))?;
    let cfg: Config = toml::from_str(&text)
        .with_context(|| format!("cannot parse config file {}", path.display()))?;
    Ok(cfg)
}

/// Full config validation: global slot/backend rules plus the selected apps.
/// `selected` is the list of app names to compose (empty for `ls`-style global
/// validation).
pub fn validate(cfg: &Config, selected: &[String]) -> Result<()> {
    validate_slots(cfg)?;
    validate_backends(cfg)?;
    for app in selected {
        if !cfg.apps.contains_key(app) {
            let available: Vec<&str> = cfg.apps.keys().map(String::as_str).collect();
            bail!(
                "unknown jit-auth app '{}'\navailable apps: {}",
                app,
                available.join(", ")
            );
        }
    }
    Ok(())
}

fn validate_slots(cfg: &Config) -> Result<()> {
    for (name, slot) in &cfg.slots {
        match slot.source {
            SlotSource::Bitwarden => {
                if slot.item.is_empty() || slot.item == "REPLACE-ME" {
                    bail!(
                        "slot '{}' has no Bitwarden item (set it in the module options)",
                        name
                    );
                }
            }
            SlotSource::Openbao => {
                if slot.path.is_empty() || slot.path == "REPLACE-ME" {
                    bail!(
                        "slot '{}' has empty OpenBao path (want bao:<path>#<field>)",
                        name
                    );
                }
                if slot.field.is_empty() {
                    bail!(
                        "slot '{}' missing OpenBao field (want bao:<path>#<field>)",
                        name
                    );
                }
            }
            SlotSource::OpenbaoSelf => {
                if slot.writeback {
                    bail!("slot '{}' (openbao_self) does not support writeback", name);
                }
            }
            SlotSource::Infisical => {
                if slot.field.is_empty() || slot.field == "REPLACE-ME" {
                    bail!(
                        "slot '{}' missing Infisical secret name (set 'field')",
                        name
                    );
                }
                if slot.path == "REPLACE-ME" {
                    bail!("slot '{}' has placeholder Infisical secret path", name);
                }
                if cfg.backend.infisical.workspace_id.is_empty()
                    || cfg.backend.infisical.workspace_id == "REPLACE-ME"
                {
                    bail!(
                        "backend.infisical.workspace_id is not set (required for slot '{}')",
                        name
                    );
                }
                if cfg.backend.infisical.environment.is_empty()
                    || cfg.backend.infisical.environment == "REPLACE-ME"
                {
                    bail!(
                        "backend.infisical.environment is not set (required for slot '{}')",
                        name
                    );
                }
            }
            SlotSource::InfisicalSelf => {
                if slot.writeback {
                    bail!(
                        "slot '{}' (infisical_self) does not support writeback",
                        name
                    );
                }
            }
            SlotSource::Keyring => {
                if slot.writeback {
                    bail!("slot '{}' (keyring) does not support writeback", name);
                }
                if slot.item.is_empty() || slot.item == "REPLACE-ME" {
                    bail!("slot '{}' has no keyring entry (set 'item')", name);
                }
            }
            SlotSource::Command => {
                if slot.writeback {
                    bail!("slot '{}' (command) does not support writeback", name);
                }
                if slot.command.is_empty() || slot.command[0].is_empty() {
                    bail!(
                        "slot '{}' has empty command (set 'command = [\"prog\", ...]')",
                        name
                    );
                }
                if let Some(entry) = &slot.stdin_keyring_entry {
                    if entry.is_empty() || entry == "REPLACE-ME" {
                        bail!(
                            "slot '{}' has empty or placeholder stdin_keyring_entry",
                            name
                        );
                    }
                }
                for (var, entry) in &slot.env_keyring {
                    if !is_valid_env_var(var) {
                        bail!("slot '{}' has invalid env_keyring var name '{}'", name, var);
                    }
                    if entry.is_empty() || entry == "REPLACE-ME" {
                        bail!(
                            "slot '{}' env_keyring['{}'] has empty or placeholder keyring entry",
                            name,
                            var
                        );
                    }
                }
            }
        }
    }
    Ok(())
}

fn validate_backends(cfg: &Config) -> Result<()> {
    let has_bw = cfg
        .slots
        .values()
        .any(|s| s.source == SlotSource::Bitwarden);
    let has_bao = cfg
        .slots
        .values()
        .any(|s| matches!(s.source, SlotSource::Openbao | SlotSource::OpenbaoSelf));
    let has_infisical = cfg
        .slots
        .values()
        .any(|s| matches!(s.source, SlotSource::Infisical | SlotSource::InfisicalSelf));
    let has_keyring = cfg.slots.values().any(|s| {
        s.source == SlotSource::Keyring
            || (s.source == SlotSource::Command
                && (s.stdin_keyring_entry.is_some() || !s.env_keyring.is_empty()))
    });
    if has_bw && cfg.backend.bitwarden.bw_bin.is_empty() {
        bail!("backend.bitwarden.bw_bin is empty");
    }
    if has_bao && cfg.backend.openbao.addr.is_empty() {
        bail!("backend.openbao.addr is not set (required for OpenBao slots)");
    }
    if has_infisical
        && (cfg.backend.infisical.addr.is_empty() || cfg.backend.infisical.addr == "REPLACE-ME")
    {
        bail!("backend.infisical.addr is not set (required for Infisical slots)");
    }
    if has_keyring && cfg.backend.keyring.get_bin.is_empty() {
        bail!("backend.keyring.get_bin is empty");
    }
    Ok(())
}

/// Compose the selected apps into a resolved session. Idempotent: the same app
/// listed twice is deduplicated. Rejects cross-app slot reuse, duplicate
/// wrapped commands, bindings referencing slots not owned by the app, bindings
/// across multiple slots for one command, and commands with no bindings.
pub fn resolve_session(cfg: &Config, requested: &[String]) -> Result<ResolvedSession> {
    let mut apps: Vec<String> = Vec::new();
    let mut seen_apps: HashSet<String> = HashSet::new();
    for app in requested {
        if !cfg.apps.contains_key(app) {
            let available: Vec<&str> = cfg.apps.keys().map(String::as_str).collect();
            bail!(
                "unknown jit-auth app '{}'\navailable apps: {}",
                app,
                available.join(", ")
            );
        }
        if seen_apps.insert(app.clone()) {
            apps.push(app.clone());
        }
    }
    if apps.is_empty() {
        bail!("no apps specified");
    }

    let mut slots: BTreeMap<String, SlotConfig> = BTreeMap::new();
    let mut seen_slots: HashSet<String> = HashSet::new();
    let mut wrappers: BTreeMap<String, Wrapper> = BTreeMap::new();
    let mut seen_cmds: HashSet<String> = HashSet::new();
    let mut static_env: BTreeMap<String, String> = BTreeMap::new();
    let mut required_env: Vec<String> = Vec::new();
    let mut seen_required: BTreeSet<String> = BTreeSet::new();

    for app_name in &apps {
        let app = &cfg.apps[app_name];

        for slot_name in &app.slots {
            let slot = cfg.slots.get(slot_name).ok_or_else(|| {
                anyhow!("app '{}' references unknown slot '{}'", app_name, slot_name)
            })?;
            if !seen_slots.insert(slot_name.clone()) {
                bail!("app '{}' reuses secret slot '{}'", app_name, slot_name);
            }
            slots.insert(slot_name.clone(), slot.clone());
        }

        for (cmd, bin) in &app.wrappers {
            if !seen_cmds.insert(cmd.clone()) {
                bail!(
                    "duplicate wrapped command '{}' (app '{}'); pick one app that wraps it",
                    cmd,
                    app_name
                );
            }
            let binding_entries: Vec<&BindingConfig> =
                app.bindings.iter().filter(|b| &b.cmd == cmd).collect();
            if binding_entries.is_empty() {
                bail!("wrapper '{}' has no bindings", cmd);
            }
            let mut slot: Option<String> = None;
            let mut env_fd: Vec<String> = Vec::new();
            let mut env_value: Vec<String> = Vec::new();
            let mut env_tmpfile: Vec<String> = Vec::new();
            for b in binding_entries {
                if !is_valid_env_var(&b.var) {
                    bail!("invalid env var name in binding: {}", b.var);
                }
                if !app.slots.contains(&b.slot) {
                    bail!(
                        "binding '{}:{}={}' references slot '{}' not declared by app '{}'",
                        cmd,
                        b.var,
                        b.slot,
                        b.slot,
                        app_name
                    );
                }
                match &slot {
                    None => slot = Some(b.slot.clone()),
                    Some(existing) if existing != &b.slot => bail!(
                        "command '{}' has bindings across multiple slots; split it or merge the slots",
                        cmd
                    ),
                    Some(_) => {}
                }
                match b.mode {
                    BindingMode::Fd => env_fd.push(b.var.clone()),
                    BindingMode::Value => env_value.push(b.var.clone()),
                    BindingMode::Tmpfile => env_tmpfile.push(b.var.clone()),
                }
            }
            let slot = slot.expect("non-empty bindings");
            wrappers.insert(
                cmd.clone(),
                Wrapper {
                    name: cmd.clone(),
                    bin: bin.clone(),
                    slot,
                    env_fd,
                    env_value,
                    env_tmpfile,
                },
            );
        }

        for (k, v) in &app.static_env {
            static_env.insert(k.clone(), v.clone());
        }
        for r in &app.required_env {
            if seen_required.insert(r.clone()) {
                required_env.push(r.clone());
            }
        }
    }

    Ok(ResolvedSession {
        name: apps.join("-"),
        apps,
        slots,
        wrappers,
        static_env,
        required_env,
    })
}

/// Validate a resolved session's wrappers exist and are executable.
pub fn validate_wrappers(session: &ResolvedSession) -> Result<()> {
    for w in session.wrappers.values() {
        let path = Path::new(&w.bin);
        let meta =
            fs::metadata(path).with_context(|| format!("wrapped binary not found: {}", w.bin))?;
        if !meta.is_file() {
            bail!("wrapped binary not found: {}", w.bin);
        }
        if meta.permissions().mode() & 0o111 == 0 {
            bail!("wrapped binary is not executable: {}", w.bin);
        }
    }
    Ok(())
}

/// Check `required_env` fail-fast. `static_env` counts as satisfying a
/// required variable because it is exported into the session shell.
pub fn check_required_env(
    required: &[String],
    static_env: &BTreeMap<String, String>,
    env_lookup: &dyn Fn(&str) -> Option<String>,
) -> Result<()> {
    for var in required {
        if static_env.contains_key(var) {
            continue;
        }
        if env_lookup(var).filter(|v| !v.is_empty()).is_some() {
            continue;
        }
        bail!(
            "{} is not set (static session config — set it in the module options)",
            var
        );
    }
    Ok(())
}

/// `^[A-Za-z_][A-Za-z0-9_]*$`.
pub fn is_valid_env_var(name: &str) -> bool {
    let mut chars = name.chars();
    match chars.next() {
        Some(c) if c.is_ascii_alphabetic() || c == '_' => {}
        _ => return false,
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(toml_str: &str) -> Config {
        toml::from_str(toml_str).expect("valid toml")
    }

    #[test]
    fn env_var_regex() {
        assert!(is_valid_env_var("BAO_ADDR"));
        assert!(is_valid_env_var("_x1"));
        assert!(!is_valid_env_var("1ABC"));
        assert!(!is_valid_env_var("A-B"));
        assert!(!is_valid_env_var(""));
        assert!(!is_valid_env_var("A B"));
    }

    #[test]
    fn minimal_config_parses() {
        let cfg = parse(
            r#"
            [slots.k8s]
            source = "bitwarden"
            item = "item-1"

            [apps.k8s]
            slots = ["k8s"]
            wrappers = { kubectl = "/bin/true" }
            bindings = [{ cmd = "kubectl", var = "KUBECONFIG", slot = "k8s", mode = "fd" }]
            "#,
        );
        assert_eq!(cfg.slots["k8s"].source, SlotSource::Bitwarden);
        assert_eq!(cfg.apps["k8s"].bindings.len(), 1);
        assert_eq!(cfg.apps["k8s"].bindings[0].mode, BindingMode::Fd);
    }

    #[test]
    fn duplicate_app_is_idempotent() {
        let cfg = parse(
            r#"
            [slots.k8s]
            source = "bitwarden"
            item = "item-1"

            [apps.k8s]
            slots = ["k8s"]
            wrappers = { kubectl = "/bin/true" }
            bindings = [{ cmd = "kubectl", var = "KUBECONFIG", slot = "k8s" }]
            "#,
        );
        let req = vec!["k8s".to_string(), "k8s".to_string()];
        let s = resolve_session(&cfg, &req).unwrap();
        assert_eq!(s.name, "k8s");
        assert_eq!(s.slots.len(), 1);
    }

    #[test]
    fn cross_app_slot_reuse_rejected() {
        let cfg = parse(
            r#"
            [slots.k8s]
            source = "bitwarden"
            item = "item-1"

            [apps.a]
            slots = ["k8s"]

            [apps.b]
            slots = ["k8s"]
            "#,
        );
        let err = resolve_session(&cfg, &["a".into(), "b".into()]).unwrap_err();
        assert!(err.to_string().contains("reuses secret slot"));
    }

    #[test]
    fn duplicate_wrapped_cmd_rejected() {
        let cfg = parse(
            r#"
            [slots.a]
            source = "bitwarden"
            item = "i-a"
            [slots.b]
            source = "bitwarden"
            item = "i-b"

            [apps.a]
            slots = ["a"]
            wrappers = { kubectl = "/bin/true" }
            bindings = [{ cmd = "kubectl", var = "KUBECONFIG", slot = "a" }]

            [apps.b]
            slots = ["b"]
            wrappers = { kubectl = "/bin/true" }
            bindings = [{ cmd = "kubectl", var = "KUBECONFIG", slot = "b" }]
            "#,
        );
        let err = resolve_session(&cfg, &["a".into(), "b".into()]).unwrap_err();
        assert!(err.to_string().contains("duplicate wrapped command"));
    }

    #[test]
    fn openbao_slot_requires_path_and_field() {
        let cfg = parse(
            r#"
            [slots.rclone]
            source = "openbao"
            path = "k8s/data/rclone"
            "#,
        );
        let err = validate_slots(&cfg).unwrap_err();
        assert!(err.to_string().contains("missing OpenBao field"));
    }

    #[test]
    fn bao_self_rejects_writeback() {
        let cfg = parse(
            r#"
            [slots.bao]
            source = "openbao_self"
            writeback = true
            "#,
        );
        let err = validate_slots(&cfg).unwrap_err();
        assert!(err.to_string().contains("does not support writeback"));
    }

    #[test]
    fn replace_me_rejected() {
        let cfg = parse(
            r#"
            [slots.k8s]
            source = "bitwarden"
            item = "REPLACE-ME"
            "#,
        );
        let err = validate_slots(&cfg).unwrap_err();
        assert!(err.to_string().contains("no Bitwarden item"));
    }

    #[test]
    fn unknown_app_lists_available() {
        let cfg = parse(
            r#"
            [apps.k8s]
            slots = []
            [apps.bao]
            slots = []
            "#,
        );
        let err = resolve_session(&cfg, &["nope".into()]).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("unknown jit-auth app 'nope'"));
        assert!(msg.contains("bao, k8s"));
    }

    #[test]
    fn binding_across_multiple_slots_rejected() {
        let cfg = parse(
            r#"
            [slots.a]
            source = "bitwarden"
            item = "i-a"
            [slots.b]
            source = "bitwarden"
            item = "i-b"

            [apps.x]
            slots = ["a", "b"]
            wrappers = { tool = "/bin/true" }
            bindings = [
              { cmd = "tool", var = "A", slot = "a" },
              { cmd = "tool", var = "B", slot = "b" },
            ]
            "#,
        );
        let err = resolve_session(&cfg, &["x".into()]).unwrap_err();
        assert!(err.to_string().contains("multiple slots"));
    }

    #[test]
    fn wrapper_without_binding_rejected() {
        let cfg = parse(
            r#"
            [slots.a]
            source = "bitwarden"
            item = "i-a"
            [apps.x]
            slots = ["a"]
            wrappers = { tool = "/bin/true" }
            "#,
        );
        let err = resolve_session(&cfg, &["x".into()]).unwrap_err();
        assert!(err.to_string().contains("no bindings"));
    }

    #[test]
    fn required_env_counts_static_env() {
        let mut static_env = BTreeMap::new();
        static_env.insert("BAO_ADDR".to_string(), "https://x".to_string());
        let req = vec!["BAO_ADDR".to_string()];
        check_required_env(&req, &static_env, &|_| None).unwrap();
        let req2 = vec!["MISSING".to_string()];
        assert!(check_required_env(&req2, &static_env, &|_| None).is_err());
    }

    #[test]
    fn infisical_defaults_and_validation() {
        let cfg = parse(
            r#"
            [backend.infisical]
            workspace_id = "ws-1"
            environment = "prod"

            [slots.k8s]
            source = "infisical"
            field = "KUBECONFIG"
            "#,
        );
        assert_eq!(cfg.backend.infisical.addr, "https://app.infisical.com");
        assert_eq!(cfg.backend.infisical.secret_path, "/");
        assert_eq!(cfg.backend.infisical.keyring_entry, "infisical/credentials");
        validate(&cfg, &[]).unwrap();

        let missing_field = parse(
            r#"
            [backend.infisical]
            workspace_id = "ws-1"
            environment = "prod"

            [slots.k8s]
            source = "infisical"
            "#,
        );
        assert!(validate_slots(&missing_field).is_err());

        let missing_ws = parse(
            r#"
            [backend.infisical]
            environment = "prod"

            [slots.k8s]
            source = "infisical"
            field = "KUBECONFIG"
            "#,
        );
        assert!(validate_slots(&missing_ws).is_err());

        let replace_me = parse(
            r#"
            [backend.infisical]
            workspace_id = "REPLACE-ME"
            environment = "prod"

            [slots.k8s]
            source = "infisical"
            field = "KUBECONFIG"
            "#,
        );
        assert!(validate_slots(&replace_me).is_err());

        let self_writeback = parse(
            r#"
            [slots.inf]
            source = "infisical_self"
            writeback = true
            "#,
        );
        let err = validate_slots(&self_writeback).unwrap_err();
        assert!(err.to_string().contains("does not support writeback"));
    }

    #[test]
    fn tmpfile_binding_mode_resolves() {
        let cfg = parse(
            r#"
            [slots.rclone]
            source = "openbao"
            path = "kv/data/user/rclone"
            field = "config"
            writeback = true

            [apps.rclone]
            slots = ["rclone"]
            wrappers = { rclone = "/bin/true" }
            bindings = [{ cmd = "rclone", var = "RCLONE_CONFIG", slot = "rclone", mode = "tmpfile" }]
            "#,
        );
        let session = resolve_session(&cfg, &["rclone".to_string()]).unwrap();
        let w = &session.wrappers["rclone"];
        assert!(w.env_fd.is_empty());
        assert!(w.env_value.is_empty());
        assert_eq!(w.env_tmpfile, vec!["RCLONE_CONFIG".to_string()]);
    }
}
