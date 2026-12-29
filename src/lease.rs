//! Leased / shareable scoped sessions: `jit-auth lease ...`.
//!
//! A lease authenticates in the foreground (so FIDO2 / 2FA prompts work on the
//! user's terminal), hands secrets + backend tokens over a pipe (never a named
//! secret file) to a detached, non-dumpable `jit-auth lease-daemon`, and keeps
//! slot brokers running until `jit-auth lease revoke` or TTL expiry.

use crate::bitwarden::Bitwarden;
use crate::broker;
use crate::config::{BitwardenConfig, SlotSource};
use crate::infisical::InfisicalClient;
use crate::openbao::OpenbaoClient;
use crate::secret::secret_string;
use crate::session::{
    create_lifecycle_fifo, prepare_session, resolve_runtime_base, run_writebacks, sh_quote,
    spawn_broker, wait_for_sockets, wrapper_script, PreparedSession, Writeback, FORBIDDEN_ENV,
};
use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::fd::{FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicI32, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use zeroize::{Zeroize, Zeroizing};

/// Environment variable carrying the lease capability nonce in `cap` mode.
pub const CAP_ENV: &str = "JIT_LEASE_CAP";

/// Default lease TTL when `--ttl` is not specified.
pub const DEFAULT_TTL: &str = "4h";

/// Maximum size accepted for the daemon bootstrap JSON payload.
const MAX_INIT_BYTES: usize = 16 * 1024 * 1024;

/// Options for `jit-auth lease start`.
#[derive(Debug, Clone)]
pub struct StartOptions {
    pub ttl: String,
    pub allow_uid: bool,
    pub sync: bool,
    pub config_path: Option<PathBuf>,
}

impl Default for StartOptions {
    fn default() -> Self {
        StartOptions {
            ttl: DEFAULT_TTL.to_string(),
            allow_uid: false,
            sync: false,
            config_path: None,
        }
    }
}

/// Persisted metadata in `<lease_dir>/lease.json` (`0600`).
/// Never contains real backend secret values.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LeaseMeta {
    pub name: String,
    pub apps: Vec<String>,
    pub expires_at: u64,
    pub allow_uid: bool,
    pub daemon_pid: i32,
    pub sockets: BTreeMap<String, PathBuf>,
    #[serde(default)]
    pub static_env: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cap: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
struct WrapperSpec {
    name: String,
    bin: String,
    slot: String,
    env_fd: Vec<String>,
    env_value: Vec<String>,
    #[serde(default)]
    env_tmpfile: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize)]
struct WritebackSpec {
    slot: String,
    source: SlotSource,
    item: String,
    path: String,
    field: String,
    init_hash: String,
    bao_data: Option<Map<String, Value>>,
    bao_version: Option<u64>,
}

impl From<&Writeback> for WritebackSpec {
    fn from(w: &Writeback) -> Self {
        WritebackSpec {
            slot: w.slot.clone(),
            source: w.source,
            item: w.item.clone(),
            path: w.path.clone(),
            field: w.field.clone(),
            init_hash: w.init_hash.clone(),
            bao_data: w.bao_data.clone(),
            bao_version: w.bao_version,
        }
    }
}

impl From<WritebackSpec> for Writeback {
    fn from(w: WritebackSpec) -> Self {
        Writeback {
            slot: w.slot,
            source: w.source,
            item: w.item,
            path: w.path,
            field: w.field,
            init_hash: w.init_hash,
            bao_data: w.bao_data,
            bao_version: w.bao_version,
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct BitwardenInit {
    cfg: BitwardenConfig,
    appdata_dir: PathBuf,
    session: String,
}

impl Drop for BitwardenInit {
    fn drop(&mut self) {
        self.session.zeroize();
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct OpenbaoInit {
    addr: String,
    namespace: String,
    token: String,
    minted: bool,
    revoke_on_exit: bool,
}

impl Drop for OpenbaoInit {
    fn drop(&mut self) {
        self.token.zeroize();
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct InfisicalInit {
    addr: String,
    workspace_id: String,
    environment: String,
    secret_path: String,
    token: String,
    minted: bool,
}

impl Drop for InfisicalInit {
    fn drop(&mut self) {
        self.token.zeroize();
    }
}

/// Pipe-transferred bootstrap payload for `jit-auth lease-daemon`.
#[derive(Debug, Serialize, Deserialize)]
struct DaemonInit {
    name: String,
    apps: Vec<String>,
    lease_dir: PathBuf,
    expires_at: u64,
    ttl_secs: u64,
    allow_uid: bool,
    cap: Option<String>,
    slots: BTreeMap<String, String>,
    wrappers: Vec<WrapperSpec>,
    static_env: BTreeMap<String, String>,
    writebacks: Vec<WritebackSpec>,
    bw_init: Option<BitwardenInit>,
    bao_init: Option<OpenbaoInit>,
    infisical_init: Option<InfisicalInit>,
}

impl Drop for DaemonInit {
    fn drop(&mut self) {
        for v in self.slots.values_mut() {
            v.zeroize();
        }
        if let Some(c) = &mut self.cap {
            c.zeroize();
        }
    }
}

/// Validate a lease name: `^[A-Za-z0-9._-]+$`, rejecting `.` and `..`.
pub fn validate_lease_name(name: &str) -> Result<()> {
    if name.is_empty() || name == "." || name == ".." {
        bail!("invalid lease name '{name}' (must match ^[A-Za-z0-9._-]+$)");
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        bail!("invalid lease name '{name}' (must match ^[A-Za-z0-9._-]+$)");
    }
    Ok(())
}

/// Parse a positive duration string (`30s`, `15m`, `4h`, `1d`).
pub fn parse_duration(s: &str) -> Result<Duration> {
    let s = s.trim();
    if s.len() < 2 {
        bail!("invalid duration '{s}' (expected e.g. 30s, 15m, 4h, 1d)");
    }
    let (num_str, unit) = s.split_at(s.len() - 1);
    if !num_str.bytes().all(|b| b.is_ascii_digit()) {
        bail!("invalid duration '{s}' (expected e.g. 30s, 15m, 4h, 1d)");
    }
    let value: u64 = num_str
        .parse()
        .with_context(|| format!("invalid duration '{s}'"))?;
    if value == 0 {
        bail!("duration must be greater than zero");
    }
    let mult: u64 = match unit {
        "s" => 1,
        "m" => 60,
        "h" => 3600,
        "d" => 86400,
        _ => bail!("invalid duration unit '{unit}' in '{s}' (use s, m, h, or d)"),
    };
    let secs = value
        .checked_mul(mult)
        .ok_or_else(|| anyhow!("duration overflow: '{s}'"))?;
    Ok(Duration::from_secs(secs))
}

/// Format a duration in seconds compactly (e.g. `1d2h`, `3h59m`, `14m50s`, `45s`).
pub fn format_duration(mut secs: u64) -> String {
    if secs == 0 {
        return "0s".to_string();
    }
    let days = secs / 86400;
    secs %= 86400;
    let hours = secs / 3600;
    secs %= 3600;
    let mins = secs / 60;
    secs %= 60;
    let mut parts = Vec::new();
    if days > 0 {
        parts.push(format!("{days}d"));
    }
    if hours > 0 {
        parts.push(format!("{hours}h"));
    }
    if mins > 0 {
        parts.push(format!("{mins}m"));
    }
    if secs > 0 && days == 0 && hours == 0 {
        parts.push(format!("{secs}s"));
    }
    parts.join("")
}

fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn leases_dir_from_base(base: &str) -> PathBuf {
    PathBuf::from(base).join("jit-auth").join("leases")
}

fn default_leases_dir() -> Result<PathBuf> {
    let base = env::var("XDG_RUNTIME_DIR")
        .ok()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow!("XDG_RUNTIME_DIR is not set"))?;
    Ok(leases_dir_from_base(&base))
}

fn ensure_dir_0700(path: &Path) -> Result<()> {
    fs::create_dir_all(path).with_context(|| format!("cannot create dir {}", path.display()))?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))
        .with_context(|| format!("cannot chmod {}", path.display()))?;
    Ok(())
}

/// Generate a random 256-bit lowercase hex capability nonce from `/dev/urandom`.
fn generate_cap() -> Result<Zeroizing<String>> {
    let mut buf = Zeroizing::new([0u8; 32]);
    let mut f = fs::File::open("/dev/urandom").context("cannot open /dev/urandom")?;
    f.read_exact(&mut buf[..])
        .context("cannot read entropy from /dev/urandom")?;
    Ok(Zeroizing::new(hex::encode(&buf[..])))
}

/// Check whether `pid` is alive and not a zombie/dead task.
fn is_pid_alive(pid: i32) -> bool {
    if pid <= 0 {
        return false;
    }
    let rc = unsafe { libc::kill(pid, 0) };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::EPERM) {
            return false;
        }
    }
    if let Ok(stat) = fs::read_to_string(format!("/proc/{pid}/stat")) {
        if let Some(idx) = stat.rfind(')') {
            let state = stat[idx + 1..].trim_start().chars().next();
            if matches!(state, Some('Z' | 'X')) {
                return false;
            }
        }
    }
    true
}

fn read_lease_meta(lease_dir: &Path) -> Result<LeaseMeta> {
    let path = lease_dir.join("lease.json");
    let text = fs::read_to_string(&path)
        .with_context(|| format!("cannot read lease metadata {}", path.display()))?;
    let meta: LeaseMeta = serde_json::from_str(&text)
        .with_context(|| format!("invalid lease metadata {}", path.display()))?;
    Ok(meta)
}

fn write_lease_meta_atomic(lease_dir: &Path, meta: &LeaseMeta) -> Result<()> {
    let target = lease_dir.join("lease.json");
    let tmp = lease_dir.join(".lease.json.tmp");
    let json = Zeroizing::new(serde_json::to_vec_pretty(meta)?);
    let mut file = fs::File::create(&tmp)
        .with_context(|| format!("cannot write temporary metadata {}", tmp.display()))?;
    fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600))
        .with_context(|| format!("cannot chmod {}", tmp.display()))?;
    file.write_all(&json)?;
    file.sync_all()?;
    drop(file);
    fs::rename(&tmp, &target)
        .with_context(|| format!("cannot commit lease metadata {}", target.display()))?;
    Ok(())
}

/// Load a lease and verify its daemon is alive and its TTL has not expired.
fn load_active_lease(name: &str) -> Result<(PathBuf, LeaseMeta)> {
    validate_lease_name(name)?;
    let lease_dir = default_leases_dir()?.join(name);
    if !lease_dir.is_dir() {
        bail!("no active lease named '{name}'");
    }
    let meta = read_lease_meta(&lease_dir)?;
    if !is_pid_alive(meta.daemon_pid) {
        bail!("lease '{name}' is stale (daemon exited); run `jit-auth lease revoke {name}` to clean up");
    }
    if now_epoch_secs() >= meta.expires_at {
        bail!("lease '{name}' has expired");
    }
    if !meta.allow_uid && meta.cap.as_deref().unwrap_or("").is_empty() {
        bail!("lease '{name}' metadata is missing capability nonce");
    }
    Ok((lease_dir, meta))
}

fn lease_env_entries(lease_dir: &Path, meta: &LeaseMeta) -> Vec<(String, String)> {
    let bin_dir = lease_dir.join("bin");
    let old_path = env::var("PATH").unwrap_or_default();
    let new_path = if old_path.is_empty() {
        bin_dir.display().to_string()
    } else {
        format!("{}:{}", bin_dir.display(), old_path)
    };
    let mut entries = vec![
        ("PATH".to_string(), new_path),
        ("JIT_AUTH_LEASE".to_string(), meta.name.clone()),
    ];
    for (k, v) in &meta.static_env {
        if !FORBIDDEN_ENV.contains(&k.as_str()) {
            entries.push((k.clone(), v.clone()));
        }
    }
    if !meta.allow_uid {
        if let Some(cap) = &meta.cap {
            entries.push((CAP_ENV.to_string(), cap.clone()));
        }
    }
    entries
}

fn set_env_pair(env: &mut Vec<(String, String)>, key: &str, value: &str) {
    if let Some(existing) = env.iter_mut().find(|(k, _)| k == key) {
        existing.1 = value.to_string();
    } else {
        env.push((key.to_string(), value.to_string()));
    }
}

/// `jit-auth lease start <name> <app>...`
pub fn start(name: &str, apps: &[String], opts: &StartOptions) -> Result<()> {
    validate_lease_name(name)?;
    let ttl = parse_duration(&opts.ttl)?;

    // Fail fast before interactive auth prompts if this lease name is active.
    if let Ok(cfg_path) = crate::config::resolve_config_path(opts.config_path.as_deref()) {
        if let Ok(cfg) = crate::config::load_config(&cfg_path) {
            if let Ok(base) = resolve_runtime_base(&cfg) {
                let dir = leases_dir_from_base(&base).join(name);
                if let Ok(meta) = read_lease_meta(&dir) {
                    if is_pid_alive(meta.daemon_pid) {
                        bail!("lease '{name}' is already active (revoke with `jit-auth lease revoke {name}`)");
                    }
                }
            }
        }
    }

    // Authenticate and fetch slots in the foreground (supports FIDO2 / 2FA).
    let prepared = prepare_session(apps, opts.config_path.as_deref(), opts.sync)?;
    let PreparedSession {
        cfg,
        session,
        slot_contents,
        writebacks,
        bitwarden,
        openbao,
        infisical,
    } = prepared;

    let runtime_base = resolve_runtime_base(&cfg)?;
    let leases_dir = leases_dir_from_base(&runtime_base);
    let lease_dir = leases_dir.join(name);

    // Reject if an active lease with this name exists; clean up stale dirs.
    if lease_dir.exists() {
        match read_lease_meta(&lease_dir) {
            Ok(meta) if is_pid_alive(meta.daemon_pid) => {
                bail!(
                    "lease '{name}' is already active (revoke with `jit-auth lease revoke {name}`)"
                );
            }
            _ => {
                let _ = fs::remove_dir_all(&lease_dir);
            }
        }
    }

    let cap = if opts.allow_uid {
        None
    } else {
        Some(generate_cap()?)
    };

    let expires_at = now_epoch_secs().saturating_add(ttl.as_secs());
    let bw_init = bitwarden.as_ref().map(|bw| BitwardenInit {
        cfg: bw.config().clone(),
        appdata_dir: bw.appdata_dir().to_path_buf(),
        session: bw.session().to_string(),
    });
    let bao_init = openbao.as_ref().map(|bao| OpenbaoInit {
        addr: bao.addr().to_string(),
        namespace: bao.namespace().to_string(),
        token: bao.token().to_string(),
        minted: bao.minted(),
        revoke_on_exit: cfg.backend.openbao.revoke_on_exit,
    });
    let infisical_init = infisical.as_ref().map(|inf| InfisicalInit {
        addr: inf.addr().to_string(),
        workspace_id: inf.workspace_id().to_string(),
        environment: inf.environment().to_string(),
        secret_path: inf.secret_path().to_string(),
        token: inf.token().to_string(),
        minted: inf.minted(),
    });
    let slots: BTreeMap<String, String> = slot_contents
        .iter()
        .map(|(k, v)| (k.clone(), v.as_str().to_string()))
        .collect();
    let wrappers: Vec<WrapperSpec> = session
        .wrappers
        .values()
        .map(|w| WrapperSpec {
            name: w.name.clone(),
            bin: w.bin.clone(),
            slot: w.slot.clone(),
            env_fd: w.env_fd.clone(),
            env_value: w.env_value.clone(),
            env_tmpfile: w.env_tmpfile.clone(),
        })
        .collect();
    let init = DaemonInit {
        name: name.to_string(),
        apps: session.apps.clone(),
        lease_dir: lease_dir.clone(),
        expires_at,
        ttl_secs: ttl.as_secs(),
        allow_uid: opts.allow_uid,
        cap: cap.as_ref().map(|c| c.as_str().to_string()),
        slots,
        wrappers,
        static_env: session.static_env.clone(),
        writebacks: writebacks.iter().map(WritebackSpec::from).collect(),
        bw_init,
        bao_init,
        infisical_init,
    };

    // Serialize before spawning, then drop plaintext copies in the parent.
    let init_json = Zeroizing::new(serde_json::to_vec(&init)?);
    drop(init);
    drop(slot_contents);
    drop(bitwarden);
    drop(openbao);
    drop(infisical);
    drop(cap);

    let exe = env::current_exe().context("cannot determine jit-auth executable path")?;
    let mut init_pipe = [0 as libc::c_int; 2];
    if unsafe { libc::pipe2(init_pipe.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err(std::io::Error::last_os_error()).context("cannot create daemon init pipe");
    }
    let mut status_pipe = [0 as libc::c_int; 2];
    if unsafe { libc::pipe2(status_pipe.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        unsafe {
            libc::close(init_pipe[0]);
            libc::close(init_pipe[1]);
        }
        return Err(std::io::Error::last_os_error()).context("cannot create daemon status pipe");
    }
    let (init_r, init_w) = (init_pipe[0], init_pipe[1]);
    let (status_r, status_w) = (status_pipe[0], status_pipe[1]);

    let mut cmd = Command::new(&exe);
    cmd.env_clear();
    if let Some(path) = env::var_os("PATH") {
        cmd.env("PATH", path);
    }
    if let Some(home) = env::var_os("HOME") {
        cmd.env("HOME", home);
    }
    cmd.arg("lease-daemon")
        .arg("--init-fd")
        .arg("3")
        .arg("--status-fd")
        .arg("4")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    unsafe {
        cmd.pre_exec(move || {
            // Detach from the caller's session/controlling terminal.
            if libc::setsid() < 0 {
                return Err(std::io::Error::last_os_error());
            }
            let tmp_init = libc::fcntl(init_r, libc::F_DUPFD_CLOEXEC, 5);
            if tmp_init < 0 {
                return Err(std::io::Error::last_os_error());
            }
            let tmp_status = libc::fcntl(status_w, libc::F_DUPFD_CLOEXEC, 5);
            if tmp_status < 0 {
                return Err(std::io::Error::last_os_error());
            }
            if libc::dup2(tmp_init, 3) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            let f3 = libc::fcntl(3, libc::F_GETFD);
            if f3 >= 0 {
                libc::fcntl(3, libc::F_SETFD, f3 & !libc::FD_CLOEXEC);
            }
            if libc::dup2(tmp_status, 4) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            let f4 = libc::fcntl(4, libc::F_GETFD);
            if f4 >= 0 {
                libc::fcntl(4, libc::F_SETFD, f4 & !libc::FD_CLOEXEC);
            }
            Ok(())
        });
    }

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            unsafe {
                libc::close(init_r);
                libc::close(init_w);
                libc::close(status_r);
                libc::close(status_w);
            }
            return Err(e).context("cannot spawn jit-auth lease-daemon");
        }
    };
    unsafe {
        libc::close(init_r);
        libc::close(status_w);
    }

    // Send bootstrap JSON over the pipe and close write end for EOF.
    let mut init_writer = unsafe { fs::File::from_raw_fd(init_w) };
    let write_res = init_writer.write_all(&init_json);
    drop(init_writer);
    drop(init_json);

    let status_reader = unsafe { fs::File::from_raw_fd(status_r) };
    let mut status = String::new();
    let _ = BufReader::new(status_reader).read_line(&mut status);

    let status = status.trim();
    if let Err(e) = write_res {
        let _ = child.try_wait();
        bail!("failed to hand off lease state to daemon: {e}");
    }
    if status != "ready" {
        let _ = child.try_wait();
        if let Some(msg) = status.strip_prefix("error:") {
            bail!("lease daemon failed to start: {}", msg.trim());
        }
        bail!("lease daemon failed to start");
    }

    let mode = if opts.allow_uid { "uid" } else { "cap" };
    println!(
        "🛡️  lease '{name}' active (apps: {}, ttl: {}, mode: {mode})",
        session.apps.join(","),
        format_duration(ttl.as_secs())
    );
    println!("  attach: jit-auth lease attach {name}");
    println!("  exec:   jit-auth lease exec {name} -- <cmd> [args...]");
    println!("  env:    eval \"$(jit-auth lease env {name})\"");
    println!("  revoke: jit-auth lease revoke {name}");
    Ok(())
}

/// `jit-auth lease ls`
pub fn ls() -> Result<()> {
    let dir = default_leases_dir()?;
    if !dir.is_dir() {
        println!("No active leases.");
        return Ok(());
    }
    let mut entries: Vec<PathBuf> = fs::read_dir(&dir)?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.is_dir())
        .collect();
    entries.sort();
    if entries.is_empty() {
        println!("No active leases.");
        return Ok(());
    }
    let now = now_epoch_secs();
    println!("{:<20} {:<24} {:<12} MODE", "NAME", "APPS", "REMAINING");
    for path in entries {
        let fallback_name = path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("?")
            .to_string();
        match read_lease_meta(&path) {
            Ok(meta) => {
                let remaining = if !is_pid_alive(meta.daemon_pid) {
                    "stale".to_string()
                } else if now >= meta.expires_at {
                    "expired".to_string()
                } else {
                    format_duration(meta.expires_at - now)
                };
                let mode = if meta.allow_uid { "uid" } else { "cap" };
                println!(
                    "{:<20} {:<24} {:<12} {}",
                    meta.name,
                    meta.apps.join(","),
                    remaining,
                    mode
                );
            }
            Err(_) => {
                println!("{:<20} {:<24} {:<12} ?", fallback_name, "-", "stale");
            }
        }
    }
    Ok(())
}

/// `jit-auth lease attach <name> [--shell <path>]`
pub fn attach(name: &str, shell_opt: Option<&str>) -> Result<i32> {
    let (lease_dir, meta) = load_active_lease(name)?;
    let shell = shell_opt
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| env::var("SHELL").ok().filter(|s| !s.is_empty()))
        .unwrap_or_else(|| "/bin/sh".to_string());
    let mut cmd = Command::new(&shell);
    for var in FORBIDDEN_ENV {
        cmd.env_remove(var);
    }
    for (k, v) in lease_env_entries(&lease_dir, &meta) {
        cmd.env(k, v);
    }
    cmd.env("PS1", format!("[lease:{}] ${{PS1}}", meta.name));
    let status = cmd
        .status()
        .with_context(|| format!("cannot spawn shell {shell}"))?;
    let code = match status.code() {
        Some(c) => c,
        None => 128 + status.signal().unwrap_or(0),
    };
    Ok(code)
}

/// `jit-auth lease exec <name> -- <cmd> [args...]`
pub fn exec(name: &str, cmd: &[String]) -> Result<()> {
    if cmd.is_empty() {
        bail!("lease exec requires -- <command>");
    }
    let (lease_dir, meta) = load_active_lease(name)?;
    let mut env_list: Vec<(String, String)> = env::vars()
        .filter(|(k, _)| !FORBIDDEN_ENV.contains(&k.as_str()))
        .collect();
    for (k, v) in lease_env_entries(&lease_dir, &meta) {
        set_env_pair(&mut env_list, &k, &v);
    }
    // glibc `execvpe` searches the caller's PATH rather than envp's PATH, so
    // resolve bare command names against the lease wrapper bin dir directly.
    let program = if !cmd[0].contains('/') {
        let wrapped = lease_dir.join("bin").join(&cmd[0]);
        if wrapped.is_file() {
            wrapped.to_string_lossy().into_owned()
        } else {
            cmd[0].clone()
        }
    } else {
        cmd[0].clone()
    };
    broker::exec_with_env(&program, cmd, &env_list)
}

/// `jit-auth lease env <name>`
pub fn print_env(name: &str) -> Result<()> {
    let (lease_dir, meta) = load_active_lease(name)?;
    for (k, v) in lease_env_entries(&lease_dir, &meta) {
        println!("export {k}={}", sh_quote(&v));
    }
    Ok(())
}

/// `jit-auth lease revoke <name>` or `jit-auth lease revoke --all`
pub fn revoke(name: Option<&str>, all: bool) -> Result<()> {
    if all && name.is_some() {
        bail!("cannot specify both a lease name and --all");
    }
    if !all && name.is_none() {
        bail!("specify a lease name or --all");
    }
    let leases_dir = default_leases_dir()?;
    if all {
        if !leases_dir.is_dir() {
            return Ok(());
        }
        let mut names: Vec<String> = fs::read_dir(&leases_dir)?
            .filter_map(|e| e.ok())
            .filter(|e| e.path().is_dir())
            .filter_map(|e| e.file_name().into_string().ok())
            .collect();
        names.sort();
        let mut first_err: Option<anyhow::Error> = None;
        for n in names {
            if let Err(e) = revoke_one(&leases_dir, &n) {
                eprintln!("⚠️  failed to revoke lease '{n}': {e}");
                if first_err.is_none() {
                    first_err = Some(e);
                }
            }
        }
        if let Some(e) = first_err {
            return Err(e);
        }
        return Ok(());
    }
    let n = name.expect("checked above");
    validate_lease_name(n)?;
    revoke_one(&leases_dir, n)
}

fn revoke_one(leases_dir: &Path, name: &str) -> Result<()> {
    let lease_dir = leases_dir.join(name);
    if !lease_dir.exists() {
        bail!("no active lease named '{name}'");
    }
    let Ok(meta) = read_lease_meta(&lease_dir) else {
        let _ = fs::remove_dir_all(&lease_dir);
        println!("🧹 removed stale lease '{name}'");
        return Ok(());
    };
    if !is_pid_alive(meta.daemon_pid) {
        let _ = fs::remove_dir_all(&lease_dir);
        println!("🧹 removed stale lease '{name}'");
        return Ok(());
    }
    let rc = unsafe { libc::kill(meta.daemon_pid, libc::SIGTERM) };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ESRCH) {
            let _ = fs::remove_dir_all(&lease_dir);
            println!("🧹 removed stale lease '{name}'");
            return Ok(());
        }
        return Err(err).with_context(|| format!("cannot signal lease daemon {}", meta.daemon_pid));
    }
    // Wait up to ~5s for clean teardown (writeback -> broker stop -> dir removal -> revoke).
    for _ in 0..50 {
        if !is_pid_alive(meta.daemon_pid) && !lease_dir.exists() {
            println!("🔒 revoked lease '{name}'");
            return Ok(());
        }
        if !is_pid_alive(meta.daemon_pid) {
            let _ = fs::remove_dir_all(&lease_dir);
            println!("🔒 revoked lease '{name}'");
            return Ok(());
        }
        thread::sleep(Duration::from_millis(100));
    }
    bail!(
        "timed out waiting for lease '{name}' daemon (pid {}) to exit",
        meta.daemon_pid
    )
}

// ── Internal detached daemon ─────────────────────────────────────────────

static DAEMON_SIGNAL: AtomicI32 = AtomicI32::new(0);

extern "C" fn handle_daemon_signal(sig: libc::c_int) {
    DAEMON_SIGNAL.store(sig, Ordering::SeqCst);
}

fn install_daemon_signal_handlers() {
    let handler = handle_daemon_signal as *const () as libc::sighandler_t;
    unsafe {
        let _ = libc::signal(libc::SIGINT, handler);
        let _ = libc::signal(libc::SIGTERM, handler);
    }
}

struct LeaseCleanupState {
    done: bool,
    lease_dir: PathBuf,
    lifecycle: Option<OwnedFd>,
    brokers: Vec<(String, Child)>,
    sockets: BTreeMap<String, PathBuf>,
    writebacks: Vec<Writeback>,
    bitwarden: Option<Bitwarden>,
    openbao: Option<OpenbaoClient>,
    infisical: Option<InfisicalClient>,
    revoke_on_exit: bool,
    exe: PathBuf,
    cap: Option<Zeroizing<String>>,
}

impl LeaseCleanupState {
    fn cleanup(&mut self) {
        if self.done {
            return;
        }
        self.done = true;

        // Writebacks run BEFORE brokers stop and BEFORE token revocation.
        let cap_env_val = self.cap.as_ref().map(|c| (CAP_ENV, c.as_str()));
        run_writebacks(
            &self.exe,
            &self.sockets,
            &self.writebacks,
            self.bitwarden.as_ref(),
            self.openbao.as_ref(),
            self.infisical.as_ref(),
            cap_env_val,
        );

        for (_, child) in &mut self.brokers {
            let _ = child.kill();
        }
        for (_, child) in &mut self.brokers {
            let _ = child.wait();
        }
        self.brokers.clear();

        self.lifecycle.take();
        let _ = fs::remove_dir_all(&self.lease_dir);

        if let Some(bao) = &self.openbao {
            if bao.minted() && self.revoke_on_exit {
                let _ = bao.revoke_self();
            }
        }
        self.cap.take();
    }
}

struct LeaseGuard(Option<LeaseCleanupState>);

impl Drop for LeaseGuard {
    fn drop(&mut self) {
        if let Some(mut state) = self.0.take() {
            state.cleanup();
        }
    }
}

fn read_init_fd(fd: RawFd) -> Result<Zeroizing<Vec<u8>>> {
    let mut file = unsafe { fs::File::from_raw_fd(fd) };
    let mut buf = Zeroizing::new(Vec::new());
    let mut chunk = Zeroizing::new([0u8; 65536]);
    loop {
        let n = match file.read(&mut chunk[..]) {
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => {
                std::mem::forget(file);
                return Err(e).context("cannot read daemon init fd");
            }
        };
        if n == 0 {
            break;
        }
        if buf.len() + n > MAX_INIT_BYTES {
            std::mem::forget(file);
            bail!("daemon init payload exceeds limit");
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    Ok(buf)
}

fn report_status(status_file: &mut fs::File, msg: &str) {
    let _ = status_file.write_all(msg.as_bytes());
    let _ = status_file.flush();
}

/// Internal entrypoint for `jit-auth lease-daemon`.
pub fn daemon(init_fd: RawFd, status_fd: RawFd) -> Result<()> {
    broker::harden_process()?;
    // Prevent any child process (serve / dump / bw) from inheriting our
    // bootstrap or readiness pipe descriptors.
    for fd in [init_fd, status_fd] {
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
        if flags >= 0 {
            unsafe { libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) };
        }
    }
    DAEMON_SIGNAL.store(0, Ordering::SeqCst);
    install_daemon_signal_handlers();

    let mut status_file = Some(unsafe { fs::File::from_raw_fd(status_fd) });
    match run_daemon(init_fd, &mut status_file) {
        Ok(()) => Ok(()),
        Err(e) => {
            if let Some(mut f) = status_file.take() {
                report_status(&mut f, &format!("error: {e:#}\n"));
            }
            Err(e)
        }
    }
}

fn run_daemon(init_fd: RawFd, status_slot: &mut Option<fs::File>) -> Result<()> {
    let raw = read_init_fd(init_fd)?;
    let mut init: DaemonInit =
        serde_json::from_slice(&raw).context("invalid daemon bootstrap JSON")?;
    // Immediately wipe the raw serialized bootstrap payload.
    drop(raw);

    let exe = env::current_exe().context("cannot determine jit-auth executable path")?;
    let lease_dir = init.lease_dir.clone();
    let bin_dir = lease_dir.join("bin");
    if let Some(leases_parent) = lease_dir.parent() {
        ensure_dir_0700(leases_parent)?;
    }
    ensure_dir_0700(&lease_dir)?;
    ensure_dir_0700(&bin_dir)?;

    let (lifecycle_path, lifecycle) = create_lifecycle_fifo(&lease_dir)?;

    let bitwarden = init.bw_init.take().map(|mut bw| {
        Bitwarden::from_parts(
            std::mem::take(&mut bw.cfg),
            std::mem::take(&mut bw.appdata_dir),
            secret_string(std::mem::take(&mut bw.session)),
        )
    });
    let (openbao, revoke_on_exit) = match init.bao_init.take() {
        Some(mut bao) => {
            let client = OpenbaoClient::from_parts(
                &bao.addr,
                &bao.namespace,
                secret_string(std::mem::take(&mut bao.token)),
                bao.minted,
            )?;
            (Some(client), bao.revoke_on_exit)
        }
        None => (None, false),
    };
    let infisical = match init.infisical_init.take() {
        Some(mut inf) => Some(InfisicalClient::from_parts(
            &inf.addr,
            &inf.workspace_id,
            &inf.environment,
            &inf.secret_path,
            secret_string(std::mem::take(&mut inf.token)),
            inf.minted,
        )?),
        None => None,
    };
    let cap = init.cap.take().map(Zeroizing::new);
    let writebacks: Vec<Writeback> = init.writebacks.drain(..).map(Writeback::from).collect();

    let mut guard = LeaseGuard(Some(LeaseCleanupState {
        done: false,
        lease_dir: lease_dir.clone(),
        lifecycle: Some(lifecycle),
        brokers: Vec::new(),
        sockets: BTreeMap::new(),
        writebacks,
        bitwarden,
        openbao,
        infisical,
        revoke_on_exit,
        exe: exe.clone(),
        cap: cap.clone(),
    }));

    let cap_bytes = cap.as_ref().map(|c| c.as_bytes());
    for (slot_name, content) in &init.slots {
        let socket = lease_dir.join(format!("{slot_name}.sock"));
        let child = spawn_broker(
            &exe,
            &socket,
            0,
            &lifecycle_path,
            content.as_bytes(),
            cap_bytes,
            init.allow_uid,
        )?;
        let st = guard.0.as_mut().expect("guard present");
        st.brokers.push((slot_name.clone(), child));
        st.sockets.insert(slot_name.clone(), socket);
    }

    // Drop plaintext slot copies now that broker memfds own them.
    for v in init.slots.values_mut() {
        v.zeroize();
    }
    init.slots.clear();

    let sockets: Vec<PathBuf> = guard
        .0
        .as_ref()
        .expect("guard present")
        .sockets
        .values()
        .cloned()
        .collect();
    wait_for_sockets(
        &sockets,
        &mut guard.0.as_mut().expect("guard present").brokers,
    )?;

    let cap_env = if init.allow_uid { None } else { Some(CAP_ENV) };
    for w in &init.wrappers {
        let socket = guard
            .0
            .as_ref()
            .expect("guard present")
            .sockets
            .get(&w.slot)
            .ok_or_else(|| anyhow!("no broker socket for slot '{}'", w.slot))?;
        let wrapper = crate::config::Wrapper {
            name: w.name.clone(),
            bin: w.bin.clone(),
            slot: w.slot.clone(),
            env_fd: w.env_fd.clone(),
            env_value: w.env_value.clone(),
            env_tmpfile: w.env_tmpfile.clone(),
        };
        let script = wrapper_script(&exe, socket, &wrapper, cap_env);
        let path = bin_dir.join(&w.name);
        fs::write(&path, script)
            .with_context(|| format!("cannot write wrapper {}", path.display()))?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700))
            .with_context(|| format!("cannot chmod wrapper {}", path.display()))?;
    }

    let meta = LeaseMeta {
        name: init.name.clone(),
        apps: init.apps.clone(),
        expires_at: init.expires_at,
        allow_uid: init.allow_uid,
        daemon_pid: std::process::id() as i32,
        sockets: guard.0.as_ref().expect("guard present").sockets.clone(),
        static_env: init.static_env.clone(),
        cap: cap.as_ref().map(|c| c.as_str().to_string()),
    };
    write_lease_meta_atomic(&lease_dir, &meta)?;

    let ttl_secs = init.ttl_secs;
    let deadline = Instant::now() + Duration::from_secs(ttl_secs);
    drop(init);
    drop(cap);

    // Signal readiness and close the status pipe so foreground `lease start`
    // observes EOF and exits immediately.
    if let Some(mut f) = status_slot.take() {
        report_status(&mut f, "ready\n");
    }

    // Wait loop: wake frequently for responsive revoke/expiry.
    while DAEMON_SIGNAL.load(Ordering::SeqCst) == 0 && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(200));
    }

    // Explicit drop triggers writeback -> broker kill -> dir removal -> revoke.
    drop(guard);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_duration_valid() {
        assert_eq!(parse_duration("30s").unwrap(), Duration::from_secs(30));
        assert_eq!(parse_duration("15m").unwrap(), Duration::from_secs(900));
        assert_eq!(parse_duration("4h").unwrap(), Duration::from_secs(14400));
        assert_eq!(parse_duration("1d").unwrap(), Duration::from_secs(86400));
        assert_eq!(parse_duration(" 2m ").unwrap(), Duration::from_secs(120));
    }

    #[test]
    fn parse_duration_invalid() {
        for bad in [
            "", "0s", "0h", "10", "s", "-5s", "10w", "1.5h", "abc", "10sm",
        ] {
            assert!(parse_duration(bad).is_err(), "expected error for '{bad}'");
        }
    }

    #[test]
    fn validate_lease_name_cases() {
        for good in ["dev", "k8s-prod", "app_1.2", "A.b-c_9"] {
            assert!(
                validate_lease_name(good).is_ok(),
                "expected ok for '{good}'"
            );
        }
        for bad in ["", ".", "..", "a/b", "a b", "a:b", "../x", "a\0b"] {
            assert!(
                validate_lease_name(bad).is_err(),
                "expected error for '{bad}'"
            );
        }
    }

    #[test]
    fn format_duration_cases() {
        assert_eq!(format_duration(0), "0s");
        assert_eq!(format_duration(45), "45s");
        assert_eq!(format_duration(125), "2m5s");
        assert_eq!(format_duration(3660), "1h1m");
        assert_eq!(format_duration(90000), "1d1h");
    }
}
