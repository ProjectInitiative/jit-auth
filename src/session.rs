//! `run` orchestration: backend auth, slot fetch, broker lifecycle, session
//! shell, opt-in writeback, and cleanup.
//!
//! Lifecycle (SPEC §7):
//! 1. Load config, resolve/dedupe apps, validate, check `required_env`.
//! 2. Lazily authenticate only the needed backends (Bitwarden / OpenBao / Infisical).
//! 3. Fetch each slot once into `Zeroizing` buffers; record initial SHA-256
//!    for writeback slots.
//! 4. Create the runtime dir + lifecycle FIFO, spawn one `serve` broker per
//!    slot feeding the secret over a pipe on fd 3.
//! 5. Write session-local wrapper scripts into `<runtime>/bin`.
//! 6. Drop parent secret copies, spawn the shell, propagate its exit status.
//! 7. Cleanup (once): writebacks -> stop brokers -> remove runtime dir ->
//!    revoke minted OpenBao token.

use crate::bitwarden::Bitwarden;
use crate::config::{
    self, load_config, resolve_config_path, resolve_session, validate, validate_wrappers,
    ResolvedSession, SlotSource,
};
use crate::infisical::{self, InfisicalClient};
use crate::local;
use crate::openbao::{self, OpenbaoClient};
use crate::secret::{secret_string, sha256_hex, strip_trailing_newlines, SecretString};
use anyhow::{anyhow, bail, Context, Result};
use serde_json::{Map, Value};
use std::collections::BTreeMap;
use std::env;
use std::ffi::CString;
use std::fs;
use std::io::Write;
use std::os::fd::{FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicI32, Ordering};
use std::thread;
use std::time::Duration;
use zeroize::Zeroizing;

/// Credential environment variables that must never reach the session shell
/// or its children.
pub(crate) const FORBIDDEN_ENV: &[&str] = &[
    "BW_SESSION",
    "BAO_TOKEN",
    "BAO_SESSION_TOKEN",
    "INFISICAL_TOKEN",
    "BW_PASSWORD",
    "BW_CLIENTID",
    "BW_CLIENTSECRET",
];

/// Options for `jit-auth run`.
#[derive(Debug, Clone, Default)]
pub struct RunOptions {
    pub config_path: Option<PathBuf>,
    pub sync: bool,
    pub shell: Option<String>,
}

/// Metadata needed to write a slot back on session exit.
#[derive(Debug, Clone)]
pub(crate) struct Writeback {
    pub(crate) slot: String,
    pub(crate) source: SlotSource,
    pub(crate) item: String,
    pub(crate) path: String,
    pub(crate) field: String,
    pub(crate) init_hash: String,
    pub(crate) bao_data: Option<Map<String, Value>>,
    pub(crate) bao_version: Option<u64>,
}

/// Authenticated backends and fetched slot contents ready to hand off to
/// brokers (either in-process for `run` or via pipe for `lease start`).
pub(crate) struct PreparedSession {
    pub(crate) cfg: config::Config,
    pub(crate) session: ResolvedSession,
    pub(crate) slot_contents: BTreeMap<String, SecretString>,
    pub(crate) writebacks: Vec<Writeback>,
    pub(crate) bitwarden: Option<Bitwarden>,
    pub(crate) openbao: Option<OpenbaoClient>,
    pub(crate) infisical: Option<InfisicalClient>,
}

/// State needed by the once-only cleanup routine.
struct CleanupState {
    done: bool,
    runtime_dir: PathBuf,
    lifecycle: Option<OwnedFd>,
    brokers: Vec<(String, Child)>,
    sockets: BTreeMap<String, PathBuf>,
    writebacks: Vec<Writeback>,
    bitwarden: Option<Bitwarden>,
    openbao: Option<OpenbaoClient>,
    infisical: Option<InfisicalClient>,
    revoke_on_exit: bool,
    exe: PathBuf,
}

impl CleanupState {
    fn cleanup(&mut self) {
        if self.done {
            return;
        }
        self.done = true;

        // Writebacks run BEFORE brokers stop (memfds must be readable) and
        // BEFORE the minted OpenBao token is revoked.
        run_writebacks(
            &self.exe,
            &self.sockets,
            &self.writebacks,
            self.bitwarden.as_ref(),
            self.openbao.as_ref(),
            self.infisical.as_ref(),
            None,
        );

        // Brokers die first so nothing can serve credentials afterwards;
        // their memfds — the only copies of the configs — close with them.
        for (_, child) in &mut self.brokers {
            let _ = child.kill();
        }
        for (_, child) in &mut self.brokers {
            let _ = child.wait();
        }
        self.brokers.clear();

        // Drop the lifecycle FIFO hold and remove the session dir.
        self.lifecycle.take();
        let _ = fs::remove_dir_all(&self.runtime_dir);

        // Revoke the minted OpenBao token strictly last, best-effort.
        if let Some(bao) = &self.openbao {
            if bao.minted() && self.revoke_on_exit {
                if let Err(e) = bao.revoke_self() {
                    eprintln!("⚠️  OpenBao token revoke failed: {e}");
                }
            }
        }
    }
}

/// Run opt-in writebacks for any modified slots before brokers are stopped.
pub(crate) fn run_writebacks(
    exe: &Path,
    sockets: &BTreeMap<String, PathBuf>,
    writebacks: &[Writeback],
    bitwarden: Option<&Bitwarden>,
    openbao: Option<&OpenbaoClient>,
    infisical: Option<&InfisicalClient>,
    cap_env_val: Option<(&str, &str)>,
) {
    if writebacks.is_empty() {
        return;
    }
    for wb in writebacks {
        let Some(socket) = sockets.get(&wb.slot) else {
            continue;
        };
        if !socket.exists() {
            continue;
        }
        let raw = match dump_socket(exe, socket, cap_env_val) {
            Ok(v) => Zeroizing::new(v),
            Err(_) => {
                eprintln!(
                    "⚠️  writeback: failed to read final state for slot '{}'",
                    wb.slot
                );
                continue;
            }
        };
        // Mirror shell `$(...)` / the reference broker: strip trailing \n.
        let mut end = raw.len();
        while end > 0 && raw[end - 1] == b'\n' {
            end -= 1;
        }
        let bytes = &raw[..end];
        if bytes.is_empty() {
            eprintln!(
                "⚠️  writeback: refusing to persist empty content for slot '{}'",
                wb.slot
            );
            continue;
        }
        let new_hash = sha256_hex(bytes);
        if new_hash == wb.init_hash {
            continue;
        }
        let new_val = Zeroizing::new(String::from_utf8_lossy(bytes).into_owned());
        match wb.source {
            SlotSource::Openbao => {
                let Some(bao) = openbao else {
                    eprintln!(
                        "⚠️  writeback: no OpenBao token available for slot '{}'",
                        wb.slot
                    );
                    continue;
                };
                let data = wb.bao_data.clone().unwrap_or_default();
                match bao.write_field(&wb.path, &wb.field, &new_val, &data, wb.bao_version) {
                    Ok(()) => match wb.bao_version {
                        Some(ver) => eprintln!(
                            "💾 writeback: updated slot '{}' in OpenBao ({}, cas={})",
                            wb.slot, wb.path, ver
                        ),
                        None => eprintln!(
                            "💾 writeback: updated slot '{}' in OpenBao ({})",
                            wb.slot, wb.path
                        ),
                    },
                    Err(_) => {
                        let cas = wb
                            .bao_version
                            .map(|v| format!(", cas={v}"))
                            .unwrap_or_default();
                        eprintln!(
                            "⚠️  writeback: OpenBao update failed for slot '{}' ({}{}) — remote left unchanged",
                            wb.slot, wb.path, cas
                        );
                    }
                }
            }
            SlotSource::Bitwarden => {
                let Some(bw) = bitwarden else {
                    eprintln!(
                        "⚠️  writeback: no Bitwarden session available for slot '{}'",
                        wb.slot
                    );
                    continue;
                };
                bw.write_notes(&wb.item, &new_val);
            }
            SlotSource::OpenbaoSelf
            | SlotSource::InfisicalSelf
            | SlotSource::Keyring
            | SlotSource::Command => {}
            SlotSource::Infisical => {
                let Some(inf) = infisical else {
                    eprintln!(
                        "⚠️  writeback: no Infisical token available for slot '{}'",
                        wb.slot
                    );
                    continue;
                };
                match inf.write_secret(&wb.field, &wb.path, &new_val) {
                    Ok(()) => eprintln!(
                        "💾 writeback: updated slot '{}' in Infisical ({}#{})",
                        wb.slot, wb.path, wb.field
                    ),
                    Err(_) => eprintln!(
                        "⚠️  writeback: Infisical update failed for slot '{}' ({}#{}) — remote left unchanged",
                        wb.slot, wb.path, wb.field
                    ),
                }
            }
        }
    }
}

/// Runs [`CleanupState::cleanup`] on drop so every error/panic path after
/// broker spawn still tears the session down exactly once.
struct SessionGuard {
    state: Option<CleanupState>,
}

impl SessionGuard {
    fn new(state: CleanupState) -> Self {
        SessionGuard { state: Some(state) }
    }

    fn state_mut(&mut self) -> &mut CleanupState {
        self.state.as_mut().expect("session state present")
    }

    fn state_ref(&self) -> &CleanupState {
        self.state.as_ref().expect("session state present")
    }
}

impl Drop for SessionGuard {
    fn drop(&mut self) {
        if let Some(mut state) = self.state.take() {
            state.cleanup();
        }
    }
}

static SIGNAL: AtomicI32 = AtomicI32::new(0);

extern "C" fn handle_signal(sig: libc::c_int) {
    SIGNAL.store(sig, Ordering::SeqCst);
}

fn install_signal_handlers() {
    let handler = handle_signal as *const () as libc::sighandler_t;
    unsafe {
        let _ = libc::signal(libc::SIGINT, handler);
        let _ = libc::signal(libc::SIGTERM, handler);
    }
}

/// Validate config, lazily authenticate needed backends, and fetch each slot
/// once into `Zeroizing` buffers.
pub(crate) fn prepare_session(
    apps: &[String],
    config_override: Option<&Path>,
    sync: bool,
) -> Result<PreparedSession> {
    let config_path = resolve_config_path(config_override)?;
    let cfg = load_config(&config_path)?;
    validate(&cfg, apps)?;
    let session = resolve_session(&cfg, apps)?;
    validate_wrappers(&session)?;
    config::check_required_env(&session.required_env, &session.static_env, &|k| {
        env::var(k).ok()
    })?;

    // ── Lazily authenticate only the backends we need ─────────────────────
    let need_bw = session
        .slots
        .values()
        .any(|s| s.source == SlotSource::Bitwarden);
    let need_bao = session
        .slots
        .values()
        .any(|s| matches!(s.source, SlotSource::Openbao | SlotSource::OpenbaoSelf));
    let need_infisical = session
        .slots
        .values()
        .any(|s| matches!(s.source, SlotSource::Infisical | SlotSource::InfisicalSelf));

    let mut bw: Option<Bitwarden> = None;
    if need_bw {
        // First Bitwarden slot (lexicographic) for the sanity read.
        let first_item = session
            .slots
            .values()
            .find(|s| s.source == SlotSource::Bitwarden)
            .map(|s| s.item.as_str())
            .unwrap_or("");
        println!("🔐 Unlocking Bitwarden...");
        bw = Some(Bitwarden::authenticate(
            &cfg.backend.bitwarden,
            first_item,
            sync,
        )?);
    }

    let mut bao: Option<OpenbaoClient> = None;
    if need_bao {
        println!("🔐 Authenticating to OpenBao...");
        bao = Some(openbao::authenticate(&cfg.backend.openbao)?);
    }

    let mut inf: Option<InfisicalClient> = None;
    if need_infisical {
        println!("🔐 Authenticating to Infisical...");
        inf = Some(infisical::authenticate(&cfg.backend.infisical)?);
    }

    // ── Fetch each slot once into Zeroizing buffers ───────────────────────
    let mut slot_contents: BTreeMap<String, SecretString> = BTreeMap::new();
    let mut writebacks: Vec<Writeback> = Vec::new();
    let mut bao_writeback: BTreeMap<String, (Map<String, Value>, Option<u64>)> = BTreeMap::new();

    for (slot_name, slot) in &session.slots {
        let content: SecretString = match slot.source {
            SlotSource::Bitwarden => {
                let client = bw
                    .as_ref()
                    .ok_or_else(|| anyhow!("Bitwarden backend not authenticated"))?;
                client.fetch_notes(&slot.item).with_context(|| {
                    format!("failed to retrieve slot '{slot_name}' from Bitwarden")
                })?
            }
            SlotSource::Openbao => {
                let client = bao
                    .as_ref()
                    .ok_or_else(|| anyhow!("OpenBao backend not authenticated"))?;
                let fetched = client
                    .fetch_field(&slot.path, &slot.field)
                    .with_context(|| {
                        format!(
                            "failed to retrieve field '{}' for slot '{}' from OpenBao ({})",
                            slot.field, slot_name, slot.path
                        )
                    })?;
                if fetched.value.is_empty() {
                    bail!("failed to retrieve slot '{slot_name}' from OpenBao (empty)");
                }
                if slot.writeback {
                    // Drop the duplicated secret field from the captured map;
                    // write_field re-inserts it from the new value. Sibling
                    // keys are preserved.
                    let mut data = fetched.data;
                    data.remove(&slot.field);
                    bao_writeback.insert(slot_name.clone(), (data, fetched.version));
                }
                fetched.value
            }
            SlotSource::OpenbaoSelf => {
                let client = bao
                    .as_ref()
                    .ok_or_else(|| anyhow!("OpenBao backend not authenticated"))?;
                secret_string(client.token().to_string())
            }
            SlotSource::Infisical => {
                let client = inf
                    .as_ref()
                    .ok_or_else(|| anyhow!("Infisical backend not authenticated"))?;
                let sp = if slot.path.is_empty() {
                    &cfg.backend.infisical.secret_path
                } else {
                    &slot.path
                };
                let value = client.fetch_secret(&slot.field, sp).with_context(|| {
                    format!(
                        "failed to retrieve secret '{}' for slot '{}' from Infisical ({})",
                        slot.field, slot_name, sp
                    )
                })?;
                if value.is_empty() {
                    bail!("failed to retrieve slot '{slot_name}' from Infisical (empty)");
                }
                value
            }
            SlotSource::InfisicalSelf => {
                let client = inf
                    .as_ref()
                    .ok_or_else(|| anyhow!("Infisical backend not authenticated"))?;
                secret_string(client.token().to_string())
            }
            SlotSource::Keyring => local::fetch_keyring(&cfg.backend.keyring.get_bin, &slot.item)
                .with_context(|| {
                format!("failed to retrieve slot '{slot_name}' from keyring")
            })?,
            SlotSource::Command => local::fetch_command(
                &cfg.backend.keyring.get_bin,
                &slot.command,
                slot.stdin_keyring_entry.as_deref(),
                &slot.env_keyring,
            )
            .with_context(|| format!("failed to retrieve slot '{slot_name}' from command"))?,
        };

        if slot.writeback {
            let init_hash = sha256_hex(strip_trailing_newlines(&content).as_bytes());
            let (bao_data, bao_version) = bao_writeback
                .remove(slot_name)
                .map(|(d, v)| (Some(d), v))
                .unwrap_or((None, None));
            let wb_path = if slot.source == SlotSource::Infisical && slot.path.is_empty() {
                cfg.backend.infisical.secret_path.clone()
            } else {
                slot.path.clone()
            };
            writebacks.push(Writeback {
                slot: slot_name.clone(),
                source: slot.source,
                item: slot.item.clone(),
                path: wb_path,
                field: slot.field.clone(),
                init_hash,
                bao_data,
                bao_version,
            });
        }

        slot_contents.insert(slot_name.clone(), content);
    }

    Ok(PreparedSession {
        cfg,
        session,
        slot_contents,
        writebacks,
        bitwarden: bw,
        openbao: bao,
        infisical: inf,
    })
}

pub(crate) fn resolve_runtime_base(cfg: &config::Config) -> Result<String> {
    cfg.session
        .runtime_dir
        .clone()
        .filter(|s| !s.is_empty())
        .or_else(|| env::var("XDG_RUNTIME_DIR").ok().filter(|s| !s.is_empty()))
        .ok_or_else(|| anyhow!("XDG_RUNTIME_DIR is not set"))
}

pub(crate) fn create_lifecycle_fifo(dir: &Path) -> Result<(PathBuf, OwnedFd)> {
    let lifecycle_path = dir.join("lifecycle");
    let cpath = CString::new(lifecycle_path.as_os_str().as_bytes())
        .context("invalid lifecycle fifo path")?;
    let _ = fs::remove_file(&lifecycle_path);
    if unsafe { libc::mkfifo(cpath.as_ptr(), 0o600) } != 0 {
        return Err(std::io::Error::last_os_error()).context("cannot create lifecycle fifo");
    }
    // Parent holds the FIFO open read+write (O_CLOEXEC so children do not
    // inherit the writer): brokers see EOF when this process exits.
    let life_fd = unsafe { libc::open(cpath.as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) };
    if life_fd < 0 {
        return Err(std::io::Error::last_os_error()).context("cannot open lifecycle fifo");
    }
    Ok((lifecycle_path, unsafe { OwnedFd::from_raw_fd(life_fd) }))
}

pub(crate) fn wait_for_sockets(sockets: &[PathBuf], brokers: &mut [(String, Child)]) -> Result<()> {
    for _ in 0..50 {
        if sockets.iter().all(|p| {
            fs::symlink_metadata(p)
                .map(|m| m.file_type().is_socket())
                .unwrap_or(false)
        }) {
            return Ok(());
        }
        let alive = brokers
            .iter_mut()
            .any(|(_, child)| matches!(child.try_wait(), Ok(None)));
        if !alive {
            bail!("jit-auth helper failed to start");
        }
        thread::sleep(Duration::from_millis(100));
    }
    bail!("jit-auth helper failed to start")
}

/// Run an authenticated session for `apps`.
pub fn run(apps: &[String], opts: &RunOptions) -> Result<i32> {
    let prepared = prepare_session(apps, opts.config_path.as_deref(), opts.sync)?;
    let PreparedSession {
        cfg,
        session,
        slot_contents,
        writebacks,
        bitwarden: bw,
        openbao: bao,
        infisical: inf,
    } = prepared;

    // ── Runtime dir + lifecycle FIFO ──────────────────────────────────────
    let runtime_base = resolve_runtime_base(&cfg)?;
    let exe = env::current_exe().context("cannot determine jit-auth executable path")?;
    let runtime_dir = PathBuf::from(&runtime_base).join(format!(
        "jit-auth-{}-{}",
        session.name,
        std::process::id()
    ));
    let bin_dir = runtime_dir.join("bin");
    fs::create_dir_all(&bin_dir)
        .with_context(|| format!("cannot create runtime dir {}", runtime_dir.display()))?;
    fs::set_permissions(&runtime_dir, fs::Permissions::from_mode(0o700))
        .with_context(|| format!("cannot chmod {}", runtime_dir.display()))?;
    fs::set_permissions(&bin_dir, fs::Permissions::from_mode(0o700))
        .with_context(|| format!("cannot chmod {}", bin_dir.display()))?;

    let (lifecycle_path, lifecycle) = create_lifecycle_fifo(&runtime_dir)?;

    let mut guard = SessionGuard::new(CleanupState {
        done: false,
        runtime_dir: runtime_dir.clone(),
        lifecycle: Some(lifecycle),
        brokers: Vec::new(),
        sockets: BTreeMap::new(),
        writebacks,
        bitwarden: bw,
        openbao: bao,
        infisical: inf,
        revoke_on_exit: cfg.backend.openbao.revoke_on_exit,
        exe: exe.clone(),
    });

    // ── Spawn one broker per slot, feeding the secret on fd 3 ─────────────
    let root_pid = std::process::id() as i32;
    for (slot_name, content) in &slot_contents {
        let socket = runtime_dir.join(format!("{slot_name}.sock"));
        let child = spawn_broker(
            &exe,
            &socket,
            root_pid,
            &lifecycle_path,
            content.as_bytes(),
            None,
            false,
        )?;
        let state = guard.state_mut();
        state.brokers.push((slot_name.clone(), child));
        state.sockets.insert(slot_name.clone(), socket);
    }

    // Poll for socket readiness (~5s) while ensuring brokers are alive.
    let sockets: Vec<PathBuf> = guard.state_ref().sockets.values().cloned().collect();
    wait_for_sockets(&sockets, &mut guard.state_mut().brokers)?;

    // ── Session-local PATH wrappers (identifiers/store paths only) ────────
    for wrapper in session.wrappers.values() {
        let socket = guard
            .state_ref()
            .sockets
            .get(&wrapper.slot)
            .ok_or_else(|| anyhow!("no broker socket for slot '{}'", wrapper.slot))?;
        let script = wrapper_script(&exe, socket, wrapper, None);
        let path = bin_dir.join(&wrapper.name);
        fs::write(&path, script)
            .with_context(|| format!("cannot write wrapper {}", path.display()))?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700))
            .with_context(|| format!("cannot chmod wrapper {}", path.display()))?;
    }

    // Drop the parent's plaintext copies: the broker memfds own the only
    // remaining plaintexts.
    drop(slot_contents);

    // ── Spawn the session shell ───────────────────────────────────────────
    let shell = opts
        .shell
        .clone()
        .or_else(|| cfg.session.shell.clone())
        .filter(|s| !s.is_empty())
        .or_else(|| env::var("SHELL").ok().filter(|s| !s.is_empty()))
        .unwrap_or_else(|| "/bin/sh".to_string());
    let mut shell_cmd = build_shell_command(&shell, &bin_dir, &session);
    println!("🛡️  {} auth session active", session.name);
    let mut child = shell_cmd
        .spawn()
        .with_context(|| format!("cannot spawn shell {shell}"))?;

    install_signal_handlers();
    let mut forwarded = 0;
    let status = loop {
        if let Some(st) = child.try_wait().context("failed to wait for shell")? {
            break st;
        }
        let sig = SIGNAL.load(Ordering::SeqCst);
        if sig != 0 && sig != forwarded {
            unsafe {
                libc::kill(child.id() as i32, sig);
            }
            forwarded = sig;
        }
        thread::sleep(Duration::from_millis(25));
    };

    println!(
        "🔒 {} auth session terminated (credential gone)",
        session.name
    );
    // Cleanup runs here: writebacks -> stop brokers -> remove dir -> revoke.
    drop(guard);

    let code = match status.code() {
        Some(c) => c,
        None => 128 + status.signal().unwrap_or(0),
    };
    Ok(code)
}

fn build_shell_command(shell: &str, bin_dir: &Path, session: &ResolvedSession) -> Command {
    let mut cmd = Command::new(shell);
    let old_path = env::var("PATH").unwrap_or_default();
    let new_path = if old_path.is_empty() {
        bin_dir.display().to_string()
    } else {
        format!("{}:{}", bin_dir.display(), old_path)
    };
    cmd.env("PATH", new_path);
    for var in FORBIDDEN_ENV {
        cmd.env_remove(var);
    }
    for (k, v) in &session.static_env {
        if !FORBIDDEN_ENV.contains(&k.as_str()) {
            cmd.env(k, v);
        }
    }
    cmd.env("JIT_AUTH_SESSION", &session.name);
    // Best-effort prompt mark (user themes can override via JIT_AUTH_SESSION).
    cmd.env("PS1", format!("[{}] ${{PS1}}", session.name));
    cmd
}

pub(crate) fn sh_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

pub(crate) fn wrapper_script(
    exe: &Path,
    socket: &Path,
    wrapper: &config::Wrapper,
    cap_env: Option<&str>,
) -> String {
    let mut line = String::new();
    line.push_str("#!/bin/sh\n");
    line.push_str("exec ");
    line.push_str(&sh_quote(&exe.to_string_lossy()));
    line.push_str(" exec-client --socket ");
    line.push_str(&sh_quote(&socket.to_string_lossy()));
    if let Some(var) = cap_env {
        line.push_str(" --cap-env ");
        line.push_str(&sh_quote(var));
    }
    for var in &wrapper.env_fd {
        line.push_str(" --env ");
        line.push_str(&sh_quote(var));
    }
    for var in &wrapper.env_value {
        line.push_str(" --env-value ");
        line.push_str(&sh_quote(var));
    }
    for var in &wrapper.env_tmpfile {
        line.push_str(" --env-tmpfile ");
        line.push_str(&sh_quote(var));
    }
    line.push_str(" -- ");
    line.push_str(&sh_quote(&wrapper.bin));
    line.push_str(" \"$@\"\n");
    line
}

/// Spawn `serve` with the secret fed over a pipe dup2'd onto fd 3 (and an
/// optional capability nonce fed over a pipe dup2'd onto fd 4). No named file
/// ever holds secret bytes.
pub(crate) fn spawn_broker(
    exe: &Path,
    socket: &Path,
    root_pid: i32,
    fifo: &Path,
    secret: &[u8],
    cap: Option<&[u8]>,
    allow_uid: bool,
) -> Result<Child> {
    let mut fds = [0 as libc::c_int; 2];
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err(std::io::Error::last_os_error()).context("cannot create config pipe");
    }
    let read_fd = fds[0];
    let write_fd = fds[1];

    let cap_pipe = if cap.is_some() {
        let mut cfds = [0 as libc::c_int; 2];
        if unsafe { libc::pipe2(cfds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
            unsafe {
                libc::close(read_fd);
                libc::close(write_fd);
            }
            return Err(std::io::Error::last_os_error()).context("cannot create cap pipe");
        }
        Some((cfds[0], cfds[1]))
    } else {
        None
    };

    let stdin_file = fs::File::open(fifo)
        .with_context(|| format!("cannot open lifecycle fifo {}", fifo.display()))?;
    let mut cmd = Command::new(exe);
    cmd.env_clear();
    cmd.arg("serve")
        .arg("--socket")
        .arg(socket)
        .arg("--root-pid")
        .arg(root_pid.to_string())
        .arg("--config-fd")
        .arg("3");
    if cap_pipe.is_some() {
        cmd.arg("--cap-fd").arg("4");
    } else if allow_uid {
        cmd.arg("--allow-uid");
    }
    cmd.stdin(Stdio::from(stdin_file));
    cmd.stdout(Stdio::null());
    cmd.stderr(Stdio::inherit());
    let cap_read_fd = cap_pipe.map(|(r, _)| r);
    unsafe {
        cmd.pre_exec(move || {
            let tmp_secret = libc::fcntl(read_fd, libc::F_DUPFD_CLOEXEC, 5);
            if tmp_secret < 0 {
                return Err(std::io::Error::last_os_error());
            }
            let tmp_cap = if let Some(cr) = cap_read_fd {
                let c = libc::fcntl(cr, libc::F_DUPFD_CLOEXEC, 5);
                if c < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Some(c)
            } else {
                None
            };
            if libc::dup2(tmp_secret, 3) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            let flags = libc::fcntl(3, libc::F_GETFD);
            if flags >= 0 {
                libc::fcntl(3, libc::F_SETFD, flags & !libc::FD_CLOEXEC);
            }
            if let Some(tc) = tmp_cap {
                if libc::dup2(tc, 4) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                let cflags = libc::fcntl(4, libc::F_GETFD);
                if cflags >= 0 {
                    libc::fcntl(4, libc::F_SETFD, cflags & !libc::FD_CLOEXEC);
                }
            }
            Ok(())
        });
    }
    let child = match cmd.spawn() {
        Ok(child) => child,
        Err(e) => {
            unsafe {
                libc::close(read_fd);
                libc::close(write_fd);
                if let Some((cr, cw)) = cap_pipe {
                    libc::close(cr);
                    libc::close(cw);
                }
            }
            return Err(e).context("cannot spawn jit-auth broker");
        }
    };
    // Parent closes read ends; the child inherited them on fd 3 (and fd 4).
    unsafe {
        libc::close(read_fd);
        if let Some((cr, _)) = cap_pipe {
            libc::close(cr);
        }
    }
    // Feed secret first (matches broker read order: config_fd then cap_fd).
    let mut writer = unsafe { fs::File::from_raw_fd(write_fd) };
    writer
        .write_all(secret)
        .context("cannot send secret to broker")?;
    drop(writer);
    if let (Some(cap_bytes), Some((_, cw))) = (cap, cap_pipe) {
        let mut cwriter = unsafe { fs::File::from_raw_fd(cw) };
        cwriter
            .write_all(cap_bytes)
            .context("cannot send capability nonce to broker")?;
        drop(cwriter);
    }
    Ok(child)
}

pub(crate) fn dump_socket(
    exe: &Path,
    socket: &Path,
    cap_env_val: Option<(&str, &str)>,
) -> Result<Vec<u8>> {
    let mut cmd = Command::new(exe);
    cmd.env_clear().arg("dump").arg("--socket").arg(socket);
    if let Some((var, val)) = cap_env_val {
        cmd.arg("--cap-env").arg(var).env(var, val);
    }
    let out = cmd.output().context("cannot run jit-auth dump")?;
    if !out.status.success() {
        bail!("jit-auth dump failed");
    }
    Ok(out.stdout)
}
