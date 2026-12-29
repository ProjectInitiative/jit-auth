//! Session credential broker: `serve`, `exec-client`, and `dump`.
//!
//! The broker owns one anonymous `memfd` created at startup and populated
//! once from its input fd. That RAM-only file is the authoritative MUTABLE
//! session state. On every authorized `GET`, the broker opens a fresh
//! open-file description on the same memfd (`/proc/self/fd/<memfd>` with
//! `O_RDWR` — independent offset, shared content) and passes it to the client
//! over `SCM_RIGHTS`.
//!
//! Platform operations are isolated behind three small traits so a future
//! target can swap them: `SecretStore`, `FdBroker`, `PeerCheck`. Only the
//! Linux implementation is shipped.

use anyhow::{anyhow, bail, Context, Result};
use std::fs::{DirBuilder, File, OpenOptions};
use std::io::{Read, Write};
use std::mem::size_of;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::io::IntoRawFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicI32, Ordering};
use std::time::Duration;
use zeroize::{Zeroize, Zeroizing};

/// Maximum secret size accepted from the config pipe.
pub const MAX_CONFIG_BYTES: usize = 4 * 1024 * 1024;

/// Maximum capability nonce size accepted from the cap pipe.
pub const MAX_CAP_BYTES: usize = 4096;

/// Maximum hops when walking `/proc/<pid>/status` `PPid:` to find `root_pid`.
pub const MAX_DESCENDANT_HOPS: usize = 128;

// ── Platform seams ───────────────────────────────────────────────────────

/// Anonymous backing store holding one secret's mutable bytes.
pub trait SecretStore {
    /// Opaque handle to the created store.
    type Handle;

    /// Create an anonymous store and populate it with `data`.
    fn create(&self, data: &[u8]) -> Result<Self::Handle>;

    /// Open a fresh open-file description (independent offset) on the store.
    fn reopen(&self, handle: &Self::Handle) -> Result<OwnedFd>;
}

/// Passes a usable descriptor to a child over a socket.
pub trait FdBroker {
    fn send_fd(&self, stream: &UnixStream, fd: RawFd) -> Result<()>;
    fn recv_fd(&self, stream: &UnixStream) -> Result<RawFd>;
}

/// Decides whether a peer process is authorized to receive the secret.
pub trait PeerCheck {
    /// Best-effort peer pid (`SO_PEERCRED`); 0 when unavailable.
    fn peer_pid(&self, stream: &UnixStream) -> i32;

    /// Peer uid (`SO_PEERCRED`); `None` when unavailable.
    fn peer_uid(&self, stream: &UnixStream) -> Option<u32>;

    /// True when `pid` is `root_pid` or a descendant of it.
    fn is_descendant(&self, pid: i32, root_pid: i32) -> bool;
}

// ── Linux implementations ────────────────────────────────────────────────

/// Linux `memfd_create`-backed anonymous store.
pub struct MemfdStore;

impl SecretStore for MemfdStore {
    type Handle = OwnedFd;

    fn create(&self, data: &[u8]) -> Result<OwnedFd> {
        let name = std::ffi::CString::new("jit-auth-config").expect("static name");
        let fd = unsafe { libc::memfd_create(name.as_ptr(), 0) };
        if fd < 0 {
            return Err(std::io::Error::last_os_error()).context("memfd_create failed");
        }
        let owned = unsafe { OwnedFd::from_raw_fd(fd) };
        let mut remaining: &[u8] = data;
        while !remaining.is_empty() {
            let n = unsafe {
                libc::write(
                    owned.as_raw_fd(),
                    remaining.as_ptr() as *const libc::c_void,
                    remaining.len(),
                )
            };
            if n < 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                bail!("cannot write session memfd: {err}");
            }
            remaining = &remaining[n as usize..];
        }
        // Rewind so the initial description starts at offset 0.
        if unsafe { libc::lseek(owned.as_raw_fd(), 0, libc::SEEK_SET) } < 0 {
            return Err(std::io::Error::last_os_error()).context("cannot rewind session memfd");
        }
        Ok(owned)
    }

    fn reopen(&self, handle: &OwnedFd) -> Result<OwnedFd> {
        let path = format!("/proc/self/fd/{}", handle.as_raw_fd());
        let cpath = std::ffi::CString::new(path).expect("fd path");
        let fd = unsafe { libc::open(cpath.as_ptr(), libc::O_RDWR) };
        if fd < 0 {
            return Err(std::io::Error::last_os_error()).context("cannot reopen session memfd");
        }
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }
}

/// `SCM_RIGHTS` over a Unix stream socket.
pub struct ScmRightsBroker;

impl FdBroker for ScmRightsBroker {
    fn send_fd(&self, stream: &UnixStream, fd: RawFd) -> Result<()> {
        send_fd_scm(stream.as_raw_fd(), fd)
    }

    fn recv_fd(&self, stream: &UnixStream) -> Result<RawFd> {
        recv_fd_scm(stream.as_raw_fd())
    }
}

/// `SO_PEERCRED` + `/proc/<pid>/status` `PPid:` walk.
pub struct ProcPeerCheck;

impl PeerCheck for ProcPeerCheck {
    fn peer_pid(&self, stream: &UnixStream) -> i32 {
        peer_cred(stream).map(|c| c.pid).unwrap_or(0)
    }

    fn peer_uid(&self, stream: &UnixStream) -> Option<u32> {
        peer_cred(stream).map(|c| c.uid)
    }

    fn is_descendant(&self, pid: i32, root_pid: i32) -> bool {
        is_descendant_linux(pid, root_pid, MAX_DESCENDANT_HOPS)
    }
}

fn peer_cred(stream: &UnixStream) -> Option<libc::ucred> {
    let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
    let mut len = size_of::<libc::ucred>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut cred as *mut _ as *mut libc::c_void,
            &mut len,
        )
    };
    if rc == 0 {
        Some(cred)
    } else {
        None
    }
}

/// Constant-time byte slice equality check for capability nonces.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0
}

fn send_fd_scm(sock: RawFd, fd: RawFd) -> Result<()> {
    let data = b"K";
    let mut iov = libc::iovec {
        iov_base: data.as_ptr() as *mut libc::c_void,
        iov_len: data.len(),
    };
    let cmsg_space = unsafe { libc::CMSG_SPACE(size_of::<libc::c_int>() as libc::c_uint) } as usize;
    let mut cmsg_buf = vec![0u8; cmsg_space];
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg_buf.as_mut_ptr() as *mut libc::c_void;
    msg.msg_controllen = cmsg_space as _;

    unsafe {
        let cmsg = libc::CMSG_FIRSTHDR(&msg);
        if cmsg.is_null() {
            bail!("cannot build SCM_RIGHTS control message");
        }
        (*cmsg).cmsg_level = libc::SOL_SOCKET;
        (*cmsg).cmsg_type = libc::SCM_RIGHTS;
        (*cmsg).cmsg_len = libc::CMSG_LEN(size_of::<libc::c_int>() as libc::c_uint) as _;
        std::ptr::copy_nonoverlapping(
            &fd as *const RawFd as *const u8,
            libc::CMSG_DATA(cmsg),
            size_of::<libc::c_int>(),
        );
    }

    let n = unsafe { libc::sendmsg(sock, &msg, 0) };
    if n < 0 {
        return Err(std::io::Error::last_os_error()).context("sendmsg failed");
    }
    Ok(())
}

fn recv_fd_scm(sock: RawFd) -> Result<RawFd> {
    let mut data = [0u8; 16];
    let mut iov = libc::iovec {
        iov_base: data.as_mut_ptr() as *mut libc::c_void,
        iov_len: data.len(),
    };
    let cmsg_space = unsafe { libc::CMSG_SPACE(size_of::<libc::c_int>() as libc::c_uint) } as usize;
    let mut cmsg_buf = vec![0u8; cmsg_space];
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg_buf.as_mut_ptr() as *mut libc::c_void;
    msg.msg_controllen = cmsg_space as _;

    let n = unsafe { libc::recvmsg(sock, &mut msg, 0) };
    if n < 0 {
        return Err(std::io::Error::last_os_error()).context("failed to receive credential");
    }

    unsafe {
        let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
        while !cmsg.is_null() {
            if (*cmsg).cmsg_level == libc::SOL_SOCKET && (*cmsg).cmsg_type == libc::SCM_RIGHTS {
                let mut fd: libc::c_int = -1;
                std::ptr::copy_nonoverlapping(
                    libc::CMSG_DATA(cmsg),
                    &mut fd as *mut libc::c_int as *mut u8,
                    size_of::<libc::c_int>(),
                );
                if fd >= 0 {
                    return Ok(fd);
                }
            }
            cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
        }
    }
    bail!("auth session did not provide a credential")
}

/// Read `/proc/<pid>/status` and return its `PPid:` value, or 0 when
/// unreadable.
pub fn ppid_of(pid: i32) -> i32 {
    let path = format!("/proc/{pid}/status");
    let Ok(content) = std::fs::read_to_string(path) else {
        return 0;
    };
    for line in content.lines() {
        if let Some(rest) = line.strip_prefix("PPid:") {
            if let Ok(v) = rest.trim().parse::<i32>() {
                return v;
            }
        }
    }
    0
}

/// True when `pid` is `root` or a process-tree descendant of `root`.
pub fn is_descendant_linux(pid: i32, root: i32, max_hops: usize) -> bool {
    let mut cur = pid;
    for _ in 0..max_hops {
        if cur == root {
            return true;
        }
        if cur <= 1 {
            return false;
        }
        cur = ppid_of(cur);
    }
    false
}

// ── serve ────────────────────────────────────────────────────────────────

/// Disable core dumps and block non-root same-UID `ptrace` / `/proc/<pid>/mem`
/// reads against this process (holds even when `kernel.yama.ptrace_scope = 0`).
pub fn harden_process() -> Result<()> {
    let rc = unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error()).context("prctl(PR_SET_DUMPABLE, 0) failed");
    }
    Ok(())
}

/// Read bytes from `fd`, capped at `max_bytes`, zeroizing temporary buffers.
fn read_fd_limited(fd: RawFd, max_bytes: usize, label: &str) -> Result<Vec<u8>> {
    let mut file = unsafe { std::fs::File::from_raw_fd(fd) };
    let mut buf = Vec::new();
    let mut chunk = [0u8; 65536];
    loop {
        let n = match file.read(&mut chunk) {
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => {
                chunk.zeroize();
                buf.zeroize();
                // Do not close the caller's fd on error: leak the File wrapper.
                std::mem::forget(file);
                return Err(e).with_context(|| format!("cannot read {label} fd"));
            }
        };
        if n == 0 {
            break;
        }
        if buf.len() + n > max_bytes {
            chunk.zeroize();
            buf.zeroize();
            std::mem::forget(file);
            bail!("{label} larger than {max_bytes} byte limit");
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    chunk.zeroize();
    // `file` closes the fd on drop; that is fine for the pipe.
    Ok(buf)
}

/// Read the initial secret from `config_fd` (default 3), capped at
/// `MAX_CONFIG_BYTES`.
pub fn read_config_fd(fd: RawFd) -> Result<Vec<u8>> {
    read_fd_limited(fd, MAX_CONFIG_BYTES, "config")
}

/// Read a capability nonce from `cap_fd`, trimming trailing newlines.
pub fn read_cap_fd(fd: RawFd) -> Result<Zeroizing<Vec<u8>>> {
    let mut buf = Zeroizing::new(read_fd_limited(fd, MAX_CAP_BYTES, "capability")?);
    while matches!(buf.last(), Some(b'\n' | b'\r')) {
        buf.pop();
    }
    if buf.is_empty() {
        bail!("capability nonce from --cap-fd is empty");
    }
    Ok(buf)
}

/// Read a capability nonce from an environment variable name, if requested.
fn read_cap_env(cap_env: Option<&str>) -> Result<Option<Zeroizing<String>>> {
    let Some(var) = cap_env else {
        return Ok(None);
    };
    let val = Zeroizing::new(
        std::env::var(var)
            .with_context(|| format!("capability environment variable {var} is not set"))?,
    );
    let trimmed = val.trim_end_matches(['\r', '\n']);
    if trimmed.is_empty() {
        bail!("capability environment variable {var} is empty");
    }
    if trimmed.len() == val.len() {
        Ok(Some(val))
    } else {
        Ok(Some(Zeroizing::new(trimmed.to_string())))
    }
}

pub fn serve(
    socket_path: &Path,
    root_pid: i32,
    config_fd: RawFd,
    cap_fd: Option<RawFd>,
    allow_uid: bool,
) -> Result<()> {
    harden_process()?;
    let mut config = read_config_fd(config_fd)?;
    let cap = match cap_fd {
        Some(fd) => Some(read_cap_fd(fd)?),
        None => None,
    };
    let store = MemfdStore;
    let memfd = store.create(&config)?;
    // Drop our plaintext copy; the memfd now holds the only plaintext.
    config.zeroize();
    drop(config);

    if let Some(dir) = socket_path.parent() {
        let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
    }
    if socket_path.exists() {
        let _ = std::fs::remove_file(socket_path);
    }
    let listener = UnixListener::bind(socket_path)
        .with_context(|| format!("cannot bind {}", socket_path.display()))?;
    std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(0o600))
        .with_context(|| format!("cannot chmod {}", socket_path.display()))?;
    listener
        .set_nonblocking(false)
        .context("cannot configure listener")?;

    // Readiness signal (parent also polls for the socket).
    println!("ready");
    let _ = std::io::stdout().flush();

    let peer_check = ProcPeerCheck;
    let broker = ScmRightsBroker;
    let my_uid = unsafe { libc::geteuid() };

    // Lifecycle pipe is stdin (fd 0) opened read-only on the session FIFO.
    let lifecycle_fd = libc::STDIN_FILENO;
    let listener_fd = listener.as_raw_fd();

    'outer: loop {
        let mut fds = [
            libc::pollfd {
                fd: lifecycle_fd,
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: listener_fd,
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        let rc = unsafe { libc::poll(fds.as_mut_ptr(), 2, -1) };
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err).context("poll failed");
        }
        // Lifecycle EOF (parent gone) stops the broker.
        if fds[0].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0 {
            let mut byte = [0u8; 1];
            let n = unsafe { libc::read(lifecycle_fd, byte.as_mut_ptr() as *mut libc::c_void, 1) };
            if n <= 0 {
                break 'outer;
            }
        }
        if fds[1].revents & libc::POLLIN == 0 {
            continue;
        }
        let (stream, _addr) = match listener.accept() {
            Ok(pair) => pair,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => continue,
        };
        if cap.is_some() || allow_uid {
            if peer_check.peer_uid(&stream) != Some(my_uid) {
                continue;
            }
        } else {
            let peer = peer_check.peer_pid(&stream);
            if root_pid > 0 && peer > 0 && !peer_check.is_descendant(peer, root_pid) {
                continue;
            }
        }
        let mut req_buf = Zeroizing::new([0u8; 512]);
        let n = match (&stream).read(&mut req_buf[..]) {
            Ok(n) => n,
            Err(_) => continue,
        };
        let mut req_bytes = &req_buf[..n];
        while matches!(req_bytes.last(), Some(b'\n' | b'\r')) {
            req_bytes = &req_bytes[..req_bytes.len() - 1];
        }
        if let Some(expected_cap) = cap.as_deref() {
            let Some(presented) = req_bytes.strip_prefix(b"GET ") else {
                continue;
            };
            if !constant_time_eq(presented, expected_cap.as_slice()) {
                continue;
            }
        } else {
            if req_bytes == b"SHUTDOWN" {
                break 'outer;
            }
            if req_bytes != b"GET" {
                continue;
            }
        }
        match store.reopen(&memfd) {
            Ok(desc) => {
                let _ = broker.send_fd(&stream, desc.as_raw_fd());
                // `desc` closes here; the client's received fd keeps the
                // open-file description alive.
            }
            Err(e) => {
                eprintln!("jit-auth-broker: cannot reopen session memfd: {e}");
            }
        }
    }

    let _ = std::fs::remove_file(socket_path);
    drop(memfd);
    Ok(())
}

// ── client helpers ───────────────────────────────────────────────────────

/// Connect to the broker, request the secret fd, and receive it.
fn request_fd(socket_path: &Path, cap_env: Option<&str>) -> Result<OwnedFd> {
    let cap = read_cap_env(cap_env)?;
    let stream = UnixStream::connect(socket_path).with_context(|| {
        format!(
            "cannot reach auth session socket: {}",
            socket_path.display()
        )
    })?;
    let broker = ScmRightsBroker;
    let mut req = Zeroizing::new(Vec::new());
    if let Some(cap) = cap {
        req.extend_from_slice(b"GET ");
        req.extend_from_slice(cap.as_bytes());
        req.push(b'\n');
    } else {
        req.extend_from_slice(b"GET\n");
    }
    (&stream)
        .write_all(&req)
        .context("cannot send credential request")?;
    drop(req);
    let fd = broker.recv_fd(&stream)?;
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

static CLIENT_SIGNAL: AtomicI32 = AtomicI32::new(0);

extern "C" fn on_client_signal(sig: libc::c_int) {
    CLIENT_SIGNAL.store(sig, Ordering::SeqCst);
}

struct TmpDirGuard(PathBuf);

impl Drop for TmpDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn create_private_tmp_dir() -> Result<TmpDirGuard> {
    let base = std::env::var_os("XDG_RUNTIME_DIR")
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);

    for _ in 0..16 {
        let mut rnd = [0u8; 16];
        let n = unsafe { libc::getrandom(rnd.as_mut_ptr() as *mut libc::c_void, rnd.len(), 0) };
        let suffix = if n == rnd.len() as isize {
            rnd.iter().map(|b| format!("{b:02x}")).collect::<String>()
        } else {
            let pid = std::process::id();
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            format!("{pid}-{nanos:x}")
        };
        let dir = base.join(format!("jit-auth-tmp-{suffix}"));
        match DirBuilder::new().mode(0o700).create(&dir) {
            Ok(()) => {
                // Re-apply 0700 in case umask masked anything.
                let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
                return Ok(TmpDirGuard(dir));
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => {
                return Err(e)
                    .with_context(|| format!("cannot create private tmpdir {}", dir.display()));
            }
        }
    }
    bail!(
        "cannot create unique private tmpdir under {}",
        base.display()
    )
}

fn read_memfd(raw_fd: RawFd) -> Result<Zeroizing<Vec<u8>>> {
    if unsafe { libc::lseek(raw_fd, 0, libc::SEEK_SET) } < 0 {
        return Err(std::io::Error::last_os_error()).context("cannot rewind credential fd");
    }
    let mut file = std::mem::ManuallyDrop::new(unsafe { File::from_raw_fd(raw_fd) });
    let mut buf = Zeroizing::new(Vec::new());
    let mut chunk = [0u8; 65536];
    loop {
        let n = match file.read(&mut chunk) {
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => {
                chunk.zeroize();
                return Err(e).context("cannot read credential");
            }
        };
        if n == 0 {
            break;
        }
        if buf.len() + n > MAX_CONFIG_BYTES {
            chunk.zeroize();
            bail!("credential larger than {MAX_CONFIG_BYTES} byte limit");
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    chunk.zeroize();
    let _ = unsafe { libc::lseek(raw_fd, 0, libc::SEEK_SET) };
    Ok(buf)
}

fn write_memfd(raw_fd: RawFd, data: &[u8]) -> Result<()> {
    if unsafe { libc::lseek(raw_fd, 0, libc::SEEK_SET) } < 0 {
        return Err(std::io::Error::last_os_error()).context("cannot rewind credential fd");
    }
    if unsafe { libc::ftruncate(raw_fd, 0) } != 0 {
        return Err(std::io::Error::last_os_error()).context("cannot truncate credential fd");
    }
    let mut remaining = data;
    while !remaining.is_empty() {
        let n = unsafe {
            libc::write(
                raw_fd,
                remaining.as_ptr() as *const libc::c_void,
                remaining.len(),
            )
        };
        if n < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err).context("cannot update credential fd");
        }
        remaining = &remaining[n as usize..];
    }
    let _ = unsafe { libc::lseek(raw_fd, 0, libc::SEEK_SET) };
    Ok(())
}

fn read_file_limited(path: &Path, max_bytes: usize) -> Result<Zeroizing<Vec<u8>>> {
    let mut file =
        File::open(path).with_context(|| format!("cannot read back {}", path.display()))?;
    let mut buf = Zeroizing::new(Vec::new());
    let mut chunk = [0u8; 65536];
    loop {
        let n = match file.read(&mut chunk) {
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => {
                chunk.zeroize();
                return Err(e).with_context(|| format!("cannot read back {}", path.display()));
            }
        };
        if n == 0 {
            break;
        }
        if buf.len() + n > max_bytes {
            chunk.zeroize();
            bail!("updated credential larger than {max_bytes} byte limit");
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    chunk.zeroize();
    Ok(buf)
}

/// `exec-client`: fetch the secret fd, set requested env vars, and run the
/// command. Requires at least one `--env`, `--env-value`, or `--env-tmpfile`.
///
/// When `--env-tmpfile` is requested, the command runs as a child with a `0600`
/// file inside a private `0700` RAM-backed directory (`$XDG_RUNTIME_DIR`). On
/// exit, any changed non-empty content is written back into the broker memfd
/// and the temporary directory is unconditionally removed.
pub fn exec_client(
    socket_path: &Path,
    env_vars: &[String],
    env_values: &[String],
    env_tmpfiles: &[String],
    cap_env: Option<&str>,
    cmd: &[String],
) -> Result<i32> {
    if cmd.is_empty() {
        bail!("client mode requires -- <command>");
    }
    if env_vars.is_empty() && env_values.is_empty() && env_tmpfiles.is_empty() {
        bail!("client mode requires at least one --env, --env-value, or --env-tmpfile");
    }
    let _ = harden_process();
    let fd = request_fd(socket_path, cap_env)?;
    let raw_fd = fd.as_raw_fd();

    // Only keep the raw memfd open across exec when an `--env` fd path is bound.
    if !env_vars.is_empty() {
        let flags = unsafe { libc::fcntl(raw_fd, libc::F_GETFD) };
        if flags < 0 {
            bail!("failed to prepare credential descriptor");
        }
        if unsafe { libc::fcntl(raw_fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC) } < 0 {
            bail!("failed to prepare credential descriptor");
        }
    }

    let mut env: Vec<(String, String)> = std::env::vars().collect();

    let mut cached_bytes: Option<Zeroizing<Vec<u8>>> = None;
    if !env_values.is_empty() {
        let bytes = read_memfd(raw_fd)?;
        let mut value = Zeroizing::new(String::from_utf8_lossy(&bytes).into_owned());
        while value.ends_with('\n') {
            value.pop();
        }
        if value.is_empty() {
            bail!("credential content is empty");
        }
        for var in env_values {
            set_env(&mut env, var, &value);
        }
        cached_bytes = Some(bytes);
    }
    for var in env_vars {
        set_env(&mut env, var, &format!("/proc/self/fd/{raw_fd}"));
    }

    if env_tmpfiles.is_empty() {
        exec_with_env(&cmd[0], cmd, &env)?;
        return Ok(0);
    }

    let orig = match cached_bytes {
        Some(b) => b,
        None => read_memfd(raw_fd)?,
    };
    let tmp_guard = create_private_tmp_dir()?;
    let cfg_path = tmp_guard.0.join("config");
    {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&cfg_path)
            .with_context(|| format!("cannot create {}", cfg_path.display()))?;
        f.write_all(&orig)
            .with_context(|| format!("cannot populate {}", cfg_path.display()))?;
        f.flush()
            .with_context(|| format!("cannot flush {}", cfg_path.display()))?;
    }
    let cfg_str = cfg_path.to_string_lossy().into_owned();
    for var in env_tmpfiles {
        set_env(&mut env, var, &cfg_str);
    }

    CLIENT_SIGNAL.store(0, Ordering::SeqCst);
    unsafe {
        libc::signal(
            libc::SIGINT,
            on_client_signal as *const () as libc::sighandler_t,
        );
        libc::signal(
            libc::SIGTERM,
            on_client_signal as *const () as libc::sighandler_t,
        );
        libc::signal(
            libc::SIGHUP,
            on_client_signal as *const () as libc::sighandler_t,
        );
    }

    let mut child = Command::new(&cmd[0])
        .args(&cmd[1..])
        .env_clear()
        .envs(env.iter().map(|(k, v)| (k.as_str(), v.as_str())))
        .spawn()
        .with_context(|| format!("cannot execute {}", cmd[0]))?;

    let mut forwarded = 0i32;
    let status = loop {
        if let Some(status) = child
            .try_wait()
            .with_context(|| format!("failed waiting for {}", cmd[0]))?
        {
            break status;
        }
        let sig = CLIENT_SIGNAL.load(Ordering::SeqCst);
        if sig != 0 && sig != forwarded {
            unsafe {
                libc::kill(child.id() as i32, sig);
            }
            forwarded = sig;
        }
        std::thread::sleep(Duration::from_millis(25));
    };

    if let Ok(updated) = read_file_limited(&cfg_path, MAX_CONFIG_BYTES) {
        if !updated.is_empty() && updated.as_slice() != orig.as_slice() {
            if let Err(e) = write_memfd(raw_fd, &updated) {
                eprintln!("warning: failed to sync updated credential back to session: {e:#}");
            }
        }
    }

    drop(tmp_guard);

    let code = match status.code() {
        Some(c) => c,
        None => 128 + status.signal().unwrap_or(0),
    };
    Ok(code)
}

fn set_env(env: &mut Vec<(String, String)>, key: &str, value: &str) {
    if let Some(existing) = env.iter_mut().find(|(k, _)| k == key) {
        existing.1 = value.to_string();
    } else {
        env.push((key.to_string(), value.to_string()));
    }
}

/// `execvpe` with an explicit environment.
pub(crate) fn exec_with_env(
    program: &str,
    args: &[String],
    env: &[(String, String)],
) -> Result<()> {
    use std::ffi::CString;

    let c_prog = CString::new(program).context("invalid command name")?;
    let c_args: Vec<CString> = args
        .iter()
        .map(|a| CString::new(a.as_str()))
        .collect::<std::result::Result<_, _>>()
        .context("invalid command argument")?;
    let c_env: Vec<CString> = env
        .iter()
        .map(|(k, v)| CString::new(format!("{k}={v}")))
        .collect::<std::result::Result<_, _>>()
        .context("invalid environment entry")?;

    let mut argv: Vec<*const libc::c_char> = c_args.iter().map(|a| a.as_ptr()).collect();
    argv.push(std::ptr::null());
    let mut envp: Vec<*const libc::c_char> = c_env.iter().map(|e| e.as_ptr()).collect();
    envp.push(std::ptr::null());

    unsafe {
        libc::execvpe(c_prog.as_ptr(), argv.as_ptr(), envp.as_ptr());
    }
    let err = std::io::Error::last_os_error();
    bail!("cannot execute {program}: {err}")
}

/// `dump`: write the raw memfd content to stdout.
pub fn dump(socket_path: &Path, cap_env: Option<&str>) -> Result<()> {
    harden_process()?;
    let fd = request_fd(socket_path, cap_env)?;
    let mut file = unsafe { std::fs::File::from_raw_fd(fd.into_raw_fd()) };
    let mut buf = [0u8; 65536];
    let stdout = std::io::stdout();
    let mut out = stdout.lock();
    loop {
        let n = match file.read(&mut buf) {
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e).context("cannot read credential"),
        };
        if n == 0 {
            break;
        }
        out.write_all(&buf[..n])
            .context("cannot write credential to stdout")?;
    }
    out.flush().context("cannot flush stdout")?;
    Ok(())
}

/// Helper for tests: send an arbitrary request to a broker socket.
pub fn send_request(socket_path: &Path, request: &str) -> Result<UnixStream> {
    let mut stream = UnixStream::connect(socket_path)
        .map_err(|e| anyhow!("cannot reach auth session socket: {e}"))?;
    stream
        .write_all(request.as_bytes())
        .context("cannot send request")?;
    Ok(stream)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn descendant_walk_self() {
        let pid = std::process::id() as i32;
        assert!(is_descendant_linux(pid, pid, 128));
    }

    #[test]
    fn descendant_walk_parent() {
        let me = std::process::id() as i32;
        let parent = ppid_of(me);
        if parent > 0 {
            assert!(is_descendant_linux(me, parent, 128));
            assert!(!is_descendant_linux(parent, me, 128));
        }
    }

    #[test]
    fn scm_roundtrip_send_recv() {
        use std::os::unix::net::UnixStream as S;
        let (a, b) = S::pair().expect("socketpair");
        let broker = ScmRightsBroker;
        // Create a memfd with known content and send it.
        let store = MemfdStore;
        let memfd = store.create(b"hello-secret").expect("memfd");
        broker.send_fd(&a, memfd.as_raw_fd()).expect("send_fd");
        let got = broker.recv_fd(&b).expect("recv_fd");
        let mut f = unsafe { std::fs::File::from_raw_fd(got) };
        let mut s = String::new();
        f.read_to_string(&mut s).expect("read");
        assert_eq!(s, "hello-secret");
    }

    #[test]
    fn memfd_reopen_shares_content_independent_offset() {
        let store = MemfdStore;
        let memfd = store.create(b"abc\ndef").expect("memfd");
        let mut a =
            unsafe { std::fs::File::from_raw_fd(store.reopen(&memfd).unwrap().into_raw_fd()) };
        let mut b =
            unsafe { std::fs::File::from_raw_fd(store.reopen(&memfd).unwrap().into_raw_fd()) };
        let mut buf = [0u8; 3];
        a.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"abc");
        // Independent offset: b still reads from 0.
        let mut full = String::new();
        b.read_to_string(&mut full).unwrap();
        assert_eq!(full, "abc\ndef");
        // Mutation through one description is visible to a fresh reopen.
        let mut w =
            unsafe { std::fs::File::from_raw_fd(store.reopen(&memfd).unwrap().into_raw_fd()) };
        w.write_all(b"XYZ").unwrap();
        let mut c =
            unsafe { std::fs::File::from_raw_fd(store.reopen(&memfd).unwrap().into_raw_fd()) };
        let mut after = String::new();
        c.read_to_string(&mut after).unwrap();
        assert_eq!(after, "XYZ\ndef");
    }

    #[test]
    fn harden_process_clears_dumpable() {
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0);
        if pid == 0 {
            let ok = harden_process().is_ok()
                && unsafe { libc::prctl(libc::PR_GET_DUMPABLE, 0, 0, 0, 0) } == 0;
            unsafe { libc::_exit(if ok { 0 } else { 1 }) };
        }
        let mut status: libc::c_int = 0;
        let waited = unsafe { libc::waitpid(pid, &mut status, 0) };
        assert_eq!(waited, pid);
        assert!(libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0);
    }

    #[test]
    fn constant_time_eq_works() {
        assert!(constant_time_eq(b"deadbeef", b"deadbeef"));
        assert!(!constant_time_eq(b"deadbeef", b"deadbeee"));
        assert!(!constant_time_eq(b"deadbeef", b"deadbee"));
        assert!(constant_time_eq(b"", b""));
    }
}
