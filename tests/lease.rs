mod common;

use common::{assert_ok, out_str, FakeBao, TestEnv};
use jit_auth::broker::{FdBroker, ScmRightsBroker};
use serde_json::Value;
use std::fs;
use std::io::{Read, Write};
use std::os::fd::FromRawFd;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

struct LeaseCleanup<'a> {
    env: &'a TestEnv,
    names: Vec<String>,
}

impl<'a> LeaseCleanup<'a> {
    fn new(env: &'a TestEnv) -> Self {
        LeaseCleanup {
            env,
            names: Vec::new(),
        }
    }

    fn track(&mut self, name: &str) {
        self.names.push(name.to_string());
    }
}

impl Drop for LeaseCleanup<'_> {
    fn drop(&mut self) {
        for name in &self.names {
            let _ = self.env.run(&["lease", "revoke", name], &[], None);
        }
    }
}

fn bao_k8s_config(env: &TestEnv, bao: &FakeBao) -> PathBuf {
    let realbin = env.realbin.display();
    let fido = env.fakebin.join("fido2-keyring-get").display().to_string();
    let runtime = env.runtime_dir.display();
    let body = format!(
        r#"
[session]
runtime_dir = "{runtime}"

[backend.openbao]
addr = "{addr}"
keyring_enable = true
keyring_get_bin = "{fido}"
revoke_on_exit = true

[slots.k8s]
source = "openbao"
path = "k8s/data/kubeconfig"
field = "kubeconfig"

[apps.k8s]
slots = ["k8s"]
wrappers = {{ kubectl = "{realbin}/kubectl" }}
bindings = [{{ cmd = "kubectl", var = "KUBECONFIG", slot = "k8s", mode = "fd" }}]
static_env = {{ LEASE_MARKER = "from-static-env" }}
"#,
        addr = bao.addr,
    );
    env.config("lease-k8s.toml", &body)
}

fn bao_rclone_config(env: &TestEnv, bao: &FakeBao) -> PathBuf {
    let realbin = env.realbin.display();
    let fido = env.fakebin.join("fido2-keyring-get").display().to_string();
    let runtime = env.runtime_dir.display();
    let body = format!(
        r#"
[session]
runtime_dir = "{runtime}"

[backend.openbao]
addr = "{addr}"
keyring_enable = true
keyring_get_bin = "{fido}"
revoke_on_exit = true

[slots.rclone]
source = "openbao"
path = "k8s/data/rclone"
field = "config"
writeback = true

[apps.rclone]
slots = ["rclone"]
wrappers = {{ rclone = "{realbin}/rclone" }}
bindings = [{{ cmd = "rclone", var = "RCLONE_CONFIG", slot = "rclone", mode = "fd" }}]
"#,
        addr = bao.addr,
    );
    env.config("lease-rclone.toml", &body)
}

fn collect_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.is_dir() {
            collect_files(&path, out);
        } else if meta.is_file() {
            out.push(path);
        }
    }
}

fn try_fetch_fd(sock: &Path, req: &[u8]) -> Option<String> {
    let mut stream = UnixStream::connect(sock).ok()?;
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .expect("set timeout");
    stream.write_all(req).ok()?;
    let broker = ScmRightsBroker;
    let fd = broker.recv_fd(&stream).ok()?;
    let mut f = unsafe { fs::File::from_raw_fd(fd) };
    let mut buf = String::new();
    f.read_to_string(&mut buf).ok()?;
    Some(buf)
}

fn read_meta(lease_dir: &Path) -> Value {
    let text = fs::read_to_string(lease_dir.join("lease.json")).expect("read lease.json");
    serde_json::from_str(&text).expect("valid lease.json")
}

fn is_alive(pid: i32) -> bool {
    if pid <= 0 {
        return false;
    }
    if unsafe { libc::kill(pid, 0) } != 0 {
        return false;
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

#[test]
fn lease_lifecycle_openbao_cap_mode() {
    let env = TestEnv::new();
    let bao = FakeBao::start();
    let cfg = bao_k8s_config(&env, &bao);
    let mut guard = LeaseCleanup::new(&env);
    guard.track("dev");

    // Start lease in default cap mode.
    let start = env.run(
        &[
            "lease",
            "start",
            "dev",
            "k8s",
            "--ttl",
            "1h",
            "--config",
            cfg.to_str().unwrap(),
        ],
        &[],
        None,
    );
    assert_ok(&start);
    let start_out = String::from_utf8_lossy(&start.stdout);
    assert!(start_out.contains("mode: cap"), "got: {start_out}");

    let lease_dir = env.runtime_dir.join("jit-auth/leases/dev");
    assert!(lease_dir.is_dir());
    let dir_mode = fs::metadata(&lease_dir).unwrap().permissions().mode() & 0o777;
    assert_eq!(dir_mode, 0o700);
    let meta_mode = fs::metadata(lease_dir.join("lease.json"))
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(meta_mode, 0o600);
    let wrapper_mode = fs::metadata(lease_dir.join("bin/kubectl"))
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(wrapper_mode, 0o700);

    // Zero named secret files anywhere under runtime_dir.
    let mut files = Vec::new();
    collect_files(&env.runtime_dir, &mut files);
    assert!(!files.is_empty());
    for file in &files {
        let content = fs::read_to_string(file).unwrap_or_default();
        assert!(
            !content.contains("current: two") && !content.contains("context: one"),
            "secret leaked into file {}",
            file.display()
        );
    }

    // `lease ls` shows active lease.
    let ls = env.run(&["lease", "ls"], &[], None);
    assert_ok(&ls);
    let ls_out = String::from_utf8_lossy(&ls.stdout);
    assert!(
        ls_out.contains("dev") && ls_out.contains("k8s") && ls_out.contains("cap"),
        "unexpected ls output: {ls_out}"
    );

    // Duplicate start is rejected while active.
    let dup = env.run(
        &[
            "lease",
            "start",
            "dev",
            "k8s",
            "--config",
            cfg.to_str().unwrap(),
        ],
        &[],
        None,
    );
    assert!(!dup.status.success(), "duplicate lease start should fail");

    // `lease exec` runs wrapped command and exposes static_env without leaking secrets.
    let exec = env.run(&["lease", "exec", "dev", "--", "kubectl", "get"], &[], None);
    assert_ok(&exec);
    assert!(
        String::from_utf8_lossy(&exec.stdout).contains("ran:get ctx=two"),
        "got: {}",
        out_str(&exec)
    );

    let env_check = env.run(&["lease", "exec", "dev", "--", "env"], &[], None);
    assert_ok(&env_check);
    let env_text = String::from_utf8_lossy(&env_check.stdout);
    assert!(env_text.contains("JIT_AUTH_LEASE=dev"));
    assert!(env_text.contains("LEASE_MARKER=from-static-env"));
    assert!(!env_text.contains("fake-minted-bao-token"));
    assert!(!env_text.contains("current: two"));

    // `lease env` prints shell exports that work when eval'd.
    let env_cmd = env.run(&["lease", "env", "dev"], &[], None);
    assert_ok(&env_cmd);
    let exports = String::from_utf8_lossy(&env_cmd.stdout);
    assert!(exports.contains("export PATH="));
    assert!(exports.contains("export JIT_AUTH_LEASE='dev'"));
    assert!(exports.contains("export JIT_LEASE_CAP="));
    let eval_run = env
        .command(Path::new("/bin/sh"))
        .args(["-c", &format!("{exports}\nkubectl get")])
        .output()
        .expect("eval shell");
    assert_ok(&eval_run);
    assert!(String::from_utf8_lossy(&eval_run.stdout).contains("ran:get ctx=two"));

    // Capability rejection: wrong/missing nonce and plain SHUTDOWN yield NO fd and don't stop broker.
    let sock = lease_dir.join("k8s.sock");
    assert!(
        try_fetch_fd(&sock, b"GET\n").is_none(),
        "plain GET must be rejected in cap mode"
    );
    assert!(
        try_fetch_fd(&sock, b"GET wrongcap\n").is_none(),
        "wrong cap must be rejected"
    );
    assert!(
        try_fetch_fd(&sock, b"SHUTDOWN\n").is_none(),
        "plain SHUTDOWN must be rejected in cap mode"
    );
    // Broker still alive after rejected attempts.
    let exec_after = env.run(&["lease", "exec", "dev", "--", "kubectl", "get"], &[], None);
    assert_ok(&exec_after);
    assert!(String::from_utf8_lossy(&exec_after.stdout).contains("ran:get ctx=two"));

    // `lease revoke` removes dir and revokes the minted OpenBao token.
    let revoke = env.run(&["lease", "revoke", "dev"], &[], None);
    assert_ok(&revoke);
    assert!(!lease_dir.exists(), "lease dir should be removed on revoke");
    assert!(
        bao.revokes().iter().any(|t| t == "fake-minted-bao-token"),
        "expected OpenBao token revoke, got: {:?}",
        bao.revokes()
    );
}

#[test]
fn lease_allow_uid_mode() {
    let env = TestEnv::new();
    let bao = FakeBao::start();
    let cfg = bao_k8s_config(&env, &bao);
    let mut guard = LeaseCleanup::new(&env);
    guard.track("uidtest");

    let start = env.run(
        &[
            "lease",
            "start",
            "uidtest",
            "k8s",
            "--ttl",
            "1h",
            "--allow-uid",
            "--config",
            cfg.to_str().unwrap(),
        ],
        &[],
        None,
    );
    assert_ok(&start);
    assert!(String::from_utf8_lossy(&start.stdout).contains("mode: uid"));

    let lease_dir = env.runtime_dir.join("jit-auth/leases/uidtest");
    let meta = read_meta(&lease_dir);
    assert_eq!(meta.get("allow_uid").and_then(Value::as_bool), Some(true));
    assert!(meta.get("cap").is_none());

    let ls = env.run(&["lease", "ls"], &[], None);
    assert_ok(&ls);
    assert!(String::from_utf8_lossy(&ls.stdout).contains("uid"));

    let env_cmd = env.run(&["lease", "env", "uidtest"], &[], None);
    assert_ok(&env_cmd);
    assert!(!String::from_utf8_lossy(&env_cmd.stdout).contains("JIT_LEASE_CAP"));

    // Same-UID plain GET succeeds without nonce.
    let sock = lease_dir.join("k8s.sock");
    let got = try_fetch_fd(&sock, b"GET\n").expect("allow-uid GET should return fd");
    assert!(got.contains("current: two"), "unexpected content: {got}");

    let exec = env.run(
        &["lease", "exec", "uidtest", "--", "kubectl", "get"],
        &[],
        None,
    );
    assert_ok(&exec);
    assert!(String::from_utf8_lossy(&exec.stdout).contains("ran:get ctx=two"));

    let revoke = env.run(&["lease", "revoke", "uidtest"], &[], None);
    assert_ok(&revoke);
    assert!(!lease_dir.exists());
    assert!(bao.revokes().iter().any(|t| t == "fake-minted-bao-token"));
}

#[test]
fn lease_ttl_auto_expiry() {
    let env = TestEnv::new();
    let bao = FakeBao::start();
    let cfg = bao_k8s_config(&env, &bao);
    let mut guard = LeaseCleanup::new(&env);
    guard.track("short");

    let start = env.run(
        &[
            "lease",
            "start",
            "short",
            "k8s",
            "--ttl",
            "2s",
            "--config",
            cfg.to_str().unwrap(),
        ],
        &[],
        None,
    );
    assert_ok(&start);

    let lease_dir = env.runtime_dir.join("jit-auth/leases/short");
    let meta = read_meta(&lease_dir);
    let daemon_pid = meta["daemon_pid"].as_i64().unwrap() as i32;
    let sock = lease_dir.join("k8s.sock");
    assert!(sock.exists());

    // Works before expiry.
    let exec = env.run(
        &["lease", "exec", "short", "--", "kubectl", "get"],
        &[],
        None,
    );
    assert_ok(&exec);

    // Wait for auto-expiry (TTL is 2s; daemon checks every 200ms).
    let deadline = Instant::now() + Duration::from_secs(7);
    while Instant::now() < deadline {
        if !lease_dir.exists()
            && !sock.exists()
            && !is_alive(daemon_pid)
            && bao.revokes().iter().any(|t| t == "fake-minted-bao-token")
        {
            return;
        }
        thread::sleep(Duration::from_millis(150));
    }
    panic!(
        "lease did not auto-expire cleanly: dir_exists={} sock_exists={} daemon_alive={} revokes={:?}",
        lease_dir.exists(),
        sock.exists(),
        is_alive(daemon_pid),
        bao.revokes()
    );
}

#[test]
fn lease_writeback_before_revoke() {
    let env = TestEnv::new();
    let bao = FakeBao::start();
    let cfg = bao_rclone_config(&env, &bao);
    let mut guard = LeaseCleanup::new(&env);
    guard.track("wb");

    let start = env.run(
        &[
            "lease",
            "start",
            "wb",
            "rclone",
            "--ttl",
            "1h",
            "--config",
            cfg.to_str().unwrap(),
        ],
        &[],
        None,
    );
    assert_ok(&start);

    let exec = env.run(
        &["lease", "exec", "wb", "--", "rclone", "mutate"],
        &[],
        None,
    );
    assert_ok(&exec);

    let revoke = env.run(&["lease", "revoke", "wb"], &[], None);
    assert_ok(&revoke);

    let writes = bao.writes();
    assert_eq!(writes.len(), 1, "expected 1 writeback, got: {writes:?}");
    let w = &writes[0];
    assert_eq!(w["options"]["cas"].as_u64(), Some(7));
    assert_eq!(w["data"]["keep"].as_str(), Some("yes"));
    assert_eq!(
        w["data"]["config"].as_str(),
        Some("[gd]\ntoken = refreshed")
    );

    let events = bao.events();
    let write_pos = events
        .iter()
        .position(|e| e == "write:k8s/data/rclone")
        .expect("write event");
    let revoke_pos = events
        .iter()
        .position(|e| e == "revoke:fake-minted-bao-token")
        .expect("revoke event");
    assert!(
        write_pos < revoke_pos,
        "writeback must run before revoke: {events:?}"
    );
}

#[test]
fn lease_stale_cleanup_and_revoke_all() {
    let env = TestEnv::new();
    let bao = FakeBao::start();
    let cfg = bao_k8s_config(&env, &bao);
    let mut guard = LeaseCleanup::new(&env);
    guard.track("one");
    guard.track("two");

    // Seed a stale directory with a dead PID.
    let stale_dir = env.runtime_dir.join("jit-auth/leases/one");
    fs::create_dir_all(&stale_dir).unwrap();
    fs::write(
        stale_dir.join("lease.json"),
        r#"{"name":"one","apps":["k8s"],"expires_at":9999999999,"allow_uid":false,"daemon_pid":999999,"sockets":{},"static_env":{},"cap":"dead"}"#,
    )
    .unwrap();

    // Starting a lease with the same name replaces the stale dir.
    assert_ok(&env.run(
        &[
            "lease",
            "start",
            "one",
            "k8s",
            "--config",
            cfg.to_str().unwrap(),
        ],
        &[],
        None,
    ));
    assert_ok(&env.run(
        &[
            "lease",
            "start",
            "two",
            "k8s",
            "--config",
            cfg.to_str().unwrap(),
        ],
        &[],
        None,
    ));

    assert_ok(&env.run(&["lease", "revoke", "--all"], &[], None));
    assert!(!env.runtime_dir.join("jit-auth/leases/one").exists());
    assert!(!env.runtime_dir.join("jit-auth/leases/two").exists());
    assert_eq!(
        bao.revokes()
            .iter()
            .filter(|t| *t == "fake-minted-bao-token")
            .count(),
        2
    );
}

#[test]
fn lease_invalid_args_rejected() {
    let env = TestEnv::new();
    let bao = FakeBao::start();
    let cfg = bao_k8s_config(&env, &bao);

    for bad_name in ["../evil", "a/b", ""] {
        let out = env.run(
            &[
                "lease",
                "start",
                bad_name,
                "k8s",
                "--config",
                cfg.to_str().unwrap(),
            ],
            &[],
            None,
        );
        assert!(!out.status.success(), "expected failure for '{bad_name}'");
    }

    for bad_ttl in ["0s", "10x", "bad"] {
        let out = env.run(
            &[
                "lease",
                "start",
                "okname",
                "k8s",
                "--ttl",
                bad_ttl,
                "--config",
                cfg.to_str().unwrap(),
            ],
            &[],
            None,
        );
        assert!(
            !out.status.success(),
            "expected failure for ttl '{bad_ttl}'"
        );
    }

    let rev = env.run(&["lease", "revoke"], &[], None);
    assert!(!rev.status.success());
}
