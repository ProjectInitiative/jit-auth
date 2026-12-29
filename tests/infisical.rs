mod common;

use common::{assert_ok, out_str, TestEnv};
use serde_json::Value;
use std::collections::HashMap;
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

#[derive(Default)]
struct InfisicalState {
    universal_auth_fail: bool,
    logins: Vec<Value>,
    gets: Vec<(String, String, Option<String>)>, // (path, query, auth header)
    patches: Vec<(String, Value, Option<String>)>, // (path, body, auth header)
}

struct FakeInfisical {
    addr: String,
    raw_addr: std::net::SocketAddr,
    state: Arc<Mutex<InfisicalState>>,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl FakeInfisical {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let raw_addr = listener.local_addr().unwrap();
        let addr = format!("http://{raw_addr}");
        let state = Arc::new(Mutex::new(InfisicalState::default()));
        let stop = Arc::new(AtomicBool::new(false));
        let st = state.clone();
        let stop2 = stop.clone();
        let handle = thread::spawn(move || {
            for stream in listener.incoming() {
                if stop2.load(Ordering::SeqCst) {
                    break;
                }
                if let Ok(stream) = stream {
                    handle_conn(stream, &st);
                }
            }
        });
        FakeInfisical {
            addr,
            raw_addr,
            state,
            stop,
            handle: Some(handle),
        }
    }

    fn fail_universal_auth(&self, fail: bool) {
        self.state.lock().unwrap().universal_auth_fail = fail;
    }

    fn logins(&self) -> Vec<Value> {
        self.state.lock().unwrap().logins.clone()
    }

    fn gets(&self) -> Vec<(String, String, Option<String>)> {
        self.state.lock().unwrap().gets.clone()
    }

    fn patches(&self) -> Vec<(String, Value, Option<String>)> {
        self.state.lock().unwrap().patches.clone()
    }
}

impl Drop for FakeInfisical {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(self.raw_addr);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

type ParsedRequest = (String, String, HashMap<String, String>, Vec<u8>);

fn find_subslice(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

fn read_request(stream: &mut TcpStream) -> Option<ParsedRequest> {
    stream.set_read_timeout(Some(Duration::from_secs(5))).ok();
    let mut buf = Vec::new();
    let mut tmp = [0u8; 1024];
    let header_end;
    loop {
        let n = stream.read(&mut tmp).ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = find_subslice(&buf, b"\r\n\r\n") {
            header_end = pos + 4;
            break;
        }
        if buf.len() > 1_000_000 {
            return None;
        }
    }
    let head = String::from_utf8_lossy(&buf[..header_end - 4]).to_string();
    let mut lines = head.split("\r\n");
    let req_line = lines.next()?;
    let mut parts = req_line.split_whitespace();
    let method = parts.next()?.to_string();
    let target = parts.next()?.to_string();
    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    let len: usize = headers
        .get("content-length")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    while buf.len() < header_end + len {
        let n = stream.read(&mut tmp).ok()?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    let body = buf[header_end..(header_end + len).min(buf.len())].to_vec();
    Some((method, target, headers, body))
}

fn respond(stream: &mut TcpStream, code: u16, body: &str) {
    let reason = match code {
        200 => "OK",
        401 => "Unauthorized",
        404 => "Not Found",
        _ => "Error",
    };
    let resp = format!(
        "HTTP/1.1 {code} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(resp.as_bytes());
    let _ = stream.flush();
}

fn handle_conn(mut stream: TcpStream, st: &Arc<Mutex<InfisicalState>>) {
    let Some((method, target, headers, body)) = read_request(&mut stream) else {
        return;
    };
    let (path, query) = target.split_once('?').unwrap_or((&target, ""));
    let auth = headers.get("authorization").cloned();
    let body_str = String::from_utf8_lossy(&body).to_string();
    let parsed: Value = serde_json::from_str(&body_str).unwrap_or(Value::Null);

    match (method.as_str(), path) {
        ("POST", "/api/v1/auth/universal-auth/login") => {
            let fail = st.lock().unwrap().universal_auth_fail;
            let ok = parsed.get("clientId").and_then(Value::as_str) == Some("fake-client-id")
                && parsed.get("clientSecret").and_then(Value::as_str) == Some("fake-client-secret");
            st.lock().unwrap().logins.push(parsed);
            if fail || !ok {
                respond(&mut stream, 401, r#"{"message":"invalid credentials"}"#);
            } else {
                respond(
                    &mut stream,
                    200,
                    r#"{"accessToken":"fake-infisical-access-token","expiresIn":7200}"#,
                );
            }
        }
        ("GET", "/api/v3/secrets/raw/KUBECONFIG") => {
            st.lock()
                .unwrap()
                .gets
                .push((path.to_string(), query.to_string(), auth));
            respond(
                &mut stream,
                200,
                r#"{"secret":{"secretKey":"KUBECONFIG","secretValue":"context: one\ncurrent: two\nnamespace: default\n"}}"#,
            );
        }
        ("GET", "/api/v3/secrets/raw/RCLONE_CONFIG") => {
            st.lock()
                .unwrap()
                .gets
                .push((path.to_string(), query.to_string(), auth));
            respond(
                &mut stream,
                200,
                r#"{"secret":{"secretKey":"RCLONE_CONFIG","secretValue":"[s3]\ntype = s3\n"}}"#,
            );
        }
        ("PATCH", "/api/v3/secrets/raw/RCLONE_CONFIG") => {
            st.lock()
                .unwrap()
                .patches
                .push((path.to_string(), parsed, auth));
            respond(
                &mut stream,
                200,
                r#"{"secret":{"secretKey":"RCLONE_CONFIG","secretValue":"updated"}}"#,
            );
        }
        _ => respond(&mut stream, 404, r#"{"message":"not found"}"#),
    }
}

fn install_infisical_fakes(env: &TestEnv) -> PathBuf {
    let root = env.root.display();
    let script = format!(
        r#"#!/bin/sh
entry="${{1:-}}"
if [ "$entry" = "infisical/credentials" ]; then
  mode="$(cat "{root}/infisical.mode" 2>/dev/null || echo universal-auth)"
  case "$mode" in
    universal-auth) printf 'universal-auth\nfake-client-id\nfake-client-secret\n' ;;
    universal_auth) printf 'universal_auth\nfake-client-id\nfake-client-secret\n' ;;
    token)          printf 'token\nfake-static-infisical-token\n' ;;
    rawtoken)       printf 'fake-raw-infisical-token\n' ;;
    fail)           echo "fido2-keyring: infisical entry missing" >&2; exit 1 ;;
  esac
  exit 0
fi
echo "unexpected keyring entry: $entry" >&2
exit 1
"#
    );
    let kr = env.write_exec("infbin/fido2-keyring-get", &script);

    // Log any accidental bw/bao invocations by overriding them in fakebin.
    let trap_bw = format!(
        r#"#!/bin/sh
echo "bw:$*" >> "{root}/other-backends.log"
exit 99
"#
    );
    env.write_exec("fakebin/bw", &trap_bw);

    let infisical_cli = r#"#!/bin/sh
[ -n "${INFISICAL_TOKEN:-}" ] || { echo "INFISICAL_TOKEN not set by wrapper" >&2; exit 1; }
echo "inf-cli:$INFISICAL_TOKEN"
"#;
    env.write_exec("realbin/infisical-cli", infisical_cli);
    kr
}

fn write_cfg(env: &TestEnv, name: &str, server: &FakeInfisical, kr: &Path, extra: &str) -> PathBuf {
    let runtime = env.runtime_dir.display();
    let body = format!(
        r#"
[session]
runtime_dir = "{runtime}"

[backend.infisical]
addr = "{addr}"
workspace_id = "ws-prod"
environment = "prod"
secret_path = "/infra/k8s"
keyring_enable = true
keyring_get_bin = "{kr}"

{extra}
"#,
        addr = server.addr,
        kr = kr.display(),
    );
    env.config(name, &body)
}

#[test]
fn universal_auth_self_and_raw_fetch_no_bw_and_no_token_leak() {
    let env = TestEnv::new();
    let inf = FakeInfisical::start();
    let kr = install_infisical_fakes(&env);
    let realbin = env.realbin.display();

    let cfg = write_cfg(
        &env,
        "inf-basic.toml",
        &inf,
        &kr,
        &format!(
            r#"
[slots.k8s]
source = "infisical"
field = "KUBECONFIG"

[slots.inf]
source = "infisical_self"

[apps.k8s]
slots = ["k8s", "inf"]
wrappers = {{ kubectl = "{realbin}/kubectl", infisical-cli = "{realbin}/infisical-cli" }}
bindings = [
  {{ cmd = "kubectl", var = "KUBECONFIG", slot = "k8s", mode = "fd" }},
  {{ cmd = "infisical-cli", var = "INFISICAL_TOKEN", slot = "inf", mode = "value" }},
]
"#
        ),
    );

    let sh = env.write_session(
        "sess.sh",
        r#"
echo "env_tok=${INFISICAL_TOKEN:-ABSENT}"
kubectl get
infisical-cli
"#,
    );
    let out = env.run(
        &[
            "run",
            "--config",
            cfg.to_str().unwrap(),
            "--shell",
            sh.to_str().unwrap(),
            "k8s",
        ],
        &[("INFISICAL_TOKEN", "should-be-stripped")],
        None,
    );
    assert_ok(&out);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("env_tok=ABSENT"),
        "INFISICAL_TOKEN leaked into session shell:\n{stdout}"
    );
    assert!(
        stdout.contains("ran:get ctx=two"),
        "kubectl did not get secret:\n{stdout}"
    );
    assert!(
        stdout.contains("inf-cli:fake-infisical-access-token"),
        "infisical_self did not inject access token:\n{stdout}"
    );

    assert_eq!(inf.logins().len(), 1);
    let gets = inf.gets();
    assert_eq!(gets.len(), 1);
    assert_eq!(gets[0].0, "/api/v3/secrets/raw/KUBECONFIG");
    assert!(
        gets[0].1.contains("workspaceId=ws-prod")
            && gets[0].1.contains("environment=prod")
            && gets[0].1.contains("secretPath=%2Finfra%2Fk8s"),
        "unexpected query: {}",
        gets[0].1
    );
    assert_eq!(
        gets[0].2.as_deref(),
        Some("Bearer fake-infisical-access-token")
    );
    assert!(
        !env.exists("other-backends.log"),
        "unexpected bw call: {}",
        env.read("other-backends.log")
    );
}

#[test]
fn writeback_mutated_skipped_unchanged_and_refused_empty() {
    let env = TestEnv::new();
    let inf = FakeInfisical::start();
    let kr = install_infisical_fakes(&env);
    let realbin = env.realbin.display();

    let cfg = write_cfg(
        &env,
        "inf-wb.toml",
        &inf,
        &kr,
        &format!(
            r#"
[slots.rclone]
source = "infisical"
path = "/custom/rclone path"
field = "RCLONE_CONFIG"
writeback = true

[apps.rclone]
slots = ["rclone"]
wrappers = {{ rclone = "{realbin}/rclone" }}
bindings = [{{ cmd = "rclone", var = "RCLONE_CONFIG", slot = "rclone", mode = "fd" }}]
"#
        ),
    );

    // 1. Mutated -> PATCH called with URL-decoded secretPath & new secretValue.
    let sh_mutate = env.write_session("mutate.sh", "rclone mutate");
    let out = env.run(
        &[
            "run",
            "--config",
            cfg.to_str().unwrap(),
            "--shell",
            sh_mutate.to_str().unwrap(),
            "rclone",
        ],
        &[],
        None,
    );
    assert_ok(&out);
    let patches = inf.patches();
    assert_eq!(patches.len(), 1, "expected 1 PATCH writeback");
    assert_eq!(patches[0].0, "/api/v3/secrets/raw/RCLONE_CONFIG");
    assert_eq!(
        patches[0].1.get("workspaceId").and_then(Value::as_str),
        Some("ws-prod")
    );
    assert_eq!(
        patches[0].1.get("environment").and_then(Value::as_str),
        Some("prod")
    );
    assert_eq!(
        patches[0].1.get("secretPath").and_then(Value::as_str),
        Some("/custom/rclone path")
    );
    assert_eq!(
        patches[0].1.get("secretValue").and_then(Value::as_str),
        Some("[gd]\ntoken = refreshed")
    );
    assert_eq!(
        patches[0].2.as_deref(),
        Some("Bearer fake-infisical-access-token")
    );
    let gets = inf.gets();
    assert!(
        gets[0].1.contains("secretPath=%2Fcustom%2Frclone%20path"),
        "expected URL-encoded path override, got: {}",
        gets[0].1
    );

    // 2. Unchanged -> PATCH skipped.
    let sh_noop = env.write_session("noop.sh", "rclone noop");
    let out = env.run(
        &[
            "run",
            "--config",
            cfg.to_str().unwrap(),
            "--shell",
            sh_noop.to_str().unwrap(),
            "rclone",
        ],
        &[],
        None,
    );
    assert_ok(&out);
    assert_eq!(inf.patches().len(), 1, "unchanged slot must skip PATCH");

    // 3. Truncated/empty -> PATCH refused.
    let sh_trunc = env.write_session("trunc.sh", "rclone truncate");
    let out = env.run(
        &[
            "run",
            "--config",
            cfg.to_str().unwrap(),
            "--shell",
            sh_trunc.to_str().unwrap(),
            "rclone",
        ],
        &[],
        None,
    );
    assert_ok(&out);
    assert_eq!(inf.patches().len(), 1, "empty slot must refuse PATCH");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("refusing to persist empty content"),
        "expected empty writeback refusal warning, got:\n{stderr}"
    );
}

#[test]
fn static_token_and_universal_auth_failure_fallback() {
    let env = TestEnv::new();
    let inf = FakeInfisical::start();
    let kr = install_infisical_fakes(&env);
    let realbin = env.realbin.display();

    let cfg = write_cfg(
        &env,
        "inf-auth.toml",
        &inf,
        &kr,
        &format!(
            r#"
[slots.k8s]
source = "infisical"
field = "KUBECONFIG"

[apps.k8s]
slots = ["k8s"]
wrappers = {{ kubectl = "{realbin}/kubectl" }}
bindings = [{{ cmd = "kubectl", var = "KUBECONFIG", slot = "k8s", mode = "fd" }}]
"#
        ),
    );
    let sh = env.write_session("check.sh", "kubectl get");

    // Static token mode skips login completely.
    env.write("infisical.mode", "token\n");
    let out = env.run(
        &[
            "run",
            "--config",
            cfg.to_str().unwrap(),
            "--shell",
            sh.to_str().unwrap(),
            "k8s",
        ],
        &[],
        None,
    );
    assert_ok(&out);
    assert_eq!(inf.logins().len(), 0, "static token must not call login");
    assert_eq!(
        inf.gets()[0].2.as_deref(),
        Some("Bearer fake-static-infisical-token")
    );

    // Universal Auth failure falls back to manual token prompt (stdin).
    env.write("infisical.mode", "universal-auth\n");
    inf.fail_universal_auth(true);
    let out = env.run(
        &[
            "run",
            "--config",
            cfg.to_str().unwrap(),
            "--shell",
            sh.to_str().unwrap(),
            "k8s",
        ],
        &[],
        Some("manual-fallback-token\n"),
    );
    assert_ok(&out);
    assert_eq!(inf.logins().len(), 1);
    assert_eq!(
        inf.gets()[1].2.as_deref(),
        Some("Bearer manual-fallback-token")
    );
}

#[test]
fn validation_rejects_invalid_infisical_slots() {
    let env = TestEnv::new();
    let cfg_self_wb = env.config(
        "bad-self.toml",
        r#"
[slots.inf]
source = "infisical_self"
writeback = true

[apps.inf]
slots = ["inf"]
"#,
    );
    let out = env.run(
        &["run", "--config", cfg_self_wb.to_str().unwrap(), "inf"],
        &[],
        None,
    );
    assert!(!out.status.success());
    assert!(
        out_str(&out).contains("does not support writeback"),
        "{}",
        out_str(&out)
    );

    let cfg_no_field = env.config(
        "bad-field.toml",
        r#"
[backend.infisical]
workspace_id = "ws-1"
environment = "prod"

[slots.k8s]
source = "infisical"

[apps.k8s]
slots = ["k8s"]
"#,
    );
    let out = env.run(
        &["run", "--config", cfg_no_field.to_str().unwrap(), "k8s"],
        &[],
        None,
    );
    assert!(!out.status.success());
    assert!(
        out_str(&out).contains("missing Infisical secret name"),
        "{}",
        out_str(&out)
    );
}

#[test]
fn lease_start_exec_and_writeback_on_revoke() {
    let env = TestEnv::new();
    let inf = FakeInfisical::start();
    let kr = install_infisical_fakes(&env);
    let realbin = env.realbin.display();

    let cfg = write_cfg(
        &env,
        "inf-lease.toml",
        &inf,
        &kr,
        &format!(
            r#"
[slots.rclone]
source = "infisical"
field = "RCLONE_CONFIG"
writeback = true

[apps.rclone]
slots = ["rclone"]
wrappers = {{ rclone = "{realbin}/rclone" }}
bindings = [{{ cmd = "rclone", var = "RCLONE_CONFIG", slot = "rclone", mode = "fd" }}]
"#
        ),
    );

    let check_env = env.write_exec(
        "check_env.sh",
        "#!/bin/sh\necho \"tok=${INFISICAL_TOKEN:-ABSENT}\"\nrclone mutate\n",
    );
    fs::set_permissions(&check_env, fs::Permissions::from_mode(0o755)).unwrap();

    let start = env.run(
        &[
            "lease",
            "start",
            "--config",
            cfg.to_str().unwrap(),
            "--ttl",
            "5m",
            "inf-dev",
            "rclone",
        ],
        &[],
        None,
    );
    assert_ok(&start);

    let exec = env.run(
        &[
            "lease",
            "exec",
            "inf-dev",
            "--",
            check_env.to_str().unwrap(),
        ],
        &[("INFISICAL_TOKEN", "should-be-stripped")],
        None,
    );
    let revoke = env.run(&["lease", "revoke", "inf-dev"], &[], None);
    assert_ok(&exec);
    assert_ok(&revoke);

    let stdout = String::from_utf8_lossy(&exec.stdout);
    assert!(
        stdout.contains("tok=ABSENT"),
        "INFISICAL_TOKEN leaked into lease exec:\n{stdout}"
    );

    let patches = inf.patches();
    assert_eq!(patches.len(), 1, "expected PATCH writeback on lease revoke");
    assert_eq!(
        patches[0].1.get("secretValue").and_then(Value::as_str),
        Some("[gd]\ntoken = refreshed")
    );
    assert_eq!(
        patches[0].1.get("secretPath").and_then(Value::as_str),
        Some("/infra/k8s")
    );
}
