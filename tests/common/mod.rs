#![allow(dead_code)]

use serde_json::Value;
use std::collections::HashMap;
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

static COUNTER: AtomicUsize = AtomicUsize::new(0);

pub fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_jit-auth")
}

pub struct TestEnv {
    pub root: PathBuf,
    pub runtime_dir: PathBuf,
    pub bwdata_dir: PathBuf,
    pub fakebin: PathBuf,
    pub realbin: PathBuf,
    pub state_dir: PathBuf,
}

impl TestEnv {
    pub fn new() -> Self {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let pid = std::process::id();
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!("jit-auth-test-{pid}-{n}-{nanos}"));
        let env = TestEnv {
            runtime_dir: root.join("runtime"),
            bwdata_dir: root.join("bwdata"),
            fakebin: root.join("fakebin"),
            realbin: root.join("realbin"),
            state_dir: root.join("state"),
            root,
        };
        for d in [
            &env.runtime_dir,
            &env.bwdata_dir,
            &env.fakebin,
            &env.realbin,
            &env.state_dir,
        ] {
            fs::create_dir_all(d).unwrap();
        }
        fs::create_dir_all(env.state_dir.join("bw_items")).unwrap();
        env.install_fakes();
        env
    }

    pub fn path(&self, rel: &str) -> PathBuf {
        self.root.join(rel)
    }

    pub fn write(&self, rel: &str, content: &str) -> PathBuf {
        let p = self.root.join(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&p, content).unwrap();
        p
    }

    pub fn write_exec(&self, rel: &str, content: &str) -> PathBuf {
        let p = self.write(rel, content);
        fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
        p
    }

    pub fn touch(&self, rel: &str) {
        let p = self.root.join(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&p, "").unwrap();
    }

    pub fn remove(&self, rel: &str) {
        let _ = fs::remove_file(self.root.join(rel));
    }

    pub fn exists(&self, rel: &str) -> bool {
        self.root.join(rel).exists()
    }

    pub fn read(&self, rel: &str) -> String {
        fs::read_to_string(self.root.join(rel)).unwrap_or_default()
    }

    pub fn bw_item(&self, item: &str, content: &str) {
        self.write(&format!("state/bw_items/{item}"), content);
    }

    pub fn config(&self, name: &str, body: &str) -> PathBuf {
        self.write(name, body)
    }

    pub fn base_env(&self) -> Vec<(String, String)> {
        let mut path = String::new();
        path.push_str(&self.fakebin.display().to_string());
        path.push(':');
        path.push_str(&self.realbin.display().to_string());
        path.push(':');
        path.push_str(&std::env::var("PATH").unwrap_or_else(|_| "/usr/bin:/bin".into()));
        vec![
            ("PATH".into(), path),
            ("HOME".into(), self.root.display().to_string()),
            (
                "XDG_RUNTIME_DIR".into(),
                self.runtime_dir.display().to_string(),
            ),
            (
                "XDG_CONFIG_HOME".into(),
                self.root.join("xdg-config").display().to_string(),
            ),
        ]
    }

    pub fn command(&self, program: &Path) -> Command {
        let mut cmd = Command::new(program);
        cmd.current_dir(&self.root);
        cmd.env_clear();
        for (k, v) in self.base_env() {
            cmd.env(k, v);
        }
        cmd
    }

    pub fn run(&self, args: &[&str], envs: &[(&str, &str)], stdin: Option<&str>) -> Output {
        let mut cmd = self.command(Path::new(bin()));
        cmd.args(args);
        for (k, v) in envs {
            cmd.env(k, v);
        }
        if let Some(input) = stdin {
            cmd.stdin(Stdio::piped());
            cmd.stdout(Stdio::piped());
            cmd.stderr(Stdio::piped());
            let mut child = cmd.spawn().expect("spawn jit-auth");
            child
                .stdin
                .take()
                .unwrap()
                .write_all(input.as_bytes())
                .unwrap();
            child.wait_with_output().unwrap()
        } else {
            cmd.output().expect("run jit-auth")
        }
    }

    pub fn run_via(&self, program: &Path, args: &[&str], envs: &[(&str, &str)]) -> Output {
        let mut cmd = self.command(program);
        cmd.args(args);
        for (k, v) in envs {
            cmd.env(k, v);
        }
        cmd.output().expect("run jit-auth alias")
    }

    pub fn symlink_alias(&self, app: &str) -> PathBuf {
        let p = self.root.join(format!("{app}-auth"));
        let _ = fs::remove_file(&p);
        std::os::unix::fs::symlink(bin(), &p).unwrap();
        p
    }

    pub fn install_fakes(&self) {
        let root = self.root.display().to_string();
        let fakebin = self.fakebin.display().to_string();
        let realbin = self.realbin.display().to_string();
        let state = self.state_dir.display().to_string();
        let sh = bash_shebang();

        let bw = format!(
            r#"{sh}
export BITWARDENCLI_APPDATA_DIR="${{BITWARDENCLI_APPDATA_DIR:-{root}/bwdata}}"
mkdir -p "$BITWARDENCLI_APPDATA_DIR"
state="{state}"
case "$1" in
  status)
    sess=""
    prev=""
    for a in "$@"; do
      [ "$prev" = "--session" ] && sess="$a"
      prev="$a"
    done
    if [ -f "$BITWARDENCLI_APPDATA_DIR/.hollow" ]; then
      echo '{{"status":"unauthenticated"}}'
    elif [ -f "$BITWARDENCLI_APPDATA_DIR/.has-account" ]; then
      if [ "$sess" = "fake-session-token" ] || [ "${{BW_SESSION:-}}" = "fake-session-token" ]; then
        echo '{{"status":"unlocked"}}'
      else
        echo '{{"status":"locked"}}'
      fi
    else
      echo '{{"status":"unauthenticated"}}'
    fi ;;
  unlock)
    pvname=""
    prev=""
    for a in "$@"; do
      [ "$prev" = "--passwordenv" ] && pvname="$a"
      prev="$a"
    done
    if [ -n "$pvname" ]; then
      [ "$(printenv "$pvname")" = "fake-gopass-password" ] || {{ echo "bad passwordenv" >&2; exit 1; }}
      echo "unlock:$pvname:env-ok" >> "{root}/pwenv.log"
    fi
    if [ -f "$BITWARDENCLI_APPDATA_DIR/.empty-unlock" ]; then
      exit 0
    fi
    if [ -f "$BITWARDENCLI_APPDATA_DIR/.has-account" ] && [ ! -f "$BITWARDENCLI_APPDATA_DIR/.hollow" ]; then
      echo "fake-session-token"
    else
      echo "You are not logged in." >&2; exit 1
    fi ;;
  login)
    if [ "${{2:-}}" = "--apikey" ]; then
      if [ -f "{root}/apikey.fail" ]; then
        echo "bw: apikey rejected" >&2; exit 1
      fi
      [ "${{BW_CLIENTID:-}}" = "user.fake-id" ] && [ "${{BW_CLIENTSECRET:-}}" = "fake-secret" ] || {{ echo "bad apikey env" >&2; exit 1; }}
      echo "login:apikey:env-ok" >> "{root}/pwenv.log"
      printf '{{"global_account_accounts":{{"u1":{{"email":"x@y"}}}},"user_u1_ciphers_ciphers":{{"c1":{{"name":"n"}}}},"user_u1_token_accessToken":"t"}}' > "$BITWARDENCLI_APPDATA_DIR/data.json"
      touch "$BITWARDENCLI_APPDATA_DIR/.has-account"
      exit 0
    fi
    pvname=""
    prev=""
    for a in "$@"; do
      [ "$prev" = "--passwordenv" ] && pvname="$a"
      prev="$a"
    done
    if [ -n "$pvname" ]; then
      [ "$(printenv "$pvname")" = "fake-gopass-password" ] || {{ echo "bad passwordenv" >&2; exit 1; }}
      echo "login:$pvname:arg2=${{2:-none}}:env-ok" >> "{root}/pwenv.log"
    fi
    echo "fake-session-token"
    printf '{{"global_account_accounts":{{"u1":{{"email":"x@y"}}}},"user_u1_ciphers_ciphers":{{"c1":{{"name":"n"}}}},"user_u1_token_accessToken":"t"}}' > "$BITWARDENCLI_APPDATA_DIR/data.json"
    touch "$BITWARDENCLI_APPDATA_DIR/.has-account" ;;
  sync)
    echo synced >> "{root}/sync.log"
    exit 0 ;;
  get)
    if [ "${{2:-}}" = "item" ]; then
      item="$3"
      echo "$item" >> "{root}/item.log"
      printf '{{"id":"%s","name":"%s","notes":"initial-bw-note"}}\n' "$item" "$item"
      exit 0
    fi
    item="$3"
    echo "$item" >> "{root}/fetch.log"
    if [ -f "$state/bw_items/$item" ]; then
      cat "$state/bw_items/$item"
    else
      echo "item not found: $item" >&2; exit 1
    fi ;;
  encode)
    base64 -w0 ;;
  edit)
    [ "${{2:-}}" = "item" ] || exit 1
    item="$3"
    cat | base64 -d > "{root}/bwedit.json"
    echo "$item" > "{root}/bwedit.id"
    echo "edit:$item" >> "{root}/bwedit.log" ;;
  *)
    echo "unexpected bw args: $*" >&2; exit 1 ;;
esac
"#,
            root = root,
            state = state
        );
        let p = self.fakebin.join("bw");
        fs::write(&p, bw).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();

        let kr = format!(
            r#"{sh}
[ -f "{root}/keyring.fail" ] && {{ echo "fido2-keyring: failed" >&2; exit 1; }}
entry="${{1:-}}"
if [ "$entry" = "openbao/credentials" ]; then
  mode="$(cat "{root}/bao.mode" 2>/dev/null || echo approle)"
  case "$mode" in
    approle)  printf 'approle\nfake-role-id\nfake-secret-id\n' ;;
    userpass) printf 'userpass\nfake-user\nfake-pass\n' ;;
    token)    printf 'token\nfake-static-bao-token\n' ;;
    rawtoken) printf 'fake-static-bao-token\n' ;;
    fail)     echo "fido2-keyring: bao entry missing" >&2; exit 1 ;;
  esac
  exit 0
fi
if [ -f "{root}/keyring.apikey" ]; then
  printf 'user.fake-id\nfake-secret\nfake-gopass-password\nkyle@example.invalid\n'
else
  printf 'kyle@example.invalid\nfake-gopass-password\n'
fi
"#,
            root = root
        );
        let p = self.fakebin.join("fido2-keyring-get");
        fs::write(&p, kr).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();

        let kubectl = format!(
            r#"{sh}
conf="${{KUBECONFIG:?(test) KUBECONFIG not set by wrapper}}"
[ -r "$conf" ] || {{ echo "config unreadable" >&2; exit 1; }}
content="$(cat "$conf")"
case "${{1:-}}" in
  get)
    case "$content" in
      *"current: two"*) echo "ran:get ctx=two" ;;
      *"current: one"*) echo "ran:get ctx=one" ;;
      *) echo "ran:get ctx=unknown" ;;
    esac ;;
  use-context)
    printf 'context: one\nnamespace: default\ncurrent: two\n' > "$conf"
    echo "mutated:context" ;;
  use-namespace)
    printf 'context: one\nnamespace: kube-system\ncurrent: two\n' > "$conf"
    echo "mutated:namespace" ;;
  *) echo "ran:${{1:-}}" ;;
esac
"#
        );
        for tool in ["kubectl", "kubectx", "kubens", "k9s"] {
            let p = self.realbin.join(tool);
            fs::write(&p, &kubectl).unwrap();
            fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
        }

        let bao = format!(
            r#"{sh}
[ -n "${{BAO_ADDR:-}}" ] || {{ echo "BAO_ADDR not set" >&2; exit 1; }}
[ -n "${{BAO_TOKEN:-}}" ] || {{ echo "BAO_TOKEN not set by wrapper" >&2; exit 1; }}
if [ -n "${{EXPECT_BAO_TOKEN:-}}" ] && [ "$BAO_TOKEN" != "$EXPECT_BAO_TOKEN" ]; then
  echo "WRONG_TOKEN:$BAO_TOKEN"; exit 1
fi
echo "bao:token-ok addr=$BAO_ADDR"
if [ -n "${{BAO_TEST_ENV_OUT:-}}" ]; then env > "$BAO_TEST_ENV_OUT"; fi
"#
        );
        let p = self.realbin.join("bao");
        fs::write(&p, bao).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();

        let bao_check = format!(
            r#"{sh}
[ "${{BAO_TOKEN:-}}" = "${{EXPECT_BAO_TOKEN:-fake-minted-bao-token}}" ] || {{ echo "BAD_BAO_TOKEN:${{BAO_TOKEN:-empty}}" >&2; exit 1; }}
echo "bao-check:ok"
"#
        );
        let p = self.realbin.join("bao-check");
        fs::write(&p, bao_check).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();

        let rclone = format!(
            r#"{sh}
case "${{1:-}}" in
  mutate) printf '[gd]\ntoken = refreshed\n' > "$RCLONE_CONFIG" ;;
  truncate) : > "$RCLONE_CONFIG" ;;
  noop) cat "$RCLONE_CONFIG" >/dev/null ;;
esac
"#
        );
        let p = self.realbin.join("rclone");
        fs::write(&p, rclone).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
        let _ = fakebin;
        let _ = realbin;
    }

    pub fn write_session(&self, name: &str, body: &str) -> PathBuf {
        self.write_exec(name, &format!("{}\n{body}\n", bash_shebang()))
    }
}

fn bash_shebang() -> String {
    if let Some(paths) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&paths) {
            let cand = dir.join("bash");
            if cand.is_file() {
                return format!("#!{}", cand.display());
            }
        }
    }
    "#!/bin/bash".to_string()
}

impl Drop for TestEnv {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

#[derive(Default)]
pub struct BaoState {
    pub approle_fail: bool,
    pub events: Vec<String>,
    pub writes: Vec<Value>,
    pub revokes: Vec<String>,
    pub gets: Vec<String>,
    pub logins: Vec<String>,
    pub tokens_seen: Vec<String>,
    pub namespaces: Vec<String>,
}

pub struct FakeBao {
    pub addr: String,
    raw_addr: std::net::SocketAddr,
    pub state: Arc<Mutex<BaoState>>,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl FakeBao {
    pub fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let raw_addr = listener.local_addr().unwrap();
        let addr = format!("http://{raw_addr}");
        let state = Arc::new(Mutex::new(BaoState::default()));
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
        FakeBao {
            addr,
            raw_addr,
            state,
            stop,
            handle: Some(handle),
        }
    }

    pub fn fail_approle(&self, fail: bool) {
        self.state.lock().unwrap().approle_fail = fail;
    }

    pub fn events(&self) -> Vec<String> {
        self.state.lock().unwrap().events.clone()
    }

    pub fn writes(&self) -> Vec<Value> {
        self.state.lock().unwrap().writes.clone()
    }

    pub fn revokes(&self) -> Vec<String> {
        self.state.lock().unwrap().revokes.clone()
    }
    pub fn gets(&self) -> Vec<String> {
        self.state.lock().unwrap().gets.clone()
    }

    pub fn logins(&self) -> Vec<String> {
        self.state.lock().unwrap().logins.clone()
    }

    pub fn tokens_seen(&self) -> Vec<String> {
        self.state.lock().unwrap().tokens_seen.clone()
    }

    pub fn namespaces(&self) -> Vec<String> {
        self.state.lock().unwrap().namespaces.clone()
    }
}

impl Drop for FakeBao {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(self.raw_addr);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

type ParsedRequest = (String, String, HashMap<String, String>, Vec<u8>);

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
    let path = parts.next()?.to_string();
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
    Some((method, path, headers, body))
}

fn find_subslice(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

fn respond(stream: &mut TcpStream, code: u16, body: &str) {
    let reason = match code {
        200 => "OK",
        400 => "Bad Request",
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

fn handle_conn(mut stream: TcpStream, st: &Arc<Mutex<BaoState>>) {
    let Some((method, path, headers, body)) = read_request(&mut stream) else {
        return;
    };
    let token = headers.get("x-vault-token").cloned();
    let namespace = headers.get("x-vault-namespace").cloned();
    let body_str = String::from_utf8_lossy(&body).to_string();
    let parsed: Value = serde_json::from_str(&body_str).unwrap_or(Value::Null);
    {
        let mut s = st.lock().unwrap();
        if let Some(t) = &token {
            s.tokens_seen.push(t.clone());
        }
        if let Some(n) = &namespace {
            s.namespaces.push(n.clone());
        }
    }
    match (method.as_str(), path.as_str()) {
        ("POST", "/v1/auth/approle/login") => {
            let fail = st.lock().unwrap().approle_fail;
            let ok = parsed.get("role_id").and_then(Value::as_str) == Some("fake-role-id")
                && parsed.get("secret_id").and_then(Value::as_str) == Some("fake-secret-id");
            if fail || !ok {
                st.lock().unwrap().events.push("login:approle:fail".into());
                respond(&mut stream, 400, r#"{"errors":["permission denied"]}"#);
            } else {
                {
                    let mut s = st.lock().unwrap();
                    s.events.push("login:approle".into());
                    s.logins.push("approle".into());
                }
                respond(
                    &mut stream,
                    200,
                    r#"{"auth":{"client_token":"fake-minted-bao-token"}}"#,
                );
            }
        }
        ("POST", p) if p.starts_with("/v1/auth/userpass/login/") => {
            let ok = parsed.get("password").and_then(Value::as_str) == Some("fake-pass");
            if !ok {
                respond(&mut stream, 400, r#"{"errors":["invalid credentials"]}"#);
            } else {
                {
                    let mut s = st.lock().unwrap();
                    s.events.push("login:userpass".into());
                    s.logins.push("userpass".into());
                }
                respond(
                    &mut stream,
                    200,
                    r#"{"auth":{"client_token":"fake-userpass-bao-token"}}"#,
                );
            }
        }
        ("GET", "/v1/k8s/data/kubeconfig") => {
            st.lock().unwrap().gets.push("k8s/data/kubeconfig".into());
            respond(
                &mut stream,
                200,
                r#"{"data":{"data":{"kubeconfig":"context: one\ncurrent: two\nnamespace: default\n"}}}"#,
            );
        }
        ("GET", "/v1/k8s/data/rclone") => {
            st.lock().unwrap().gets.push("k8s/data/rclone".into());
            respond(
                &mut stream,
                200,
                r#"{"data":{"data":{"config":"[s3]\ntype = s3\n","keep":"yes"},"metadata":{"version":7}}}"#,
            );
        }
        ("POST", "/v1/k8s/data/rclone") => {
            {
                let mut s = st.lock().unwrap();
                s.writes.push(parsed.clone());
                s.events.push("write:k8s/data/rclone".into());
            }
            respond(&mut stream, 200, r#"{"data":{"version":8}}"#);
        }
        ("POST", "/v1/auth/token/revoke-self") => {
            let t = token.unwrap_or_default();
            {
                let mut s = st.lock().unwrap();
                s.revokes.push(t.clone());
                s.events.push(format!("revoke:{t}"));
            }
            respond(&mut stream, 200, r#"{}"#);
        }
        _ => {
            respond(&mut stream, 404, r#"{"errors":["not found"]}"#);
        }
    }
}

pub fn out_str(o: &Output) -> String {
    format!(
        "status={:?}\nstdout:\n{}\nstderr:\n{}",
        o.status.code(),
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

pub fn assert_ok(o: &Output) {
    assert!(o.status.success(), "expected success, got:\n{}", out_str(o));
}
