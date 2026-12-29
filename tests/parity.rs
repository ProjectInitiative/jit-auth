mod common;

use common::{assert_ok, out_str, FakeBao, TestEnv};
use std::fs;
use std::path::Path;

fn s(p: &Path) -> String {
    p.display().to_string()
}

fn bw_backend(env: &TestEnv, keyring: bool) -> String {
    format!(
        r#"
[backend.bitwarden]
appdata_dir = "{}"
bw_bin = "{}"
keyring_enable = {}
keyring_get_bin = "{}"
"#,
        s(&env.bwdata_dir),
        s(&env.fakebin.join("bw")),
        keyring,
        s(&env.fakebin.join("fido2-keyring-get")),
    )
}

fn bao_backend(env: &TestEnv, addr: &str) -> String {
    format!(
        r#"
[backend.openbao]
addr = "{}"
keyring_enable = true
keyring_entry = "openbao/credentials"
keyring_get_bin = "{}"
"#,
        addr,
        s(&env.fakebin.join("fido2-keyring-get")),
    )
}

fn k8s_slot(_env: &TestEnv, item: &str) -> String {
    format!(
        r#"
[slots.k8s]
source = "bitwarden"
item = "{}"
"#,
        item
    )
}

fn k8s_app(env: &TestEnv) -> String {
    format!(
        r#"
[apps.k8s]
slots = ["k8s"]
wrappers = {{ kubectl = "{}", kubectx = "{}", kubens = "{}", k9s = "{}" }}
bindings = [
  {{ cmd = "kubectl", var = "KUBECONFIG", slot = "k8s", mode = "fd" }},
  {{ cmd = "kubectx", var = "KUBECONFIG", slot = "k8s", mode = "fd" }},
  {{ cmd = "kubens", var = "KUBECONFIG", slot = "k8s", mode = "fd" }},
  {{ cmd = "k9s", var = "KUBECONFIG", slot = "k8s", mode = "fd" }},
]
"#,
        s(&env.realbin.join("kubectl")),
        s(&env.realbin.join("kubectx")),
        s(&env.realbin.join("kubens")),
        s(&env.realbin.join("k9s")),
    )
}

fn session(env: &TestEnv, body: &str) -> String {
    s(&env.write_session("session.sh", body))
}

fn run_session(
    env: &TestEnv,
    config: &Path,
    app_args: &[&str],
    shell: &str,
) -> std::process::Output {
    let cfg = config.to_string_lossy().to_string();
    let mut owned: Vec<String> = vec![
        "run".to_string(),
        "--config".to_string(),
        cfg,
        "--shell".to_string(),
        shell.to_string(),
    ];
    owned.extend(app_args.iter().map(|x| x.to_string()));
    let refs: Vec<&str> = owned.iter().map(String::as_str).collect();
    env.run(&refs, &[], None)
}

// ---------------------------------------------------------------- config/CLI

#[test]
fn unknown_app_lists_available() {
    let env = TestEnv::new();
    let cfg = env.config(
        "config.toml",
        &format!(
            "{}{}{}",
            bw_backend(&env, false),
            k8s_slot(&env, "fake-k8s-item"),
            k8s_app(&env)
        ),
    );
    let out = run_session(&env, &cfg, &["bogus-not-an-app"], "/bin/true");
    let text = out_str(&out);
    assert!(!out.status.success(), "{text}");
    assert!(text.contains("unknown jit-auth app"), "{text}");
    assert!(text.contains("k8s"), "{text}");
}

#[test]
fn openbao_slot_requires_field() {
    let env = TestEnv::new();
    let cfg = env.config(
        "config.toml",
        &format!(
            r#"
{}
[slots.k8s]
source = "openbao"
path = "k8s/data/kubeconfig"

[apps.k8s]
slots = ["k8s"]
wrappers = {{ kubectl = "{}" }}
bindings = [{{ cmd = "kubectl", var = "KUBECONFIG", slot = "k8s", mode = "fd" }}]
"#,
            bao_backend(&env, "http://127.0.0.1:1"),
            s(&env.realbin.join("kubectl")),
        ),
    );
    let out = run_session(&env, &cfg, &["k8s"], "/bin/true");
    let text = out_str(&out);
    assert!(!out.status.success(), "{text}");
    assert!(text.contains("missing OpenBao field"), "{text}");
}

#[test]
fn bao_self_rejects_writeback() {
    let env = TestEnv::new();
    let cfg = env.config(
        "config.toml",
        &format!(
            r#"
{}
[slots.bao]
source = "openbao_self"
writeback = true

[apps.bao]
slots = ["bao"]
wrappers = {{ bao = "{}" }}
bindings = [{{ cmd = "bao", var = "BAO_TOKEN", slot = "bao", mode = "value" }}]
"#,
            bao_backend(&env, "http://127.0.0.1:1"),
            s(&env.realbin.join("bao")),
        ),
    );
    let out = run_session(&env, &cfg, &["bao"], "/bin/true");
    let text = out_str(&out);
    assert!(!out.status.success(), "{text}");
    assert!(text.contains("does not support writeback"), "{text}");
}

#[test]
fn app_auth_alias_argv0() {
    let env = TestEnv::new();
    env.bw_item("fake-k8s-item", "context: one\ncurrent: two\n");
    env.touch("bwdata/.has-account");
    env.write("bwdata/data.json", "{}");
    let cfg = env.config(
        "config.toml",
        &format!(
            "{}{}{}",
            bw_backend(&env, false),
            k8s_slot(&env, "fake-k8s-item"),
            k8s_app(&env)
        ),
    );
    let alias = env.symlink_alias("k8s");
    let sh = session(
        &env,
        r#"
kp="$(command -v kubectl || true)"
case "$kp" in *jit-auth-k8s-*) echo "KUBECTL_WRAPPED" ;; *) echo "KUBECTL_NOT_WRAPPED:$kp" ;; esac
kubectl get pods
"#,
    );
    let out = env.run_via(&alias, &["--config", &s(&cfg), "--shell", &sh], &[]);
    let text = out_str(&out);
    assert_ok(&out);
    assert!(text.contains("KUBECTL_WRAPPED"), "{text}");
    assert!(text.contains("ran:get"), "{text}");
}

// ------------------------------------------------------------ broker/session

#[test]
fn fetch_once_per_slot_combo() {
    let env = TestEnv::new();
    env.bw_item("fake-k8s-item", "context: one\ncurrent: two\n");
    env.bw_item("fake-bao-item", "fake-bao-token");
    env.touch("bwdata/.has-account");
    env.write("bwdata/data.json", "{}");
    let cfg = env.config(
        "config.toml",
        &format!(
            r#"
{}{}{}
[slots.bao]
source = "bitwarden"
item = "fake-bao-item"

[apps.k8s]
slots = ["k8s", "bao"]
wrappers = {{ kubectl = "{}", bao = "{}" }}
static_env = {{ BAO_ADDR = "https://bao.internal:8200" }}
bindings = [
  {{ cmd = "kubectl", var = "KUBECONFIG", slot = "k8s", mode = "fd" }},
  {{ cmd = "bao", var = "BAO_TOKEN", slot = "bao", mode = "value" }},
]
"#,
            bw_backend(&env, false),
            k8s_slot(&env, "fake-k8s-item"),
            "",
            s(&env.realbin.join("kubectl")),
            s(&env.realbin.join("bao")),
        ),
    );
    let sh = session(&env, "kubectl get pods\nbao status\n");
    let out = run_session(&env, &cfg, &["k8s"], &sh);
    let text = out_str(&out);
    assert_ok(&out);
    assert!(text.contains("ran:get"), "{text}");
    assert!(text.contains("bao:token-ok"), "{text}");
    let fetches: Vec<String> = env.read("fetch.log").lines().map(str::to_string).collect();
    let unique: std::collections::BTreeSet<&String> = fetches.iter().collect();
    assert_eq!(unique.len(), 2, "fetches={fetches:?}");
    assert!(
        fetches.len() >= 2 && fetches.len() <= 3,
        "fetches={fetches:?}"
    );
    assert!(fetches.iter().any(|x| x == "fake-k8s-item"));
    assert!(fetches.iter().any(|x| x == "fake-bao-item"));
}

#[test]
fn literal_binding_and_static_env() {
    let env = TestEnv::new();
    env.bw_item("fake-bao-item", "fake-bao-token");
    env.touch("bwdata/.has-account");
    env.write("bwdata/data.json", "{}");
    let cfg = env.config(
        "config.toml",
        &format!(
            r#"
{}
[slots.bao]
source = "bitwarden"
item = "fake-bao-item"

[apps.bao]
slots = ["bao"]
wrappers = {{ bao = "{}" }}
static_env = {{ BAO_ADDR = "https://bao.internal:8200" }}
bindings = [{{ cmd = "bao", var = "BAO_TOKEN", slot = "bao", mode = "value" }}]
"#,
            bw_backend(&env, false),
            s(&env.realbin.join("bao")),
        ),
    );
    let sh = session(&env, "bao status\n");
    let out = run_session(&env, &cfg, &["bao"], &sh);
    let text = out_str(&out);
    assert_ok(&out);
    assert!(
        text.contains("bao:token-ok addr=https://bao.internal:8200"),
        "{text}"
    );
}

#[test]
fn shared_mutable_memfd_mutation_persists() {
    let env = TestEnv::new();
    env.bw_item(
        "fake-k8s-item",
        "context: one\nnamespace: default\ncurrent: one\n",
    );
    env.touch("bwdata/.has-account");
    env.write("bwdata/data.json", "{}");
    let cfg = env.config(
        "config.toml",
        &format!(
            "{}{}{}",
            bw_backend(&env, false),
            k8s_slot(&env, "fake-k8s-item"),
            k8s_app(&env)
        ),
    );
    let sh = session(
        &env,
        r#"
kubectl get pods
kubectx use-context two
kubectl get pods
kubens use-namespace two
kubectl get pods
"#,
    );
    let out = run_session(&env, &cfg, &["k8s"], &sh);
    let text = out_str(&out);
    assert_ok(&out);
    assert!(text.contains("ctx=one"), "{text}");
    assert_eq!(text.matches("ctx=two").count(), 2, "{text}");
}

#[test]
fn all_wrappers_resolve() {
    let env = TestEnv::new();
    env.bw_item("fake-k8s-item", "context: one\ncurrent: two\n");
    env.touch("bwdata/.has-account");
    env.write("bwdata/data.json", "{}");
    let cfg = env.config(
        "config.toml",
        &format!(
            "{}{}{}",
            bw_backend(&env, false),
            k8s_slot(&env, "fake-k8s-item"),
            k8s_app(&env)
        ),
    );
    let sh = session(
        &env,
        "kubectl get pods\nkubectx get pods\nkubens get pods\nk9s get pods\n",
    );
    let out = run_session(&env, &cfg, &["k8s"], &sh);
    let text = out_str(&out);
    assert_ok(&out);
    assert_eq!(text.matches("ran:get").count(), 4, "{text}");
}

#[test]
fn children_and_concurrent_offsets() {
    let env = TestEnv::new();
    env.bw_item("fake-k8s-item", "context: one\ncurrent: two\n");
    env.touch("bwdata/.has-account");
    env.write("bwdata/data.json", "{}");
    let cfg = env.config(
        "config.toml",
        &format!(
            "{}{}{}",
            bw_backend(&env, false),
            k8s_slot(&env, "fake-k8s-item"),
            k8s_app(&env)
        ),
    );
    let sh = session(
        &env,
        r#"
kubectl get pods & kubectl get svc & wait
bash -c 'kubectl get pods'
sh -c 'kubectl get pods'
"#,
    );
    let out = run_session(&env, &cfg, &["k8s"], &sh);
    let text = out_str(&out);
    assert_ok(&out);
    assert!(text.matches("ran:get").count() >= 4, "{text}");
}

#[test]
fn env_hygiene() {
    let env = TestEnv::new();
    env.bw_item("fake-k8s-item", "context: one\ncurrent: two\n");
    env.bw_item("fake-bao-item", "fake-bao-token");
    env.touch("bwdata/.has-account");
    env.write("bwdata/data.json", "{}");
    let cfg = env.config(
        "config.toml",
        &format!(
            r#"
{}{}{}
[slots.bao]
source = "bitwarden"
item = "fake-bao-item"

[apps.k8s]
slots = ["k8s", "bao"]
wrappers = {{ kubectl = "{}", bao = "{}" }}
static_env = {{ BAO_ADDR = "https://bao.internal:8200" }}
bindings = [
  {{ cmd = "kubectl", var = "KUBECONFIG", slot = "k8s", mode = "fd" }},
  {{ cmd = "bao", var = "BAO_TOKEN", slot = "bao", mode = "value" }},
]
"#,
            bw_backend(&env, false),
            k8s_slot(&env, "fake-k8s-item"),
            "",
            s(&env.realbin.join("kubectl")),
            s(&env.realbin.join("bao")),
        ),
    );
    let env_out = env.root.join("state/child-env.txt");
    let bao_env = env.root.join("state/bao-env.txt");
    let sh = session(
        &env,
        &format!("kubectl get pods\nbao status\nenv > {}\n", s(&env_out)),
    );
    let out = env.run(
        &["run", "--config", &s(&cfg), "--shell", &sh, "k8s"],
        &[("BAO_TEST_ENV_OUT", &s(&bao_env))],
        None,
    );
    let _text = out_str(&out);
    assert_ok(&out);
    let child = fs::read_to_string(&env_out).unwrap();
    for leaked in [
        "BW_SESSION=",
        "KUBECONFIG=",
        "BAO_TOKEN=",
        "BW_PASSWORD=",
        "BW_CLIENTID=",
        "BW_CLIENTSECRET=",
        "context: one",
    ] {
        assert!(!child.contains(leaked), "leaked {leaked} in:\n{child}");
    }
    let wrapped = fs::read_to_string(&bao_env).unwrap();
    assert!(
        wrapped.lines().any(|l| l == "BAO_TOKEN=fake-bao-token"),
        "{wrapped}"
    );
    assert!(!wrapped.contains("BW_SESSION="), "{wrapped}");
}

#[test]
fn no_named_secret_files() {
    let env = TestEnv::new();
    env.bw_item("fake-k8s-item", "context: one\ncurrent: two\n");
    env.bw_item("fake-bao-item", "fake-bao-token");
    env.touch("bwdata/.has-account");
    env.write("bwdata/data.json", "{}");
    let cfg = env.config(
        "config.toml",
        &format!(
            r#"
{}{}{}
[slots.bao]
source = "bitwarden"
item = "fake-bao-item"

[apps.k8s]
slots = ["k8s", "bao"]
wrappers = {{ kubectl = "{}", bao = "{}" }}
static_env = {{ BAO_ADDR = "https://bao.internal:8200" }}
bindings = [
  {{ cmd = "kubectl", var = "KUBECONFIG", slot = "k8s", mode = "fd" }},
  {{ cmd = "bao", var = "BAO_TOKEN", slot = "bao", mode = "value" }},
]
"#,
            bw_backend(&env, false),
            k8s_slot(&env, "fake-k8s-item"),
            "",
            s(&env.realbin.join("kubectl")),
            s(&env.realbin.join("bao")),
        ),
    );
    let leak = env.root.join("state/leak.txt");
    let files = env.root.join("state/files.txt");
    let sh = session(
        &env,
        &format!(
            r#"
kubectl get pods
bao status
grep -rl 'context: one' "$XDG_RUNTIME_DIR" > {} 2>/dev/null || true
grep -rl 'fake-bao-token' "$XDG_RUNTIME_DIR" >> {} 2>/dev/null || true
find "$XDG_RUNTIME_DIR" -type f > {} 2>/dev/null || true
"#,
            s(&leak),
            s(&leak),
            s(&files)
        ),
    );
    let out = run_session(&env, &cfg, &["k8s"], &sh);
    assert_ok(&out);
    let leak_text = env.read("state/leak.txt");
    assert!(
        leak_text.trim().is_empty(),
        "secret found in named files: {leak_text}"
    );
    let files_text = env.read("state/files.txt");
    for line in files_text.lines() {
        let name = Path::new(line)
            .file_name()
            .and_then(|x| x.to_str())
            .unwrap_or("");
        assert!(
            !(name == "config"
                || name.ends_with(".conf")
                || name.ends_with(".yaml")
                || name.contains("token")),
            "suspicious named file during session: {line}"
        );
    }
}

#[test]
fn cleanup_removes_runtime_dir() {
    let env = TestEnv::new();
    env.bw_item("fake-k8s-item", "context: one\ncurrent: two\n");
    env.touch("bwdata/.has-account");
    env.write("bwdata/data.json", "{}");
    let cfg = env.config(
        "config.toml",
        &format!(
            "{}{}{}",
            bw_backend(&env, false),
            k8s_slot(&env, "fake-k8s-item"),
            k8s_app(&env)
        ),
    );
    let sh = session(&env, "kubectl get pods\n");
    let out = run_session(&env, &cfg, &["k8s"], &sh);
    assert_ok(&out);
    let entries: Vec<_> = fs::read_dir(&env.runtime_dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.file_name())
        .collect();
    assert!(entries.is_empty(), "runtime dir not cleaned: {entries:?}");
}

fn broker_procs_under(dir: &Path) -> Vec<String> {
    let mut found = Vec::new();
    let needle = dir.display().to_string();
    if let Ok(entries) = fs::read_dir("/proc") {
        for entry in entries.flatten() {
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if !name.chars().all(|c| c.is_ascii_digit()) {
                continue;
            }
            let cmdline = match fs::read(entry.path().join("cmdline")) {
                Ok(b) => b,
                Err(_) => continue,
            };
            let text = String::from_utf8_lossy(&cmdline).replace('\0', " ");
            if text.contains("serve") && text.contains(&needle) {
                found.push(format!("{name}: {text}"));
            }
        }
    }
    found
}

#[test]
fn brokers_exit_with_session() {
    let env = TestEnv::new();
    env.bw_item("fake-k8s-item", "context: one\ncurrent: two\n");
    env.touch("bwdata/.has-account");
    env.write("bwdata/data.json", "{}");
    let cfg = env.config(
        "config.toml",
        &format!(
            "{}{}{}",
            bw_backend(&env, false),
            k8s_slot(&env, "fake-k8s-item"),
            k8s_app(&env)
        ),
    );
    let sh = session(&env, "kubectl get pods\n");
    let out = run_session(&env, &cfg, &["k8s"], &sh);
    assert_ok(&out);
    let leftovers = broker_procs_under(&env.runtime_dir);
    assert!(leftovers.is_empty(), "leftover brokers: {leftovers:?}");
}

// ------------------------------------------------------------- multi-app

#[test]
fn compose_multi_app() {
    let env = TestEnv::new();
    env.bw_item("fake-k8s-item", "context: one\ncurrent: two\n");
    env.bw_item("fake-bao-item", "fake-bao-token");
    env.touch("bwdata/.has-account");
    env.write("bwdata/data.json", "{}");
    let cfg = env.config(
        "config.toml",
        &format!(
            r#"
{}{}{}
[slots.bao]
source = "bitwarden"
item = "fake-bao-item"

[apps.bao]
slots = ["bao"]
wrappers = {{ bao = "{}" }}
static_env = {{ BAO_ADDR = "https://bao.internal:8200" }}
bindings = [{{ cmd = "bao", var = "BAO_TOKEN", slot = "bao", mode = "value" }}]
"#,
            bw_backend(&env, false),
            k8s_slot(&env, "fake-k8s-item"),
            k8s_app(&env),
            s(&env.realbin.join("bao")),
        ),
    );
    let sh = session(
        &env,
        r#"
kp="$(command -v kubectl || true)"
bp="$(command -v bao || true)"
case "$kp" in *jit-auth-bao-k8s-*) echo KUBECTL_WRAPPED ;; *) echo "KUBECTL_NOT_WRAPPED:$kp" ;; esac
case "$bp" in *jit-auth-bao-k8s-*) echo BAO_WRAPPED ;; *) echo "BAO_NOT_WRAPPED:$bp" ;; esac
kubectl get pods
bao status
"#,
    );
    let out = run_session(&env, &cfg, &["bao", "k8s"], &sh);
    let text = out_str(&out);
    assert_ok(&out);
    assert!(text.contains("KUBECTL_WRAPPED"), "{text}");
    assert!(text.contains("BAO_WRAPPED"), "{text}");
    assert!(text.contains("bao:token-ok"), "{text}");
    let fetches: Vec<String> = env.read("fetch.log").lines().map(str::to_string).collect();
    let unique: std::collections::BTreeSet<&String> = fetches.iter().collect();
    assert_eq!(unique.len(), 2, "fetches={fetches:?}");
    let entries: Vec<_> = fs::read_dir(&env.runtime_dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .collect();
    assert!(
        entries.is_empty(),
        "combo runtime dir not cleaned: {entries:?}"
    );
}

#[test]
fn compose_cleanup() {
    let env = TestEnv::new();
    env.bw_item("fake-k8s-item", "context: one\ncurrent: two\n");
    env.bw_item("fake-bao-item", "fake-bao-token");
    env.touch("bwdata/.has-account");
    env.write("bwdata/data.json", "{}");
    let cfg = env.config(
        "config.toml",
        &format!(
            r#"
{}{}{}
[slots.bao]
source = "bitwarden"
item = "fake-bao-item"

[apps.bao]
slots = ["bao"]
wrappers = {{ bao = "{}" }}
static_env = {{ BAO_ADDR = "https://bao.internal:8200" }}
bindings = [{{ cmd = "bao", var = "BAO_TOKEN", slot = "bao", mode = "value" }}]
"#,
            bw_backend(&env, false),
            k8s_slot(&env, "fake-k8s-item"),
            k8s_app(&env),
            s(&env.realbin.join("bao")),
        ),
    );
    let leak = env.root.join("state/leak.txt");
    let sh = session(
        &env,
        &format!(
            "kubectl get pods\nbao status\ngrep -rl 'fake-bao-token' \"$XDG_RUNTIME_DIR\" > {} 2>/dev/null || true\n",
            s(&leak)
        ),
    );
    let out = run_session(&env, &cfg, &["bao", "k8s"], &sh);
    assert_ok(&out);
    assert!(env.read("state/leak.txt").trim().is_empty());
    let entries: Vec<_> = fs::read_dir(&env.runtime_dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .collect();
    assert!(
        entries.is_empty(),
        "combo runtime dir not cleaned: {entries:?}"
    );
    let leftovers = broker_procs_under(&env.runtime_dir);
    assert!(leftovers.is_empty(), "leftover brokers: {leftovers:?}");
}

// --------------------------------------------------------------- bitwarden

#[test]
fn hollow_cache_triggers_login() {
    let env = TestEnv::new();
    env.bw_item("fake-k8s-item", "context: one\ncurrent: two\n");
    env.write(
        "bwdata/data.json",
        r#"{"serverUrl":null,"status":"unauthenticated"}"#,
    );
    env.touch("bwdata/.hollow");
    let cfg = env.config(
        "config.toml",
        &format!(
            "{}{}{}",
            bw_backend(&env, false),
            k8s_slot(&env, "fake-k8s-item"),
            k8s_app(&env)
        ),
    );
    let sh = session(&env, "kubectl get pods\n");
    let out = run_session(&env, &cfg, &["k8s"], &sh);
    let text = out_str(&out);
    assert_ok(&out);
    assert!(text.contains("full login"), "{text}");
    assert!(env.read("fetch.log").contains("fake-k8s-item"));
}

#[test]
fn warm_cache_unlock_only() {
    let env = TestEnv::new();
    env.bw_item("fake-k8s-item", "context: one\ncurrent: two\n");
    env.write("bwdata/data.json", "{}");
    env.touch("bwdata/.has-account");
    let cfg = env.config(
        "config.toml",
        &format!(
            "{}{}{}",
            bw_backend(&env, false),
            k8s_slot(&env, "fake-k8s-item"),
            k8s_app(&env)
        ),
    );
    let sh = session(&env, "kubectl get pods\n");
    let out = run_session(&env, &cfg, &["k8s"], &sh);
    let text = out_str(&out);
    assert_ok(&out);
    assert!(!text.contains("full login"), "{text}");
    assert!(text.contains("ran:get"), "{text}");
}

#[test]
fn empty_unlock_falls_back_to_login() {
    let env = TestEnv::new();
    env.bw_item("fake-k8s-item", "context: one\ncurrent: two\n");
    env.write("bwdata/data.json", "{}");
    env.touch("bwdata/.has-account");
    env.touch("bwdata/.empty-unlock");
    let cfg = env.config(
        "config.toml",
        &format!(
            "{}{}{}",
            bw_backend(&env, false),
            k8s_slot(&env, "fake-k8s-item"),
            k8s_app(&env)
        ),
    );
    let sh = session(&env, "kubectl get pods\n");
    let out = run_session(&env, &cfg, &["k8s"], &sh);
    let text = out_str(&out);
    assert_ok(&out);
    assert!(text.contains("full login"), "{text}");
    assert!(env.read("fetch.log").contains("fake-k8s-item"));
}

#[test]
fn run_sync_flag_invokes_bw_sync() {
    let env = TestEnv::new();
    env.bw_item("fake-k8s-item", "context: one\ncurrent: two\n");
    env.write("bwdata/data.json", "{}");
    env.touch("bwdata/.has-account");
    let cfg = env.config(
        "config.toml",
        &format!(
            "{}{}{}",
            bw_backend(&env, false),
            k8s_slot(&env, "fake-k8s-item"),
            k8s_app(&env)
        ),
    );
    let sh = session(&env, "kubectl get pods\n");
    let out = env.run(
        &["run", "--sync", "--config", &s(&cfg), "--shell", &sh, "k8s"],
        &[],
        None,
    );
    assert_ok(&out);
    assert!(
        env.exists("sync.log"),
        "sync.log missing: {}",
        out_str(&out)
    );
}

#[test]
fn keyring_unlock_passwordenv_scoped() {
    let env = TestEnv::new();
    env.bw_item("fake-k8s-item", "context: one\ncurrent: two\n");
    env.write("bwdata/data.json", "{}");
    env.touch("bwdata/.has-account");
    let cfg = env.config(
        "config.toml",
        &format!(
            "{}{}{}",
            bw_backend(&env, true),
            k8s_slot(&env, "fake-k8s-item"),
            k8s_app(&env)
        ),
    );
    let child_env = env.root.join("state/child-env.txt");
    let sh = session(
        &env,
        &format!("kubectl get pods\nenv > {}\n", s(&child_env)),
    );
    let out = run_session(&env, &cfg, &["k8s"], &sh);
    assert_ok(&out);
    let pw = env.read("pwenv.log");
    assert!(pw.contains("unlock:BW_PASSWORD:env-ok"), "pwenv={pw}");
    let child = env.read("state/child-env.txt");
    assert!(!child.contains("BW_PASSWORD="), "{child}");
    assert!(!child.contains("fake-gopass-password"), "{child}");
}

#[test]
fn keyring_login_email_password() {
    let env = TestEnv::new();
    env.bw_item("fake-k8s-item", "context: one\ncurrent: two\n");
    let cfg = env.config(
        "config.toml",
        &format!(
            "{}{}{}",
            bw_backend(&env, true),
            k8s_slot(&env, "fake-k8s-item"),
            k8s_app(&env)
        ),
    );
    let sh = session(&env, "kubectl get pods\n");
    let out = run_session(&env, &cfg, &["k8s"], &sh);
    assert_ok(&out);
    let pw = env.read("pwenv.log");
    assert!(
        pw.contains("login:BW_PASSWORD:arg2=kyle@example.invalid:env-ok"),
        "pwenv={pw}"
    );
}

#[test]
fn keyring_failure_fallback() {
    let env = TestEnv::new();
    env.bw_item("fake-k8s-item", "context: one\ncurrent: two\n");
    env.write("bwdata/data.json", "{}");
    env.touch("bwdata/.has-account");
    env.touch("keyring.fail");
    let cfg = env.config(
        "config.toml",
        &format!(
            "{}{}{}",
            bw_backend(&env, true),
            k8s_slot(&env, "fake-k8s-item"),
            k8s_app(&env)
        ),
    );
    let sh = session(&env, "kubectl get pods\n");
    let out = run_session(&env, &cfg, &["k8s"], &sh);
    let text = out_str(&out);
    assert_ok(&out);
    assert!(text.contains("ran:get"), "{text}");
    assert!(
        env.read("pwenv.log").is_empty(),
        "pwenv={}",
        env.read("pwenv.log")
    );
}

#[test]
fn apikey_login_and_unlock() {
    let env = TestEnv::new();
    env.bw_item("fake-k8s-item", "context: one\ncurrent: two\n");
    env.touch("keyring.apikey");
    let cfg = env.config(
        "config.toml",
        &format!(
            "{}{}{}",
            bw_backend(&env, true),
            k8s_slot(&env, "fake-k8s-item"),
            k8s_app(&env)
        ),
    );
    let child_env = env.root.join("state/child-env.txt");
    let sh = session(
        &env,
        &format!("kubectl get pods\nenv > {}\n", s(&child_env)),
    );
    let out = run_session(&env, &cfg, &["k8s"], &sh);
    let text = out_str(&out);
    assert_ok(&out);
    let pw = env.read("pwenv.log");
    assert!(pw.contains("login:apikey:env-ok"), "pwenv={pw}");
    assert!(pw.contains("unlock:BW_PASSWORD:env-ok"), "pwenv={pw}");
    let child = env.read("state/child-env.txt");
    assert!(!child.contains("BW_CLIENTID="), "{child}");
    assert!(!child.contains("BW_CLIENTSECRET="), "{child}");
    assert!(!child.contains("BW_PASSWORD="), "{child}");
    assert!(text.contains("ran:get"), "{text}");
}

#[test]
fn apikey_failure_email_fallback() {
    let env = TestEnv::new();
    env.bw_item("fake-k8s-item", "context: one\ncurrent: two\n");
    env.touch("keyring.apikey");
    env.touch("apikey.fail");
    let cfg = env.config(
        "config.toml",
        &format!(
            "{}{}{}",
            bw_backend(&env, true),
            k8s_slot(&env, "fake-k8s-item"),
            k8s_app(&env)
        ),
    );
    let sh = session(&env, "kubectl get pods\n");
    let out = run_session(&env, &cfg, &["k8s"], &sh);
    assert_ok(&out);
    let pw = env.read("pwenv.log");
    assert!(
        pw.contains("login:BW_PASSWORD:arg2=kyle@example.invalid:env-ok"),
        "pwenv={pw}"
    );
}

#[test]
fn writeback_updates_notes() {
    let env = TestEnv::new();
    env.bw_item("fake-rclone-item", "[gd]\ntoken = old\n");
    env.write("bwdata/data.json", "{}");
    env.touch("bwdata/.has-account");
    let cfg = env.config(
        "config.toml",
        &format!(
            r#"
{}
[slots.rclone]
source = "bitwarden"
item = "fake-rclone-item"
writeback = true

[apps.rclone]
slots = ["rclone"]
wrappers = {{ rclone = "{}" }}
bindings = [{{ cmd = "rclone", var = "RCLONE_CONFIG", slot = "rclone", mode = "fd" }}]
"#,
            bw_backend(&env, false),
            s(&env.realbin.join("rclone")),
        ),
    );
    let child_env = env.root.join("state/child-env.txt");
    let sh = session(&env, &format!("rclone mutate\nenv > {}\n", s(&child_env)));
    let out = run_session(&env, &cfg, &["rclone"], &sh);
    let text = out_str(&out);
    assert_ok(&out);
    assert!(!text.contains("BW_SESSION_LEAK"), "{text}");
    let child = env.read("state/child-env.txt");
    assert!(!child.contains("BW_SESSION="), "{child}");
    assert_eq!(env.read("bwedit.id").trim(), "fake-rclone-item");
    let edited = env.read("bwedit.json");
    assert!(edited.contains("[gd]"), "{edited}");
    assert!(edited.contains("token = refreshed"), "{edited}");
}

// ---------------------------------------------------------------- openbao

fn bao_session(env: &TestEnv, bao: &FakeBao, mode: &str) -> std::path::PathBuf {
    env.write("bao.mode", mode);
    let cfg = env.config(
        "config.toml",
        &format!(
            r#"
{}
[slots.k8s]
source = "openbao"
path = "k8s/data/kubeconfig"
field = "kubeconfig"

[slots.bao]
source = "openbao_self"

[apps.bao]
slots = ["k8s", "bao"]
wrappers = {{ kubectl = "{}", bao-check = "{}" }}
static_env = {{ BAO_ADDR = "{}" }}
bindings = [
  {{ cmd = "kubectl", var = "KUBECONFIG", slot = "k8s", mode = "fd" }},
  {{ cmd = "bao-check", var = "BAO_TOKEN", slot = "bao", mode = "value" }},
]
"#,
            bao_backend(env, &bao.addr),
            s(&env.realbin.join("kubectl")),
            s(&env.realbin.join("bao-check")),
            bao.addr,
        ),
    );
    cfg
}

#[test]
fn approle_session_revoke() {
    let env = TestEnv::new();
    let bao = FakeBao::start();
    let cfg = bao_session(&env, &bao, "approle");
    let sh = session(
        &env,
        r#"
kubectl get pods | grep -q 'ctx=two' || echo BAO_K8S_FAILED
bao-check | grep -q 'bao-check:ok' || echo BAO_SELF_FAILED
[ -z "${BAO_SESSION_TOKEN:-}" ] || echo BAO_SESSION_TOKEN_LEAK
[ -z "${BAO_TOKEN:-}" ] || echo BAO_TOKEN_LEAK
"#,
    );
    let out = env.run(
        &["run", "--config", &s(&cfg), "--shell", &sh, "bao"],
        &[],
        None,
    );
    let text = out_str(&out);
    assert_ok(&out);
    assert!(!text.contains("BAO_K8S_FAILED"), "{text}");
    assert!(!text.contains("BAO_SELF_FAILED"), "{text}");
    assert!(!text.contains("BAO_SESSION_TOKEN_LEAK"), "{text}");
    assert!(!text.contains("BAO_TOKEN_LEAK"), "{text}");
    assert!(!env.exists("fetch.log"), "OpenBao-only session called bw");
    assert!(!env.exists("bwedit.log"), "OpenBao-only session called bw");
    assert_eq!(bao.logins(), vec!["approle"]);
    assert_eq!(bao.gets(), vec!["k8s/data/kubeconfig"]);
    assert_eq!(bao.revokes(), vec!["fake-minted-bao-token"]);
    let events = bao.events();
    let write_pos = events.iter().position(|e| e == "write:k8s/data/rclone");
    assert!(write_pos.is_none(), "unexpected write: {events:?}");
    let revoke_pos = events
        .iter()
        .position(|e| e.starts_with("revoke:"))
        .unwrap();
    assert!(events[..revoke_pos].contains(&"login:approle".to_string()));
}

#[test]
fn userpass_login_revoke() {
    let env = TestEnv::new();
    let bao = FakeBao::start();
    let cfg = bao_session(&env, &bao, "userpass");
    let sh = session(
        &env,
        r#"
kubectl get pods | grep -q 'ctx=two' || echo BAO_K8S_FAILED
EXPECT_BAO_TOKEN=fake-userpass-bao-token bao-check | grep -q 'bao-check:ok' || echo BAO_SELF_FAILED
"#,
    );
    let out = env.run(
        &["run", "--config", &s(&cfg), "--shell", &sh, "bao"],
        &[],
        None,
    );
    let text = out_str(&out);
    assert_ok(&out);
    assert!(!text.contains("BAO_K8S_FAILED"), "{text}");
    assert!(!text.contains("BAO_SELF_FAILED"), "{text}");
    assert_eq!(bao.logins(), vec!["userpass"]);
    assert_eq!(bao.revokes(), vec!["fake-userpass-bao-token"]);
}

#[test]
fn static_token_not_revoked() {
    for mode in ["token", "rawtoken"] {
        let env = TestEnv::new();
        let bao = FakeBao::start();
        let cfg = bao_session(&env, &bao, mode);
        let sh = session(
            &env,
            r#"
kubectl get pods | grep -q 'ctx=two' || echo BAO_K8S_FAILED
EXPECT_BAO_TOKEN=fake-static-bao-token bao-check | grep -q 'bao-check:ok' || echo BAO_SELF_FAILED
"#,
        );
        let out = env.run(
            &["run", "--config", &s(&cfg), "--shell", &sh, "bao"],
            &[],
            None,
        );
        let text = out_str(&out);
        assert_ok(&out);
        assert!(!text.contains("BAO_K8S_FAILED"), "{text}");
        assert!(!text.contains("BAO_SELF_FAILED"), "{text}");
        assert!(
            bao.revokes().is_empty(),
            "static token revoked: {:?}",
            bao.revokes()
        );
        assert!(
            bao.logins().is_empty(),
            "static token logged in: {:?}",
            bao.logins()
        );
    }
}

#[test]
fn mixed_backends() {
    let env = TestEnv::new();
    let bao = FakeBao::start();
    env.write("bao.mode", "approle");
    env.bw_item("fake-k8s-item", "context: one\ncurrent: two\n");
    env.write("bwdata/data.json", "{}");
    env.touch("bwdata/.has-account");
    let cfg = env.config(
        "config.toml",
        &format!(
            r#"
{}{}
{}
[slots.rclone]
source = "openbao"
path = "k8s/data/rclone"
field = "config"

[apps.k8s]
slots = ["k8s"]
wrappers = {{ kubectl = "{}" }}
bindings = [{{ cmd = "kubectl", var = "KUBECONFIG", slot = "k8s", mode = "fd" }}]

[apps.rclone]
slots = ["rclone"]
wrappers = {{ rclone = "{}" }}
bindings = [{{ cmd = "rclone", var = "RCLONE_CONFIG", slot = "rclone", mode = "fd" }}]
"#,
            bw_backend(&env, false),
            k8s_slot(&env, "fake-k8s-item"),
            bao_backend(&env, &bao.addr),
            s(&env.realbin.join("kubectl")),
            s(&env.realbin.join("rclone")),
        ),
    );
    let sh = session(&env, "kubectl get pods\nrclone noop\n");
    let out = run_session(&env, &cfg, &["k8s", "rclone"], &sh);
    let text = out_str(&out);
    assert_ok(&out);
    assert!(text.contains("ran:get"), "{text}");
    assert_eq!(bao.logins(), vec!["approle"]);
    assert_eq!(bao.gets(), vec!["k8s/data/rclone"]);
    assert_eq!(bao.revokes(), vec!["fake-minted-bao-token"]);
    assert!(env.read("fetch.log").contains("fake-k8s-item"));
}

#[test]
fn approle_failure_manual_prompt() {
    let env = TestEnv::new();
    let bao = FakeBao::start();
    bao.fail_approle(true);
    let cfg = bao_session(&env, &bao, "approle");
    let sh = session(
        &env,
        r#"
kubectl get pods | grep -q 'ctx=two' || echo BAO_K8S_FAILED
EXPECT_BAO_TOKEN=fake-fallback-token bao-check | grep -q 'bao-check:ok' || echo BAO_SELF_FAILED
"#,
    );
    let out = env.run(
        &["run", "--config", &s(&cfg), "--shell", &sh, "bao"],
        &[],
        Some("fake-fallback-token\n"),
    );
    let text = out_str(&out);
    assert_ok(&out);
    assert!(!text.contains("BAO_K8S_FAILED"), "{text}");
    assert!(!text.contains("BAO_SELF_FAILED"), "{text}");
    assert!(
        bao.revokes().is_empty(),
        "fallback token revoked: {:?}",
        bao.revokes()
    );
}

#[test]
fn kv2_writeback_cas_siblings_order() {
    let env = TestEnv::new();
    let bao = FakeBao::start();
    env.write("bao.mode", "approle");
    let cfg = env.config(
        "config.toml",
        &format!(
            r#"
{}
[slots.rclone]
source = "openbao"
path = "k8s/data/rclone"
field = "config"
writeback = true

[apps.rclone]
slots = ["rclone"]
wrappers = {{ rclone = "{}" }}
bindings = [{{ cmd = "rclone", var = "RCLONE_CONFIG", slot = "rclone", mode = "fd" }}]
"#,
            bao_backend(&env, &bao.addr),
            s(&env.realbin.join("rclone")),
        ),
    );
    let sh = session(
        &env,
        r#"
rclone mutate
[ -z "${BW_SESSION:-}" ] || echo BW_SESSION_LEAK
[ -z "${BAO_SESSION_TOKEN:-}" ] || echo BAO_SESSION_TOKEN_LEAK
"#,
    );
    let out = run_session(&env, &cfg, &["rclone"], &sh);
    let text = out_str(&out);
    assert_ok(&out);
    assert!(!text.contains("BW_SESSION_LEAK"), "{text}");
    assert!(!text.contains("BAO_SESSION_TOKEN_LEAK"), "{text}");
    let writes = bao.writes();
    assert_eq!(writes.len(), 1, "writes={writes:?}");
    let w = &writes[0];
    assert_eq!(
        w.pointer("/options/cas").and_then(|v| v.as_u64()),
        Some(7),
        "{w}"
    );
    assert_eq!(
        w.pointer("/data/keep").and_then(|v| v.as_str()),
        Some("yes"),
        "{w}"
    );
    assert_eq!(
        w.pointer("/data/config").and_then(|v| v.as_str()),
        Some("[gd]\ntoken = refreshed"),
        "{w}"
    );
    let events = bao.events();
    let write_pos = events
        .iter()
        .position(|e| e == "write:k8s/data/rclone")
        .unwrap();
    let revoke_pos = events
        .iter()
        .position(|e| e.starts_with("revoke:"))
        .unwrap();
    assert!(write_pos < revoke_pos, "writeback after revoke: {events:?}");
    assert_eq!(bao.revokes(), vec!["fake-minted-bao-token"]);
}

#[test]
fn writeback_skips_unchanged() {
    let env = TestEnv::new();
    let bao = FakeBao::start();
    env.write("bao.mode", "approle");
    let cfg = env.config(
        "config.toml",
        &format!(
            r#"
{}
[slots.rclone]
source = "openbao"
path = "k8s/data/rclone"
field = "config"
writeback = true

[apps.rclone]
slots = ["rclone"]
wrappers = {{ rclone = "{}" }}
bindings = [{{ cmd = "rclone", var = "RCLONE_CONFIG", slot = "rclone", mode = "fd" }}]
"#,
            bao_backend(&env, &bao.addr),
            s(&env.realbin.join("rclone")),
        ),
    );
    let sh = session(&env, "rclone noop\n");
    let out = run_session(&env, &cfg, &["rclone"], &sh);
    assert_ok(&out);
    assert!(
        bao.writes().is_empty(),
        "unchanged memfd triggered write: {:?}",
        bao.writes()
    );
    assert_eq!(bao.revokes(), vec!["fake-minted-bao-token"]);
}

#[test]
fn writeback_refuses_empty() {
    let env = TestEnv::new();
    let bao = FakeBao::start();
    env.write("bao.mode", "approle");
    let cfg = env.config(
        "config.toml",
        &format!(
            r#"
{}
[slots.rclone]
source = "openbao"
path = "k8s/data/rclone"
field = "config"
writeback = true

[apps.rclone]
slots = ["rclone"]
wrappers = {{ rclone = "{}" }}
bindings = [{{ cmd = "rclone", var = "RCLONE_CONFIG", slot = "rclone", mode = "fd" }}]
"#,
            bao_backend(&env, &bao.addr),
            s(&env.realbin.join("rclone")),
        ),
    );
    let sh = session(&env, "rclone truncate\n");
    let out = run_session(&env, &cfg, &["rclone"], &sh);
    let text = out_str(&out);
    assert_ok(&out);
    assert!(
        bao.writes().is_empty(),
        "empty memfd wrote: {:?}",
        bao.writes()
    );
    assert!(text.contains("refusing to persist empty content"), "{text}");
}
