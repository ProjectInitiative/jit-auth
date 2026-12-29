mod common;

use common::{assert_ok, out_str, FakeBao, TestEnv};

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

fn install_local_mocks(env: &TestEnv) {
    let sh = bash_shebang();
    let root = env.root.display().to_string();

    // Custom keyring helper returning distinct entries per name.
    env.write_exec(
        "fakebin/local-keyring-get",
        &format!(
            r#"{sh}
entry="${{1:-}}"
echo "$entry" >> "{root}/keyring.calls"
case "$entry" in
  k8s/kubeconfig)
    printf 'context: one\ncurrent: two\nnamespace: default\n' ;;
  passage/api-token)
    printf 'tok-from-passage\n' ;;
  keepass/db-pass)
    printf 'kp-master-pass-123\n' ;;
  sops/age-key)
    printf 'AGE-SECRET-KEY-MOCK-999\n' ;;
  *)
    echo "missing keyring entry: $entry" >&2
    exit 1 ;;
esac
"#
        ),
    );

    // KeePassXC-style mock: expects DB password on stdin, emits secret on stdout.
    env.write_exec(
        "fakebin/mock-keepassxc",
        &format!(
            r#"{sh}
set -eu
pw="$(cat)"
if [ "$pw" != "kp-master-pass-123" ]; then
  echo "bad stdin password: '$pw'" >&2
  exit 1
fi
echo "stdin-ok:$*" > "{root}/keepass.log"
printf 'context: one\ncurrent: two\nnamespace: default\n'
"#
        ),
    );

    // SOPS-style mock: expects SOPS_AGE_KEY in env, emits secret on stdout.
    env.write_exec(
        "fakebin/mock-sops",
        &format!(
            r#"{sh}
set -eu
if [ "${{SOPS_AGE_KEY:-}}" != "AGE-SECRET-KEY-MOCK-999" ]; then
  echo "missing or wrong SOPS_AGE_KEY" >&2
  exit 1
fi
echo "sops-ok:$*" > "{root}/sops.log"
printf 'context: one\ncurrent: two\nnamespace: default\n'
"#
        ),
    );

    // Fail-loud infisical/bw markers (FakeBao checks openbao HTTP traffic).
    env.write_exec(
        "fakebin/bw-trap",
        &format!(
            r#"{sh}
echo "bw called: $*" >> "{root}/bw.trap"
exit 99
"#
        ),
    );
}

#[test]
fn keyring_and_passage_slots_run_offline_in_memfd_without_leaks() {
    let env = TestEnv::new();
    let bao = FakeBao::start();
    install_local_mocks(&env);

    let cfg = env.config(
        "config.toml",
        &format!(
            r#"
[backend.bitwarden]
bw_bin = "{fakebin}/bw-trap"

[backend.openbao]
addr = "{bao_addr}"

[backend.infisical]
addr = "{bao_addr}"
workspace_id = "ws-unused"
environment = "dev"

[backend.keyring]
get_bin = "{fakebin}/local-keyring-get"

[slots.k8s_kr]
source = "keyring"
item = "k8s/kubeconfig"

[slots.api_passage]
source = "passage"
item = "passage/api-token"

[apps.k8s]
slots = ["k8s_kr", "api_passage"]
wrappers = {{ kubectl = "{realbin}/kubectl", api-check = "{realbin}/api-check" }}
bindings = [
  {{ cmd = "kubectl", var = "KUBECONFIG", slot = "k8s_kr", mode = "fd" }},
  {{ cmd = "api-check", var = "API_TOKEN", slot = "api_passage", mode = "value" }},
]
"#,
            fakebin = env.fakebin.display(),
            realbin = env.realbin.display(),
            bao_addr = bao.addr,
        ),
    );

    let sh = bash_shebang();
    env.write_exec(
        "realbin/api-check",
        &format!(
            r#"{sh}
set -eu
echo "API_TOKEN=${{API_TOKEN:-UNSET}}"
"#
        ),
    );

    let session = env.write_session(
        "sess.sh",
        r#"set -eu
echo "ENV_KUBECONFIG=${KUBECONFIG:-UNSET}"
echo "ENV_API_TOKEN=${API_TOKEN:-UNSET}"
echo "ENV_BW_SESSION=${BW_SESSION:-UNSET}"
echo "ENV_BAO_TOKEN=${BAO_TOKEN:-UNSET}"
echo "ENV_INFISICAL_TOKEN=${INFISICAL_TOKEN:-UNSET}"
kubectl get
api-check
"#,
    );

    let ls_out = env.run(&["ls", "--config", cfg.to_str().unwrap()], &[], None);
    assert_ok(&ls_out);
    let ls_stdout = String::from_utf8_lossy(&ls_out.stdout);
    assert!(ls_stdout.contains("keyring:k8s/kubeconfig"), "{ls_stdout}");
    assert!(
        ls_stdout.contains("keyring:passage/api-token"),
        "{ls_stdout}"
    );

    let out = env.run(
        &[
            "run",
            "k8s",
            "--config",
            cfg.to_str().unwrap(),
            "--shell",
            session.to_str().unwrap(),
        ],
        &[
            ("BW_SESSION", "leak-bw"),
            ("BAO_TOKEN", "leak-bao"),
            ("INFISICAL_TOKEN", "leak-inf"),
        ],
        None,
    );
    assert_ok(&out);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("ENV_KUBECONFIG=UNSET\n"), "{stdout}");
    assert!(stdout.contains("ENV_API_TOKEN=UNSET\n"), "{stdout}");
    assert!(stdout.contains("ENV_BW_SESSION=UNSET\n"), "{stdout}");
    assert!(stdout.contains("ENV_BAO_TOKEN=UNSET\n"), "{stdout}");
    assert!(stdout.contains("ENV_INFISICAL_TOKEN=UNSET\n"), "{stdout}");
    assert!(stdout.contains("ran:get ctx=two\n"), "{stdout}");
    assert!(stdout.contains("API_TOKEN=tok-from-passage\n"), "{stdout}");

    // Zero remote/bw calls.
    assert!(!env.exists("bw.trap"), "bw must not be called");
    assert!(!env.exists("fetch.log"), "bw fetch must not be called");
    assert!(bao.logins().is_empty(), "openbao must not be called");
    assert!(bao.gets().is_empty(), "openbao/infisical must not be hit");
}

#[test]
fn command_slot_stdin_keyring_keepass_style_mock() {
    let env = TestEnv::new();
    install_local_mocks(&env);

    let cfg = env.config(
        "config.toml",
        &format!(
            r#"
[backend.keyring]
get_bin = "{fakebin}/local-keyring-get"

[slots.kp_k8s]
source = "command"
command = ["{fakebin}/mock-keepassxc", "show", "-a", "Notes", "db.kdbx"]
stdin_keyring_entry = "keepass/db-pass"

[apps.kp]
slots = ["kp_k8s"]
wrappers = {{ kubectl = "{realbin}/kubectl" }}
bindings = [{{ cmd = "kubectl", var = "KUBECONFIG", slot = "kp_k8s", mode = "fd" }}]
"#,
            fakebin = env.fakebin.display(),
            realbin = env.realbin.display(),
        ),
    );

    let ls_out = env.run(&["ls", "--config", cfg.to_str().unwrap()], &[], None);
    assert_ok(&ls_out);
    let ls_stdout = String::from_utf8_lossy(&ls_out.stdout);
    assert!(
        ls_stdout.contains(&format!("command:{}/mock-keepassxc", env.fakebin.display())),
        "{ls_stdout}"
    );

    let session = env.write_session(
        "sess.sh",
        r#"set -eu
echo "ENV_KUBECONFIG=${KUBECONFIG:-UNSET}"
kubectl get
"#,
    );

    let out = env.run(
        &[
            "run",
            "kp",
            "--config",
            cfg.to_str().unwrap(),
            "--shell",
            session.to_str().unwrap(),
        ],
        &[],
        None,
    );
    assert_ok(&out);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("ENV_KUBECONFIG=UNSET\n"), "{stdout}");
    assert!(stdout.contains("ran:get ctx=two\n"), "{stdout}");
    assert!(!stdout.contains("kp-master-pass-123"), "{stdout}");
    assert_eq!(
        env.read("keepass.log").trim(),
        "stdin-ok:show -a Notes db.kdbx"
    );
}

#[test]
fn command_slot_env_keyring_sops_style_mock_scoped_to_child_only() {
    let env = TestEnv::new();
    install_local_mocks(&env);

    let cfg = env.config(
        "config.toml",
        &format!(
            r#"
[backend.keyring]
get_bin = "{fakebin}/local-keyring-get"

[slots.sops_k8s]
source = "command"
command = ["{fakebin}/mock-sops", "-d", "kubeconfig.enc.yaml"]
env_keyring = {{ SOPS_AGE_KEY = "sops/age-key" }}

[apps.sops]
slots = ["sops_k8s"]
wrappers = {{ kubectl = "{realbin}/kubectl" }}
bindings = [{{ cmd = "kubectl", var = "KUBECONFIG", slot = "sops_k8s", mode = "fd" }}]
"#,
            fakebin = env.fakebin.display(),
            realbin = env.realbin.display(),
        ),
    );

    let session = env.write_session(
        "sess.sh",
        r#"set -eu
echo "SESSION_SOPS_AGE_KEY=${SOPS_AGE_KEY:-UNSET}"
kubectl get
"#,
    );

    let out = env.run(
        &[
            "run",
            "sops",
            "--config",
            cfg.to_str().unwrap(),
            "--shell",
            session.to_str().unwrap(),
        ],
        &[],
        None,
    );
    assert_ok(&out);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("SESSION_SOPS_AGE_KEY=UNSET\n"),
        "SOPS_AGE_KEY must NOT leak to session shell:\n{stdout}"
    );
    assert!(stdout.contains("ran:get ctx=two\n"), "{stdout}");
    assert_eq!(
        env.read("sops.log").trim(),
        "sops-ok:-d kubeconfig.enc.yaml"
    );
}

#[test]
fn adhoc_get_and_exec_keyring_passage_aliases() {
    let env = TestEnv::new();
    install_local_mocks(&env);

    let cfg = env.config(
        "config.toml",
        &format!(
            r#"
[backend.keyring]
get_bin = "{fakebin}/local-keyring-get"
"#,
            fakebin = env.fakebin.display(),
        ),
    );

    let get_out = env.run(
        &[
            "get",
            "keyring:passage/api-token",
            "--config",
            cfg.to_str().unwrap(),
        ],
        &[],
        None,
    );
    assert_ok(&get_out);
    assert_eq!(String::from_utf8_lossy(&get_out.stdout), "tok-from-passage");

    let get_f2 = env.run(
        &[
            "get",
            "fido2-keyring:passage/api-token",
            "--config",
            cfg.to_str().unwrap(),
        ],
        &[],
        None,
    );
    assert_ok(&get_f2);
    assert_eq!(String::from_utf8_lossy(&get_f2.stdout), "tok-from-passage");

    let reader = env.write_exec(
        "read-fd.sh",
        &format!(
            r#"{}
set -eu
echo "PATH=$SECRET"
[ -r "$SECRET" ]
cat "$SECRET"
"#,
            bash_shebang()
        ),
    );

    let exec_out = env.run(
        &[
            "exec",
            "--fd",
            "SECRET=passage:passage/api-token",
            "--config",
            cfg.to_str().unwrap(),
            "--",
            reader.to_str().unwrap(),
        ],
        &[],
        None,
    );
    assert_ok(&exec_out);
    let stdout = String::from_utf8_lossy(&exec_out.stdout);
    assert!(stdout.contains("PATH=/proc/self/fd/"), "{stdout}");
    assert!(stdout.contains("tok-from-passage"), "{stdout}");
}

#[test]
fn lease_start_and_exec_with_keyring_and_command_slots() {
    let env = TestEnv::new();
    install_local_mocks(&env);

    let cfg = env.config(
        "config.toml",
        &format!(
            r#"
[backend.keyring]
get_bin = "{fakebin}/local-keyring-get"

[slots.k8s_kr]
source = "keyring"
item = "k8s/kubeconfig"

[slots.sops_cmd]
source = "command"
command = ["{fakebin}/mock-sops", "-d", "k8s.enc"]
env_keyring = {{ SOPS_AGE_KEY = "sops/age-key" }}

[apps.local]
slots = ["k8s_kr", "sops_cmd"]
wrappers = {{ kubectl = "{realbin}/kubectl", sops-kubectl = "{realbin}/kubectl" }}
bindings = [
  {{ cmd = "kubectl", var = "KUBECONFIG", slot = "k8s_kr", mode = "fd" }},
  {{ cmd = "sops-kubectl", var = "KUBECONFIG", slot = "sops_cmd", mode = "fd" }},
]
"#,
            fakebin = env.fakebin.display(),
            realbin = env.realbin.display(),
        ),
    );

    let start = env.run(
        &[
            "lease",
            "start",
            "local-dev",
            "local",
            "--ttl",
            "10m",
            "--config",
            cfg.to_str().unwrap(),
        ],
        &[],
        None,
    );
    assert_ok(&start);

    let exec_kr = env.run(
        &["lease", "exec", "local-dev", "--", "kubectl", "get"],
        &[],
        None,
    );
    let exec_cmd = env.run(
        &["lease", "exec", "local-dev", "--", "sops-kubectl", "get"],
        &[],
        None,
    );
    let revoke = env.run(&["lease", "revoke", "local-dev"], &[], None);

    assert_ok(&revoke);
    assert_ok(&exec_kr);
    assert_ok(&exec_cmd);
    assert!(
        String::from_utf8_lossy(&exec_kr.stdout).contains("ran:get ctx=two"),
        "{}",
        out_str(&exec_kr)
    );
    assert!(
        String::from_utf8_lossy(&exec_cmd.stdout).contains("ran:get ctx=two"),
        "{}",
        out_str(&exec_cmd)
    );
    assert_eq!(env.read("sops.log").trim(), "sops-ok:-d k8s.enc");
}

#[test]
fn validation_rejects_bad_keyring_and_command_configs() {
    let env = TestEnv::new();
    let session = env.write_session("nop.sh", "true");

    let cases = [
        (
            "empty_cmd.toml",
            r#"
[slots.bad]
source = "command"
command = []
[apps.a]
slots = ["bad"]
"#,
            "empty command",
        ),
        (
            "keyring_wb.toml",
            r#"
[slots.bad]
source = "keyring"
item = "foo/bar"
writeback = true
[apps.a]
slots = ["bad"]
"#,
            "does not support writeback",
        ),
        (
            "command_wb.toml",
            r#"
[slots.bad]
source = "command"
command = ["echo", "hi"]
writeback = true
[apps.a]
slots = ["bad"]
"#,
            "does not support writeback",
        ),
        (
            "bad_env_var.toml",
            r#"
[slots.bad]
source = "command"
command = ["echo", "hi"]
env_keyring = { "1BAD-VAR" = "foo/bar" }
[apps.a]
slots = ["bad"]
"#,
            "invalid env_keyring var name",
        ),
    ];

    for (name, body, expected) in cases {
        let cfg = env.config(name, body);
        let out = env.run(
            &[
                "run",
                "a",
                "--config",
                cfg.to_str().unwrap(),
                "--shell",
                session.to_str().unwrap(),
            ],
            &[],
            None,
        );
        assert!(
            !out.status.success(),
            "expected failure for {name}, got:\n{}",
            out_str(&out)
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains(expected),
            "expected stderr for {name} to contain {expected:?}, got:\n{}",
            out_str(&out)
        );
    }
}
