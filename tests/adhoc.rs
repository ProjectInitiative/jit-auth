mod common;

use common::{assert_ok, out_str, FakeBao, TestEnv};

fn bao_config(env: &TestEnv, bao: &FakeBao) -> std::path::PathBuf {
    env.config(
        "config.toml",
        &format!(
            r#"
[backend.bitwarden]
appdata_dir = "{bwdata}"
bw_bin = "{fakebin}/bw"
keyring_enable = true
keyring_get_bin = "{fakebin}/fido2-keyring-get"

[backend.openbao]
addr = "{addr}"
keyring_enable = true
keyring_get_bin = "{fakebin}/fido2-keyring-get"
revoke_on_exit = true
"#,
            bwdata = env.bwdata_dir.display(),
            fakebin = env.fakebin.display(),
            addr = bao.addr,
        ),
    )
}

#[test]
fn get_openbao_field_outputs_secret_revokes_and_skips_bw() {
    let env = TestEnv::new();
    let bao = FakeBao::start();
    let cfg = bao_config(&env, &bao);

    let out = env.run(
        &[
            "get",
            "bao:k8s/data/kubeconfig#kubeconfig",
            "--config",
            cfg.to_str().unwrap(),
        ],
        &[],
        None,
    );
    assert_ok(&out);
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        "context: one\ncurrent: two\nnamespace: default\n"
    );
    assert_eq!(bao.logins(), vec!["approle"]);
    assert_eq!(bao.gets(), vec!["k8s/data/kubeconfig"]);
    assert_eq!(bao.revokes(), vec!["fake-minted-bao-token"]);
    assert!(!env.exists("fetch.log"), "bw should not be called");
    assert!(!env.exists("pwenv.log"), "bw auth should not be called");
}

#[test]
fn get_bao_self_outputs_minted_token_and_revokes() {
    let env = TestEnv::new();
    let bao = FakeBao::start();
    let cfg = bao_config(&env, &bao);

    let out = env.run(
        &["get", "bao-self", "--config", cfg.to_str().unwrap()],
        &[],
        None,
    );
    assert_ok(&out);
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        "fake-minted-bao-token"
    );
    assert_eq!(bao.logins(), vec!["approle"]);
    assert!(bao.gets().is_empty());
    assert_eq!(bao.revokes(), vec!["fake-minted-bao-token"]);
    assert!(!env.exists("fetch.log"), "bw should not be called");
}

#[test]
fn get_bitwarden_item_outputs_notes() {
    let env = TestEnv::new();
    let bao = FakeBao::start();
    let cfg = bao_config(&env, &bao);
    env.bw_item("fake-k8s-item", "apiVersion: v1\nkind: Config\n");

    let out = env.run(
        &["get", "bw:fake-k8s-item", "--config", cfg.to_str().unwrap()],
        &[],
        None,
    );
    assert_ok(&out);
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        "apiVersion: v1\nkind: Config\n"
    );
    assert!(bao.logins().is_empty(), "OpenBao should not be called");
    assert!(bao.revokes().is_empty());
    assert!(env.read("fetch.log").contains("fake-k8s-item"));
}

#[test]
fn exec_injects_env_and_memfd_scrubs_forbidden_propagates_exit_and_revokes() {
    let env = TestEnv::new();
    let bao = FakeBao::start();
    let cfg = bao_config(&env, &bao);

    let script = env.write_session(
        "check.sh",
        r#"set -eu
echo "BAO_TOKEN=${BAO_TOKEN:-}"
echo "BW_SESSION=${BW_SESSION:-UNSET}"
echo "BAO_SESSION_TOKEN=${BAO_SESSION_TOKEN:-UNSET}"
echo "INFISICAL_TOKEN=${INFISICAL_TOKEN:-UNSET}"
echo "BW_PASSWORD=${BW_PASSWORD:-UNSET}"
echo "BW_CLIENTID=${BW_CLIENTID:-UNSET}"
echo "BW_CLIENTSECRET=${BW_CLIENTSECRET:-UNSET}"
echo "KUBECONFIG_PATH=${KUBECONFIG:-}"
[ -r "$KUBECONFIG" ]
cat "$KUBECONFIG"
exit "${TEST_EXIT_CODE:-0}"
"#,
    );

    let out = env.run(
        &[
            "exec",
            "--env",
            "BAO_TOKEN=bao-self",
            "--fd",
            "KUBECONFIG=bao:k8s/data/kubeconfig#kubeconfig",
            "--config",
            cfg.to_str().unwrap(),
            "--",
            script.to_str().unwrap(),
        ],
        &[
            ("BW_SESSION", "leak-bw-session"),
            ("BAO_SESSION_TOKEN", "leak-bao-session"),
            ("INFISICAL_TOKEN", "leak-inf-token"),
            ("BW_PASSWORD", "leak-bw-pw"),
            ("BW_CLIENTID", "leak-bw-cid"),
            ("BW_CLIENTSECRET", "leak-bw-csec"),
            ("BAO_TOKEN", "leak-ambient-bao-token"),
            ("TEST_EXIT_CODE", "42"),
        ],
        None,
    );

    assert_eq!(
        out.status.code(),
        Some(42),
        "expected exit code 42, got:\n{}",
        out_str(&out)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("BAO_TOKEN=fake-minted-bao-token\n"),
        "{stdout}"
    );
    assert!(stdout.contains("BW_SESSION=UNSET\n"), "{stdout}");
    assert!(stdout.contains("BAO_SESSION_TOKEN=UNSET\n"), "{stdout}");
    assert!(stdout.contains("INFISICAL_TOKEN=UNSET\n"), "{stdout}");
    assert!(stdout.contains("BW_PASSWORD=UNSET\n"), "{stdout}");
    assert!(stdout.contains("BW_CLIENTID=UNSET\n"), "{stdout}");
    assert!(stdout.contains("BW_CLIENTSECRET=UNSET\n"), "{stdout}");
    assert!(
        stdout.contains("KUBECONFIG_PATH=/proc/self/fd/"),
        "{stdout}"
    );
    assert!(
        stdout.contains("context: one\ncurrent: two\nnamespace: default\n"),
        "{stdout}"
    );
    assert_eq!(
        bao.logins(),
        vec!["approle"],
        "OpenBao should authenticate at most once across --env and --fd"
    );
    assert_eq!(bao.gets(), vec!["k8s/data/kubeconfig"]);
    assert_eq!(bao.revokes(), vec!["fake-minted-bao-token"]);
    assert!(!env.exists("fetch.log"), "bw should not be called");
}

#[test]
fn exec_rejects_missing_bindings_and_bad_var_names_without_auth() {
    let env = TestEnv::new();
    let bao = FakeBao::start();
    let cfg = bao_config(&env, &bao);

    let missing = env.run(
        &["exec", "--config", cfg.to_str().unwrap(), "--", "true"],
        &[],
        None,
    );
    assert!(!missing.status.success(), "{}", out_str(&missing));
    assert!(
        String::from_utf8_lossy(&missing.stderr).contains("at least one --env or --fd"),
        "{}",
        out_str(&missing)
    );

    let bad_var = env.run(
        &[
            "exec",
            "--env",
            "1BAD=bao-self",
            "--config",
            cfg.to_str().unwrap(),
            "--",
            "true",
        ],
        &[],
        None,
    );
    assert!(!bad_var.status.success(), "{}", out_str(&bad_var));
    assert!(
        String::from_utf8_lossy(&bad_var.stderr).contains("invalid env var name"),
        "{}",
        out_str(&bad_var)
    );

    let bad_spec = env.run(
        &[
            "exec",
            "--env",
            "OK_VAR=bao-self",
            "--fd",
            "CFG=bad:spec",
            "--config",
            cfg.to_str().unwrap(),
            "--",
            "true",
        ],
        &[],
        None,
    );
    assert!(!bad_spec.status.success(), "{}", out_str(&bad_spec));
    assert!(
        String::from_utf8_lossy(&bad_spec.stderr).contains("valid formats:"),
        "{}",
        out_str(&bad_spec)
    );

    assert!(
        bao.logins().is_empty(),
        "validation failures must happen before authenticating any backend"
    );
}
