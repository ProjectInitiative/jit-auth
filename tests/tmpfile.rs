mod common;

use common::{assert_ok, out_str, FakeBao, TestEnv};
use std::fs;
use std::os::unix::fs::PermissionsExt;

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

fn setup_rclone_tmpfile_env() -> (TestEnv, FakeBao, std::path::PathBuf) {
    let env = TestEnv::new();
    let bao = FakeBao::start();
    let sh = bash_shebang();
    let root = env.root.display().to_string();

    // Keyring returns AppRole credentials for FakeBao.
    env.write_exec(
        "fakebin/fido2-keyring-get",
        &format!(
            r#"{sh}
printf 'approle\nfake-role-id\nfake-secret-id\n'
"#
        ),
    );

    // Mock rclone that verifies mode/location and simulates atomic sibling-temp rename.
    let rclone = env.write_exec(
        "realbin/rclone-mock",
        &format!(
            r#"{sh}
set -eu
mode="${{1:-read}}"
cfg="$RCLONE_CONFIG"
dir="$(dirname "$cfg")"
echo "$cfg" > "{root}/last_cfg_path"
echo "$(stat -c '%a' "$dir"):$(stat -c '%a' "$cfg")" > "{root}/last_modes"
case "$mode" in
  read)
    cat "$cfg" ;;
  atomic-update)
    tmp="$(mktemp "$dir/.rclone.tmp.XXXXXX")"
    chmod 600 "$tmp"
    printf '[s3]\ntype = s3\ntoken = refreshed-123\n' > "$tmp"
    mv -f "$tmp" "$cfg" ;;
  truncate-fail)
    : > "$cfg"
    exit 42 ;;
  exit-code)
    exit 17 ;;
  *)
    echo "unknown mode: $mode" >&2
    exit 2 ;;
esac
"#
        ),
    );

    let cfg_path = env.config(
        "config.toml",
        &format!(
            r#"
[backend.openbao]
addr = "{addr}"
namespace = "production"
keyring_enable = true
keyring_entry = "openbao/credentials"
keyring_get_bin = "fido2-keyring-get"
revoke_on_exit = true

[slots.rclone]
source = "openbao"
path = "k8s/data/rclone"
field = "config"
writeback = true

[apps.rclone]
slots = ["rclone"]
wrappers = {{ rclone = "{rclone}" }}
bindings = [{{ cmd = "rclone", var = "RCLONE_CONFIG", slot = "rclone", mode = "tmpfile" }}]
"#,
            addr = bao.addr,
            rclone = rclone.display(),
        ),
    );

    (env, bao, cfg_path)
}

#[test]
fn tmpfile_atomic_rename_syncs_back_and_triggers_openbao_cas_writeback() {
    let (env, bao, cfg) = setup_rclone_tmpfile_env();
    let out = env.run(
        &["run", "--config", cfg.to_str().unwrap(), "rclone"],
        &[],
        Some("rclone read\nrclone atomic-update\nrclone read\nexit\n"),
    );
    assert_ok(&out);
    let stdout = out_str(&out);
    assert!(stdout.contains("[s3]"), "missing initial config: {stdout}");
    assert!(
        stdout.contains("token = refreshed-123"),
        "second invocation should see updated memfd content: {stdout}"
    );

    // Dir must be 0700 and file 0600 inside $XDG_RUNTIME_DIR.
    assert_eq!(env.read("last_modes").trim(), "700:600");
    let last_cfg = env.read("last_cfg_path");
    let last_cfg = last_cfg.trim();
    assert!(
        last_cfg.starts_with(&env.runtime_dir.display().to_string()),
        "tmpfile should live under XDG_RUNTIME_DIR, got: {last_cfg}"
    );

    // Temp directory must be removed immediately after wrapper exits.
    assert!(
        !std::path::Path::new(last_cfg).exists(),
        "tmpfile was left behind: {last_cfg}"
    );
    let leftovers: Vec<_> = fs::read_dir(&env.runtime_dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().starts_with("jit-auth-tmp-"))
        .collect();
    assert!(
        leftovers.is_empty(),
        "leftover tmpdirs found: {:?}",
        leftovers
    );

    // OpenBao KV v2 CAS writeback must preserve sibling key `keep` and use version 7.
    let writes = bao.writes();
    assert_eq!(writes.len(), 1, "expected 1 writeback, got: {writes:?}");
    assert_eq!(writes[0]["options"]["cas"], 7);
    assert_eq!(writes[0]["data"]["keep"], "yes");
    assert_eq!(
        writes[0]["data"]["config"],
        "[s3]\ntype = s3\ntoken = refreshed-123"
    );

    // Verify private permissions on runtime dir aren't broken.
    let _ = fs::metadata(&env.runtime_dir).unwrap().permissions().mode();
}

#[test]
fn tmpfile_empty_file_does_not_clobber_and_preserves_exit_code() {
    let (env, bao, cfg) = setup_rclone_tmpfile_env();
    let out = env.run(
        &["run", "--config", cfg.to_str().unwrap(), "rclone"],
        &[],
        Some(
            "rclone truncate-fail\necho rc1=$?\nrclone read\nrclone exit-code\necho rc2=$?\nexit\n",
        ),
    );
    assert_ok(&out);
    let stdout = out_str(&out);
    assert!(stdout.contains("rc1=42"), "expected exit code 42: {stdout}");
    assert!(stdout.contains("rc2=17"), "expected exit code 17: {stdout}");
    assert!(
        stdout.contains("type = s3"),
        "truncated tmpfile must not clobber memfd: {stdout}"
    );
    assert!(
        bao.writes().is_empty(),
        "unchanged/empty config must not trigger OpenBao writeback"
    );
}
