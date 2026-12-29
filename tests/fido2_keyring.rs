//! Integration tests for `fido2-keyring` mirroring
//! `~/dotfiles/packages/fido2-keyring/test.sh` using fake `age`,
//! `age-plugin-fido2-hmac`, and `fido2-token` scripts.

use std::fs;
use std::io::Write;
use std::os::unix::fs::symlink;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};

static COUNTER: AtomicUsize = AtomicUsize::new(0);

const KEY1: &str = "age1testkey0000000000000000000000000000000000000000000000000000000001";
const KEY2: &str = "age1testkey0000000000000000000000000000000000000000000000000000000002";
const KEY3: &str = "age1testkey0000000000000000000000000000000000000000000000000000000003";
const KEY_IMPORT: &str = "age1importk0000000000000000000000000000000000000000000000000000000099";

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_fido2-keyring")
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

struct Env {
    root: PathBuf,
    passage_dir: PathBuf,
    store_dir: PathBuf,
    identities_file: PathBuf,
    fakebin: PathBuf,
    token_log: PathBuf,
}

impl Env {
    fn new() -> Self {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let pid = std::process::id();
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!("fido2-keyring-test-{pid}-{n}-{nanos}"));
        let passage_dir = root.join("passage");
        let store_dir = passage_dir.join("store");
        let identities_file = passage_dir.join("identities");
        let fakebin = root.join("fakebin");
        let token_log = root.join("token.log");
        fs::create_dir_all(&fakebin).unwrap();

        let env = Self {
            root,
            passage_dir,
            store_dir,
            identities_file,
            fakebin,
            token_log,
        };
        env.install_fakes();
        env
    }

    fn write_exec(&self, path: &Path, body: &str) {
        let shebang = bash_shebang();
        fs::write(path, format!("{shebang}\n{body}\n")).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    }

    fn install_fakes(&self) {
        let root = self.root.display();
        fs::write(self.root.join("ctr"), "0\n").unwrap();

        self.write_exec(
            &self.fakebin.join("fido2-token"),
            r#"cat <<LIST
/dev/hidraw1: vendor=0x1050, product=0x0407 (Yubico YubiKey OTP+FIDO+CCID)
pcsc://slot0: vendor=0x0000, product=0x0000 (PC/SC Yubico YubiKey OTP+FIDO+CCID 00 00)
LIST"#,
        );

        self.write_exec(
            &self.fakebin.join("age-plugin-fido2-hmac"),
            &format!(
                r#"echo "PLUGIN_TOKEN=${{FIDO2_TOKEN:-unset}}" >> "{root}/token.log"
n=$(cat "{root}/ctr"); n=$((n + 1)); echo "$n" > "{root}/ctr"
printf '# created: test\n# public key: age1testkey%058d\nAGE-PLUGIN-FIDO2-HMAC-FAKE%d\n' "$n" "$n""#
            ),
        );

        self.write_exec(
            &self.fakebin.join("age"),
            &format!(
                r#"if [ "$1" = "-e" ]; then
  shift; recs=""; out=""
  while [ "$#" -gt 0 ]; do
    case "$1" in
      -r) recs="$recs $2"; shift 2 ;;
      -o) out="$2"; shift 2 ;;
      *) shift ;;
    esac
  done
  {{ printf 'RECIPS:%s\n' "$recs"; cat; }} > "$out"
elif [ "$1" = "-d" ]; then
  echo "AGE_TOKEN=${{FIDO2_TOKEN:-unset}}" >> "{root}/token.log"
  if [ "${{FAKE_AGE_FAIL_DECRYPT:-0}}" = "1" ]; then
    exit 1
  fi
  shift; file=""
  while [ "$#" -gt 0 ]; do
    case "$1" in
      -i) shift 2 ;;
      *) file="$1"; shift ;;
    esac
  done
  sed '1d' "$file"
else
  exit 1
fi"#
            ),
        );
    }

    fn cmd_with_bin(&self, program: &Path, args: &[&str]) -> Command {
        let mut c = Command::new(program);
        c.args(args)
            .env("PASSAGE_DIR", &self.passage_dir)
            .env("PASSAGE_STORE_DIR", &self.store_dir)
            .env("PASSAGE_IDENTITIES_FILE", &self.identities_file)
            .env("FIDO2_KEYRING_AGE_BIN", self.fakebin.join("age"))
            .env(
                "FIDO2_KEYRING_PLUGIN_BIN",
                self.fakebin.join("age-plugin-fido2-hmac"),
            )
            .env("FIDO2_KEYRING_TOKEN_BIN", self.fakebin.join("fido2-token"))
            .env_remove("FIDO2_TOKEN");
        c
    }

    fn run(&self, args: &[&str]) -> Output {
        self.cmd_with_bin(Path::new(bin()), args)
            .output()
            .expect("failed to execute fido2-keyring")
    }

    fn run_stdin(&self, args: &[&str], input: &[u8]) -> Output {
        let mut child = self
            .cmd_with_bin(Path::new(bin()), args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("failed to spawn fido2-keyring");
        child.stdin.take().unwrap().write_all(input).unwrap();
        child.wait_with_output().unwrap()
    }

    fn read_file(&self, path: &Path) -> String {
        fs::read_to_string(path).unwrap()
    }
}

impl Drop for Env {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

#[test]
fn full_lifecycle_matches_bash_smoke_test() {
    let env = Env::new();

    // 1. Add primary key (auto-picks /dev/hidraw1)
    let out = env.run(&["add", "primary"]);
    assert!(
        out.status.success(),
        "add primary failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(env
        .read_file(&env.token_log)
        .contains("PLUGIN_TOKEN=/dev/hidraw1"));

    // Verify exact permissions and format
    let id_mode = fs::metadata(&env.identities_file)
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    let rec_mode = fs::metadata(env.store_dir.join(".age-recipients"))
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    let store_mode = fs::metadata(&env.store_dir).unwrap().permissions().mode() & 0o777;
    assert_eq!(id_mode, 0o600);
    assert_eq!(rec_mode, 0o600);
    assert_eq!(store_mode, 0o700);

    let ids = env.read_file(&env.identities_file);
    assert!(ids.contains("# key-label: primary\n"));
    assert!(ids.contains(&format!("# public key: {KEY1}\n")));
    assert!(ids.contains("AGE-PLUGIN-FIDO2-HMAC-FAKE1\n"));
    assert!(ids.contains("# end-key-label: primary\n\n"));

    let recs = env.read_file(&env.store_dir.join(".age-recipients"));
    assert_eq!(recs, format!("# key-label: primary\n{KEY1}\n"));

    // 2. Store entry with piped stdin (no touch)
    let payload = b"user@example.invalid\nsupersecret\n";
    let out = env.run_stdin(&["set", "bitwarden/credentials"], payload);
    assert!(
        out.status.success(),
        "set failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let entry_path = env.store_dir.join("bitwarden/credentials.age");
    assert_eq!(
        fs::metadata(&entry_path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let cipher = env.read_file(&entry_path);
    assert!(cipher.starts_with(&format!("RECIPS: {KEY1}\n")));

    // 3. Get entry
    let out = env.run(&["get", "bitwarden/credentials"]);
    assert!(
        out.status.success(),
        "get failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(out.stdout, payload);
    assert!(env
        .read_file(&env.token_log)
        .contains("AGE_TOKEN=/dev/hidraw1"));

    // 4. Add second key (backup) -> re-encrypts existing entry to BOTH keys
    let out = env.run(&["add", "backup"]);
    assert!(
        out.status.success(),
        "add backup failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let ls_out = env.run(&["ls"]);
    assert!(ls_out.status.success());
    let ls_str = String::from_utf8(ls_out.stdout).unwrap();
    assert!(ls_str.contains("primary") && ls_str.contains(KEY1));
    assert!(ls_str.contains("backup") && ls_str.contains(KEY2));
    let cipher = env.read_file(&entry_path);
    assert!(cipher.starts_with(&format!("RECIPS: {KEY1} {KEY2}\n")));

    // 5. Add third key with --no-reencrypt, verify ciphertext unchanged, then reencrypt explicitly
    let out = env.run(&["add", "third", "--no-reencrypt"]);
    assert!(
        out.status.success(),
        "add --no-reencrypt failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let cipher = env.read_file(&entry_path);
    assert!(cipher.starts_with(&format!("RECIPS: {KEY1} {KEY2}\n")));
    assert!(!cipher.contains(KEY3));

    let out = env.run(&["reencrypt"]);
    assert!(
        out.status.success(),
        "reencrypt failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let cipher = env.read_file(&entry_path);
    assert!(cipher.starts_with(&format!("RECIPS: {KEY1} {KEY2} {KEY3}\n")));

    // 6. Remove primary and third -> entry re-encrypted to backup only; refuse removing last
    let out = env.run(&["rm", "primary"]);
    assert!(
        out.status.success(),
        "rm primary failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out = env.run(&["rm", "third"]);
    assert!(
        out.status.success(),
        "rm third failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let cipher = env.read_file(&entry_path);
    assert!(!cipher.contains(KEY1));
    assert!(!cipher.contains(KEY3));
    assert!(cipher.starts_with(&format!("RECIPS: {KEY2}\n")));

    let out = env.run(&["rm", "backup"]);
    assert!(
        !out.status.success(),
        "should refuse removing last key without --force"
    );

    // --force allows removing last key
    let out = env.run(&["rm", "backup", "--force"]);
    assert!(
        out.status.success(),
        "rm --force failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn import_and_duplicate_rejection() {
    let env = Env::new();
    let stub_path = env.root.join("imported.stub");
    let stub =
        format!("# created: import\n# public key: {KEY_IMPORT}\nAGE-PLUGIN-FIDO2-HMAC-IMPORTED\n");
    fs::write(&stub_path, &stub).unwrap();

    let out = env.run(&["add", "imported", "--import", stub_path.to_str().unwrap()]);
    assert!(
        out.status.success(),
        "add --import failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Duplicate label rejected
    let out = env.run(&["add", "imported", "--import", stub_path.to_str().unwrap()]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("already exists"));

    // Duplicate pubkey rejected under a different label
    let out = env.run(&["add", "other", "--import", stub_path.to_str().unwrap()]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("already enrolled"));
}

#[test]
fn rm_aborts_cleanly_on_reencrypt_failure() {
    let env = Env::new();
    assert!(env.run(&["add", "primary"]).status.success());
    assert!(env.run(&["add", "backup"]).status.success());
    assert!(env
        .run_stdin(&["set", "secret"], b"hello\n")
        .status
        .success());

    let out = env
        .cmd_with_bin(Path::new(bin()), &["rm", "primary"])
        .env("FAKE_AGE_FAIL_DECRYPT", "1")
        .output()
        .unwrap();
    assert!(!out.status.success());

    // Both keys and ciphertext must remain intact.
    let recs = env.read_file(&env.store_dir.join(".age-recipients"));
    assert!(recs.contains("# key-label: primary"));
    assert!(recs.contains("# key-label: backup"));
    let cipher = env.read_file(&env.store_dir.join("secret.age"));
    assert!(cipher.starts_with(&format!("RECIPS: {KEY1} {KEY2}\n")));
}

#[test]
fn argv0_symlink_aliases_work() {
    let env = Env::new();
    let get_link = env.root.join("fido2-keyring-get");
    let ls_link = env.root.join("fido2-keyring-ls");
    symlink(bin(), &get_link).unwrap();
    symlink(bin(), &ls_link).unwrap();

    assert!(env.run(&["add", "primary"]).status.success());
    assert!(env
        .run_stdin(&["set", "app/token"], b"tok123\n")
        .status
        .success());

    let ls_out = env.cmd_with_bin(&ls_link, &[]).output().unwrap();
    assert!(
        ls_out.status.success(),
        "fido2-keyring-ls failed: {}",
        String::from_utf8_lossy(&ls_out.stderr)
    );
    let ls_str = String::from_utf8(ls_out.stdout).unwrap();
    assert!(ls_str.contains("primary") && ls_str.contains(KEY1));

    let get_out = env
        .cmd_with_bin(&get_link, &["app/token"])
        .output()
        .unwrap();
    assert!(
        get_out.status.success(),
        "fido2-keyring-get failed: {}",
        String::from_utf8_lossy(&get_out.stderr)
    );
    assert_eq!(get_out.stdout, b"tok123\n");
}
