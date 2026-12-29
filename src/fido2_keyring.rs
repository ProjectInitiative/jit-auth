//! Multi-key local keyring using standard `passage` layout
//! (`~/.passage/identities`, `~/.passage/store/.age-recipients`, and `*.age` files).
//!
//! 100% format- and CLI-compatible with the bash `fido2-keyring` implementation.

use anyhow::{anyhow, bail, Context, Result};
use std::fs::{self, OpenOptions};
use std::io::{self, BufRead, Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use zeroize::Zeroizing;

static TMP_COUNTER: AtomicUsize = AtomicUsize::new(0);

/// Resolved filesystem layout and helper binary names.
#[derive(Debug, Clone)]
pub struct KeyringPaths {
    pub passage_dir: PathBuf,
    pub store_dir: PathBuf,
    pub identities_file: PathBuf,
    pub recipients_file: PathBuf,
    pub age_bin: String,
    pub plugin_bin: String,
    pub token_bin: String,
}

impl KeyringPaths {
    /// Resolve paths and binary overrides from the current process environment.
    pub fn from_env() -> Result<Self> {
        let passage_dir = match non_empty_env("PASSAGE_DIR") {
            Some(v) => PathBuf::from(v),
            None => {
                let home = non_empty_env("HOME")
                    .ok_or_else(|| anyhow!("HOME is not set and PASSAGE_DIR is unset"))?;
                PathBuf::from(home).join(".passage")
            }
        };
        let store_dir = non_empty_env("PASSAGE_STORE_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| passage_dir.join("store"));
        let identities_file = non_empty_env("PASSAGE_IDENTITIES_FILE")
            .map(PathBuf::from)
            .unwrap_or_else(|| passage_dir.join("identities"));
        let recipients_file = store_dir.join(".age-recipients");
        let age_bin = non_empty_env("FIDO2_KEYRING_AGE_BIN").unwrap_or_else(|| "age".to_string());
        let plugin_bin = non_empty_env("FIDO2_KEYRING_PLUGIN_BIN")
            .unwrap_or_else(|| "age-plugin-fido2-hmac".to_string());
        let token_bin =
            non_empty_env("FIDO2_KEYRING_TOKEN_BIN").unwrap_or_else(|| "fido2-token".to_string());

        Ok(Self {
            passage_dir,
            store_dir,
            identities_file,
            recipients_file,
            age_bin,
            plugin_bin,
            token_bin,
        })
    }
}

/// Interactive prompt mode for `set`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SetMode {
    Single,
    Lines,
    BwApikey,
    BaoApprole,
    InfisicalAuth,
}

fn non_empty_env(name: &str) -> Option<String> {
    let val = std::env::var_os(name)?;
    let s = val.to_string_lossy().into_owned();
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

/// Validate a key label against `^[A-Za-z0-9._-]+$`.
pub fn valid_label(label: &str) -> bool {
    !label.is_empty()
        && label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Validate an entry path: non-empty, not starting with `/`, and containing no `..`.
pub fn valid_entry(entry: &str) -> bool {
    !entry.is_empty() && !entry.starts_with('/') && !entry.contains("..")
}

/// Extract the first `# public key: <pubkey>` line value from a plugin stub.
pub fn parse_pubkey(stub: &str) -> Option<String> {
    for line in stub.lines() {
        if let Some(rest) = line.strip_prefix("# public key: ") {
            if !rest.is_empty() {
                return Some(rest.to_string());
            }
        }
    }
    None
}

/// Return true if the stub contains an `AGE-PLUGIN-*` identity line.
pub fn has_identity_line(stub: &str) -> bool {
    stub.lines().any(|line| line.starts_with("AGE-PLUGIN-"))
}

/// Parse `fido2-token -L` output and avoid libfido2 double-listing a single
/// YubiKey over both `/dev/hidraw*` and `pcsc://`: select the sole hidraw path
/// when `hid_count == 1 && pcsc_count >= 1`.
pub fn detect_token_from_list(list: &str) -> Option<String> {
    let mut hid_count = 0usize;
    let mut pcsc_count = 0usize;
    let mut hid_dev = None;

    for line in list.lines() {
        if line.starts_with("/dev/hidraw") {
            hid_count += 1;
            if hid_dev.is_none() {
                if let Some((dev, _)) = line.split_once(':') {
                    if !dev.is_empty() {
                        hid_dev = Some(dev.to_string());
                    }
                }
            }
        } else if line.starts_with("pcsc://") {
            pcsc_count += 1;
        }
    }

    if hid_count == 1 && pcsc_count >= 1 {
        hid_dev
    } else {
        None
    }
}

/// Detect the preferred `FIDO2_TOKEN` device path.
///
/// Honors an existing non-empty `FIDO2_TOKEN` env var; otherwise runs
/// `<token_bin> -L` and applies [`detect_token_from_list`].
pub fn detect_fido2_token(token_bin: &str) -> Option<String> {
    if let Some(tok) = non_empty_env("FIDO2_TOKEN") {
        return Some(tok);
    }
    let output = Command::new(token_bin)
        .arg("-L")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    detect_token_from_list(&stdout)
}

/// Rewrite `argv[0]` basename `fido2-keyring-<cmd>` into `<cmd>`.
pub fn argv0_alias(arg0: &str) -> Option<String> {
    let name = Path::new(arg0).file_name()?.to_str()?;
    let sub = name.strip_prefix("fido2-keyring-")?;
    if sub.is_empty() {
        None
    } else {
        Some(sub.to_string())
    }
}

/// Remove the `# key-label: <label>` ... `# end-key-label: <label>` block from
/// an `identities` file.
pub fn remove_label_blocks_identities(content: &str, label: &str) -> String {
    let start_marker = format!("# key-label: {label}");
    let end_marker = format!("# end-key-label: {label}");
    let mut out = String::new();
    let mut skip = false;

    for line in content.lines() {
        if line == start_marker {
            skip = true;
            continue;
        }
        if skip && line == end_marker {
            skip = false;
            continue;
        }
        if !skip {
            out.push_str(line);
            out.push('\n');
        }
    }
    out
}

/// Remove the `# key-label: <label>` line and the following recipient line from
/// a `.age-recipients` file.
pub fn remove_label_blocks_recipients(content: &str, label: &str) -> String {
    let start_marker = format!("# key-label: {label}");
    let mut out = String::new();
    let mut skip = false;

    for line in content.lines() {
        if line == start_marker {
            skip = true;
            continue;
        }
        if skip {
            skip = false;
            continue;
        }
        out.push_str(line);
        out.push('\n');
    }
    out
}

fn set_mode(path: &Path, mode: u32) -> Result<()> {
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
        .with_context(|| format!("failed to chmod {mode:o} {}", path.display()))
}

fn ensure_dir_0700(dir: &Path) -> Result<()> {
    fs::create_dir_all(dir)
        .with_context(|| format!("failed to create directory {}", dir.display()))?;
    set_mode(dir, 0o700)
}

fn ensure_file_0600(path: &Path) -> Result<()> {
    if !path.exists() {
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .with_context(|| format!("failed to create {}", path.display()))?;
    }
    set_mode(path, 0o600)
}

fn create_temp_0600(dst: &Path) -> Result<PathBuf> {
    let parent = dst
        .parent()
        .ok_or_else(|| anyhow!("destination has no parent directory: {}", dst.display()))?;
    let name = dst
        .file_name()
        .ok_or_else(|| anyhow!("destination has no file name: {}", dst.display()))?
        .to_string_lossy();
    let pid = std::process::id();

    for _ in 0..64 {
        let ctr = TMP_COUNTER.fetch_add(1, Ordering::SeqCst);
        let tmp = parent.join(format!(".{name}.tmp.{pid}.{ctr}"));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)
        {
            Ok(_) => return Ok(tmp),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => {
                return Err(e)
                    .with_context(|| format!("failed to create temp file {}", tmp.display()));
            }
        }
    }
    bail!("could not allocate unique temp file for {}", dst.display())
}

fn atomic_write_0600(dst: &Path, data: &[u8]) -> Result<()> {
    let tmp = create_temp_0600(dst)?;
    let write_res = (|| -> Result<()> {
        let mut f = OpenOptions::new()
            .write(true)
            .open(&tmp)
            .with_context(|| format!("failed to open temp file {}", tmp.display()))?;
        f.write_all(data)
            .with_context(|| format!("failed to write temp file {}", tmp.display()))?;
        set_mode(&tmp, 0o600)?;
        fs::rename(&tmp, dst).with_context(|| format!("failed to replace {}", dst.display()))?;
        Ok(())
    })();
    if write_res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    write_res
}

fn read_file_lossy(path: &Path) -> Result<String> {
    if !path.exists() {
        return Ok(String::new());
    }
    fs::read_to_string(path).with_context(|| format!("failed to read {}", path.display()))
}

fn parse_recipients(content: &str) -> Vec<String> {
    content
        .lines()
        .filter(|line| line.starts_with("age1"))
        .map(|line| line.to_string())
        .collect()
}

fn read_recipients(paths: &KeyringPaths) -> Result<Vec<String>> {
    let content = read_file_lossy(&paths.recipients_file)?;
    Ok(parse_recipients(&content))
}

fn has_label(paths: &KeyringPaths, label: &str) -> Result<bool> {
    if !paths.recipients_file.exists() {
        return Ok(false);
    }
    let needle = format!("# key-label: {label}");
    let content = read_file_lossy(&paths.recipients_file)?;
    Ok(content.lines().any(|line| line == needle))
}

fn collect_age_entries(root: &Path, dir: &Path, out: &mut Vec<String>) -> Result<()> {
    if !dir.exists() {
        return Ok(());
    }
    for entry in
        fs::read_dir(dir).with_context(|| format!("failed to read directory {}", dir.display()))?
    {
        let entry = entry?;
        let path = entry.path();
        if path.is_dir() {
            collect_age_entries(root, &path, out)?;
        } else if path.extension().and_then(|e| e.to_str()) == Some("age") {
            let rel = path
                .strip_prefix(root)
                .with_context(|| format!("unexpected entry path {}", path.display()))?;
            let rel_str = rel.to_string_lossy();
            if let Some(stripped) = rel_str.strip_suffix(".age") {
                out.push(stripped.to_string());
            }
        }
    }
    Ok(())
}

fn list_age_entries(store_dir: &Path) -> Result<Vec<String>> {
    let mut entries = Vec::new();
    collect_age_entries(store_dir, store_dir, &mut entries)?;
    entries.sort();
    Ok(entries)
}

fn build_age_decrypt_cmd(paths: &KeyringPaths, entry: &str) -> Result<Command> {
    let path = paths.store_dir.join(format!("{entry}.age"));
    if !path.is_file() {
        bail!("entry not found: {entry} ({})", path.display());
    }
    let id_meta = fs::metadata(&paths.identities_file)
        .context("no identities enrolled (run: fido2-keyring-add <label>)")?;
    if id_meta.len() == 0 {
        bail!("no identities enrolled (run: fido2-keyring-add <label>)");
    }

    let mut cmd = Command::new(&paths.age_bin);
    cmd.arg("-d")
        .arg("-i")
        .arg(&paths.identities_file)
        .arg(&path)
        .stderr(Stdio::inherit());

    if let Some(tok) = detect_fido2_token(&paths.token_bin) {
        cmd.env("FIDO2_TOKEN", tok);
    }

    // Do NOT wrap in `timeout` (non-foreground process group breaks /dev/tty
    // termios/no-echo in age-plugin-fido2-hmac). Attach /dev/tty when stderr
    // is a TTY and /dev/tty is readable.
    let stderr_is_tty = unsafe { libc::isatty(libc::STDERR_FILENO) == 1 };
    if stderr_is_tty {
        if let Ok(tty) = OpenOptions::new().read(true).open("/dev/tty") {
            cmd.stdin(Stdio::from(tty));
        } else {
            cmd.stdin(Stdio::inherit());
        }
    } else {
        cmd.stdin(Stdio::inherit());
    }

    Ok(cmd)
}

fn decrypt_entry_to_buf(paths: &KeyringPaths, entry: &str) -> Result<Zeroizing<Vec<u8>>> {
    let mut cmd = build_age_decrypt_cmd(paths, entry)?;
    cmd.stdout(Stdio::piped());
    let output = cmd
        .output()
        .with_context(|| format!("failed to run {}", paths.age_bin))?;
    if !output.status.success() {
        bail!("failed to decrypt {entry}");
    }
    Ok(Zeroizing::new(output.stdout))
}

fn encrypt_to_recipients(
    paths: &KeyringPaths,
    dst: &Path,
    recipients: &[String],
    data: &[u8],
) -> Result<()> {
    if recipients.is_empty() {
        bail!("no keys enrolled yet (run: fido2-keyring-add <label>)");
    }
    let parent = dst
        .parent()
        .ok_or_else(|| anyhow!("destination has no parent directory: {}", dst.display()))?;
    ensure_dir_0700(parent)?;

    let tmp = create_temp_0600(dst)?;
    let res = (|| -> Result<()> {
        let mut cmd = Command::new(&paths.age_bin);
        cmd.arg("-e");
        for r in recipients {
            cmd.arg("-r").arg(r);
        }
        cmd.arg("-o")
            .arg(&tmp)
            .stdin(Stdio::piped())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit());

        let mut child = cmd
            .spawn()
            .with_context(|| format!("failed to spawn {}", paths.age_bin))?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(data)
                .with_context(|| format!("failed to pipe plaintext to {}", paths.age_bin))?;
        }
        let status = child
            .wait()
            .with_context(|| format!("failed to wait for {}", paths.age_bin))?;
        if !status.success() {
            bail!("encryption failed for {}", dst.display());
        }
        set_mode(&tmp, 0o600)?;
        fs::rename(&tmp, dst).with_context(|| format!("failed to replace {}", dst.display()))?;
        Ok(())
    })();
    if res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    res
}

fn reencrypt_to_recipients(paths: &KeyringPaths, recipients: &[String]) -> Result<usize> {
    if recipients.is_empty() {
        bail!("no recipients in {}", paths.recipients_file.display());
    }
    let entries = list_age_entries(&paths.store_dir)?;
    let mut decrypted: Vec<(String, Zeroizing<Vec<u8>>)> = Vec::with_capacity(entries.len());

    // Decrypt every entry into zeroized memory before modifying any ciphertext
    // so any failure leaves the entire store untouched.
    for entry in &entries {
        eprintln!("Re-encrypting {entry}...");
        let buf = decrypt_entry_to_buf(paths, entry)
            .with_context(|| format!("failed to decrypt {entry}; store left unchanged"))?;
        decrypted.push((entry.clone(), buf));
    }

    for (entry, buf) in &decrypted {
        let dst = paths.store_dir.join(format!("{entry}.age"));
        encrypt_to_recipients(paths, &dst, recipients, buf)?;
    }
    eprintln!(
        "Re-encrypted {} entr(y/ies) to {} recipient(s).",
        decrypted.len(),
        recipients.len()
    );
    Ok(decrypted.len())
}

/// Create `PASSAGE_DIR`, `STORE_DIR` (`0700`) and empty `identities` /
/// `.age-recipients` (`0600`).
pub fn cmd_init(paths: &KeyringPaths) -> Result<()> {
    ensure_dir_0700(&paths.passage_dir)?;
    ensure_dir_0700(&paths.store_dir)?;
    ensure_file_0600(&paths.identities_file)?;
    ensure_file_0600(&paths.recipients_file)?;
    Ok(())
}

/// Enroll a new FIDO2 key (or import an existing stub file) and optionally
/// re-encrypt existing store entries.
pub fn cmd_add(
    paths: &KeyringPaths,
    label: &str,
    import_file: Option<&Path>,
    no_reencrypt: bool,
) -> Result<()> {
    if !valid_label(label) {
        bail!("invalid label '{label}' (use A-Za-z0-9._-)");
    }
    cmd_init(paths)?;
    if has_label(paths, label)? {
        bail!("label '{label}' already exists (remove it first with fido2-keyring-rm {label})");
    }

    let stub: Zeroizing<String> = match import_file {
        Some(path) => {
            let content = fs::read_to_string(path)
                .with_context(|| format!("cannot read import file: {}", path.display()))?;
            Zeroizing::new(content)
        }
        None => {
            eprintln!(
                "Enrolling FIDO2 key '{label}' — follow PIN + touch prompts (choose 'y' for separate identity)..."
            );
            let mut cmd = Command::new(&paths.plugin_bin);
            cmd.arg("-g")
                .stdin(Stdio::inherit())
                .stdout(Stdio::piped())
                .stderr(Stdio::inherit());
            if let Some(tok) = detect_fido2_token(&paths.token_bin) {
                cmd.env("FIDO2_TOKEN", tok);
            }
            let output = cmd
                .output()
                .with_context(|| format!("failed to run {}", paths.plugin_bin))?;
            if !output.status.success() {
                bail!("failed to generate FIDO2 identity");
            }
            let s = String::from_utf8(output.stdout)
                .context("generated FIDO2 identity is not valid UTF-8")?;
            Zeroizing::new(s)
        }
    };

    let pubkey = parse_pubkey(&stub).ok_or_else(|| {
        anyhow!("no '# public key: age1...' line found in generated/imported identity")
    })?;
    if !has_identity_line(&stub) {
        bail!("no AGE-PLUGIN-* identity line found");
    }

    let existing_rec = read_file_lossy(&paths.recipients_file)?;
    if existing_rec.lines().any(|line| line == pubkey) {
        bail!("public key {pubkey} is already enrolled");
    }

    let had_entries = !list_age_entries(&paths.store_dir)?.is_empty();

    let mut new_id = Zeroizing::new(read_file_lossy(&paths.identities_file)?);
    if !new_id.is_empty() && !new_id.ends_with('\n') {
        new_id.push('\n');
    }
    new_id.push_str(&format!("# key-label: {label}\n"));
    new_id.push_str(&stub);
    if !stub.ends_with('\n') {
        new_id.push('\n');
    }
    new_id.push_str(&format!("# end-key-label: {label}\n\n"));

    let mut new_rec = existing_rec;
    if !new_rec.is_empty() && !new_rec.ends_with('\n') {
        new_rec.push('\n');
    }
    new_rec.push_str(&format!("# key-label: {label}\n{pubkey}\n"));

    atomic_write_0600(&paths.identities_file, new_id.as_bytes())?;
    atomic_write_0600(&paths.recipients_file, new_rec.as_bytes())?;

    eprintln!("Added key '{label}' ({pubkey}).");
    if had_entries && !no_reencrypt {
        eprintln!(
            "Re-encrypting existing entries so '{label}' can decrypt them (use an already-enrolled key)..."
        );
        cmd_reencrypt(paths)?;
    }
    Ok(())
}

/// Remove a key label, re-encrypting existing entries first while the old
/// identities file is still intact.
pub fn cmd_rm(paths: &KeyringPaths, label: &str, force: bool) -> Result<()> {
    cmd_init(paths)?;
    if !has_label(paths, label)? {
        bail!("label not found: {label}");
    }

    let old_rec = read_file_lossy(&paths.recipients_file)?;
    let old_count = parse_recipients(&old_rec).len();
    if old_count <= 1 && !force {
        bail!("refusing to remove the last enrolled key (pass --force to override)");
    }

    let old_id = Zeroizing::new(read_file_lossy(&paths.identities_file)?);
    let new_id = Zeroizing::new(remove_label_blocks_identities(&old_id, label));
    let new_rec = remove_label_blocks_recipients(&old_rec, label);
    let new_recipients = parse_recipients(&new_rec);

    let has_entries = !list_age_entries(&paths.store_dir)?.is_empty();
    if has_entries && !new_recipients.is_empty() {
        // Re-encrypt while the old identities file is still intact so failure
        // leaves the store and removed key completely untouched.
        reencrypt_to_recipients(paths, &new_recipients)
            .with_context(|| format!("re-encryption failed; key '{label}' NOT removed"))?;
    }

    atomic_write_0600(&paths.recipients_file, new_rec.as_bytes())?;
    atomic_write_0600(&paths.identities_file, new_id.as_bytes())?;
    eprintln!("Removed key '{label}'.");
    Ok(())
}

/// List enrolled `<label>  <age1...>` pairs.
pub fn cmd_ls(paths: &KeyringPaths) -> Result<()> {
    cmd_init(paths)?;
    let content = read_file_lossy(&paths.recipients_file)?;
    let count = parse_recipients(&content).len();
    if count == 0 {
        eprintln!("No keys enrolled. Run: fido2-keyring-add <label>");
        return Ok(());
    }

    let mut lbl = String::new();
    let stdout = io::stdout();
    let mut out = stdout.lock();
    for line in content.lines() {
        if let Some(rest) = line.strip_prefix("# key-label: ") {
            lbl = rest.to_string();
        } else if line.starts_with("age1") {
            let display = if lbl.is_empty() {
                "(unlabeled)"
            } else {
                lbl.as_str()
            };
            writeln!(out, "{display:<20} {line}")?;
            lbl.clear();
        }
    }
    Ok(())
}

fn read_visible_line(prompt: &str) -> Result<Zeroizing<String>> {
    eprint!("{prompt}");
    io::stderr().flush().ok();
    let mut line = Zeroizing::new(String::new());
    let stdin = io::stdin();
    stdin
        .lock()
        .read_line(&mut line)
        .context("failed to read input")?;
    while line.ends_with(['\n', '\r']) {
        line.pop();
    }
    Ok(line)
}

fn read_hidden_line(prompt: &str) -> Result<Zeroizing<String>> {
    eprint!("{prompt}");
    io::stderr().flush().ok();
    let cfg = rpassword::ConfigBuilder::new()
        .input_file_path("/dev/tty")
        .output_discard()
        .build();
    let val = Zeroizing::new(
        rpassword::read_password_with_config(cfg).context("failed to read hidden input")?,
    );
    eprintln!();
    Ok(val)
}

fn read_interactive_payload(entry: &str, mode: SetMode) -> Result<Zeroizing<Vec<u8>>> {
    let mut out = Zeroizing::new(String::new());
    match mode {
        SetMode::Single => {
            let val = read_hidden_line(&format!("Secret for {entry} (hidden): "))?;
            out.push_str(&val);
            out.push('\n');
        }
        SetMode::Lines => {
            let l1 = read_visible_line("Line 1 (e.g. email): ")?;
            let l2 = read_hidden_line("Line 2 (secret, hidden): ")?;
            out.push_str(&l1);
            out.push('\n');
            out.push_str(&l2);
            out.push('\n');
        }
        SetMode::BwApikey => {
            let cid = read_visible_line("Bitwarden client_id (user.xxx): ")?;
            let csec = read_hidden_line("Bitwarden client_secret (hidden): ")?;
            let pw = read_hidden_line("Bitwarden master password (hidden): ")?;
            let email = read_visible_line("Fallback email (optional, Enter to skip): ")?;
            out.push_str(&cid);
            out.push('\n');
            out.push_str(&csec);
            out.push('\n');
            out.push_str(&pw);
            out.push('\n');
            if !email.is_empty() {
                out.push_str(&email);
                out.push('\n');
            }
        }
        SetMode::BaoApprole => {
            let rid = read_visible_line("OpenBao AppRole role_id: ")?;
            let sid = read_hidden_line("OpenBao AppRole secret_id (hidden): ")?;
            let mount = read_visible_line("Auth mount (optional, Enter for approle): ")?;
            out.push_str("approle\n");
            out.push_str(&rid);
            out.push('\n');
            out.push_str(&sid);
            out.push('\n');
            if !mount.is_empty() {
                out.push_str(&mount);
                out.push('\n');
            }
        }
        SetMode::InfisicalAuth => {
            let cid = read_visible_line("Infisical client_id: ")?;
            let csec = read_hidden_line("Infisical client_secret (hidden): ")?;
            out.push_str("universal-auth\n");
            out.push_str(&cid);
            out.push('\n');
            out.push_str(&csec);
            out.push('\n');
        }
    }
    Ok(Zeroizing::new(out.as_bytes().to_vec()))
}

/// Encrypt piped stdin or interactively prompted secret fields to all enrolled
/// recipients.
pub fn cmd_set(paths: &KeyringPaths, entry: &str, mode: SetMode) -> Result<()> {
    if !valid_entry(entry) {
        bail!("invalid entry name: {entry}");
    }
    cmd_init(paths)?;
    let recipients = read_recipients(paths)?;
    if recipients.is_empty() {
        bail!("no keys enrolled yet (run: fido2-keyring-add <label>)");
    }

    let stdin_is_tty = unsafe { libc::isatty(libc::STDIN_FILENO) == 1 };
    let payload: Zeroizing<Vec<u8>> = if !stdin_is_tty {
        let mut buf = Zeroizing::new(Vec::new());
        io::stdin()
            .lock()
            .read_to_end(&mut buf)
            .context("failed to read stdin")?;
        buf
    } else {
        read_interactive_payload(entry, mode)?
    };

    let dst = paths.store_dir.join(format!("{entry}.age"));
    encrypt_to_recipients(paths, &dst, &recipients, &payload)?;
    eprintln!(
        "Stored '{entry}' (encrypted to {} key(s)).",
        recipients.len()
    );
    Ok(())
}

/// Decrypt `<entry>` directly to stdout after hardening process dumpability.
pub fn cmd_get(paths: &KeyringPaths, entry: &str) -> Result<()> {
    crate::broker::harden_process()?;
    if !valid_entry(entry) {
        bail!("invalid entry name: {entry}");
    }
    let mut cmd = build_age_decrypt_cmd(paths, entry)?;
    cmd.stdout(Stdio::inherit());
    let status = cmd
        .status()
        .with_context(|| format!("failed to run {}", paths.age_bin))?;
    if !status.success() {
        bail!("failed to decrypt {entry}");
    }
    Ok(())
}

/// Re-encrypt all `*.age` entries recursively under `store_dir` to all current
/// recipients in `.age-recipients`.
pub fn cmd_reencrypt(paths: &KeyringPaths) -> Result<()> {
    cmd_init(paths)?;
    let recipients = read_recipients(paths)?;
    reencrypt_to_recipients(paths, &recipients)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_label_rules() {
        assert!(valid_label("primary"));
        assert!(valid_label("yubikey-5c_nfc.1"));
        assert!(valid_label("A0._-"));
        assert!(!valid_label(""));
        assert!(!valid_label("bad label"));
        assert!(!valid_label("bad/label"));
        assert!(!valid_label("bad:label"));
    }

    #[test]
    fn valid_entry_rules() {
        assert!(valid_entry("bitwarden/credentials"));
        assert!(valid_entry("simple"));
        assert!(valid_entry("a/b/c.env"));
        assert!(!valid_entry(""));
        assert!(!valid_entry("/abs/path"));
        assert!(!valid_entry("../escape"));
        assert!(!valid_entry("foo/../bar"));
        assert!(!valid_entry("foo..bar"));
    }

    #[test]
    fn parse_pubkey_and_identity() {
        let stub = "\
# created: test
# public key: age1testkey0000000000000000000000000000000000000000000000000000000001
AGE-PLUGIN-FIDO2-HMAC-FAKE1
";
        assert_eq!(
            parse_pubkey(stub).as_deref(),
            Some("age1testkey0000000000000000000000000000000000000000000000000000000001")
        );
        assert!(has_identity_line(stub));
        assert!(parse_pubkey("# public key: \n").is_none());
        assert!(parse_pubkey("AGE-PLUGIN-FIDO2-HMAC-FAKE1\n").is_none());
        assert!(!has_identity_line("# public key: age1abc\n"));
    }

    #[test]
    fn detect_token_from_list_cases() {
        let single_dup = "\
/dev/hidraw1: vendor=0x1050, product=0x0407 (Yubico YubiKey OTP+FIDO+CCID)
pcsc://slot0: vendor=0x0000, product=0x0000 (PC/SC Yubico YubiKey OTP+FIDO+CCID 00 00)
";
        assert_eq!(
            detect_token_from_list(single_dup).as_deref(),
            Some("/dev/hidraw1")
        );

        let two_hidraw = "\
/dev/hidraw1: vendor=0x1050, product=0x0407
/dev/hidraw2: vendor=0x1050, product=0x0407
pcsc://slot0: vendor=0x0000, product=0x0000
";
        assert_eq!(detect_token_from_list(two_hidraw), None);

        let hidraw_only = "/dev/hidraw1: vendor=0x1050, product=0x0407\n";
        assert_eq!(detect_token_from_list(hidraw_only), None);

        let pcsc_only = "pcsc://slot0: vendor=0x0000, product=0x0000\n";
        assert_eq!(detect_token_from_list(pcsc_only), None);
    }

    #[test]
    fn remove_label_blocks_both_files() {
        let ids = "\
# key-label: primary
# created: t1
# public key: age1primary
AGE-PLUGIN-FIDO2-HMAC-1
# end-key-label: primary

# key-label: backup
# created: t2
# public key: age1backup
AGE-PLUGIN-FIDO2-HMAC-2
# end-key-label: backup

";
        let trimmed_ids = remove_label_blocks_identities(ids, "primary");
        assert!(!trimmed_ids.contains("primary"));
        assert!(!trimmed_ids.contains("AGE-PLUGIN-FIDO2-HMAC-1"));
        assert!(trimmed_ids.contains("# key-label: backup"));
        assert!(trimmed_ids.contains("AGE-PLUGIN-FIDO2-HMAC-2"));
        assert!(trimmed_ids.contains("# end-key-label: backup"));

        let recs = "\
# key-label: primary
age1primary
# key-label: backup
age1backup
";
        let trimmed_recs = remove_label_blocks_recipients(recs, "primary");
        assert_eq!(trimmed_recs, "# key-label: backup\nage1backup\n");
    }

    #[test]
    fn argv0_alias_rewrites_symlinks() {
        assert_eq!(
            argv0_alias("/nix/store/abc/bin/fido2-keyring-get").as_deref(),
            Some("get")
        );
        assert_eq!(argv0_alias("fido2-keyring-ls").as_deref(), Some("ls"));
        assert_eq!(
            argv0_alias("fido2-keyring-reencrypt").as_deref(),
            Some("reencrypt")
        );
        assert_eq!(argv0_alias("fido2-keyring"), None);
        assert_eq!(argv0_alias("fido2-keyring-"), None);
        assert_eq!(argv0_alias("/usr/bin/other"), None);
    }
}
