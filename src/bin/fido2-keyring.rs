//! fido2-keyring CLI: clap dispatch plus `argv[0]` `fido2-keyring-<cmd>` alias rewriting.

use clap::{ArgGroup, Parser, Subcommand};
use jit_auth::fido2_keyring::{self, KeyringPaths, SetMode};
use std::ffi::OsString;
use std::path::PathBuf;

#[derive(Parser, Debug)]
#[command(
    name = "fido2-keyring",
    version,
    about = "Multi-key local keyring using standard passage layout"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Create ~/.passage and ~/.passage/store (0700)
    Init,
    /// Enroll a new FIDO2 key (or import an existing stub) and re-encrypt store
    Add {
        /// Key label (A-Za-z0-9._-)
        #[arg(value_name = "LABEL")]
        label: String,
        /// Import an existing age-plugin-fido2-hmac stub file
        #[arg(long = "import", value_name = "FILE")]
        import_file: Option<PathBuf>,
        /// Skip re-encrypting existing store entries
        #[arg(long)]
        no_reencrypt: bool,
    },
    /// Remove a key label and re-encrypt store
    Rm {
        /// Key label to remove
        #[arg(value_name = "LABEL")]
        label: String,
        /// Allow removing the last enrolled key
        #[arg(long)]
        force: bool,
    },
    /// List enrolled key labels and public keys
    Ls,
    /// Encrypt stdin or prompted secret value to all enrolled keys
    #[command(group(
        ArgGroup::new("mode")
            .args(["lines", "bw_apikey", "bao_approle", "infisical_auth"])
    ))]
    Set {
        /// Entry path relative to store root (without .age)
        #[arg(value_name = "ENTRY")]
        entry: String,
        /// Prompt for line 1 (visible) and line 2 (hidden)
        #[arg(long)]
        lines: bool,
        /// Prompt for Bitwarden API key credentials
        #[arg(long = "bw-apikey")]
        bw_apikey: bool,
        /// Prompt for OpenBao AppRole credentials
        #[arg(long = "bao-approle")]
        bao_approle: bool,
        /// Prompt for Infisical universal-auth credentials
        #[arg(long = "infisical-auth")]
        infisical_auth: bool,
    },
    /// Decrypt entry to stdout
    Get {
        /// Entry path relative to store root (without .age)
        #[arg(value_name = "ENTRY")]
        entry: String,
    },
    /// Re-encrypt every .age file to .age-recipients
    Reencrypt,
}

fn main() {
    let raw_args: Vec<OsString> = std::env::args_os().collect();
    let args: Vec<OsString> = if let Some(sub) = raw_args
        .first()
        .and_then(|s| s.to_str())
        .and_then(fido2_keyring::argv0_alias)
    {
        let mut v = Vec::with_capacity(raw_args.len() + 1);
        v.push(raw_args[0].clone());
        v.push(OsString::from(sub));
        v.extend(raw_args.into_iter().skip(1));
        v
    } else {
        raw_args
    };

    let cli = Cli::parse_from(args);
    let code = match dispatch(cli) {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("fido2-keyring: {e:#}");
            1
        }
    };
    std::process::exit(code);
}

fn dispatch(cli: Cli) -> anyhow::Result<()> {
    let paths = KeyringPaths::from_env()?;
    match cli.command {
        Command::Init => fido2_keyring::cmd_init(&paths),
        Command::Add {
            label,
            import_file,
            no_reencrypt,
        } => fido2_keyring::cmd_add(&paths, &label, import_file.as_deref(), no_reencrypt),
        Command::Rm { label, force } => fido2_keyring::cmd_rm(&paths, &label, force),
        Command::Ls => fido2_keyring::cmd_ls(&paths),
        Command::Set {
            entry,
            lines,
            bw_apikey,
            bao_approle,
            infisical_auth,
        } => {
            let mode = if lines {
                SetMode::Lines
            } else if bw_apikey {
                SetMode::BwApikey
            } else if bao_approle {
                SetMode::BaoApprole
            } else if infisical_auth {
                SetMode::InfisicalAuth
            } else {
                SetMode::Single
            };
            fido2_keyring::cmd_set(&paths, &entry, mode)
        }
        Command::Get { entry } => fido2_keyring::cmd_get(&paths, &entry),
        Command::Reencrypt => fido2_keyring::cmd_reencrypt(&paths),
    }
}
