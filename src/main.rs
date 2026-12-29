//! jit-auth CLI: clap dispatch plus `argv[0]` `*-auth` alias rewriting.

use clap::{Parser, Subcommand};
use std::ffi::OsString;
use std::path::{Path, PathBuf};

#[derive(Parser, Debug)]
#[command(
    name = "jit-auth",
    version,
    about = "Temporary authenticated development shells backed by Bitwarden and OpenBao"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Run an authenticated session shell for one or more apps
    Run {
        #[arg(required = true, value_name = "APP")]
        apps: Vec<String>,
        /// Force `bw sync` before fetching Bitwarden slots
        #[arg(long)]
        sync: bool,
        /// Override config path
        #[arg(long, value_name = "PATH")]
        config: Option<PathBuf>,
        /// Shell to spawn (default: $SHELL or /bin/sh)
        #[arg(long, value_name = "PATH")]
        shell: Option<String>,
    },
    /// List configured apps and one-shot helpers
    Ls {
        /// Override config path
        #[arg(long, value_name = "PATH")]
        config: Option<PathBuf>,
    },
    /// Internal: credential broker subprocess
    Serve {
        #[arg(long, value_name = "PATH")]
        socket: PathBuf,
        #[arg(long, value_name = "PID")]
        root_pid: i32,
        #[arg(long, default_value_t = 3, value_name = "FD")]
        config_fd: i32,
    },
    /// Internal: fetch a credential descriptor and exec a command
    ExecClient {
        #[arg(long, value_name = "PATH")]
        socket: PathBuf,
        #[arg(long = "env", value_name = "VAR")]
        env: Vec<String>,
        #[arg(long = "env-value", value_name = "VAR")]
        env_value: Vec<String>,
        #[arg(
            last = true,
            required = true,
            num_args = 1..,
            allow_hyphen_values = true,
            value_name = "CMD"
        )]
        cmd: Vec<String>,
    },
    /// Internal: write the broker memfd content to stdout
    Dump {
        #[arg(long, value_name = "PATH")]
        socket: PathBuf,
    },
}

/// When invoked via an `<app>-auth` symlink, rewrite argv to `run <app>`.
fn argv0_alias() -> Option<String> {
    let arg0 = std::env::args_os().next()?;
    let name = Path::new(&arg0).file_name()?.to_str()?;
    if name == "jit-auth" {
        return None;
    }
    let app = name.strip_suffix("-auth")?;
    if app.is_empty() {
        None
    } else {
        Some(app.to_string())
    }
}

fn main() {
    let args: Vec<OsString> = if let Some(app) = argv0_alias() {
        let mut v: Vec<OsString> = Vec::new();
        v.push(
            std::env::args_os()
                .next()
                .unwrap_or_else(|| OsString::from("jit-auth")),
        );
        v.push(OsString::from("run"));
        v.push(OsString::from(app));
        v.extend(std::env::args_os().skip(1));
        v
    } else {
        std::env::args_os().collect()
    };
    let cli = Cli::parse_from(args);
    let code = match dispatch(cli) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("error: {e:#}");
            1
        }
    };
    std::process::exit(code);
}

fn dispatch(cli: Cli) -> anyhow::Result<i32> {
    match cli.command {
        Command::Run {
            apps,
            sync,
            config,
            shell,
        } => {
            let opts = jit_auth::session::RunOptions {
                config_path: config,
                sync,
                shell,
            };
            jit_auth::session::run(&apps, &opts)
        }
        Command::Ls { config } => {
            jit_auth::ls::ls(config.as_deref())?;
            Ok(0)
        }
        Command::Serve {
            socket,
            root_pid,
            config_fd,
        } => {
            jit_auth::broker::serve(&socket, root_pid, config_fd)?;
            Ok(0)
        }
        Command::ExecClient {
            socket,
            env,
            env_value,
            cmd,
        } => {
            jit_auth::broker::exec_client(&socket, &env, &env_value, &cmd)?;
            Ok(0)
        }
        Command::Dump { socket } => {
            jit_auth::broker::dump(&socket)?;
            Ok(0)
        }
    }
}
