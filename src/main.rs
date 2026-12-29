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
    /// Fetch a single secret and write it to stdout
    Get {
        /// Secret spec (bw:<item>, bao:<path>#<field>, bao-self, infisical:[<path>#]<name>, infisical-self, keyring:<entry>, passage:<entry>, fido2-keyring:<entry>)
        #[arg(value_name = "SPEC")]
        spec: String,
        /// Force `bw sync` before fetching Bitwarden secrets
        #[arg(long)]
        sync: bool,
        /// Override config path
        #[arg(long, value_name = "PATH")]
        config: Option<PathBuf>,
    },
    /// Fetch one or more secrets and run a command with them injected
    Exec {
        /// Inject secret value as environment variable (repeatable)
        #[arg(long = "env", value_name = "VAR=SPEC")]
        env: Vec<String>,
        /// Inject secret as anonymous memfd path /proc/self/fd/N (repeatable)
        #[arg(long = "fd", value_name = "VAR=SPEC")]
        fd: Vec<String>,
        /// Force `bw sync` before fetching Bitwarden secrets
        #[arg(long)]
        sync: bool,
        /// Override config path
        #[arg(long, value_name = "PATH")]
        config: Option<PathBuf>,
        #[arg(
            last = true,
            required = true,
            num_args = 1..,
            allow_hyphen_values = true,
            value_name = "CMD"
        )]
        cmd: Vec<String>,
    },
    /// List configured apps and one-shot helpers
    Ls {
        /// Override config path
        #[arg(long, value_name = "PATH")]
        config: Option<PathBuf>,
    },
    /// Manage leased / shareable scoped sessions
    Lease {
        #[command(subcommand)]
        command: LeaseCommand,
    },
    /// Internal: detached lease daemon
    #[command(hide = true)]
    LeaseDaemon {
        #[arg(long, value_name = "FD")]
        init_fd: i32,
        #[arg(long, value_name = "FD")]
        status_fd: i32,
    },
    /// Internal: credential broker subprocess
    Serve {
        #[arg(long, value_name = "PATH")]
        socket: PathBuf,
        #[arg(long, value_name = "PID")]
        root_pid: i32,
        #[arg(long, default_value_t = 3, value_name = "FD")]
        config_fd: i32,
        /// Optional fd carrying a 256-bit hex capability nonce
        #[arg(long, value_name = "FD")]
        cap_fd: Option<i32>,
        /// Allow any same-UID peer when --cap-fd is not set
        #[arg(long)]
        allow_uid: bool,
    },
    /// Internal: fetch a credential descriptor and exec a command
    ExecClient {
        #[arg(long, value_name = "PATH")]
        socket: PathBuf,
        #[arg(long = "env", value_name = "VAR")]
        env: Vec<String>,
        #[arg(long = "env-value", value_name = "VAR")]
        env_value: Vec<String>,
        #[arg(long = "env-tmpfile", value_name = "VAR")]
        env_tmpfile: Vec<String>,
        /// Environment variable carrying the lease capability nonce
        #[arg(long, value_name = "VAR")]
        cap_env: Option<String>,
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
        /// Environment variable carrying the lease capability nonce
        #[arg(long, value_name = "VAR")]
        cap_env: Option<String>,
    },
}

#[derive(Subcommand, Debug)]
enum LeaseCommand {
    /// Start a new leased session (authenticates in the foreground)
    Start {
        #[arg(value_name = "NAME")]
        name: String,
        #[arg(required = true, value_name = "APP")]
        apps: Vec<String>,
        /// Lease time-to-live (e.g. 30s, 15m, 4h, 1d)
        #[arg(long, default_value = jit_auth::lease::DEFAULT_TTL, value_name = "DUR")]
        ttl: String,
        /// Allow any process running as the same UID (skip capability nonce)
        #[arg(long)]
        allow_uid: bool,
        /// Force `bw sync` before fetching Bitwarden slots
        #[arg(long)]
        sync: bool,
        /// Override config path
        #[arg(long, value_name = "PATH")]
        config: Option<PathBuf>,
    },
    /// List active leases
    Ls,
    /// Attach an interactive shell to an active lease
    Attach {
        #[arg(value_name = "NAME")]
        name: String,
        /// Shell to spawn (default: $SHELL or /bin/sh)
        #[arg(long, value_name = "PATH")]
        shell: Option<String>,
    },
    /// Execute a command inside an active lease environment
    Exec {
        #[arg(value_name = "NAME")]
        name: String,
        #[arg(
            last = true,
            required = true,
            num_args = 1..,
            allow_hyphen_values = true,
            value_name = "CMD"
        )]
        cmd: Vec<String>,
    },
    /// Print shell export statements for an active lease
    Env {
        #[arg(value_name = "NAME")]
        name: String,
    },
    /// Revoke an active lease (or all leases with --all)
    Revoke {
        #[arg(value_name = "NAME")]
        name: Option<String>,
        /// Revoke all active leases
        #[arg(long)]
        all: bool,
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
        Command::Get { spec, sync, config } => {
            let opts = jit_auth::adhoc::GetOptions {
                config_path: config,
                sync,
            };
            jit_auth::adhoc::get(&spec, &opts)?;
            Ok(0)
        }
        Command::Exec {
            env,
            fd,
            sync,
            config,
            cmd,
        } => {
            let opts = jit_auth::adhoc::ExecOptions {
                env,
                fd,
                config_path: config,
                sync,
            };
            jit_auth::adhoc::exec(&opts, &cmd)
        }
        Command::Ls { config } => {
            jit_auth::ls::ls(config.as_deref())?;
            Ok(0)
        }
        Command::Lease { command } => match command {
            LeaseCommand::Start {
                name,
                apps,
                ttl,
                allow_uid,
                sync,
                config,
            } => {
                let opts = jit_auth::lease::StartOptions {
                    ttl,
                    allow_uid,
                    sync,
                    config_path: config,
                };
                jit_auth::lease::start(&name, &apps, &opts)?;
                Ok(0)
            }
            LeaseCommand::Ls => {
                jit_auth::lease::ls()?;
                Ok(0)
            }
            LeaseCommand::Attach { name, shell } => {
                jit_auth::lease::attach(&name, shell.as_deref())
            }
            LeaseCommand::Exec { name, cmd } => {
                jit_auth::lease::exec(&name, &cmd)?;
                Ok(0)
            }
            LeaseCommand::Env { name } => {
                jit_auth::lease::print_env(&name)?;
                Ok(0)
            }
            LeaseCommand::Revoke { name, all } => {
                jit_auth::lease::revoke(name.as_deref(), all)?;
                Ok(0)
            }
        },
        Command::LeaseDaemon { init_fd, status_fd } => {
            jit_auth::lease::daemon(init_fd, status_fd)?;
            Ok(0)
        }
        Command::Serve {
            socket,
            root_pid,
            config_fd,
            cap_fd,
            allow_uid,
        } => {
            jit_auth::broker::serve(&socket, root_pid, config_fd, cap_fd, allow_uid)?;
            Ok(0)
        }
        Command::ExecClient {
            socket,
            env,
            env_value,
            env_tmpfile,
            cap_env,
            cmd,
        } => {
            let code = jit_auth::broker::exec_client(
                &socket,
                &env,
                &env_value,
                &env_tmpfile,
                cap_env.as_deref(),
                &cmd,
            )?;
            Ok(code)
        }
        Command::Dump { socket, cap_env } => {
            jit_auth::broker::dump(&socket, cap_env.as_deref())?;
            Ok(0)
        }
    }
}
