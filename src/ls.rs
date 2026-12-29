//! `ls`: list configured apps (wrapped commands, credential env vars, source
//! status) and PATH-detected one-shot helpers. Prints identifiers only, never
//! secret content.

use crate::config::{load_config, resolve_config_path, AppConfig, Config, SlotSource};
use anyhow::Result;
use std::collections::BTreeSet;
use std::env;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

const ONE_SHOTS: &[&str] = &[
    "bw-grab",
    "bw-run",
    "rclone-load",
    "argocd-login",
    "helm-registry-login",
];

/// List configured apps and one-shot helpers.
pub fn ls(config_path: Option<&Path>) -> Result<()> {
    let path = resolve_config_path(config_path)?;
    let cfg = load_config(&path)?;

    if let Some(session) = env::var("JIT_AUTH_SESSION").ok().filter(|s| !s.is_empty()) {
        println!("currently inside a '{session}' auth session");
        println!();
    }

    println!("jit-auth session shells (backend auth -> per-slot broker memfds -> PATH wrappers;");
    println!("secrets live only in per-session RAM, exit destroys them):");
    println!();
    println!("  compose:  jit-auth run <app> [<app>...]   # any subset, ONE unlock per backend");
    println!("  shortcut: <app>-auth                      # single app");
    println!();
    println!(
        "  {:<10} {:<30} {:<22} SECRET SOURCE(S)",
        "APP", "WRAPS", "CREDENTIAL ENV"
    );

    for (app_name, app) in &cfg.apps {
        let wraps = app.wrappers.keys().cloned().collect::<Vec<_>>().join(" ");
        let env_vars = app
            .bindings
            .iter()
            .map(|b| b.var.as_str())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect::<Vec<_>>()
            .join(",");
        let status = source_status(&cfg, app);
        println!(
            "  {:<10} {:<30} {:<22} {}",
            app_name, wraps, env_vars, status
        );
    }

    let helpers: Vec<&str> = ONE_SHOTS.iter().copied().filter(|h| in_path(h)).collect();
    if !helpers.is_empty() {
        println!();
        println!("one-shot helpers (secret exported to one command, nothing persists):");
        println!("  {}", helpers.join(" "));
    }
    Ok(())
}

fn source_status(cfg: &Config, app: &AppConfig) -> String {
    let mut items: BTreeSet<String> = BTreeSet::new();
    let mut unconfigured = app.slots.is_empty();
    for slot_name in &app.slots {
        let Some(slot) = cfg.slots.get(slot_name) else {
            unconfigured = true;
            continue;
        };
        let desc = match slot.source {
            SlotSource::Bitwarden => {
                if slot.item.is_empty() || slot.item == "REPLACE-ME" {
                    unconfigured = true;
                }
                slot.item.clone()
            }
            SlotSource::Openbao => {
                if slot.path.is_empty() || slot.path == "REPLACE-ME" || slot.field.is_empty() {
                    unconfigured = true;
                }
                format!("{}#{}", slot.path, slot.field)
            }
            SlotSource::OpenbaoSelf => "openbao_self".to_string(),
            SlotSource::Infisical => {
                if slot.field.is_empty()
                    || slot.field == "REPLACE-ME"
                    || slot.path == "REPLACE-ME"
                    || cfg.backend.infisical.workspace_id.is_empty()
                    || cfg.backend.infisical.workspace_id == "REPLACE-ME"
                    || cfg.backend.infisical.environment.is_empty()
                    || cfg.backend.infisical.environment == "REPLACE-ME"
                {
                    unconfigured = true;
                }
                let path = if slot.path.is_empty() {
                    &cfg.backend.infisical.secret_path
                } else {
                    &slot.path
                };
                format!("infisical:{}#{}", path, slot.field)
            }
            SlotSource::InfisicalSelf => "infisical_self".to_string(),
            SlotSource::Keyring => {
                if slot.item.is_empty() || slot.item == "REPLACE-ME" {
                    unconfigured = true;
                }
                format!("keyring:{}", slot.item)
            }
            SlotSource::Command => {
                let prog = slot.command.first().map(String::as_str).unwrap_or("");
                if prog.is_empty() {
                    unconfigured = true;
                }
                format!("command:{prog}")
            }
        };
        if !desc.is_empty() {
            items.insert(desc);
        }
    }
    if unconfigured || items.is_empty() {
        "NOT CONFIGURED (set item in module)".to_string()
    } else {
        format!(
            "configured ({})",
            items.into_iter().collect::<Vec<_>>().join(" ")
        )
    }
}

fn in_path(name: &str) -> bool {
    env::var_os("PATH")
        .map(|paths| {
            env::split_paths(&paths).any(|dir| {
                let candidate = dir.join(name);
                fs::metadata(&candidate)
                    .map(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
                    .unwrap_or(false)
            })
        })
        .unwrap_or(false)
}
