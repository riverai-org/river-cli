//! `river context` — inspect and switch local CLI profiles and Console URLs.

use std::collections::BTreeSet;

use clap::{Args, Subcommand};
use serde_json::json;

use crate::commands::AppContext;
use crate::config::{
    DEFAULT_CONSOLE_URL, ProfileConfig, canonical_origin, validate_console_url,
    validate_profile_name,
};
use crate::credentials::CredentialsStore;
use crate::error::CliResult;
use crate::output::new_table;

#[derive(Debug, Args)]
#[command(
    about = "Inspect or switch River CLI profiles and Console targets",
    after_help = "Examples:\n  river context show\n  river context list --json\n  river context set-profile work --team <TEAM_UUID>"
)]
pub struct ContextArgs {
    #[command(subcommand)]
    pub command: ContextCommand,
}

#[derive(Debug, Subcommand)]
pub enum ContextCommand {
    /// Show the resolved profile, Console origin, team, and credential status
    #[command(
        after_help = "Examples:\n  river context show\n  river context show --json\n  river context show --profile work --json"
    )]
    Show,
    /// List all configured profiles
    #[command(after_help = "Examples:\n  river context list\n  river context list --json")]
    List,
    /// Switch active profile and optionally configure its Console URL and default team
    SetProfile(SetProfileArgs),
}

#[derive(Debug, Args)]
#[command(
    after_help = "Examples:\n  river context set-profile default --console-url https://console.river.ai\n  river context set-profile work --team <TEAM_UUID>"
)]
pub struct SetProfileArgs {
    /// Profile name to activate or create
    pub name: String,
}

pub fn run(ctx: &mut AppContext, args: ContextArgs) -> CliResult<()> {
    match args.command {
        ContextCommand::Show => run_show(ctx),
        ContextCommand::List => run_list(ctx),
        ContextCommand::SetProfile(set_args) => run_set_profile(ctx, set_args),
    }
}

fn run_show(ctx: &AppContext) -> CliResult<()> {
    let creds = CredentialsStore::load(&ctx.config_dir)?;
    let stored = creds.profiles.get(&ctx.resolved.profile);
    let origin_matches = stored.map(|s| s.origin == ctx.resolved.origin);
    let profile_configured =
        ctx.config.profiles.contains_key(&ctx.resolved.profile) || stored.is_some();

    let out = json!({
        "profile": ctx.resolved.profile,
        "profile_configured": profile_configured,
        "console_url": ctx.resolved.origin,
        "team_id": ctx.explicit_team
            .or_else(|| stored.and_then(|s| s.team_id))
            .or(ctx.resolved.team_id),
        "config_dir": ctx.config_dir.display().to_string(),
        "has_stored_credentials": stored.is_some(),
        "stored_origin": stored.map(|s| s.origin.as_str()),
        "origin_matches": origin_matches,
        "email": stored.and_then(|s| s.email.as_deref()),
        "role": stored.and_then(|s| s.role.as_deref()),
        "scope": stored.and_then(|s| s.scope.as_deref()),
        "expires_at": stored.and_then(|s| s.expires_at),
    });

    ctx.output.emit_value(&out, || {
        if profile_configured {
            println!("Profile:     {}", ctx.resolved.profile);
        } else {
            println!(
                "Profile:     {} (not configured; using defaults)",
                ctx.resolved.profile
            );
        }
        println!("Console URL: {}", ctx.resolved.origin);
        if let Some(tid) = ctx
            .explicit_team
            .or_else(|| stored.and_then(|s| s.team_id))
            .or(ctx.resolved.team_id)
        {
            println!("Team ID:     {tid}");
        } else {
            println!("Team ID:     -");
        }
        println!("Config Dir:  {}", ctx.config_dir.display());
        match (stored, origin_matches) {
            (Some(s), Some(true)) => {
                println!(
                    "Credentials: stored ({}, origin matches)",
                    s.email.as_deref().unwrap_or("authenticated")
                );
            }
            (Some(s), Some(false)) => {
                println!(
                    "Credentials: stored for different origin {} (will refuse to send to {})",
                    s.origin, ctx.resolved.origin
                );
            }
            _ => println!("Credentials: none"),
        }
    })
}

fn run_list(ctx: &AppContext) -> CliResult<()> {
    let creds = CredentialsStore::load(&ctx.config_dir)?;
    let mut names: BTreeSet<String> = ctx.config.profiles.keys().cloned().collect();
    names.extend(creds.profiles.keys().cloned());
    names.insert(ctx.config.active_profile.clone());

    let mut rows = Vec::new();
    for name in names {
        let cfg = ctx.config.profiles.get(&name);
        let cred = creds.profiles.get(&name);
        let console_url = cfg
            .map(|c| c.console_url.clone())
            .or_else(|| cred.map(|c| c.origin.clone()))
            .unwrap_or_else(|| DEFAULT_CONSOLE_URL.to_string());
        let team_id = cred
            .and_then(|c| c.team_id)
            .or_else(|| cfg.and_then(|c| c.team_id));
        let active = name == ctx.config.active_profile;
        rows.push(json!({
            "name": name,
            "active": active,
            "console_url": console_url,
            "team_id": team_id,
            "authenticated": cred.is_some(),
            "email": cred.and_then(|c| c.email.as_deref()),
            "expires_at": cred.and_then(|c| c.expires_at),
        }));
    }

    let envelope = json!({
        "active_profile": ctx.config.active_profile,
        "profiles": rows,
    });

    ctx.output.emit_list(&envelope, "profiles", || {
        let mut table = new_table(&["Active", "Profile", "Console URL", "Team ID", "Credentials"]);
        for row in envelope["profiles"].as_array().into_iter().flatten() {
            let active = if row["active"].as_bool().unwrap_or(false) {
                "*"
            } else {
                ""
            };
            let auth_str = if row["authenticated"].as_bool().unwrap_or(false) {
                row["email"].as_str().unwrap_or("stored")
            } else {
                "none"
            };
            table.add_row(vec![
                active.to_string(),
                row["name"].as_str().unwrap_or("").to_string(),
                row["console_url"].as_str().unwrap_or("").to_string(),
                row["team_id"].as_str().unwrap_or("-").to_string(),
                auth_str.to_string(),
            ]);
        }
        println!("{table}");
    })
}

fn run_set_profile(ctx: &mut AppContext, args: SetProfileArgs) -> CliResult<()> {
    let name = validate_profile_name(&args.name)?.to_string();

    let existing = ctx.config.profiles.get(&name).cloned();
    let raw_url = ctx
        .explicit_console_url
        .as_deref()
        .or_else(|| existing.as_ref().map(|p| p.console_url.as_str()))
        .unwrap_or(DEFAULT_CONSOLE_URL);
    let validated_url = validate_console_url(raw_url)?;
    let origin = canonical_origin(&validated_url);

    let team_id = ctx
        .explicit_team
        .or_else(|| existing.and_then(|p| p.team_id));

    ctx.config.active_profile = name.clone();
    ctx.config.profiles.insert(
        name.clone(),
        ProfileConfig {
            console_url: origin.clone(),
            team_id,
        },
    );
    ctx.config.save(&ctx.config_dir)?;

    let out = json!({
        "active_profile": name,
        "console_url": origin,
        "team_id": team_id,
    });

    ctx.output.emit_value(&out, || {
        println!("Active profile set to '{name}' ({origin}).");
        if let Some(tid) = team_id {
            println!("  Team ID: {tid}");
        }
    })
}
