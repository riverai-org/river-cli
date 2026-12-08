//! `river auth` subcommands: `login`, `logout`, `status`, `token`, and `sessions`.

use std::io::{self, IsTerminal, Read};

use chrono::{DateTime, Utc};
use clap::{Args, Subcommand};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::auth_flow::{
    AuthFlowKind, AuthScope, AuthTokenResponse, LoginParams, detect_flow, run_browser_login,
    run_device_login,
};
use crate::client::ConsoleClient;
use crate::commands::AppContext;
use crate::commands::whoami::WhoAmIResponse;
use crate::config::{ProfileConfig, parse_duration_seconds};
use crate::credentials::{
    CredentialsStore, StoredCredential, TokenSource, check_imported_token_origin,
    env_cli_token_origin, validate_cli_token,
};
use crate::error::{CliError, CliResult};
use crate::output::{fmt_cli_token_prefix, fmt_opt_str, fmt_timestamp, new_table};

#[derive(Debug, Args)]
#[command(
    about = "Authenticate with River Console and manage temporary CLI sessions",
    after_help = "Examples:\n  river auth login\n  river auth login --device --scope read-only --ttl 4h\n  echo \"$TOKEN\" | river auth login --with-token\n  river auth status --json\n  river auth sessions list --all\n  river auth logout"
)]
pub struct AuthArgs {
    #[command(subcommand)]
    pub command: AuthCommand,
}

#[derive(Debug, Subcommand)]
pub enum AuthCommand {
    /// Sign in to River Console with a short-lived rvcli_ session
    Login(LoginArgs),
    /// Revoke the current CLI session (or all sessions) and clear local credentials
    Logout(LogoutArgs),
    /// Show authentication status, active origin, and live session info
    Status(StatusArgs),
    /// Print the active rvcli_ session token (requires TTY or --yes)
    Token(TokenArgs),
    /// List and revoke CLI sessions for your account or team
    Sessions(SessionsArgs),
}

#[derive(Debug, Args)]
#[command(
    after_help = "Examples:\n  river auth login\n  river auth login --team <TEAM_UUID>\n  river auth login --no-browser --scope read-only\n  river auth login --device --ttl 4h --name my-laptop\n  river auth login --with-token < token.txt"
)]
pub struct LoginArgs {
    /// Force headless device-code flow instead of opening a local browser
    #[arg(long, conflicts_with = "with_token")]
    pub no_browser: bool,

    /// Alias for --no-browser: force headless device-code flow
    #[arg(long, conflicts_with = "with_token")]
    pub device: bool,

    /// Requested CLI session scope
    #[arg(long, value_enum, default_value_t = AuthScope::Full)]
    pub scope: AuthScope,

    /// Optional session lifetime override (e.g. 30m, 4h, 1d); omitted by default so Console applies its server-side TTL
    #[arg(long, value_name = "DURATION")]
    pub ttl: Option<String>,

    /// Human-readable device name recorded on the session (defaults to hostname)
    #[arg(long, value_name = "DEVICE")]
    pub name: Option<String>,

    /// Read a temporary rvcli_ session token from stdin instead of interactive login
    #[arg(long)]
    pub with_token: bool,
}

#[derive(Debug, Args)]
#[command(
    after_help = "Examples:\n  river auth logout\n  river auth logout --all\n  river auth logout --local"
)]
pub struct LogoutArgs {
    /// Revoke all of your CLI sessions in the team instead of only the current session
    #[arg(long)]
    pub all: bool,

    /// Revoke CLI sessions for all members of the team (requires Owner/Admin role and confirmation)
    #[arg(long, requires = "all")]
    pub all_members: bool,

    /// Remove local stored credentials without contacting River Console
    #[arg(long)]
    pub local: bool,
}

#[derive(Debug, Args)]
#[command(after_help = "Examples:\n  river auth status\n  river auth status --json")]
pub struct StatusArgs {}

#[derive(Debug, Args)]
#[command(after_help = "Examples:\n  river auth token\n  river auth token --yes")]
pub struct TokenArgs {}

#[derive(Debug, Args)]
#[command(
    about = "List and revoke active CLI sessions",
    after_help = "Examples:\n  river auth sessions list\n  river auth sessions list --all --json\n  river auth sessions revoke <SESSION_ID> --yes"
)]
pub struct SessionsArgs {
    #[command(subcommand)]
    pub command: SessionsCommand,
}

#[derive(Debug, Subcommand)]
pub enum SessionsCommand {
    /// List active and recent CLI sessions
    List(SessionsListArgs),
    /// Revoke a specific CLI session by ID
    Revoke(SessionsRevokeArgs),
}

#[derive(Debug, Args)]
#[command(
    after_help = "Examples:\n  river auth sessions list\n  river auth sessions list --all\n  river auth sessions list --jsonl --fields id,email,scope,is_current"
)]
pub struct SessionsListArgs {
    /// List sessions for all members of the team (requires Owner or Admin role)
    #[arg(long)]
    pub all: bool,
}

#[derive(Debug, Args)]
#[command(
    after_help = "Examples:\n  river auth sessions revoke 11111111-2222-3333-4444-555555555555 --yes"
)]
pub struct SessionsRevokeArgs {
    /// Session UUID to revoke
    pub id: Uuid,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct SessionsListResponse {
    pub sessions: Vec<CliSessionRow>,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct CliSessionRow {
    pub id: Uuid,
    pub token_prefix: String,
    pub email: String,
    #[serde(default)]
    pub team_id: Option<Uuid>,
    #[serde(default)]
    pub team_name: Option<String>,
    pub device_name: Option<String>,
    pub os: Option<String>,
    pub arch: Option<String>,
    pub cli_version: Option<String>,
    pub scope: String,
    pub created_ip: Option<String>,
    pub last_ip: Option<String>,
    pub created_at: DateTime<Utc>,
    pub last_used_at: Option<DateTime<Utc>>,
    pub expires_at: DateTime<Utc>,
    pub revoked_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub is_current: bool,
}

#[derive(Debug, Deserialize, Serialize)]
struct RevokeAllRequest {
    #[serde(skip_serializing_if = "Option::is_none")]
    all_members: Option<bool>,
}

#[derive(Debug, Deserialize, Serialize)]
struct RevokeAllResponse {
    revoked_count: u64,
}

pub async fn run(ctx: &mut AppContext, args: AuthArgs) -> CliResult<()> {
    match args.command {
        AuthCommand::Login(login_args) => run_login(ctx, login_args).await,
        AuthCommand::Logout(logout_args) => run_logout(ctx, logout_args).await,
        AuthCommand::Status(_) => run_status(ctx).await,
        AuthCommand::Token(_) => run_token(ctx),
        AuthCommand::Sessions(sessions_args) => match sessions_args.command {
            SessionsCommand::List(list_args) => run_sessions_list(ctx, list_args).await,
            SessionsCommand::Revoke(revoke_args) => run_sessions_revoke(ctx, revoke_args).await,
        },
    }
}

async fn run_login(ctx: &mut AppContext, args: LoginArgs) -> CliResult<()> {
    if args.with_token {
        return run_login_with_token(ctx).await;
    }

    let ttl_seconds = match &args.ttl {
        Some(raw) => Some(parse_duration_seconds(raw)?),
        None => None,
    };

    let device_name = args.name.unwrap_or_else(default_device_name);
    let flow = detect_flow(args.no_browser || args.device);

    let client = ctx.public_client()?;
    // Only pin requested team_id on `/api/cli/auth/start` when explicitly passed via
    // `--team` / `RIVER_TEAM`; otherwise leave the browser account/team selector unlocked
    // so users on a team profile can re-login into a personal account or another team.
    let params = LoginParams {
        device_name,
        scope: args.scope,
        ttl_seconds,
        team_id: ctx.explicit_team,
        quiet: ctx.output.quiet,
    };

    let token_resp: AuthTokenResponse = match flow {
        AuthFlowKind::Browser => {
            run_browser_login(&client, &params, |url| {
                open::that(url).map_err(|err| err.to_string())
            })
            .await?
        }
        AuthFlowKind::Device => run_device_login(&client, &params).await?,
    };

    persist_login(ctx, &token_resp)?;

    let json_val = json!({
        "email": token_resp.email,
        "session_id": token_resp.session_id,
        "token_prefix": token_resp.token_prefix,
        "team_id": token_resp.team_id,
        "team_name": token_resp.team_name,
        "role": token_resp.role,
        "scope": token_resp.scope,
        "expires_at": token_resp.expires_at,
        "profile": ctx.resolved.profile,
        "console_url": ctx.resolved.origin,
    });

    ctx.output.emit_value(&json_val, || {
        println!("Signed in to {}", ctx.resolved.origin);
        println!("  Profile:    {}", ctx.resolved.profile);
        println!(
            "  Email:      {}",
            crate::output::sanitize_terminal_text(&token_resp.email)
        );
        if let Some(team_id) = token_resp.team_id {
            match token_resp.team_name.as_deref().filter(|n| !n.is_empty()) {
                Some(name) => println!(
                    "  Team:       {} ({team_id})",
                    crate::output::sanitize_terminal_text(name)
                ),
                None => println!("  Team:       {team_id}"),
            }
        } else {
            println!("  Account:    Personal account");
        }
        if let Some(role) = token_resp.role.as_deref().filter(|r| !r.is_empty()) {
            println!(
                "  Role:       {}",
                crate::output::sanitize_terminal_text(role)
            );
        }
        println!(
            "  Scope:      {}",
            crate::output::sanitize_terminal_text(&token_resp.scope)
        );
        println!("  Session ID: {}", token_resp.session_id);
        println!("  Expires At: {}", fmt_timestamp(token_resp.expires_at));
    })
}

async fn run_login_with_token(ctx: &mut AppContext) -> CliResult<()> {
    let mut input = String::new();
    io::stdin()
        .read_to_string(&mut input)
        .map_err(|err| CliError::io(format!("Failed to read token from stdin: {err}")))?;

    // Strictly reject rv_ / rvmk_ / malformed tokens before any network call.
    let token = validate_cli_token(&input)?;

    // Refuse sending an imported token to a non-default origin silently inherited
    // from config.toml or RIVER_CONSOLE_URL unless explicitly acknowledged.
    let declared_origin = env_cli_token_origin()?;
    check_imported_token_origin(
        &ctx.resolved.origin,
        ctx.console_url_from_cli,
        declared_origin.as_deref(),
    )?;

    let client = ConsoleClient::new(
        ctx.resolved.console_url.clone(),
        Some(token.clone()),
        ctx.explicit_team,
        ctx.output.verbose,
    )?;

    let me: WhoAmIResponse = client.get_json("/api/me").await?;
    if !me.authenticated {
        return Err(CliError::auth(
            "not_authenticated",
            "The provided token is not authenticated with River Console.",
            Some("Run 'river auth login' to obtain a fresh rvcli_ session token.".to_string()),
        ));
    }

    let session = me.cli_session.as_ref();
    let stored = StoredCredential {
        token,
        origin: ctx.resolved.origin.clone(),
        session_id: session.map(|s| s.session_id),
        token_prefix: session.map(|s| s.token_prefix.clone()),
        email: me.email.clone(),
        team_id: match session {
            Some(s) => s.team_id,
            None => ctx.explicit_team.or(ctx.resolved.team_id),
        },
        team_name: session.and_then(|s| s.team_name.clone()),
        role: session.and_then(|s| s.role.clone()),
        scope: session.map(|s| s.scope.clone()),
        expires_at: session.map(|s| s.expires_at),
    };

    let mut store = CredentialsStore::load(&ctx.config_dir)?;
    store.upsert_profile(&ctx.config_dir, &ctx.resolved.profile, stored.clone())?;

    ctx.config.profiles.insert(
        ctx.resolved.profile.clone(),
        ProfileConfig {
            console_url: ctx.resolved.origin.clone(),
            team_id: stored.team_id,
        },
    );
    ctx.config.save(&ctx.config_dir)?;

    let json_val = json!({
        "email": stored.email,
        "session_id": stored.session_id,
        "token_prefix": stored.token_prefix,
        "team_id": stored.team_id,
        "team_name": stored.team_name,
        "role": stored.role,
        "scope": stored.scope,
        "expires_at": stored.expires_at,
        "profile": ctx.resolved.profile,
        "console_url": ctx.resolved.origin,
    });

    ctx.output.emit_value(&json_val, || {
        println!(
            "Saved credentials for profile '{}' ({})",
            ctx.resolved.profile, ctx.resolved.origin
        );
        if let Some(email) = &stored.email {
            println!(
                "  Email:      {}",
                crate::output::sanitize_terminal_text(email)
            );
        }
        if let Some(team_id) = stored.team_id {
            match &stored.team_name {
                Some(name) => println!(
                    "  Team:       {} ({team_id})",
                    crate::output::sanitize_terminal_text(name)
                ),
                None => println!("  Team:       {team_id}"),
            }
        } else if session.is_some() {
            println!("  Account:    Personal account");
        }
        if let Some(role) = stored.role.as_deref().filter(|r| !r.is_empty()) {
            println!(
                "  Role:       {}",
                crate::output::sanitize_terminal_text(role)
            );
        }
        if let Some(scope) = &stored.scope {
            println!(
                "  Scope:      {}",
                crate::output::sanitize_terminal_text(scope)
            );
        }
        if let Some(exp) = stored.expires_at {
            println!("  Expires At: {}", fmt_timestamp(exp));
        }
    })
}

fn persist_login(ctx: &mut AppContext, resp: &AuthTokenResponse) -> CliResult<()> {
    let stored = StoredCredential {
        token: resp.token.clone(),
        origin: ctx.resolved.origin.clone(),
        session_id: Some(resp.session_id),
        token_prefix: Some(resp.token_prefix.clone()),
        email: Some(resp.email.clone()),
        team_id: resp.team_id,
        team_name: resp.team_name.clone(),
        role: resp.role.clone(),
        scope: Some(resp.scope.clone()),
        expires_at: Some(resp.expires_at),
    };

    let mut store = CredentialsStore::load(&ctx.config_dir)?;
    store.upsert_profile(&ctx.config_dir, &ctx.resolved.profile, stored)?;

    ctx.config.profiles.insert(
        ctx.resolved.profile.clone(),
        ProfileConfig {
            console_url: ctx.resolved.origin.clone(),
            team_id: resp.team_id,
        },
    );
    ctx.config.save(&ctx.config_dir)?;
    Ok(())
}

async fn run_logout(ctx: &AppContext, args: LogoutArgs) -> CliResult<()> {
    if args.local {
        let mut store = CredentialsStore::load(&ctx.config_dir)?;
        let removed = store.remove_profile(&ctx.config_dir, &ctx.resolved.profile)?;
        let out = json!({
            "profile": ctx.resolved.profile,
            "local_removed": removed,
            "remote_revoked": false,
        });
        return ctx.output.emit_value(&out, || {
            if removed {
                println!(
                    "Removed local credentials for profile '{}'.",
                    ctx.resolved.profile
                );
            } else {
                println!(
                    "No local credentials stored for profile '{}'.",
                    ctx.resolved.profile
                );
            }
        });
    }

    if args.all_members {
        ctx.output.confirm_destructive(
            "revoke CLI sessions for all members of this team",
            "Pass --yes to confirm revoking all team members' CLI sessions.",
        )?;
    }

    let (client, auth) = ctx.authed_client()?;
    if auth.source == TokenSource::ApiKeyEnv {
        return Err(CliError::usage(
            "no_cli_session",
            "No CLI session is active: the River CLI is using RIVER_API_KEY, which logout cannot revoke.",
            Some(
                "Unset RIVER_API_KEY to stop using it, or revoke the key on the API Keys page in River Console."
                    .to_string(),
            ),
        ));
    }

    let revoked_count: Option<u64> = if args.all {
        let req = RevokeAllRequest {
            all_members: args.all_members.then_some(true),
        };
        let resp: RevokeAllResponse = client
            .post_json("/api/cli/sessions/revoke-all", &req, true, true)
            .await
            .map_err(|err| add_logout_error_hint(err, true))?;
        Some(resp.revoked_count)
    } else {
        client
            .post_no_content("/api/cli/sessions/current/revoke")
            .await
            .map_err(|err| add_logout_error_hint(err, false))?;
        None
    };

    let local_removed = if auth.source == TokenSource::CredentialsFile {
        let mut store = CredentialsStore::load(&ctx.config_dir)?;
        store.remove_profile(&ctx.config_dir, &ctx.resolved.profile)?
    } else {
        false
    };

    let out = json!({
        "profile": ctx.resolved.profile,
        "remote_revoked": true,
        "revoked_count": revoked_count,
        "local_removed": local_removed,
        "token_source": auth.source,
    });

    ctx.output.emit_value(&out, || {
        if let Some(count) = revoked_count {
            println!("Revoked {count} CLI session(s).");
        } else {
            println!("Revoked current CLI session.");
        }
        if local_removed {
            println!(
                "Cleared local credentials for profile '{}'.",
                ctx.resolved.profile
            );
        } else if auth.source == TokenSource::Env {
            eprintln!(
                "Note: RIVER_CLI_TOKEN is set in your environment; unset it to finish signing out."
            );
        }
    })
}

fn add_logout_error_hint(mut err: CliError, all: bool) -> CliError {
    if err.http_status == Some(401) {
        err.hint = Some(
            "Session is already invalid or expired; stored credentials were preserved. Run 'river auth logout --local' to remove them."
                .to_string(),
        );
    } else if err.http_status == Some(403) && err.code == "insufficient_scope" {
        if all {
            err.message = format!(
                "Could not revoke CLI sessions on River Console ({}): sessions remain active server-side and local credentials were not removed.",
                err.message
            );
            err.hint = Some(
                "Read-only CLI sessions cannot revoke other sessions. Revoke sessions in River Console Settings (or with a full-scope session), and run 'river auth logout --local' only to clear the local token."
                    .to_string(),
            );
        } else {
            err.message = format!(
                "Could not revoke this read-only CLI session on River Console ({}): the token remains active server-side and local credentials were not removed.",
                err.message
            );
            err.hint = Some(
                "This Console version rejects server-side logout for read-only sessions. Revoke the session in River Console Settings (or with a full-scope session); 'river auth logout --local' removes only the local file and does not revoke the token on the server."
                    .to_string(),
            );
        }
    }
    err
}

async fn run_status(ctx: &AppContext) -> CliResult<()> {
    let (client, auth) = ctx.authed_client()?;
    if auth.source == TokenSource::ApiKeyEnv {
        return crate::commands::whoami::emit_api_key_identity(ctx, &client).await;
    }
    let me: WhoAmIResponse = client.get_json("/api/me").await?;

    if !me.authenticated {
        return Err(CliError::auth(
            "not_authenticated",
            "Session is not authenticated with River Console.",
            Some("Run 'river auth login' to authenticate.".to_string()),
        ));
    }

    let session = me.cli_session.as_ref();
    let stored = auth.stored.as_ref();

    let out = json!({
        "authenticated": me.authenticated,
        "authorized": me.authorized,
        "profile": ctx.resolved.profile,
        "console_url": ctx.resolved.origin,
        "token_source": auth.source,
        "email": me.email,
        "team_id": match session {
            Some(s) => s.team_id,
            None => auth.team_id,
        },
        "team_name": match session {
            Some(s) => s.team_name.as_deref(),
            None => stored.and_then(|s| s.team_name.as_deref()),
        },
        "role": match session {
            Some(s) => s.role.as_deref(),
            None => stored.and_then(|s| s.role.as_deref()),
        },
        "scope": session.map(|s| s.scope.as_str()).or_else(|| stored.and_then(|s| s.scope.as_deref())),
        "session_id": session.map(|s| s.session_id).or_else(|| stored.and_then(|s| s.session_id)),
        "token_prefix": session.map(|s| s.token_prefix.as_str()).or_else(|| stored.and_then(|s| s.token_prefix.as_deref())),
        "expires_at": session.map(|s| s.expires_at).or_else(|| stored.and_then(|s| s.expires_at)),
    });

    ctx.output.emit_value(&out, || {
        println!("Authenticated with {}", ctx.resolved.origin);
        println!("  Profile:      {}", ctx.resolved.profile);
        println!("  Token Source: {}", auth.source.label());
        println!("  Email:        {}", fmt_opt_str(me.email.as_deref()));
        if let Some(s) = session {
            if let Some(team_id) = s.team_id {
                match s.team_name.as_deref().filter(|n| !n.is_empty()) {
                    Some(name) => println!(
                        "  Team:         {} ({team_id})",
                        crate::output::sanitize_terminal_text(name)
                    ),
                    None => println!("  Team:         {team_id}"),
                }
            } else {
                println!("  Account:      Personal account");
            }
            if let Some(role) = s.role.as_deref().filter(|r| !r.is_empty()) {
                println!(
                    "  Role:         {}",
                    crate::output::sanitize_terminal_text(role)
                );
            }
            println!(
                "  Scope:        {}",
                crate::output::sanitize_terminal_text(&s.scope)
            );
            println!("  Token Prefix: {}", fmt_cli_token_prefix(&s.token_prefix));
            println!("  Session ID:   {}", s.session_id);
            println!("  Expires At:   {}", fmt_timestamp(s.expires_at));
        } else if let Some(tid) = auth.team_id {
            println!("  Team ID:      {tid}");
        }
    })
}

fn run_token(ctx: &AppContext) -> CliResult<()> {
    // Prevent accidental stdout leakage in non-interactive agent logs unless --yes is explicit.
    if !ctx.output.yes && (!io::stdout().is_terminal() || ctx.output.no_input) {
        return Err(CliError::usage(
            "token_output_requires_tty_or_yes",
            "Refusing to print raw session token to non-interactive stdout.",
            Some("Pass --yes to explicitly print the active rvcli_ session token.".to_string()),
        ));
    }

    let auth = ctx.resolve_auth()?;
    if auth.source == TokenSource::ApiKeyEnv {
        return Err(CliError::usage(
            "api_key_not_printed",
            "No CLI session is active, and the River CLI never prints the RIVER_API_KEY value.",
            Some("Run 'river auth login' to create a CLI session token.".to_string()),
        ));
    }
    let out = json!({
        "token": auth.token,
        "source": auth.source,
        "origin": ctx.resolved.origin,
    });
    ctx.output.emit_value(&out, || {
        println!("{}", auth.token);
    })
}

async fn run_sessions_list(ctx: &AppContext, args: SessionsListArgs) -> CliResult<()> {
    let (client, _) = ctx.authed_client()?;
    let query: Vec<(String, String)> = if args.all {
        vec![("all".to_string(), "true".to_string())]
    } else {
        Vec::new()
    };

    let raw: Value = client
        .get_json_with_query("/api/cli/sessions", &query)
        .await?;
    let parsed: SessionsListResponse = serde_json::from_value(raw.clone()).map_err(|err| {
        CliError::network(
            "invalid_response_json",
            format!("Unexpected /api/cli/sessions response shape: {err}"),
            None,
        )
    })?;

    ctx.output.emit_list(&raw, "sessions", || {
        if parsed.sessions.is_empty() {
            println!("No CLI sessions found.");
            return;
        }
        let now = Utc::now();
        let mut table = new_table(&[
            "ID",
            "Prefix",
            "Email",
            "Account",
            "Device",
            "Scope",
            "Status",
            "Expires At",
            "Last Used",
        ]);
        for s in &parsed.sessions {
            let status = if s.revoked_at.is_some() {
                "revoked"
            } else if s.expires_at <= now {
                "expired"
            } else if s.is_current {
                "current"
            } else {
                "active"
            };
            let account = match (s.team_id, s.team_name.as_deref().filter(|n| !n.is_empty())) {
                (Some(tid), Some(name)) => {
                    format!("{} ({tid})", crate::output::sanitize_terminal_text(name))
                }
                (Some(tid), None) => tid.to_string(),
                (None, _) => "Personal account".to_string(),
            };
            let device = match (&s.device_name, &s.os) {
                (Some(d), Some(os)) => format!("{d} ({os})"),
                (Some(d), None) => d.clone(),
                (None, Some(os)) => os.clone(),
                (None, None) => "-".to_string(),
            };
            table.add_row(vec![
                s.id.to_string(),
                fmt_cli_token_prefix(&s.token_prefix),
                s.email.clone(),
                account,
                device,
                s.scope.clone(),
                status.to_string(),
                s.expires_at.format("%Y-%m-%d %H:%M UTC").to_string(),
                s.last_used_at
                    .map(|t| t.format("%Y-%m-%d %H:%M UTC").to_string())
                    .unwrap_or_else(|| "-".to_string()),
            ]);
        }
        println!("{table}");
    })
}

async fn run_sessions_revoke(ctx: &AppContext, args: SessionsRevokeArgs) -> CliResult<()> {
    ctx.output.confirm_destructive(
        &format!("revoke CLI session {}", args.id),
        &format!("Pass --yes to confirm revoking CLI session {}.", args.id),
    )?;

    let (client, _) = ctx.authed_client()?;
    let path = format!("/api/cli/sessions/{}/revoke", args.id);
    client.post_no_content(&path).await?;

    let out = json!({
        "id": args.id,
        "revoked": true,
    });
    ctx.output.emit_value(&out, || {
        println!("Revoked CLI session {}.", args.id);
    })
}

fn default_device_name() -> String {
    hostname::get()
        .ok()
        .and_then(|s| s.into_string().ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown".to_string())
}
