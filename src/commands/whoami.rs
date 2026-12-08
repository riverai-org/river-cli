//! `river whoami` — show current authenticated identity, live role, pinned team, and session expiry.

use chrono::{DateTime, Utc};
use clap::Args;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::client::ConsoleClient;
use crate::commands::AppContext;
use crate::credentials::TokenSource;
use crate::error::{CliError, CliResult};
use crate::output::{fmt_cli_token_prefix, fmt_opt_str, fmt_timestamp};

#[derive(Debug, Args)]
#[command(
    about = "Show the authenticated user, live team role, pinned team, and CLI session expiry",
    long_about = "Show the authenticated user, live team role, pinned team, and CLI session expiry.\n\nWith RIVER_API_KEY instead of a CLI session, show the account the key reads (personal, or its team) after checking that the key is active.",
    after_help = "Examples:\n  river whoami\n  river whoami --json\n  river whoami --fields email,cli_session.team_id,cli_session.role"
)]
pub struct WhoAmIArgs {}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CliSessionInfo {
    pub session_id: Uuid,
    pub token_prefix: String,
    #[serde(default)]
    pub team_id: Option<Uuid>,
    #[serde(default)]
    pub team_name: Option<String>,
    #[serde(default)]
    pub role: Option<String>,
    pub scope: String,
    pub expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WhoAmIResponse {
    pub email: Option<String>,
    pub name: Option<String>,
    pub picture: Option<String>,
    pub authenticated: bool,
    pub authorized: bool,
    #[serde(default)]
    pub cli_session: Option<CliSessionInfo>,
}

/// Show which account a River API key from `RIVER_API_KEY` reads.
///
/// `/api/me` describes people, not keys, so this reads the key's wallet
/// balance instead: a key-readable request that proves the key is active and
/// names its team (`null` for a personal key). Nothing about the key itself
/// is printed.
pub async fn emit_api_key_identity(ctx: &AppContext, client: &ConsoleClient) -> CliResult<()> {
    let balance: Value = client.get_json("/api/billing/balance").await?;
    let team_id = balance.get("team_id").cloned().unwrap_or(Value::Null);
    let account = if team_id.is_null() {
        "personal"
    } else {
        "team"
    };
    let out = json!({
        "authenticated": true,
        "credential": "api_key",
        "token_source": TokenSource::ApiKeyEnv,
        "console_url": ctx.resolved.origin,
        "account": account,
        "team_id": team_id,
    });
    ctx.output.emit_value(&out, || {
        println!("Authenticated with {} using RIVER_API_KEY", ctx.resolved.origin);
        match team_id.as_str() {
            Some(team) => println!("Account:      team {team}"),
            None => println!("Account:      personal"),
        }
        println!(
            "Reads:        the endpoints River API keys can read (https://console.river.ai/llms.txt)"
        );
    })
}

pub async fn run(ctx: &AppContext, _args: WhoAmIArgs) -> CliResult<()> {
    let (client, auth) = ctx.authed_client()?;
    if auth.source == TokenSource::ApiKeyEnv {
        return emit_api_key_identity(ctx, &client).await;
    }
    let raw: Value = client.get_json("/api/me").await?;
    let parsed: WhoAmIResponse = serde_json::from_value(raw.clone()).map_err(|err| {
        CliError::network(
            "invalid_response_json",
            format!("Unexpected /api/me response shape: {err}"),
            None,
        )
    })?;

    if !parsed.authenticated {
        return Err(CliError::auth(
            "not_authenticated",
            "Current session is not authenticated.",
            Some("Run 'river auth login' to authenticate.".to_string()),
        ));
    }

    ctx.output.emit_value(&raw, || {
        println!("Email:        {}", fmt_opt_str(parsed.email.as_deref()));
        if let Some(name) = parsed.name.as_deref().filter(|s| !s.is_empty()) {
            println!(
                "Name:         {}",
                crate::output::sanitize_terminal_text(name)
            );
        }
        if let Some(s) = &parsed.cli_session {
            if let Some(role) = s.role.as_deref().filter(|r| !r.is_empty()) {
                println!(
                    "Role:         {}",
                    crate::output::sanitize_terminal_text(role)
                );
            }
            if let Some(team_id) = s.team_id {
                match s.team_name.as_deref().filter(|n| !n.is_empty()) {
                    Some(name) => println!(
                        "Team:         {} ({team_id})",
                        crate::output::sanitize_terminal_text(name)
                    ),
                    None => println!("Team:         {team_id}"),
                }
            } else {
                println!("Account:      Personal account");
            }
            println!(
                "Scope:        {}",
                crate::output::sanitize_terminal_text(&s.scope)
            );
            println!("Token Prefix: {}", fmt_cli_token_prefix(&s.token_prefix));
            println!("Session ID:   {}", s.session_id);
            println!("Expires At:   {}", fmt_timestamp(s.expires_at));
        } else {
            println!("Authorized:   {}", parsed.authorized);
        }
    })
}
