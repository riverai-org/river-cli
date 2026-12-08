//! `river keys` — inspect, revoke, and delete River API keys.
//!
//! Security exclusions:
//! - `keys create` is intentionally omitted and `POST /api/keys` is rejected by both
//!   `river api` and Console's CLI session policy: minting durable `rv_` API keys
//!   requires a browser session in River Console.
//! - `keys update` is intentionally omitted and `PUT /api/keys/{id}` is rejected for
//!   CLI sessions.

use chrono::{DateTime, Utc};
use clap::{Args, Subcommand, ValueEnum};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use uuid::Uuid;

use crate::commands::AppContext;
use crate::error::{CliError, CliResult};
use crate::output::{fmt_opt_str, fmt_opt_timestamp, fmt_timestamp, new_table};

const MIN_KEYS_LIMIT: i64 = 1;
const MAX_KEYS_LIMIT: i64 = 200;

#[derive(Debug, Args)]
#[command(
    about = "Inspect, revoke, and delete River API keys for the active team (create keys in Console)",
    after_help = "Examples:\n  river keys list\n  river keys list --status active --limit 25 --json\n  river keys get <KEY_ID>\n  river keys revoke <KEY_ID> --yes\n  river keys delete <KEY_ID> --yes"
)]
pub struct KeysArgs {
    #[command(subcommand)]
    pub command: KeysCommand,
}

#[derive(Debug, Subcommand)]
pub enum KeysCommand {
    /// List API keys via cursor-paginated query (POST /api/keys/query)
    List(KeysListArgs),
    /// Show metadata for one API key by ID
    #[command(
        after_help = "Examples:\n  river keys get 11111111-2222-3333-4444-555555555555\n  river keys get 11111111-2222-3333-4444-555555555555 --json"
    )]
    Get(KeyIdArgs),
    /// Revoke an active API key
    #[command(
        after_help = "Examples:\n  river keys revoke 11111111-2222-3333-4444-555555555555 --yes\n  river keys revoke 11111111-2222-3333-4444-555555555555 --yes --json"
    )]
    Revoke(KeyIdArgs),
    /// Permanently delete an API key
    #[command(
        after_help = "Examples:\n  river keys delete 11111111-2222-3333-4444-555555555555 --yes\n  river keys delete 11111111-2222-3333-4444-555555555555 --yes --json"
    )]
    Delete(KeyIdArgs),
}

#[derive(Debug, Clone, Copy, Serialize, ValueEnum)]
#[serde(rename_all = "snake_case")]
pub enum KeyStatusFilter {
    Active,
    Revoked,
}

#[derive(Debug, Args)]
#[command(
    after_help = "Examples:\n  river keys list\n  river keys list --status active --name prod\n  river keys list --jsonl --fields id,key_prefix,name,is_active"
)]
pub struct KeysListArgs {
    /// Maximum keys to return per page (1–200)
    #[arg(long, default_value_t = 50)]
    pub limit: i64,

    /// Pagination cursor returned as next_cursor from a previous page
    #[arg(long)]
    pub cursor: Option<String>,

    /// Filter by active or revoked status
    #[arg(long, value_enum)]
    pub status: Option<KeyStatusFilter>,

    /// Filter by whether the key is past its expiration (true or false)
    #[arg(long)]
    pub expired: Option<bool>,

    /// Case-insensitive substring filter on key name
    #[arg(long)]
    pub name: Option<String>,
}

#[derive(Debug, Args)]
pub struct KeyIdArgs {
    /// API key UUID
    pub id: Uuid,
}

#[derive(Debug, Serialize)]
struct QueryKeysRequest {
    limit: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    cursor: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    status: Option<KeyStatusFilter>,
    #[serde(skip_serializing_if = "Option::is_none")]
    expired: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<String>,
}

#[derive(Debug, Deserialize)]
struct QueryKeysResponse {
    keys: Vec<ApiKeyInfo>,
    next_cursor: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ApiKeyInfo {
    id: Uuid,
    key_prefix: String,
    name: String,
    description: Option<String>,
    owner_email: Option<String>,
    created_at: DateTime<Utc>,
    last_used_at: Option<DateTime<Utc>>,
    expires_at: Option<DateTime<Utc>>,
    is_active: bool,
}

pub async fn run(ctx: &AppContext, args: KeysArgs) -> CliResult<()> {
    match args.command {
        KeysCommand::List(list_args) => run_list(ctx, list_args).await,
        KeysCommand::Get(id_args) => run_get(ctx, id_args).await,
        KeysCommand::Revoke(id_args) => run_revoke(ctx, id_args).await,
        KeysCommand::Delete(id_args) => run_delete(ctx, id_args).await,
    }
}

async fn run_list(ctx: &AppContext, args: KeysListArgs) -> CliResult<()> {
    if !(MIN_KEYS_LIMIT..=MAX_KEYS_LIMIT).contains(&args.limit) {
        return Err(CliError::usage(
            "invalid_limit",
            format!(
                "--limit must be between {MIN_KEYS_LIMIT} and {MAX_KEYS_LIMIT} (got {}).",
                args.limit
            ),
            None,
        ));
    }

    let (client, _) = ctx.authed_client()?;
    let req = QueryKeysRequest {
        limit: args.limit,
        cursor: args.cursor,
        status: args.status,
        expired: args.expired,
        name: args.name,
    };

    let raw: Value = client
        .post_json("/api/keys/query", &req, true, true)
        .await?;
    let parsed: QueryKeysResponse = serde_json::from_value(raw.clone()).map_err(|err| {
        CliError::network(
            "invalid_response_json",
            format!("Unexpected /api/keys/query response shape: {err}"),
            None,
        )
    })?;

    ctx.output.emit_list(&raw, "keys", || {
        if parsed.keys.is_empty() {
            println!("No API keys found.");
            return;
        }
        let mut table = new_table(&[
            "ID",
            "Prefix",
            "Name",
            "Owner",
            "Status",
            "Expires At",
            "Last Used",
        ]);
        let now = Utc::now();
        for k in &parsed.keys {
            let status = human_key_status(k, now);
            table.add_row(vec![
                k.id.to_string(),
                k.key_prefix.clone(),
                k.name.clone(),
                fmt_opt_str(k.owner_email.as_deref()).to_string(),
                status.to_string(),
                k.expires_at
                    .map(|t| t.format("%Y-%m-%d %H:%M UTC").to_string())
                    .unwrap_or_else(|| "never".to_string()),
                k.last_used_at
                    .map(|t| t.format("%Y-%m-%d %H:%M UTC").to_string())
                    .unwrap_or_else(|| "-".to_string()),
            ]);
        }
        println!("{table}");
        if let Some(cursor) = &parsed.next_cursor {
            println!("Next cursor: {cursor}");
        }
    })
}

async fn run_get(ctx: &AppContext, args: KeyIdArgs) -> CliResult<()> {
    let (client, _) = ctx.authed_client()?;
    let path = format!("/api/keys/{}", args.id);
    let raw: Value = client.get_json(&path).await?;
    let key: ApiKeyInfo = serde_json::from_value(raw.clone()).map_err(|err| {
        CliError::network(
            "invalid_response_json",
            format!("Unexpected /api/keys/{{id}} response shape: {err}"),
            None,
        )
    })?;

    ctx.output.emit_value(&raw, || print_key_detail(&key))
}

async fn run_revoke(ctx: &AppContext, args: KeyIdArgs) -> CliResult<()> {
    ctx.output.confirm_destructive(
        &format!("revoke API key {}", args.id),
        &format!("Pass --yes to confirm revoking API key {}.", args.id),
    )?;

    let (client, _) = ctx.authed_client()?;
    let path = format!("/api/keys/{}/revoke", args.id);
    let raw: Value = client.post_empty_json(&path).await?;
    let key: ApiKeyInfo = serde_json::from_value(raw.clone()).map_err(|err| {
        CliError::network(
            "invalid_response_json",
            format!("Unexpected /api/keys/{{id}}/revoke response shape: {err}"),
            None,
        )
    })?;

    ctx.output.emit_value(&raw, || {
        println!("Revoked API key {} ({}).", key.id, key.name);
    })
}

async fn run_delete(ctx: &AppContext, args: KeyIdArgs) -> CliResult<()> {
    ctx.output.confirm_destructive(
        &format!("permanently delete API key {}", args.id),
        &format!("Pass --yes to confirm deleting API key {}.", args.id),
    )?;

    let (client, _) = ctx.authed_client()?;
    let path = format!("/api/keys/{}", args.id);
    let mut raw: Value = client.delete_json(&path).await?;
    if let Some(obj) = raw.as_object_mut() {
        obj.entry("id".to_string())
            .or_insert_with(|| Value::String(args.id.to_string()));
    } else {
        let mut map = Map::new();
        map.insert("id".to_string(), Value::String(args.id.to_string()));
        map.insert("deleted".to_string(), Value::Bool(true));
        raw = Value::Object(map);
    }

    ctx.output.emit_value(&raw, || {
        println!("Deleted API key {}.", args.id);
    })
}

fn human_key_status(key: &ApiKeyInfo, now: DateTime<Utc>) -> &'static str {
    if !key.is_active {
        "revoked"
    } else if key.expires_at.is_some_and(|exp| exp <= now) {
        "expired"
    } else {
        "active"
    }
}

fn print_key_detail(key: &ApiKeyInfo) {
    println!("ID:          {}", key.id);
    println!(
        "Name:        {}",
        crate::output::sanitize_terminal_text(&key.name)
    );
    println!(
        "Prefix:      {}",
        crate::output::sanitize_terminal_text(&key.key_prefix)
    );
    println!("Status:      {}", human_key_status(key, Utc::now()));
    println!("Owner:       {}", fmt_opt_str(key.owner_email.as_deref()));
    if let Some(desc) = key.description.as_deref().filter(|s| !s.is_empty()) {
        println!(
            "Description: {}",
            crate::output::sanitize_terminal_text(desc)
        );
    }
    println!("Created At:  {}", fmt_timestamp(key.created_at));
    println!("Last Used:   {}", fmt_opt_timestamp(key.last_used_at, "-"));
    println!(
        "Expires At:  {}",
        fmt_opt_timestamp(key.expires_at, "never")
    );
}
