//! `river audit` — inspect and export the team's Activity / Audit log (Owner-only).

use chrono::{DateTime, SecondsFormat, Utc};
use clap::{Args, Subcommand};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::commands::{AppContext, open_export_writer};
use crate::error::{CliError, CliResult};
use crate::output::{fmt_opt_str, fmt_timestamp, new_table};

pub const EXPORT_TRUNCATED_HEADER: &str = "x-river-export-truncated";

const MIN_AUDIT_LIMIT: i64 = 1;
const MAX_AUDIT_LIMIT: i64 = 200;

#[derive(Debug, Args)]
#[command(
    about = "Inspect and export the team audit log (Owner-only)",
    after_help = "Examples:\n  river audit list\n  river audit list --actor alice@example.com --action api_key.revoke --limit 25\n  river audit list --resource team_member --from 2026-12-01T00:00:00Z --jsonl\n  river audit export --from 2026-12-01T00:00:00Z --out audit.csv\n  river audit export --resource api_key --out -"
)]
pub struct AuditArgs {
    #[command(subcommand)]
    pub command: AuditCommand,
}

#[derive(Debug, Subcommand)]
pub enum AuditCommand {
    /// List audit events newest first (GET /api/audit/events)
    List(AuditListArgs),
    /// Export matching audit events as CSV (GET /api/audit/events.csv)
    Export(AuditExportArgs),
}

#[derive(Debug, Clone, Args)]
pub struct AuditFilterArgs {
    /// Filter by actor email or API key ID
    #[arg(long, value_name = "EMAIL|ID")]
    pub actor: Option<String>,

    /// Filter by actor kind (user, api_key, management_key, operator, service)
    #[arg(long, value_name = "KIND")]
    pub actor_type: Option<String>,

    /// Filter by target resource type (e.g. api_key, team_member, billing)
    #[arg(long, value_name = "TYPE")]
    pub resource: Option<String>,

    /// Filter by action in <resource>.<verb> format (e.g. api_key.revoke)
    #[arg(long, value_name = "RESOURCE.VERB")]
    pub action: Option<String>,

    /// Filter by target resource ID
    #[arg(long, value_name = "ID")]
    pub target: Option<String>,

    /// Include events at or after this RFC3339 timestamp
    #[arg(long, value_name = "RFC3339")]
    pub from: Option<String>,

    /// Include events strictly before this RFC3339 timestamp
    #[arg(long, value_name = "RFC3339")]
    pub to: Option<String>,
}

#[derive(Debug, Args)]
#[command(
    after_help = "Examples:\n  river audit list\n  river audit list --actor-type user --limit 100\n  river audit list --action api_key.create --from 2026-12-01T00:00:00Z --to 2026-12-05T00:00:00Z\n  river audit list --cursor <NEXT_CURSOR> --jsonl --fields occurred_at,action,actor.email"
)]
pub struct AuditListArgs {
    #[command(flatten)]
    pub filters: AuditFilterArgs,

    /// Maximum events per page (1–200)
    #[arg(long, default_value_t = 50)]
    pub limit: i64,

    /// Pagination cursor returned as next_cursor from a previous page
    #[arg(long, value_name = "CURSOR")]
    pub cursor: Option<String>,
}

#[derive(Debug, Args)]
#[command(
    after_help = "Examples:\n  river audit export --out audit.csv\n  river audit export --from 2026-12-01T00:00:00Z --to 2026-12-05T00:00:00Z --out dec-audit.csv\n  river audit export --resource api_key --out -"
)]
pub struct AuditExportArgs {
    #[command(flatten)]
    pub filters: AuditFilterArgs,

    /// Output CSV file path, or '-' to write raw CSV to stdout
    #[arg(long, value_name = "FILE|-")]
    pub out: String,
}

#[derive(Debug, Deserialize)]
struct AuditEventsPage {
    events: Vec<AuditEventView>,
    next_cursor: Option<String>,
    searched_back_to: Option<DateTime<Utc>>,
}

#[derive(Debug, Deserialize)]
struct AuditEventView {
    occurred_at: DateTime<Utc>,
    action: String,
    outcome: String,
    actor: AuditActorView,
    target: AuditTargetView,
    request_id: Option<String>,
}

#[derive(Debug, Deserialize)]
struct AuditActorView {
    kind: String,
    email: Option<String>,
    id: Option<String>,
    role: Option<String>,
    on_behalf_of: Option<String>,
}

#[derive(Debug, Deserialize)]
struct AuditTargetView {
    kind: String,
    id: Option<String>,
    label: Option<String>,
}

pub async fn run(ctx: &AppContext, args: AuditArgs) -> CliResult<()> {
    match args.command {
        AuditCommand::List(list_args) => run_list(ctx, list_args).await,
        AuditCommand::Export(export_args) => run_export(ctx, export_args).await,
    }
}

async fn run_list(ctx: &AppContext, args: AuditListArgs) -> CliResult<()> {
    if !(MIN_AUDIT_LIMIT..=MAX_AUDIT_LIMIT).contains(&args.limit) {
        return Err(CliError::usage(
            "invalid_limit",
            format!(
                "--limit must be between {MIN_AUDIT_LIMIT} and {MAX_AUDIT_LIMIT} (got {}).",
                args.limit
            ),
            None,
        ));
    }

    let mut query = build_filter_query(&args.filters)?;
    query.push(("limit".to_string(), args.limit.to_string()));
    if let Some(cursor) = args.cursor {
        query.push(("cursor".to_string(), cursor));
    }

    let (client, _) = ctx.authed_client()?;
    let raw: Value = client
        .get_json_with_query("/api/audit/events", &query)
        .await?;
    let page: AuditEventsPage = serde_json::from_value(raw.clone()).map_err(|err| {
        CliError::network(
            "invalid_response_json",
            format!("Unexpected /api/audit/events response shape: {err}"),
            None,
        )
    })?;

    ctx.output.emit_list(&raw, "events", || {
        if page.events.is_empty() {
            println!("No audit events found.");
        } else {
            let mut table = new_table(&[
                "Occurred At",
                "Action",
                "Outcome",
                "Actor",
                "Target",
                "Request ID",
            ]);
            for ev in &page.events {
                table.add_row(vec![
                    ev.occurred_at.format("%Y-%m-%d %H:%M:%S UTC").to_string(),
                    ev.action.clone(),
                    ev.outcome.clone(),
                    format_actor(&ev.actor),
                    format_target(&ev.target),
                    fmt_opt_str(ev.request_id.as_deref()).to_string(),
                ]);
            }
            println!("{table}");
        }
        if let Some(searched) = page.searched_back_to {
            println!(
                "Searched back to: {} (pass --cursor to continue searching older events)",
                fmt_timestamp(searched)
            );
        }
        if let Some(cursor) = &page.next_cursor {
            println!(
                "Next cursor: {}",
                crate::output::sanitize_terminal_text(cursor)
            );
        }
    })
}

async fn run_export(ctx: &AppContext, args: AuditExportArgs) -> CliResult<()> {
    let to_stdout = args.out == "-";
    if to_stdout && ctx.output.is_json_mode() {
        return Err(CliError::usage(
            "incompatible_output_flags",
            "Cannot combine '--out -' with --json, --jsonl, or --fields because raw CSV is written to stdout.",
            Some("Pass '--out <file.csv>' to receive JSON metadata on stdout.".to_string()),
        ));
    }

    let query = build_filter_query(&args.filters)?;
    let (client, _) = ctx.authed_client()?;
    let out_target = args.out.clone();

    let streamed = client
        .stream_get_to_writer("/api/audit/events.csv", &query, move |_headers| {
            open_export_writer(&out_target)
        })
        .await?;

    let truncated = is_export_truncated(&streamed.headers);
    if truncated {
        eprintln!(
            "Warning: audit export was truncated (server row or scan-window limit reached); narrow --from/--to or filters to export older events."
        );
    }

    if to_stdout {
        return Ok(());
    }

    let summary = json!({
        "path": args.out,
        "bytes": streamed.bytes_written,
        "truncated": truncated,
    });
    ctx.output.emit_value(&summary, || {
        if !ctx.output.quiet {
            println!(
                "Exported audit events ({} bytes) to {}.",
                streamed.bytes_written, args.out
            );
        }
    })
}

fn build_filter_query(filters: &AuditFilterArgs) -> CliResult<Vec<(String, String)>> {
    let from = filters
        .from
        .as_deref()
        .map(|s| parse_rfc3339("from", s))
        .transpose()?;
    let to = filters
        .to
        .as_deref()
        .map(|s| parse_rfc3339("to", s))
        .transpose()?;

    if let (Some(from_dt), Some(to_dt)) = (from, to)
        && to_dt <= from_dt
    {
        return Err(CliError::usage(
            "invalid_range",
            "--to must be after --from.",
            None,
        ));
    }

    let mut query = Vec::new();
    if let Some(ref actor) = filters.actor {
        query.push(("actor".to_string(), actor.clone()));
    }
    if let Some(ref actor_type) = filters.actor_type {
        query.push(("actor_type".to_string(), actor_type.clone()));
    }
    if let Some(ref resource) = filters.resource {
        query.push(("resource".to_string(), resource.clone()));
    }
    if let Some(ref action) = filters.action {
        query.push(("action".to_string(), action.clone()));
    }
    if let Some(ref target) = filters.target {
        query.push(("target".to_string(), target.clone()));
    }
    if let Some(from_dt) = from {
        query.push((
            "from".to_string(),
            from_dt.to_rfc3339_opts(SecondsFormat::AutoSi, true),
        ));
    }
    if let Some(to_dt) = to {
        query.push((
            "to".to_string(),
            to_dt.to_rfc3339_opts(SecondsFormat::AutoSi, true),
        ));
    }
    Ok(query)
}

fn parse_rfc3339(flag: &str, raw: &str) -> CliResult<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(raw.trim())
        .map(|dt| dt.with_timezone(&Utc))
        .map_err(|err| {
            CliError::usage(
                format!("invalid_{flag}"),
                format!("Invalid RFC3339 timestamp for --{flag} '{raw}': {err}"),
                Some("Example: 2026-12-04T00:00:00Z".to_string()),
            )
        })
}

fn is_export_truncated(headers: &reqwest::header::HeaderMap) -> bool {
    headers
        .get(EXPORT_TRUNCATED_HEADER)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|raw| {
            let trimmed = raw.trim();
            trimmed.eq_ignore_ascii_case("true") || trimmed == "1"
        })
}

fn format_actor(actor: &AuditActorView) -> String {
    if actor.kind == "operator" {
        return match actor.on_behalf_of.as_deref().filter(|s| !s.is_empty()) {
            Some(who) => format!("River support (as {who})"),
            None => "River support".to_string(),
        };
    }
    let identity = actor
        .email
        .as_deref()
        .filter(|s| !s.is_empty())
        .or_else(|| actor.id.as_deref().filter(|s| !s.is_empty()))
        .unwrap_or(actor.kind.as_str());
    match actor.role.as_deref().filter(|s| !s.is_empty()) {
        Some(role) => format!("{identity} ({role})"),
        None => format!("{identity} [{}]", actor.kind),
    }
}

fn format_target(target: &AuditTargetView) -> String {
    let detail = target
        .label
        .as_deref()
        .filter(|s| !s.is_empty())
        .or_else(|| target.id.as_deref().filter(|s| !s.is_empty()));
    match detail {
        Some(d) => format!("{}:{d}", target.kind),
        None => target.kind.clone(),
    }
}
