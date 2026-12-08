//! `river runs` — inspect training runs, requests, compute, mirrored metrics, and sessions.

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use clap::{Args, Subcommand, ValueEnum};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

use crate::commands::{AppContext, encode_path_segment};
use crate::credentials::TokenSource;
use crate::error::{CliError, CliResult};
use crate::output::{fmt_opt_str, fmt_opt_timestamp, fmt_timestamp, new_table};

#[derive(Debug, Args)]
#[command(
    about = "Inspect training runs, requests, compute, run metrics, and sessions",
    after_help = "Examples:\n  river runs list\n  river runs list --status active --model Qwen --limit 20 --json\n  river runs get <RUN_ID>\n  river runs requests <RUN_ID> --limit 50 --per-type\n  river runs compute <RUN_ID> --lookback-seconds 3600 --step-seconds 60\n  river runs metrics catalog <RUN_ID>\n  river runs metrics series <RUN_ID> --stream <STREAM_UUID> --metric loss\n  river runs metrics history <RUN_ID> --json\n  river runs sessions list --status active\n  river runs sessions get <SESSION_ID>\n\nCredentials: runs list/get/requests/compute/metrics and sessions list/get work with a CLI session (full or read-only) or, without one, a River API key in RIVER_API_KEY, which reads its own account."
)]
pub struct RunsArgs {
    #[command(subcommand)]
    pub command: RunsCommand,
}

#[derive(Debug, Subcommand)]
pub enum RunsCommand {
    /// Query training runs for the active team (POST /api/training/v2/runs/query)
    List(RunsListArgs),
    /// Show detailed status for one training run (GET /api/training/runs/{id})
    #[command(
        after_help = "Examples:\n  river runs get run_abc123\n  river runs get run_abc123 --json"
    )]
    Get(RunIdArgs),
    /// List async requests belonging to a training run (GET /api/training/runs/{id}/requests)
    Requests(RunRequestsArgs),
    /// Inspect sampling and forward/backward token throughput for a run (GET /api/training/runs/{id}/compute)
    Compute(RunComputeArgs),
    /// Read mirrored metric catalog, series, and history for a run
    Metrics(RunMetricsArgs),
    /// Inspect training sessions
    Sessions(RunSessionsArgs),
}

#[derive(Debug, Clone, Copy, Default, Serialize, ValueEnum)]
#[serde(rename_all = "snake_case")]
pub enum RunStatusFilter {
    #[default]
    All,
    Active,
    Inactive,
}

#[derive(Debug, Clone, Copy, Default, ValueEnum)]
pub enum SessionStatusFilter {
    #[default]
    All,
    Active,
}

impl SessionStatusFilter {
    fn as_str(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::Active => "active",
        }
    }
}

#[derive(Debug, Args)]
#[command(
    after_help = "Examples:\n  river runs list\n  river runs list --status active --user alice@example.com --limit 25\n  river runs list --query experiment=baseline --jsonl --fields training_run_id,base_model,status"
)]
pub struct RunsListArgs {
    /// Filter by run status (all, active, or inactive)
    #[arg(long, value_enum, default_value_t = RunStatusFilter::All)]
    pub status: RunStatusFilter,

    /// Case-insensitive substring filter on base model
    #[arg(long)]
    pub model: Option<String>,

    /// Filter by initiator email (repeatable; ORed)
    #[arg(long = "user")]
    pub users: Vec<String>,

    /// Case-insensitive substring search against session tag keys and values
    #[arg(long)]
    pub query: Option<String>,

    /// Maximum runs to return per page (1–200)
    #[arg(long, default_value_t = 50)]
    pub limit: i64,

    /// Pagination cursor returned as next_cursor from a previous page
    #[arg(long)]
    pub cursor: Option<String>,
}

#[derive(Debug, Args)]
pub struct RunIdArgs {
    /// Training run ID
    pub run_id: String,
}

#[derive(Debug, Args)]
#[command(
    after_help = "Examples:\n  river runs requests run_abc123\n  river runs requests run_abc123 --limit 25 --per-type --json"
)]
pub struct RunRequestsArgs {
    /// Training run ID
    pub run_id: String,

    /// Maximum requests to return (1–200)
    #[arg(long, default_value_t = 50)]
    pub limit: i64,

    /// Apply --limit separately to each request type
    #[arg(long)]
    pub per_type: bool,
}

#[derive(Debug, Args)]
#[command(
    after_help = "Examples:\n  river runs compute run_abc123\n  river runs compute run_abc123 --lookback-seconds 7200 --step-seconds 60\n  river runs compute run_abc123 --start 2026-12-04T00:00:00Z --end 2026-12-04T06:00:00Z --step-seconds 300 --json"
)]
pub struct RunComputeArgs {
    /// Training run ID
    pub run_id: String,

    /// Window start time (RFC 3339); overrides --lookback-seconds
    #[arg(long)]
    pub start: Option<String>,

    /// Optional window end time (RFC 3339; requires --start)
    #[arg(long)]
    pub end: Option<String>,

    /// Lookback window in seconds (60–604800; default 3600 when --start is omitted)
    #[arg(long)]
    pub lookback_seconds: Option<u32>,

    /// Display bucket size in seconds (5, 10, 15, 30, 60, 300, 900, or 3600)
    #[arg(long, default_value_t = 60)]
    pub step_seconds: u32,
}

#[derive(Debug, Args)]
#[command(
    about = "Read mirrored run metrics (catalog, series, history)",
    after_help = "Examples:\n  river runs metrics catalog <RUN_ID>\n  river runs metrics series <RUN_ID> --stream <STREAM_UUID> --metric train/loss\n  river runs metrics history <RUN_ID> --json"
)]
pub struct RunMetricsArgs {
    #[command(subcommand)]
    pub command: RunMetricsCommand,
}

#[derive(Debug, Subcommand)]
pub enum RunMetricsCommand {
    /// List mirrored metric streams and metric names (GET /api/training/runs/{id}/metric-catalog)
    Catalog(RunMetricCatalogArgs),
    /// Fetch one stream's metric series (GET /api/training/runs/{id}/metric-series)
    Series(RunMetricSeriesArgs),
    /// Fetch bulk metric history for a run (GET /api/training/runs/{id}/metric-history)
    #[command(
        after_help = "Examples:\n  river runs metrics history run_abc123\n  river runs metrics history run_abc123 --json"
    )]
    History(RunIdArgs),
}

#[derive(Debug, Args)]
#[command(
    after_help = "Examples:\n  river runs metrics catalog <RUN_ID>\n  river runs metrics catalog <RUN_ID> --limit 200 --json"
)]
pub struct RunMetricCatalogArgs {
    /// Training run ID
    pub run_id: String,

    /// Maximum metric entries to return (1–1000)
    #[arg(long)]
    pub limit: Option<usize>,

    /// Pagination cursor returned as next_cursor from a previous page
    #[arg(long)]
    pub cursor: Option<String>,
}

#[derive(Debug, Args)]
#[command(
    after_help = "Examples:\n  river runs metrics series <RUN_ID> --stream <STREAM_UUID> --metric train/loss\n  river runs metrics series <RUN_ID> --stream <STREAM_UUID> --metric train/loss --x history_step --x-min 0 --x-max 1000 --max-points 500 --json"
)]
pub struct RunMetricSeriesArgs {
    /// Training run ID
    pub run_id: String,

    /// Metric stream UUID (from `river runs metrics catalog`)
    #[arg(long = "stream", value_name = "UUID")]
    pub stream_id: Uuid,

    /// Exact metric name
    #[arg(long)]
    pub metric: String,

    /// X-axis (`history_step`, `wall_time`, `elapsed`, or `metric:<name>`)
    #[arg(long)]
    pub x: Option<String>,

    /// Lower bound on the x-axis
    #[arg(long, allow_hyphen_values = true)]
    pub x_min: Option<f64>,

    /// Upper bound on the x-axis
    #[arg(long, allow_hyphen_values = true)]
    pub x_max: Option<f64>,

    /// Maximum downsampled points to return (8–2000)
    #[arg(long)]
    pub max_points: Option<usize>,
}

#[derive(Debug, Args)]
#[command(
    about = "Inspect training sessions",
    after_help = "Examples:\n  river runs sessions list\n  river runs sessions list --status active --limit 20\n  river runs sessions get <SESSION_ID>"
)]
pub struct RunSessionsArgs {
    #[command(subcommand)]
    pub command: RunSessionsCommand,
}

#[derive(Debug, Subcommand)]
pub enum RunSessionsCommand {
    /// List training sessions (GET /api/training/sessions)
    List(SessionsListArgs),
    /// Show details and runs for one session (GET /api/training/sessions/{id})
    #[command(
        after_help = "Examples:\n  river runs sessions get sess_123\n  river runs sessions get sess_123 --json"
    )]
    Get(SessionIdArgs),
}

#[derive(Debug, Args)]
#[command(
    after_help = "Examples:\n  river runs sessions list\n  river runs sessions list --status active --limit 20 --json"
)]
pub struct SessionsListArgs {
    /// Maximum sessions to return (1–200)
    #[arg(long, default_value_t = 50)]
    pub limit: i64,

    /// Filter by status (all or active)
    #[arg(long, value_enum, default_value_t = SessionStatusFilter::All)]
    pub status: SessionStatusFilter,
}

#[derive(Debug, Args)]
pub struct SessionIdArgs {
    /// Training session ID
    pub session_id: String,
}

#[derive(Debug, Serialize)]
struct QueryTrainingRunsRequest {
    /// Always sent for a CLI session to match the session's team; omitted for a
    /// River API key without `--team`, which reads its own account.
    #[serde(skip_serializing_if = "Option::is_none")]
    team_id: Option<Uuid>,
    limit: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    cursor: Option<String>,
    status: RunStatusFilter,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    users: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    model: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    query: Option<String>,
}

#[derive(Debug, Deserialize)]
struct QueryTrainingRunsResponse {
    #[serde(default)]
    runs: Vec<QueryTrainingRunRow>,
    next_cursor: Option<String>,
}

#[derive(Debug, Deserialize)]
struct QueryTrainingRunRow {
    training_run_id: String,
    base_model: String,
    status: String,
    name: Option<String>,
    run_by: Option<Vec<String>>,
    created_at: DateTime<Utc>,
    last_seen: DateTime<Utc>,
}

#[derive(Debug, Deserialize)]
struct TrainingRunDetail {
    training_run_id: String,
    session_id: String,
    user_id: String,
    base_model: String,
    is_lora: bool,
    lora_rank: Option<i32>,
    created_at: DateTime<Utc>,
    last_request_time: DateTime<Utc>,
    run_by: Option<Vec<String>>,
    #[serde(default)]
    cell: String,
    name: Option<String>,
    pending_count: Option<i64>,
    completed_count: Option<i64>,
    failed_count: Option<i64>,
    latest_checkpoint_step: Option<i64>,
    worker_group_id: Option<String>,
    worker_lease_expires_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Deserialize)]
struct AsyncRequestRow {
    request_id: String,
    request_type: String,
    status: String,
    usage_tokens: Option<i64>,
    created_at: DateTime<Utc>,
    completed_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Deserialize)]
struct RunComputeResponse {
    step_seconds: u32,
    start: DateTime<Utc>,
    displayed_through: DateTime<Utc>,
    retention_days: u32,
    last_activity: Option<DateTime<Utc>>,
    #[serde(default)]
    sampling: Vec<RunSamplingSeries>,
    #[serde(default)]
    training: Vec<RunTrainingSeries>,
}

#[derive(Debug, Deserialize)]
struct RunSamplingSeries {
    model: String,
    #[serde(default)]
    buckets: Vec<RunSamplingBucket>,
}

#[derive(Debug, Deserialize)]
struct RunSamplingBucket {
    input_tokens: u64,
    cached_input_tokens: u64,
    output_tokens: u64,
    completions: u64,
}

#[derive(Debug, Deserialize)]
struct RunTrainingSeries {
    model: String,
    #[serde(default)]
    buckets: Vec<RunTrainingBucket>,
}

#[derive(Debug, Deserialize)]
struct RunTrainingBucket {
    input_tokens: f64,
}

#[derive(Debug, Deserialize)]
struct MetricCatalog {
    #[serde(default)]
    streams: Vec<MetricCatalogStream>,
    #[serde(default)]
    metrics: Vec<MetricCatalogEntry>,
    next_cursor: Option<String>,
}

#[derive(Debug, Deserialize)]
struct MetricCatalogStream {
    stream_id: Uuid,
    source: String,
    started_at: DateTime<Utc>,
}

#[derive(Debug, Deserialize)]
struct MetricCatalogEntry {
    stream_id: Uuid,
    name: String,
    default_x: String,
    hidden: bool,
}

#[derive(Debug, Deserialize)]
struct MetricEventSeries {
    stream_id: Uuid,
    metric: String,
    x: String,
    #[serde(default)]
    points: Vec<MetricEventSeriesPoint>,
    downsampled: bool,
    missing_x: u64,
}

#[derive(Debug, Deserialize)]
struct MetricEventSeriesPoint {
    x: f64,
    y: f64,
    history_step: u64,
    event_seq: u64,
    logged_at: DateTime<Utc>,
}

#[derive(Debug, Deserialize)]
struct MetricHistory {
    training_run_id: Uuid,
    fetched_at: DateTime<Utc>,
    #[serde(default)]
    streams: Vec<MetricHistoryStream>,
}

#[derive(Debug, Deserialize)]
struct MetricHistoryStream {
    stream_id: Uuid,
    source: String,
    #[serde(default)]
    metrics: Vec<Value>,
    #[serde(default)]
    events: Vec<Value>,
}

#[derive(Debug, Deserialize)]
struct SessionDetail {
    session_id: String,
    created_at: DateTime<Utc>,
    last_heartbeat: DateTime<Utc>,
    is_active: bool,
    #[serde(default)]
    cell: String,
    model_count: Option<i64>,
}

#[derive(Debug, Deserialize)]
struct SessionGetResponse {
    session: SessionRowView,
    #[serde(default)]
    training_runs: Vec<SessionTrainingRunRow>,
}

#[derive(Debug, Deserialize)]
struct SessionRowView {
    session_id: String,
    user_id: String,
    tags: Option<BTreeMap<String, Value>>,
    created_at: DateTime<Utc>,
    last_heartbeat: DateTime<Utc>,
    is_active: bool,
    #[serde(default)]
    cell: String,
}

#[derive(Debug, Deserialize)]
struct SessionTrainingRunRow {
    training_run_id: String,
    base_model: String,
    is_lora: bool,
    created_at: DateTime<Utc>,
}

pub async fn run(ctx: &AppContext, args: RunsArgs) -> CliResult<()> {
    match args.command {
        RunsCommand::List(list_args) => run_list(ctx, list_args).await,
        RunsCommand::Get(id_args) => run_get(ctx, id_args).await,
        RunsCommand::Requests(req_args) => run_requests(ctx, req_args).await,
        RunsCommand::Compute(comp_args) => run_compute(ctx, comp_args).await,
        RunsCommand::Metrics(metrics_args) => match metrics_args.command {
            RunMetricsCommand::Catalog(cat_args) => run_metric_catalog(ctx, cat_args).await,
            RunMetricsCommand::Series(ser_args) => run_metric_series(ctx, ser_args).await,
            RunMetricsCommand::History(hist_args) => run_metric_history(ctx, hist_args).await,
        },
        RunsCommand::Sessions(sess_args) => match sess_args.command {
            RunSessionsCommand::List(list_args) => run_sessions_list(ctx, list_args).await,
            RunSessionsCommand::Get(id_args) => run_sessions_get(ctx, id_args).await,
        },
    }
}

async fn run_list(ctx: &AppContext, args: RunsListArgs) -> CliResult<()> {
    let (client, auth) = ctx.authed_client()?;
    // A River API key reads its own account: the team is optional and, when
    // given, must be the key's own. A CLI session always names its team.
    let team_id = if auth.source == TokenSource::ApiKeyEnv {
        auth.team_id
    } else {
        Some(ctx.require_team_id(&auth, None)?)
    };

    let req = QueryTrainingRunsRequest {
        team_id,
        limit: args.limit,
        cursor: args.cursor,
        status: args.status,
        users: args.users,
        model: args.model,
        query: args.query,
    };

    let raw: Value = client
        .post_json("/api/training/v2/runs/query", &req, true, true)
        .await?;
    let parsed: QueryTrainingRunsResponse = serde_json::from_value(raw.clone()).map_err(|err| {
        CliError::network(
            "invalid_response_json",
            format!("Unexpected /api/training/v2/runs/query response shape: {err}"),
            None,
        )
    })?;

    ctx.output.emit_list(&raw, "runs", || {
        if parsed.runs.is_empty() {
            println!("No training runs found.");
            return;
        }
        let mut table = new_table(&[
            "Run ID",
            "Name",
            "Base Model",
            "Status",
            "Run By",
            "Created At",
            "Last Seen",
        ]);
        for r in &parsed.runs {
            let run_by = r
                .run_by
                .as_ref()
                .filter(|v| !v.is_empty())
                .map(|v| v.join(", "))
                .unwrap_or_else(|| "-".to_string());
            table.add_row(vec![
                r.training_run_id.clone(),
                fmt_opt_str(r.name.as_deref()).to_string(),
                r.base_model.clone(),
                r.status.clone(),
                run_by,
                r.created_at.format("%Y-%m-%d %H:%M UTC").to_string(),
                r.last_seen.format("%Y-%m-%d %H:%M UTC").to_string(),
            ]);
        }
        println!("{table}");
        if let Some(cursor) = &parsed.next_cursor {
            println!(
                "Next cursor: {}",
                crate::output::sanitize_terminal_text(cursor)
            );
        }
    })
}

async fn run_get(ctx: &AppContext, args: RunIdArgs) -> CliResult<()> {
    let run_id = encode_path_segment("run_id", &args.run_id)?;
    let (client, _) = ctx.authed_client()?;
    let path = format!("/api/training/runs/{run_id}");
    let raw: Value = client.get_json(&path).await?;
    let detail: TrainingRunDetail = serde_json::from_value(raw.clone()).map_err(|err| {
        CliError::network(
            "invalid_response_json",
            format!("Unexpected /api/training/runs/{{id}} response shape: {err}"),
            None,
        )
    })?;

    ctx.output.emit_value(&raw, || {
        println!(
            "Run ID:           {}",
            crate::output::sanitize_terminal_text(&detail.training_run_id)
        );
        println!("Name:             {}", fmt_opt_str(detail.name.as_deref()));
        println!(
            "Session ID:       {}",
            crate::output::sanitize_terminal_text(&detail.session_id)
        );
        println!(
            "Subject:          {}",
            crate::output::sanitize_terminal_text(&detail.user_id)
        );
        println!(
            "Base Model:       {}",
            crate::output::sanitize_terminal_text(&detail.base_model)
        );
        println!(
            "LoRA:             {}",
            match (detail.is_lora, detail.lora_rank) {
                (true, Some(rank)) => format!("yes (rank {rank})"),
                (true, None) => "yes".to_string(),
                (false, _) => "no".to_string(),
            }
        );
        println!(
            "Cell:             {}",
            fmt_opt_str(Some(detail.cell.as_str()))
        );
        if let Some(run_by) = detail.run_by.as_ref().filter(|v| !v.is_empty()) {
            let safe_run_by = run_by
                .iter()
                .map(|s| crate::output::sanitize_terminal_text(s))
                .collect::<Vec<_>>()
                .join(", ");
            println!("Run By:           {safe_run_by}");
        }
        println!(
            "Requests:         pending={} completed={} failed={}",
            detail.pending_count.unwrap_or(0),
            detail.completed_count.unwrap_or(0),
            detail.failed_count.unwrap_or(0)
        );
        if let Some(step) = detail.latest_checkpoint_step {
            println!("Latest Ckpt Step: {step}");
        }
        if let Some(wg) = detail.worker_group_id.as_deref() {
            println!(
                "Worker Group:     {}",
                crate::output::sanitize_terminal_text(wg)
            );
        }
        if let Some(exp) = detail.worker_lease_expires_at {
            println!("Worker Lease Exp: {}", fmt_timestamp(exp));
        }
        println!("Created At:       {}", fmt_timestamp(detail.created_at));
        println!(
            "Last Request:     {}",
            fmt_timestamp(detail.last_request_time)
        );
    })
}

async fn run_requests(ctx: &AppContext, args: RunRequestsArgs) -> CliResult<()> {
    let run_id = encode_path_segment("run_id", &args.run_id)?;
    let (client, _) = ctx.authed_client()?;
    let path = format!("/api/training/runs/{run_id}/requests");
    let mut query = vec![("limit".to_string(), args.limit.to_string())];
    if args.per_type {
        query.push(("per_type".to_string(), "true".to_string()));
    }
    let raw: Value = client.get_json_with_query(&path, &query).await?;
    let rows: Vec<AsyncRequestRow> = serde_json::from_value(raw.clone()).map_err(|err| {
        CliError::network(
            "invalid_response_json",
            format!("Unexpected /api/training/runs/{{id}}/requests response shape: {err}"),
            None,
        )
    })?;

    ctx.output.emit_list(&raw, "requests", || {
        if rows.is_empty() {
            println!("No requests found for run {}.", args.run_id);
            return;
        }
        let mut table = new_table(&[
            "Request ID",
            "Type",
            "Status",
            "Usage Tokens",
            "Created At",
            "Completed At",
        ]);
        for row in &rows {
            table.add_row(vec![
                row.request_id.clone(),
                row.request_type.clone(),
                row.status.clone(),
                row.usage_tokens
                    .map(|t| t.to_string())
                    .unwrap_or_else(|| "-".to_string()),
                row.created_at.format("%Y-%m-%d %H:%M:%S UTC").to_string(),
                row.completed_at
                    .map(|t| t.format("%Y-%m-%d %H:%M:%S UTC").to_string())
                    .unwrap_or_else(|| "-".to_string()),
            ]);
        }
        println!("{table}");
    })
}

async fn run_compute(ctx: &AppContext, args: RunComputeArgs) -> CliResult<()> {
    let run_id = encode_path_segment("run_id", &args.run_id)?;
    if args.end.is_some() && args.start.is_none() {
        return Err(CliError::usage(
            "invalid_window",
            "--end requires --start.",
            Some("Provide --start <RFC3339> together with --end <RFC3339>.".to_string()),
        ));
    }

    let mut query = vec![("step_seconds".to_string(), args.step_seconds.to_string())];
    if let Some(start) = args.start {
        query.push(("start".to_string(), start));
        if let Some(end) = args.end {
            query.push(("end".to_string(), end));
        }
    } else {
        let lookback = args.lookback_seconds.unwrap_or(3600);
        query.push(("lookback_seconds".to_string(), lookback.to_string()));
    }

    let (client, _) = ctx.authed_client()?;
    let path = format!("/api/training/runs/{run_id}/compute");
    let raw: Value = client.get_json_with_query(&path, &query).await?;
    let compute: RunComputeResponse = serde_json::from_value(raw.clone()).map_err(|err| {
        CliError::network(
            "invalid_response_json",
            format!("Unexpected /api/training/runs/{{id}}/compute response shape: {err}"),
            None,
        )
    })?;

    ctx.output.emit_value(&raw, || {
        println!("Run ID:            {}", args.run_id);
        println!("Step Seconds:      {}", compute.step_seconds);
        println!("Start:             {}", fmt_timestamp(compute.start));
        println!(
            "Displayed Through: {}",
            fmt_timestamp(compute.displayed_through)
        );
        println!("Retention Days:    {}", compute.retention_days);
        println!(
            "Last Activity:     {}",
            fmt_opt_timestamp(compute.last_activity, "-")
        );

        if !compute.sampling.is_empty() {
            println!();
            let mut table = new_table(&[
                "Sampling Model",
                "Buckets",
                "Completions",
                "Input Tokens",
                "Cached Input",
                "Output Tokens",
            ]);
            for s in &compute.sampling {
                let completions: u64 = s.buckets.iter().map(|b| b.completions).sum();
                let input: u64 = s.buckets.iter().map(|b| b.input_tokens).sum();
                let cached: u64 = s.buckets.iter().map(|b| b.cached_input_tokens).sum();
                let output: u64 = s.buckets.iter().map(|b| b.output_tokens).sum();
                table.add_row(vec![
                    s.model.clone(),
                    s.buckets.len().to_string(),
                    completions.to_string(),
                    input.to_string(),
                    cached.to_string(),
                    output.to_string(),
                ]);
            }
            println!("{table}");
        }

        if !compute.training.is_empty() {
            println!();
            let mut table = new_table(&["Training Model", "Buckets", "Input Tokens"]);
            for t in &compute.training {
                let tokens: f64 = t.buckets.iter().map(|b| b.input_tokens).sum();
                table.add_row(vec![
                    t.model.clone(),
                    t.buckets.len().to_string(),
                    format!("{tokens:.1}"),
                ]);
            }
            println!("{table}");
        }
    })
}

async fn run_metric_catalog(ctx: &AppContext, args: RunMetricCatalogArgs) -> CliResult<()> {
    let run_id = encode_path_segment("run_id", &args.run_id)?;
    let (client, _) = ctx.authed_client()?;
    let path = format!("/api/training/runs/{run_id}/metric-catalog");
    let mut query = Vec::new();
    if let Some(limit) = args.limit {
        query.push(("limit".to_string(), limit.to_string()));
    }
    if let Some(cursor) = args.cursor {
        query.push(("cursor".to_string(), cursor));
    }
    let raw: Value = client.get_json_with_query(&path, &query).await?;
    let catalog: MetricCatalog = serde_json::from_value(raw.clone()).map_err(|err| {
        CliError::network(
            "invalid_response_json",
            format!("Unexpected /api/training/runs/{{id}}/metric-catalog response shape: {err}"),
            None,
        )
    })?;

    ctx.output.emit_list(&raw, "metrics", || {
        println!("Streams: {}", catalog.streams.len());
        for stream in &catalog.streams {
            println!(
                "  {} ({}, started {})",
                stream.stream_id,
                crate::output::sanitize_terminal_text(&stream.source),
                fmt_timestamp(stream.started_at)
            );
        }
        if catalog.metrics.is_empty() {
            println!("No metrics found.");
            return;
        }
        println!();
        let mut table = new_table(&["Stream ID", "Metric", "Default X", "Hidden"]);
        for m in &catalog.metrics {
            table.add_row(vec![
                m.stream_id.to_string(),
                m.name.clone(),
                m.default_x.clone(),
                m.hidden.to_string(),
            ]);
        }
        println!("{table}");
        if let Some(cursor) = &catalog.next_cursor {
            println!(
                "Next cursor: {}",
                crate::output::sanitize_terminal_text(cursor)
            );
        }
    })
}

async fn run_metric_series(ctx: &AppContext, args: RunMetricSeriesArgs) -> CliResult<()> {
    let run_id = encode_path_segment("run_id", &args.run_id)?;
    let (client, _) = ctx.authed_client()?;
    let path = format!("/api/training/runs/{run_id}/metric-series");
    let mut query = vec![
        ("stream_id".to_string(), args.stream_id.to_string()),
        ("metric".to_string(), args.metric),
    ];
    if let Some(x) = args.x {
        query.push(("x".to_string(), x));
    }
    if let Some(x_min) = args.x_min {
        query.push(("x_min".to_string(), x_min.to_string()));
    }
    if let Some(x_max) = args.x_max {
        query.push(("x_max".to_string(), x_max.to_string()));
    }
    if let Some(max_points) = args.max_points {
        query.push(("max_points".to_string(), max_points.to_string()));
    }

    let raw: Value = client.get_json_with_query(&path, &query).await?;
    let series: MetricEventSeries = serde_json::from_value(raw.clone()).map_err(|err| {
        CliError::network(
            "invalid_response_json",
            format!("Unexpected /api/training/runs/{{id}}/metric-series response shape: {err}"),
            None,
        )
    })?;

    ctx.output.emit_list(&raw, "points", || {
        println!(
            "Metric: {} (stream {}, x={}, downsampled={}, missing_x={})",
            crate::output::sanitize_terminal_text(&series.metric),
            series.stream_id,
            crate::output::sanitize_terminal_text(&series.x),
            series.downsampled,
            series.missing_x
        );
        if series.points.is_empty() {
            println!("No points found.");
            return;
        }
        println!();
        let mut table = new_table(&["X", "Y", "Step", "Seq", "Logged At"]);
        for pt in &series.points {
            table.add_row(vec![
                format!("{}", pt.x),
                format!("{}", pt.y),
                pt.history_step.to_string(),
                pt.event_seq.to_string(),
                pt.logged_at.format("%Y-%m-%d %H:%M:%S UTC").to_string(),
            ]);
        }
        println!("{table}");
    })
}

async fn run_metric_history(ctx: &AppContext, args: RunIdArgs) -> CliResult<()> {
    let run_id = encode_path_segment("run_id", &args.run_id)?;
    let (client, _) = ctx.authed_client()?;
    let path = format!("/api/training/runs/{run_id}/metric-history");
    let raw: Value = client.get_json(&path).await?;
    let history: MetricHistory = serde_json::from_value(raw.clone()).map_err(|err| {
        CliError::network(
            "invalid_response_json",
            format!("Unexpected /api/training/runs/{{id}}/metric-history response shape: {err}"),
            None,
        )
    })?;

    ctx.output.emit_value(&raw, || {
        println!("Training Run ID: {}", history.training_run_id);
        println!("Fetched At:      {}", fmt_timestamp(history.fetched_at));
        if history.streams.is_empty() {
            println!("No metric streams found.");
            return;
        }
        println!();
        let mut table = new_table(&["Stream ID", "Source", "Metrics", "Events"]);
        for stream in &history.streams {
            table.add_row(vec![
                stream.stream_id.to_string(),
                stream.source.clone(),
                stream.metrics.len().to_string(),
                stream.events.len().to_string(),
            ]);
        }
        println!("{table}");
    })
}

async fn run_sessions_list(ctx: &AppContext, args: SessionsListArgs) -> CliResult<()> {
    let (client, _) = ctx.authed_client()?;
    let query = vec![
        ("limit".to_string(), args.limit.to_string()),
        ("status".to_string(), args.status.as_str().to_string()),
    ];
    let raw: Value = client
        .get_json_with_query("/api/training/sessions", &query)
        .await?;
    let rows: Vec<SessionDetail> = serde_json::from_value(raw.clone()).map_err(|err| {
        CliError::network(
            "invalid_response_json",
            format!("Unexpected /api/training/sessions response shape: {err}"),
            None,
        )
    })?;

    ctx.output.emit_list(&raw, "sessions", || {
        if rows.is_empty() {
            println!("No sessions found.");
            return;
        }
        let mut table = new_table(&[
            "Session ID",
            "Active",
            "Models",
            "Cell",
            "Created At",
            "Last Heartbeat",
        ]);
        for s in &rows {
            table.add_row(vec![
                s.session_id.clone(),
                if s.is_active { "yes" } else { "no" }.to_string(),
                s.model_count
                    .map(|c| c.to_string())
                    .unwrap_or_else(|| "-".to_string()),
                if s.cell.is_empty() {
                    "-".to_string()
                } else {
                    s.cell.clone()
                },
                s.created_at.format("%Y-%m-%d %H:%M UTC").to_string(),
                s.last_heartbeat.format("%Y-%m-%d %H:%M UTC").to_string(),
            ]);
        }
        println!("{table}");
    })
}

async fn run_sessions_get(ctx: &AppContext, args: SessionIdArgs) -> CliResult<()> {
    let session_id = encode_path_segment("session_id", &args.session_id)?;
    let (client, _) = ctx.authed_client()?;
    let path = format!("/api/training/sessions/{session_id}");
    let raw: Value = client.get_json(&path).await?;
    let detail: SessionGetResponse = serde_json::from_value(raw.clone()).map_err(|err| {
        CliError::network(
            "invalid_response_json",
            format!("Unexpected /api/training/sessions/{{id}} response shape: {err}"),
            None,
        )
    })?;

    ctx.output.emit_value(&raw, || {
        let s = &detail.session;
        println!(
            "Session ID:     {}",
            crate::output::sanitize_terminal_text(&s.session_id)
        );
        println!(
            "Subject:        {}",
            crate::output::sanitize_terminal_text(&s.user_id)
        );
        println!("Active:         {}", s.is_active);
        println!("Cell:           {}", fmt_opt_str(Some(s.cell.as_str())));
        println!("Created At:     {}", fmt_timestamp(s.created_at));
        println!("Last Heartbeat: {}", fmt_timestamp(s.last_heartbeat));
        if let Some(tags) = &s.tags
            && !tags.is_empty()
        {
            let formatted = tags
                .iter()
                .map(|(k, v)| {
                    format!(
                        "{}={}",
                        crate::output::sanitize_terminal_text(k),
                        crate::output::sanitize_terminal_text(&v.to_string())
                    )
                })
                .collect::<Vec<_>>()
                .join(", ");
            println!("Tags:           {formatted}");
        }
        if !detail.training_runs.is_empty() {
            println!();
            let mut table = new_table(&["Run ID", "Base Model", "LoRA", "Created At"]);
            for r in &detail.training_runs {
                table.add_row(vec![
                    r.training_run_id.clone(),
                    r.base_model.clone(),
                    r.is_lora.to_string(),
                    r.created_at.format("%Y-%m-%d %H:%M UTC").to_string(),
                ]);
            }
            println!("{table}");
        }
    })
}
