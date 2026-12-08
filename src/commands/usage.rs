//! `river usage` — token usage analytics, live River Metrics telemetry, and per-request gzipped CSV exports.
//!
//! Security invariants:
//! - Signed export downloads (`file.url`) use `client::download_signed_url`, which validates
//!   `https://` (or explicit loopback) and NEVER sends `Authorization` or `X-River-Team` headers.

use std::io::IsTerminal;
use std::path::PathBuf;
use std::time::Duration;

use chrono::{DateTime, NaiveDate, SecondsFormat, SubsecRound, Utc};
use clap::{Args, Subcommand, ValueEnum};
use indicatif::{ProgressBar, ProgressStyle};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::client::{download_signed_url, is_loopback_url};
use crate::commands::AppContext;
use crate::config::parse_duration_seconds;
use crate::error::{CliError, CliResult};
use crate::output::{SafeTable, fmt_opt_str, fmt_timestamp, new_table, sanitize_terminal_text};

const MIN_USAGE_DAYS: i32 = 1;
const MAX_USAGE_DAYS: i32 = 365;
const MIN_AGGREGATE_LIMIT: usize = 1;
const MAX_AGGREGATE_LIMIT: usize = 20;

const ALLOWED_LIVE_STEPS: [u64; 8] = [5, 10, 15, 30, 60, 300, 900, 3600];
const AUTO_LIVE_STEPS: [u64; 4] = [60, 300, 900, 3600];
const MIN_LOOKBACK_SECONDS: u64 = 60;
const MAX_LOOKBACK_SECONDS: u64 = 32 * 86_400;
const MAX_LIVE_BUCKETS: u64 = 1_500;

#[derive(Debug, Args)]
#[command(
    about = "Inspect token usage, grouped rollups, live inference telemetry, and per-request exports",
    after_help = "Examples:\n  river usage summary --days 7\n  river usage aggregate --from 2026-11-01T00:00:00Z --to 2026-12-01T00:00:00Z --group model --tz America/Los_Angeles\n  river usage by-model --days 30\n  river usage by-key --days 14 --jsonl\n  river usage timeseries --days 30 --tz UTC\n  river usage live --lookback 1h --step 1m\n  river usage errors --lookback 6h --step 5m\n  river usage latency --start 2026-12-04T00:00:00Z --end 2026-12-04T06:00:00Z --step 5m\n  river usage exports list\n  river usage exports create --start 2026-12-01T00:00:00Z --end 2026-12-02T00:00:00Z --wait --out usage.csv.gz\n  river usage exports download <EXPORT_ID> --out usage.csv.gz --resume\n  river usage exports delete <EXPORT_ID> --yes\n\nCredentials: every usage read and export works with a CLI session (full or read-only) or, without one, a River API key in RIVER_API_KEY, which reads its own account. Creating or deleting an export needs a full-scope session or a key."
)]
pub struct UsageArgs {
    #[command(subcommand)]
    pub command: UsageCommand,
}

#[derive(Debug, Subcommand)]
pub enum UsageCommand {
    /// Show aggregated token, GPU-hour, cost, and checkpoint storage summary
    #[command(
        after_help = "Examples:\n  river usage summary\n  river usage summary --days 7 --json\n  river usage summary --days 30 --fields total_tokens,total_cost_usd"
    )]
    Summary(UsageDaysArgs),
    /// Show time-bucketed usage grouped by model, key, or user (GET /api/usage/aggregate)
    Aggregate(UsageAggregateArgs),
    /// Show token and cost breakdown by model and event type
    #[command(
        name = "by-model",
        after_help = "Examples:\n  river usage by-model\n  river usage by-model --days 30 --jsonl --fields model_name,total_tokens,cost_usd"
    )]
    ByModel(UsageDaysArgs),
    /// Show token and request breakdown by API key
    #[command(
        name = "by-key",
        after_help = "Examples:\n  river usage by-key\n  river usage by-key --days 14 --jsonl --fields key_name,total_tokens,request_count"
    )]
    ByKey(UsageDaysArgs),
    /// Show daily token usage time series
    Timeseries(UsageTimeseriesArgs),
    /// Show live per-model inference token counts from River Metrics
    #[command(
        after_help = "Examples:\n  river usage live --lookback 1h --step 1m\n  river usage live --start 2026-12-04T00:00:00Z --end 2026-12-04T06:00:00Z --step 5m --json"
    )]
    Live(LiveWindowArgs),
    /// Show live inference request outcome / error counts from River Metrics
    #[command(
        after_help = "Examples:\n  river usage errors --lookback 6h --step 5m\n  river usage errors --lookback 6h --step 5m --json"
    )]
    Errors(LiveWindowArgs),
    /// Show live inference latency percentiles (TTFT, decode, E2E) from River Metrics
    #[command(
        after_help = "Examples:\n  river usage latency --lookback 1h --step 1m\n  river usage latency --start 2026-12-04T00:00:00Z --end 2026-12-04T06:00:00Z --step 5m --json"
    )]
    Latency(LiveWindowArgs),
    /// Create, inspect, download, and delete per-request gzipped CSV usage exports
    Exports(ExportsArgs),
}

#[derive(Debug, Args)]
pub struct UsageDaysArgs {
    /// Rolling lookback window in days (1–365; Console default is 30)
    #[arg(long)]
    pub days: Option<i32>,
}

#[derive(Debug, Args)]
#[command(
    after_help = "Examples:\n  river usage timeseries --days 14\n  river usage timeseries --days 30 --tz America/Los_Angeles --jsonl"
)]
pub struct UsageTimeseriesArgs {
    /// Rolling lookback window in days (1–365; Console default is 30)
    #[arg(long)]
    pub days: Option<i32>,

    /// IANA time zone for calendar day boundaries (e.g. America/Los_Angeles; default UTC)
    #[arg(long, value_name = "IANA")]
    pub tz: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum UsageGroupArg {
    Model,
    Key,
    User,
}

impl UsageGroupArg {
    const fn as_wire_str(self) -> &'static str {
        match self {
            Self::Model => "model",
            Self::Key => "key",
            Self::User => "user",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum UsageBucketArg {
    Day,
    Week,
    Month,
}

impl UsageBucketArg {
    const fn as_wire_str(self) -> &'static str {
        match self {
            Self::Day => "day",
            Self::Week => "week",
            Self::Month => "month",
        }
    }
}

#[derive(Debug, Args)]
#[command(
    after_help = "Examples:\n  river usage aggregate --from 2026-11-01T00:00:00Z --to 2026-12-01T00:00:00Z\n  river usage aggregate --from 2026-11-01T00:00:00Z --to 2026-12-01T00:00:00Z --group key --bucket week --tz America/New_York --limit 10\n  river usage aggregate --json"
)]
pub struct UsageAggregateArgs {
    /// Inclusive window start (RFC3339; defaults to 30 days before --to)
    #[arg(long, visible_alias = "start", value_name = "RFC3339")]
    pub from: Option<String>,

    /// Exclusive window end (RFC3339; defaults to current UTC time)
    #[arg(long, visible_alias = "end", value_name = "RFC3339")]
    pub to: Option<String>,

    /// Dimension to group each bucket by (model, key, or user)
    #[arg(long, value_enum, default_value_t = UsageGroupArg::Model)]
    pub group: UsageGroupArg,

    /// Bucket granularity (day, week, or month; server defaults to day)
    #[arg(long, value_enum)]
    pub bucket: Option<UsageBucketArg>,

    /// IANA time zone for bucket boundaries (e.g. America/Los_Angeles; default UTC)
    #[arg(long, value_name = "IANA")]
    pub tz: Option<String>,

    /// Maximum top series before folding the remainder into Other (1–20; server default 8)
    #[arg(long)]
    pub limit: Option<usize>,
}

#[derive(Debug, Args)]
pub struct LiveWindowArgs {
    /// Rolling lookback duration (e.g. 15m, 1h, 24h, 7d; 60s to 32d; default 1h when --start omitted)
    #[arg(long, value_name = "DURATION", conflicts_with_all = ["start", "end"])]
    pub lookback: Option<String>,

    /// Fixed window start timestamp (RFC3339)
    #[arg(long, value_name = "RFC3339", conflicts_with = "lookback")]
    pub start: Option<String>,

    /// Optional fixed window end timestamp (RFC3339; requires --start)
    #[arg(
        long,
        value_name = "RFC3339",
        requires = "start",
        conflicts_with = "lookback"
    )]
    pub end: Option<String>,

    /// Bucket step duration (5s, 10s, 15s, 30s, 1m, 5m, 15m, or 1h; auto-selected if omitted)
    #[arg(long, value_name = "DURATION")]
    pub step: Option<String>,
}

#[derive(Debug, Args)]
#[command(
    about = "Manage asynchronous per-request gzipped CSV usage exports",
    after_help = "Examples:\n  river usage exports list\n  river usage exports get <EXPORT_ID>\n  river usage exports create --start 2026-12-01T00:00:00Z --end 2026-12-02T00:00:00Z --wait --out usage.csv.gz\n  river usage exports download <EXPORT_ID> --out usage.csv.gz --resume\n  river usage exports delete <EXPORT_ID> --yes"
)]
pub struct ExportsArgs {
    #[command(subcommand)]
    pub command: ExportsCommand,
}

#[derive(Debug, Subcommand)]
pub enum ExportsCommand {
    /// List recent per-request usage exports (newest first)
    #[command(
        after_help = "Examples:\n  river usage exports list\n  river usage exports list --json\n  river usage exports list --jsonl --fields id,status"
    )]
    List,
    /// Show status, progress, and fresh signed download URL for one export
    #[command(
        after_help = "Examples:\n  river usage exports get 11111111-2222-3333-4444-555555555555\n  river usage exports get 11111111-2222-3333-4444-555555555555 --json"
    )]
    Get(ExportIdArgs),
    /// Request a new per-request usage export (optionally wait and download)
    Create(ExportCreateArgs),
    /// Download a ready export's gzipped CSV using a fresh signed URL (credential-free, resumable)
    Download(ExportDownloadArgs),
    /// Cancel an in-progress export or permanently delete a finished export
    #[command(
        after_help = "Examples:\n  river usage exports delete 11111111-2222-3333-4444-555555555555 --yes\n  river usage exports delete 11111111-2222-3333-4444-555555555555 --yes --json"
    )]
    Delete(ExportIdArgs),
}

#[derive(Debug, Args)]
pub struct ExportIdArgs {
    /// Usage export UUID
    pub id: Uuid,
}

#[derive(Debug, Args)]
#[command(
    after_help = "Examples:\n  river usage exports create --start 2026-12-01T00:00:00Z --end 2026-12-02T00:00:00Z\n  river usage exports create --start 2026-12-01T00:00:00Z --end 2026-12-02T00:00:00Z --wait --poll-interval 2s\n  river usage exports create --start 2026-12-01T00:00:00Z --end 2026-12-02T00:00:00Z --wait --out usage.csv.gz"
)]
pub struct ExportCreateArgs {
    /// Inclusive export range start (RFC3339, at most 365 days ago)
    #[arg(long, value_name = "RFC3339")]
    pub start: String,

    /// Exclusive export range end (RFC3339, not in the future)
    #[arg(long, value_name = "RFC3339")]
    pub end: String,

    /// Poll until the export finishes (ready, failed, or cancelled)
    #[arg(long)]
    pub wait: bool,

    /// Interval between status polls while waiting (e.g. 500ms, 2s, 5s; default 5s)
    #[arg(long, default_value = "5s", value_name = "DURATION")]
    pub poll_interval: String,

    /// Destination path to download the finished gzipped CSV file (implies --wait)
    #[arg(long, value_name = "PATH")]
    pub out: Option<PathBuf>,
}

#[derive(Debug, Args)]
#[command(
    after_help = "Examples:\n  river usage exports download 11111111-2222-3333-4444-555555555555 --out usage.csv.gz\n  river usage exports download 11111111-2222-3333-4444-555555555555 --out usage.csv.gz --resume"
)]
pub struct ExportDownloadArgs {
    /// Usage export UUID
    pub id: Uuid,

    /// Destination file path for the gzipped CSV export
    #[arg(long, value_name = "PATH")]
    pub out: PathBuf,

    /// Resume a partial download using HTTP Range requests when --out already exists
    #[arg(long)]
    pub resume: bool,
}

#[derive(Debug, Deserialize)]
struct UsageSummaryView {
    #[serde(default)]
    by_model: Vec<UsageByModelRow>,
    total_prompt_tokens: i64,
    total_completion_tokens: i64,
    total_training_tokens: i64,
    total_cached_tokens: i64,
    total_tokens: i64,
    total_requests: i64,
    inference_requests: i64,
    training_requests: i64,
    total_cost_usd: f64,
    #[serde(default)]
    dedicated_gpu_hours: f64,
    #[serde(default)]
    dedicated_cost_usd: f64,
    #[serde(default)]
    full_weight_gpu_hours: f64,
    #[serde(default)]
    full_weight_cost_usd: f64,
    storage_bytes: i64,
    storage_cost_usd_monthly: f64,
    storage_price_usd_per_gb_month: f64,
}

#[derive(Debug, Deserialize)]
struct UsageByModelRow {
    model_name: Option<String>,
    event_type: String,
    prompt_tokens: i64,
    completion_tokens: i64,
    training_tokens: i64,
    cached_tokens: i64,
    total_tokens: i64,
    request_count: i64,
    cost_usd: f64,
}

#[derive(Debug, Deserialize)]
struct UsageByKeyRow {
    api_key_hash: Option<String>,
    owner_email: Option<String>,
    key_name: Option<String>,
    prompt_tokens: i64,
    completion_tokens: i64,
    training_tokens: i64,
    cached_tokens: i64,
    total_tokens: i64,
    request_count: i64,
}

#[derive(Debug, Deserialize)]
struct UsageTimeseriesPoint {
    date: NaiveDate,
    prompt_tokens: Option<i64>,
    completion_tokens: Option<i64>,
    training_tokens: Option<i64>,
    cached_tokens: Option<i64>,
    total_tokens: Option<i64>,
}

#[derive(Debug, Deserialize)]
struct UsageAggregateResponse {
    group: String,
    bucket: String,
    timezone: String,
    start: DateTime<Utc>,
    end: DateTime<Utc>,
    series: Vec<UsageAggregateSeries>,
    buckets: Vec<UsageAggregateBucket>,
}

#[derive(Debug, Deserialize)]
struct UsageAggregateSeries {
    #[serde(default)]
    key: String,
    label: String,
    #[serde(default)]
    is_other: bool,
    total_tokens: i64,
    total_cost_usd: f64,
}

#[derive(Debug, Deserialize)]
struct UsageAggregateBucket {
    bucket_start: DateTime<Utc>,
    bucket_end: DateTime<Utc>,
    is_partial: bool,
    total_tokens: i64,
    total_cost_usd: f64,
}

#[derive(Debug, Deserialize)]
struct LiveUsageResponse {
    start: DateTime<Utc>,
    displayed_through: DateTime<Utc>,
    step_seconds: u32,
    lag_margin_seconds: u32,
    series: Vec<LiveUsageSeries>,
    #[serde(default)]
    truncated: bool,
}

#[derive(Debug, Deserialize)]
struct LiveUsageSeries {
    model: String,
    buckets: Vec<LiveUsageBucket>,
}

#[derive(Debug, Deserialize)]
struct LiveUsageBucket {
    bucket_start: DateTime<Utc>,
    input_tokens: u64,
    cached_input_tokens: u64,
    output_tokens: u64,
}

#[derive(Debug, Deserialize)]
struct LiveOutcomesResponse {
    start: DateTime<Utc>,
    displayed_through: DateTime<Utc>,
    step_seconds: u32,
    lag_margin_seconds: u32,
    #[serde(default)]
    all_models: Vec<LiveOutcomeBucket>,
    #[serde(default)]
    series: Vec<LiveOutcomeSeries>,
    #[serde(default)]
    truncated: bool,
}

#[derive(Debug, Deserialize)]
struct LiveOutcomeSeries {
    model: Option<String>,
    buckets: Vec<LiveOutcomeBucket>,
}

#[derive(Debug, Deserialize)]
struct LiveOutcomeBucket {
    bucket_start: DateTime<Utc>,
    success: u64,
    rate_limited: u64,
    client_error: u64,
    server_error: u64,
    timeout: u64,
    cancelled: u64,
    unknown: u64,
}

#[derive(Debug, Deserialize)]
struct LiveLatencyResponse {
    start: DateTime<Utc>,
    displayed_through: DateTime<Utc>,
    step_seconds: u32,
    lag_margin_seconds: u32,
    #[serde(default)]
    bounds: LatencyBounds,
    all_models: LatencyGroup,
    #[serde(default)]
    series: Vec<LatencySeries>,
    #[serde(default)]
    truncated: bool,
}

#[derive(Debug, Default, Deserialize)]
struct LatencyBounds {
    ttft: Option<MetricBound>,
    decode: Option<MetricBound>,
    e2e_streaming: Option<MetricBound>,
    e2e_non_streaming: Option<MetricBound>,
}

#[derive(Debug, Deserialize)]
struct MetricBound {
    min: f64,
    max: f64,
}

#[derive(Debug, Deserialize)]
struct LatencyGroup {
    window: LatencyWindow,
}

#[derive(Debug, Deserialize)]
struct LatencySeries {
    model: Option<String>,
    window: LatencyWindow,
}

#[derive(Debug, Default, Deserialize)]
struct LatencyWindow {
    ttft: Option<LatencyPercentiles>,
    decode: Option<LatencyPercentiles>,
    e2e_streaming: Option<LatencyPercentiles>,
    e2e_non_streaming: Option<LatencyPercentiles>,
}

#[derive(Debug, Deserialize)]
struct LatencyPercentiles {
    count: u64,
    p50: f64,
    p90: f64,
    p99: f64,
}

#[derive(Debug, Serialize)]
struct CreateExportRequest {
    start: DateTime<Utc>,
    end: DateTime<Utc>,
}

#[derive(Debug, Deserialize)]
struct ExportListResponse {
    exports: Vec<ExportView>,
}

#[derive(Debug, Deserialize)]
struct ExportView {
    id: Uuid,
    status: String,
    start: DateTime<Utc>,
    end: DateTime<Utc>,
    not_before: DateTime<Utc>,
    created_at: DateTime<Utc>,
    estimated_requests: Option<i64>,
    requests_written: i64,
    collected_at: Option<DateTime<Utc>>,
    finished_at: Option<DateTime<Utc>>,
    expires_at: Option<DateTime<Utc>>,
    error: Option<String>,
    file: Option<ExportFileView>,
}

#[derive(Debug, Deserialize)]
struct ExportFileView {
    url: Option<String>,
    url_expires_at: Option<DateTime<Utc>>,
    requests: i64,
    bytes: i64,
}

pub async fn run(ctx: &AppContext, args: UsageArgs) -> CliResult<()> {
    match args.command {
        UsageCommand::Summary(days_args) => run_summary(ctx, days_args).await,
        UsageCommand::Aggregate(agg_args) => run_aggregate(ctx, agg_args).await,
        UsageCommand::ByModel(days_args) => run_by_model(ctx, days_args).await,
        UsageCommand::ByKey(days_args) => run_by_key(ctx, days_args).await,
        UsageCommand::Timeseries(ts_args) => run_timeseries(ctx, ts_args).await,
        UsageCommand::Live(win_args) => run_live(ctx, win_args).await,
        UsageCommand::Errors(win_args) => run_errors(ctx, win_args).await,
        UsageCommand::Latency(win_args) => run_latency(ctx, win_args).await,
        UsageCommand::Exports(exp_args) => match exp_args.command {
            ExportsCommand::List => run_exports_list(ctx).await,
            ExportsCommand::Get(id_args) => run_exports_get(ctx, id_args).await,
            ExportsCommand::Create(create_args) => run_exports_create(ctx, create_args).await,
            ExportsCommand::Download(dl_args) => run_exports_download(ctx, dl_args).await,
            ExportsCommand::Delete(id_args) => run_exports_delete(ctx, id_args).await,
        },
    }
}

async fn run_summary(ctx: &AppContext, args: UsageDaysArgs) -> CliResult<()> {
    let query = days_query(args.days)?;
    let (client, _) = ctx.authed_client()?;
    let raw: Value = client
        .get_json_with_query("/api/usage/summary", &query)
        .await?;
    let summary: UsageSummaryView = serde_json::from_value(raw.clone()).map_err(|err| {
        CliError::network(
            "invalid_response_json",
            format!("Unexpected /api/usage/summary response shape: {err}"),
            None,
        )
    })?;

    ctx.output.emit_value(&raw, || {
        println!(
            "Total Requests:   {} (inference: {}, training: {})",
            summary.total_requests, summary.inference_requests, summary.training_requests
        );
        println!(
            "Total Tokens:     {} (prompt: {}, cached: {}, completion: {}, training: {})",
            summary.total_tokens,
            summary.total_prompt_tokens,
            summary.total_cached_tokens,
            summary.total_completion_tokens,
            summary.total_training_tokens
        );
        println!("Total Cost:       ${:.4}", summary.total_cost_usd);
        if summary.dedicated_gpu_hours > 0.0 || summary.dedicated_cost_usd > 0.0 {
            println!(
                "Dedicated GPU:    {:.2} hrs (${:.4})",
                summary.dedicated_gpu_hours, summary.dedicated_cost_usd
            );
        }
        if summary.full_weight_gpu_hours > 0.0 || summary.full_weight_cost_usd > 0.0 {
            println!(
                "Full-Weight GPU:  {:.2} hrs (${:.4})",
                summary.full_weight_gpu_hours, summary.full_weight_cost_usd
            );
        }
        println!(
            "Storage:          {} (${:.4}/mo @ ${:.2}/GB-mo)",
            format_bytes(summary.storage_bytes),
            summary.storage_cost_usd_monthly,
            summary.storage_price_usd_per_gb_month
        );
        if !summary.by_model.is_empty() {
            println!("\nBy Model:");
            print_by_model_table(&summary.by_model);
        }
    })
}

async fn run_aggregate(ctx: &AppContext, args: UsageAggregateArgs) -> CliResult<()> {
    if let Some(limit) = args.limit
        && !(MIN_AGGREGATE_LIMIT..=MAX_AGGREGATE_LIMIT).contains(&limit)
    {
        return Err(CliError::usage(
            "invalid_limit",
            format!(
                "--limit must be between {MIN_AGGREGATE_LIMIT} and {MAX_AGGREGATE_LIMIT} (got {limit})."
            ),
            None,
        ));
    }

    let end = match args.to.as_deref() {
        Some(raw) => parse_rfc3339("to", raw)?,
        None => Utc::now().trunc_subsecs(0),
    };
    let start = match args.from.as_deref() {
        Some(raw) => parse_rfc3339("from", raw)?,
        None => end - chrono::Duration::days(30),
    };
    if end <= start {
        return Err(CliError::usage(
            "invalid_range",
            "--to/--end must be after --from/--start.",
            None,
        ));
    }

    let mut query = vec![
        (
            "start".to_string(),
            start.to_rfc3339_opts(SecondsFormat::AutoSi, true),
        ),
        (
            "end".to_string(),
            end.to_rfc3339_opts(SecondsFormat::AutoSi, true),
        ),
        ("group".to_string(), args.group.as_wire_str().to_string()),
    ];
    if let Some(bucket) = args.bucket {
        query.push(("bucket".to_string(), bucket.as_wire_str().to_string()));
    }
    if let Some(tz) = args.tz {
        query.push(("tz".to_string(), tz));
    }
    if let Some(limit) = args.limit {
        query.push(("limit".to_string(), limit.to_string()));
    }

    let (client, _) = ctx.authed_client()?;
    let raw: Value = client
        .get_json_with_query("/api/usage/aggregate", &query)
        .await?;
    let agg: UsageAggregateResponse = serde_json::from_value(raw.clone()).map_err(|err| {
        CliError::network(
            "invalid_response_json",
            format!("Unexpected /api/usage/aggregate response shape: {err}"),
            None,
        )
    })?;

    // For `--jsonl`, top-level `series` is omitted when streaming `buckets`.
    // Attach `group` and each series identity (`series_key`, `series_label`,
    // `is_other`) onto every bucket's positional `values` entry so JSONL
    // records remain self-contained and attributable.
    let emit_raw = if ctx.output.jsonl {
        let mut enriched = raw.clone();
        if let Some(buckets) = enriched.get_mut("buckets").and_then(Value::as_array_mut) {
            for bucket in buckets {
                if let Some(b_obj) = bucket.as_object_mut() {
                    b_obj.insert("group".to_string(), Value::String(agg.group.clone()));
                    if let Some(values) = b_obj.get_mut("values").and_then(Value::as_array_mut) {
                        for (idx, val) in values.iter_mut().enumerate() {
                            if let (Some(v_obj), Some(series)) =
                                (val.as_object_mut(), agg.series.get(idx))
                            {
                                v_obj.insert(
                                    "series_key".to_string(),
                                    Value::String(series.key.clone()),
                                );
                                v_obj.insert(
                                    "series_label".to_string(),
                                    Value::String(series.label.clone()),
                                );
                                v_obj.insert("is_other".to_string(), Value::Bool(series.is_other));
                            }
                        }
                    }
                }
            }
        }
        enriched
    } else {
        raw
    };

    ctx.output.emit_list(&emit_raw, "buckets", || {
        println!(
            "Group: {} | Bucket: {} | Timezone: {} | Range: {} .. {}",
            agg.group,
            agg.bucket,
            agg.timezone,
            fmt_timestamp(agg.start),
            fmt_timestamp(agg.end)
        );
        if !agg.series.is_empty() {
            println!("\nSeries:");
            let mut table = new_table(&["Series", "Total Tokens", "Cost USD"]);
            for s in &agg.series {
                table.add_row(vec![
                    s.label.clone(),
                    s.total_tokens.to_string(),
                    format!("${:.4}", s.total_cost_usd),
                ]);
            }
            println!("{table}");
        }
        if agg.buckets.is_empty() {
            println!("No aggregate usage buckets returned.");
        } else {
            println!("\nBuckets:");
            let mut table = new_table(&["Start", "End", "Partial", "Total Tokens", "Cost USD"]);
            for b in &agg.buckets {
                table.add_row(vec![
                    b.bucket_start.format("%Y-%m-%d %H:%M UTC").to_string(),
                    b.bucket_end.format("%Y-%m-%d %H:%M UTC").to_string(),
                    b.is_partial.to_string(),
                    b.total_tokens.to_string(),
                    format!("${:.4}", b.total_cost_usd),
                ]);
            }
            println!("{table}");
        }
    })
}

async fn run_by_model(ctx: &AppContext, args: UsageDaysArgs) -> CliResult<()> {
    let query = days_query(args.days)?;
    let (client, _) = ctx.authed_client()?;
    let raw: Value = client
        .get_json_with_query("/api/usage/by-model", &query)
        .await?;
    let rows: Vec<UsageByModelRow> = serde_json::from_value(raw.clone()).map_err(|err| {
        CliError::network(
            "invalid_response_json",
            format!("Unexpected /api/usage/by-model response shape: {err}"),
            None,
        )
    })?;

    ctx.output.emit_list(&raw, "", || {
        if rows.is_empty() {
            println!("No model usage found for this period.");
            return;
        }
        print_by_model_table(&rows);
    })
}

async fn run_by_key(ctx: &AppContext, args: UsageDaysArgs) -> CliResult<()> {
    let query = days_query(args.days)?;
    let (client, _) = ctx.authed_client()?;
    let raw: Value = client
        .get_json_with_query("/api/usage/by-key", &query)
        .await?;
    let rows: Vec<UsageByKeyRow> = serde_json::from_value(raw.clone()).map_err(|err| {
        CliError::network(
            "invalid_response_json",
            format!("Unexpected /api/usage/by-key response shape: {err}"),
            None,
        )
    })?;

    ctx.output.emit_list(&raw, "", || {
        if rows.is_empty() {
            println!("No per-key usage found for this period.");
            return;
        }
        let mut table = new_table(&[
            "Key Name",
            "Owner",
            "Key Hash",
            "Requests",
            "Prompt",
            "Cached",
            "Completion",
            "Training",
            "Total Tokens",
        ]);
        for r in &rows {
            table.add_row(vec![
                fmt_opt_str(r.key_name.as_deref()).to_string(),
                fmt_opt_str(r.owner_email.as_deref()).to_string(),
                short_hash(r.api_key_hash.as_deref()),
                r.request_count.to_string(),
                r.prompt_tokens.to_string(),
                r.cached_tokens.to_string(),
                r.completion_tokens.to_string(),
                r.training_tokens.to_string(),
                r.total_tokens.to_string(),
            ]);
        }
        println!("{table}");
    })
}

async fn run_timeseries(ctx: &AppContext, args: UsageTimeseriesArgs) -> CliResult<()> {
    let mut query = days_query(args.days)?;
    if let Some(tz) = args.tz {
        query.push(("tz".to_string(), tz));
    }

    let (client, _) = ctx.authed_client()?;
    let raw: Value = client
        .get_json_with_query("/api/usage/timeseries", &query)
        .await?;
    let points: Vec<UsageTimeseriesPoint> = serde_json::from_value(raw.clone()).map_err(|err| {
        CliError::network(
            "invalid_response_json",
            format!("Unexpected /api/usage/timeseries response shape: {err}"),
            None,
        )
    })?;

    ctx.output.emit_list(&raw, "", || {
        if points.is_empty() {
            println!("No timeseries usage data found for this period.");
            return;
        }
        let mut table = new_table(&[
            "Date",
            "Prompt",
            "Cached",
            "Completion",
            "Training",
            "Total Tokens",
        ]);
        for p in &points {
            table.add_row(vec![
                p.date.to_string(),
                p.prompt_tokens.unwrap_or(0).to_string(),
                p.cached_tokens.unwrap_or(0).to_string(),
                p.completion_tokens.unwrap_or(0).to_string(),
                p.training_tokens.unwrap_or(0).to_string(),
                p.total_tokens.unwrap_or(0).to_string(),
            ]);
        }
        println!("{table}");
    })
}

async fn run_live(ctx: &AppContext, args: LiveWindowArgs) -> CliResult<()> {
    let query = build_live_window_query(&args)?;
    let (client, _) = ctx.authed_client()?;
    let raw: Value = client
        .get_json_with_query("/api/usage/live", &query)
        .await?;
    let resp: LiveUsageResponse = serde_json::from_value(raw.clone()).map_err(|err| {
        CliError::network(
            "invalid_response_json",
            format!("Unexpected /api/usage/live response shape: {err}"),
            None,
        )
    })?;

    if resp.truncated {
        eprintln!("Warning: live usage model series list is truncated at the server limit.");
    }

    ctx.output.emit_list(&raw, "series", || {
        println!(
            "Window: {} .. {} (step {}s, lag {}s)",
            fmt_timestamp(resp.start),
            fmt_timestamp(resp.displayed_through),
            resp.step_seconds,
            resp.lag_margin_seconds
        );
        if resp.series.is_empty() {
            println!("No live inference usage in this window.");
            return;
        }
        let mut table = new_table(&[
            "Model",
            "Bucket Start",
            "Input Tokens",
            "Cached Input",
            "Output Tokens",
        ]);
        for s in &resp.series {
            for b in &s.buckets {
                table.add_row(vec![
                    s.model.clone(),
                    b.bucket_start.format("%Y-%m-%d %H:%M:%S UTC").to_string(),
                    b.input_tokens.to_string(),
                    b.cached_input_tokens.to_string(),
                    b.output_tokens.to_string(),
                ]);
            }
        }
        println!("{table}");
    })
}

async fn run_errors(ctx: &AppContext, args: LiveWindowArgs) -> CliResult<()> {
    let query = build_live_window_query(&args)?;
    let (client, _) = ctx.authed_client()?;
    let raw: Value = client
        .get_json_with_query("/api/usage/errors", &query)
        .await?;
    let resp: LiveOutcomesResponse = serde_json::from_value(raw.clone()).map_err(|err| {
        CliError::network(
            "invalid_response_json",
            format!("Unexpected /api/usage/errors response shape: {err}"),
            None,
        )
    })?;

    if resp.truncated {
        eprintln!("Warning: live errors model series list is truncated at the server limit.");
    }

    ctx.output.emit_list(&raw, "series", || {
        println!(
            "Window: {} .. {} (step {}s, lag {}s)",
            fmt_timestamp(resp.start),
            fmt_timestamp(resp.displayed_through),
            resp.step_seconds,
            resp.lag_margin_seconds
        );
        if resp.all_models.is_empty() && resp.series.is_empty() {
            println!("No inference outcomes recorded in this window.");
            return;
        }
        if !resp.all_models.is_empty() {
            println!("\nAll Models:");
            let mut table = new_table(&[
                "Bucket Start",
                "Success",
                "429",
                "4xx",
                "5xx",
                "Timeout",
                "Cancelled",
                "Unknown",
            ]);
            for b in &resp.all_models {
                table.add_row(vec![
                    b.bucket_start.format("%Y-%m-%d %H:%M:%S UTC").to_string(),
                    b.success.to_string(),
                    b.rate_limited.to_string(),
                    b.client_error.to_string(),
                    b.server_error.to_string(),
                    b.timeout.to_string(),
                    b.cancelled.to_string(),
                    b.unknown.to_string(),
                ]);
            }
            println!("{table}");
        }
        if !resp.series.is_empty() {
            println!("\nBy Model (Window Totals):");
            let mut table = new_table(&[
                "Model",
                "Success",
                "429",
                "4xx",
                "5xx",
                "Timeout",
                "Cancelled",
                "Unknown",
            ]);
            for s in &resp.series {
                let (mut ok, mut rl, mut ce, mut se, mut to, mut ca, mut un) =
                    (0u64, 0u64, 0u64, 0u64, 0u64, 0u64, 0u64);
                for b in &s.buckets {
                    ok = ok.saturating_add(b.success);
                    rl = rl.saturating_add(b.rate_limited);
                    ce = ce.saturating_add(b.client_error);
                    se = se.saturating_add(b.server_error);
                    to = to.saturating_add(b.timeout);
                    ca = ca.saturating_add(b.cancelled);
                    un = un.saturating_add(b.unknown);
                }
                table.add_row(vec![
                    s.model.as_deref().unwrap_or("<unresolved>").to_string(),
                    ok.to_string(),
                    rl.to_string(),
                    ce.to_string(),
                    se.to_string(),
                    to.to_string(),
                    ca.to_string(),
                    un.to_string(),
                ]);
            }
            println!("{table}");
        }
    })
}

async fn run_latency(ctx: &AppContext, args: LiveWindowArgs) -> CliResult<()> {
    let query = build_live_window_query(&args)?;
    let (client, _) = ctx.authed_client()?;
    let raw: Value = client
        .get_json_with_query("/api/usage/latency", &query)
        .await?;
    let resp: LiveLatencyResponse = serde_json::from_value(raw.clone()).map_err(|err| {
        CliError::network(
            "invalid_response_json",
            format!("Unexpected /api/usage/latency response shape: {err}"),
            None,
        )
    })?;

    if resp.truncated {
        eprintln!("Warning: live latency model series list is truncated at the server limit.");
    }

    // In `--jsonl` mode, top-level `bounds` would otherwise be dropped when streaming
    // `series`. Attach `bounds` onto every emitted record so boundary percentiles
    // remain interpretable.
    let emit_raw = if ctx.output.jsonl
        && let Some(bounds_val) = raw.get("bounds").cloned()
    {
        let mut enriched = raw.clone();
        if let Some(series) = enriched.get_mut("series").and_then(Value::as_array_mut) {
            for item in series {
                if let Some(obj) = item.as_object_mut() {
                    obj.insert("bounds".to_string(), bounds_val.clone());
                }
            }
        }
        enriched
    } else {
        raw
    };

    ctx.output.emit_list(&emit_raw, "series", || {
        println!(
            "Window: {} .. {} (step {}s, lag {}s)",
            fmt_timestamp(resp.start),
            fmt_timestamp(resp.displayed_through),
            resp.step_seconds,
            resp.lag_margin_seconds
        );
        let mut table = new_table(&["Scope", "Metric", "Count", "p50", "p90", "p99", "Unit"]);
        let mut added = push_latency_rows(
            &mut table,
            "all_models",
            &resp.all_models.window,
            &resp.bounds,
        );
        for s in &resp.series {
            let scope = s.model.as_deref().unwrap_or("<unresolved>");
            added += push_latency_rows(&mut table, scope, &s.window, &resp.bounds);
        }
        if added == 0 {
            println!("No inference latency observations recorded in this window.");
        } else {
            println!("{table}");
        }
    })
}

async fn run_exports_list(ctx: &AppContext) -> CliResult<()> {
    let (client, _) = ctx.authed_client()?;
    let raw: Value = client.get_json("/api/usage/requests/exports").await?;
    let list: ExportListResponse = serde_json::from_value(raw.clone()).map_err(|err| {
        CliError::network(
            "invalid_response_json",
            format!("Unexpected /api/usage/requests/exports response shape: {err}"),
            None,
        )
    })?;

    ctx.output.emit_list(&raw, "exports", || {
        if list.exports.is_empty() {
            println!("No usage exports found.");
            return;
        }
        let mut table = new_table(&[
            "ID",
            "Status",
            "Start",
            "End",
            "Requests",
            "Size",
            "Expires At",
        ]);
        for exp in &list.exports {
            let size = exp
                .file
                .as_ref()
                .map(|f| format_bytes(f.bytes))
                .unwrap_or_else(|| "-".to_string());
            let requests = match exp.estimated_requests {
                Some(est) if exp.status == "pending" || exp.status == "running" => {
                    format!("{}/~{est}", exp.requests_written)
                }
                _ => exp.requests_written.to_string(),
            };
            table.add_row(vec![
                exp.id.to_string(),
                exp.status.clone(),
                exp.start.format("%Y-%m-%d %H:%M UTC").to_string(),
                exp.end.format("%Y-%m-%d %H:%M UTC").to_string(),
                requests,
                size,
                exp.expires_at
                    .map(|t| t.format("%Y-%m-%d %H:%M UTC").to_string())
                    .unwrap_or_else(|| "-".to_string()),
            ]);
        }
        println!("{table}");
    })
}

async fn run_exports_get(ctx: &AppContext, args: ExportIdArgs) -> CliResult<()> {
    let (client, _) = ctx.authed_client()?;
    let path = format!("/api/usage/requests/exports/{}", args.id);
    let raw: Value = client.get_json(&path).await?;
    let exp: ExportView = serde_json::from_value(raw.clone()).map_err(|err| {
        CliError::network(
            "invalid_response_json",
            format!("Unexpected /api/usage/requests/exports/{{id}} response shape: {err}"),
            None,
        )
    })?;

    ctx.output
        .emit_value(&raw, || print_export_detail(&exp, true))
}

async fn run_exports_create(ctx: &AppContext, args: ExportCreateArgs) -> CliResult<()> {
    let start = parse_rfc3339("start", &args.start)?;
    let end = parse_rfc3339("end", &args.end)?;
    if start >= end {
        return Err(CliError::usage(
            "invalid_range",
            "--start must be strictly before --end.",
            None,
        ));
    }
    let poll_interval = parse_poll_interval(&args.poll_interval)?;
    if let Some(ref out_path) = args.out
        && out_path.as_os_str() == "-"
    {
        return Err(CliError::usage(
            "invalid_output_path",
            "Usage exports are gzipped binary files; pass a file path to --out (e.g. --out usage.csv.gz).",
            None,
        ));
    }

    let (client, _) = ctx.authed_client()?;
    let req = CreateExportRequest { start, end };
    let mut raw: Value = client
        .post_json("/api/usage/requests/exports", &req, true, true)
        .await?;
    let mut exp: ExportView = serde_json::from_value(raw.clone()).map_err(|err| {
        CliError::network(
            "invalid_response_json",
            format!("Unexpected POST /api/usage/requests/exports response shape: {err}"),
            None,
        )
    })?;

    let should_wait = args.wait || args.out.is_some();
    if should_wait && (exp.status == "pending" || exp.status == "running") {
        let spinner =
            if !ctx.output.is_json_mode() && !ctx.output.quiet && std::io::stderr().is_terminal() {
                let pb = ProgressBar::new_spinner();
                pb.set_style(
                    ProgressStyle::with_template("{spinner:.cyan} {msg}")
                        .unwrap_or_else(|_| ProgressStyle::default_spinner()),
                );
                pb.set_message(format!("Waiting for usage export {}...", exp.id));
                pb.enable_steady_tick(Duration::from_millis(100));
                Some(pb)
            } else {
                None
            };

        let get_path = format!("/api/usage/requests/exports/{}", exp.id);
        loop {
            if let Some(ref pb) = spinner {
                let progress = match exp.estimated_requests {
                    Some(est) => format!(" ({}/~{est} requests)", exp.requests_written),
                    None => format!(" ({} requests)", exp.requests_written),
                };
                pb.set_message(format!(
                    "Waiting for usage export {} [{}]{progress}",
                    exp.id, exp.status
                ));
            }
            tokio::time::sleep(poll_interval).await;
            raw = client.get_json(&get_path).await?;
            exp = serde_json::from_value(raw.clone()).map_err(|err| {
                if let Some(ref pb) = spinner {
                    pb.finish_and_clear();
                }
                CliError::network(
                    "invalid_response_json",
                    format!("Unexpected /api/usage/requests/exports/{{id}} response shape: {err}"),
                    None,
                )
            })?;
            if exp.status != "pending" && exp.status != "running" {
                break;
            }
        }

        if let Some(pb) = spinner {
            pb.finish_and_clear();
        }
    }

    if should_wait {
        match exp.status.as_str() {
            "failed" => {
                return Err(CliError::network(
                    "export_failed",
                    format!(
                        "Usage export {} failed: {}",
                        exp.id,
                        exp.error.as_deref().unwrap_or("unknown error")
                    ),
                    None,
                ));
            }
            "cancelled" => {
                return Err(CliError::from_http(
                    409,
                    "export_cancelled".to_string(),
                    format!("Usage export {} was cancelled.", exp.id),
                    None,
                ));
            }
            _ => {}
        }
    }

    let mut download_summary: Option<(PathBuf, crate::client::SignedDownloadResult)> = None;
    if let Some(out_path) = args.out {
        // Ensure we have a fresh signed download URL.
        if exp.file.as_ref().and_then(|f| f.url.as_deref()).is_none() {
            let get_path = format!("/api/usage/requests/exports/{}", exp.id);
            raw = client.get_json(&get_path).await?;
            exp = serde_json::from_value(raw.clone()).map_err(|err| {
                CliError::network(
                    "invalid_response_json",
                    format!("Unexpected /api/usage/requests/exports/{{id}} response shape: {err}"),
                    None,
                )
            })?;
        }
        let file = exp.file.as_ref().ok_or_else(|| {
            CliError::from_http(
                410,
                "export_file_expired".to_string(),
                format!("Usage export {} has no downloadable file.", exp.id),
                None,
            )
        })?;
        let url = file.url.as_deref().ok_or_else(|| {
            CliError::from_http(
                410,
                "export_file_expired".to_string(),
                format!(
                    "Usage export {} did not return a signed download URL.",
                    exp.id
                ),
                None,
            )
        })?;
        let show_progress =
            !ctx.output.is_json_mode() && !ctx.output.quiet && std::io::stderr().is_terminal();
        let expected_bytes = u64::try_from(file.bytes).ok();
        let dl = download_signed_url(
            url,
            &out_path,
            false,
            expected_bytes,
            is_loopback_url(client.base_url()),
            ctx.output.verbose,
            show_progress,
        )
        .await?;
        if let Some(obj) = raw.as_object_mut() {
            if let Some(file_obj) = obj.get_mut("file").and_then(Value::as_object_mut) {
                file_obj.remove("url");
            }
            obj.insert(
                "download".to_string(),
                json!({
                    "path": out_path.display().to_string(),
                    "bytes_written": dl.bytes_written,
                    "resumed_from": dl.resumed_from,
                    "total_bytes": dl.total_bytes,
                    "already_complete": dl.already_complete,
                }),
            );
        }
        download_summary = Some((out_path, dl));
    }

    ctx.output.emit_value(&raw, || {
        print_export_detail(&exp, download_summary.is_none());
        if let Some((path, dl)) = &download_summary {
            println!(
                "Downloaded:    {} ({} bytes)",
                path.display(),
                dl.total_bytes
            );
        }
    })
}

async fn run_exports_download(ctx: &AppContext, args: ExportDownloadArgs) -> CliResult<()> {
    if args.out.as_os_str() == "-" {
        return Err(CliError::usage(
            "invalid_output_path",
            "Usage exports are gzipped binary files; pass a file path to --out (e.g. --out usage.csv.gz).",
            None,
        ));
    }

    let (client, _) = ctx.authed_client()?;
    let path = format!("/api/usage/requests/exports/{}", args.id);
    let raw: Value = client.get_json(&path).await?;
    let exp: ExportView = serde_json::from_value(raw).map_err(|err| {
        CliError::network(
            "invalid_response_json",
            format!("Unexpected /api/usage/requests/exports/{{id}} response shape: {err}"),
            None,
        )
    })?;

    match exp.status.as_str() {
        "pending" | "running" => {
            return Err(CliError::from_http(
                425,
                "export_not_ready".to_string(),
                format!(
                    "Usage export {} is still '{}' and not ready for download.",
                    exp.id, exp.status
                ),
                None,
            ));
        }
        "failed" => {
            return Err(CliError::network(
                "export_failed",
                format!(
                    "Usage export {} failed: {}",
                    exp.id,
                    exp.error.as_deref().unwrap_or("unknown error")
                ),
                None,
            ));
        }
        "cancelled" => {
            return Err(CliError::from_http(
                409,
                "export_cancelled".to_string(),
                format!("Usage export {} was cancelled.", exp.id),
                None,
            ));
        }
        _ => {}
    }

    let file = exp.file.as_ref().ok_or_else(|| {
        CliError::from_http(
            410,
            "export_file_expired".to_string(),
            format!(
                "Usage export {} has no file available (it may have expired).",
                exp.id
            ),
            None,
        )
    })?;
    let url = file.url.as_deref().ok_or_else(|| {
        CliError::from_http(
            410,
            "export_file_expired".to_string(),
            format!("Usage export {} did not return a download link.", exp.id),
            None,
        )
    })?;

    let show_progress =
        !ctx.output.is_json_mode() && !ctx.output.quiet && std::io::stderr().is_terminal();
    let expected_bytes = u64::try_from(file.bytes).ok();
    let dl = download_signed_url(
        url,
        &args.out,
        args.resume,
        expected_bytes,
        is_loopback_url(client.base_url()),
        ctx.output.verbose,
        show_progress,
    )
    .await?;

    let summary = json!({
        "export_id": exp.id,
        "path": args.out.display().to_string(),
        "bytes_written": dl.bytes_written,
        "resumed_from": dl.resumed_from,
        "total_bytes": dl.total_bytes,
        "already_complete": dl.already_complete,
        "requests": file.requests,
    });

    ctx.output.emit_value(&summary, || {
        if dl.already_complete {
            println!(
                "Export {} is already complete at {} ({} bytes).",
                exp.id,
                args.out.display(),
                dl.total_bytes
            );
        } else if dl.resumed_from > 0 {
            println!(
                "Resumed export {} from byte {} (+{} bytes, total {} bytes) -> {}",
                exp.id,
                dl.resumed_from,
                dl.bytes_written,
                dl.total_bytes,
                args.out.display()
            );
        } else {
            println!(
                "Downloaded export {} ({} bytes, {} requests) -> {}",
                exp.id,
                dl.total_bytes,
                file.requests,
                args.out.display()
            );
        }
    })
}

async fn run_exports_delete(ctx: &AppContext, args: ExportIdArgs) -> CliResult<()> {
    ctx.output.confirm_destructive(
        &format!("delete or cancel usage export {}", args.id),
        &format!("Pass --yes to confirm deleting usage export {}.", args.id),
    )?;

    let (client, _) = ctx.authed_client()?;
    let path = format!("/api/usage/requests/exports/{}", args.id);
    client.delete_no_content(&path).await?;

    let raw = json!({
        "id": args.id,
        "deleted": true,
    });
    ctx.output.emit_value(&raw, || {
        println!("Deleted usage export {}.", args.id);
    })
}

fn days_query(days: Option<i32>) -> CliResult<Vec<(String, String)>> {
    match days {
        None => Ok(Vec::new()),
        Some(d) if (MIN_USAGE_DAYS..=MAX_USAGE_DAYS).contains(&d) => {
            Ok(vec![("days".to_string(), d.to_string())])
        }
        Some(d) => Err(CliError::usage(
            "invalid_days",
            format!("--days must be between {MIN_USAGE_DAYS} and {MAX_USAGE_DAYS} (got {d})."),
            None,
        )),
    }
}

fn build_live_window_query(args: &LiveWindowArgs) -> CliResult<Vec<(String, String)>> {
    let explicit_step = match args.step.as_deref() {
        Some(raw) => {
            let secs = parse_duration_seconds(raw)?;
            if !ALLOWED_LIVE_STEPS.contains(&secs) {
                return Err(CliError::usage(
                    "invalid_step",
                    format!(
                        "Unsupported --step '{raw}' ({secs}s). Allowed steps: 5s, 10s, 15s, 30s, 1m, 5m, 15m, 1h."
                    ),
                    None,
                ));
            }
            Some(secs)
        }
        None => None,
    };

    if let Some(ref start_raw) = args.start {
        let start = parse_rfc3339("start", start_raw)?;
        let end = args
            .end
            .as_deref()
            .map(|s| parse_rfc3339("end", s))
            .transpose()?;
        if let Some(end_dt) = end
            && end_dt <= start
        {
            return Err(CliError::usage(
                "invalid_range",
                "--end must be after --start.",
                None,
            ));
        }

        let effective_end = end.unwrap_or_else(Utc::now);
        let span_secs = (effective_end - start).num_seconds().max(60) as u64;
        let step_secs = explicit_step.unwrap_or_else(|| pick_auto_step(span_secs));

        let mut query = vec![
            (
                "start".to_string(),
                start.to_rfc3339_opts(SecondsFormat::AutoSi, true),
            ),
            ("step_seconds".to_string(), step_secs.to_string()),
        ];
        if let Some(end_dt) = end {
            query.push((
                "end".to_string(),
                end_dt.to_rfc3339_opts(SecondsFormat::AutoSi, true),
            ));
        }
        return Ok(query);
    }

    let lookback_secs = match args.lookback.as_deref() {
        Some(raw) => parse_duration_seconds(raw)?,
        None => 3600,
    };
    if !(MIN_LOOKBACK_SECONDS..=MAX_LOOKBACK_SECONDS).contains(&lookback_secs) {
        return Err(CliError::usage(
            "invalid_lookback",
            format!(
                "--lookback must be between {MIN_LOOKBACK_SECONDS}s (1m) and {MAX_LOOKBACK_SECONDS}s (32d)."
            ),
            None,
        ));
    }

    let step_secs = explicit_step.unwrap_or_else(|| pick_auto_step(lookback_secs));
    if lookback_secs < step_secs {
        return Err(CliError::usage(
            "invalid_step",
            format!(
                "--lookback ({lookback_secs}s) must cover at least one --step ({step_secs}s) bucket."
            ),
            None,
        ));
    }
    if lookback_secs / step_secs > MAX_LIVE_BUCKETS {
        return Err(CliError::usage(
            "too_many_buckets",
            format!(
                "Window holds more than {MAX_LIVE_BUCKETS} buckets ({lookback_secs}s / {step_secs}s); choose a larger --step."
            ),
            None,
        ));
    }

    Ok(vec![
        ("lookback_seconds".to_string(), lookback_secs.to_string()),
        ("step_seconds".to_string(), step_secs.to_string()),
    ])
}

fn pick_auto_step(span_secs: u64) -> u64 {
    for step in AUTO_LIVE_STEPS {
        if span_secs >= step && span_secs / step <= MAX_LIVE_BUCKETS {
            return step;
        }
    }
    3600
}

fn parse_poll_interval(raw: &str) -> CliResult<Duration> {
    let trimmed = raw.trim();
    if let Some(ms_str) = trimmed.strip_suffix("ms") {
        let ms: u64 = ms_str.parse().map_err(|_| {
            CliError::usage(
                "invalid_poll_interval",
                format!("Invalid --poll-interval '{raw}'."),
                Some("Examples: 500ms, 2s, 5s, 1m".to_string()),
            )
        })?;
        if ms == 0 {
            return Err(CliError::usage(
                "invalid_poll_interval",
                "--poll-interval must be greater than zero.",
                None,
            ));
        }
        return Ok(Duration::from_millis(ms));
    }
    let secs = parse_duration_seconds(trimmed)?;
    Ok(Duration::from_secs(secs))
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

fn print_by_model_table(rows: &[UsageByModelRow]) {
    let mut table = new_table(&[
        "Model",
        "Event Type",
        "Requests",
        "Prompt",
        "Cached",
        "Completion",
        "Training",
        "Total Tokens",
        "Cost USD",
    ]);
    for r in rows {
        table.add_row(vec![
            fmt_opt_str(r.model_name.as_deref()).to_string(),
            r.event_type.clone(),
            r.request_count.to_string(),
            r.prompt_tokens.to_string(),
            r.cached_tokens.to_string(),
            r.completion_tokens.to_string(),
            r.training_tokens.to_string(),
            r.total_tokens.to_string(),
            format!("${:.4}", r.cost_usd),
        ]);
    }
    println!("{table}");
}

fn format_bounded_percentile(value: f64, bound: Option<&MetricBound>) -> String {
    if let Some(b) = bound {
        if value <= b.min {
            return format!("≤{value:.2}");
        }
        if value >= b.max {
            return format!("≥{value:.2}");
        }
    }
    format!("{value:.2}")
}

fn push_latency_rows(
    table: &mut SafeTable,
    scope: &str,
    window: &LatencyWindow,
    bounds: &LatencyBounds,
) -> usize {
    let metrics = [
        ("ttft", "ms", &window.ttft, bounds.ttft.as_ref()),
        ("decode", "tok/s", &window.decode, bounds.decode.as_ref()),
        (
            "e2e_streaming",
            "ms",
            &window.e2e_streaming,
            bounds.e2e_streaming.as_ref(),
        ),
        (
            "e2e_non_streaming",
            "ms",
            &window.e2e_non_streaming,
            bounds.e2e_non_streaming.as_ref(),
        ),
    ];
    let mut count = 0;
    for (name, unit, opt, bound) in metrics {
        if let Some(p) = opt {
            table.add_row(vec![
                scope.to_string(),
                name.to_string(),
                p.count.to_string(),
                format_bounded_percentile(p.p50, bound),
                format_bounded_percentile(p.p90, bound),
                format_bounded_percentile(p.p99, bound),
                unit.to_string(),
            ]);
            count += 1;
        }
    }
    count
}

fn print_export_detail(exp: &ExportView, show_download_url: bool) {
    println!("ID:            {}", exp.id);
    println!("Status:        {}", sanitize_terminal_text(&exp.status));
    println!("Start:         {}", fmt_timestamp(exp.start));
    println!("End:           {}", fmt_timestamp(exp.end));
    println!("Not Before:    {}", fmt_timestamp(exp.not_before));
    println!("Created At:    {}", fmt_timestamp(exp.created_at));
    match exp.estimated_requests {
        Some(est) => println!("Progress:      {} / ~{est} requests", exp.requests_written),
        None => println!("Requests:      {}", exp.requests_written),
    }
    if let Some(t) = exp.collected_at {
        println!("Collected At:  {}", fmt_timestamp(t));
    }
    if let Some(t) = exp.finished_at {
        println!("Finished At:   {}", fmt_timestamp(t));
    }
    if let Some(t) = exp.expires_at {
        println!("Expires At:    {}", fmt_timestamp(t));
    }
    if let Some(err) = exp.error.as_deref() {
        println!("Error:         {}", sanitize_terminal_text(err));
    }
    if let Some(file) = &exp.file {
        println!(
            "File:          {} ({} requests)",
            format_bytes(file.bytes),
            file.requests
        );
        if show_download_url && let Some(url) = file.url.as_deref() {
            println!("Download URL:  {}", sanitize_terminal_text(url));
        }
        if let Some(exp_at) = file.url_expires_at {
            println!("URL Expires:   {}", fmt_timestamp(exp_at));
        }
    }
}

fn short_hash(hash: Option<&str>) -> String {
    match hash {
        Some(h) if !h.is_empty() => {
            let mut chars = h.chars();
            let prefix: String = chars.by_ref().take(12).collect();
            if chars.next().is_some() {
                format!("{prefix}…")
            } else {
                prefix
            }
        }
        _ => "-".to_string(),
    }
}

fn format_bytes(bytes: i64) -> String {
    if bytes < 0 {
        return format!("{bytes} B");
    }
    let b = bytes as f64;
    const KB: f64 = 1_000.0;
    const MB: f64 = 1_000_000.0;
    const GB: f64 = 1_000_000_000.0;
    if b >= GB {
        format!("{:.2} GB", b / GB)
    } else if b >= MB {
        format!("{:.2} MB", b / MB)
    } else if b >= KB {
        format!("{:.2} KB", b / KB)
    } else {
        format!("{bytes} B")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn short_hash_handles_multibyte_utf8_without_panicking() {
        assert_eq!(short_hash(None), "-");
        assert_eq!(short_hash(Some("")), "-");
        assert_eq!(short_hash(Some("abcdef123456")), "abcdef123456");
        assert_eq!(short_hash(Some("abcdef1234567890")), "abcdef123456…");
        assert_eq!(short_hash(Some("αβγδεζηθικλμνξο")), "αβγδεζηθικλμ…");
    }
}
