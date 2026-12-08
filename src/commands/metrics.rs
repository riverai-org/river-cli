//! `river metrics` — River Metrics v2 runs, projects, summaries, series, queries, and boards.
//!
//! All routes live under `/api/metrics-v2/...` on River Console.

use std::collections::{BTreeMap, HashMap};

use chrono::{DateTime, Utc};
use clap::{Args, Subcommand};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::commands::{AppContext, read_json_input};
use crate::error::{CliError, CliResult};
use crate::output::{fmt_opt_str, fmt_timestamp, new_table};

#[derive(Debug, Args)]
#[command(
    about = "Query River Metrics v2 runs, projects, series, queries, and boards",
    after_help = "Examples:\n  river metrics runs list --q baseline --state running --limit 50\n  river metrics runs get <RUN_UUID>\n  river metrics runs metrics <RUN_UUID> --q loss\n  river metrics projects list --q eval\n  river metrics projects get <PROJECT_UUID>\n  river metrics summary <RUN_UUID> --metric train/loss\n  river metrics series catalog --file catalog-query.json\n  river metrics series lines --file lines-query.json\n  river metrics query --file query.json --json\n  river metrics boards list\n  river metrics boards create --file board.json\n  river metrics boards delete <BOARD_UUID> --yes"
)]
pub struct MetricsArgs {
    #[command(subcommand)]
    pub command: MetricsCommand,
}

#[derive(Debug, Subcommand)]
pub enum MetricsCommand {
    /// Inspect River Metrics runs and their metric catalogs
    Runs(MetricsRunsArgs),
    /// Inspect River Metrics projects
    Projects(MetricsProjectsArgs),
    /// Summarize last/min/max values for a run's metrics (POST /api/metrics-v2/summary)
    Summary(MetricsSummaryArgs),
    /// Query label-set catalogs and bucketed series lines
    Series(MetricsSeriesArgs),
    /// Execute a River Metrics chart query spec (POST /api/metrics-v2/query)
    Query(MetricsQueryArgs),
    /// Manage River Metrics boards
    Boards(MetricsBoardsArgs),
}

// --- Runs ---

#[derive(Debug, Args)]
#[command(
    about = "List and inspect River Metrics v2 runs",
    after_help = "Examples:\n  river metrics runs list --q sft --state running,finished\n  river metrics runs get <RUN_UUID>\n  river metrics runs metrics <RUN_UUID> --q grad_norm --limit 100"
)]
pub struct MetricsRunsArgs {
    #[command(subcommand)]
    pub command: MetricsRunsCommand,
}

#[derive(Debug, Subcommand)]
pub enum MetricsRunsCommand {
    /// List metrics runs (GET /api/metrics-v2/runs)
    List(MetricsRunsListArgs),
    /// Get one metrics run with its fork and lineage (GET /api/metrics-v2/runs/{run_id})
    Get(MetricsRunIdArgs),
    /// List metric names recorded for a run (GET /api/metrics-v2/runs/{run_id}/metrics)
    Metrics(MetricsRunMetricsArgs),
}

#[derive(Debug, Args)]
#[command(
    after_help = "Examples:\n  river metrics runs list\n  river metrics runs list --q tiny-run --state running --kind start --project my-proj --limit 50 --json"
)]
pub struct MetricsRunsListArgs {
    /// Search run name or external_ref (case-insensitive; '*' wildcard supported)
    #[arg(long)]
    pub q: Option<String>,

    /// Filter by state (`running`, `finished`, `failed`; comma-separated or repeatable)
    #[arg(long = "state")]
    pub states: Vec<String>,

    /// Filter by launch kind (`start`, `branch`, `restart`; comma-separated or repeatable)
    #[arg(long = "kind")]
    pub kinds: Vec<String>,

    /// Exact project name filter
    #[arg(long)]
    pub project: Option<String>,

    /// Only runs registered at or after this RFC 3339 timestamp
    #[arg(long)]
    pub registered_after: Option<String>,

    /// Whether to include the latest recorded step (true/false)
    #[arg(long)]
    pub include_last_step: Option<bool>,

    /// Maximum runs per page (1–1000)
    #[arg(long)]
    pub limit: Option<u32>,

    /// Pagination cursor returned as cursor from a previous page
    #[arg(long)]
    pub cursor: Option<String>,
}

#[derive(Debug, Args)]
#[command(after_help = "Examples:\n  river metrics runs get <RUN_UUID> --json")]
pub struct MetricsRunIdArgs {
    /// River Metrics run UUID
    pub run_id: Uuid,
}

#[derive(Debug, Args)]
#[command(
    after_help = "Examples:\n  river metrics runs metrics <RUN_UUID> --q loss --limit 100\n  river metrics runs metrics <RUN_UUID> --jsonl --fields metric,series,points,last_step"
)]
pub struct MetricsRunMetricsArgs {
    /// River Metrics run UUID
    pub run_id: Uuid,

    /// Case-insensitive metric name filter ('*' wildcard supported)
    #[arg(long)]
    pub q: Option<String>,

    /// Maximum metrics per page (1–1000)
    #[arg(long)]
    pub limit: Option<u32>,

    /// Pagination cursor returned as cursor from a previous page
    #[arg(long)]
    pub cursor: Option<String>,
}

// --- Projects ---

#[derive(Debug, Args)]
#[command(
    about = "List and inspect River Metrics v2 projects",
    after_help = "Examples:\n  river metrics projects list --q pretrain\n  river metrics projects get <PROJECT_UUID>"
)]
pub struct MetricsProjectsArgs {
    #[command(subcommand)]
    pub command: MetricsProjectsCommand,
}

#[derive(Debug, Subcommand)]
pub enum MetricsProjectsCommand {
    /// List metrics projects (GET /api/metrics-v2/projects)
    List(MetricsProjectsListArgs),
    /// Get one metrics project with member runs and view settings (GET /api/metrics-v2/projects/{id})
    Get(MetricsProjectIdArgs),
}

#[derive(Debug, Args)]
#[command(
    after_help = "Examples:\n  river metrics projects list\n  river metrics projects list --q eval --limit 100 --json"
)]
pub struct MetricsProjectsListArgs {
    /// Case-insensitive project name filter ('*' wildcard supported)
    #[arg(long)]
    pub q: Option<String>,

    /// Maximum projects per page (1–1000)
    #[arg(long)]
    pub limit: Option<u32>,

    /// Pagination cursor returned as cursor from a previous page
    #[arg(long)]
    pub cursor: Option<String>,
}

#[derive(Debug, Args)]
#[command(after_help = "Examples:\n  river metrics projects get <PROJECT_UUID> --json")]
pub struct MetricsProjectIdArgs {
    /// River Metrics project UUID
    pub id: Uuid,
}

// --- Summary ---

#[derive(Debug, Args)]
#[command(
    after_help = "Examples:\n  river metrics summary <RUN_UUID>\n  river metrics summary <RUN_UUID> --metric train/loss --metric eval/loss --json"
)]
pub struct MetricsSummaryArgs {
    /// River Metrics run UUID
    pub run_id: Uuid,

    /// Metric names to summarize (repeatable, max 100; omit for all metrics)
    #[arg(long = "metric")]
    pub metrics: Vec<String>,
}

// --- Series ---

#[derive(Debug, Args)]
#[command(
    about = "Query River Metrics v2 series catalogs and bucketed lines",
    after_help = "Examples:\n  river metrics series catalog --file series-catalog.json\n  river metrics series lines --file series-lines.json --json"
)]
pub struct MetricsSeriesArgs {
    #[command(subcommand)]
    pub command: MetricsSeriesCommand,
}

#[derive(Debug, Subcommand)]
pub enum MetricsSeriesCommand {
    /// Query label sets recorded for a metric across runs (POST /api/metrics-v2/series/catalog)
    #[command(
        after_help = "Examples:\n  river metrics series catalog --body '{\"runs\":[\"11111111-2222-3333-4444-555555555555\"],\"metric\":\"train/loss\"}'\n  river metrics series catalog --file series-catalog.json --json"
    )]
    Catalog(JsonPayloadArgs),
    /// Query bucketed metric lines across runs (POST /api/metrics-v2/series/lines)
    #[command(
        after_help = "Examples:\n  river metrics series lines --body '{\"runs\":[\"11111111-2222-3333-4444-555555555555\"],\"metric\":\"train/loss\",\"budget\":500}'\n  river metrics series lines --file series-lines.json --jsonl"
    )]
    Lines(JsonPayloadArgs),
}

#[derive(Debug, Args)]
#[command(
    after_help = "Examples:\n  river metrics query --body '{\"spec\":{\"version\":1,\"runs\":[{\"run\":\"11111111-2222-3333-4444-555555555555\"}],\"metrics\":[\"train/loss\"]}}'\n  river metrics query --file query.json --json\n  cat query.json | river metrics query --file - --jsonl"
)]
pub struct MetricsQueryArgs {
    /// JSON MetricsQueryRequest file path, or '-' for stdin
    #[arg(long, value_name = "FILE|-", conflicts_with = "body")]
    pub file: Option<String>,

    /// Inline JSON MetricsQueryRequest body
    #[arg(long, value_name = "JSON", conflicts_with = "file")]
    pub body: Option<String>,
}

#[derive(Debug, Args)]
pub struct JsonPayloadArgs {
    /// JSON request file path, or '-' for stdin
    #[arg(long, value_name = "FILE|-", conflicts_with = "body")]
    pub file: Option<String>,

    /// Inline JSON request body
    #[arg(long, value_name = "JSON", conflicts_with = "file")]
    pub body: Option<String>,
}

// --- Boards ---

#[derive(Debug, Args)]
#[command(
    about = "Manage River Metrics v2 boards",
    after_help = "Examples:\n  river metrics boards list\n  river metrics boards get <BOARD_UUID>\n  river metrics boards create --file board.json\n  river metrics boards replace <BOARD_UUID> --file board.json\n  river metrics boards delete <BOARD_UUID> --yes"
)]
pub struct MetricsBoardsArgs {
    #[command(subcommand)]
    pub command: MetricsBoardsCommand,
}

#[derive(Debug, Subcommand)]
pub enum MetricsBoardsCommand {
    /// List metrics boards (GET /api/metrics-v2/boards)
    List(MetricsBoardsListArgs),
    /// Get one metrics board with all panels (GET /api/metrics-v2/boards/{id})
    #[command(
        after_help = "Examples:\n  river metrics boards get 11111111-2222-3333-4444-555555555555\n  river metrics boards get 11111111-2222-3333-4444-555555555555 --json"
    )]
    Get(MetricsBoardIdArgs),
    /// Create a metrics board (POST /api/metrics-v2/boards)
    #[command(
        after_help = "Examples:\n  river metrics boards create --body '{\"name\":\"Training Overview\",\"panels\":[{\"title\":\"Loss\",\"spec\":{\"version\":1,\"runs\":[{\"run\":\"11111111-2222-3333-4444-555555555555\"}],\"metrics\":[\"train/loss\"]}}]}'\n  river metrics boards create --file board.json --json"
    )]
    Create(JsonPayloadArgs),
    /// Replace a metrics board whole (PUT /api/metrics-v2/boards/{id})
    Replace(MetricsBoardReplaceArgs),
    /// Delete a metrics board (DELETE /api/metrics-v2/boards/{id})
    #[command(
        after_help = "Examples:\n  river metrics boards delete 11111111-2222-3333-4444-555555555555 --yes\n  river metrics boards delete 11111111-2222-3333-4444-555555555555 --yes --json"
    )]
    Delete(MetricsBoardIdArgs),
}

#[derive(Debug, Args)]
#[command(
    after_help = "Examples:\n  river metrics boards list\n  river metrics boards list --q health --limit 25 --json"
)]
pub struct MetricsBoardsListArgs {
    /// Case-insensitive substring filter on board name
    #[arg(long)]
    pub q: Option<String>,

    /// Maximum boards per page (1–200)
    #[arg(long, default_value_t = 50)]
    pub limit: i64,

    /// Pagination cursor returned as next_cursor from a previous page
    #[arg(long)]
    pub cursor: Option<String>,
}

#[derive(Debug, Args)]
pub struct MetricsBoardIdArgs {
    /// Metrics board UUID
    pub id: Uuid,
}

#[derive(Debug, Args)]
#[command(after_help = "Examples:\n  river metrics boards replace <BOARD_UUID> --file board.json")]
pub struct MetricsBoardReplaceArgs {
    /// Metrics board UUID
    pub id: Uuid,

    /// JSON ReplaceMetricsBoard file path, or '-' for stdin
    #[arg(long, value_name = "FILE|-", conflicts_with = "body")]
    pub file: Option<String>,

    /// Inline JSON ReplaceMetricsBoard body
    #[arg(long, value_name = "JSON", conflicts_with = "file")]
    pub body: Option<String>,
}

// --- Wire DTOs ---

#[derive(Debug, Serialize)]
struct MetricsSummaryRequest {
    run: Uuid,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    metrics: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct MetricsRunPage {
    #[serde(default)]
    runs: Vec<MetricsRun>,
    cursor: Option<String>,
}

#[derive(Debug, Deserialize)]
struct MetricsRun {
    id: Uuid,
    external_ref: String,
    fork_ref: String,
    lineage_ref: String,
    parent_ref: Option<String>,
    name: String,
    state: String,
    last_step: Option<u64>,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

#[derive(Debug, Deserialize)]
struct MetricsRunDetail {
    run: MetricsRun,
    #[serde(default)]
    fork: Vec<MetricsRun>,
    #[serde(default)]
    lineage: Vec<MetricsRun>,
}

#[derive(Debug, Deserialize)]
struct MetricsCatalogPage {
    #[serde(default)]
    metrics: Vec<MetricsCatalogEntry>,
    cursor: Option<String>,
    #[serde(default)]
    whole: bool,
}

#[derive(Debug, Deserialize)]
struct MetricsCatalogEntry {
    metric: String,
    series: u64,
    #[serde(default)]
    label_keys: BTreeMap<String, u64>,
    points: u64,
    first_step: u64,
    last_step: u64,
}

#[derive(Debug, Deserialize)]
struct MetricsProjectList {
    #[serde(default)]
    projects: Vec<MetricsProjectSummary>,
    cursor: Option<String>,
}

#[derive(Debug, Deserialize)]
struct MetricsProjectSummary {
    id: Uuid,
    name: String,
    #[serde(default)]
    description: String,
    run_count: u64,
    updated_at: DateTime<Utc>,
}

#[derive(Debug, Deserialize)]
struct MetricsProjectMember {
    id: Uuid,
    #[serde(default)]
    name: String,
    #[serde(default)]
    state: String,
    last_step: Option<u64>,
    #[serde(default)]
    external_ref: String,
    added_at: Option<DateTime<Utc>>,
    created_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Deserialize)]
struct MetricsProject {
    id: Uuid,
    name: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    runs: Vec<MetricsProjectMember>,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

#[derive(Debug, Deserialize)]
struct MetricsSummary {
    #[serde(default)]
    metrics: Vec<MetricsSeriesSummary>,
    #[serde(default)]
    truncated: bool,
}

#[derive(Debug, Deserialize)]
struct MetricsSeriesSummary {
    metric: String,
    #[serde(default)]
    labels: BTreeMap<String, String>,
    last: Option<MetricsStepValue>,
    min: Option<MetricsStepValue>,
    max: Option<MetricsStepValue>,
    steps: u64,
}

#[derive(Debug, Deserialize)]
struct MetricsStepValue {
    step: u64,
    value: f64,
}

#[derive(Debug, Deserialize)]
struct MetricsSeriesCatalog {
    #[serde(default)]
    series: Vec<MetricsSeriesCatalogEntry>,
    cursor: Option<String>,
}

#[derive(Debug, Deserialize)]
struct MetricsSeriesCatalogEntry {
    #[serde(default)]
    labels: BTreeMap<String, String>,
    forks: u64,
    first_step: u64,
    last_step: u64,
}

#[derive(Debug, Deserialize)]
struct MetricsSeriesResponse {
    #[serde(default)]
    lines: Vec<MetricsLine>,
    #[serde(default)]
    truncated: bool,
    bucket_width: Option<u64>,
}

#[derive(Debug, Deserialize)]
struct MetricsLine {
    fork_ref: String,
    #[serde(default)]
    labels: BTreeMap<String, String>,
    #[serde(default)]
    points: Vec<Value>,
    steps: u64,
    downsampled: bool,
}

#[derive(Debug, Deserialize)]
struct MetricsQueryResponse {
    #[serde(default)]
    run_sets: Vec<MetricsQueryRunSet>,
    #[serde(default)]
    lines: Vec<MetricsQueryLine>,
    #[serde(default)]
    empty: Vec<MetricsQueryEmptyPair>,
    #[serde(default)]
    truncated: bool,
    bucket: Option<MetricsQueryBucket>,
}

#[derive(Debug, Deserialize)]
struct MetricsQueryRunSet {
    #[serde(default)]
    runs: Vec<MetricsQueryRun>,
}

#[derive(Debug, Deserialize)]
struct MetricsQueryRun {
    id: Uuid,
    #[serde(default)]
    name: String,
}

#[derive(Debug, Deserialize)]
struct MetricsQueryLine {
    run: Uuid,
    metric: String,
    #[serde(default)]
    labels: BTreeMap<String, String>,
    #[serde(default)]
    steps: u64,
    #[serde(flatten)]
    shape: MetricsQueryLineShape,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum MetricsQueryLineShape {
    Points {
        points: Vec<Value>,
        last: Option<MetricsStepValue>,
        min: Option<MetricsStepValue>,
        max: Option<MetricsStepValue>,
    },
    Value {
        value: Option<f64>,
        step: Option<u64>,
    },
}

#[derive(Debug, Deserialize)]
struct MetricsQueryEmptyPair {
    run_set: usize,
    metric: String,
}

#[derive(Debug, Deserialize)]
struct MetricsQueryBucket {
    width: u64,
}

#[derive(Debug, Deserialize)]
struct MetricsBoardList {
    #[serde(default)]
    boards: Vec<MetricsBoardSummary>,
    next_cursor: Option<String>,
}

#[derive(Debug, Deserialize)]
struct MetricsBoardSummary {
    id: Uuid,
    name: String,
    panel_count: i32,
    updated_by: String,
    updated_at: DateTime<Utc>,
}

#[derive(Debug, Deserialize)]
struct MetricsBoard {
    id: Uuid,
    name: String,
    description: Option<String>,
    panels: Value,
    created_by: Option<String>,
    updated_by: String,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

pub async fn run(ctx: &AppContext, args: MetricsArgs) -> CliResult<()> {
    match args.command {
        MetricsCommand::Runs(runs_args) => match runs_args.command {
            MetricsRunsCommand::List(a) => run_runs_list(ctx, a).await,
            MetricsRunsCommand::Get(a) => run_runs_get(ctx, a).await,
            MetricsRunsCommand::Metrics(a) => run_runs_metrics(ctx, a).await,
        },
        MetricsCommand::Projects(proj_args) => match proj_args.command {
            MetricsProjectsCommand::List(a) => run_projects_list(ctx, a).await,
            MetricsProjectsCommand::Get(a) => run_projects_get(ctx, a).await,
        },
        MetricsCommand::Summary(sum_args) => run_summary(ctx, sum_args).await,
        MetricsCommand::Series(ser_args) => match ser_args.command {
            MetricsSeriesCommand::Catalog(a) => run_series_catalog(ctx, a).await,
            MetricsSeriesCommand::Lines(a) => run_series_lines(ctx, a).await,
        },
        MetricsCommand::Query(q_args) => run_query(ctx, q_args).await,
        MetricsCommand::Boards(boards_args) => match boards_args.command {
            MetricsBoardsCommand::List(a) => run_boards_list(ctx, a).await,
            MetricsBoardsCommand::Get(a) => run_boards_get(ctx, a).await,
            MetricsBoardsCommand::Create(a) => run_boards_create(ctx, a).await,
            MetricsBoardsCommand::Replace(a) => run_boards_replace(ctx, a).await,
            MetricsBoardsCommand::Delete(a) => run_boards_delete(ctx, a).await,
        },
    }
}

async fn run_runs_list(ctx: &AppContext, args: MetricsRunsListArgs) -> CliResult<()> {
    let (client, _) = ctx.authed_client()?;
    let mut query = Vec::new();
    if let Some(q) = args.q {
        query.push(("q".to_string(), q));
    }
    if !args.states.is_empty() {
        query.push(("state".to_string(), args.states.join(",")));
    }
    if !args.kinds.is_empty() {
        query.push(("kind".to_string(), args.kinds.join(",")));
    }
    if let Some(project) = args.project {
        query.push(("project".to_string(), project));
    }
    if let Some(after) = args.registered_after {
        query.push(("registered_after".to_string(), after));
    }
    if let Some(inc) = args.include_last_step {
        query.push(("include_last_step".to_string(), inc.to_string()));
    }
    if let Some(limit) = args.limit {
        query.push(("limit".to_string(), limit.to_string()));
    }
    if let Some(cursor) = args.cursor {
        query.push(("cursor".to_string(), cursor));
    }

    let raw: Value = client
        .get_json_with_query("/api/metrics-v2/runs", &query)
        .await?;
    let page: MetricsRunPage = serde_json::from_value(raw.clone()).map_err(|err| {
        CliError::network(
            "invalid_response_json",
            format!("Unexpected /api/metrics-v2/runs response shape: {err}"),
            None,
        )
    })?;

    ctx.output.emit_list(&raw, "runs", || {
        if page.runs.is_empty() {
            println!("No metrics runs found.");
            return;
        }
        let mut table = new_table(&[
            "ID",
            "Name",
            "State",
            "Last Step",
            "External Ref",
            "Created At",
        ]);
        for r in &page.runs {
            table.add_row(vec![
                r.id.to_string(),
                r.name.clone(),
                r.state.clone(),
                r.last_step
                    .map(|s| s.to_string())
                    .unwrap_or_else(|| "-".to_string()),
                r.external_ref.clone(),
                r.created_at.format("%Y-%m-%d %H:%M UTC").to_string(),
            ]);
        }
        println!("{table}");
        if let Some(cursor) = &page.cursor {
            println!(
                "Next cursor: {}",
                crate::output::sanitize_terminal_text(cursor)
            );
        }
    })
}

async fn run_runs_get(ctx: &AppContext, args: MetricsRunIdArgs) -> CliResult<()> {
    let (client, _) = ctx.authed_client()?;
    let path = format!("/api/metrics-v2/runs/{}", args.run_id);
    let raw: Value = client.get_json(&path).await?;
    let detail: MetricsRunDetail = serde_json::from_value(raw.clone()).map_err(|err| {
        CliError::network(
            "invalid_response_json",
            format!("Unexpected /api/metrics-v2/runs/{{id}} response shape: {err}"),
            None,
        )
    })?;

    ctx.output.emit_value(&raw, || {
        let r = &detail.run;
        println!("ID:           {}", r.id);
        println!(
            "Name:         {}",
            crate::output::sanitize_terminal_text(&r.name)
        );
        println!(
            "State:        {}",
            crate::output::sanitize_terminal_text(&r.state)
        );
        println!(
            "External Ref: {}",
            crate::output::sanitize_terminal_text(&r.external_ref)
        );
        println!(
            "Fork Ref:     {}",
            crate::output::sanitize_terminal_text(&r.fork_ref)
        );
        println!(
            "Lineage Ref:  {}",
            crate::output::sanitize_terminal_text(&r.lineage_ref)
        );
        println!("Parent Ref:   {}", fmt_opt_str(r.parent_ref.as_deref()));
        println!(
            "Last Step:    {}",
            r.last_step
                .map(|s| s.to_string())
                .unwrap_or_else(|| "-".to_string())
        );
        println!("Fork Runs:    {}", detail.fork.len());
        println!("Lineage Runs: {}", detail.lineage.len());
        println!("Created At:   {}", fmt_timestamp(r.created_at));
        println!("Updated At:   {}", fmt_timestamp(r.updated_at));
    })
}

async fn run_runs_metrics(ctx: &AppContext, args: MetricsRunMetricsArgs) -> CliResult<()> {
    let (client, _) = ctx.authed_client()?;
    let path = format!("/api/metrics-v2/runs/{}/metrics", args.run_id);
    let mut query = Vec::new();
    if let Some(q) = args.q {
        query.push(("q".to_string(), q));
    }
    if let Some(limit) = args.limit {
        query.push(("limit".to_string(), limit.to_string()));
    }
    if let Some(cursor) = args.cursor {
        query.push(("cursor".to_string(), cursor));
    }

    let raw: Value = client.get_json_with_query(&path, &query).await?;
    let page: MetricsCatalogPage = serde_json::from_value(raw.clone()).map_err(|err| {
        CliError::network(
            "invalid_response_json",
            format!("Unexpected /api/metrics-v2/runs/{{id}}/metrics response shape: {err}"),
            None,
        )
    })?;

    ctx.output.emit_list(&raw, "metrics", || {
        if page.metrics.is_empty() {
            println!("No metrics found for run {}.", args.run_id);
            return;
        }
        let mut table = new_table(&["Metric", "Series", "Points", "Steps", "Label Keys"]);
        for m in &page.metrics {
            let keys = if m.label_keys.is_empty() {
                "-".to_string()
            } else {
                m.label_keys
                    .iter()
                    .map(|(k, count)| format!("{k}({count})"))
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            table.add_row(vec![
                m.metric.clone(),
                m.series.to_string(),
                m.points.to_string(),
                format!("{}..={}", m.first_step, m.last_step),
                keys,
            ]);
        }
        println!("{table}");
        if page.whole {
            println!("Whole catalog returned.");
        }
        if let Some(cursor) = &page.cursor {
            println!(
                "Next cursor: {}",
                crate::output::sanitize_terminal_text(cursor)
            );
        }
    })
}

async fn run_projects_list(ctx: &AppContext, args: MetricsProjectsListArgs) -> CliResult<()> {
    let (client, _) = ctx.authed_client()?;
    let mut query = Vec::new();
    if let Some(q) = args.q {
        query.push(("q".to_string(), q));
    }
    if let Some(limit) = args.limit {
        query.push(("limit".to_string(), limit.to_string()));
    }
    if let Some(cursor) = args.cursor {
        query.push(("cursor".to_string(), cursor));
    }

    let raw: Value = client
        .get_json_with_query("/api/metrics-v2/projects", &query)
        .await?;
    let parsed: MetricsProjectList = serde_json::from_value(raw.clone()).map_err(|err| {
        CliError::network(
            "invalid_response_json",
            format!("Unexpected /api/metrics-v2/projects response shape: {err}"),
            None,
        )
    })?;

    ctx.output.emit_list(&raw, "projects", || {
        if parsed.projects.is_empty() {
            println!("No metrics projects found.");
            return;
        }
        let mut table = new_table(&["ID", "Name", "Runs", "Description", "Updated At"]);
        for p in &parsed.projects {
            table.add_row(vec![
                p.id.to_string(),
                p.name.clone(),
                p.run_count.to_string(),
                if p.description.is_empty() {
                    "-".to_string()
                } else {
                    p.description.clone()
                },
                p.updated_at.format("%Y-%m-%d %H:%M UTC").to_string(),
            ]);
        }
        println!("{table}");
        if let Some(cursor) = &parsed.cursor {
            println!(
                "Next cursor: {}",
                crate::output::sanitize_terminal_text(cursor)
            );
        }
    })
}

async fn run_projects_get(ctx: &AppContext, args: MetricsProjectIdArgs) -> CliResult<()> {
    let (client, _) = ctx.authed_client()?;
    let path = format!("/api/metrics-v2/projects/{}", args.id);
    let raw: Value = client.get_json(&path).await?;
    let proj: MetricsProject = serde_json::from_value(raw.clone()).map_err(|err| {
        CliError::network(
            "invalid_response_json",
            format!("Unexpected /api/metrics-v2/projects/{{id}} response shape: {err}"),
            None,
        )
    })?;

    ctx.output.emit_value(&raw, || {
        println!("ID:          {}", proj.id);
        println!(
            "Name:        {}",
            crate::output::sanitize_terminal_text(&proj.name)
        );
        println!(
            "Description: {}",
            fmt_opt_str(Some(proj.description.as_str()))
        );
        println!("Runs:        {}", proj.runs.len());
        println!("Created At:  {}", fmt_timestamp(proj.created_at));
        println!("Updated At:  {}", fmt_timestamp(proj.updated_at));
        if !proj.runs.is_empty() {
            println!();
            let mut table = new_table(&[
                "ID",
                "Name",
                "State",
                "Last Step",
                "External Ref",
                "Added At",
            ]);
            for r in &proj.runs {
                let ts = r
                    .added_at
                    .or(r.created_at)
                    .map(|t| t.format("%Y-%m-%d %H:%M UTC").to_string())
                    .unwrap_or_else(|| "-".to_string());
                table.add_row(vec![
                    r.id.to_string(),
                    if r.name.is_empty() {
                        "-".to_string()
                    } else {
                        r.name.clone()
                    },
                    if r.state.is_empty() {
                        "-".to_string()
                    } else {
                        r.state.clone()
                    },
                    r.last_step
                        .map(|s| s.to_string())
                        .unwrap_or_else(|| "-".to_string()),
                    if r.external_ref.is_empty() {
                        "-".to_string()
                    } else {
                        r.external_ref.clone()
                    },
                    ts,
                ]);
            }
            println!("{table}");
        }
    })
}

async fn run_summary(ctx: &AppContext, args: MetricsSummaryArgs) -> CliResult<()> {
    let (client, _) = ctx.authed_client()?;
    let req = MetricsSummaryRequest {
        run: args.run_id,
        metrics: args.metrics,
    };
    let raw: Value = client
        .post_json("/api/metrics-v2/summary", &req, true, true)
        .await?;
    let summary: MetricsSummary = serde_json::from_value(raw.clone()).map_err(|err| {
        CliError::network(
            "invalid_response_json",
            format!("Unexpected /api/metrics-v2/summary response shape: {err}"),
            None,
        )
    })?;

    if summary.truncated {
        eprintln!("Warning: summary results were truncated by the server.");
    }

    ctx.output.emit_list(&raw, "metrics", || {
        if summary.metrics.is_empty() {
            println!("No summary entries found for run {}.", args.run_id);
            return;
        }
        let mut table = new_table(&["Metric", "Labels", "Steps", "Last", "Min", "Max"]);
        for item in &summary.metrics {
            table.add_row(vec![
                item.metric.clone(),
                format_labels(&item.labels),
                item.steps.to_string(),
                format_step_val(item.last.as_ref()),
                format_step_val(item.min.as_ref()),
                format_step_val(item.max.as_ref()),
            ]);
        }
        println!("{table}");
    })
}

async fn run_series_catalog(ctx: &AppContext, args: JsonPayloadArgs) -> CliResult<()> {
    let body = read_json_input(
        args.file.as_deref(),
        args.body.as_deref(),
        "Provide --file <json> or --body <json> with a MetricsSeriesCatalogQuery object.",
    )?;
    let (client, _) = ctx.authed_client()?;
    let raw: Value = client
        .post_json("/api/metrics-v2/series/catalog", &body, true, true)
        .await?;
    let catalog: MetricsSeriesCatalog = serde_json::from_value(raw.clone()).map_err(|err| {
        CliError::network(
            "invalid_response_json",
            format!("Unexpected /api/metrics-v2/series/catalog response shape: {err}"),
            None,
        )
    })?;

    ctx.output.emit_list(&raw, "series", || {
        if catalog.series.is_empty() {
            println!("No series found.");
            return;
        }
        let mut table = new_table(&["Labels", "Forks", "Steps"]);
        for entry in &catalog.series {
            table.add_row(vec![
                format_labels(&entry.labels),
                entry.forks.to_string(),
                format!("{}..={}", entry.first_step, entry.last_step),
            ]);
        }
        println!("{table}");
        if let Some(cursor) = &catalog.cursor {
            println!(
                "Next cursor: {}",
                crate::output::sanitize_terminal_text(cursor)
            );
        }
    })
}

async fn run_series_lines(ctx: &AppContext, args: JsonPayloadArgs) -> CliResult<()> {
    let body = read_json_input(
        args.file.as_deref(),
        args.body.as_deref(),
        "Provide --file <json> or --body <json> with a MetricsSeriesQuery object.",
    )?;
    let (client, _) = ctx.authed_client()?;
    let raw: Value = client
        .post_json("/api/metrics-v2/series/lines", &body, true, true)
        .await?;
    let parsed: MetricsSeriesResponse = serde_json::from_value(raw.clone()).map_err(|err| {
        CliError::network(
            "invalid_response_json",
            format!("Unexpected /api/metrics-v2/series/lines response shape: {err}"),
            None,
        )
    })?;

    if parsed.truncated {
        eprintln!("Warning: series lines were truncated by the server.");
    }

    ctx.output.emit_list(&raw, "lines", || {
        if parsed.lines.is_empty() {
            println!("No series lines returned.");
            return;
        }
        let mut table = new_table(&["Fork Ref", "Labels", "Points", "Steps", "Downsampled"]);
        for line in &parsed.lines {
            table.add_row(vec![
                line.fork_ref.clone(),
                format_labels(&line.labels),
                line.points.len().to_string(),
                line.steps.to_string(),
                line.downsampled.to_string(),
            ]);
        }
        println!("{table}");
        if let Some(width) = parsed.bucket_width {
            println!("Bucket width: {width}");
        }
    })
}

async fn run_query(ctx: &AppContext, args: MetricsQueryArgs) -> CliResult<()> {
    let body = read_json_input(
        args.file.as_deref(),
        args.body.as_deref(),
        "Provide --file <json> or --body <json> with a MetricsQueryRequest object.",
    )?;
    let (client, _) = ctx.authed_client()?;
    let raw: Value = client
        .post_json("/api/metrics-v2/query", &body, true, true)
        .await?;
    let parsed: MetricsQueryResponse = serde_json::from_value(raw.clone()).map_err(|err| {
        CliError::network(
            "invalid_response_json",
            format!("Unexpected /api/metrics-v2/query response shape: {err}"),
            None,
        )
    })?;

    if parsed.truncated && !ctx.output.quiet {
        eprintln!("Warning: query results were truncated by the server.");
    }

    ctx.output.emit_list(&raw, "lines", || {
        if parsed.lines.is_empty() {
            println!("No query lines returned.");
        } else {
            let mut run_names: HashMap<Uuid, &str> = HashMap::new();
            for rs in &parsed.run_sets {
                for r in &rs.runs {
                    if !r.name.is_empty() {
                        run_names.insert(r.id, r.name.as_str());
                    }
                }
            }
            let mut table = new_table(&[
                "Run", "Metric", "Labels", "Points", "Steps", "Last", "Min", "Max",
            ]);
            for line in &parsed.lines {
                let run_label = run_names
                    .get(&line.run)
                    .map(|name| (*name).to_string())
                    .unwrap_or_else(|| line.run.to_string());
                let (points_col, last_col, min_col, max_col) = match &line.shape {
                    MetricsQueryLineShape::Points {
                        points,
                        last,
                        min,
                        max,
                    } => (
                        points.len().to_string(),
                        format_step_val(last.as_ref()),
                        format_step_val(min.as_ref()),
                        format_step_val(max.as_ref()),
                    ),
                    MetricsQueryLineShape::Value { value, step } => {
                        let reduced = match (value, step) {
                            (Some(v), Some(s)) => format!("{v} @{s}"),
                            (Some(v), None) => format!("{v}"),
                            _ => "-".to_string(),
                        };
                        (
                            "reduced".to_string(),
                            reduced,
                            "-".to_string(),
                            "-".to_string(),
                        )
                    }
                };
                table.add_row(vec![
                    run_label,
                    line.metric.clone(),
                    format_labels(&line.labels),
                    points_col,
                    line.steps.to_string(),
                    last_col,
                    min_col,
                    max_col,
                ]);
            }
            println!("{table}");
        }
        if let Some(bucket) = &parsed.bucket {
            println!("Bucket width: {}", bucket.width);
        }
        if !parsed.empty.is_empty() {
            let empty_desc = parsed
                .empty
                .iter()
                .map(|e| {
                    format!(
                        "run_set[{}]:{}",
                        e.run_set,
                        crate::output::sanitize_terminal_text(&e.metric)
                    )
                })
                .collect::<Vec<_>>()
                .join(", ");
            println!("Empty pairs: {empty_desc}");
        }
    })
}

async fn run_boards_list(ctx: &AppContext, args: MetricsBoardsListArgs) -> CliResult<()> {
    let (client, _) = ctx.authed_client()?;
    let mut query = vec![("limit".to_string(), args.limit.to_string())];
    if let Some(q) = args.q {
        query.push(("q".to_string(), q));
    }
    if let Some(cursor) = args.cursor {
        query.push(("cursor".to_string(), cursor));
    }

    let raw: Value = client
        .get_json_with_query("/api/metrics-v2/boards", &query)
        .await?;
    let parsed: MetricsBoardList = serde_json::from_value(raw.clone()).map_err(|err| {
        CliError::network(
            "invalid_response_json",
            format!("Unexpected /api/metrics-v2/boards response shape: {err}"),
            None,
        )
    })?;

    ctx.output.emit_list(&raw, "boards", || {
        if parsed.boards.is_empty() {
            println!("No metrics boards found.");
            return;
        }
        let mut table = new_table(&["ID", "Name", "Panels", "Updated By", "Updated At"]);
        for b in &parsed.boards {
            table.add_row(vec![
                b.id.to_string(),
                b.name.clone(),
                b.panel_count.to_string(),
                b.updated_by.clone(),
                b.updated_at.format("%Y-%m-%d %H:%M UTC").to_string(),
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

async fn run_boards_get(ctx: &AppContext, args: MetricsBoardIdArgs) -> CliResult<()> {
    let (client, _) = ctx.authed_client()?;
    let path = format!("/api/metrics-v2/boards/{}", args.id);
    let raw: Value = client.get_json(&path).await?;
    let board: MetricsBoard = serde_json::from_value(raw.clone()).map_err(|err| {
        CliError::network(
            "invalid_response_json",
            format!("Unexpected /api/metrics-v2/boards/{{id}} response shape: {err}"),
            None,
        )
    })?;

    ctx.output.emit_value(&raw, || print_board_detail(&board))
}

async fn run_boards_create(ctx: &AppContext, args: JsonPayloadArgs) -> CliResult<()> {
    let body = read_json_input(
        args.file.as_deref(),
        args.body.as_deref(),
        "Provide --file <json> or --body <json> with a CreateMetricsBoard object.",
    )?;
    let (client, _) = ctx.authed_client()?;
    let raw: Value = client
        .post_json("/api/metrics-v2/boards", &body, true, true)
        .await?;
    let board: MetricsBoard = serde_json::from_value(raw.clone()).map_err(|err| {
        CliError::network(
            "invalid_response_json",
            format!("Unexpected create board response shape: {err}"),
            None,
        )
    })?;

    ctx.output.emit_value(&raw, || {
        println!("Created board:");
        print_board_detail(&board);
    })
}

async fn run_boards_replace(ctx: &AppContext, args: MetricsBoardReplaceArgs) -> CliResult<()> {
    let body = read_json_input(
        args.file.as_deref(),
        args.body.as_deref(),
        "Provide --file <json> or --body <json> with a ReplaceMetricsBoard object.",
    )?;
    let (client, _) = ctx.authed_client()?;
    let path = format!("/api/metrics-v2/boards/{}", args.id);
    let raw: Value = client.put_json(&path, &body).await?;
    let board: MetricsBoard = serde_json::from_value(raw.clone()).map_err(|err| {
        CliError::network(
            "invalid_response_json",
            format!("Unexpected replace board response shape: {err}"),
            None,
        )
    })?;

    ctx.output.emit_value(&raw, || {
        println!("Replaced board:");
        print_board_detail(&board);
    })
}

async fn run_boards_delete(ctx: &AppContext, args: MetricsBoardIdArgs) -> CliResult<()> {
    ctx.output.confirm_destructive(
        &format!("delete metrics board {}", args.id),
        &format!("Pass --yes to confirm deleting metrics board {}.", args.id),
    )?;

    let (client, _) = ctx.authed_client()?;
    let path = format!("/api/metrics-v2/boards/{}", args.id);
    client.delete_no_content(&path).await?;
    let payload = json!({
        "id": args.id,
        "deleted": true,
    });

    ctx.output.emit_value(&payload, || {
        println!("Deleted metrics board {}.", args.id);
    })
}

fn format_labels(labels: &BTreeMap<String, String>) -> String {
    if labels.is_empty() {
        "{}".to_string()
    } else {
        labels
            .iter()
            .map(|(k, v)| {
                format!(
                    "{}={}",
                    crate::output::sanitize_terminal_text(k),
                    crate::output::sanitize_terminal_text(v)
                )
            })
            .collect::<Vec<_>>()
            .join(", ")
    }
}

fn format_step_val(val: Option<&MetricsStepValue>) -> String {
    match val {
        Some(v) => format!("{} @{}", v.value, v.step),
        None => "-".to_string(),
    }
}

fn print_board_detail(board: &MetricsBoard) {
    let panel_count = board.panels.as_array().map(Vec::len).unwrap_or(0);
    println!("ID:          {}", board.id);
    println!(
        "Name:        {}",
        crate::output::sanitize_terminal_text(&board.name)
    );
    println!("Description: {}", fmt_opt_str(board.description.as_deref()));
    println!("Panels:      {panel_count}");
    println!("Created By:  {}", fmt_opt_str(board.created_by.as_deref()));
    println!(
        "Updated By:  {}",
        crate::output::sanitize_terminal_text(&board.updated_by)
    );
    println!("Created At:  {}", fmt_timestamp(board.created_at));
    println!("Updated At:  {}", fmt_timestamp(board.updated_at));
}
