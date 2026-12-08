//! `river projects` — list, inspect, update, and chart training run projects.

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
    about = "Manage training run projects and project metric views",
    after_help = "Examples:\n  river projects list\n  river projects list --search eval --limit 25 --json\n  river projects get <PROJECT_UUID>\n  river projects runs <PROJECT_UUID> --limit 50\n  river projects update <PROJECT_UUID> --description \"RL sweep\" --pin reward/mean --pin train/loss\n  river projects metric-catalog <PROJECT_UUID> --runs-file runs.json\n  river projects metric-series <PROJECT_UUID> --file series-query.json"
)]
pub struct ProjectsArgs {
    #[command(subcommand)]
    pub command: ProjectsCommand,
}

#[derive(Debug, Subcommand)]
pub enum ProjectsCommand {
    /// List projects (GET /api/projects)
    List(ProjectsListArgs),
    /// Show details and pinned metrics for one project (GET /api/projects/{id})
    Get(ProjectIdArgs),
    /// List cursor-paginated member runs of a project (POST /api/projects/{id}/runs/query)
    Runs(ProjectRunsArgs),
    /// Update a project's description and/or pinned metrics (PATCH /api/projects/{id})
    Update(ProjectUpdateArgs),
    /// Query the metric catalog across selected project runs (POST /api/projects/{id}/metric-catalog)
    MetricCatalog(ProjectMetricCatalogArgs),
    /// Query a metric series across selected project runs (POST /api/projects/{id}/metric-series)
    MetricSeries(ProjectMetricSeriesArgs),
}

#[derive(Debug, Args)]
#[command(
    after_help = "Examples:\n  river projects list\n  river projects list --search sft --limit 20 --jsonl --fields id,name,run_count"
)]
pub struct ProjectsListArgs {
    /// Maximum projects to return per page (1–200)
    #[arg(long, default_value_t = 50)]
    pub limit: i64,

    /// Case-insensitive substring filter on project name
    #[arg(long)]
    pub search: Option<String>,

    /// Pagination cursor returned as next_cursor from a previous page
    #[arg(long)]
    pub cursor: Option<String>,
}

#[derive(Debug, Args)]
#[command(
    after_help = "Examples:\n  river projects get 11111111-2222-3333-4444-555555555555\n  river projects get 11111111-2222-3333-4444-555555555555 --json"
)]
pub struct ProjectIdArgs {
    /// Project UUID
    pub id: Uuid,
}

#[derive(Debug, Args)]
#[command(
    after_help = "Examples:\n  river projects runs 11111111-2222-3333-4444-555555555555\n  river projects runs 11111111-2222-3333-4444-555555555555 --limit 25 --json"
)]
pub struct ProjectRunsArgs {
    /// Project UUID
    pub id: Uuid,

    /// Maximum runs to return per page (1–200)
    #[arg(long, default_value_t = 50)]
    pub limit: i64,

    /// Pagination cursor returned as next_cursor from a previous page
    #[arg(long)]
    pub cursor: Option<String>,
}

#[derive(Debug, Args)]
#[command(
    after_help = "Examples:\n  river projects update <PROJECT_UUID> --description \"Baseline runs\"\n  river projects update <PROJECT_UUID> --revision 3 --pin train/loss --pin eval/accuracy\n  river projects update <PROJECT_UUID> --clear-pins"
)]
pub struct ProjectUpdateArgs {
    /// Project UUID
    pub id: Uuid,

    /// Expected project revision (auto-fetched from GET /api/projects/{id} when omitted)
    #[arg(long)]
    pub revision: Option<i64>,

    /// New project description (pass an empty string to clear it)
    #[arg(long)]
    pub description: Option<String>,

    /// Metric name to pin (repeatable; replaces the complete pin list in order)
    #[arg(long = "pin", conflicts_with = "clear_pins")]
    pub pinned_metrics: Vec<String>,

    /// Clear all pinned metrics
    #[arg(long, conflicts_with = "pinned_metrics")]
    pub clear_pins: bool,
}

#[derive(Debug, Args)]
#[command(
    after_help = "Examples:\n  river projects metric-catalog <PROJECT_UUID> --runs-file runs.json\n  echo '{\"runs\":[{\"cell\":\"c1\",\"training_run_id\":\"run_1\"}]}' | river projects metric-catalog <PROJECT_UUID> --runs-file -"
)]
pub struct ProjectMetricCatalogArgs {
    /// Project UUID
    pub id: Uuid,

    /// JSON file containing {\"runs\": [{\"cell\": ..., \"training_run_id\": ...}]} (or a bare JSON array), or '-' for stdin
    #[arg(long, value_name = "FILE|-")]
    pub runs_file: String,
}

#[derive(Debug, Args)]
#[command(
    after_help = "Examples:\n  river projects metric-series <PROJECT_UUID> --file series.json\n  cat series.json | river projects metric-series <PROJECT_UUID> --file - --json"
)]
pub struct ProjectMetricSeriesArgs {
    /// Project UUID
    pub id: Uuid,

    /// JSON ProjectSelectionSeriesRequest file path, or '-' for stdin
    #[arg(long, value_name = "FILE|-", conflicts_with = "body")]
    pub file: Option<String>,

    /// Inline JSON ProjectSelectionSeriesRequest body
    #[arg(long, value_name = "JSON", conflicts_with = "file")]
    pub body: Option<String>,
}

#[derive(Debug, Serialize)]
struct QueryProjectRunsRequest {
    limit: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    cursor: Option<String>,
}

#[derive(Debug, Serialize)]
struct UpdateProjectRequest {
    revision: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pinned_metrics: Option<Vec<String>>,
}

#[derive(Debug, Deserialize)]
struct ProjectList {
    #[serde(default)]
    projects: Vec<ProjectSummary>,
    next_cursor: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ProjectSummary {
    id: Uuid,
    name: String,
    created_by_email: Option<String>,
    run_count: i64,
    last_run_added_at: Option<DateTime<Utc>>,
    created_at: DateTime<Utc>,
}

#[derive(Debug, Deserialize)]
struct ProjectDetail {
    id: Uuid,
    name: String,
    description: Option<String>,
    created_by_email: Option<String>,
    view_settings: ProjectViewSettings,
    revision: i64,
    run_count: i64,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

#[derive(Debug, Deserialize)]
struct ProjectViewSettings {
    #[serde(default)]
    pinned_metrics: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct ProjectRunPage {
    #[serde(default)]
    runs: Vec<ProjectRun>,
    #[serde(default)]
    unavailable_runs: Vec<ProjectRunRef>,
    next_cursor: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ProjectRun {
    cell: String,
    training_run_id: String,
    name: Option<String>,
    base_model: String,
    status: String,
    color_index: i32,
    added_at: DateTime<Utc>,
}

#[derive(Debug, Deserialize)]
struct ProjectRunRef {
    cell: String,
    training_run_id: String,
}

#[derive(Debug, Deserialize)]
struct ProjectSelectionCatalog {
    #[serde(default)]
    metrics: Vec<ProjectMetric>,
    #[serde(default)]
    runs: Vec<ProjectRun>,
    #[serde(default)]
    unavailable_runs: Vec<ProjectRunRef>,
}

#[derive(Debug, Deserialize)]
struct ProjectMetric {
    name: String,
    default_x: String,
    run_count: usize,
}

#[derive(Debug, Deserialize)]
struct ProjectMetricSeries {
    metric: String,
    x: String,
    #[serde(default)]
    series: Vec<ProjectRunSeries>,
}

#[derive(Debug, Deserialize)]
struct ProjectRunSeries {
    training_run_id: String,
    stream_id: Uuid,
    #[serde(default)]
    points: Vec<Value>,
    downsampled: bool,
    missing_x: u64,
}

pub async fn run(ctx: &AppContext, args: ProjectsArgs) -> CliResult<()> {
    match args.command {
        ProjectsCommand::List(list_args) => run_list(ctx, list_args).await,
        ProjectsCommand::Get(id_args) => run_get(ctx, id_args).await,
        ProjectsCommand::Runs(runs_args) => run_runs(ctx, runs_args).await,
        ProjectsCommand::Update(upd_args) => run_update(ctx, upd_args).await,
        ProjectsCommand::MetricCatalog(cat_args) => run_metric_catalog(ctx, cat_args).await,
        ProjectsCommand::MetricSeries(ser_args) => run_metric_series(ctx, ser_args).await,
    }
}

async fn run_list(ctx: &AppContext, args: ProjectsListArgs) -> CliResult<()> {
    let (client, _) = ctx.authed_client()?;
    let mut query = vec![("limit".to_string(), args.limit.to_string())];
    if let Some(search) = args.search {
        query.push(("search".to_string(), search));
    }
    if let Some(cursor) = args.cursor {
        query.push(("cursor".to_string(), cursor));
    }

    let raw: Value = client.get_json_with_query("/api/projects", &query).await?;
    let parsed: ProjectList = serde_json::from_value(raw.clone()).map_err(|err| {
        CliError::network(
            "invalid_response_json",
            format!("Unexpected /api/projects response shape: {err}"),
            None,
        )
    })?;

    ctx.output.emit_list(&raw, "projects", || {
        if parsed.projects.is_empty() {
            println!("No projects found.");
            return;
        }
        let mut table = new_table(&[
            "ID",
            "Name",
            "Runs",
            "Created By",
            "Last Run Added",
            "Created At",
        ]);
        for p in &parsed.projects {
            table.add_row(vec![
                p.id.to_string(),
                p.name.clone(),
                p.run_count.to_string(),
                fmt_opt_str(p.created_by_email.as_deref()).to_string(),
                p.last_run_added_at
                    .map(|t| t.format("%Y-%m-%d %H:%M UTC").to_string())
                    .unwrap_or_else(|| "-".to_string()),
                p.created_at.format("%Y-%m-%d %H:%M UTC").to_string(),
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

async fn run_get(ctx: &AppContext, args: ProjectIdArgs) -> CliResult<()> {
    let (client, _) = ctx.authed_client()?;
    let path = format!("/api/projects/{}", args.id);
    let raw: Value = client.get_json(&path).await?;
    let detail: ProjectDetail = serde_json::from_value(raw.clone()).map_err(|err| {
        CliError::network(
            "invalid_response_json",
            format!("Unexpected /api/projects/{{id}} response shape: {err}"),
            None,
        )
    })?;

    ctx.output
        .emit_value(&raw, || print_project_detail(&detail))
}

async fn run_runs(ctx: &AppContext, args: ProjectRunsArgs) -> CliResult<()> {
    let (client, _) = ctx.authed_client()?;
    let path = format!("/api/projects/{}/runs/query", args.id);
    let req = QueryProjectRunsRequest {
        limit: args.limit,
        cursor: args.cursor,
    };
    let raw: Value = client.post_json(&path, &req, true, true).await?;
    let page: ProjectRunPage = serde_json::from_value(raw.clone()).map_err(|err| {
        CliError::network(
            "invalid_response_json",
            format!("Unexpected /api/projects/{{id}}/runs/query response shape: {err}"),
            None,
        )
    })?;

    if !page.unavailable_runs.is_empty() {
        let names: Vec<String> = page
            .unavailable_runs
            .iter()
            .map(|r| {
                format!(
                    "{}/{}",
                    crate::output::sanitize_terminal_text(&r.cell),
                    crate::output::sanitize_terminal_text(&r.training_run_id)
                )
            })
            .collect();
        eprintln!("Note: unavailable runs on this page: {}", names.join(", "));
    }

    ctx.output.emit_list(&raw, "runs", || {
        if page.runs.is_empty() {
            println!("No runs found in project {}.", args.id);
        } else {
            let mut table = new_table(&[
                "Cell",
                "Run ID",
                "Name",
                "Base Model",
                "Status",
                "Color",
                "Added At",
            ]);
            for r in &page.runs {
                table.add_row(vec![
                    r.cell.clone(),
                    r.training_run_id.clone(),
                    fmt_opt_str(r.name.as_deref()).to_string(),
                    r.base_model.clone(),
                    r.status.clone(),
                    r.color_index.to_string(),
                    r.added_at.format("%Y-%m-%d %H:%M UTC").to_string(),
                ]);
            }
            println!("{table}");
        }
        if let Some(cursor) = &page.next_cursor {
            println!(
                "Next cursor: {}",
                crate::output::sanitize_terminal_text(cursor)
            );
        }
    })
}

async fn run_update(ctx: &AppContext, args: ProjectUpdateArgs) -> CliResult<()> {
    let pinned_metrics = if args.clear_pins {
        Some(Vec::new())
    } else if !args.pinned_metrics.is_empty() {
        Some(args.pinned_metrics)
    } else {
        None
    };

    if args.description.is_none() && pinned_metrics.is_none() {
        return Err(CliError::usage(
            "missing_update_fields",
            "Provide at least one of --description, --pin <metric>, or --clear-pins.",
            None,
        ));
    }

    let (client, _) = ctx.authed_client()?;
    let path = format!("/api/projects/{}", args.id);
    let revision = match args.revision {
        Some(rev) => rev,
        None => {
            let current: ProjectDetail = client.get_json(&path).await?;
            current.revision
        }
    };

    let req = UpdateProjectRequest {
        revision,
        description: args.description,
        pinned_metrics,
    };
    let raw: Value = client.patch_json(&path, &req).await?;
    let updated: ProjectDetail = serde_json::from_value(raw.clone()).map_err(|err| {
        CliError::network(
            "invalid_response_json",
            format!("Unexpected PATCH /api/projects/{{id}} response shape: {err}"),
            None,
        )
    })?;

    ctx.output
        .emit_value(&raw, || print_project_detail(&updated))
}

async fn run_metric_catalog(ctx: &AppContext, args: ProjectMetricCatalogArgs) -> CliResult<()> {
    let parsed_input = read_json_input(
        Some(&args.runs_file),
        None,
        "Provide --runs-file <json> with selected project runs.",
    )?;
    let body = match parsed_input {
        Value::Array(arr) => json!({ "runs": arr }),
        other => other,
    };

    let (client, _) = ctx.authed_client()?;
    let path = format!("/api/projects/{}/metric-catalog", args.id);
    let raw: Value = client.post_json(&path, &body, true, true).await?;
    let catalog: ProjectSelectionCatalog = serde_json::from_value(raw.clone()).map_err(|err| {
        CliError::network(
            "invalid_response_json",
            format!("Unexpected /api/projects/{{id}}/metric-catalog response shape: {err}"),
            None,
        )
    })?;

    ctx.output.emit_list(&raw, "metrics", || {
        println!(
            "Selected Runs: {} available, {} unavailable",
            catalog.runs.len(),
            catalog.unavailable_runs.len()
        );
        if catalog.metrics.is_empty() {
            println!("No metrics found for the selected runs.");
            return;
        }
        println!();
        let mut table = new_table(&["Metric", "Default X", "Runs"]);
        for m in &catalog.metrics {
            table.add_row(vec![
                m.name.clone(),
                m.default_x.clone(),
                m.run_count.to_string(),
            ]);
        }
        println!("{table}");
    })
}

async fn run_metric_series(ctx: &AppContext, args: ProjectMetricSeriesArgs) -> CliResult<()> {
    let body = read_json_input(
        args.file.as_deref(),
        args.body.as_deref(),
        "Provide --file <json> or --body <json> with a ProjectSelectionSeriesRequest object.",
    )?;
    let (client, _) = ctx.authed_client()?;
    let path = format!("/api/projects/{}/metric-series", args.id);
    let raw: Value = client.post_json(&path, &body, true, true).await?;
    let parsed: ProjectMetricSeries = serde_json::from_value(raw.clone()).map_err(|err| {
        CliError::network(
            "invalid_response_json",
            format!("Unexpected /api/projects/{{id}}/metric-series response shape: {err}"),
            None,
        )
    })?;

    ctx.output.emit_list(&raw, "series", || {
        println!(
            "Metric: {} (x={})",
            crate::output::sanitize_terminal_text(&parsed.metric),
            crate::output::sanitize_terminal_text(&parsed.x)
        );
        if parsed.series.is_empty() {
            println!("No series returned.");
            return;
        }
        println!();
        let mut table = new_table(&["Run ID", "Stream ID", "Points", "Downsampled", "Missing X"]);
        for s in &parsed.series {
            table.add_row(vec![
                s.training_run_id.clone(),
                s.stream_id.to_string(),
                s.points.len().to_string(),
                s.downsampled.to_string(),
                s.missing_x.to_string(),
            ]);
        }
        println!("{table}");
    })
}

fn print_project_detail(detail: &ProjectDetail) {
    println!("ID:             {}", detail.id);
    println!(
        "Name:           {}",
        crate::output::sanitize_terminal_text(&detail.name)
    );
    println!(
        "Description:    {}",
        fmt_opt_str(detail.description.as_deref())
    );
    println!(
        "Created By:     {}",
        fmt_opt_str(detail.created_by_email.as_deref())
    );
    println!("Revision:       {}", detail.revision);
    println!("Run Count:      {}", detail.run_count);
    println!(
        "Pinned Metrics: {}",
        if detail.view_settings.pinned_metrics.is_empty() {
            "-".to_string()
        } else {
            detail
                .view_settings
                .pinned_metrics
                .iter()
                .map(|m| crate::output::sanitize_terminal_text(m))
                .collect::<Vec<_>>()
                .join(", ")
        }
    );
    println!("Created At:     {}", fmt_timestamp(detail.created_at));
    println!("Updated At:     {}", fmt_timestamp(detail.updated_at));
}
