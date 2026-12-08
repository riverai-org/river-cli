//! `river deployments` — list, create, scale, and delete dedicated model deployments.

use std::collections::BTreeMap;

use clap::{Args, Subcommand};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use uuid::Uuid;

use crate::commands::{AppContext, encode_path_segment, read_json_input};
use crate::error::{CliError, CliResult};
use crate::output::{fmt_timestamp_str, new_table};

const MICRO_USD_PER_USD: f64 = 1_000_000.0;

#[derive(Debug, Args)]
#[command(
    about = "Manage dedicated model deployments",
    after_help = "Examples:\n  river deployments list\n  river deployments list --json\n  river deployments create c1 --file deployment.json\n  river deployments create c1 --base-model Qwen/Qwen3-30B-A3B --unified-replicas 1\n  river deployments scale c1 dep_abc123 --unified-replicas 2\n  river deployments delete c1 dep_abc123 --yes"
)]
pub struct DeploymentsArgs {
    #[command(subcommand)]
    pub command: DeploymentsCommand,
}

#[derive(Debug, Subcommand)]
pub enum DeploymentsCommand {
    /// List dedicated deployments and per-cell capabilities (GET /api/deployments)
    #[command(
        after_help = "Examples:\n  river deployments list\n  river deployments list --json\n  river deployments list --jsonl --fields cell,id,model,phase"
    )]
    List,
    /// Create a dedicated deployment in a cell (POST /api/deployments/{cell})
    Create(DeploymentCreateArgs),
    /// Scale an existing dedicated deployment (POST /api/deployments/{cell}/{id}/scale)
    Scale(DeploymentScaleArgs),
    /// Delete a dedicated deployment (DELETE /api/deployments/{cell}/{id})
    Delete(DeploymentDeleteArgs),
}

#[derive(Debug, Args)]
#[command(
    after_help = "Examples:\n  river deployments create c1 --file deployment.json\n  river deployments create c1 --body '{\"base_model\":\"Qwen/Qwen3-30B-A3B\",\"capacity\":{\"unified_replicas\":1}}'\n  river deployments create c1 --checkpoint river://run_123/weights/final --unified-replicas 1"
)]
pub struct DeploymentCreateArgs {
    /// Target cell ID (e.g. c1)
    pub cell: String,

    /// JSON request body file path, or '-' for stdin
    #[arg(long, value_name = "FILE|-", conflicts_with_all = ["body", "checkpoint", "base_model", "unified_replicas", "prefill_replicas", "decode_replicas"])]
    pub file: Option<String>,

    /// Inline JSON request body string
    #[arg(long, value_name = "JSON", conflicts_with_all = ["file", "checkpoint", "base_model", "unified_replicas", "prefill_replicas", "decode_replicas"])]
    pub body: Option<String>,

    /// Checkpoint path (river://...) to deploy (mutually exclusive with --base-model)
    #[arg(long, conflicts_with = "base_model")]
    pub checkpoint: Option<String>,

    /// Base model ID to deploy (mutually exclusive with --checkpoint)
    #[arg(long, conflicts_with = "checkpoint")]
    pub base_model: Option<String>,

    /// Unified replica count
    #[arg(long)]
    pub unified_replicas: Option<i64>,

    /// Disaggregated prefill replica count
    #[arg(long)]
    pub prefill_replicas: Option<i64>,

    /// Disaggregated decode replica count
    #[arg(long)]
    pub decode_replicas: Option<i64>,

    /// Optional idempotency UUID (auto-generated when omitted)
    #[arg(long, value_name = "UUID")]
    pub idempotency_key: Option<Uuid>,
}

#[derive(Debug, Args)]
#[command(
    after_help = "Examples:\n  river deployments scale c1 dep_abc123 --unified-replicas 2\n  river deployments scale c1 dep_abc123 --prefill-replicas 2 --decode-replicas 4\n  river deployments scale c1 dep_abc123 --file scale.json"
)]
pub struct DeploymentScaleArgs {
    /// Target cell ID (e.g. c1)
    pub cell: String,

    /// Deployment ID
    pub id: String,

    /// JSON request body file path, or '-' for stdin
    #[arg(long, value_name = "FILE|-", conflicts_with_all = ["body", "unified_replicas", "prefill_replicas", "decode_replicas"])]
    pub file: Option<String>,

    /// Inline JSON request body string
    #[arg(long, value_name = "JSON", conflicts_with_all = ["file", "unified_replicas", "prefill_replicas", "decode_replicas"])]
    pub body: Option<String>,

    /// Unified replica count
    #[arg(long)]
    pub unified_replicas: Option<i64>,

    /// Disaggregated prefill replica count
    #[arg(long)]
    pub prefill_replicas: Option<i64>,

    /// Disaggregated decode replica count
    #[arg(long)]
    pub decode_replicas: Option<i64>,

    /// Optional idempotency UUID (auto-generated when omitted)
    #[arg(long, value_name = "UUID")]
    pub idempotency_key: Option<Uuid>,
}

#[derive(Debug, Args)]
#[command(
    after_help = "Examples:\n  river deployments delete c1 dep_abc123 --yes\n  river deployments delete c1 dep_abc123 --idempotency-key 11111111-2222-3333-4444-555555555555 --yes"
)]
pub struct DeploymentDeleteArgs {
    /// Target cell ID (e.g. c1)
    pub cell: String,

    /// Deployment ID
    pub id: String,

    /// Optional idempotency UUID (auto-generated when omitted)
    #[arg(long, value_name = "UUID")]
    pub idempotency_key: Option<Uuid>,
}

#[derive(Debug, Serialize)]
struct DeploymentCapacity {
    #[serde(skip_serializing_if = "Option::is_none")]
    unified_replicas: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    prefill_replicas: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    decode_replicas: Option<i64>,
}

#[derive(Debug, Serialize)]
struct DeleteDeploymentRequest {
    idempotency_key: Uuid,
}

#[derive(Debug, Deserialize)]
struct DeploymentRole {
    desired: i64,
    allocated: i64,
    ready: i64,
    pending: i64,
}

#[derive(Debug, Deserialize)]
struct ConsoleDeployment {
    id: String,
    model: String,
    base_url: String,
    #[serde(default)]
    base_model: String,
    topology: String,
    #[serde(default)]
    replicas: BTreeMap<String, DeploymentRole>,
    phase: String,
    phase_reason: Option<String>,
    created_at: String,
    updated_at: String,
    #[serde(default)]
    cell: String,
}

#[derive(Debug, Deserialize)]
struct DedicatedPrice {
    #[serde(default)]
    role: String,
    #[serde(default)]
    micro_usd_per_gpu_hour: i64,
}

#[derive(Debug, Deserialize)]
struct DeploymentModel {
    #[serde(default)]
    base_model: String,
    #[serde(default)]
    topology: String,
    #[serde(default)]
    can_create: bool,
    #[serde(default)]
    can_create_deployment: Option<bool>,
    #[serde(default)]
    can_scale: Option<bool>,
    #[serde(default)]
    gpus_per_replica: BTreeMap<String, i64>,
    #[serde(default)]
    pricing: Vec<DedicatedPrice>,
}

#[derive(Debug, Deserialize)]
struct DeploymentCell {
    #[serde(default)]
    cell: String,
    #[serde(default)]
    enabled: bool,
    #[serde(default)]
    base_model_creation: bool,
    #[serde(default)]
    max_replicas_per_role: Option<i64>,
    #[serde(default)]
    max_deployments_per_owner: Option<i64>,
    #[serde(default)]
    models: Vec<DeploymentModel>,
}

#[derive(Debug, Deserialize)]
struct DeploymentCellError {
    cell: String,
    message: String,
}

#[derive(Debug, Deserialize)]
struct ConsoleDeployments {
    configured: bool,
    read_only: bool,
    #[serde(default)]
    data: Vec<ConsoleDeployment>,
    #[serde(default)]
    cells: Vec<DeploymentCell>,
    #[serde(default)]
    cell_errors: Vec<DeploymentCellError>,
}

pub async fn run(ctx: &AppContext, args: DeploymentsArgs) -> CliResult<()> {
    match args.command {
        DeploymentsCommand::List => run_list(ctx).await,
        DeploymentsCommand::Create(create_args) => run_create(ctx, create_args).await,
        DeploymentsCommand::Scale(scale_args) => run_scale(ctx, scale_args).await,
        DeploymentsCommand::Delete(delete_args) => run_delete(ctx, delete_args).await,
    }
}

async fn run_list(ctx: &AppContext) -> CliResult<()> {
    let (client, _) = ctx.authed_client()?;
    let raw: Value = client.get_json("/api/deployments").await?;
    let parsed: ConsoleDeployments = serde_json::from_value(raw.clone()).map_err(|err| {
        CliError::network(
            "invalid_response_json",
            format!("Unexpected /api/deployments response shape: {err}"),
            None,
        )
    })?;

    if !ctx.output.quiet {
        for err in &parsed.cell_errors {
            eprintln!(
                "Warning: cell {} error: {}",
                crate::output::sanitize_terminal_text(&err.cell),
                crate::output::sanitize_terminal_text(&err.message)
            );
        }
    }

    ctx.output.emit_list(&raw, "data", || {
        if !parsed.configured {
            println!("Deployments are not configured on this Console.");
            return;
        }
        if parsed.read_only {
            println!("Mode: read-only");
        }
        if parsed.data.is_empty() {
            println!("No deployments found.");
        } else {
            let mut table = new_table(&[
                "Cell",
                "ID",
                "Model",
                "Topology",
                "Phase",
                "Replicas",
                "Updated At",
            ]);
            for dep in &parsed.data {
                table.add_row(vec![
                    dep.cell.clone(),
                    dep.id.clone(),
                    dep.model.clone(),
                    dep.topology.clone(),
                    dep.phase.clone(),
                    format_replicas(&dep.replicas),
                    fmt_timestamp_str(&dep.updated_at),
                ]);
            }
            println!("{table}");
        }
        if !parsed.cells.is_empty() {
            println!("\nCell Capabilities:");
            let mut cap_table = new_table(&[
                "Cell",
                "Enabled",
                "Max Deployments",
                "Max Replicas/Role",
                "Base Models",
                "Models",
            ]);
            let mut has_models = false;
            for cell in &parsed.cells {
                if !cell.models.is_empty() {
                    has_models = true;
                }
                cap_table.add_row(vec![
                    cell.cell.clone(),
                    if cell.enabled { "yes" } else { "no" }.to_string(),
                    cell.max_deployments_per_owner
                        .map(|n| n.to_string())
                        .unwrap_or_else(|| "-".to_string()),
                    cell.max_replicas_per_role
                        .map(|n| n.to_string())
                        .unwrap_or_else(|| "-".to_string()),
                    if cell.base_model_creation {
                        "yes"
                    } else {
                        "no"
                    }
                    .to_string(),
                    cell.models.len().to_string(),
                ]);
            }
            println!("{cap_table}");

            if has_models {
                println!("\nCell Models:");
                let mut model_table = new_table(&[
                    "Cell",
                    "Base Model",
                    "Topology",
                    "GPUs/Replica",
                    "Create",
                    "Scale",
                    "Rate ($/GPU-hr)",
                ]);
                for cell in &parsed.cells {
                    for model in &cell.models {
                        let gpus = if model.gpus_per_replica.is_empty() {
                            "-".to_string()
                        } else {
                            model
                                .gpus_per_replica
                                .iter()
                                .map(|(role, count)| format!("{role}:{count}"))
                                .collect::<Vec<_>>()
                                .join(", ")
                        };
                        let can_create = model.can_create_deployment.unwrap_or(model.can_create);
                        let can_scale = model.can_scale.unwrap_or(model.can_create);
                        model_table.add_row(vec![
                            cell.cell.clone(),
                            model.base_model.clone(),
                            if model.topology.is_empty() {
                                "-".to_string()
                            } else {
                                model.topology.clone()
                            },
                            gpus,
                            if can_create { "yes" } else { "no" }.to_string(),
                            if can_scale { "yes" } else { "no" }.to_string(),
                            format_model_pricing(&model.pricing),
                        ]);
                    }
                }
                println!("{model_table}");
            }
        }
    })
}

async fn run_create(ctx: &AppContext, args: DeploymentCreateArgs) -> CliResult<()> {
    let cell = encode_path_segment("cell", &args.cell)?;
    let body = if args.file.is_some() || args.body.is_some() {
        let mut val = read_json_input(
            args.file.as_deref(),
            args.body.as_deref(),
            "Provide --file <json>, --body <json>, or deployment flags.",
        )?;
        ensure_idempotency_key(&mut val, args.idempotency_key)?;
        val
    } else {
        if args.checkpoint.is_none() && args.base_model.is_none() {
            return Err(CliError::usage(
                "missing_deployment_target",
                "Provide --file <json>, --body <json>, or one of --checkpoint / --base-model with replica counts.",
                Some(
                    "Example: river deployments create c1 --base-model Qwen/Qwen3-30B-A3B --unified-replicas 1"
                        .to_string(),
                ),
            ));
        }
        if args.unified_replicas.is_none()
            && args.prefill_replicas.is_none()
            && args.decode_replicas.is_none()
        {
            return Err(CliError::usage(
                "missing_capacity",
                "Provide at least one replica count (--unified-replicas, --prefill-replicas, or --decode-replicas).",
                None,
            ));
        }
        let capacity = DeploymentCapacity {
            unified_replicas: args.unified_replicas,
            prefill_replicas: args.prefill_replicas,
            decode_replicas: args.decode_replicas,
        };
        let mut map = Map::new();
        if let Some(ckpt) = args.checkpoint {
            map.insert("checkpoint".to_string(), Value::String(ckpt));
        }
        if let Some(model) = args.base_model {
            map.insert("base_model".to_string(), Value::String(model));
        }
        map.insert(
            "capacity".to_string(),
            serde_json::to_value(capacity)
                .map_err(|e| CliError::io(format!("Failed encoding capacity: {e}")))?,
        );
        map.insert(
            "idempotency_key".to_string(),
            Value::String(
                args.idempotency_key
                    .unwrap_or_else(Uuid::new_v4)
                    .to_string(),
            ),
        );
        Value::Object(map)
    };

    let (client, _) = ctx.authed_client()?;
    let path = format!("/api/deployments/{cell}");
    let raw: Value = client.post_json(&path, &body, true, true).await?;
    let dep: ConsoleDeployment = serde_json::from_value(raw.clone()).map_err(|err| {
        CliError::network(
            "invalid_response_json",
            format!("Unexpected deployment create response shape: {err}"),
            None,
        )
    })?;

    ctx.output
        .emit_value(&raw, || print_deployment_detail("Created deployment", &dep))
}

async fn run_scale(ctx: &AppContext, args: DeploymentScaleArgs) -> CliResult<()> {
    let cell = encode_path_segment("cell", &args.cell)?;
    let id = encode_path_segment("deployment id", &args.id)?;

    let body = if args.file.is_some() || args.body.is_some() {
        let mut val = read_json_input(
            args.file.as_deref(),
            args.body.as_deref(),
            "Provide --file <json>, --body <json>, or replica count flags.",
        )?;
        ensure_idempotency_key(&mut val, args.idempotency_key)?;
        val
    } else {
        if args.unified_replicas.is_none()
            && args.prefill_replicas.is_none()
            && args.decode_replicas.is_none()
        {
            return Err(CliError::usage(
                "missing_capacity",
                "Provide --file <json>, --body <json>, or at least one replica count flag (--unified-replicas, --prefill-replicas, --decode-replicas).",
                None,
            ));
        }
        let capacity = DeploymentCapacity {
            unified_replicas: args.unified_replicas,
            prefill_replicas: args.prefill_replicas,
            decode_replicas: args.decode_replicas,
        };
        let mut map = Map::new();
        map.insert(
            "capacity".to_string(),
            serde_json::to_value(capacity)
                .map_err(|e| CliError::io(format!("Failed encoding capacity: {e}")))?,
        );
        map.insert(
            "idempotency_key".to_string(),
            Value::String(
                args.idempotency_key
                    .unwrap_or_else(Uuid::new_v4)
                    .to_string(),
            ),
        );
        Value::Object(map)
    };

    let (client, _) = ctx.authed_client()?;
    let path = format!("/api/deployments/{cell}/{id}/scale");
    let raw: Value = client.post_json(&path, &body, true, true).await?;
    let dep: ConsoleDeployment = serde_json::from_value(raw.clone()).map_err(|err| {
        CliError::network(
            "invalid_response_json",
            format!("Unexpected deployment scale response shape: {err}"),
            None,
        )
    })?;

    ctx.output
        .emit_value(&raw, || print_deployment_detail("Scaled deployment", &dep))
}

async fn run_delete(ctx: &AppContext, args: DeploymentDeleteArgs) -> CliResult<()> {
    let cell = encode_path_segment("cell", &args.cell)?;
    let id = encode_path_segment("deployment id", &args.id)?;

    ctx.output.confirm_destructive(
        &format!("delete deployment {} in cell {}", args.id, args.cell),
        &format!(
            "Pass --yes to confirm deleting deployment {} in cell {}.",
            args.id, args.cell
        ),
    )?;

    let (client, _) = ctx.authed_client()?;
    let path = format!("/api/deployments/{cell}/{id}");
    let req = DeleteDeploymentRequest {
        idempotency_key: args.idempotency_key.unwrap_or_else(Uuid::new_v4),
    };
    let raw: Value = client.delete_json_with_body(&path, &req).await?;
    let dep: ConsoleDeployment = serde_json::from_value(raw.clone()).map_err(|err| {
        CliError::network(
            "invalid_response_json",
            format!("Unexpected deployment delete response shape: {err}"),
            None,
        )
    })?;

    ctx.output
        .emit_value(&raw, || print_deployment_detail("Deleted deployment", &dep))
}

fn ensure_idempotency_key(body: &mut Value, override_key: Option<Uuid>) -> CliResult<()> {
    let obj = body.as_object_mut().ok_or_else(|| {
        CliError::usage(
            "invalid_request_body",
            "Deployment request body must be a JSON object.",
            None,
        )
    })?;
    if let Some(key) = override_key {
        obj.insert(
            "idempotency_key".to_string(),
            Value::String(key.to_string()),
        );
    } else if !obj.contains_key("idempotency_key") {
        obj.insert(
            "idempotency_key".to_string(),
            Value::String(Uuid::new_v4().to_string()),
        );
    }
    Ok(())
}

fn format_replicas(replicas: &BTreeMap<String, DeploymentRole>) -> String {
    if replicas.is_empty() {
        return "-".to_string();
    }
    replicas
        .iter()
        .map(|(role, r)| {
            format!(
                "{role}:{}/{} (alloc={}, pend={})",
                r.ready, r.desired, r.allocated, r.pending
            )
        })
        .collect::<Vec<_>>()
        .join(", ")
}

fn format_model_pricing(pricing: &[DedicatedPrice]) -> String {
    if pricing.is_empty() {
        return "-".to_string();
    }
    if pricing.len() == 1 {
        let usd = pricing[0].micro_usd_per_gpu_hour as f64 / MICRO_USD_PER_USD;
        return format!("${usd:.4}");
    }
    pricing
        .iter()
        .map(|p| {
            let usd = p.micro_usd_per_gpu_hour as f64 / MICRO_USD_PER_USD;
            if p.role.is_empty() {
                format!("${usd:.4}")
            } else {
                format!("{}:${usd:.4}", p.role)
            }
        })
        .collect::<Vec<_>>()
        .join(", ")
}

fn print_deployment_detail(heading: &str, dep: &ConsoleDeployment) {
    println!("{heading}:");
    println!(
        "  Cell:       {}",
        crate::output::sanitize_terminal_text(&dep.cell)
    );
    println!(
        "  ID:         {}",
        crate::output::sanitize_terminal_text(&dep.id)
    );
    println!(
        "  Model:      {}",
        crate::output::sanitize_terminal_text(&dep.model)
    );
    if !dep.base_model.is_empty() {
        println!(
            "  Base Model: {}",
            crate::output::sanitize_terminal_text(&dep.base_model)
        );
    }
    println!(
        "  Base URL:   {}",
        crate::output::sanitize_terminal_text(&dep.base_url)
    );
    println!(
        "  Topology:   {}",
        crate::output::sanitize_terminal_text(&dep.topology)
    );
    println!(
        "  Phase:      {}",
        crate::output::sanitize_terminal_text(&dep.phase)
    );
    if let Some(reason) = dep.phase_reason.as_deref().filter(|s| !s.is_empty()) {
        println!(
            "  Reason:     {}",
            crate::output::sanitize_terminal_text(reason)
        );
    }
    println!(
        "  Replicas:   {}",
        crate::output::sanitize_terminal_text(&format_replicas(&dep.replicas))
    );
    println!("  Created At: {}", fmt_timestamp_str(&dep.created_at));
    println!("  Updated At: {}", fmt_timestamp_str(&dep.updated_at));
}
