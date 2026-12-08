//! `river checkpoints` — list, inspect, securely download, and delete saved checkpoints.
//!
//! Security invariants for `checkpoints download`:
//! - Every manifest `file.download_url` must be an absolute `https://` URL (or explicit loopback
//!   `http://` for local tests); relative `/api/v1/checkpoints/...` URLs are refused so `rvcli_`
//!   session tokens are NEVER sent to `api.river.ai`.
//! - Every manifest `file.path` is validated against path traversal, absolute paths, backslashes,
//!   NUL bytes, duplicate paths, and directory-vs-file collisions.
//! - Files are downloaded with zero `Authorization` or `X-River-Team` headers into a staging temp
//!   directory beside `--out`, verified for exact byte length against `file.size`, and atomically
//!   moved into place.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::process::Stdio;

use chrono::{DateTime, Utc};
use clap::{Args, Subcommand, ValueEnum};
use rand::RngExt;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::process::Command as TokioCommand;

use crate::client::{is_loopback_url, validate_signed_download_url_for_origin};
use crate::commands::{AppContext, encode_path_segment, format_bytes};
use crate::error::{CliError, CliResult};
use crate::output::{fmt_opt_str, fmt_timestamp, new_table};

#[derive(Debug, Args)]
#[command(
    about = "List, inspect, download, and delete saved checkpoints",
    after_help = "Examples:\n  river checkpoints list\n  river checkpoints list --run run_123 --type inference --limit 25\n  river checkpoints get ckpt_123\n  river checkpoints download ckpt_123 --out ./my-ckpt\n  river checkpoints download ckpt_123 --out ./my-ckpt --format hf\n  river checkpoints delete river://run_123/weights/final --yes\n\nCredentials: list, get and download work with a CLI session (full or read-only) or, without one, a River API key in RIVER_API_KEY, which reads its own account. delete needs a full-scope CLI session."
)]
pub struct CheckpointsArgs {
    #[command(subcommand)]
    pub command: CheckpointsCommand,
}

#[derive(Debug, Subcommand)]
pub enum CheckpointsCommand {
    /// List saved checkpoints (GET /api/checkpoints)
    List(CheckpointsListArgs),
    /// Show metadata for one checkpoint (GET /api/checkpoints/{id})
    Get(CheckpointGetArgs),
    /// Download an inference checkpoint from signed object storage (GET /api/checkpoints/{id}/download)
    Download(CheckpointDownloadArgs),
    /// Delete a user-saved checkpoint by its river:// path (DELETE /api/checkpoints)
    Delete(CheckpointDeleteArgs),
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum CheckpointTypeFilter {
    Training,
    Inference,
}

impl CheckpointTypeFilter {
    fn as_str(self) -> &'static str {
        match self {
            Self::Training => "training",
            Self::Inference => "inference",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum DownloadFormat {
    Raw,
    Hf,
}

impl DownloadFormat {
    fn as_str(self) -> &'static str {
        match self {
            Self::Raw => "raw",
            Self::Hf => "hf",
        }
    }
}

#[derive(Debug, Args)]
#[command(
    after_help = "Examples:\n  river checkpoints list\n  river checkpoints list --run run_123 --type inference --model Qwen/Qwen3-30B-A3B\n  river checkpoints list --jsonl --fields checkpoint_id,base_model,size_bytes"
)]
pub struct CheckpointsListArgs {
    /// Filter by training run ID
    #[arg(long = "run")]
    pub training_run_id: Option<String>,

    /// Filter by checkpoint type (training or inference)
    #[arg(long = "type", value_enum)]
    pub checkpoint_type: Option<CheckpointTypeFilter>,

    /// Filter by base model name
    #[arg(long = "model")]
    pub base_model: Option<String>,

    /// Maximum checkpoints to return (1–200)
    #[arg(long, default_value_t = 50)]
    pub limit: i64,

    /// Offset into the checkpoint list (>= 0)
    #[arg(long, default_value_t = 0)]
    pub offset: i64,
}

#[derive(Debug, Args)]
#[command(
    after_help = "Examples:\n  river checkpoints get ckpt_123\n  river checkpoints get ckpt_123 --json"
)]
pub struct CheckpointGetArgs {
    /// Checkpoint ID
    pub checkpoint_id: String,
}

#[derive(Debug, Args)]
#[command(
    after_help = "Examples:\n  river checkpoints download ckpt_123 --out ./ckpt_123\n  river checkpoints download ckpt_123 --out ./ckpt_123 --format hf\n  river checkpoints download ckpt_123 --out ./ckpt_123 --json"
)]
pub struct CheckpointDownloadArgs {
    /// Inference checkpoint ID to download
    pub checkpoint_id: String,

    /// Output directory (defaults to ./<checkpoint_id>; must not already exist)
    #[arg(long, value_name = "DIR")]
    pub out: Option<PathBuf>,

    /// Output format: raw (default) or hf (converts or prints river_client.hf_export handoff without altering raw files)
    #[arg(long, value_enum, default_value_t = DownloadFormat::Raw)]
    pub format: DownloadFormat,
}

#[derive(Debug, Args)]
#[command(after_help = "Examples:\n  river checkpoints delete river://run_123/weights/final --yes")]
pub struct CheckpointDeleteArgs {
    /// Checkpoint path (e.g. river://<run_id>/weights/<name>)
    pub checkpoint_path: String,
}

#[derive(Debug, Serialize)]
struct DeleteCheckpointRequest {
    checkpoint_path: String,
}

#[derive(Debug, Deserialize)]
struct CheckpointRow {
    checkpoint_id: String,
    training_run_id: String,
    checkpoint_type: String,
    tinker_path: String,
    source: String,
    size_bytes: i64,
    #[serde(default)]
    is_public: bool,
    created_at: DateTime<Utc>,
    base_model: Option<String>,
    is_lora: Option<bool>,
    #[serde(default)]
    streaming_rehydrate_required: bool,
    streaming_status: Option<String>,
    #[serde(default)]
    cell: String,
    #[serde(default)]
    public_operations_enabled: bool,
}

#[derive(Debug, Deserialize)]
struct CheckpointDetail {
    #[serde(flatten)]
    checkpoint: CheckpointRow,
    session_id: Option<String>,
    lora_rank: Option<i32>,
}

#[derive(Debug, Deserialize)]
struct CheckpointManifest {
    checkpoint_id: String,
    checkpoint_path: String,
    size_bytes: u64,
    backend: String,
    url_expires_at: Option<i64>,
    #[serde(default)]
    files: Vec<CheckpointManifestFile>,
}

#[derive(Debug, Deserialize)]
struct CheckpointManifestFile {
    path: String,
    size: u64,
    download_url: String,
}

struct StagingDirGuard {
    path: PathBuf,
    armed: bool,
}

impl StagingDirGuard {
    fn new(path: PathBuf) -> Self {
        Self { path, armed: true }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for StagingDirGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_dir_all(&self.path);
        }
    }
}

pub async fn run(ctx: &AppContext, args: CheckpointsArgs) -> CliResult<()> {
    match args.command {
        CheckpointsCommand::List(list_args) => run_list(ctx, list_args).await,
        CheckpointsCommand::Get(get_args) => run_get(ctx, get_args).await,
        CheckpointsCommand::Download(dl_args) => run_download(ctx, dl_args).await,
        CheckpointsCommand::Delete(del_args) => run_delete(ctx, del_args).await,
    }
}

async fn run_list(ctx: &AppContext, args: CheckpointsListArgs) -> CliResult<()> {
    let (client, _) = ctx.authed_client()?;
    let mut query = vec![
        ("limit".to_string(), args.limit.to_string()),
        ("offset".to_string(), args.offset.to_string()),
    ];
    if let Some(run_id) = args.training_run_id {
        query.push(("training_run_id".to_string(), run_id));
    }
    if let Some(kind) = args.checkpoint_type {
        query.push(("checkpoint_type".to_string(), kind.as_str().to_string()));
    }
    if let Some(model) = args.base_model {
        query.push(("base_model".to_string(), model));
    }

    let raw: Value = client
        .get_json_with_query("/api/checkpoints", &query)
        .await?;
    let rows: Vec<CheckpointRow> = serde_json::from_value(raw.clone()).map_err(|err| {
        CliError::network(
            "invalid_response_json",
            format!("Unexpected /api/checkpoints response shape: {err}"),
            None,
        )
    })?;

    ctx.output.emit_list(&raw, "checkpoints", || {
        if rows.is_empty() {
            println!("No checkpoints found.");
            return;
        }
        let mut table = new_table(&[
            "Checkpoint ID",
            "Run ID",
            "Type",
            "Base Model",
            "Size",
            "Cell",
            "Created At",
        ]);
        for row in &rows {
            table.add_row(vec![
                row.checkpoint_id.clone(),
                row.training_run_id.clone(),
                row.checkpoint_type.clone(),
                fmt_opt_str(row.base_model.as_deref()).to_string(),
                format_bytes(row.size_bytes.max(0) as u64),
                if row.cell.is_empty() {
                    "-".to_string()
                } else {
                    row.cell.clone()
                },
                row.created_at.format("%Y-%m-%d %H:%M UTC").to_string(),
            ]);
        }
        println!("{table}");
    })
}

async fn run_get(ctx: &AppContext, args: CheckpointGetArgs) -> CliResult<()> {
    let ckpt_id = encode_path_segment("checkpoint_id", &args.checkpoint_id)?;
    let (client, _) = ctx.authed_client()?;
    let path = format!("/api/checkpoints/{ckpt_id}");
    let raw: Value = client.get_json(&path).await?;
    let detail: CheckpointDetail = serde_json::from_value(raw.clone()).map_err(|err| {
        CliError::network(
            "invalid_response_json",
            format!("Unexpected /api/checkpoints/{{id}} response shape: {err}"),
            None,
        )
    })?;

    ctx.output.emit_value(&raw, || {
        let c = &detail.checkpoint;
        println!(
            "Checkpoint ID:    {}",
            crate::output::sanitize_terminal_text(&c.checkpoint_id)
        );
        println!(
            "Training Run ID:  {}",
            crate::output::sanitize_terminal_text(&c.training_run_id)
        );
        println!(
            "Session ID:       {}",
            fmt_opt_str(detail.session_id.as_deref())
        );
        println!(
            "Type:             {}",
            crate::output::sanitize_terminal_text(&c.checkpoint_type)
        );
        println!(
            "Path:             {}",
            crate::output::sanitize_terminal_text(&c.tinker_path)
        );
        println!(
            "Source:           {}",
            crate::output::sanitize_terminal_text(&c.source)
        );
        println!("Base Model:       {}", fmt_opt_str(c.base_model.as_deref()));
        println!(
            "LoRA:             {}",
            match (c.is_lora, detail.lora_rank) {
                (Some(true), Some(rank)) => format!("yes (rank {rank})"),
                (Some(true), None) => "yes".to_string(),
                (Some(false), _) => "no".to_string(),
                (None, _) => "-".to_string(),
            }
        );
        println!(
            "Size:             {}",
            format_bytes(c.size_bytes.max(0) as u64)
        );
        println!("Cell:             {}", fmt_opt_str(Some(c.cell.as_str())));
        println!("Public:           {}", c.is_public);
        println!("Download Enabled: {}", c.public_operations_enabled);
        println!("Rehydrate Needed: {}", c.streaming_rehydrate_required);
        if let Some(status) = c.streaming_status.as_deref() {
            println!(
                "Streaming Status: {}",
                crate::output::sanitize_terminal_text(status)
            );
        }
        println!("Created At:       {}", fmt_timestamp(c.created_at));
    })
}

async fn run_download(ctx: &AppContext, args: CheckpointDownloadArgs) -> CliResult<()> {
    let ckpt_id_enc = encode_path_segment("checkpoint_id", &args.checkpoint_id)?;
    let out_dir = match args.out {
        Some(dir) => dir,
        None => {
            let safe_name = validate_manifest_relative_path(&args.checkpoint_id)?;
            if safe_name.components().count() != 1 {
                return Err(CliError::usage(
                    "invalid_output_dir",
                    format!(
                        "Cannot derive default output directory from checkpoint ID '{}'.",
                        args.checkpoint_id
                    ),
                    Some("Pass --out <DIR> explicitly.".to_string()),
                ));
            }
            safe_name
        }
    };

    if out_dir.exists() {
        return Err(CliError::usage(
            "destination_exists",
            format!(
                "Output directory '{}' already exists; refusing to overwrite.",
                out_dir.display()
            ),
            Some("Remove the existing directory or pass a new --out <DIR>.".to_string()),
        ));
    }

    let (client, _) = ctx.authed_client()?;
    let manifest_path = format!("/api/checkpoints/{ckpt_id_enc}/download");
    let manifest_raw: Value = client.get_json(&manifest_path).await?;
    let manifest: CheckpointManifest = serde_json::from_value(manifest_raw).map_err(|err| {
        CliError::network(
            "invalid_response_json",
            format!("Unexpected /api/checkpoints/{{id}}/download manifest shape: {err}"),
            None,
        )
    })?;

    // Validate ALL manifest URLs and relative paths before creating directories or fetching anything.
    let allow_loopback_http = is_loopback_url(client.base_url());
    let validated_entries = validate_manifest_entries(&manifest.files, allow_loopback_http)?;

    // Create staging temp dir in the same parent directory as `out_dir` for atomic rename.
    let parent = out_dir
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).map_err(|err| {
        CliError::io(format!(
            "Failed to create parent directory '{}': {err}",
            parent.display()
        ))
    })?;

    let staging_dir = create_staging_dir(parent, "river-ckpt")?;
    let mut staging_guard = StagingDirGuard::new(staging_dir.clone());
    let canonical_staging = fs::canonicalize(&staging_dir).map_err(|err| {
        CliError::io(format!(
            "Failed to resolve staging directory '{}': {err}",
            staging_dir.display()
        ))
    })?;

    let mut total_bytes: u64 = 0;
    for (rel_path, entry) in &validated_entries {
        let target_in_staging = resolve_staged_file_path(&canonical_staging, rel_path)?;
        let written = client
            .download_signed_url_to_file(&entry.download_url, &target_in_staging, entry.size)
            .await?;
        total_bytes = total_bytes.saturating_add(written);
    }

    fs::rename(&staging_dir, &out_dir).map_err(|err| {
        CliError::io(format!(
            "Failed to move downloaded checkpoint into '{}': {err}",
            out_dir.display()
        ))
    })?;
    staging_guard.disarm();

    let mut summary = json!({
        "checkpoint_id": manifest.checkpoint_id,
        "checkpoint_path": manifest.checkpoint_path,
        "backend": manifest.backend,
        "manifest_size_bytes": manifest.size_bytes,
        "url_expires_at": manifest.url_expires_at,
        "output_dir": out_dir.display().to_string(),
        "format": args.format.as_str(),
        "files_downloaded": validated_entries.len(),
        "bytes_downloaded": total_bytes,
    });

    if args.format == DownloadFormat::Hf {
        let hf_dir = derive_hf_output_dir(&out_dir);
        let hf_cmd = format!(
            "python3 -m river_client.hf_export {} {}",
            shell_quote(&out_dir),
            shell_quote(&hf_dir)
        );
        let install_cmd = "pip install -U \"river-client[hf-export]\"";
        let hf_parent = hf_dir
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let hf_staging_root = create_staging_dir(hf_parent, "river-ckpt-hf")?;
        let _hf_guard = StagingDirGuard::new(hf_staging_root.clone());
        let canonical_hf_staging = fs::canonicalize(&hf_staging_root).map_err(|err| {
            CliError::io(format!(
                "Failed to resolve HF staging directory '{}': {err}",
                hf_staging_root.display()
            ))
        })?;
        let available = is_hf_export_available(&canonical_hf_staging).await;

        if available {
            if hf_dir.exists() {
                return Err(CliError::usage(
                    "destination_exists",
                    format!(
                        "Raw checkpoint saved at '{}', but HF export directory '{}' already exists.",
                        out_dir.display(),
                        hf_dir.display()
                    ),
                    Some(format!("Remove '{}' or run: {hf_cmd}", hf_dir.display())),
                ));
            }
            let canonical_out_dir = fs::canonicalize(&out_dir).map_err(|err| {
                CliError::io(format!(
                    "Raw checkpoint saved intact at '{}', but failed resolving its path: {err}",
                    out_dir.display()
                ))
            })?;
            // `river_client.hf_export` refuses an existing destination directory,
            // so pass a nonexistent child inside the staging root and move it out atomically.
            let hf_staging_target = canonical_hf_staging.join("adapter");

            let status = TokioCommand::new("python3")
                .env("PYTHONSAFEPATH", "1")
                .current_dir(&canonical_hf_staging)
                .args(["-m", "river_client.hf_export"])
                .arg(&canonical_out_dir)
                .arg(&hf_staging_target)
                .stdin(Stdio::null())
                .output()
                .await
                .map_err(|err| {
                    CliError::io(format!(
                        "Raw checkpoint saved intact at '{}', but failed spawning python3 for HF export: {err}",
                        out_dir.display()
                    ))
                })?;

            if !status.status.success() {
                let stderr_text = String::from_utf8_lossy(&status.stderr).trim().to_string();
                let detail = if stderr_text.is_empty() {
                    format!("exit status {}", status.status)
                } else {
                    stderr_text
                };
                return Err(CliError::network(
                    "hf_export_failed",
                    format!(
                        "Raw checkpoint saved intact at '{}', but river_client.hf_export failed: {detail}",
                        out_dir.display()
                    ),
                    Some(format!("Re-run manually if needed: {hf_cmd}")),
                ));
            }

            tighten_private_tree(&hf_staging_target)?;

            fs::rename(&hf_staging_target, &hf_dir).map_err(|err| {
                CliError::io(format!(
                    "Raw checkpoint saved intact at '{}', but failed moving HF export into '{}': {err}",
                    out_dir.display(),
                    hf_dir.display()
                ))
            })?;

            if let Some(obj) = summary.as_object_mut() {
                obj.insert("hf_export_available".to_string(), Value::Bool(true));
                obj.insert("hf_exported".to_string(), Value::Bool(true));
                obj.insert(
                    "hf_output_dir".to_string(),
                    Value::String(hf_dir.display().to_string()),
                );
                obj.insert(
                    "hf_export_command".to_string(),
                    Value::String(hf_cmd.clone()),
                );
            }

            return ctx.output.emit_value(&summary, || {
                println!(
                    "Downloaded {} files ({}) to {}",
                    validated_entries.len(),
                    format_bytes(total_bytes),
                    out_dir.display()
                );
                println!("Exported Hugging Face adapter to {}", hf_dir.display());
            });
        }

        if let Some(obj) = summary.as_object_mut() {
            obj.insert("hf_export_available".to_string(), Value::Bool(false));
            obj.insert("hf_exported".to_string(), Value::Bool(false));
            obj.insert(
                "hf_output_dir".to_string(),
                Value::String(hf_dir.display().to_string()),
            );
            obj.insert(
                "hf_export_command".to_string(),
                Value::String(hf_cmd.clone()),
            );
            obj.insert(
                "hf_install_command".to_string(),
                Value::String(install_cmd.to_string()),
            );
        }

        return ctx.output.emit_value(&summary, || {
            println!(
                "Downloaded {} raw files ({}) to {}",
                validated_entries.len(),
                format_bytes(total_bytes),
                out_dir.display()
            );
            println!(
                "river_client.hf_export is not installed in python3; raw files were kept intact."
            );
            println!("To export to Hugging Face format, run:");
            println!("  {install_cmd}");
            println!("  {hf_cmd}");
        });
    }

    ctx.output.emit_value(&summary, || {
        println!(
            "Downloaded {} files ({}) to {}",
            validated_entries.len(),
            format_bytes(total_bytes),
            out_dir.display()
        );
    })
}

async fn run_delete(ctx: &AppContext, args: CheckpointDeleteArgs) -> CliResult<()> {
    let trimmed = args.checkpoint_path.trim();
    if trimmed.is_empty() {
        return Err(CliError::usage(
            "invalid_checkpoint_path",
            "Checkpoint path cannot be empty.",
            Some("Pass a checkpoint path such as river://<run_id>/weights/<name>.".to_string()),
        ));
    }

    ctx.output.confirm_destructive(
        &format!("permanently delete checkpoint {trimmed}"),
        &format!("Pass --yes to confirm deleting checkpoint {trimmed}."),
    )?;

    let (client, _) = ctx.authed_client()?;
    let req = DeleteCheckpointRequest {
        checkpoint_path: trimmed.to_string(),
    };
    let raw: Value = client
        .delete_json_with_body("/api/checkpoints", &req)
        .await?;

    ctx.output.emit_value(&raw, || {
        println!("Deleted checkpoint {trimmed}.");
    })
}

fn validate_manifest_entries(
    files: &[CheckpointManifestFile],
    allow_loopback_http: bool,
) -> CliResult<Vec<(PathBuf, &CheckpointManifestFile)>> {
    let mut seen_files: BTreeSet<PathBuf> = BTreeSet::new();
    let mut seen_dirs: BTreeSet<PathBuf> = BTreeSet::new();
    let mut validated = Vec::with_capacity(files.len());

    for entry in files {
        let trimmed_url = entry.download_url.trim();
        if trimmed_url.starts_with('/') {
            return Err(CliError::usage(
                "relative_download_url",
                format!(
                    "Refusing unsigned relative checkpoint download URL for '{}'.",
                    entry.path
                ),
                Some(
                    "Checkpoint downloads require absolute signed URLs so rvcli_ tokens are never sent to api.river.ai."
                        .to_string(),
                ),
            ));
        }
        validate_signed_download_url_for_origin(trimmed_url, allow_loopback_http)?;
        let rel = validate_manifest_relative_path(&entry.path)?;
        if !seen_files.insert(rel.clone()) {
            return Err(CliError::usage(
                "invalid_manifest_path",
                format!("Manifest contains duplicate file path '{}'.", entry.path),
                None,
            ));
        }
        if seen_dirs.contains(&rel) {
            return Err(CliError::usage(
                "invalid_manifest_path",
                format!(
                    "Manifest file path '{}' conflicts with an earlier directory prefix.",
                    entry.path
                ),
                None,
            ));
        }
        let mut ancestor = rel.parent();
        while let Some(dir) = ancestor {
            if dir.as_os_str().is_empty() {
                break;
            }
            if seen_files.contains(dir) {
                return Err(CliError::usage(
                    "invalid_manifest_path",
                    format!(
                        "Manifest directory prefix '{}' conflicts with an earlier file.",
                        dir.display()
                    ),
                    None,
                ));
            }
            seen_dirs.insert(dir.to_path_buf());
            ancestor = dir.parent();
        }
        validated.push((rel, entry));
    }

    Ok(validated)
}

/// Validate a manifest relative file path against traversal, absolute roots, backslashes, and NULs.
pub fn validate_manifest_relative_path(raw: &str) -> CliResult<PathBuf> {
    if raw.is_empty() {
        return Err(CliError::usage(
            "invalid_manifest_path",
            "Manifest contains an empty file path.",
            None,
        ));
    }
    if raw.starts_with('/') || raw.contains('\\') || raw.contains('\0') {
        return Err(CliError::usage(
            "invalid_manifest_path",
            format!("Refusing unsafe manifest file path '{raw}'."),
            None,
        ));
    }

    for raw_seg in raw.split('/') {
        if raw_seg.is_empty() || raw_seg == "." || raw_seg == ".." {
            return Err(CliError::usage(
                "invalid_manifest_path",
                format!("Refusing non-canonical or traversal segment in manifest path '{raw}'."),
                None,
            ));
        }
    }

    let mut clean = PathBuf::new();
    for comp in Path::new(raw).components() {
        match comp {
            Component::Normal(part) => {
                if part.is_empty() {
                    return Err(CliError::usage(
                        "invalid_manifest_path",
                        format!("Refusing empty path component in manifest path '{raw}'."),
                        None,
                    ));
                }
                clean.push(part);
            }
            Component::CurDir
            | Component::ParentDir
            | Component::RootDir
            | Component::Prefix(_) => {
                return Err(CliError::usage(
                    "invalid_manifest_path",
                    format!(
                        "Refusing path traversal or non-relative segment in manifest path '{raw}'."
                    ),
                    None,
                ));
            }
        }
    }

    if clean.as_os_str().is_empty() {
        return Err(CliError::usage(
            "invalid_manifest_path",
            format!("Manifest path '{raw}' resolved to an empty path."),
            None,
        ));
    }

    Ok(clean)
}

fn resolve_staged_file_path(canonical_staging: &Path, rel_path: &Path) -> CliResult<PathBuf> {
    let file_name = rel_path.file_name().ok_or_else(|| {
        CliError::usage(
            "invalid_manifest_path",
            format!("Manifest path '{}' has no file name.", rel_path.display()),
            None,
        )
    })?;
    let parent_rel = rel_path.parent().unwrap_or_else(|| Path::new(""));
    let parent_dir = if parent_rel.as_os_str().is_empty() {
        canonical_staging.to_path_buf()
    } else {
        let dir = canonical_staging.join(parent_rel);
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(&dir).map_err(|err| {
            CliError::io(format!(
                "Failed to create staging subdirectory '{}': {err}",
                dir.display()
            ))
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut cur = canonical_staging.to_path_buf();
            for comp in parent_rel.components() {
                cur.push(comp);
                fs::set_permissions(&cur, fs::Permissions::from_mode(0o700)).map_err(|err| {
                    CliError::io(format!(
                        "Failed to set 0700 permissions on staging subdirectory '{}': {err}",
                        cur.display()
                    ))
                })?;
            }
        }
        dir
    };

    let canonical_parent = fs::canonicalize(&parent_dir).map_err(|err| {
        CliError::io(format!(
            "Failed to canonicalize staging directory '{}': {err}",
            parent_dir.display()
        ))
    })?;
    if !canonical_parent.starts_with(canonical_staging) {
        return Err(CliError::usage(
            "invalid_manifest_path",
            format!(
                "Refusing manifest path '{}' escaping staging directory.",
                rel_path.display()
            ),
            None,
        ));
    }

    Ok(canonical_parent.join(file_name))
}

fn create_staging_dir(parent: &Path, prefix: &str) -> CliResult<PathBuf> {
    let mut rng = rand::rng();
    for _ in 0..16 {
        let suffix: u64 = rng.random();
        let candidate = parent.join(format!(".{prefix}-{suffix:016x}.tmp"));
        let mut builder = fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        match builder.create(&candidate) {
            Ok(()) => {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    fs::set_permissions(&candidate, fs::Permissions::from_mode(0o700)).map_err(
                        |err| {
                            let _ = fs::remove_dir(&candidate);
                            CliError::io(format!(
                                "Failed to set 0700 permissions on staging directory '{}': {err}",
                                candidate.display()
                            ))
                        },
                    )?;
                }
                return Ok(candidate);
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => {
                return Err(CliError::io(format!(
                    "Failed to create staging directory '{}': {err}",
                    candidate.display()
                )));
            }
        }
    }
    Err(CliError::io(
        "Failed to allocate a unique staging directory after repeated attempts.",
    ))
}

fn tighten_private_tree(root: &Path) -> CliResult<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = fs::symlink_metadata(root).map_err(|err| {
            CliError::io(format!("Failed to inspect '{}': {err}", root.display()))
        })?;
        if meta.file_type().is_symlink() {
            return Ok(());
        }
        if meta.is_dir() {
            fs::set_permissions(root, fs::Permissions::from_mode(0o700)).map_err(|err| {
                CliError::io(format!(
                    "Failed to set 0700 permissions on '{}': {err}",
                    root.display()
                ))
            })?;
            for entry in fs::read_dir(root).map_err(|err| {
                CliError::io(format!("Failed to list '{}': {err}", root.display()))
            })? {
                let entry = entry.map_err(|err| {
                    CliError::io(format!(
                        "Failed to read directory entry in '{}': {err}",
                        root.display()
                    ))
                })?;
                tighten_private_tree(&entry.path())?;
            }
        } else if meta.is_file() {
            fs::set_permissions(root, fs::Permissions::from_mode(0o600)).map_err(|err| {
                CliError::io(format!(
                    "Failed to set 0600 permissions on '{}': {err}",
                    root.display()
                ))
            })?;
        }
    }
    #[cfg(not(unix))]
    {
        let _ = root;
    }
    Ok(())
}

fn derive_hf_output_dir(out_dir: &Path) -> PathBuf {
    if let Some(name) = out_dir.file_name() {
        let mut os = name.to_os_string();
        os.push("-hf");
        match out_dir.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => parent.join(os),
            _ => PathBuf::from(os),
        }
    } else {
        let mut os = out_dir.as_os_str().to_os_string();
        os.push("-hf");
        PathBuf::from(os)
    }
}

async fn is_hf_export_available(safe_cwd: &Path) -> bool {
    TokioCommand::new("python3")
        .env("PYTHONSAFEPATH", "1")
        .current_dir(safe_cwd)
        .args(["-c", "import torch, safetensors, river_client.hf_export"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .await
        .is_ok_and(|status| status.success())
}

fn shell_quote(path: &Path) -> String {
    let s = path.display().to_string();
    if s.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.' | b'+'))
        && !s.is_empty()
    {
        s
    } else {
        format!("'{}'", s.replace('\'', "'\\''"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::ExitCode;

    #[test]
    fn manifest_path_guard_rejects_traversal_and_absolute_paths() {
        assert_eq!(
            validate_manifest_relative_path("adapter_config.json").unwrap(),
            PathBuf::from("adapter_config.json")
        );
        assert_eq!(
            validate_manifest_relative_path("weights/model.safetensors").unwrap(),
            PathBuf::from("weights/model.safetensors")
        );

        assert_eq!(
            derive_hf_output_dir(Path::new("./ckpt/")),
            PathBuf::from("./ckpt-hf")
        );
        assert_eq!(
            derive_hf_output_dir(Path::new("/tmp/ckpt/")),
            PathBuf::from("/tmp/ckpt-hf")
        );
        assert_eq!(
            derive_hf_output_dir(Path::new("ckpt")),
            PathBuf::from("ckpt-hf")
        );

        for bad in [
            "",
            "/etc/passwd",
            "../escape.txt",
            "weights/../../escape.txt",
            "./dot.txt",
            "a/./b",
            "weights\\evil.bin",
            "bad\0name",
        ] {
            let err = validate_manifest_relative_path(bad).unwrap_err();
            assert_eq!(err.exit_code, ExitCode::Usage, "expected Usage for {bad:?}");
        }
    }
}
