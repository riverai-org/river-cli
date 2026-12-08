//! `river requests` — inspect an async request and optionally fetch its input or output payload.

use chrono::{DateTime, Utc};
use clap::{Args, Subcommand};
use serde::Deserialize;
use serde_json::Value;

use crate::commands::{AppContext, encode_path_segment};
use crate::error::{CliError, CliResult};
use crate::output::{fmt_opt_str, fmt_opt_timestamp, fmt_timestamp};

#[derive(Debug, Args)]
#[command(
    about = "Inspect individual async requests and payloads",
    after_help = "Examples:\n  river requests get req_123\n  river requests get req_123 --input --json\n  river requests get req_123 --output --json"
)]
pub struct RequestsArgs {
    #[command(subcommand)]
    pub command: RequestsCommand,
}

#[derive(Debug, Subcommand)]
pub enum RequestsCommand {
    /// Get request metadata, or its decoded input/output payload (GET /api/requests/{id}[/input|/output])
    Get(RequestGetArgs),
}

#[derive(Debug, Args)]
#[command(
    after_help = "Examples:\n  river requests get req_123\n  river requests get req_123 --input\n  river requests get req_123 --output --json"
)]
pub struct RequestGetArgs {
    /// Async request ID
    pub request_id: String,

    /// Fetch the decoded input payload (GET /api/requests/{id}/input)
    #[arg(long, conflicts_with = "output")]
    pub input: bool,

    /// Fetch the decoded output payload (GET /api/requests/{id}/output)
    #[arg(long, conflicts_with = "input")]
    pub output: bool,
}

#[derive(Debug, Deserialize)]
struct RequestDetail {
    request_id: String,
    request_type: String,
    status: String,
    model_id: Option<String>,
    num_prompts: Option<i32>,
    estimated_input_tokens: Option<i64>,
    estimated_output_tokens: Option<i64>,
    output_tokens: Option<i64>,
    cached_tokens: Option<i64>,
    training_tokens: Option<i64>,
    created_at: DateTime<Utc>,
    completed_at: Option<DateTime<Utc>>,
    error: Option<Value>,
    training_run_id: Option<String>,
    has_input: bool,
    has_output: bool,
}

#[derive(Debug, Deserialize)]
struct RequestPayload {
    status: String,
    data: Option<Value>,
    message: Option<String>,
    size: Option<u64>,
    max_bytes: Option<u64>,
}

pub async fn run(ctx: &AppContext, args: RequestsArgs) -> CliResult<()> {
    match args.command {
        RequestsCommand::Get(get_args) => run_get(ctx, get_args).await,
    }
}

async fn run_get(ctx: &AppContext, args: RequestGetArgs) -> CliResult<()> {
    let req_id = encode_path_segment("request_id", &args.request_id)?;
    let (client, _) = ctx.authed_client()?;

    if args.input || args.output {
        let suffix = if args.input { "input" } else { "output" };
        let path = format!("/api/requests/{req_id}/{suffix}");
        let raw: Value = client.get_json(&path).await?;
        let payload: RequestPayload = serde_json::from_value(raw.clone()).map_err(|err| {
            CliError::network(
                "invalid_response_json",
                format!("Unexpected /api/requests/{{id}}/{suffix} response shape: {err}"),
                None,
            )
        })?;

        return ctx.output.emit_value(&raw, || {
            println!(
                "Request ID: {}",
                crate::output::sanitize_terminal_text(&args.request_id)
            );
            println!("Payload:    {suffix}");
            println!(
                "Status:     {}",
                crate::output::sanitize_terminal_text(&payload.status)
            );
            if let Some(size) = payload.size {
                println!("Size:       {size} bytes");
            }
            if let Some(max_bytes) = payload.max_bytes {
                println!("Max Bytes:  {max_bytes}");
            }
            if let Some(msg) = payload.message.as_deref() {
                println!("Message:    {}", crate::output::sanitize_terminal_text(msg));
            }
            if let Some(data) = &payload.data
                && let Ok(pretty) = serde_json::to_string_pretty(data)
            {
                println!();
                println!("{pretty}");
            }
        });
    }

    let path = format!("/api/requests/{req_id}");
    let raw: Value = client.get_json(&path).await?;
    let detail: RequestDetail = serde_json::from_value(raw.clone()).map_err(|err| {
        CliError::network(
            "invalid_response_json",
            format!("Unexpected /api/requests/{{id}} response shape: {err}"),
            None,
        )
    })?;

    ctx.output.emit_value(&raw, || {
        println!(
            "Request ID:              {}",
            crate::output::sanitize_terminal_text(&detail.request_id)
        );
        println!(
            "Type:                    {}",
            crate::output::sanitize_terminal_text(&detail.request_type)
        );
        println!(
            "Status:                  {}",
            crate::output::sanitize_terminal_text(&detail.status)
        );
        println!(
            "Model ID:                {}",
            fmt_opt_str(detail.model_id.as_deref())
        );
        println!(
            "Training Run ID:         {}",
            fmt_opt_str(detail.training_run_id.as_deref())
        );
        if let Some(prompts) = detail.num_prompts {
            println!("Prompts:                 {prompts}");
        }
        if let Some(v) = detail.estimated_input_tokens {
            println!("Estimated Input Tokens:  {v}");
        }
        if let Some(v) = detail.estimated_output_tokens {
            println!("Estimated Output Tokens: {v}");
        }
        if let Some(v) = detail.output_tokens {
            println!("Output Tokens:           {v}");
        }
        if let Some(v) = detail.cached_tokens {
            println!("Cached Tokens:           {v}");
        }
        if let Some(v) = detail.training_tokens {
            println!("Training Tokens:         {v}");
        }
        println!("Has Input:               {}", detail.has_input);
        println!("Has Output:              {}", detail.has_output);
        println!(
            "Created At:              {}",
            fmt_timestamp(detail.created_at)
        );
        println!(
            "Completed At:            {}",
            fmt_opt_timestamp(detail.completed_at, "-")
        );
        if let Some(err) = &detail.error
            && !err.is_null()
        {
            println!(
                "Error:                   {}",
                crate::output::sanitize_terminal_text(&err.to_string())
            );
        }
    })
}
