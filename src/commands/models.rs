//! `river models` — inspect the published shared base inference model catalog.

use clap::{Args, Subcommand};
use serde::Deserialize;
use serde_json::Value;

use crate::commands::AppContext;
use crate::error::{CliError, CliResult};
use crate::output::{fmt_opt_str, new_table};

#[derive(Debug, Args)]
#[command(
    about = "Inspect published shared inference models",
    after_help = "Examples:\n  river models list\n  river models list --json\n  river models list --jsonl --fields id"
)]
pub struct ModelsArgs {
    #[command(subcommand)]
    pub command: ModelsCommand,
}

#[derive(Debug, Subcommand)]
pub enum ModelsCommand {
    /// List published base models available for shared inference (GET /api/inference/models)
    #[command(
        after_help = "Examples:\n  river models list\n  river models list --json\n  river models list --jsonl --fields id"
    )]
    List,
}

#[derive(Debug, Deserialize)]
struct InferenceCatalog {
    configured: bool,
    river_api_base_url: Option<String>,
    #[serde(default)]
    models: Vec<SharedInferenceModel>,
}

#[derive(Debug, Deserialize)]
struct SharedInferenceModel {
    id: String,
}

pub async fn run(ctx: &AppContext, args: ModelsArgs) -> CliResult<()> {
    match args.command {
        ModelsCommand::List => run_list(ctx).await,
    }
}

async fn run_list(ctx: &AppContext) -> CliResult<()> {
    let (client, _) = ctx.authed_client()?;
    let raw: Value = client.get_json("/api/inference/models").await?;
    let catalog: InferenceCatalog = serde_json::from_value(raw.clone()).map_err(|err| {
        CliError::network(
            "invalid_response_json",
            format!("Unexpected /api/inference/models response shape: {err}"),
            None,
        )
    })?;

    ctx.output.emit_list(&raw, "models", || {
        println!(
            "Configured:  {}",
            if catalog.configured { "yes" } else { "no" }
        );
        println!(
            "API Base:    {}",
            fmt_opt_str(catalog.river_api_base_url.as_deref())
        );
        if catalog.models.is_empty() {
            println!("No published inference models found.");
            return;
        }
        println!();
        let mut table = new_table(&["Model ID"]);
        for model in &catalog.models {
            table.add_row(vec![model.id.clone()]);
        }
        println!("{table}");
    })
}
