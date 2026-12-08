//! River CLI (`river`) — agent-first Rust CLI for the River Console control plane.

pub mod auth_flow;
pub mod client;
pub mod commands;
pub mod config;
pub mod credentials;
pub mod error;
pub mod output;

use std::ffi::OsString;

use clap::{CommandFactory, FromArgMatches, Parser, Subcommand, parser::ValueSource};
use uuid::Uuid;

use crate::commands::AppContext;
use crate::commands::api::ApiArgs;
use crate::commands::audit::AuditArgs;
use crate::commands::auth::AuthArgs;
use crate::commands::billing::BillingArgs;
use crate::commands::checkpoints::CheckpointsArgs;
use crate::commands::completions::CompletionsArgs;
use crate::commands::context::ContextArgs;
use crate::commands::deployments::DeploymentsArgs;
use crate::commands::keys::KeysArgs;
use crate::commands::metrics::MetricsArgs;
use crate::commands::models::ModelsArgs;
use crate::commands::projects::ProjectsArgs;
use crate::commands::requests::RequestsArgs;
use crate::commands::runs::RunsArgs;
use crate::commands::teams::TeamsArgs;
use crate::commands::usage::UsageArgs;
use crate::commands::whoami::WhoAmIArgs;
use crate::config::{CliConfig, resolve_config_dir};
use crate::credentials::TokenSource;
use crate::error::{CliError, CliResult, ExitCode};
use crate::output::OutputConfig;

/// River Console control-plane CLI (`river`).
///
/// NOTE: `RIVER_CLI_TOKEN` is intentionally NEVER declared via clap `env` so
/// `--help` can never leak a secret token value. It is read manually in `credentials.rs`.
#[derive(Debug, Parser)]
#[command(
    name = "river",
    version,
    about = "Agent-first CLI for the River Console control plane",
    long_about = "Manage River Console teams, API keys, billing, deployments, checkpoints, runs, projects, and metrics using short-lived, revocable rvcli_ sessions.\n\nWithout a CLI session, the reporting reads (usage, billing, runs, sessions, checkpoints, projects and metrics) also work with a River API key in RIVER_API_KEY. The key reads its own account: a personal key the owner's, a team key its team's.",
    after_help = "Examples:\n  river auth login\n  river whoami --json\n  river keys list --fields id,key_prefix,name,is_active\n  river keys revoke <KEY_ID> --yes\n  river billing balance\n  river teams get\n  river api /api/me --json\n\nEnvironment variables:\n  RIVER_CLI_TOKEN         Temporary rvcli_ session token (overrides stored credentials; rv_ keys are rejected)\n  RIVER_API_KEY           River API key (rv_...) for reporting reads, used only when no CLI session is available; never stored\n  RIVER_API_KEY_ORIGIN    Console origin RIVER_API_KEY may be sent to (defaults to https://console.river.ai)\n  RIVER_CLI_TOKEN_ORIGIN  Expected Console origin for RIVER_CLI_TOKEN (defaults to https://console.river.ai)\n  RIVER_CONSOLE_URL       River Console origin override (https:// required except loopback)\n  RIVER_TEAM              Active team UUID override\n  RIVER_PROFILE           Active profile name override\n  RIVER_NO_INPUT          Set to 1 to disable interactive prompts\n  RIVER_CONFIG_DIR        Override config directory (default: $XDG_CONFIG_HOME/river or ~/.config/river)"
)]
pub struct Cli {
    /// Emit structured JSON to stdout (and structured JSON errors to stderr)
    #[arg(
        long,
        global = true,
        conflicts_with = "jsonl",
        help_heading = "Global Options"
    )]
    pub json: bool,

    /// Comma-separated JSON fields to include (implies JSON output; supports dot paths like cli_session.role)
    #[arg(
        long,
        global = true,
        value_delimiter = ',',
        value_name = "FIELDS",
        help_heading = "Global Options"
    )]
    pub fields: Option<Vec<String>>,

    /// Emit newline-delimited JSON objects (one object per item for list commands; writes {"pagination":{...}} to stderr when paginated unless --quiet)
    #[arg(
        long,
        global = true,
        conflicts_with = "json",
        help_heading = "Global Options"
    )]
    pub jsonl: bool,

    /// Target team UUID (sent via X-River-Team header)
    #[arg(
        long,
        global = true,
        env = "RIVER_TEAM",
        value_name = "UUID",
        help_heading = "Global Options"
    )]
    pub team: Option<Uuid>,

    /// Named configuration profile to use
    #[arg(
        long,
        global = true,
        env = "RIVER_PROFILE",
        value_name = "NAME",
        help_heading = "Global Options"
    )]
    pub profile: Option<String>,

    /// River Console base URL (HTTPS required except 127.0.0.1 / localhost / [::1])
    #[arg(
        long,
        global = true,
        env = "RIVER_CONSOLE_URL",
        value_name = "URL",
        help_heading = "Global Options"
    )]
    pub console_url: Option<String>,

    /// Confirm destructive actions automatically and allow non-TTY `river auth token`
    #[arg(short = 'y', long, global = true, help_heading = "Global Options")]
    pub yes: bool,

    /// Disable interactive prompts (auto-enabled when stdin is not a terminal)
    #[arg(
        long,
        global = true,
        env = "RIVER_NO_INPUT",
        value_parser = clap::builder::BoolishValueParser::new(),
        help_heading = "Global Options"
    )]
    pub no_input: bool,

    /// Suppress non-essential informational stderr messages
    #[arg(short = 'q', long, global = true, help_heading = "Global Options")]
    pub quiet: bool,

    /// Print verbose HTTP diagnostics to stderr (redacts query values and non-allowlisted headers)
    #[arg(short = 'v', long, global = true, help_heading = "Global Options")]
    pub verbose: bool,

    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Authenticate with River Console and manage CLI sessions
    Auth(AuthArgs),
    /// Show the authenticated user, live role, pinned team, and expiry
    Whoami(WhoAmIArgs),
    /// Inspect and switch local profiles and Console URLs
    Context(ContextArgs),
    /// Inspect, revoke, and delete API keys for the active team (create keys in Console)
    Keys(KeysArgs),
    /// Inspect wallet balance, ledger, activity, auto-topup, pricing, alerts, and full-weight billing
    Billing(BillingArgs),
    /// Inspect token usage, grouped rollups, live inference telemetry, and per-request exports
    Usage(UsageArgs),
    /// Inspect and export the team audit log (Owner-only)
    Audit(AuditArgs),
    /// Inspect published shared inference models
    Models(ModelsArgs),
    /// Manage dedicated model deployments
    Deployments(DeploymentsArgs),
    /// List, inspect, download, and delete saved checkpoints
    Checkpoints(CheckpointsArgs),
    /// Inspect Console training runs, requests, compute, mirrored run metrics, and sessions
    Runs(RunsArgs),
    /// Inspect individual async requests and decoded payloads
    Requests(RequestsArgs),
    /// Manage Console training run projects and project metric views
    Projects(ProjectsArgs),
    /// Query River Metrics v2 runs, projects, series, queries, and boards
    Metrics(MetricsArgs),
    /// Inspect active team details, members, and pending invitations (read-only)
    Teams(TeamsArgs),
    /// Send an authenticated request to a relative /api/... Console endpoint
    Api(ApiArgs),
    /// Generate shell completion scripts
    Completions(CompletionsArgs),
}

/// Entrypoint invoked by `src/main.rs` after installing the rustls AWS-LC crypto provider.
pub async fn run_from_args<I, T>(args: I) -> ExitCode
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    let raw_args: Vec<OsString> = args.into_iter().map(Into::into).collect();
    let json_hint = raw_args.iter().any(|a| {
        let s = a.to_string_lossy();
        s == "--json" || s == "--jsonl" || s == "--fields" || s.starts_with("--fields=")
    });

    let matches = match Cli::command().try_get_matches_from(&raw_args) {
        Ok(m) => m,
        Err(err) => {
            use clap::error::ErrorKind;
            match err.kind() {
                ErrorKind::DisplayHelp | ErrorKind::DisplayVersion => {
                    let _ = err.print();
                    return ExitCode::Ok;
                }
                _ => {
                    if json_hint {
                        let cli_err = CliError::usage(
                            "invalid_arguments",
                            err.to_string().trim().to_string(),
                            Some("Run with --help to see valid flags and examples.".to_string()),
                        );
                        cli_err.print_to_stderr(true);
                    } else {
                        let _ = err.print();
                    }
                    return ExitCode::Usage;
                }
            }
        }
    };
    let console_url_from_cli =
        matches.value_source("console_url") == Some(ValueSource::CommandLine);
    let cli = match Cli::from_arg_matches(&matches) {
        Ok(cli) => cli,
        Err(err) => {
            if json_hint {
                let cli_err = CliError::usage(
                    "invalid_arguments",
                    err.to_string().trim().to_string(),
                    Some("Run with --help to see valid flags and examples.".to_string()),
                );
                cli_err.print_to_stderr(true);
            } else {
                let _ = err.print();
            }
            return ExitCode::Usage;
        }
    };

    let json_mode = cli.json || cli.jsonl || cli.fields.is_some();
    let quiet = cli.quiet;
    if let Err(err) = validate_fields_arg(cli.fields.as_deref()) {
        err.print_to_stderr(json_mode);
        return err.exit_code;
    }

    // Drain any stale warning from a prior in-process library call before running.
    let _ = client::take_cli_warning();

    match dispatch(cli, console_url_from_cli).await {
        Ok(()) => {
            if !quiet && let Some(warning) = client::take_cli_warning() {
                eprintln!("Warning: {warning}");
            }
            ExitCode::Ok
        }
        Err(mut err) => {
            if !quiet && let Some(warning) = client::take_cli_warning() {
                if json_mode {
                    err.hint = Some(match err.hint.take() {
                        Some(existing) if !existing.is_empty() => {
                            format!("{existing} (CLI notice: {warning})")
                        }
                        _ => format!("CLI notice: {warning}"),
                    });
                } else {
                    err.print_to_stderr(false);
                    eprintln!("Warning: {warning}");
                    return err.exit_code;
                }
            }
            err.print_to_stderr(json_mode);
            err.exit_code
        }
    }
}

fn validate_fields_arg(fields: Option<&[String]>) -> CliResult<()> {
    let Some(raw_fields) = fields else {
        return Ok(());
    };
    let invalid = raw_fields.is_empty()
        || raw_fields.iter().any(|field| {
            let trimmed = field.trim();
            trimmed.is_empty() || trimmed.split('.').any(str::is_empty)
        });
    if invalid {
        return Err(CliError::usage(
            "invalid_fields",
            "--fields must be a non-empty comma-separated list of field paths.",
            Some("Example: --fields id,name or --fields email,cli_session.role".to_string()),
        ));
    }
    Ok(())
}

async fn dispatch(cli: Cli, console_url_from_cli: bool) -> CliResult<()> {
    // Completions requires no config directory or URL validation.
    if let Command::Completions(args) = cli.command {
        return commands::completions::run(args);
    }

    let config_dir = resolve_config_dir()?;
    let config = CliConfig::load(&config_dir)?;
    let resolved =
        config.resolve_context(cli.profile.as_deref(), cli.console_url.as_deref(), cli.team)?;

    let mut ctx = AppContext {
        config_dir,
        config,
        resolved,
        explicit_team: cli.team,
        explicit_console_url: cli.console_url,
        console_url_from_cli,
        output: OutputConfig {
            json: cli.json,
            jsonl: cli.jsonl,
            fields: cli.fields,
            quiet: cli.quiet,
            verbose: cli.verbose,
            yes: cli.yes,
            no_input: cli.no_input,
        },
    };

    let result = match cli.command {
        Command::Auth(args) => commands::auth::run(&mut ctx, args).await,
        Command::Whoami(args) => commands::whoami::run(&ctx, args).await,
        Command::Context(args) => commands::context::run(&mut ctx, args),
        Command::Keys(args) => commands::keys::run(&ctx, args).await,
        Command::Billing(args) => commands::billing::run(&ctx, args).await,
        Command::Usage(args) => commands::usage::run(&ctx, args).await,
        Command::Audit(args) => commands::audit::run(&ctx, args).await,
        Command::Models(args) => commands::models::run(&ctx, args).await,
        Command::Deployments(args) => commands::deployments::run(&ctx, args).await,
        Command::Checkpoints(args) => commands::checkpoints::run(&ctx, args).await,
        Command::Runs(args) => commands::runs::run(&ctx, args).await,
        Command::Requests(args) => commands::requests::run(&ctx, args).await,
        Command::Projects(args) => commands::projects::run(&ctx, args).await,
        Command::Metrics(args) => commands::metrics::run(&ctx, args).await,
        Command::Teams(args) => commands::teams::run(&ctx, args).await,
        Command::Api(args) => commands::api::run(&ctx, args).await,
        Command::Completions(_) => unreachable!(),
    };
    result.map_err(|err| api_key_hint(&ctx, err))
}

/// Replace session-oriented hints on a failure made with `RIVER_API_KEY`, which
/// `river auth login` and team or scope advice do not apply to.
fn api_key_hint(ctx: &AppContext, mut err: CliError) -> CliError {
    let using_api_key = ctx
        .resolve_auth()
        .is_ok_and(|auth| auth.source == TokenSource::ApiKeyEnv);
    if !using_api_key {
        return err;
    }
    let hint = match err.http_status {
        Some(401) => {
            "RIVER_API_KEY was refused: the key is revoked or expired, or this command needs a CLI session. River API keys read only the endpoints listed at https://console.river.ai/llms.txt; run 'river auth login' for everything else."
        }
        Some(403) => {
            "A team API key cannot read the ledger, billing activity or GPU billing; a personal key reads its own. Use the CLI session of a team Owner or Admin ('river auth login')."
        }
        Some(400) if err.message.contains("own account") => {
            "A River API key reads only its own account. Drop --team / RIVER_TEAM, or pass the key's own team."
        }
        _ => return err,
    };
    err.hint = Some(hint.to_string());
    err
}
