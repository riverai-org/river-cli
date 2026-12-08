//! `river billing` — wallet balance, account, ledger, grouped activity, auto-topup status,
//! Checkout top-up, model pricing, low-balance alerts, and full-weight GPU billing.
//!
//! Write exclusions:
//! - Payment method and auto-topup mutations are browser-only in River Console;
//!   `river billing topup` uses the Stripe Checkout intent URL handoff (`POST /api/billing/topup/intent`).

use std::io::{self, IsTerminal};

use chrono::{DateTime, NaiveDate, SecondsFormat, Utc};
use clap::{Args, Subcommand, ValueEnum};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::client::{is_loopback_url, validate_signed_download_url_for_origin};
use crate::commands::{AppContext, open_export_writer};
use crate::config::parse_usd_to_cents;
use crate::error::{CliError, CliResult};
use crate::output::{fmt_opt_str, fmt_opt_timestamp, fmt_timestamp, new_table};

const MICRO_USD_PER_USD: f64 = 1_000_000.0;
const MICROSECONDS_PER_HOUR: f64 = 3_600_000_000.0;

#[derive(Debug, Args)]
#[command(
    about = "Inspect wallet balance, ledger, activity, auto-topup, pricing, alerts, and full-weight billing",
    after_help = "Examples:\n  river billing balance\n  river billing account --json\n  river billing ledger --limit 25 --sign additions\n  river billing activity --limit 20 --filter subtractions\n  river billing activity-entries token_usage 2026-12-04\n  river billing activity-documents 1042\n  river billing auto-topup get\n  river billing topup --amount-usd 50.00\n  river billing pricing --public\n  river billing alerts get\n  river billing alerts set --enable --threshold-usd 50.00\n  river billing full-weight list\n  river billing full-weight runs --json\n  river billing full-weight stop c1 run_abc123 --yes\n\nCredentials: balance, account, ledger, activity, activity-entries, activity-documents, pricing and the full-weight reads and exports work with a CLI session (full or read-only) or, without one, a River API key in RIVER_API_KEY, which reads its own account. The ledger, activity and full-weight reads accept a personal key but no team key; in a team they need a CLI session of an Owner or Admin. auto-topup, alerts, topup and full-weight stop need a CLI session."
)]
pub struct BillingArgs {
    #[command(subcommand)]
    pub command: BillingCommand,
}

#[derive(Debug, Subcommand)]
pub enum BillingCommand {
    /// Show the active wallet's spendable balance, credit limit, and held credit
    #[command(
        after_help = "Examples:\n  river billing balance\n  river billing balance --json\n  river billing balance --fields available_usd,status"
    )]
    Balance,
    /// Show detailed billing account metadata
    #[command(after_help = "Examples:\n  river billing account\n  river billing account --json")]
    Account,
    /// List ungrouped wallet ledger entries (GET /api/billing/ledger)
    Ledger(LedgerArgs),
    /// List grouped daily billing activity rows (GET /api/billing/activity)
    Activity(ActivityArgs),
    /// List underlying ledger entries for one grouped activity category and UTC day
    #[command(name = "activity-entries")]
    ActivityEntries(ActivityEntriesArgs),
    /// Fetch fresh Stripe receipt and invoice URLs for a top-up ledger entry
    #[command(name = "activity-documents")]
    ActivityDocuments(ActivityDocumentsArgs),
    /// Inspect automatic top-up arrangement (read-only)
    #[command(name = "auto-topup")]
    AutoTopup(AutoTopupArgs),
    /// Create a Stripe Checkout top-up session URL (never charges a saved card directly)
    Topup(TopupArgs),
    /// Show token, GPU-hour, and storage pricing
    Pricing(PricingArgs),
    /// View or update low-balance email alert settings
    Alerts(AlertsArgs),
    /// Inspect settled/live full-weight GPU billing and stop active billed runs
    #[command(name = "full-weight")]
    FullWeight(FullWeightArgs),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum LedgerKindArg {
    Topup,
    Usage,
    Refund,
    Grant,
    Adjustment,
    Rollback,
}

impl LedgerKindArg {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Topup => "topup",
            Self::Usage => "usage",
            Self::Refund => "refund",
            Self::Grant => "grant",
            Self::Adjustment => "adjustment",
            Self::Rollback => "rollback",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum LedgerSignArg {
    /// Money added to the wallet (sends sign=positive)
    #[value(alias = "positive")]
    Additions,
    /// Money deducted from the wallet (sends sign=negative)
    #[value(alias = "negative")]
    Subtractions,
}

impl LedgerSignArg {
    const fn as_wire_str(self) -> &'static str {
        match self {
            Self::Additions => "positive",
            Self::Subtractions => "negative",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ActivityCategoryArg {
    /// Hourly token-usage charges (`token_usage`)
    #[value(name = "token_usage", alias = "token-usage")]
    TokenUsage,
    /// Hourly checkpoint-storage charges (`checkpoint_storage`)
    #[value(name = "checkpoint_storage", alias = "checkpoint-storage")]
    CheckpointStorage,
}

impl ActivityCategoryArg {
    const fn as_wire_str(self) -> &'static str {
        match self {
            Self::TokenUsage => "token_usage",
            Self::CheckpointStorage => "checkpoint_storage",
        }
    }
}

#[derive(Debug, Args)]
#[command(
    after_help = "Examples:\n  river billing ledger\n  river billing ledger --limit 25 --sign additions\n  river billing ledger --before 9001 --kind usage --jsonl\n  river billing ledger --fields id,kind,amount_usd,created_at"
)]
pub struct LedgerArgs {
    /// Entries per page (1–500)
    #[arg(long, default_value_t = 50)]
    pub limit: i64,

    /// Keyset pagination cursor: return entries with id < BEFORE (next_before_id)
    #[arg(long, visible_alias = "before-id", value_name = "ID")]
    pub before: Option<i64>,

    /// Filter returned page by ledger entry kind
    #[arg(long, value_enum)]
    pub kind: Option<LedgerKindArg>,

    /// Filter by additions (credits / positive) or subtractions (debits / negative)
    #[arg(long, value_enum)]
    pub sign: Option<LedgerSignArg>,
}

#[derive(Debug, Args)]
#[command(
    after_help = "Examples:\n  river billing activity\n  river billing activity --limit 20 --filter subtractions\n  river billing activity --before <NEXT_CURSOR> --json\n  river billing activity --jsonl --fields id,type,amount_usd,entry.amount_usd,entry.kind"
)]
pub struct ActivityArgs {
    /// Displayed rows per page (1–200)
    #[arg(long, default_value_t = 50)]
    pub limit: i64,

    /// Opaque pagination cursor from a previous page's next_cursor
    #[arg(long, visible_alias = "cursor", value_name = "CURSOR")]
    pub before: Option<String>,

    /// Filter by additions (credits / positive) or subtractions (debits / negative)
    #[arg(long, visible_alias = "sign", value_enum)]
    pub filter: Option<LedgerSignArg>,
}

#[derive(Debug, Args)]
#[command(
    after_help = "Examples:\n  river billing activity-entries token_usage 2026-12-04\n  river billing activity-entries checkpoint_storage 2026-12-04 --limit 100 --json\n  river billing activity-entries token_usage 2026-12-04 --before 5000 --jsonl"
)]
pub struct ActivityEntriesArgs {
    /// Grouped activity category (token_usage or checkpoint_storage)
    #[arg(value_enum)]
    pub category: ActivityCategoryArg,

    /// UTC calendar day in YYYY-MM-DD format
    #[arg(value_name = "YYYY-MM-DD")]
    pub day: String,

    /// Entries per page (1–200)
    #[arg(long, default_value_t = 50)]
    pub limit: i64,

    /// Keyset pagination cursor: return entries with id < BEFORE
    #[arg(long, visible_alias = "before-id", value_name = "ID")]
    pub before: Option<i64>,
}

#[derive(Debug, Args)]
#[command(
    after_help = "Examples:\n  river billing activity-documents 1042\n  river billing activity-documents 1042 --json"
)]
pub struct ActivityDocumentsArgs {
    /// Ledger entry ID of a Stripe top-up
    pub entry_id: i64,
}

#[derive(Debug, Args)]
#[command(
    about = "Inspect automatic top-up arrangement (read-only)",
    after_help = "Examples:\n  river billing auto-topup get\n  river billing auto-topup get --json"
)]
pub struct AutoTopupArgs {
    #[command(subcommand)]
    pub command: AutoTopupCommand,
}

#[derive(Debug, Subcommand)]
pub enum AutoTopupCommand {
    /// Show the current automatic top-up arrangement and limits
    #[command(
        after_help = "Examples:\n  river billing auto-topup get\n  river billing auto-topup get --json"
    )]
    Get,
}

#[derive(Debug, Args)]
#[command(
    after_help = "Examples:\n  river billing topup --amount-usd 50\n  river billing topup --amount-usd 25.50 --open\n  river billing topup --amount-usd 100 --json"
)]
pub struct TopupArgs {
    /// Top-up amount in USD (e.g. 25 or 25.50)
    #[arg(long, value_name = "USD")]
    pub amount_usd: String,

    /// Open the Stripe Checkout URL in the default browser (only when running in an interactive TTY)
    #[arg(long)]
    pub open: bool,
}

#[derive(Debug, Args)]
#[command(
    after_help = "Examples:\n  river billing pricing\n  river billing pricing --account\n  river billing pricing --public --json"
)]
pub struct PricingArgs {
    /// Query public published pricing (/api/public/pricing) without sending credentials
    #[arg(long, conflicts_with = "account")]
    pub public: bool,

    /// Quote the active account's override rates (/api/usage/pricing?account=true)
    #[arg(long)]
    pub account: bool,
}

#[derive(Debug, Args)]
#[command(
    about = "Read or update low-balance email alert settings",
    after_help = "Examples:\n  river billing alerts get\n  river billing alerts set --enable --threshold-usd 25.00\n  river billing alerts set --disable"
)]
pub struct AlertsArgs {
    #[command(subcommand)]
    pub command: AlertsCommand,
}

#[derive(Debug, Subcommand)]
pub enum AlertsCommand {
    /// Show current low-balance email alert settings
    #[command(
        after_help = "Examples:\n  river billing alerts get\n  river billing alerts get --json"
    )]
    Get,
    /// Enable or disable low-balance email alerts
    Set(AlertsSetArgs),
}

#[derive(Debug, Args)]
#[command(
    after_help = "Examples:\n  river billing alerts set --enable --threshold-usd 100\n  river billing alerts set --enable --threshold-usd 25.50 --json\n  river billing alerts set --disable"
)]
pub struct AlertsSetArgs {
    /// Enable low-balance email alerts (requires --threshold-usd)
    #[arg(long, conflicts_with = "disable")]
    pub enable: bool,

    /// Disable low-balance email alerts
    #[arg(long, conflicts_with = "enable")]
    pub disable: bool,

    /// Threshold amount in USD when enabling alerts (e.g. 25 or 25.50)
    #[arg(long, value_name = "USD", conflicts_with = "disable")]
    pub threshold_usd: Option<String>,
}

#[derive(Debug, Args)]
#[command(
    about = "Inspect full-weight GPU billing slices, per-run totals, and stop billed runs",
    after_help = "Examples:\n  river billing full-weight list\n  river billing full-weight list --limit 20 --before 2026-12-04T00:00:00Z --json\n  river billing full-weight runs --limit 10\n  river billing full-weight export runs --out gpu-runs.csv\n  river billing full-weight export usage --out -\n  river billing full-weight stop c1 run_abc123 --yes\n\nIn a team the reads need a CLI session of an Owner or Admin; a personal River API key reads its own account."
)]
pub struct FullWeightArgs {
    #[command(subcommand)]
    pub command: FullWeightCommand,
}

#[derive(Debug, Subcommand)]
pub enum FullWeightCommand {
    /// List full-weight GPU rates, live custody, and settled usage slices
    List(FullWeightListArgs),
    /// List settled full-weight charges grouped by training run
    Runs(FullWeightRunsArgs),
    /// Download every run's charges or every settled usage slice as CSV
    Export(FullWeightExportArgs),
    /// Stop an actively billed full-weight training run in a specific cell
    Stop(FullWeightStopArgs),
}

#[derive(Debug, Args)]
#[command(
    after_help = "Examples:\n  river billing full-weight list\n  river billing full-weight list --before 2026-12-04T00:00:00Z --limit 25\n  river billing full-weight list --jsonl --fields source,training_run_id,cost_micro_usd"
)]
pub struct FullWeightListArgs {
    /// Maximum settled usage slices to show from the returned page
    #[arg(long)]
    pub limit: Option<usize>,

    /// Return usage slices ending before this RFC3339 timestamp
    #[arg(long, value_name = "RFC3339")]
    pub before: Option<String>,
}

#[derive(Debug, Args)]
#[command(
    after_help = "Examples:\n  river billing full-weight runs\n  river billing full-weight runs --limit 10 --before 2026-12-04T00:00:00Z\n  river billing full-weight runs --jsonl --fields source,training_run_id,total_cost_micro_usd"
)]
pub struct FullWeightRunsArgs {
    /// Maximum runs to show from the returned list
    #[arg(long)]
    pub limit: Option<usize>,

    /// Show only runs with last_activity before this RFC3339 timestamp
    #[arg(long, value_name = "RFC3339")]
    pub before: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum FullWeightExportKind {
    /// One row per training run with its GPU time, token charges and total cost
    /// (GET /api/billing/full-weight/runs.csv)
    Runs,
    /// One row per settled GPU usage slice (GET /api/billing/full-weight/usage.csv)
    Usage,
}

#[derive(Debug, Args)]
#[command(
    after_help = "Examples:\n  river billing full-weight export runs --out gpu-runs.csv\n  river billing full-weight export usage --out gpu-usage.csv --json\n  river billing full-weight export runs --out - | head\n\nFiles are written with mode 0600. With --out -, the raw CSV goes to stdout; otherwise --json, --jsonl and --fields describe the written file."
)]
pub struct FullWeightExportArgs {
    /// What to export: per-run charges or settled usage slices
    #[arg(value_enum)]
    pub kind: FullWeightExportKind,

    /// Output CSV file path, or '-' to write raw CSV to stdout
    #[arg(long, value_name = "FILE|-")]
    pub out: String,
}

#[derive(Debug, Args)]
#[command(
    after_help = "Examples:\n  river billing full-weight stop c1 run_abc123 --yes\n  river billing full-weight stop c2 run_abc123 --yes --json"
)]
pub struct FullWeightStopArgs {
    /// Backing cell / source identifier (e.g. c1, c2)
    pub cell: String,

    /// Training run ID to stop
    pub id: String,
}

#[derive(Debug, Deserialize)]
struct BalanceView {
    team_id: Option<Uuid>,
    balance_micro_usd: i64,
    balance_usd: f64,
    credit_limit_micro_usd: i64,
    credit_limit_usd: f64,
    held_micro_usd: i64,
    held_usd: f64,
    available_micro_usd: i64,
    available_usd: f64,
    status: String,
    balance_updated_at: DateTime<Utc>,
}

#[derive(Debug, Deserialize)]
struct AccountView {
    owner_email: String,
    balance_micro_usd: i64,
    balance_usd: f64,
    credit_limit_micro_usd: i64,
    credit_limit_usd: f64,
    status: String,
    low_balance_threshold_usd: Option<f64>,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

#[derive(Debug, Deserialize)]
struct LedgerEntryView {
    id: i64,
    kind: String,
    amount_usd: f64,
    balance_after_usd: f64,
    description: Option<String>,
    created_by: String,
    created_at: DateTime<Utc>,
}

#[derive(Debug, Deserialize)]
struct LedgerResponse {
    entries: Vec<LedgerEntryView>,
    next_before_id: Option<i64>,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum ActivityRowView {
    Group(ActivityGroupView),
    Entry(ActivityEntryView),
}

#[derive(Debug, Deserialize)]
struct ActivityGroupView {
    id: String,
    category: String,
    day: NaiveDate,
    entry_count: i64,
    amount_usd: f64,
}

#[derive(Debug, Deserialize)]
struct ActivityEntryView {
    id: String,
    entry: LedgerEntryView,
}

#[derive(Debug, Deserialize)]
struct ActivityResponse {
    rows: Vec<ActivityRowView>,
    next_cursor: Option<String>,
}

#[derive(Debug, Deserialize)]
struct EntryDocumentsView {
    receipt_url: Option<String>,
    invoice_url: Option<String>,
}

#[derive(Debug, Deserialize)]
struct AutoTopupView {
    available: bool,
    enabled: bool,
    threshold_usd: Option<f64>,
    target_usd: Option<f64>,
    monthly_limit_usd: Option<f64>,
    monthly_limit_available: bool,
    card: Option<CardView>,
    paused_reason: Option<String>,
    resumes_with_new_card: bool,
    saved_card_topup: bool,
    limits: AutoTopupLimitsView,
}

#[derive(Debug, Deserialize)]
struct CardView {
    brand: Option<String>,
    last4: Option<String>,
    exp_month: Option<i32>,
    exp_year: Option<i32>,
    configured_by: Option<String>,
}

#[derive(Debug, Deserialize)]
struct AutoTopupLimitsView {
    min_threshold_usd: f64,
    min_target_usd: f64,
    min_gap_usd: f64,
    max_target_usd: f64,
}

#[derive(Debug, Serialize)]
struct TopupIntentRequest {
    amount_cents: i64,
}

#[derive(Debug, Deserialize)]
struct TopupIntentResponse {
    url: String,
    session_id: String,
}

#[derive(Debug, Deserialize)]
struct PricingResponse {
    models: Vec<PricingRow>,
    storage: StoragePricing,
}

#[derive(Debug, Deserialize)]
struct StoragePricing {
    usd_per_gb_month: f64,
}

#[derive(Debug, Deserialize)]
struct PricingRow {
    model_name: String,
    event_type: String,
    prompt_price_per_million: f64,
    completion_price_per_million: f64,
    training_price_per_million: f64,
    cached_prompt_price_per_million: f64,
    price_per_unit: Option<f64>,
}

#[derive(Debug, Deserialize)]
struct PublicPricing {
    inference: Vec<InferencePrice>,
    training_and_sampling: Vec<TrainingAndSamplingPrice>,
    full_weight: Vec<FullWeightPrice>,
}

#[derive(Debug, Deserialize)]
struct InferencePrice {
    model: String,
    input: f64,
    cached_input: f64,
    output: f64,
}

#[derive(Debug, Deserialize)]
struct TrainingAndSamplingPrice {
    model: String,
    sampling: Option<TokenPrices>,
    training: Option<f64>,
}

#[derive(Debug, Deserialize)]
struct TokenPrices {
    input: f64,
    cached_input: f64,
    output: f64,
}

#[derive(Debug, Deserialize)]
struct FullWeightPrice {
    model: String,
    product: String,
    hardware_class: String,
    micro_usd_per_gpu_hour: i64,
}

#[derive(Debug, Deserialize)]
struct LowBalanceAlertView {
    available: bool,
    enabled: bool,
    threshold_usd: Option<f64>,
    state: Option<String>,
    last_alerted_at: Option<DateTime<Utc>>,
    limits: LowBalanceAlertLimitsView,
}

#[derive(Debug, Deserialize)]
struct LowBalanceAlertLimitsView {
    min_threshold_usd: f64,
    max_threshold_usd: f64,
}

#[derive(Debug, Serialize)]
struct LowBalanceAlertUpdate {
    enabled: bool,
    threshold_cents: Option<i64>,
}

#[derive(Debug, Deserialize)]
struct FullWeightView {
    #[serde(default)]
    prices: Vec<FullWeightPrice>,
    #[serde(default)]
    usage: Vec<GpuUsage>,
    #[serde(default)]
    live: Vec<LiveCustody>,
    #[serde(default)]
    unavailable_sources: Vec<String>,
    next_before: Option<DateTime<Utc>>,
    settled_cost_micro_usd: i64,
    settled_gpu_microseconds: i64,
}

#[derive(Debug, Deserialize)]
struct GpuUsage {
    source: String,
    training_run_id: String,
    base_model: String,
    role: String,
    hardware_class: String,
    period_start: DateTime<Utc>,
    period_end: DateTime<Utc>,
    gpu_microseconds: i64,
    cost_micro_usd: i64,
    mode: String,
}

#[derive(Debug, Deserialize)]
struct LiveCustody {
    source: String,
    training_run_id: String,
    base_model: String,
    role: String,
    gpu_count: i32,
    hardware_class: String,
    activated_at: DateTime<Utc>,
    draining: bool,
    #[serde(default)]
    accrued_unsettled_micro_usd: Option<i64>,
    #[serde(default)]
    gpu_microseconds: i64,
}

#[derive(Debug, Deserialize)]
struct RunChargesView {
    runs: Vec<RunCharges>,
    #[serde(default)]
    truncated: bool,
}

#[derive(Debug, Deserialize)]
struct RunCharges {
    source: String,
    training_run_id: String,
    base_model: String,
    last_activity: DateTime<Utc>,
    primary_gpu_microseconds: i64,
    primary_cost_micro_usd: i64,
    auxiliary_gpu_microseconds: i64,
    auxiliary_cost_micro_usd: i64,
    sampler_gpu_microseconds: i64,
    sampler_cost_micro_usd: i64,
    training_token_cost_micro_usd: i64,
    sampling_token_cost_micro_usd: i64,
    total_cost_micro_usd: i64,
}

#[derive(Debug, Deserialize)]
struct StopResponse {
    accepted: bool,
}

pub async fn run(ctx: &AppContext, args: BillingArgs) -> CliResult<()> {
    match args.command {
        BillingCommand::Balance => run_balance(ctx).await,
        BillingCommand::Account => run_account(ctx).await,
        BillingCommand::Ledger(ledger_args) => run_ledger(ctx, ledger_args).await,
        BillingCommand::Activity(activity_args) => run_activity(ctx, activity_args).await,
        BillingCommand::ActivityEntries(entries_args) => {
            run_activity_entries(ctx, entries_args).await
        }
        BillingCommand::ActivityDocuments(docs_args) => {
            run_activity_documents(ctx, docs_args).await
        }
        BillingCommand::AutoTopup(auto_args) => match auto_args.command {
            AutoTopupCommand::Get => run_auto_topup_get(ctx).await,
        },
        BillingCommand::Topup(topup_args) => run_topup(ctx, topup_args).await,
        BillingCommand::Pricing(pricing_args) => run_pricing(ctx, pricing_args).await,
        BillingCommand::Alerts(alerts_args) => match alerts_args.command {
            AlertsCommand::Get => run_alerts_get(ctx).await,
            AlertsCommand::Set(set_args) => run_alerts_set(ctx, set_args).await,
        },
        BillingCommand::FullWeight(fw_args) => match fw_args.command {
            FullWeightCommand::List(list_args) => run_full_weight_list(ctx, list_args).await,
            FullWeightCommand::Runs(runs_args) => run_full_weight_runs(ctx, runs_args).await,
            FullWeightCommand::Export(export_args) => {
                run_full_weight_export(ctx, export_args).await
            }
            FullWeightCommand::Stop(stop_args) => run_full_weight_stop(ctx, stop_args).await,
        },
    }
}

async fn run_balance(ctx: &AppContext) -> CliResult<()> {
    let (client, _) = ctx.authed_client()?;
    let raw: Value = client.get_json("/api/billing/balance").await?;
    let bal: BalanceView = serde_json::from_value(raw.clone()).map_err(|err| {
        CliError::network(
            "invalid_response_json",
            format!("Unexpected /api/billing/balance response shape: {err}"),
            None,
        )
    })?;

    ctx.output.emit_value(&raw, || {
        if let Some(tid) = bal.team_id {
            println!("Team ID:       {tid}");
        }
        println!(
            "Status:        {}",
            crate::output::sanitize_terminal_text(&bal.status)
        );
        println!(
            "Balance:       ${:.2} ({} micro-USD)",
            bal.balance_usd, bal.balance_micro_usd
        );
        println!(
            "Credit Limit:  ${:.2} ({} micro-USD)",
            bal.credit_limit_usd, bal.credit_limit_micro_usd
        );
        println!(
            "Held Credit:   ${:.2} ({} micro-USD)",
            bal.held_usd, bal.held_micro_usd
        );
        println!(
            "Available:     ${:.2} ({} micro-USD)",
            bal.available_usd, bal.available_micro_usd
        );
        println!("Updated At:    {}", fmt_timestamp(bal.balance_updated_at));
    })
}

async fn run_account(ctx: &AppContext) -> CliResult<()> {
    let (client, _) = ctx.authed_client()?;
    let raw: Value = client.get_json("/api/billing/account").await?;
    let acct: AccountView = serde_json::from_value(raw.clone()).map_err(|err| {
        CliError::network(
            "invalid_response_json",
            format!("Unexpected /api/billing/account response shape: {err}"),
            None,
        )
    })?;

    ctx.output.emit_value(&raw, || {
        println!(
            "Owner:         {}",
            crate::output::sanitize_terminal_text(&acct.owner_email)
        );
        println!(
            "Status:        {}",
            crate::output::sanitize_terminal_text(&acct.status)
        );
        println!(
            "Balance:       ${:.2} ({} micro-USD)",
            acct.balance_usd, acct.balance_micro_usd
        );
        println!(
            "Credit Limit:  ${:.2} ({} micro-USD)",
            acct.credit_limit_usd, acct.credit_limit_micro_usd
        );
        if let Some(thresh) = acct.low_balance_threshold_usd {
            println!("Alert Below:   ${thresh:.2}");
        }
        println!("Created At:    {}", fmt_timestamp(acct.created_at));
        println!("Updated At:    {}", fmt_timestamp(acct.updated_at));
    })
}

async fn run_ledger(ctx: &AppContext, args: LedgerArgs) -> CliResult<()> {
    validate_range("limit", args.limit, 1, 500)?;
    let kind_filter = args.kind.map(LedgerKindArg::as_str);

    let mut query = vec![("limit".to_string(), args.limit.to_string())];
    if let Some(before) = args.before {
        query.push(("before_id".to_string(), before.to_string()));
    }
    if let Some(sign) = args.sign {
        query.push(("sign".to_string(), sign.as_wire_str().to_string()));
    }

    let (client, _) = ctx.authed_client()?;
    let mut raw: Value = client
        .get_json_with_query("/api/billing/ledger", &query)
        .await?;

    if let Some(kind) = kind_filter
        && let Some(entries) = raw.get_mut("entries").and_then(Value::as_array_mut)
    {
        entries.retain(|entry| {
            entry
                .get("kind")
                .and_then(Value::as_str)
                .is_some_and(|k| k.eq_ignore_ascii_case(kind))
        });
    }

    let ledger: LedgerResponse = serde_json::from_value(raw.clone()).map_err(|err| {
        CliError::network(
            "invalid_response_json",
            format!("Unexpected /api/billing/ledger response shape: {err}"),
            None,
        )
    })?;

    ctx.output.emit_list(&raw, "entries", || {
        print_ledger_table(
            &ledger,
            "No ledger entries found.",
            "No matching entries on this page.",
        );
    })
}

async fn run_activity(ctx: &AppContext, args: ActivityArgs) -> CliResult<()> {
    validate_range("limit", args.limit, 1, 200)?;

    let mut query = vec![("limit".to_string(), args.limit.to_string())];
    if let Some(cursor) = args.before {
        query.push(("cursor".to_string(), cursor));
    }
    if let Some(sign) = args.filter {
        query.push(("sign".to_string(), sign.as_wire_str().to_string()));
    }

    let (client, _) = ctx.authed_client()?;
    let raw: Value = client
        .get_json_with_query("/api/billing/activity", &query)
        .await?;
    let activity: ActivityResponse = serde_json::from_value(raw.clone()).map_err(|err| {
        CliError::network(
            "invalid_response_json",
            format!("Unexpected /api/billing/activity response shape: {err}"),
            None,
        )
    })?;

    ctx.output.emit_list(&raw, "rows", || {
        if activity.rows.is_empty() {
            println!("No billing activity found.");
            return;
        }
        let mut table = new_table(&[
            "Row ID",
            "Type",
            "Kind / Category",
            "Amount",
            "Details",
            "Date / Time",
        ]);
        for row in &activity.rows {
            match row {
                ActivityRowView::Group(g) => {
                    let count_label = if g.entry_count == 1 {
                        "1 entry".to_string()
                    } else {
                        format!("{} entries", g.entry_count)
                    };
                    table.add_row(vec![
                        g.id.clone(),
                        "group".to_string(),
                        g.category.clone(),
                        format_signed_usd(g.amount_usd),
                        count_label,
                        g.day.to_string(),
                    ]);
                }
                ActivityRowView::Entry(e) => {
                    table.add_row(vec![
                        e.id.clone(),
                        "entry".to_string(),
                        e.entry.kind.clone(),
                        format_signed_usd(e.entry.amount_usd),
                        fmt_opt_str(e.entry.description.as_deref()).to_string(),
                        e.entry.created_at.format("%Y-%m-%d %H:%M UTC").to_string(),
                    ]);
                }
            }
        }
        println!("{table}");
        if let Some(cursor) = &activity.next_cursor {
            println!(
                "Next cursor: {}",
                crate::output::sanitize_terminal_text(cursor)
            );
        }
    })
}

async fn run_activity_entries(ctx: &AppContext, args: ActivityEntriesArgs) -> CliResult<()> {
    validate_range("limit", args.limit, 1, 200)?;
    let day = NaiveDate::parse_from_str(args.day.trim(), "%Y-%m-%d").map_err(|err| {
        CliError::usage(
            "invalid_date",
            format!("Invalid day '{}': {err}", args.day),
            Some("Provide a UTC calendar date in YYYY-MM-DD format (e.g. 2026-12-04).".to_string()),
        )
    })?;

    let mut query = vec![("limit".to_string(), args.limit.to_string())];
    if let Some(before) = args.before {
        query.push(("before_id".to_string(), before.to_string()));
    }

    let path = format!(
        "/api/billing/activity/groups/{}/{}/entries",
        args.category.as_wire_str(),
        day.format("%Y-%m-%d")
    );
    let (client, _) = ctx.authed_client()?;
    let raw: Value = client.get_json_with_query(&path, &query).await?;
    let ledger: LedgerResponse = serde_json::from_value(raw.clone()).map_err(|err| {
        CliError::network(
            "invalid_response_json",
            format!(
                "Unexpected /api/billing/activity/groups/{{category}}/{{day}}/entries response shape: {err}"
            ),
            None,
        )
    })?;

    ctx.output.emit_list(&raw, "entries", || {
        print_ledger_table(
            &ledger,
            "No entries found for this activity group.",
            "No matching entries on this page.",
        );
    })
}

async fn run_activity_documents(ctx: &AppContext, args: ActivityDocumentsArgs) -> CliResult<()> {
    let path = format!("/api/billing/activity/entries/{}/documents", args.entry_id);
    let (client, _) = ctx.authed_client()?;
    let raw: Value = client.get_json(&path).await?;
    let docs: EntryDocumentsView = serde_json::from_value(raw.clone()).map_err(|err| {
        CliError::network(
            "invalid_response_json",
            format!(
                "Unexpected /api/billing/activity/entries/{{entry_id}}/documents response shape: {err}"
            ),
            None,
        )
    })?;

    ctx.output.emit_value(&raw, || {
        println!("Entry ID:     {}", args.entry_id);
        println!("Receipt URL:  {}", fmt_opt_str(docs.receipt_url.as_deref()));
        println!("Invoice URL:  {}", fmt_opt_str(docs.invoice_url.as_deref()));
    })
}

async fn run_auto_topup_get(ctx: &AppContext) -> CliResult<()> {
    let (client, _) = ctx.authed_client()?;
    let raw: Value = client.get_json("/api/billing/auto-topup").await?;
    let view: AutoTopupView = serde_json::from_value(raw.clone()).map_err(|err| {
        CliError::network(
            "invalid_response_json",
            format!("Unexpected /api/billing/auto-topup response shape: {err}"),
            None,
        )
    })?;

    ctx.output.emit_value(&raw, || {
        println!("Available:       {}", view.available);
        println!("Enabled:         {}", view.enabled);
        println!(
            "Threshold:       {}",
            view.threshold_usd
                .map(|v| format!("${v:.2}"))
                .unwrap_or_else(|| "-".to_string())
        );
        println!(
            "Target:          {}",
            view.target_usd
                .map(|v| format!("${v:.2}"))
                .unwrap_or_else(|| "-".to_string())
        );
        if view.monthly_limit_available || view.monthly_limit_usd.is_some() {
            println!(
                "Monthly Limit:   {}",
                view.monthly_limit_usd
                    .map(|v| format!("${v:.2}"))
                    .unwrap_or_else(|| "none".to_string())
            );
        }
        if let Some(card) = &view.card {
            let brand = fmt_opt_str(card.brand.as_deref());
            let last4 = fmt_opt_str(card.last4.as_deref());
            let exp = match (card.exp_month, card.exp_year) {
                (Some(m), Some(y)) => format!("{m:02}/{y}"),
                _ => "-".to_string(),
            };
            println!("Card:            {brand} •••• {last4} (exp {exp})");
            if let Some(who) = card.configured_by.as_deref().filter(|s| !s.is_empty()) {
                println!(
                    "Configured By:   {}",
                    crate::output::sanitize_terminal_text(who)
                );
            }
        } else {
            println!("Card:            none");
        }
        if let Some(reason) = view.paused_reason.as_deref() {
            println!(
                "Paused Reason:   {} (resumes with new card: {})",
                crate::output::sanitize_terminal_text(reason),
                view.resumes_with_new_card
            );
        }
        println!("Saved-Card Flow: {}", view.saved_card_topup);
        println!(
            "Limits:          threshold >= ${:.2}, target ${:.2}–${:.2} (min gap ${:.2})",
            view.limits.min_threshold_usd,
            view.limits.min_target_usd,
            view.limits.max_target_usd,
            view.limits.min_gap_usd
        );
    })
}

async fn run_topup(ctx: &AppContext, args: TopupArgs) -> CliResult<()> {
    let amount_cents = parse_usd_to_cents(&args.amount_usd)?;
    if amount_cents <= 0 {
        return Err(CliError::usage(
            "invalid_usd_amount",
            "Top-up amount must be greater than $0.00.",
            Some("Example: river billing topup --amount-usd 50.00".to_string()),
        ));
    }

    let (client, _) = ctx.authed_client()?;
    let req = TopupIntentRequest { amount_cents };
    let raw: Value = client
        .post_json("/api/billing/topup/intent", &req, true, true)
        .await?;
    let resp: TopupIntentResponse = serde_json::from_value(raw.clone()).map_err(|err| {
        CliError::network(
            "invalid_response_json",
            format!("Unexpected /api/billing/topup/intent response shape: {err}"),
            None,
        )
    })?;

    // Validate the Checkout URL before emitting or opening it.
    let validated_url =
        validate_signed_download_url_for_origin(&resp.url, is_loopback_url(client.base_url()))?;

    if args.open {
        let can_open = io::stdin().is_terminal()
            && io::stdout().is_terminal()
            && !ctx.output.no_input
            && !ctx.output.is_json_mode();
        if can_open {
            if let Err(err) = open::that(validated_url.as_str()) {
                eprintln!(
                    "Warning: could not open browser automatically ({err}); open the Checkout URL manually."
                );
            }
        } else if !ctx.output.quiet && !ctx.output.is_json_mode() {
            eprintln!("Non-interactive session: not opening browser automatically.");
        }
    }

    ctx.output.emit_value(&raw, || {
        println!("Session ID:    {}", resp.session_id);
        println!("Checkout URL:  {}", resp.url);
    })
}

async fn run_pricing(ctx: &AppContext, args: PricingArgs) -> CliResult<()> {
    if args.public {
        let client = ctx.public_client()?;
        let raw: Value = client.get_public_json("/api/public/pricing").await?;
        let pricing: PublicPricing = serde_json::from_value(raw.clone()).map_err(|err| {
            CliError::network(
                "invalid_response_json",
                format!("Unexpected /api/public/pricing response shape: {err}"),
                None,
            )
        })?;

        return ctx.output.emit_value(&raw, || {
            if !pricing.inference.is_empty() {
                println!("Inference ($ / 1M tokens):");
                let mut table = new_table(&["Model", "Input", "Cached Input", "Output"]);
                for row in &pricing.inference {
                    table.add_row(vec![
                        row.model.clone(),
                        format!("${:.4}", row.input),
                        format!("${:.4}", row.cached_input),
                        format!("${:.4}", row.output),
                    ]);
                }
                println!("{table}");
            }
            if !pricing.training_and_sampling.is_empty() {
                println!("Training & Sampling ($ / 1M tokens):");
                let mut table = new_table(&[
                    "Model",
                    "Train",
                    "Sample Input",
                    "Sample Cached",
                    "Sample Output",
                ]);
                for row in &pricing.training_and_sampling {
                    let (si, sc, so) = match &row.sampling {
                        Some(p) => (
                            format!("${:.4}", p.input),
                            format!("${:.4}", p.cached_input),
                            format!("${:.4}", p.output),
                        ),
                        None => ("-".to_string(), "-".to_string(), "-".to_string()),
                    };
                    table.add_row(vec![
                        row.model.clone(),
                        row.training
                            .map(|t| format!("${t:.4}"))
                            .unwrap_or_else(|| "-".to_string()),
                        si,
                        sc,
                        so,
                    ]);
                }
                println!("{table}");
            }
            if !pricing.full_weight.is_empty() {
                println!("Full-Weight ($ / GPU-hour):");
                let mut table = new_table(&["Model", "Product", "Hardware", "USD / GPU-hr"]);
                for row in &pricing.full_weight {
                    let usd = row.micro_usd_per_gpu_hour as f64 / MICRO_USD_PER_USD;
                    table.add_row(vec![
                        row.model.clone(),
                        row.product.clone(),
                        row.hardware_class.clone(),
                        format!("${usd:.4}"),
                    ]);
                }
                println!("{table}");
            }
        });
    }

    let (client, _) = ctx.authed_client()?;
    let query: Vec<(String, String)> = if args.account {
        vec![("account".to_string(), "true".to_string())]
    } else {
        Vec::new()
    };
    let raw: Value = client
        .get_json_with_query("/api/usage/pricing", &query)
        .await?;
    let pricing: PricingResponse = serde_json::from_value(raw.clone()).map_err(|err| {
        CliError::network(
            "invalid_response_json",
            format!("Unexpected /api/usage/pricing response shape: {err}"),
            None,
        )
    })?;

    ctx.output.emit_list(&raw, "models", || {
        if pricing.models.is_empty() {
            println!("No model pricing entries returned.");
        } else {
            let mut table = new_table(&[
                "Model",
                "Event Type",
                "Prompt / 1M",
                "Cached / 1M",
                "Completion / 1M",
                "Training / 1M",
                "Per Unit",
            ]);
            for row in &pricing.models {
                table.add_row(vec![
                    row.model_name.clone(),
                    row.event_type.clone(),
                    format!("${:.4}", row.prompt_price_per_million),
                    format!("${:.4}", row.cached_prompt_price_per_million),
                    format!("${:.4}", row.completion_price_per_million),
                    format!("${:.4}", row.training_price_per_million),
                    row.price_per_unit
                        .map(|p| format!("${p:.4}"))
                        .unwrap_or_else(|| "-".to_string()),
                ]);
            }
            println!("{table}");
        }
        println!(
            "Storage: ${:.4} / GB-month",
            pricing.storage.usd_per_gb_month
        );
    })
}

async fn run_alerts_get(ctx: &AppContext) -> CliResult<()> {
    let (client, _) = ctx.authed_client()?;
    let raw: Value = client.get_json("/api/billing/low-balance-alert").await?;
    let view: LowBalanceAlertView = serde_json::from_value(raw.clone()).map_err(|err| {
        CliError::network(
            "invalid_response_json",
            format!("Unexpected /api/billing/low-balance-alert response shape: {err}"),
            None,
        )
    })?;

    ctx.output.emit_value(&raw, || print_alert_view(&view))
}

async fn run_alerts_set(ctx: &AppContext, args: AlertsSetArgs) -> CliResult<()> {
    if !args.enable && !args.disable {
        return Err(CliError::usage(
            "missing_alert_action",
            "Specify either --enable --threshold-usd <USD> or --disable.",
            Some(
                "Examples: 'river billing alerts set --enable --threshold-usd 50' or 'river billing alerts set --disable'."
                    .to_string(),
            ),
        ));
    }

    let update = if args.enable {
        let Some(usd_str) = args.threshold_usd.as_deref() else {
            return Err(CliError::usage(
                "missing_threshold_usd",
                "--threshold-usd <USD> is required when --enable is set.",
                Some(
                    "Example: river billing alerts set --enable --threshold-usd 25.00".to_string(),
                ),
            ));
        };
        let threshold_cents = parse_usd_to_cents(usd_str)?;
        LowBalanceAlertUpdate {
            enabled: true,
            threshold_cents: Some(threshold_cents),
        }
    } else {
        LowBalanceAlertUpdate {
            enabled: false,
            threshold_cents: None,
        }
    };

    let (client, _) = ctx.authed_client()?;
    let raw: Value = client
        .put_json("/api/billing/low-balance-alert", &update)
        .await?;
    let view: LowBalanceAlertView = serde_json::from_value(raw.clone()).map_err(|err| {
        CliError::network(
            "invalid_response_json",
            format!("Unexpected PUT /api/billing/low-balance-alert response shape: {err}"),
            None,
        )
    })?;

    ctx.output.emit_value(&raw, || print_alert_view(&view))
}

async fn run_full_weight_list(ctx: &AppContext, args: FullWeightListArgs) -> CliResult<()> {
    if let Some(limit) = args.limit
        && limit == 0
    {
        return Err(CliError::usage(
            "invalid_limit",
            "--limit must be at least 1.",
            None,
        ));
    }

    let mut query = Vec::new();
    if let Some(ref before_raw) = args.before {
        let before = parse_rfc3339("before", before_raw)?;
        query.push((
            "before".to_string(),
            before.to_rfc3339_opts(SecondsFormat::AutoSi, true),
        ));
    }

    let (client, _) = ctx.authed_client()?;
    let mut raw: Value = client
        .get_json_with_query("/api/billing/full-weight", &query)
        .await?;

    if let Some(limit) = args.limit
        && let Some(usage) = raw.get_mut("usage").and_then(Value::as_array_mut)
        && usage.len() > limit
    {
        // Console pages full-weight usage by `period_end DESC`, keeping all rows tied at the
        // boundary timestamp and continuing with strict `period_end < before`. Mirror that rule
        // here so `--limit` never splits timestamp ties or skips discarded rows via a stale
        // server `next_before`.
        let boundary = usage[limit - 1]
            .get("period_end")
            .and_then(Value::as_str)
            .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
            .map(|dt| dt.with_timezone(&Utc));

        if let Some(boundary_ts) = boundary {
            let mut keep = limit;
            while keep < usage.len() {
                let row_ts = usage[keep]
                    .get("period_end")
                    .and_then(Value::as_str)
                    .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
                    .map(|dt| dt.with_timezone(&Utc));
                if row_ts == Some(boundary_ts) {
                    keep += 1;
                } else {
                    break;
                }
            }
            let discarded = keep < usage.len();
            usage.truncate(keep);
            if discarded && let Some(obj) = raw.as_object_mut() {
                obj.insert(
                    "next_before".to_string(),
                    Value::String(boundary_ts.to_rfc3339_opts(SecondsFormat::AutoSi, true)),
                );
            }
        }
    }

    let view: FullWeightView = serde_json::from_value(raw.clone()).map_err(|err| {
        CliError::network(
            "invalid_response_json",
            format!("Unexpected /api/billing/full-weight response shape: {err}"),
            None,
        )
    })?;

    if !view.unavailable_sources.is_empty() {
        let safe_sources: Vec<String> = view
            .unavailable_sources
            .iter()
            .map(|s| crate::output::sanitize_terminal_text(s))
            .collect();
        eprintln!(
            "Warning: live full-weight billing is incomplete; unavailable cells: {}",
            safe_sources.join(", ")
        );
    }

    ctx.output.emit_list(&raw, "usage", || {
        println!(
            "Settled Total: ${:.4} ({:.2} GPU-hrs)",
            view.settled_cost_micro_usd as f64 / MICRO_USD_PER_USD,
            view.settled_gpu_microseconds as f64 / MICROSECONDS_PER_HOUR
        );
        if !view.prices.is_empty() {
            println!("\nGPU Rates ($ / GPU-hour):");
            let mut table = new_table(&["Model", "Product", "Hardware", "USD / GPU-hr"]);
            for row in &view.prices {
                let usd = row.micro_usd_per_gpu_hour as f64 / MICRO_USD_PER_USD;
                table.add_row(vec![
                    row.model.clone(),
                    row.product.clone(),
                    row.hardware_class.clone(),
                    format!("${usd:.4}"),
                ]);
            }
            println!("{table}");
        }
        if !view.live.is_empty() {
            println!("\nLive GPU Custody:");
            let mut table = new_table(&[
                "Cell",
                "Run ID",
                "Model",
                "Role",
                "GPUs",
                "Hardware",
                "GPU-hrs",
                "Unsettled",
                "Draining",
                "Activated At",
            ]);
            for l in &view.live {
                table.add_row(vec![
                    l.source.clone(),
                    l.training_run_id.clone(),
                    l.base_model.clone(),
                    l.role.clone(),
                    l.gpu_count.to_string(),
                    l.hardware_class.clone(),
                    format!("{:.3}", l.gpu_microseconds as f64 / MICROSECONDS_PER_HOUR),
                    l.accrued_unsettled_micro_usd
                        .map(|m| format!("${:.4}", m as f64 / MICRO_USD_PER_USD))
                        .unwrap_or_else(|| "-".to_string()),
                    l.draining.to_string(),
                    l.activated_at.format("%Y-%m-%d %H:%M UTC").to_string(),
                ]);
            }
            println!("{table}");
        }
        if view.usage.is_empty() {
            println!("No settled full-weight usage slices found.");
        } else {
            println!("\nSettled Usage Slices:");
            let mut table = new_table(&[
                "Cell", "Run ID", "Model", "Role", "Hardware", "Mode", "GPU-hrs", "Cost", "Period",
            ]);
            for u in &view.usage {
                table.add_row(vec![
                    u.source.clone(),
                    u.training_run_id.clone(),
                    u.base_model.clone(),
                    u.role.clone(),
                    u.hardware_class.clone(),
                    u.mode.clone(),
                    format!("{:.3}", u.gpu_microseconds as f64 / MICROSECONDS_PER_HOUR),
                    format!("${:.4}", u.cost_micro_usd as f64 / MICRO_USD_PER_USD),
                    format!(
                        "{} -> {}",
                        u.period_start.format("%Y-%m-%d %H:%M"),
                        u.period_end.format("%H:%M UTC")
                    ),
                ]);
            }
            println!("{table}");
        }
        if let Some(next_before) = view.next_before {
            println!("Next before: {}", next_before.to_rfc3339());
        }
    })
}

async fn run_full_weight_runs(ctx: &AppContext, args: FullWeightRunsArgs) -> CliResult<()> {
    if let Some(limit) = args.limit
        && limit == 0
    {
        return Err(CliError::usage(
            "invalid_limit",
            "--limit must be at least 1.",
            None,
        ));
    }
    let before_filter = args
        .before
        .as_deref()
        .map(|s| parse_rfc3339("before", s))
        .transpose()?;

    let (client, _) = ctx.authed_client()?;
    let mut raw: Value = client.get_json("/api/billing/full-weight/runs").await?;

    if let Some(before) = before_filter
        && let Some(runs) = raw.get_mut("runs").and_then(Value::as_array_mut)
    {
        runs.retain(|r| {
            r.get("last_activity")
                .and_then(Value::as_str)
                .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
                .map(|dt| dt.with_timezone(&Utc) < before)
                .unwrap_or(true)
        });
    }
    if let Some(limit) = args.limit
        && let Some(runs) = raw.get_mut("runs").and_then(Value::as_array_mut)
    {
        runs.truncate(limit);
    }

    let view: RunChargesView = serde_json::from_value(raw.clone()).map_err(|err| {
        CliError::network(
            "invalid_response_json",
            format!("Unexpected /api/billing/full-weight/runs response shape: {err}"),
            None,
        )
    })?;

    if view.truncated {
        eprintln!(
            "Warning: run list is truncated at the server page limit; use /api/billing/full-weight/runs.csv for the complete list."
        );
    }

    ctx.output.emit_list(&raw, "runs", || {
        if view.runs.is_empty() {
            println!("No full-weight billed runs found.");
            return;
        }
        let mut table = new_table(&[
            "Cell",
            "Run ID",
            "Model",
            "GPU-hrs",
            "GPU Cost",
            "Token Cost",
            "Total Cost",
            "Last Activity",
        ]);
        for r in &view.runs {
            let gpu_us = r
                .primary_gpu_microseconds
                .saturating_add(r.auxiliary_gpu_microseconds)
                .saturating_add(r.sampler_gpu_microseconds);
            let gpu_cost = r
                .primary_cost_micro_usd
                .saturating_add(r.auxiliary_cost_micro_usd)
                .saturating_add(r.sampler_cost_micro_usd);
            let token_cost = r
                .training_token_cost_micro_usd
                .saturating_add(r.sampling_token_cost_micro_usd);
            table.add_row(vec![
                r.source.clone(),
                r.training_run_id.clone(),
                r.base_model.clone(),
                format!("{:.3}", gpu_us as f64 / MICROSECONDS_PER_HOUR),
                format!("${:.4}", gpu_cost as f64 / MICRO_USD_PER_USD),
                format!("${:.4}", token_cost as f64 / MICRO_USD_PER_USD),
                format!("${:.4}", r.total_cost_micro_usd as f64 / MICRO_USD_PER_USD),
                r.last_activity.format("%Y-%m-%d %H:%M UTC").to_string(),
            ]);
        }
        println!("{table}");
    })
}

async fn run_full_weight_export(ctx: &AppContext, args: FullWeightExportArgs) -> CliResult<()> {
    let to_stdout = args.out == "-";
    if to_stdout && ctx.output.is_json_mode() {
        return Err(CliError::usage(
            "incompatible_output_flags",
            "Cannot combine '--out -' with --json, --jsonl, or --fields because raw CSV is written to stdout.",
            Some("Pass '--out <file.csv>' to receive JSON metadata on stdout.".to_string()),
        ));
    }
    let path = match args.kind {
        FullWeightExportKind::Runs => "/api/billing/full-weight/runs.csv",
        FullWeightExportKind::Usage => "/api/billing/full-weight/usage.csv",
    };
    let (client, _) = ctx.authed_client()?;
    let out_target = args.out.clone();
    let streamed = client
        .stream_get_to_writer(path, &[], move |_headers| open_export_writer(&out_target))
        .await?;
    if to_stdout {
        return Ok(());
    }
    let summary = json!({
        "kind": match args.kind {
            FullWeightExportKind::Runs => "runs",
            FullWeightExportKind::Usage => "usage",
        },
        "path": args.out,
        "bytes": streamed.bytes_written,
    });
    ctx.output.emit_value(&summary, || {
        if !ctx.output.quiet {
            println!(
                "Exported full-weight GPU billing ({} bytes) to {}.",
                streamed.bytes_written, args.out
            );
        }
    })
}

async fn run_full_weight_stop(ctx: &AppContext, args: FullWeightStopArgs) -> CliResult<()> {
    validate_path_segment("cell", &args.cell)?;
    validate_path_segment("id", &args.id)?;

    ctx.output.confirm_destructive(
        &format!("stop full-weight run '{}' in cell '{}'", args.id, args.cell),
        &format!(
            "Pass --yes to confirm stopping full-weight run '{}' in cell '{}'.",
            args.id, args.cell
        ),
    )?;

    let (client, _) = ctx.authed_client()?;
    let path = format!("/api/billing/full-weight/{}/{}/stop", args.cell, args.id);
    let raw: Value = client.post_empty_json(&path).await?;
    let resp: StopResponse = serde_json::from_value(raw.clone()).map_err(|err| {
        CliError::network(
            "invalid_response_json",
            format!(
                "Unexpected /api/billing/full-weight/{{cell}}/{{id}}/stop response shape: {err}"
            ),
            None,
        )
    })?;

    ctx.output.emit_value(&raw, || {
        println!(
            "Stop request for full-weight run '{}' in cell '{}': {}",
            args.id,
            args.cell,
            if resp.accepted {
                "accepted"
            } else {
                "not accepted"
            }
        );
    })
}

fn print_ledger_table(ledger: &LedgerResponse, empty_message: &str, empty_page_message: &str) {
    if ledger.entries.is_empty() {
        if let Some(next_id) = ledger.next_before_id {
            println!("{empty_page_message}");
            println!("Next before ID: {next_id}");
        } else {
            println!("{empty_message}");
        }
        return;
    }
    let mut table = new_table(&[
        "ID",
        "Kind",
        "Amount",
        "Balance After",
        "Description",
        "Created By",
        "Created At",
    ]);
    for entry in &ledger.entries {
        table.add_row(vec![
            entry.id.to_string(),
            entry.kind.clone(),
            format_signed_usd(entry.amount_usd),
            format!("${:.2}", entry.balance_after_usd),
            fmt_opt_str(entry.description.as_deref()).to_string(),
            entry.created_by.clone(),
            entry.created_at.format("%Y-%m-%d %H:%M UTC").to_string(),
        ]);
    }
    println!("{table}");
    if let Some(next_id) = ledger.next_before_id {
        println!("Next before ID: {next_id}");
    }
}

fn format_signed_usd(amount: f64) -> String {
    let abs = amount.abs();
    if abs == 0.0 {
        return "+$0.00".to_string();
    }
    let sign = if amount < 0.0 { "-" } else { "+" };
    if abs < 0.01 {
        let mut formatted = format!("{abs:.6}");
        while formatted.ends_with('0') {
            if let Some(dot) = formatted.find('.')
                && formatted.len() - dot - 1 <= 4
            {
                break;
            }
            formatted.pop();
        }
        format!("{sign}${formatted}")
    } else {
        format!("{sign}${abs:.2}")
    }
}

fn print_alert_view(view: &LowBalanceAlertView) {
    println!("Available:     {}", view.available);
    println!("Enabled:       {}", view.enabled);
    println!(
        "Threshold:     {}",
        view.threshold_usd
            .map(|t| format!("${t:.2}"))
            .unwrap_or_else(|| "-".to_string())
    );
    println!("State:         {}", fmt_opt_str(view.state.as_deref()));
    println!(
        "Last Alerted:  {}",
        fmt_opt_timestamp(view.last_alerted_at, "-")
    );
    println!(
        "Allowed Range: ${:.2} – ${:.2}",
        view.limits.min_threshold_usd, view.limits.max_threshold_usd
    );
}

fn validate_range(name: &str, value: i64, min: i64, max: i64) -> CliResult<()> {
    if (min..=max).contains(&value) {
        Ok(())
    } else {
        Err(CliError::usage(
            format!("invalid_{name}"),
            format!("--{name} must be between {min} and {max} (got {value})."),
            None,
        ))
    }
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

fn validate_path_segment(name: &str, value: &str) -> CliResult<()> {
    let trimmed = value.trim();
    if trimmed.is_empty()
        || trimmed == "."
        || trimmed == ".."
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains('?')
        || trimmed.contains('#')
        || trimmed
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(CliError::usage(
            format!("invalid_{name}"),
            format!("Invalid {name} '{value}': must be a single safe identifier."),
            None,
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_signed_usd_preserving_sub_cent_precision() {
        assert_eq!(format_signed_usd(0.0), "+$0.00");
        assert_eq!(format_signed_usd(-0.0), "+$0.00");
        assert_eq!(format_signed_usd(50.0), "+$50.00");
        assert_eq!(format_signed_usd(-12.34), "-$12.34");
        assert_eq!(format_signed_usd(-0.000757), "-$0.000757");
        assert_eq!(format_signed_usd(-0.002153), "-$0.002153");
        assert_eq!(format_signed_usd(-0.005), "-$0.0050");
        assert_eq!(format_signed_usd(0.0008), "+$0.0008");
        assert_eq!(format_signed_usd(-0.000001), "-$0.000001");
    }
}
