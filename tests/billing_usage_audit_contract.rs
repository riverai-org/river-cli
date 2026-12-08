//! End-to-end wiremock contract tests for `river billing`, `river usage`, and `river audit`.
//!
//! Spawns the real `river` binary via `CARGO_BIN_EXE_river` and verifies exact HTTP methods,
//! paths, query parameters, JSON shapes, credential-free signed URL downloads, Range resume,
//! truncation warnings, destructive confirmation guards, and write exclusions.

use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use assert_cmd::Command;
use chrono::Utc;
use serde_json::{Value, json};
use tempfile::TempDir;
use uuid::Uuid;
use wiremock::matchers::{body_json, header, method, path, query_param};
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

use river_cli::config::{CliConfig, ProfileConfig};
use river_cli::credentials::{CredentialsStore, StoredCredential};

const TEST_TOKEN: &str = "rvcli_billing_usage_audit_test_token_1234567890";
const TEST_TEAM_ID: &str = "00000000-0000-4000-8000-000000000001";

fn river_bin(config_dir: &Path) -> Command {
    let exe = std::path::absolute(env!("CARGO_BIN_EXE_river")).expect("CARGO_BIN_EXE_river");
    let mut cmd = Command::new(exe);
    cmd.env("RIVER_CONFIG_DIR", config_dir)
        .env("NO_COLOR", "1")
        .env_remove("RIVER_CLI_TOKEN")
        .env_remove("RIVER_CLI_TOKEN_ORIGIN")
        .env_remove("RIVER_API_KEY")
        .env_remove("RIVER_CONSOLE_URL")
        .env_remove("RIVER_TEAM")
        .env_remove("RIVER_PROFILE")
        .env_remove("RIVER_NO_INPUT");
    cmd
}

fn seed_profile(config_dir: &Path, origin: &str, team_id: Uuid) {
    let mut cfg = CliConfig::load(config_dir).unwrap();
    cfg.active_profile = "default".to_string();
    cfg.profiles.insert(
        "default".to_string(),
        ProfileConfig {
            console_url: origin.to_string(),
            team_id: Some(team_id),
        },
    );
    cfg.save(config_dir).unwrap();

    let mut store = CredentialsStore::load(config_dir).unwrap();
    store
        .upsert_profile(
            config_dir,
            "default",
            StoredCredential {
                token: TEST_TOKEN.to_string(),
                origin: origin.to_string(),
                session_id: Some(Uuid::new_v4()),
                token_prefix: Some("billing_".to_string()),
                email: Some("owner@example.com".to_string()),
                team_id: Some(team_id),
                team_name: Some("Example Team".to_string()),
                role: Some("owner".to_string()),
                scope: Some("full".to_string()),
                expires_at: Some(Utc::now() + chrono::Duration::hours(24)),
            },
        )
        .unwrap();
}

#[tokio::test]
async fn billing_ledger_activity_documents_autotopup_and_topup_wire_contract() {
    let tmp = TempDir::new().unwrap();
    let server = MockServer::start().await;
    let team_id = Uuid::parse_str(TEST_TEAM_ID).unwrap();
    seed_profile(tmp.path(), &server.uri(), team_id);

    // 1. GET /api/billing/ledger?limit=10&before_id=500&sign=positive + client-side --kind
    Mock::given(method("GET"))
        .and(path("/api/billing/ledger"))
        .and(query_param("limit", "10"))
        .and(query_param("before_id", "500"))
        .and(query_param("sign", "positive"))
        .and(header("authorization", format!("Bearer {TEST_TOKEN}")))
        .and(header("x-river-team", TEST_TEAM_ID))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "entries": [
                {
                    "id": 499,
                    "kind": "topup",
                    "amount_micro_usd": 50_000_000,
                    "amount_usd": 50.0,
                    "balance_after_micro_usd": 150_000_000,
                    "balance_after_usd": 150.0,
                    "reference_type": "stripe_checkout",
                    "reference_id": "cs_test_123",
                    "description": "Stripe top-up",
                    "created_by": "owner@example.com",
                    "created_at": "2026-12-04T12:00:00Z"
                },
                {
                    "id": 498,
                    "kind": "grant",
                    "amount_micro_usd": 25_000_000,
                    "amount_usd": 25.0,
                    "balance_after_micro_usd": 100_000_000,
                    "balance_after_usd": 100.0,
                    "reference_type": "admin_grant",
                    "reference_id": null,
                    "description": "Credit grant by River support",
                    "created_by": "River support",
                    "created_at": "2026-12-03T12:00:00Z"
                }
            ],
            "limit": 10,
            "next_before_id": 498
        })))
        .mount(&server)
        .await;

    let out = river_bin(tmp.path())
        .args([
            "billing",
            "ledger",
            "--limit",
            "10",
            "--before",
            "500",
            "--sign",
            "additions",
            "--kind",
            "topup",
            "--jsonl",
            "--fields",
            "id,kind,amount_usd",
        ])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let lines: Vec<Value> = String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 1);
    assert_eq!(
        lines[0],
        json!({"id": 499, "kind": "topup", "amount_usd": 50.0})
    );

    // Bogus --kind value fails fast with exit 2 and structured JSON error
    let out = river_bin(tmp.path())
        .args([
            "billing",
            "ledger",
            "--limit",
            "10",
            "--before",
            "500",
            "--sign",
            "additions",
            "--kind",
            "nonexistent_kind",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let err: Value = serde_json::from_slice(&out.stderr).unwrap();
    assert_eq!(err["error"]["code"], "invalid_arguments");

    // Human rendering for ledger (including empty filtered page preserving continuation cursor)
    let out = river_bin(tmp.path())
        .args([
            "billing",
            "ledger",
            "--limit",
            "10",
            "--before",
            "500",
            "--sign",
            "additions",
            "--kind",
            "refund",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let empty_human = String::from_utf8(out.stdout).unwrap();
    assert!(
        empty_human.contains("No matching entries on this page."),
        "empty filtered page with cursor must say 'No matching entries on this page.': {empty_human}"
    );
    assert!(
        empty_human.contains("Next before ID: 498"),
        "empty filtered page must still show continuation cursor: {empty_human}"
    );

    // Human rendering for ledger
    let out = river_bin(tmp.path())
        .args([
            "billing",
            "ledger",
            "--limit",
            "10",
            "--before",
            "500",
            "--sign",
            "additions",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.contains("Stripe top-up"));
    assert!(stdout.contains("Next before ID: 498"));

    // 2. GET /api/billing/activity?limit=20&cursor=cur_1&sign=negative
    Mock::given(method("GET"))
        .and(path("/api/billing/activity"))
        .and(query_param("limit", "20"))
        .and(query_param("cursor", "cur_1"))
        .and(query_param("sign", "negative"))
        .and(header("authorization", format!("Bearer {TEST_TOKEN}")))
        .and(header("x-river-team", TEST_TEAM_ID))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "rows": [
                {
                    "type": "group",
                    "id": "group:token_usage:2026-12-04",
                    "category": "token_usage",
                    "day": "2026-12-04",
                    "period_start": "2026-12-04T00:00:00Z",
                    "period_end": "2026-12-05T00:00:00Z",
                    "entry_count": 7,
                    "amount_micro_usd": -1_250_000,
                    "amount_usd": -1.25
                },
                {
                    "type": "entry",
                    "id": "entry:42",
                    "entry": {
                        "id": 42,
                        "kind": "adjustment",
                        "amount_micro_usd": -500_000,
                        "amount_usd": -0.5,
                        "balance_after_micro_usd": 99_500_000,
                        "balance_after_usd": 99.5,
                        "reference_type": null,
                        "reference_id": null,
                        "description": "Manual adjustment",
                        "created_by": "River support",
                        "created_at": "2026-12-04T08:00:00Z"
                    }
                }
            ],
            "limit": 20,
            "next_cursor": "cur_2"
        })))
        .mount(&server)
        .await;

    let out = river_bin(tmp.path())
        .args([
            "billing",
            "activity",
            "--limit",
            "20",
            "--before",
            "cur_1",
            "--filter",
            "subtractions",
            "--json",
            "--fields",
            "id,type",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let val: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(val["next_cursor"], "cur_2");
    assert_eq!(
        val["rows"][0],
        json!({"id": "group:token_usage:2026-12-04", "type": "group"})
    );
    assert_eq!(val["rows"][1], json!({"id": "entry:42", "type": "entry"}));

    let out = river_bin(tmp.path())
        .args([
            "billing",
            "activity",
            "--limit",
            "20",
            "--before",
            "cur_1",
            "--filter",
            "subtractions",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.contains("token_usage"));
    assert!(stdout.contains("7 entries"));
    assert!(stdout.contains("Next cursor: cur_2"));

    // 3. GET /api/billing/activity/groups/token_usage/2026-12-04/entries
    Mock::given(method("GET"))
        .and(path(
            "/api/billing/activity/groups/token_usage/2026-12-04/entries",
        ))
        .and(query_param("limit", "15"))
        .and(query_param("before_id", "900"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "entries": [
                {
                    "id": 899,
                    "kind": "usage",
                    "amount_micro_usd": -250_000,
                    "amount_usd": -0.25,
                    "balance_after_micro_usd": 149_750_000,
                    "balance_after_usd": 149.75,
                    "reference_type": "usage_bucket",
                    "reference_id": "2026-12-04T11:00:00Z",
                    "description": "Hourly token usage",
                    "created_by": "system",
                    "created_at": "2026-12-04T12:00:00Z"
                }
            ],
            "limit": 15,
            "next_before_id": null
        })))
        .mount(&server)
        .await;

    let out = river_bin(tmp.path())
        .args([
            "billing",
            "activity-entries",
            "token_usage",
            "2026-12-04",
            "--limit",
            "15",
            "--before",
            "900",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let val: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(val["entries"][0]["id"], 899);

    // Invalid date fails locally with exit code 2
    let out = river_bin(tmp.path())
        .args(["billing", "activity-entries", "token_usage", "not-a-date"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));

    // 4. GET /api/billing/activity/entries/1042/documents
    Mock::given(method("GET"))
        .and(path("/api/billing/activity/entries/1042/documents"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "receipt_url": "https://pay.stripe.com/receipts/rcpt_1042",
            "invoice_url": "https://invoice.stripe.com/i/inv_1042"
        })))
        .mount(&server)
        .await;

    let out = river_bin(tmp.path())
        .args(["billing", "activity-documents", "1042"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.contains("https://pay.stripe.com/receipts/rcpt_1042"));
    assert!(stdout.contains("https://invoice.stripe.com/i/inv_1042"));

    // 5. GET /api/billing/auto-topup (read-only!)
    Mock::given(method("GET"))
        .and(path("/api/billing/auto-topup"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "available": true,
            "enabled": true,
            "threshold_usd": 25.0,
            "target_usd": 100.0,
            "monthly_limit_usd": 500.0,
            "monthly_limit_available": true,
            "card": {
                "brand": "visa",
                "last4": "4242",
                "exp_month": 12,
                "exp_year": 2028,
                "configured_by": "owner@example.com"
            },
            "paused_reason": null,
            "resumes_with_new_card": false,
            "saved_card_topup": false,
            "limits": {
                "min_threshold_usd": 5.0,
                "min_target_usd": 20.0,
                "min_gap_usd": 10.0,
                "max_target_usd": 10000.0
            }
        })))
        .mount(&server)
        .await;

    let out = river_bin(tmp.path())
        .args(["billing", "auto-topup", "get"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.contains("visa •••• 4242"));
    assert!(stdout.contains("$500.00"));

    // Write exclusion: auto-topup write subcommands MUST NOT exist (exit code 2)
    for forbidden in ["set", "setup", "remove", "delete"] {
        let out = river_bin(tmp.path())
            .args(["billing", "auto-topup", forbidden])
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(2),
            "auto-topup {forbidden} must not exist"
        );
    }

    // 6. POST /api/billing/topup/intent (Stripe Checkout handoff, NEVER saved-card)
    Mock::given(method("POST"))
        .and(path("/api/billing/topup/intent"))
        .and(body_json(json!({ "amount_cents": 5025 })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "url": "https://checkout.stripe.com/c/pay/cs_test_999",
            "session_id": "cs_test_999"
        })))
        .mount(&server)
        .await;

    let out = river_bin(tmp.path())
        .args([
            "billing",
            "topup",
            "--amount-usd",
            "50.25",
            "--open",
            "--no-input",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.contains("https://checkout.stripe.com/c/pay/cs_test_999"));
    assert!(stdout.contains("cs_test_999"));

    // Zero topup rejected locally with exit code 2
    let out = river_bin(tmp.path())
        .args(["billing", "topup", "--amount-usd", "0"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
}

#[tokio::test]
async fn billing_full_weight_list_runs_and_destructive_stop_guard() {
    let tmp = TempDir::new().unwrap();
    let server = MockServer::start().await;
    let team_id = Uuid::parse_str(TEST_TEAM_ID).unwrap();
    seed_profile(tmp.path(), &server.uri(), team_id);

    Mock::given(method("GET"))
        .and(path("/api/billing/full-weight"))
        .and(query_param("before", "2026-12-04T00:00:00Z"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "prices": [
                {
                    "rate_id": 1,
                    "model": "deepseek-v3",
                    "product": "training",
                    "hardware_class": "GB200",
                    "micro_usd_per_gpu_hour": 4_000_000,
                    "effective_from": "2026-10-01T00:00:00Z"
                }
            ],
            "usage": [
                {
                    "source": "c1",
                    "allocation_id": Uuid::new_v4(),
                    "assignment_id": Uuid::new_v4(),
                    "training_run_id": "run_fw_1",
                    "base_model": "deepseek-v3",
                    "product": "training",
                    "role": "primary",
                    "hardware_class": "GB200",
                    "period_start": "2026-12-03T22:00:00Z",
                    "period_end": "2026-12-03T23:00:00Z",
                    "gpu_microseconds": 3_600_000_000_i64,
                    "cost_micro_usd": 4_000_000_i64,
                    "rate_id": 1,
                    "mode": "debit"
                },
                {
                    "source": "c1",
                    "allocation_id": Uuid::new_v4(),
                    "assignment_id": Uuid::new_v4(),
                    "training_run_id": "run_fw_2",
                    "base_model": "deepseek-v3",
                    "product": "training",
                    "role": "primary",
                    "hardware_class": "GB200",
                    "period_start": "2026-12-03T21:00:00Z",
                    "period_end": "2026-12-03T22:00:00Z",
                    "gpu_microseconds": 3_600_000_000_i64,
                    "cost_micro_usd": 4_000_000_i64,
                    "rate_id": 1,
                    "mode": "debit"
                }
            ],
            "live": [
                {
                    "source": "c1",
                    "assignment_id": Uuid::new_v4(),
                    "training_run_id": "run_live_1",
                    "base_model": "deepseek-v3",
                    "role": "primary",
                    "gpu_count": 8,
                    "hardware_class": "GB200",
                    "activated_at": "2026-12-04T10:00:00Z",
                    "lease_expires_at": "2026-12-04T11:00:00Z",
                    "draining": false,
                    "mode": "debit",
                    "micro_usd_per_gpu_hour": 4_000_000,
                    "accrued_unsettled_micro_usd": 1_500_000,
                    "gpu_microseconds": 1_350_000_000_i64
                }
            ],
            "unavailable_sources": ["c2"],
            "next_before": "2026-12-03T22:00:00Z",
            "settled_cost_micro_usd": 8_000_000_i64,
            "settled_gpu_microseconds": 7_200_000_000_i64
        })))
        .mount(&server)
        .await;

    let out = river_bin(tmp.path())
        .args([
            "billing",
            "full-weight",
            "list",
            "--before",
            "2026-12-04T00:00:00Z",
            "--limit",
            "1",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let val: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(val["usage"].as_array().unwrap().len(), 1);
    assert_eq!(val["usage"][0]["training_run_id"], "run_fw_1");
    // `--limit 1` discarded `run_fw_2` (22:00Z), so `next_before` MUST move to 23:00Z (not skip run_fw_2!).
    assert_eq!(val["next_before"], "2026-12-03T23:00:00Z");
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(stderr.contains("unavailable cells: c2"));

    // Verify timestamp ties at boundary are preserved without splitting & smaller final pages still emit next_before
    let tie_server = MockServer::start().await;
    seed_profile(tmp.path(), &tie_server.uri(), team_id);
    Mock::given(method("GET"))
        .and(path("/api/billing/full-weight"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "prices": [],
            "usage": [
                {
                    "source": "c1",
                    "allocation_id": Uuid::new_v4(),
                    "assignment_id": Uuid::new_v4(),
                    "training_run_id": "tie_1",
                    "base_model": "deepseek-v3",
                    "product": "training",
                    "role": "primary",
                    "hardware_class": "GB200",
                    "period_start": "2026-12-03T22:00:00Z",
                    "period_end": "2026-12-03T23:00:00Z",
                    "gpu_microseconds": 3_600_000_000_i64,
                    "cost_micro_usd": 4_000_000_i64,
                    "rate_id": 1,
                    "mode": "debit"
                },
                {
                    "source": "c2",
                    "allocation_id": Uuid::new_v4(),
                    "assignment_id": Uuid::new_v4(),
                    "training_run_id": "tie_2",
                    "base_model": "deepseek-v3",
                    "product": "training",
                    "role": "primary",
                    "hardware_class": "GB200",
                    "period_start": "2026-12-03T22:00:00Z",
                    "period_end": "2026-12-03T23:00:00Z",
                    "gpu_microseconds": 3_600_000_000_i64,
                    "cost_micro_usd": 4_000_000_i64,
                    "rate_id": 1,
                    "mode": "debit"
                },
                {
                    "source": "c1",
                    "allocation_id": Uuid::new_v4(),
                    "assignment_id": Uuid::new_v4(),
                    "training_run_id": "older_3",
                    "base_model": "deepseek-v3",
                    "product": "training",
                    "role": "primary",
                    "hardware_class": "GB200",
                    "period_start": "2026-12-03T21:00:00Z",
                    "period_end": "2026-12-03T22:00:00Z",
                    "gpu_microseconds": 3_600_000_000_i64,
                    "cost_micro_usd": 4_000_000_i64,
                    "rate_id": 1,
                    "mode": "debit"
                }
            ],
            "live": [],
            "unavailable_sources": [],
            "next_before": null,
            "settled_cost_micro_usd": 12_000_000_i64,
            "settled_gpu_microseconds": 10_800_000_000_i64
        })))
        .mount(&tie_server)
        .await;

    let out = river_bin(tmp.path())
        .args(["billing", "full-weight", "list", "--limit", "1", "--json"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let tie_val: Value = serde_json::from_slice(&out.stdout).unwrap();
    // Both rows tied at 23:00Z are kept; older_3 (22:00Z) is discarded and next_before is set!
    assert_eq!(tie_val["usage"].as_array().unwrap().len(), 2);
    assert_eq!(tie_val["next_before"], "2026-12-03T23:00:00Z");
    seed_profile(tmp.path(), &server.uri(), team_id);

    // full-weight runs with client-side --before and --limit
    Mock::given(method("GET"))
        .and(path("/api/billing/full-weight/runs"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "runs": [
                {
                    "source": "c1",
                    "training_run_id": "run_newer",
                    "base_model": "deepseek-v3",
                    "first_activity": "2026-12-04T01:00:00Z",
                    "last_activity": "2026-12-04T05:00:00Z",
                    "primary_gpu_microseconds": 3_600_000_000_i64,
                    "primary_cost_micro_usd": 4_000_000_i64,
                    "auxiliary_gpu_microseconds": 0,
                    "auxiliary_cost_micro_usd": 0,
                    "sampler_gpu_microseconds": 0,
                    "sampler_cost_micro_usd": 0,
                    "training_tokens": 100_000,
                    "training_token_cost_micro_usd": 200_000,
                    "sampling_input_tokens": 0,
                    "sampling_cached_input_tokens": 0,
                    "sampling_output_tokens": 0,
                    "sampling_token_cost_micro_usd": 0,
                    "total_cost_micro_usd": 4_200_000_i64
                },
                {
                    "source": "c1",
                    "training_run_id": "run_older",
                    "base_model": "deepseek-v3",
                    "first_activity": "2026-12-02T01:00:00Z",
                    "last_activity": "2026-12-03T05:00:00Z",
                    "primary_gpu_microseconds": 7_200_000_000_i64,
                    "primary_cost_micro_usd": 8_000_000_i64,
                    "auxiliary_gpu_microseconds": 0,
                    "auxiliary_cost_micro_usd": 0,
                    "sampler_gpu_microseconds": 0,
                    "sampler_cost_micro_usd": 0,
                    "training_tokens": 0,
                    "training_token_cost_micro_usd": 0,
                    "sampling_input_tokens": 0,
                    "sampling_cached_input_tokens": 0,
                    "sampling_output_tokens": 0,
                    "sampling_token_cost_micro_usd": 0,
                    "total_cost_micro_usd": 8_000_000_i64
                }
            ],
            "truncated": true
        })))
        .mount(&server)
        .await;

    let out = river_bin(tmp.path())
        .args([
            "billing",
            "full-weight",
            "runs",
            "--before",
            "2026-12-04T00:00:00Z",
            "--limit",
            "1",
            "--jsonl",
            "--fields",
            "source,training_run_id,total_cost_micro_usd",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let lines: Vec<Value> = String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(
        lines,
        vec![json!({
            "source": "c1",
            "training_run_id": "run_older",
            "total_cost_micro_usd": 8_000_000_i64
        })]
    );
    assert!(String::from_utf8(out.stderr).unwrap().contains("truncated"));

    // full-weight stop: destructive guard refuses without --yes under --no-input (0 POSTs)
    Mock::given(method("POST"))
        .and(path("/api/billing/full-weight/c1/run_live_1/stop"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "accepted": true })))
        .expect(1)
        .mount(&server)
        .await;

    let out = river_bin(tmp.path())
        .args([
            "billing",
            "full-weight",
            "stop",
            "c1",
            "run_live_1",
            "--no-input",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let err: Value = serde_json::from_slice(&out.stderr).unwrap();
    assert_eq!(err["error"]["code"], "confirmation_required");

    // Path traversal segment rejected locally with exit code 2
    let out = river_bin(tmp.path())
        .args([
            "billing",
            "full-weight",
            "stop",
            "../evil",
            "run_live_1",
            "--yes",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));

    // With --yes: calls POST /api/billing/full-weight/c1/run_live_1/stop
    let out = river_bin(tmp.path())
        .args([
            "billing",
            "full-weight",
            "stop",
            "c1",
            "run_live_1",
            "--yes",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let val: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(val["accepted"], true);
}

#[tokio::test]
async fn usage_analytics_and_live_metrics_wire_contract() {
    let tmp = TempDir::new().unwrap();
    let server = MockServer::start().await;
    let team_id = Uuid::parse_str(TEST_TEAM_ID).unwrap();
    seed_profile(tmp.path(), &server.uri(), team_id);

    // 1. GET /api/usage/summary?days=7
    Mock::given(method("GET"))
        .and(path("/api/usage/summary"))
        .and(query_param("days", "7"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "by_model": [
                {
                    "model_name": "deepseek-v3",
                    "event_type": "inference",
                    "prompt_tokens": 1000,
                    "completion_tokens": 500,
                    "training_tokens": 0,
                    "cached_tokens": 200,
                    "total_tokens": 1500,
                    "request_count": 5,
                    "cost_usd": 0.015
                }
            ],
            "total_prompt_tokens": 1000,
            "total_completion_tokens": 500,
            "total_training_tokens": 0,
            "total_cached_tokens": 200,
            "total_tokens": 1500,
            "total_requests": 5,
            "inference_requests": 5,
            "training_requests": 0,
            "total_cost_usd": 0.015,
            "dedicated_gpu_hours": 0.0,
            "dedicated_cost_usd": 0.0,
            "full_weight_gpu_hours": 1.5,
            "full_weight_cost_usd": 6.0,
            "storage_bytes": 2_500_000_000_i64,
            "storage_cost_usd_monthly": 0.25,
            "storage_price_usd_per_gb_month": 0.10
        })))
        .mount(&server)
        .await;

    let out = river_bin(tmp.path())
        .args([
            "usage",
            "summary",
            "--days",
            "7",
            "--fields",
            "total_tokens,total_cost_usd",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let val: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(val, json!({"total_tokens": 1500, "total_cost_usd": 0.015}));

    // 2. GET /api/usage/aggregate?start=...&end=...&group=key&bucket=week&tz=America/Los_Angeles&limit=5
    Mock::given(method("GET"))
        .and(path("/api/usage/aggregate"))
        .and(query_param("start", "2026-11-01T00:00:00Z"))
        .and(query_param("end", "2026-12-01T00:00:00Z"))
        .and(query_param("group", "key"))
        .and(query_param("bucket", "week"))
        .and(query_param("tz", "America/Los_Angeles"))
        .and(query_param("limit", "5"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "group": "key",
            "bucket": "week",
            "timezone": "America/Los_Angeles",
            "start": "2026-11-01T00:00:00Z",
            "end": "2026-12-01T00:00:00Z",
            "series": [
                {
                    "key": "hash_1",
                    "label": "ci-runner",
                    "is_other": false,
                    "total_tokens": 5000,
                    "total_cost_usd": 0.05
                }
            ],
            "buckets": [
                {
                    "bucket_start": "2026-11-01T00:00:00Z",
                    "bucket_end": "2026-11-08T00:00:00Z",
                    "is_partial": true,
                    "total_tokens": 5000,
                    "total_cost_usd": 0.05,
                    "values": [
                        {
                            "prompt_tokens": 4000,
                            "cached_tokens": 500,
                            "completion_tokens": 1000,
                            "training_tokens": 0,
                            "total_tokens": 5000,
                            "request_count": 12,
                            "cost_usd": 0.05
                        }
                    ]
                }
            ]
        })))
        .mount(&server)
        .await;

    let out = river_bin(tmp.path())
        .args([
            "usage",
            "aggregate",
            "--from",
            "2026-11-01T00:00:00Z",
            "--to",
            "2026-12-01T00:00:00Z",
            "--group",
            "key",
            "--bucket",
            "week",
            "--tz",
            "America/Los_Angeles",
            "--limit",
            "5",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let val: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(val["group"], "key");
    assert_eq!(val["series"][0]["label"], "ci-runner");

    // Aggregate --jsonl preserves series identities on every bucket value
    let out = river_bin(tmp.path())
        .args([
            "usage",
            "aggregate",
            "--from",
            "2026-11-01T00:00:00Z",
            "--to",
            "2026-12-01T00:00:00Z",
            "--group",
            "key",
            "--bucket",
            "week",
            "--tz",
            "America/Los_Angeles",
            "--limit",
            "5",
            "--jsonl",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let agg_line: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(agg_line["group"], "key");
    assert_eq!(agg_line["values"][0]["series_key"], "hash_1");
    assert_eq!(agg_line["values"][0]["series_label"], "ci-runner");
    assert_eq!(agg_line["values"][0]["is_other"], false);

    // 3. GET /api/usage/by-model?days=14 (--jsonl + --fields on top-level JSON array)
    Mock::given(method("GET"))
        .and(path("/api/usage/by-model"))
        .and(query_param("days", "14"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([
            {
                "model_name": "deepseek-v3",
                "event_type": "inference",
                "prompt_tokens": 800,
                "completion_tokens": 200,
                "training_tokens": 0,
                "cached_tokens": 100,
                "total_tokens": 1000,
                "request_count": 4,
                "cost_usd": 0.01
            },
            {
                "model_name": "qwen3-32b",
                "event_type": "training",
                "prompt_tokens": 0,
                "completion_tokens": 0,
                "training_tokens": 2000,
                "cached_tokens": 0,
                "total_tokens": 2000,
                "request_count": 2,
                "cost_usd": 0.02
            }
        ])))
        .mount(&server)
        .await;

    let out = river_bin(tmp.path())
        .args([
            "usage",
            "by-model",
            "--days",
            "14",
            "--jsonl",
            "--fields",
            "model_name,total_tokens",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let lines: Vec<Value> = String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(
        lines,
        vec![
            json!({"model_name": "deepseek-v3", "total_tokens": 1000}),
            json!({"model_name": "qwen3-32b", "total_tokens": 2000}),
        ]
    );

    // 4. GET /api/usage/by-key?days=14
    Mock::given(method("GET"))
        .and(path("/api/usage/by-key"))
        .and(query_param("days", "14"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([
            {
                "api_key_hash": "abcdef0123456789",
                "owner_email": "owner@example.com",
                "key_name": "ci-runner",
                "prompt_tokens": 500,
                "completion_tokens": 250,
                "training_tokens": 0,
                "cached_tokens": 50,
                "total_tokens": 750,
                "request_count": 3
            }
        ])))
        .mount(&server)
        .await;

    let out = river_bin(tmp.path())
        .args(["usage", "by-key", "--days", "14"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    assert!(String::from_utf8(out.stdout).unwrap().contains("ci-runner"));

    // 5. GET /api/usage/timeseries?days=7&tz=UTC
    Mock::given(method("GET"))
        .and(path("/api/usage/timeseries"))
        .and(query_param("days", "7"))
        .and(query_param("tz", "UTC"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([
            {
                "date": "2026-12-04",
                "prompt_tokens": 500,
                "completion_tokens": 250,
                "training_tokens": 0,
                "cached_tokens": 50,
                "total_tokens": 750
            }
        ])))
        .mount(&server)
        .await;

    let out = river_bin(tmp.path())
        .args([
            "usage",
            "timeseries",
            "--days",
            "7",
            "--tz",
            "UTC",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let val: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(val[0]["date"], "2026-12-04");

    // 6. GET /api/usage/live?lookback_seconds=3600&step_seconds=60
    Mock::given(method("GET"))
        .and(path("/api/usage/live"))
        .and(query_param("lookback_seconds", "3600"))
        .and(query_param("step_seconds", "60"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "query_now": "2026-12-04T12:00:00Z",
            "start": "2026-12-04T11:00:00Z",
            "displayed_through": "2026-12-04T11:59:00Z",
            "step_seconds": 60,
            "lag_margin_seconds": 30,
            "retention_days": 32,
            "series": [
                {
                    "model": "deepseek-v3",
                    "buckets": [
                        {
                            "bucket_start": "2026-12-04T11:58:00Z",
                            "input_tokens": 1200,
                            "cached_input_tokens": 400,
                            "output_tokens": 300
                        }
                    ]
                }
            ],
            "truncated": false
        })))
        .mount(&server)
        .await;

    let out = river_bin(tmp.path())
        .args(["usage", "live", "--lookback", "1h", "--step", "1m"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.contains("deepseek-v3"));
    assert!(stdout.contains("1200"));

    // 7. GET /api/usage/errors?start=...&end=...&step_seconds=300
    Mock::given(method("GET"))
        .and(path("/api/usage/errors"))
        .and(query_param("start", "2026-12-04T00:00:00Z"))
        .and(query_param("end", "2026-12-04T06:00:00Z"))
        .and(query_param("step_seconds", "300"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "query_now": "2026-12-04T12:00:00Z",
            "start": "2026-12-04T00:00:00Z",
            "displayed_through": "2026-12-04T06:00:00Z",
            "step_seconds": 300,
            "lag_margin_seconds": 30,
            "retention_days": 32,
            "all_models": [
                {
                    "bucket_start": "2026-12-04T05:55:00Z",
                    "success": 95,
                    "rate_limited": 3,
                    "client_error": 1,
                    "server_error": 1,
                    "timeout": 0,
                    "cancelled": 0,
                    "unknown": 0
                }
            ],
            "series": [
                {
                    "model": null,
                    "buckets": [
                        {
                            "bucket_start": "2026-12-04T05:55:00Z",
                            "success": 0,
                            "rate_limited": 3,
                            "client_error": 1,
                            "server_error": 0,
                            "timeout": 0,
                            "cancelled": 0,
                            "unknown": 0
                        }
                    ]
                }
            ],
            "truncated": false
        })))
        .mount(&server)
        .await;

    let out = river_bin(tmp.path())
        .args([
            "usage",
            "errors",
            "--start",
            "2026-12-04T00:00:00Z",
            "--end",
            "2026-12-04T06:00:00Z",
            "--step",
            "5m",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    assert!(
        String::from_utf8(out.stdout)
            .unwrap()
            .contains("<unresolved>")
    );

    // 8. GET /api/usage/latency?lookback_seconds=21600&step_seconds=60 (auto-picked step!)
    // Includes canonical histogram bounds and boundary percentiles (<= min and >= max).
    Mock::given(method("GET"))
        .and(path("/api/usage/latency"))
        .and(query_param("lookback_seconds", "21600"))
        .and(query_param("step_seconds", "60"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "query_now": "2026-12-04T12:00:00Z",
            "start": "2026-12-04T06:00:00Z",
            "displayed_through": "2026-12-04T11:59:00Z",
            "step_seconds": 60,
            "lag_margin_seconds": 30,
            "retention_days": 32,
            "bounds": {
                "ttft": { "min": 20.0, "max": 60000.0 },
                "decode": { "min": 1.0, "max": 2478.564 },
                "e2e_streaming": { "min": 20.0, "max": 300000.0 },
                "e2e_non_streaming": { "min": 20.0, "max": 300000.0 }
            },
            "all_models": {
                "window": {
                    "ttft": { "count": 50, "p50": 120.5, "p90": 210.0, "p99": 60000.0 },
                    "decode": { "count": 50, "p50": 85.0, "p90": 72.5, "p99": 1.0 }
                },
                "buckets": {
                    "ttft": [],
                    "decode": [],
                    "e2e_streaming": [],
                    "e2e_non_streaming": []
                }
            },
            "series": [
                {
                    "model": "deepseek-v3",
                    "window": {
                        "ttft": { "count": 50, "p50": 20.0, "p90": 210.0, "p99": 60000.0 },
                        "decode": { "count": 50, "p50": 2478.564, "p90": 72.5, "p99": 1.0 }
                    },
                    "buckets": {
                        "ttft": [],
                        "decode": [],
                        "e2e_streaming": [],
                        "e2e_non_streaming": []
                    }
                }
            ],
            "truncated": false
        })))
        .mount(&server)
        .await;

    let out = river_bin(tmp.path())
        .args(["usage", "latency", "--lookback", "6h"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.contains("ttft"));
    assert!(stdout.contains("120.50"));
    assert!(
        stdout.contains("≤1.00"),
        "lower bound decode p99 must render with ≤ prefix: {stdout}"
    );
    assert!(
        stdout.contains("≥60000.00"),
        "upper bound ttft p99 must render with ≥ prefix: {stdout}"
    );
    assert!(
        stdout.contains("≤20.00"),
        "lower bound ttft p50 must render with ≤ prefix: {stdout}"
    );
    assert!(
        stdout.contains("≥2478.56"),
        "upper bound decode p50 must render with ≥ prefix: {stdout}"
    );

    // JSONL latency output retains top-level `bounds` on each emitted series record
    let out = river_bin(tmp.path())
        .args(["usage", "latency", "--lookback", "6h", "--jsonl"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let lat_line: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(lat_line["model"], "deepseek-v3");
    assert_eq!(lat_line["bounds"]["decode"]["min"], 1.0);
    assert_eq!(lat_line["bounds"]["ttft"]["max"], 60000.0);

    // Verify truncated: true emits stderr warnings under --jsonl for live, errors, and latency
    let trunc_server = MockServer::start().await;
    seed_profile(tmp.path(), &trunc_server.uri(), team_id);
    for (endpoint, subcmd) in [
        ("/api/usage/live", "live"),
        ("/api/usage/errors", "errors"),
        ("/api/usage/latency", "latency"),
    ] {
        let body = if subcmd == "latency" {
            json!({
                "query_now": "2026-12-04T12:00:00Z",
                "start": "2026-12-04T11:00:00Z",
                "displayed_through": "2026-12-04T11:59:00Z",
                "step_seconds": 60,
                "lag_margin_seconds": 60,
                "retention_days": 32,
                "all_models": {
                    "window": {},
                    "buckets": { "ttft": [], "decode": [], "e2e_streaming": [], "e2e_non_streaming": [] }
                },
                "series": [],
                "truncated": true
            })
        } else if subcmd == "errors" {
            json!({
                "query_now": "2026-12-04T12:00:00Z",
                "start": "2026-12-04T11:00:00Z",
                "displayed_through": "2026-12-04T11:59:00Z",
                "step_seconds": 60,
                "lag_margin_seconds": 60,
                "retention_days": 32,
                "all_models": [],
                "series": [],
                "truncated": true
            })
        } else {
            json!({
                "query_now": "2026-12-04T12:00:00Z",
                "start": "2026-12-04T11:00:00Z",
                "displayed_through": "2026-12-04T11:59:00Z",
                "step_seconds": 60,
                "lag_margin_seconds": 60,
                "retention_days": 32,
                "series": [],
                "truncated": true
            })
        };
        Mock::given(method("GET"))
            .and(path(endpoint))
            .respond_with(ResponseTemplate::new(200).set_body_json(body))
            .mount(&trunc_server)
            .await;

        let out = river_bin(tmp.path())
            .args(["usage", subcmd, "--lookback", "1h", "--jsonl"])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(0));
        let stderr = String::from_utf8(out.stderr).unwrap();
        assert!(
            stderr.contains("truncated"),
            "expected truncation stderr warning in --jsonl mode for usage {subcmd}, got: {stderr:?}"
        );
    }
    seed_profile(tmp.path(), &server.uri(), team_id);

    // Local validation checks (exit code 2)
    let out = river_bin(tmp.path())
        .args(["usage", "summary", "--days", "0"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));

    let out = river_bin(tmp.path())
        .args(["usage", "live", "--lookback", "1h", "--step", "7s"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
}

#[tokio::test]
async fn usage_exports_lifecycle_signed_download_zero_auth_and_range_resume() {
    let tmp = TempDir::new().unwrap();
    let console = MockServer::start().await;
    // Separate origin simulates GCS signed URL host!
    let storage = MockServer::start().await;
    let team_id = Uuid::parse_str(TEST_TEAM_ID).unwrap();
    seed_profile(tmp.path(), &console.uri(), team_id);

    let export_id = Uuid::new_v4();
    let signed_path = format!("/bucket/usage-{export_id}.csv.gz");
    let signed_url = format!(
        "{}{signed_path}?X-Goog-Signature=super-secret-sig-value",
        storage.uri()
    );

    // 1. exports list
    Mock::given(method("GET"))
        .and(path("/api/usage/requests/exports"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "exports": [
                {
                    "id": export_id,
                    "status": "ready",
                    "start": "2026-12-01T00:00:00Z",
                    "end": "2026-12-02T00:00:00Z",
                    "not_before": "2026-12-02T00:10:00Z",
                    "created_at": "2026-12-02T00:11:00Z",
                    "estimated_requests": 100,
                    "requests_written": 100,
                    "collected_at": "2026-12-02T00:12:00Z",
                    "finished_at": "2026-12-02T00:12:05Z",
                    "expires_at": "2026-12-07T00:12:05Z",
                    "error": null,
                    "file": {
                        "url": null,
                        "url_expires_at": null,
                        "requests": 100,
                        "bytes": 11
                    }
                }
            ]
        })))
        .mount(&console)
        .await;

    let out = river_bin(tmp.path())
        .args([
            "usage",
            "exports",
            "list",
            "--jsonl",
            "--fields",
            "id,status",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let val: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(val, json!({"id": export_id, "status": "ready"}));

    // 2. exports create --wait --poll-interval 10ms --out <file>
    //    POST -> 202 pending, GET #1 -> running, GET #2 -> ready with signed_url -> GET storage (NO auth/team!)
    Mock::given(method("POST"))
        .and(path("/api/usage/requests/exports"))
        .and(body_json(json!({
            "start": "2026-12-01T00:00:00Z",
            "end": "2026-12-02T00:00:00Z"
        })))
        .respond_with(ResponseTemplate::new(202).set_body_json(json!({
            "id": export_id,
            "status": "pending",
            "start": "2026-12-01T00:00:00Z",
            "end": "2026-12-02T00:00:00Z",
            "not_before": "2026-12-02T00:10:00Z",
            "created_at": "2026-12-02T00:11:00Z",
            "estimated_requests": 100,
            "requests_written": 0,
            "collected_at": null,
            "finished_at": null,
            "expires_at": null,
            "error": null,
            "file": null
        })))
        .mount(&console)
        .await;

    struct PollingExportResponder {
        calls: Arc<AtomicUsize>,
        export_id: Uuid,
        signed_url: String,
    }
    impl Respond for PollingExportResponder {
        fn respond(&self, _req: &Request) -> ResponseTemplate {
            let n = self.calls.fetch_add(1, Ordering::SeqCst);
            if n == 0 {
                ResponseTemplate::new(200).set_body_json(json!({
                    "id": self.export_id,
                    "status": "running",
                    "start": "2026-12-01T00:00:00Z",
                    "end": "2026-12-02T00:00:00Z",
                    "not_before": "2026-12-02T00:10:00Z",
                    "created_at": "2026-12-02T00:11:00Z",
                    "estimated_requests": 100,
                    "requests_written": 50,
                    "collected_at": null,
                    "finished_at": null,
                    "expires_at": null,
                    "error": null,
                    "file": null
                }))
            } else {
                ResponseTemplate::new(200).set_body_json(json!({
                    "id": self.export_id,
                    "status": "ready",
                    "start": "2026-12-01T00:00:00Z",
                    "end": "2026-12-02T00:00:00Z",
                    "not_before": "2026-12-02T00:10:00Z",
                    "created_at": "2026-12-02T00:11:00Z",
                    "estimated_requests": 100,
                    "requests_written": 100,
                    "collected_at": "2026-12-02T00:12:00Z",
                    "finished_at": "2026-12-02T00:12:05Z",
                    "expires_at": "2026-12-07T00:12:05Z",
                    "error": null,
                    "file": {
                        "url": self.signed_url,
                        "url_expires_at": "2026-12-02T12:12:05Z",
                        "requests": 100,
                        "bytes": 11
                    }
                }))
            }
        }
    }

    let poll_calls = Arc::new(AtomicUsize::new(0));
    Mock::given(method("GET"))
        .and(path(format!("/api/usage/requests/exports/{export_id}")))
        .respond_with(PollingExportResponder {
            calls: poll_calls.clone(),
            export_id,
            signed_url: signed_url.clone(),
        })
        .mount(&console)
        .await;

    // Storage responder handles full GET, Range: bytes=5- (206), and Range: bytes=11- (416).
    struct StorageResponder;
    impl Respond for StorageResponder {
        fn respond(&self, req: &Request) -> ResponseTemplate {
            // CRITICAL SECURITY INVARIANT: Signed external downloads must NEVER carry River auth!
            assert!(
                !req.headers.contains_key("authorization"),
                "signed URL request MUST NOT send Authorization header"
            );
            assert!(
                !req.headers.contains_key("x-river-team"),
                "signed URL request MUST NOT send X-River-Team header"
            );
            let full = b"hello world";
            if let Some(range) = req.headers.get("range").and_then(|v| v.to_str().ok()) {
                if range == "bytes=5-" {
                    return ResponseTemplate::new(206)
                        .insert_header("content-range", "bytes 5-10/11")
                        .set_body_bytes(&full[5..]);
                }
                if range == "bytes=11-" {
                    return ResponseTemplate::new(416).insert_header("content-range", "bytes */11");
                }
            }
            ResponseTemplate::new(200).set_body_bytes(full.as_slice())
        }
    }

    Mock::given(method("GET"))
        .and(path(&signed_path))
        .respond_with(StorageResponder)
        .mount(&storage)
        .await;

    let created_out = tmp.path().join("created.csv.gz");
    let out = river_bin(tmp.path())
        .args([
            "usage",
            "exports",
            "create",
            "--start",
            "2026-12-01T00:00:00Z",
            "--end",
            "2026-12-02T00:00:00Z",
            "--wait",
            "--poll-interval",
            "10ms",
            "--out",
            created_out.to_str().unwrap(),
            "--verbose",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(fs::read(&created_out).unwrap(), b"hello world");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&created_out).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "usage export file must be mode 0600");
    }
    assert!(poll_calls.load(Ordering::SeqCst) >= 2);
    let val: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(val["status"], "ready");
    assert_eq!(val["download"]["total_bytes"], 11);
    assert!(
        val["file"].get("url").is_none(),
        "signed URL must not be emitted when --out downloads the file: {val}"
    );
    // Verbose stderr MUST redact signed query string!
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(
        !stderr.contains("super-secret-sig-value"),
        "signed query must be redacted"
    );
    assert!(stderr.contains("[REDACTED]"));

    // 3. exports download --resume from 5-byte partial file (206 Partial Content)
    let resumed_out = tmp.path().join("resumed.csv.gz");
    fs::write(&resumed_out, b"hello").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&resumed_out, fs::Permissions::from_mode(0o644)).unwrap();
    }

    let out = river_bin(tmp.path())
        .args([
            "usage",
            "exports",
            "download",
            &export_id.to_string(),
            "--out",
            resumed_out.to_str().unwrap(),
            "--resume",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(fs::read(&resumed_out).unwrap(), b"hello world");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&resumed_out).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "resumed usage export file must be mode 0600");
    }
    let val: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(val["resumed_from"], 5);
    assert_eq!(val["bytes_written"], 6);
    assert_eq!(val["total_bytes"], 11);
    assert_eq!(val["already_complete"], false);

    // 4. exports download --resume when file is already complete (416 Range Not Satisfiable)
    // Also verify a pre-existing 0644 completed file is tightened to 0600.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&resumed_out, fs::Permissions::from_mode(0o644)).unwrap();
    }
    let out = river_bin(tmp.path())
        .args([
            "usage",
            "exports",
            "download",
            &export_id.to_string(),
            "--out",
            resumed_out.to_str().unwrap(),
            "--resume",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(fs::read(&resumed_out).unwrap(), b"hello world");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&resumed_out).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            mode, 0o600,
            "already-complete 416 resumed usage export file must be tightened to mode 0600"
        );
    }
    let val: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(val["already_complete"], true);
    assert_eq!(val["bytes_written"], 0);
    assert_eq!(val["total_bytes"], 11);

    // Verify every single request received by storage server had ZERO auth/team headers!
    let storage_reqs = storage.received_requests().await.unwrap();
    assert_eq!(storage_reqs.len(), 3);
    for req in &storage_reqs {
        assert!(!req.headers.contains_key("authorization"));
        assert!(!req.headers.contains_key("x-river-team"));
    }

    // 5. Refuse insecure non-loopback http:// signed URL!
    let bad_export_id = Uuid::new_v4();
    Mock::given(method("GET"))
        .and(path(format!("/api/usage/requests/exports/{bad_export_id}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": bad_export_id,
            "status": "ready",
            "start": "2026-12-01T00:00:00Z",
            "end": "2026-12-02T00:00:00Z",
            "not_before": "2026-12-02T00:10:00Z",
            "created_at": "2026-12-02T00:11:00Z",
            "estimated_requests": 1,
            "requests_written": 1,
            "collected_at": "2026-12-02T00:12:00Z",
            "finished_at": "2026-12-02T00:12:05Z",
            "expires_at": "2026-12-07T00:12:05Z",
            "error": null,
            "file": {
                "url": "http://storage.googleapis.com/insecure-bucket/export.csv.gz",
                "url_expires_at": "2026-12-02T12:12:05Z",
                "requests": 1,
                "bytes": 11
            }
        })))
        .mount(&console)
        .await;

    let bad_out = tmp.path().join("should-not-exist.csv.gz");
    let out = river_bin(tmp.path())
        .args([
            "usage",
            "exports",
            "download",
            &bad_export_id.to_string(),
            "--out",
            bad_out.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(!bad_out.exists());
    let err: Value = serde_json::from_slice(&out.stderr).unwrap();
    assert_eq!(err["error"]["code"], "insecure_download_url");

    // 6. Pending export download returns exit code 6 (Unavailable / pending)
    let pending_id = Uuid::new_v4();
    Mock::given(method("GET"))
        .and(path(format!("/api/usage/requests/exports/{pending_id}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": pending_id,
            "status": "pending",
            "start": "2026-12-01T00:00:00Z",
            "end": "2026-12-02T00:00:00Z",
            "not_before": "2026-12-02T00:10:00Z",
            "created_at": "2026-12-02T00:11:00Z",
            "estimated_requests": 100,
            "requests_written": 0,
            "collected_at": null,
            "finished_at": null,
            "expires_at": null,
            "error": null,
            "file": null
        })))
        .mount(&console)
        .await;

    let out = river_bin(tmp.path())
        .args([
            "usage",
            "exports",
            "download",
            &pending_id.to_string(),
            "--out",
            bad_out.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(6));
    let err: Value = serde_json::from_slice(&out.stderr).unwrap();
    assert_eq!(err["error"]["code"], "export_not_ready");

    // 7. exports delete destructive guard + 204 No Content
    Mock::given(method("DELETE"))
        .and(path(format!("/api/usage/requests/exports/{export_id}")))
        .respond_with(ResponseTemplate::new(204))
        .expect(1)
        .mount(&console)
        .await;

    let out = river_bin(tmp.path())
        .args([
            "usage",
            "exports",
            "delete",
            &export_id.to_string(),
            "--no-input",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));

    let out = river_bin(tmp.path())
        .args([
            "usage",
            "exports",
            "delete",
            &export_id.to_string(),
            "--yes",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let val: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(val["deleted"], true);

    // 8. exports get human & json output
    let out = river_bin(tmp.path())
        .args(["usage", "exports", "get", &export_id.to_string()])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.contains(&export_id.to_string()));
    assert!(stdout.contains("Download URL:"));

    // 9. Refuse relative file.url (must never attach credentials or resolve against Console!)
    let rel_export_id = Uuid::new_v4();
    Mock::given(method("GET"))
        .and(path(format!("/api/usage/requests/exports/{rel_export_id}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": rel_export_id,
            "status": "ready",
            "start": "2026-12-01T00:00:00Z",
            "end": "2026-12-02T00:00:00Z",
            "not_before": "2026-12-02T00:10:00Z",
            "created_at": "2026-12-02T00:11:00Z",
            "estimated_requests": 1,
            "requests_written": 1,
            "collected_at": "2026-12-02T00:12:00Z",
            "finished_at": "2026-12-02T00:12:05Z",
            "expires_at": "2026-12-07T00:12:05Z",
            "error": null,
            "file": {
                "url": "/api/usage/requests/exports/local-dev-file",
                "url_expires_at": "2026-12-02T12:12:05Z",
                "requests": 1,
                "bytes": 11
            }
        })))
        .mount(&console)
        .await;

    let out = river_bin(tmp.path())
        .args([
            "usage",
            "exports",
            "download",
            &rel_export_id.to_string(),
            "--out",
            bad_out.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let err: Value = serde_json::from_slice(&out.stderr).unwrap();
    assert_eq!(err["error"]["code"], "invalid_download_url");

    // 10. --resume when server ignores Range and replies 200 OK cleanly overwrites without duplication
    let fallback_storage = MockServer::start().await;
    let fallback_id = Uuid::new_v4();
    let fallback_url = format!("{}/bucket/full.csv.gz?sig=abc", fallback_storage.uri());
    Mock::given(method("GET"))
        .and(path(format!("/api/usage/requests/exports/{fallback_id}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": fallback_id,
            "status": "ready",
            "start": "2026-12-01T00:00:00Z",
            "end": "2026-12-02T00:00:00Z",
            "not_before": "2026-12-02T00:10:00Z",
            "created_at": "2026-12-02T00:11:00Z",
            "estimated_requests": 1,
            "requests_written": 1,
            "collected_at": "2026-12-02T00:12:00Z",
            "finished_at": "2026-12-02T00:12:05Z",
            "expires_at": "2026-12-07T00:12:05Z",
            "error": null,
            "file": {
                "url": fallback_url,
                "url_expires_at": "2026-12-02T12:12:05Z",
                "requests": 1,
                "bytes": 11
            }
        })))
        .mount(&console)
        .await;
    Mock::given(method("GET"))
        .and(path("/bucket/full.csv.gz"))
        .and(header("range", "bytes=5-"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(b"hello world".as_slice()))
        .mount(&fallback_storage)
        .await;

    let fallback_out = tmp.path().join("fallback.csv.gz");
    fs::write(&fallback_out, b"hello").unwrap();
    let out = river_bin(tmp.path())
        .args([
            "usage",
            "exports",
            "download",
            &fallback_id.to_string(),
            "--out",
            fallback_out.to_str().unwrap(),
            "--resume",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(fs::read(&fallback_out).unwrap(), b"hello world");
    let val: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(val["resumed_from"], 0);
    assert_eq!(val["total_bytes"], 11);

    // 10b. Cross-origin redirect on signed download MUST NOT leak Referer (with signed query) or auth headers
    let redir_origin_1 = MockServer::start().await;
    let redir_origin_2 = MockServer::start().await;
    let redir_export_id = Uuid::new_v4();
    let redir_secret_sig = "signed_redir_secret_xyz123";
    let redir_start_url = format!(
        "{}/step1/export.csv.gz?X-Goog-Signature={redir_secret_sig}",
        redir_origin_1.uri()
    );
    let redir_dest_url = format!("{}/final/export.csv.gz", redir_origin_2.uri());

    Mock::given(method("GET"))
        .and(path(format!(
            "/api/usage/requests/exports/{redir_export_id}"
        )))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": redir_export_id,
            "status": "ready",
            "start": "2026-12-01T00:00:00Z",
            "end": "2026-12-02T00:00:00Z",
            "not_before": "2026-12-02T00:10:00Z",
            "created_at": "2026-12-02T00:11:00Z",
            "estimated_requests": 1,
            "requests_written": 1,
            "collected_at": "2026-12-02T00:12:00Z",
            "finished_at": "2026-12-02T00:12:05Z",
            "expires_at": "2026-12-07T00:12:05Z",
            "error": null,
            "file": {
                "url": redir_start_url,
                "url_expires_at": "2026-12-02T12:12:05Z",
                "requests": 1,
                "bytes": 7
            }
        })))
        .mount(&console)
        .await;
    Mock::given(method("GET"))
        .and(path("/step1/export.csv.gz"))
        .respond_with(ResponseTemplate::new(302).insert_header("location", redir_dest_url))
        .mount(&redir_origin_1)
        .await;
    Mock::given(method("GET"))
        .and(path("/final/export.csv.gz"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(b"payload".as_slice()))
        .mount(&redir_origin_2)
        .await;

    let redir_out = tmp.path().join("redir.csv.gz");
    let out = river_bin(tmp.path())
        .args([
            "usage",
            "exports",
            "download",
            &redir_export_id.to_string(),
            "--out",
            redir_out.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(fs::read(&redir_out).unwrap(), b"payload");
    let dest_reqs = redir_origin_2.received_requests().await.unwrap();
    assert_eq!(dest_reqs.len(), 1);
    assert!(
        dest_reqs[0].headers.get("referer").is_none(),
        "cross-origin redirect must NOT send Referer header containing signed query"
    );
    assert!(dest_reqs[0].headers.get("authorization").is_none());
    assert!(dest_reqs[0].headers.get("x-river-team").is_none());

    // 10c. Transport error on signed export download MUST NOT leak X-Goog-Signature in JSON stderr
    let dead_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let dead_port = dead_listener.local_addr().unwrap().port();
    drop(dead_listener);
    let dead_export_id = Uuid::new_v4();
    let leak_sig = "export_secret_sig_must_never_appear_555";
    Mock::given(method("GET"))
        .and(path(format!(
            "/api/usage/requests/exports/{dead_export_id}"
        )))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": dead_export_id,
            "status": "ready",
            "start": "2026-12-01T00:00:00Z",
            "end": "2026-12-02T00:00:00Z",
            "not_before": "2026-12-02T00:10:00Z",
            "created_at": "2026-12-02T00:11:00Z",
            "estimated_requests": 1,
            "requests_written": 1,
            "collected_at": "2026-12-02T00:12:00Z",
            "finished_at": "2026-12-02T00:12:05Z",
            "expires_at": "2026-12-07T00:12:05Z",
            "error": null,
            "file": {
                "url": format!("http://127.0.0.1:{dead_port}/obj.csv.gz?X-Goog-Signature={leak_sig}"),
                "url_expires_at": "2026-12-02T12:12:05Z",
                "requests": 1,
                "bytes": 10
            }
        })))
        .mount(&console)
        .await;

    let dead_out = tmp.path().join("dead.csv.gz");
    let out = river_bin(tmp.path())
        .args([
            "usage",
            "exports",
            "download",
            &dead_export_id.to_string(),
            "--out",
            dead_out.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !stderr.contains(leak_sig),
        "signed export query secret leaked in transport error: {stderr}"
    );
    let err: Value = serde_json::from_str(&stderr).unwrap();
    assert_eq!(err["error"]["code"], "download_network_error");

    // 11. exports create 422 invalid_range -> exit code 2, 429 too_many_exports -> exit code 5
    let err_console = MockServer::start().await;
    seed_profile(tmp.path(), &err_console.uri(), team_id);
    Mock::given(method("POST"))
        .and(path("/api/usage/requests/exports"))
        .respond_with(ResponseTemplate::new(422).set_body_json(json!({
            "error": "invalid_range",
            "message": "start must be before end, at most 365 days ago",
            "earliest_start": "2025-12-04T00:00:00Z",
            "latest_end": "2026-12-04T00:00:00Z"
        })))
        .mount(&err_console)
        .await;

    let out = river_bin(tmp.path())
        .args([
            "usage",
            "exports",
            "create",
            "--start",
            "2024-01-01T00:00:00Z",
            "--end",
            "2024-01-02T00:00:00Z",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let err: Value = serde_json::from_slice(&out.stderr).unwrap();
    assert_eq!(err["error"]["code"], "invalid_range");

    let rate_console = MockServer::start().await;
    seed_profile(tmp.path(), &rate_console.uri(), team_id);
    Mock::given(method("POST"))
        .and(path("/api/usage/requests/exports"))
        .respond_with(ResponseTemplate::new(429).set_body_json(json!({
            "error": "too_many_exports",
            "message": "3 exports are already in progress",
            "in_progress": [Uuid::new_v4()]
        })))
        .mount(&rate_console)
        .await;

    let out = river_bin(tmp.path())
        .args([
            "usage",
            "exports",
            "create",
            "--start",
            "2026-12-01T00:00:00Z",
            "--end",
            "2026-12-02T00:00:00Z",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(5));
    let err: Value = serde_json::from_slice(&out.stderr).unwrap();
    assert_eq!(err["error"]["code"], "too_many_exports");
}

#[tokio::test]
async fn audit_list_and_export_truncation_warning_and_stdout_mode() {
    let tmp = TempDir::new().unwrap();
    let server = MockServer::start().await;
    let team_id = Uuid::parse_str(TEST_TEAM_ID).unwrap();
    seed_profile(tmp.path(), &server.uri(), team_id);

    let event_id = Uuid::new_v4();
    Mock::given(method("GET"))
        .and(path("/api/audit/events"))
        .and(query_param("actor", "owner@example.com"))
        .and(query_param("actor_type", "user"))
        .and(query_param("resource", "api_key"))
        .and(query_param("action", "api_key.revoke"))
        .and(query_param("target", "key_42"))
        .and(query_param("from", "2026-12-01T00:00:00Z"))
        .and(query_param("to", "2026-12-05T00:00:00Z"))
        .and(query_param("limit", "25"))
        .and(query_param("cursor", "cur_abc"))
        .and(header("authorization", format!("Bearer {TEST_TOKEN}")))
        .and(header("x-river-team", TEST_TEAM_ID))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "events": [
                {
                    "id": event_id,
                    "occurred_at": "2026-12-04T10:30:00Z",
                    "action": "api_key.revoke",
                    "outcome": "succeeded",
                    "actor": {
                        "kind": "user",
                        "email": "owner@example.com",
                        "id": "usr_1",
                        "role": "owner",
                        "on_behalf_of": null
                    },
                    "target": {
                        "kind": "api_key",
                        "id": "key_42",
                        "label": "ci-runner"
                    },
                    "changes": { "is_active": { "before": true, "after": false } },
                    "detail": { "key_prefix": "rv_1234" },
                    "request_id": "req_99",
                    "client_ip": "198.51.100.1",
                    "user_agent": "river-cli/0.1.0"
                }
            ],
            "next_cursor": "cur_def",
            "searched_back_to": "2026-12-02T00:00:00Z"
        })))
        .mount(&server)
        .await;

    let out = river_bin(tmp.path())
        .args([
            "audit",
            "list",
            "--actor",
            "owner@example.com",
            "--actor-type",
            "user",
            "--resource",
            "api_key",
            "--action",
            "api_key.revoke",
            "--target",
            "key_42",
            "--from",
            "2026-12-01T00:00:00Z",
            "--to",
            "2026-12-05T00:00:00Z",
            "--limit",
            "25",
            "--cursor",
            "cur_abc",
            "--jsonl",
            "--fields",
            "action,actor.email,target.label",
        ])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let val: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(
        val,
        json!({
            "action": "api_key.revoke",
            "actor": { "email": "owner@example.com" },
            "target": { "label": "ci-runner" }
        })
    );

    // Human mode renders table, searched_back_to, and next_cursor
    let out = river_bin(tmp.path())
        .args([
            "audit",
            "list",
            "--actor",
            "owner@example.com",
            "--actor-type",
            "user",
            "--resource",
            "api_key",
            "--action",
            "api_key.revoke",
            "--target",
            "key_42",
            "--from",
            "2026-12-01T00:00:00Z",
            "--to",
            "2026-12-05T00:00:00Z",
            "--limit",
            "25",
            "--cursor",
            "cur_abc",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.contains("api_key.revoke"));
    assert!(stdout.contains("api_key:ci-runner"));
    assert!(stdout.contains("Next cursor: cur_def"));
    assert!(stdout.contains("Searched back to:"));

    // audit export --out <file.csv> with x-river-export-truncated: true
    let csv_body = "occurred_at,action,outcome\n2026-12-04T10:30:00Z,api_key.revoke,succeeded\n";
    Mock::given(method("GET"))
        .and(path("/api/audit/events.csv"))
        .and(query_param("resource", "api_key"))
        .and(query_param("from", "2026-12-01T00:00:00Z"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/csv; charset=utf-8")
                .insert_header("x-river-export-truncated", "true")
                .set_body_string(csv_body),
        )
        .mount(&server)
        .await;

    let csv_file = tmp.path().join("exports").join("audit.csv");
    let out = river_bin(tmp.path())
        .args([
            "audit",
            "export",
            "--resource",
            "api_key",
            "--from",
            "2026-12-01T00:00:00Z",
            "--out",
            csv_file.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(fs::read_to_string(&csv_file).unwrap(), csv_body);
    let val: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(val["truncated"], true);
    assert_eq!(val["bytes"], csv_body.len());
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(
        stderr.contains("truncated"),
        "expected truncation warning on stderr, got: {stderr:?}"
    );

    // audit export --out - writes pure CSV to stdout while truncation warning stays on stderr!
    let out = river_bin(tmp.path())
        .args([
            "audit",
            "export",
            "--resource",
            "api_key",
            "--from",
            "2026-12-01T00:00:00Z",
            "--out",
            "-",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(String::from_utf8(out.stdout).unwrap(), csv_body);
    assert!(String::from_utf8(out.stderr).unwrap().contains("truncated"));

    // audit export --out - --json rejected locally with exit code 2
    let out = river_bin(tmp.path())
        .args(["audit", "export", "--out", "-", "--json"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));

    // audit export with x-river-export-truncated: false emits NO truncation warning on stderr
    Mock::given(method("GET"))
        .and(path("/api/audit/events.csv"))
        .and(query_param("resource", "team"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/csv; charset=utf-8")
                .insert_header("x-river-export-truncated", "false")
                .set_body_string(csv_body),
        )
        .mount(&server)
        .await;

    let clean_csv = tmp.path().join("clean-audit.csv");
    let out = river_bin(tmp.path())
        .args([
            "audit",
            "export",
            "--resource",
            "team",
            "--out",
            clean_csv.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    assert!(
        out.stderr.is_empty(),
        "unexpected stderr when not truncated: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let val: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(val["truncated"], false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&clean_csv).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "audit export CSV must be mode 0600");
    }

    // audit export --out <file> on 403 Forbidden (non-owner) returns exit code 3 and creates no file!
    let forbidden_server = MockServer::start().await;
    seed_profile(tmp.path(), &forbidden_server.uri(), team_id);
    Mock::given(method("GET"))
        .and(path("/api/audit/events.csv"))
        .respond_with(ResponseTemplate::new(403).set_body_json(json!({
            "error": "forbidden",
            "message": "only a team owner can read the team's activity"
        })))
        .mount(&forbidden_server)
        .await;

    let forbidden_file = tmp.path().join("forbidden-audit.csv");
    let out = river_bin(tmp.path())
        .args([
            "audit",
            "export",
            "--out",
            forbidden_file.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(3));
    assert!(
        !forbidden_file.exists(),
        "failed export must not create output file"
    );
}

#[tokio::test]
async fn billing_subcent_amounts_singular_entry_and_full_weight_rates_human_output() {
    let tmp = TempDir::new().unwrap();
    let server = MockServer::start().await;
    let team_id = Uuid::parse_str(TEST_TEAM_ID).unwrap();
    seed_profile(tmp.path(), &server.uri(), team_id);

    // Sub-cent amounts in billing ledger render with 4-6 decimals, never -$0.00
    Mock::given(method("GET"))
        .and(path("/api/billing/ledger"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "entries": [
                {
                    "id": 1002,
                    "kind": "usage",
                    "amount_micro_usd": -757,
                    "amount_usd": -0.000757,
                    "balance_after_micro_usd": 100000000,
                    "balance_after_usd": 100.000000,
                    "description": "Token usage",
                    "created_by": "system",
                    "created_at": "2026-11-17T19:43:00Z"
                },
                {
                    "id": 1001,
                    "kind": "usage",
                    "amount_micro_usd": -5000,
                    "amount_usd": -0.005,
                    "balance_after_micro_usd": 100000757,
                    "balance_after_usd": 100.000757,
                    "description": "Small usage",
                    "created_by": "system",
                    "created_at": "2026-11-17T18:00:00Z"
                }
            ],
            "limit": 50,
            "next_before_id": 1000
        })))
        .mount(&server)
        .await;

    let out = river_bin(tmp.path())
        .args(["billing", "ledger"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let ledger_human = String::from_utf8(out.stdout).unwrap();
    assert!(ledger_human.contains("-$0.000757"), "got:\n{ledger_human}");
    assert!(ledger_human.contains("-$0.0050"), "got:\n{ledger_human}");
    assert!(!ledger_human.contains("-$0.00 "), "got:\n{ledger_human}");

    // `--jsonl` emits pagination cursor on stderr unless `--quiet`
    let out = river_bin(tmp.path())
        .args(["billing", "ledger", "--jsonl"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let stderr_str = String::from_utf8(out.stderr).unwrap();
    let meta: Value = serde_json::from_str(stderr_str.trim()).unwrap();
    assert_eq!(meta, json!({"pagination": {"next_before_id": 1000}}));

    let out_q = river_bin(tmp.path())
        .args(["billing", "ledger", "--jsonl", "--quiet"])
        .output()
        .unwrap();
    assert_eq!(out_q.status.code(), Some(0));
    assert!(out_q.stderr.is_empty());

    // `billing activity` renders "1 entry" (singular) and sub-cent amounts
    Mock::given(method("GET"))
        .and(path("/api/billing/activity"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "rows": [
                {
                    "type": "group",
                    "id": "group:token_usage:2026-11-17",
                    "category": "token_usage",
                    "day": "2026-11-17",
                    "entry_count": 1,
                    "amount_micro_usd": -757,
                    "amount_usd": -0.000757
                }
            ],
            "next_cursor": null
        })))
        .mount(&server)
        .await;

    let out = river_bin(tmp.path())
        .args(["billing", "activity"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let act_human = String::from_utf8(out.stdout).unwrap();
    assert!(act_human.contains("-$0.000757"), "got:\n{act_human}");
    assert!(act_human.contains("1 entry"), "got:\n{act_human}");
    assert!(!act_human.contains("1 entries"), "got:\n{act_human}");

    // `billing full-weight list` renders GPU rates table even when usage is empty
    Mock::given(method("GET"))
        .and(path("/api/billing/full-weight"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "prices": [
                {
                    "rate_id": 1,
                    "model": "deepseek-v3",
                    "product": "training",
                    "hardware_class": "GB200",
                    "micro_usd_per_gpu_hour": 5_000_000,
                    "effective_from": "2026-10-01T00:00:00Z"
                }
            ],
            "usage": [],
            "live": [],
            "unavailable_sources": [],
            "next_before": null,
            "settled_cost_micro_usd": 0,
            "settled_gpu_microseconds": 0
        })))
        .mount(&server)
        .await;

    let out = river_bin(tmp.path())
        .args(["billing", "full-weight", "list"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let fw_human = String::from_utf8(out.stdout).unwrap();
    assert!(fw_human.contains("GPU Rates"), "got:\n{fw_human}");
    assert!(fw_human.contains("deepseek-v3"), "got:\n{fw_human}");
    assert!(fw_human.contains("GB200"), "got:\n{fw_human}");
    assert!(fw_human.contains("$5.0000"), "got:\n{fw_human}");
}
