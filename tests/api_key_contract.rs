//! End-to-end wiremock contract tests for reading Console with a River API key from
//! `RIVER_API_KEY`.
//!
//! Spawns the real `river` binary and verifies when the key is used (only without a CLI
//! session), where it may be sent (the production origin unless `RIVER_API_KEY_ORIGIN` names
//! the target), that it reads its own account (no team header or body `team_id` unless
//! `--team` is given), that structured output works, and that it is never printed.

use std::fs;
use std::path::Path;

use assert_cmd::Command;
use chrono::Utc;
use serde_json::{Value, json};
use tempfile::TempDir;
use uuid::Uuid;
use wiremock::matchers::{header, method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

use river_cli::config::{CliConfig, ProfileConfig};
use river_cli::credentials::{CredentialsStore, StoredCredential};

const API_KEY: &str = "rv_reporting_contract_key_1234567890";
const SESSION_TOKEN: &str = "rvcli_reporting_contract_session_1234567890";
const TEAM_ID: &str = "00000000-0000-4000-8000-000000000001";

/// The binary with a clean environment and `RIVER_API_KEY` bound to `server`.
fn river_with_key(config_dir: &Path, server: &MockServer) -> Command {
    let exe = std::path::absolute(env!("CARGO_BIN_EXE_river")).expect("CARGO_BIN_EXE_river");
    let mut cmd = Command::new(exe);
    cmd.env("RIVER_CONFIG_DIR", config_dir)
        .env("NO_COLOR", "1")
        .env("RIVER_API_KEY", API_KEY)
        .env("RIVER_API_KEY_ORIGIN", server.uri())
        .env("RIVER_CONSOLE_URL", server.uri())
        .env_remove("RIVER_CLI_TOKEN")
        .env_remove("RIVER_CLI_TOKEN_ORIGIN")
        .env_remove("RIVER_TEAM")
        .env_remove("RIVER_PROFILE")
        .env_remove("RIVER_NO_INPUT");
    cmd
}

fn balance_body() -> Value {
    json!({
        "team_id": TEAM_ID,
        "balance_micro_usd": 1_000_000,
        "balance_usd": 1.0,
        "credit_limit_micro_usd": 0,
        "credit_limit_usd": 0.0,
        "held_micro_usd": 0,
        "held_usd": 0.0,
        "available_micro_usd": 1_000_000,
        "available_usd": 1.0,
        "status": "active",
        "balance_updated_at": Utc::now(),
    })
}

fn bearer_key() -> String {
    format!("Bearer {API_KEY}")
}

/// Every request the server saw carried the key and no team header.
async fn assert_key_without_team(server: &MockServer) {
    let requests = server.received_requests().await.unwrap();
    assert!(!requests.is_empty());
    for request in requests {
        assert_eq!(
            request.headers.get("authorization").unwrap(),
            bearer_key().as_str()
        );
        assert!(
            request.headers.get("x-river-team").is_none(),
            "a River API key reads its own account; no team header is sent"
        );
    }
}

fn stderr_json(out: &std::process::Output) -> Value {
    serde_json::from_slice(&out.stderr).expect("JSON error envelope on stderr")
}

#[tokio::test]
async fn reporting_reads_use_river_api_key_without_a_session() {
    let tmp = TempDir::new().unwrap();
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/usage/summary"))
        .and(query_param("days", "7"))
        .and(header("authorization", bearer_key().as_str()))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "by_model": [],
            "total_prompt_tokens": 100,
            "total_completion_tokens": 20,
            "total_training_tokens": 0,
            "total_cached_tokens": 0,
            "total_tokens": 120,
            "total_requests": 3,
            "inference_requests": 3,
            "training_requests": 0,
            "total_cost_usd": 1.5,
            "dedicated_gpu_hours": 0.0,
            "dedicated_cost_usd": 0.0,
            "full_weight_gpu_hours": 0.0,
            "full_weight_cost_usd": 0.0,
            "storage_bytes": 0,
            "storage_cost_usd_monthly": 0.0,
            "storage_price_usd_per_gb_month": 0.10
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/billing/ledger"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "entries": [
                {"id": 2, "kind": "usage", "amount_usd": -1.0, "balance_after_usd": 9.0, "created_by": "usage_rollup", "created_at": Utc::now()},
                {"id": 1, "kind": "topup", "amount_usd": 10.0, "balance_after_usd": 10.0, "created_by": "stripe_webhook", "created_at": Utc::now()},
            ],
            "limit": 50,
            "next_before_id": null,
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/checkpoints"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([
            {"checkpoint_id": "ckpt-1", "training_run_id": "run-1", "checkpoint_type": "training",
             "tinker_path": "river://run-1/weights/1", "source": "user_checkpoint",
             "size_bytes": 10, "is_public": false, "created_at": Utc::now(),
             "base_model": "m", "is_lora": true, "cell": "c1"},
        ])))
        .expect(1)
        .mount(&server)
        .await;

    let out = river_with_key(tmp.path(), &server)
        .args(["usage", "summary", "--days", "7", "--json"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let summary: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(summary["total_tokens"], 120);

    let out = river_with_key(tmp.path(), &server)
        .args(["billing", "ledger", "--jsonl", "--fields", "id,kind"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let lines: Vec<Value> = String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(
        lines,
        vec![
            json!({"id": 2, "kind": "usage"}),
            json!({"id": 1, "kind": "topup"})
        ]
    );

    let out = river_with_key(tmp.path(), &server)
        .args(["checkpoints", "list", "--fields", "checkpoint_id"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let listed: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(listed, json!([{"checkpoint_id": "ckpt-1"}]));

    assert_key_without_team(&server).await;
}

#[tokio::test]
async fn a_cli_session_takes_precedence_over_river_api_key() {
    let tmp = TempDir::new().unwrap();
    let server = MockServer::start().await;
    let team_id = Uuid::parse_str(TEAM_ID).unwrap();
    let mut cfg = CliConfig::load(tmp.path()).unwrap();
    cfg.active_profile = "default".to_string();
    cfg.profiles.insert(
        "default".to_string(),
        ProfileConfig {
            console_url: server.uri(),
            team_id: Some(team_id),
        },
    );
    cfg.save(tmp.path()).unwrap();
    let mut store = CredentialsStore::load(tmp.path()).unwrap();
    store
        .upsert_profile(
            tmp.path(),
            "default",
            StoredCredential {
                token: SESSION_TOKEN.to_string(),
                origin: server.uri(),
                session_id: None,
                token_prefix: None,
                email: None,
                team_id: Some(team_id),
                team_name: None,
                role: None,
                scope: None,
                expires_at: None,
            },
        )
        .unwrap();
    Mock::given(method("GET"))
        .and(path("/api/billing/balance"))
        .and(header("authorization", format!("Bearer {SESSION_TOKEN}")))
        .and(header("x-river-team", TEAM_ID))
        .respond_with(ResponseTemplate::new(200).set_body_json(balance_body()))
        .expect(1)
        .mount(&server)
        .await;

    let out = river_with_key(tmp.path(), &server)
        .args(["billing", "balance", "--json"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[tokio::test]
async fn runs_list_sends_a_team_only_when_asked() {
    let tmp = TempDir::new().unwrap();
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/training/v2/runs/query"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "runs": [], "next_cursor": null,
        })))
        .expect(2)
        .mount(&server)
        .await;

    let out = river_with_key(tmp.path(), &server)
        .args(["runs", "list", "--json"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out = river_with_key(tmp.path(), &server)
        .args(["runs", "list", "--team", TEAM_ID, "--json"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let requests = server.received_requests().await.unwrap();
    let bodies: Vec<Value> = requests
        .iter()
        .map(|request| serde_json::from_slice(&request.body).unwrap())
        .collect();
    assert!(bodies[0].get("team_id").is_none(), "{}", bodies[0]);
    assert!(requests[0].headers.get("x-river-team").is_none());
    assert_eq!(bodies[1]["team_id"], TEAM_ID);
    assert_eq!(requests[1].headers.get("x-river-team").unwrap(), TEAM_ID);
}

#[tokio::test]
async fn whoami_names_the_account_and_never_prints_the_key() {
    let tmp = TempDir::new().unwrap();
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/billing/balance"))
        .and(header("authorization", bearer_key().as_str()))
        .respond_with(ResponseTemplate::new(200).set_body_json(balance_body()))
        .expect(2)
        .mount(&server)
        .await;

    for args in [vec!["whoami"], vec!["auth", "status"]] {
        let out = river_with_key(tmp.path(), &server)
            .args(args)
            .arg("--json")
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let body: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(body["credential"], "api_key");
        assert_eq!(body["token_source"], "api_key_env");
        assert_eq!(body["account"], "team");
        assert_eq!(body["team_id"], TEAM_ID);
        let all = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(!all.contains(API_KEY), "the key must never be printed");
    }

    let out = river_with_key(tmp.path(), &server)
        .args(["auth", "token", "--yes", "--json"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(stderr_json(&out)["error"]["code"], "api_key_not_printed");
    assert!(!String::from_utf8_lossy(&out.stdout).contains(API_KEY));
}

#[tokio::test]
async fn a_refused_key_gets_api_key_hints() {
    let tmp = TempDir::new().unwrap();
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/keys/query"))
        .respond_with(ResponseTemplate::new(401).set_body_json(json!({
            "error": "unauthorized", "message": "Authentication required",
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/billing/activity"))
        .respond_with(ResponseTemplate::new(403).set_body_json(json!({
            "error": "forbidden", "message": "only a team admin can view the billing ledger",
        })))
        .mount(&server)
        .await;

    let out = river_with_key(tmp.path(), &server)
        .args(["keys", "list", "--json"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(3));
    let hint = stderr_json(&out)["error"]["hint"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(hint.contains("llms.txt"), "{hint}");

    let out = river_with_key(tmp.path(), &server)
        .args(["billing", "activity", "--json"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(3));
    let hint = stderr_json(&out)["error"]["hint"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(hint.contains("personal key"), "{hint}");

    let out = river_with_key(tmp.path(), &server)
        .args(["auth", "logout", "--json"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(stderr_json(&out)["error"]["code"], "no_cli_session");
}

#[tokio::test]
async fn management_keys_and_session_tokens_are_refused_in_river_api_key() {
    let tmp = TempDir::new().unwrap();
    let server = MockServer::start().await;
    for (value, code) in [
        ("rvmk_partner_management_key_123", "rejected_management_key"),
        (
            "rvcli_session_in_wrong_variable_123",
            "invalid_api_key_format",
        ),
        ("not-a-river-key", "invalid_api_key_format"),
    ] {
        let out = river_with_key(tmp.path(), &server)
            .env("RIVER_API_KEY", value)
            .args(["usage", "summary", "--json"])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(3));
        assert_eq!(stderr_json(&out)["error"]["code"], code);
        assert!(!String::from_utf8_lossy(&out.stderr).contains(value));
    }
    assert!(server.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn full_weight_exports_write_private_csv_files() {
    let tmp = TempDir::new().unwrap();
    let server = MockServer::start().await;
    let csv = "\"source\",\"training_run_id\"\r\n\"c1\",\"run-1\"\r\n";
    Mock::given(method("GET"))
        .and(path("/api/billing/full-weight/runs.csv"))
        .and(header("authorization", bearer_key().as_str()))
        .respond_with(ResponseTemplate::new(200).set_body_raw(csv, "text/csv"))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/billing/full-weight/usage.csv"))
        .respond_with(ResponseTemplate::new(200).set_body_raw("\"source\"\r\n", "text/csv"))
        .expect(1)
        .mount(&server)
        .await;

    let out_path = tmp.path().join("exports/gpu-runs.csv");
    let out = river_with_key(tmp.path(), &server)
        .args(["billing", "full-weight", "export", "runs", "--out"])
        .arg(&out_path)
        .arg("--json")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let summary: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(summary["kind"], "runs");
    assert_eq!(summary["bytes"], csv.len());
    assert_eq!(fs::read_to_string(&out_path).unwrap(), csv);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&out_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    let out = river_with_key(tmp.path(), &server)
        .args(["billing", "full-weight", "export", "usage", "--out", "-"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(String::from_utf8(out.stdout).unwrap(), "\"source\"\r\n");

    let out = river_with_key(tmp.path(), &server)
        .args([
            "billing",
            "full-weight",
            "export",
            "usage",
            "--out",
            "-",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));

    assert_key_without_team(&server).await;
}
