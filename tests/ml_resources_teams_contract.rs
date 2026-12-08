//! Wiremock & CLI contract tests for resource and team commands:
//! `models`, `deployments`, `checkpoints`, `runs`, `requests`,
//! `projects`, `metrics`, and `teams` (`members` & `invites`).

use std::fs;
use std::path::Path;

use assert_cmd::Command;
use chrono::Utc;
use serde_json::{Value, json};
use tempfile::TempDir;
use uuid::Uuid;
use wiremock::matchers::{body_json, header, method, path, query_param};
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

use river_cli::config::{CliConfig, ProfileConfig};
use river_cli::credentials::{CredentialsStore, StoredCredential};

const TEST_TOKEN: &str = "rvcli_test_resource_session_token_abcdefghijklmnop";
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
                token_prefix: Some("test_res".to_string()),
                email: Some("user@example.com".to_string()),
                team_id: Some(team_id),
                team_name: Some("Example Team".to_string()),
                role: Some("admin".to_string()),
                scope: Some("full".to_string()),
                expires_at: Some(Utc::now() + chrono::Duration::hours(24)),
            },
        )
        .unwrap();
}

#[tokio::test]
async fn models_list_supports_json_jsonl_fields_and_unavailable_cells_warning() {
    let tmp = TempDir::new().unwrap();
    let server = MockServer::start().await;
    let team_id = Uuid::parse_str(TEST_TEAM_ID).unwrap();
    seed_profile(tmp.path(), &server.uri(), team_id);

    Mock::given(method("GET"))
        .and(path("/api/inference/models"))
        .and(header("authorization", format!("Bearer {TEST_TOKEN}")))
        .and(header("x-river-team", TEST_TEAM_ID))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("x-river-unavailable-cells", "c2")
                .set_body_json(json!({
                    "configured": true,
                    "river_api_base_url": "https://api.river.ai",
                    "models": [
                        { "id": "Qwen/Qwen3-30B-A3B" },
                        { "id": "meta-llama/Llama-3.1-8B-Instruct" }
                    ]
                })),
        )
        .mount(&server)
        .await;

    // 1. --json preserves envelope and surfaces x-river-unavailable-cells on stderr
    let out = river_bin(tmp.path())
        .args(["models", "list", "--json"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let val: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(val["configured"], true);
    assert_eq!(val["models"].as_array().unwrap().len(), 2);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("unavailable cells: c2"), "stderr={stderr}");

    // 2. --jsonl --fields id emits one compact JSON line per model
    let out = river_bin(tmp.path())
        .args(["models", "list", "--jsonl", "--fields", "id"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let lines: Vec<&str> = std::str::from_utf8(&out.stdout).unwrap().lines().collect();
    assert_eq!(lines.len(), 2);
    assert_eq!(
        serde_json::from_str::<Value>(lines[0]).unwrap(),
        json!({ "id": "Qwen/Qwen3-30B-A3B" })
    );
    assert_eq!(
        serde_json::from_str::<Value>(lines[1]).unwrap(),
        json!({ "id": "meta-llama/Llama-3.1-8B-Instruct" })
    );
}

#[tokio::test]
async fn deployments_lifecycle_and_destructive_guard() {
    let tmp = TempDir::new().unwrap();
    let server = MockServer::start().await;
    let team_id = Uuid::parse_str(TEST_TEAM_ID).unwrap();
    seed_profile(tmp.path(), &server.uri(), team_id);

    let sample_dep = json!({
        "id": "dep_01",
        "model": "Qwen/Qwen3-30B-A3B",
        "base_url": "https://api.river.ai/deployments/dep_01/v1",
        "checkpoint": "",
        "is_base_model": true,
        "base_model": "Qwen/Qwen3-30B-A3B",
        "topology": "unified",
        "replicas": {
            "unified": { "desired": 1, "allocated": 1, "ready": 1, "pending": 0 }
        },
        "gpus_per_replica": { "unified": 4 },
        "phase": "ready",
        "phase_reason": null,
        "created_at": "2026-12-04T10:00:00Z",
        "updated_at": "2026-12-04T10:05:00Z",
        "cell": "c1",
        "billing": null
    });

    Mock::given(method("GET"))
        .and(path("/api/deployments"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "configured": true,
            "read_only": false,
            "data": [sample_dep],
            "cells": [],
            "cell_errors": []
        })))
        .mount(&server)
        .await;

    let out = river_bin(tmp.path())
        .args(["deployments", "list", "--fields", "id,cell,phase"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let val: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(
        val["data"],
        json!([{ "id": "dep_01", "cell": "c1", "phase": "ready" }])
    );

    // Create via flags -> auto-populates valid UUID idempotency_key
    struct CheckDeploymentCreate;
    impl Respond for CheckDeploymentCreate {
        fn respond(&self, req: &Request) -> ResponseTemplate {
            let body: Value = serde_json::from_slice(&req.body).unwrap();
            assert_eq!(body["base_model"], "Qwen/Qwen3-30B-A3B");
            assert_eq!(body["capacity"]["unified_replicas"], 1);
            let key = body["idempotency_key"].as_str().unwrap();
            assert!(Uuid::parse_str(key).is_ok());
            ResponseTemplate::new(200).set_body_json(json!({
                "id": "dep_02",
                "model": "Qwen/Qwen3-30B-A3B",
                "base_url": "https://api.river.ai/deployments/dep_02/v1",
                "checkpoint": "",
                "is_base_model": true,
                "base_model": "Qwen/Qwen3-30B-A3B",
                "topology": "unified",
                "replicas": { "unified": { "desired": 1, "allocated": 0, "ready": 0, "pending": 1 } },
                "gpus_per_replica": {},
                "phase": "provisioning",
                "phase_reason": null,
                "created_at": "2026-12-04T11:00:00Z",
                "updated_at": "2026-12-04T11:00:00Z",
                "cell": "c1",
                "billing": null
            }))
        }
    }

    Mock::given(method("POST"))
        .and(path("/api/deployments/c1"))
        .respond_with(CheckDeploymentCreate)
        .mount(&server)
        .await;

    let out = river_bin(tmp.path())
        .args([
            "deployments",
            "create",
            "c1",
            "--base-model",
            "Qwen/Qwen3-30B-A3B",
            "--unified-replicas",
            "1",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let created: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(created["id"], "dep_02");

    // Scale with explicit idempotency key
    let scale_key = Uuid::new_v4();
    Mock::given(method("POST"))
        .and(path("/api/deployments/c1/dep_02/scale"))
        .and(body_json(json!({
            "capacity": { "unified_replicas": 2 },
            "idempotency_key": scale_key
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": "dep_02",
            "model": "Qwen/Qwen3-30B-A3B",
            "base_url": "https://api.river.ai/deployments/dep_02/v1",
            "checkpoint": "",
            "is_base_model": true,
            "base_model": "Qwen/Qwen3-30B-A3B",
            "topology": "unified",
            "replicas": { "unified": { "desired": 2, "allocated": 1, "ready": 1, "pending": 1 } },
            "gpus_per_replica": {},
            "phase": "scaling",
            "phase_reason": null,
            "created_at": "2026-12-04T11:00:00Z",
            "updated_at": "2026-12-04T11:05:00Z",
            "cell": "c1",
            "billing": null
        })))
        .mount(&server)
        .await;

    let out = river_bin(tmp.path())
        .args([
            "deployments",
            "scale",
            "c1",
            "dep_02",
            "--unified-replicas",
            "2",
            "--idempotency-key",
            &scale_key.to_string(),
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let scaled: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(scaled["phase"], "scaling");

    // Delete without --yes under non-interactive mode must fail with exit 2 and zero DELETE calls
    let del_key = Uuid::new_v4();
    Mock::given(method("DELETE"))
        .and(path("/api/deployments/c1/dep_02"))
        .and(body_json(json!({ "idempotency_key": del_key })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": "dep_02",
            "model": "Qwen/Qwen3-30B-A3B",
            "base_url": "https://api.river.ai/deployments/dep_02/v1",
            "checkpoint": "",
            "is_base_model": true,
            "base_model": "Qwen/Qwen3-30B-A3B",
            "topology": "unified",
            "replicas": {},
            "gpus_per_replica": {},
            "phase": "deleting",
            "phase_reason": null,
            "created_at": "2026-12-04T11:00:00Z",
            "updated_at": "2026-12-04T11:10:00Z",
            "cell": "c1",
            "billing": null
        })))
        .expect(1)
        .mount(&server)
        .await;

    let out = river_bin(tmp.path())
        .args([
            "deployments",
            "delete",
            "c1",
            "dep_02",
            "--idempotency-key",
            &del_key.to_string(),
            "--no-input",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let err: Value = serde_json::from_slice(&out.stderr).unwrap();
    assert_eq!(err["error"]["code"], "confirmation_required");

    // Delete with --yes succeeds
    let out = river_bin(tmp.path())
        .args([
            "deployments",
            "delete",
            "c1",
            "dep_02",
            "--idempotency-key",
            &del_key.to_string(),
            "--yes",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let deleted: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(deleted["phase"], "deleting");
}

#[tokio::test]
async fn checkpoints_list_get_delete_and_security_hardened_downloads() {
    let tmp = TempDir::new().unwrap();
    let console = MockServer::start().await;
    let storage = MockServer::start().await;
    let team_id = Uuid::parse_str(TEST_TEAM_ID).unwrap();
    seed_profile(tmp.path(), &console.uri(), team_id);

    // 1. list
    Mock::given(method("GET"))
        .and(path("/api/checkpoints"))
        .and(query_param("limit", "25"))
        .and(query_param("offset", "5"))
        .and(query_param("training_run_id", "run_1"))
        .and(query_param("checkpoint_type", "inference"))
        .and(query_param("base_model", "Qwen/Qwen3-30B-A3B"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([{
            "checkpoint_id": "ckpt_01",
            "training_run_id": "run_1",
            "checkpoint_type": "inference",
            "tinker_path": "river://run_1/weights/final",
            "source": "user_checkpoint",
            "size_bytes": 42,
            "is_public": false,
            "created_at": "2026-12-04T10:00:00Z",
            "base_model": "Qwen/Qwen3-30B-A3B",
            "is_lora": true,
            "streaming_rehydrate_required": false,
            "streaming_status": null,
            "cell": "c1",
            "public_operations_enabled": true
        }])))
        .mount(&console)
        .await;

    let out = river_bin(tmp.path())
        .args([
            "checkpoints",
            "list",
            "--run",
            "run_1",
            "--type",
            "inference",
            "--model",
            "Qwen/Qwen3-30B-A3B",
            "--limit",
            "25",
            "--offset",
            "5",
            "--jsonl",
            "--fields",
            "checkpoint_id,tinker_path",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let row: Value =
        serde_json::from_str(std::str::from_utf8(&out.stdout).unwrap().trim()).unwrap();
    assert_eq!(
        row,
        json!({ "checkpoint_id": "ckpt_01", "tinker_path": "river://run_1/weights/final" })
    );

    // 2. get
    Mock::given(method("GET"))
        .and(path("/api/checkpoints/ckpt_01"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "checkpoint_id": "ckpt_01",
            "training_run_id": "run_1",
            "checkpoint_type": "inference",
            "tinker_path": "river://run_1/weights/final",
            "source": "user_checkpoint",
            "size_bytes": 42,
            "is_public": false,
            "created_at": "2026-12-04T10:00:00Z",
            "base_model": "Qwen/Qwen3-30B-A3B",
            "is_lora": true,
            "streaming_rehydrate_required": false,
            "streaming_status": null,
            "cell": "c1",
            "public_operations_enabled": true,
            "session_id": "sess_1",
            "lora_rank": 16
        })))
        .mount(&console)
        .await;

    let out = river_bin(tmp.path())
        .args(["checkpoints", "get", "ckpt_01", "--json"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let detail: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(detail["lora_rank"], 16);

    // 3. download happy path: verifies ZERO auth/team headers sent to signed storage server,
    // exact file content & byte verification, nested paths, and atomic rename with no temp debris.
    let cfg_bytes = br#"{"r":16,"base_model":"Qwen/Qwen3-30B-A3B"}"#;
    let weights_bytes = b"safetensors-binary-payload-0123456789";

    struct NoAuthCheck {
        bytes: Vec<u8>,
    }
    impl Respond for NoAuthCheck {
        fn respond(&self, req: &Request) -> ResponseTemplate {
            assert!(
                !req.headers.contains_key("authorization"),
                "signed URL request MUST NOT send Authorization header"
            );
            assert!(
                !req.headers.contains_key("x-river-team"),
                "signed URL request MUST NOT send X-River-Team header"
            );
            ResponseTemplate::new(200).set_body_bytes(self.bytes.clone())
        }
    }

    Mock::given(method("GET"))
        .and(path("/signed/adapter_config.json"))
        .respond_with(NoAuthCheck {
            bytes: cfg_bytes.to_vec(),
        })
        .mount(&storage)
        .await;
    Mock::given(method("GET"))
        .and(path("/signed/weights/adapter.safetensors"))
        .respond_with(NoAuthCheck {
            bytes: weights_bytes.to_vec(),
        })
        .mount(&storage)
        .await;

    Mock::given(method("GET"))
        .and(path("/api/checkpoints/ckpt_ok/download"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "checkpoint_id": "ckpt_ok",
            "checkpoint_path": "river://run_1/weights/final",
            "size_bytes": cfg_bytes.len() + weights_bytes.len(),
            "backend": "gcs",
            "url_expires_at": 1800000000,
            "files": [
                {
                    "path": "adapter_config.json",
                    "size": cfg_bytes.len(),
                    "etag": "\"e1\"",
                    "download_url": format!("{}/signed/adapter_config.json?sig=ok", storage.uri())
                },
                {
                    "path": "weights/adapter.safetensors",
                    "size": weights_bytes.len(),
                    "etag": "\"e2\"",
                    "download_url": format!("{}/signed/weights/adapter.safetensors?sig=ok", storage.uri())
                }
            ]
        })))
        .mount(&console)
        .await;

    let dl_parent = tmp.path().join("downloads");
    let out_dir = dl_parent.join("ckpt_ok");
    let out = river_bin(tmp.path())
        .args([
            "checkpoints",
            "download",
            "ckpt_ok",
            "--out",
            out_dir.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let summary: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(summary["files_downloaded"], 2);
    assert_eq!(
        summary["bytes_downloaded"],
        (cfg_bytes.len() + weights_bytes.len()) as u64
    );
    assert_eq!(
        fs::read(out_dir.join("adapter_config.json")).unwrap(),
        cfg_bytes
    );
    assert_eq!(
        fs::read(out_dir.join("weights/adapter.safetensors")).unwrap(),
        weights_bytes
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&out_dir).unwrap().permissions().mode() & 0o777,
            0o700,
            "checkpoint output dir must be mode 0700"
        );
        assert_eq!(
            fs::metadata(out_dir.join("weights"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700,
            "checkpoint subdir must be mode 0700"
        );
        assert_eq!(
            fs::metadata(out_dir.join("adapter_config.json"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600,
            "checkpoint file must be mode 0600"
        );
        assert_eq!(
            fs::metadata(out_dir.join("weights/adapter.safetensors"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600,
            "nested checkpoint file must be mode 0600"
        );
    }
    // Ensure no leftover staging temp dirs remain in parent
    let entries: Vec<_> = fs::read_dir(&dl_parent)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(entries.len(), 1);

    // 4. Refuse relative /api/v1/checkpoints/... fallback URL
    Mock::given(method("GET"))
        .and(path("/api/checkpoints/ckpt_rel/download"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "checkpoint_id": "ckpt_rel",
            "checkpoint_path": "river://run_1/weights/rel",
            "size_bytes": 10,
            "backend": "object_store",
            "url_expires_at": null,
            "files": [{
                "path": "adapter_config.json",
                "size": 10,
                "etag": null,
                "download_url": "/api/v1/checkpoints/run_1/weights/rel/adapter_config.json"
            }]
        })))
        .mount(&console)
        .await;

    let rel_out = dl_parent.join("ckpt_rel");
    let out = river_bin(tmp.path())
        .args([
            "checkpoints",
            "download",
            "ckpt_rel",
            "--out",
            rel_out.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let err: Value = serde_json::from_slice(&out.stderr).unwrap();
    assert_eq!(err["error"]["code"], "relative_download_url");
    assert!(!rel_out.exists());

    // 4b. Refuse insecure non-loopback http:// signed URL
    Mock::given(method("GET"))
        .and(path("/api/checkpoints/ckpt_http/download"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "checkpoint_id": "ckpt_http",
            "checkpoint_path": "river://run_1/weights/http",
            "size_bytes": 10,
            "backend": "gcs",
            "url_expires_at": 1800000000,
            "files": [{
                "path": "adapter_config.json",
                "size": 10,
                "etag": null,
                "download_url": "http://storage.example.com/adapter_config.json"
            }]
        })))
        .mount(&console)
        .await;

    let http_out = dl_parent.join("ckpt_http");
    let out = river_bin(tmp.path())
        .args([
            "checkpoints",
            "download",
            "ckpt_http",
            "--out",
            http_out.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let err: Value = serde_json::from_slice(&out.stderr).unwrap();
    assert_eq!(err["error"]["code"], "insecure_download_url");
    assert!(!http_out.exists());

    // 5. Refuse path traversal in manifest file.path
    Mock::given(method("GET"))
        .and(path("/api/checkpoints/ckpt_trav/download"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "checkpoint_id": "ckpt_trav",
            "checkpoint_path": "river://run_1/weights/trav",
            "size_bytes": 10,
            "backend": "gcs",
            "url_expires_at": 1800000000,
            "files": [{
                "path": "../pwned.txt",
                "size": 10,
                "etag": null,
                "download_url": format!("{}/signed/adapter_config.json?sig=ok", storage.uri())
            }]
        })))
        .mount(&console)
        .await;

    let trav_out = dl_parent.join("ckpt_trav");
    let out = river_bin(tmp.path())
        .args([
            "checkpoints",
            "download",
            "ckpt_trav",
            "--out",
            trav_out.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let err: Value = serde_json::from_slice(&out.stderr).unwrap();
    assert_eq!(err["error"]["code"], "invalid_manifest_path");
    assert!(!trav_out.exists());
    assert!(!dl_parent.join("pwned.txt").exists());

    // 6. Byte size mismatch cleans up staging dir and fails cleanly (exit 1)
    Mock::given(method("GET"))
        .and(path("/signed/truncated.bin"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(b"short".to_vec()))
        .mount(&storage)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/checkpoints/ckpt_badsize/download"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "checkpoint_id": "ckpt_badsize",
            "checkpoint_path": "river://run_1/weights/badsize",
            "size_bytes": 100,
            "backend": "gcs",
            "url_expires_at": 1800000000,
            "files": [{
                "path": "weights.bin",
                "size": 100,
                "etag": null,
                "download_url": format!("{}/signed/truncated.bin", storage.uri())
            }]
        })))
        .mount(&console)
        .await;

    let badsize_out = dl_parent.join("ckpt_badsize");
    let out = river_bin(tmp.path())
        .args([
            "checkpoints",
            "download",
            "ckpt_badsize",
            "--out",
            badsize_out.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let err: Value = serde_json::from_slice(&out.stderr).unwrap();
    assert_eq!(err["error"]["code"], "download_size_mismatch");
    assert!(!badsize_out.exists());
    // Staging directory must have been cleaned up
    let entries: Vec<_> = fs::read_dir(&dl_parent)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(entries.len(), 1);

    // 6b. Oversized response (> manifest file.size) aborts and cleans up staging dir
    Mock::given(method("GET"))
        .and(path("/signed/oversized.bin"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(vec![b'x'; 64]))
        .mount(&storage)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/checkpoints/ckpt_oversized/download"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "checkpoint_id": "ckpt_oversized",
            "checkpoint_path": "river://run_1/weights/oversized",
            "size_bytes": 10,
            "backend": "gcs",
            "url_expires_at": 1800000000,
            "files": [{
                "path": "weights.bin",
                "size": 10,
                "etag": null,
                "download_url": format!("{}/signed/oversized.bin", storage.uri())
            }]
        })))
        .mount(&console)
        .await;

    let over_out = dl_parent.join("ckpt_oversized");
    let out = river_bin(tmp.path())
        .args([
            "checkpoints",
            "download",
            "ckpt_oversized",
            "--out",
            over_out.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let err: Value = serde_json::from_slice(&out.stderr).unwrap();
    assert_eq!(err["error"]["code"], "download_size_mismatch");
    assert!(!over_out.exists());

    // 7. --format hf when river_client.hf_export is unavailable keeps raw files intact & emits runnable command
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let fake_bin = tmp.path().join("fake-bin-no-hf");
        fs::create_dir_all(&fake_bin).unwrap();
        let fake_py = fake_bin.join("python3");
        fs::write(&fake_py, "#!/bin/sh\nexit 1\n").unwrap();
        fs::set_permissions(&fake_py, fs::Permissions::from_mode(0o755)).unwrap();

        let hf_raw_out = dl_parent.join("ckpt_hf_missing");
        let out = river_bin(tmp.path())
            .env("PATH", &fake_bin)
            .args([
                "checkpoints",
                "download",
                "ckpt_ok",
                "--out",
                hf_raw_out.to_str().unwrap(),
                "--format",
                "hf",
                "--json",
            ])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(0));
        let summary: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(summary["format"], "hf");
        assert_eq!(summary["hf_export_available"], false);
        assert_eq!(summary["hf_exported"], false);
        assert!(
            summary["hf_export_command"]
                .as_str()
                .unwrap()
                .contains("python3 -m river_client.hf_export")
        );
        // Raw files remain completely intact
        assert_eq!(
            fs::read(hf_raw_out.join("adapter_config.json")).unwrap(),
            cfg_bytes
        );

        // 8. --format hf when river_client.hf_export IS available runs export into <out>-hf and leaves raw intact
        let fake_bin_ok = tmp.path().join("fake-bin-with-hf");
        fs::create_dir_all(&fake_bin_ok).unwrap();
        let fake_py_ok = fake_bin_ok.join("python3");
        fs::write(
            &fake_py_ok,
            "#!/bin/sh\nif [ \"$1\" = \"-c\" ]; then exit 0; fi\n# -m river_client.hf_export <src> <dst>\n# Match real river_client.hf_export contract: destination must NOT already exist.\nif [ -e \"$4\" ]; then echo \"Destination already exists: $4\" >&2; exit 1; fi\n/bin/mkdir -p \"$4\" || mkdir -p \"$4\"\nprintf 'hf-exported' > \"$4/adapter_model.safetensors\"\nexit 0\n",
        )
        .unwrap();
        fs::set_permissions(&fake_py_ok, fs::Permissions::from_mode(0o755)).unwrap();

        let hf_ok_out = dl_parent.join("ckpt_hf_ok");
        let out = river_bin(tmp.path())
            .env("PATH", &fake_bin_ok)
            .args([
                "checkpoints",
                "download",
                "ckpt_ok",
                "--out",
                hf_ok_out.to_str().unwrap(),
                "--format",
                "hf",
                "--json",
            ])
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(0),
            "stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        let summary: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(summary["hf_export_available"], true);
        assert_eq!(summary["hf_exported"], true);
        assert_eq!(
            fs::read(hf_ok_out.join("adapter_config.json")).unwrap(),
            cfg_bytes
        );
        assert_eq!(
            fs::read(dl_parent.join("ckpt_hf_ok-hf/adapter_model.safetensors")).unwrap(),
            b"hf-exported"
        );
    }

    // 8b. Transport error on signed checkpoint download MUST NOT leak signed query params to stderr
    {
        let dead_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let dead_port = dead_listener.local_addr().unwrap().port();
        drop(dead_listener);
        let secret_sig = "ckpt_secret_sig_must_not_leak_998877";

        Mock::given(method("GET"))
            .and(path("/api/checkpoints/ckpt_neterr/download"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "checkpoint_id": "ckpt_neterr",
                "checkpoint_path": "river://run_1/weights/neterr",
                "size_bytes": 10,
                "backend": "gcs",
                "url_expires_at": 1900000000,
                "files": [
                    {
                        "path": "adapter_config.json",
                        "download_url": format!("http://127.0.0.1:{dead_port}/obj?X-Goog-Signature={secret_sig}"),
                        "size": 10,
                        "etag": null
                    }
                ]
            })))
            .mount(&console)
            .await;

        let neterr_out = dl_parent.join("ckpt_neterr");
        let out = river_bin(tmp.path())
            .args([
                "checkpoints",
                "download",
                "ckpt_neterr",
                "--out",
                neterr_out.to_str().unwrap(),
                "--json",
            ])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(1));
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !stderr.contains(secret_sig),
            "signed download query secret leaked in transport error: {stderr}"
        );
        let err: Value = serde_json::from_str(&stderr).unwrap();
        assert_eq!(err["error"]["code"], "download_network_error");
        assert!(!neterr_out.exists());
    }

    // 8c. Signed API-server file endpoint -> 302 -> storage origin flow (matching real GCS downloads):
    // succeeds with exact bytes and sends zero Referer / Authorization / X-River-Team to storage;
    // insecure non-HTTPS redirect target is rejected without leaking signed query params.
    {
        let api_file_server = MockServer::start().await;
        let gcs_storage = MockServer::start().await;
        let redir_payload = b"redirected-gcs-weights-bytes";
        let redir_sig = "signed_api_token_must_not_leak_in_referer";

        Mock::given(method("GET"))
            .and(path("/api/checkpoints/ckpt_302/download"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "checkpoint_id": "ckpt_302",
                "checkpoint_path": "river://run_1/weights/redir",
                "size_bytes": redir_payload.len(),
                "backend": "gcs",
                "url_expires_at": 1900000000,
                "files": [{
                    "path": "adapter_model.safetensors",
                    "download_url": format!("{}/v1/files/ckpt_302?sig={redir_sig}", api_file_server.uri()),
                    "size": redir_payload.len(),
                    "etag": null
                }]
            })))
            .mount(&console)
            .await;

        Mock::given(method("GET"))
            .and(path("/v1/files/ckpt_302"))
            .respond_with(ResponseTemplate::new(302).insert_header(
                "location",
                format!("{}/gcs-bucket/adapter_model.safetensors", gcs_storage.uri()),
            ))
            .mount(&api_file_server)
            .await;

        Mock::given(method("GET"))
            .and(path("/gcs-bucket/adapter_model.safetensors"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(redir_payload.as_slice()))
            .mount(&gcs_storage)
            .await;

        let redir_out = dl_parent.join("ckpt_302");
        let out = river_bin(tmp.path())
            .args([
                "checkpoints",
                "download",
                "ckpt_302",
                "--out",
                redir_out.to_str().unwrap(),
                "--json",
            ])
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(0),
            "302 GCS checkpoint download failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(
            fs::read(redir_out.join("adapter_model.safetensors")).unwrap(),
            redir_payload
        );

        let gcs_reqs = gcs_storage.received_requests().await.unwrap();
        assert_eq!(gcs_reqs.len(), 1);
        assert!(
            gcs_reqs[0].headers.get("referer").is_none(),
            "checkpoint redirect must not disclose signed URL in Referer header"
        );
        assert!(gcs_reqs[0].headers.get("authorization").is_none());
        assert!(gcs_reqs[0].headers.get("x-river-team").is_none());

        // Insecure http:// non-loopback redirect must be rejected cleanly without leaking signed query
        let bad_redir_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/checkpoints/ckpt_bad_302/download"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "checkpoint_id": "ckpt_bad_302",
                "checkpoint_path": "river://run_1/weights/bad_redir",
                "size_bytes": 10,
                "backend": "gcs",
                "url_expires_at": 1900000000,
                "files": [{
                    "path": "weights.bin",
                    "download_url": format!("{}/v1/files/bad?sig={redir_sig}", bad_redir_server.uri()),
                    "size": 10,
                    "etag": null
                }]
            })))
            .mount(&console)
            .await;
        Mock::given(method("GET"))
            .and(path("/v1/files/bad"))
            .respond_with(
                ResponseTemplate::new(302)
                    .insert_header("location", "http://evil.example.com/weights.bin"),
            )
            .mount(&bad_redir_server)
            .await;

        let bad_redir_out = dl_parent.join("ckpt_bad_302");
        let out = river_bin(tmp.path())
            .args([
                "checkpoints",
                "download",
                "ckpt_bad_302",
                "--out",
                bad_redir_out.to_str().unwrap(),
                "--json",
            ])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(1));
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(!stderr.contains(redir_sig));
        assert!(!bad_redir_out.exists());
    }

    // 9. delete guard + --yes
    Mock::given(method("DELETE"))
        .and(path("/api/checkpoints"))
        .and(body_json(
            json!({ "checkpoint_path": "river://run_1/weights/final" }),
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "deleted": true,
            "checkpoint_path": "river://run_1/weights/final"
        })))
        .expect(1)
        .mount(&console)
        .await;

    let out = river_bin(tmp.path())
        .args([
            "checkpoints",
            "delete",
            "river://run_1/weights/final",
            "--no-input",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));

    let out = river_bin(tmp.path())
        .args([
            "checkpoints",
            "delete",
            "river://run_1/weights/final",
            "--yes",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let deleted: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(deleted["deleted"], true);
}

#[tokio::test]
async fn runs_list_always_includes_team_id_and_all_subcommands_match_contract() {
    let tmp = TempDir::new().unwrap();
    let server = MockServer::start().await;
    let team_id = Uuid::parse_str(TEST_TEAM_ID).unwrap();
    seed_profile(tmp.path(), &server.uri(), team_id);

    // 1. runs list MUST include active team_id in JSON body
    Mock::given(method("POST"))
        .and(path("/api/training/v2/runs/query"))
        .and(body_json(json!({
            "team_id": TEST_TEAM_ID,
            "limit": 20,
            "cursor": "cur_1",
            "status": "active",
            "users": ["alice@example.com", "bob@example.com"],
            "model": "Qwen",
            "query": "project=eval"
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "runs": [{
                "training_run_id": "run_01",
                "session_id": "sess_01",
                "user_id": format!("team:{TEST_TEAM_ID}"),
                "base_model": "Qwen/Qwen3-30B-A3B",
                "is_lora": true,
                "lora_rank": 16,
                "created_at": "2026-12-04T09:00:00Z",
                "status": "active",
                "last_seen": "2026-12-04T09:30:00Z",
                "session_tags": { "project": "eval" },
                "name": "sft-v1",
                "projects": [],
                "run_by": ["alice@example.com"]
            }],
            "next_cursor": "cur_2"
        })))
        .mount(&server)
        .await;

    let out = river_bin(tmp.path())
        .args([
            "runs",
            "list",
            "--status",
            "active",
            "--model",
            "Qwen",
            "--user",
            "alice@example.com",
            "--user",
            "bob@example.com",
            "--query",
            "project=eval",
            "--limit",
            "20",
            "--cursor",
            "cur_1",
            "--fields",
            "training_run_id,status",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let val: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(
        val,
        json!({
            "runs": [{ "training_run_id": "run_01", "status": "active" }],
            "next_cursor": "cur_2"
        })
    );

    // 2. runs get
    Mock::given(method("GET"))
        .and(path("/api/training/runs/run_01"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "live_capacity": null,
            "training_run_id": "run_01",
            "session_id": "sess_01",
            "user_id": format!("team:{TEST_TEAM_ID}"),
            "base_model": "Qwen/Qwen3-30B-A3B",
            "is_lora": true,
            "lora_rank": 16,
            "created_at": "2026-12-04T09:00:00Z",
            "last_request_time": "2026-12-04T09:30:00Z",
            "run_by": ["alice@example.com"],
            "cell": "c1",
            "name": "sft-v1",
            "pending_count": 1,
            "completed_count": 42,
            "failed_count": 0,
            "latest_checkpoint_step": 100,
            "worker_group_id": "wg_1",
            "worker_lease_expires_at": "2026-12-04T10:00:00Z"
        })))
        .mount(&server)
        .await;

    let out = river_bin(tmp.path())
        .args(["runs", "get", "run_01", "--json"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let run_detail: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(run_detail["completed_count"], 42);

    // 3. runs requests
    Mock::given(method("GET"))
        .and(path("/api/training/runs/run_01/requests"))
        .and(query_param("limit", "15"))
        .and(query_param("per_type", "true"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([{
            "request_id": "req_01",
            "request_type": "forward_backward",
            "status": "completed",
            "usage_tokens": 1024,
            "num_prompts": 4,
            "estimated_input_tokens": 512,
            "output_tokens": null,
            "cached_tokens": null,
            "training_tokens": 1024,
            "created_at": "2026-12-04T09:10:00Z",
            "completed_at": "2026-12-04T09:10:05Z",
            "error": null
        }])))
        .mount(&server)
        .await;

    let out = river_bin(tmp.path())
        .args([
            "runs",
            "requests",
            "run_01",
            "--limit",
            "15",
            "--per-type",
            "--jsonl",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let req_row: Value =
        serde_json::from_str(std::str::from_utf8(&out.stdout).unwrap().trim()).unwrap();
    assert_eq!(req_row["request_id"], "req_01");

    // 4. runs compute (default sends step_seconds=60 & lookback_seconds=3600)
    Mock::given(method("GET"))
        .and(path("/api/training/runs/run_01/compute"))
        .and(query_param("step_seconds", "60"))
        .and(query_param("lookback_seconds", "3600"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "step_seconds": 60,
            "start": "2026-12-04T08:00:00Z",
            "displayed_through": "2026-12-04T09:00:00Z",
            "retention_days": 7,
            "last_activity": "2026-12-04T08:55:00Z",
            "sampling": [{
                "model": "Qwen/Qwen3-30B-A3B",
                "buckets": [{
                    "start": "2026-12-04T08:50:00Z",
                    "input_tokens": 2000,
                    "cached_input_tokens": 500,
                    "output_tokens": 400,
                    "completions": 10
                }]
            }],
            "training": [{
                "model": "Qwen/Qwen3-30B-A3B",
                "buckets": [{
                    "start": "2026-12-04T08:50:00Z",
                    "input_tokens": 4096.5
                }]
            }]
        })))
        .mount(&server)
        .await;

    let out = river_bin(tmp.path())
        .args(["runs", "compute", "run_01", "--json"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let comp: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(comp["step_seconds"], 60);

    // 5. runs metrics catalog, series, history
    let stream_id = Uuid::new_v4();
    let run_uuid = Uuid::new_v4();

    Mock::given(method("GET"))
        .and(path("/api/training/runs/run_01/metric-catalog"))
        .and(query_param("limit", "100"))
        .and(query_param("cursor", "mc1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "streams": [{
                "stream_id": stream_id,
                "source": "river",
                "started_at": "2026-12-04T09:00:00Z"
            }],
            "metrics": [{
                "stream_id": stream_id,
                "name": "train/loss",
                "label": "loss",
                "group": "train",
                "default_x": "history_step",
                "available_x": ["history_step", "wall_time"],
                "hidden": false
            }],
            "next_cursor": null
        })))
        .mount(&server)
        .await;

    let out = river_bin(tmp.path())
        .args([
            "runs", "metrics", "catalog", "run_01", "--limit", "100", "--cursor", "mc1", "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));

    Mock::given(method("GET"))
        .and(path("/api/training/runs/run_01/metric-series"))
        .and(query_param("stream_id", stream_id.to_string()))
        .and(query_param("metric", "train/loss"))
        .and(query_param("x", "history_step"))
        .and(query_param("x_min", "0"))
        .and(query_param("x_max", "500"))
        .and(query_param("max_points", "100"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "stream_id": stream_id,
            "metric": "train/loss",
            "x": "history_step",
            "points": [{
                "x": 10.0,
                "y": 1.25,
                "history_step": 10,
                "event_seq": 1,
                "logged_at": "2026-12-04T09:01:00Z"
            }],
            "downsampled": false,
            "missing_x": 0
        })))
        .mount(&server)
        .await;

    let out = river_bin(tmp.path())
        .args([
            "runs",
            "metrics",
            "series",
            "run_01",
            "--stream",
            &stream_id.to_string(),
            "--metric",
            "train/loss",
            "--x",
            "history_step",
            "--x-min",
            "0",
            "--x-max",
            "500",
            "--max-points",
            "100",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));

    Mock::given(method("GET"))
        .and(path("/api/training/runs/run_01/metric-history"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "training_run_id": run_uuid,
            "fetched_at": "2026-12-04T09:30:00Z",
            "streams": [{
                "stream_id": stream_id,
                "source": "river",
                "started_at": "2026-12-04T09:00:00Z",
                "metrics": [],
                "events": []
            }]
        })))
        .mount(&server)
        .await;

    let out = river_bin(tmp.path())
        .args(["runs", "metrics", "history", "run_01", "--json"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));

    // 6. sessions list and get
    Mock::given(method("GET"))
        .and(path("/api/training/sessions"))
        .and(query_param("limit", "10"))
        .and(query_param("status", "active"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([{
            "session_id": "sess_01",
            "user_id": format!("team:{TEST_TEAM_ID}"),
            "tags": {},
            "created_at": "2026-12-04T09:00:00Z",
            "last_heartbeat": "2026-12-04T09:30:00Z",
            "is_active": true,
            "cell": "c1",
            "model_count": 2
        }])))
        .mount(&server)
        .await;

    let out = river_bin(tmp.path())
        .args([
            "runs", "sessions", "list", "--limit", "10", "--status", "active", "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));

    Mock::given(method("GET"))
        .and(path("/api/training/sessions/sess_01"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "session": {
                "session_id": "sess_01",
                "user_id": format!("team:{TEST_TEAM_ID}"),
                "tags": { "env": "dev" },
                "created_at": "2026-12-04T09:00:00Z",
                "last_heartbeat": "2026-12-04T09:30:00Z",
                "is_active": true,
                "cell": "c1"
            },
            "training_runs": [{
                "training_run_id": "run_01",
                "base_model": "Qwen/Qwen3-30B-A3B",
                "is_lora": true,
                "created_at": "2026-12-04T09:00:00Z"
            }]
        })))
        .mount(&server)
        .await;

    let out = river_bin(tmp.path())
        .args(["runs", "sessions", "get", "sess_01", "--json"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));

    let out = river_bin(tmp.path())
        .args(["runs", "sessions", "unknown-subcmd", "sess_01", "--json"])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(2),
        "unknown sessions subcommand must fail with exit 2"
    );
}

#[tokio::test]
async fn requests_get_detail_input_and_output() {
    let tmp = TempDir::new().unwrap();
    let server = MockServer::start().await;
    let team_id = Uuid::parse_str(TEST_TEAM_ID).unwrap();
    seed_profile(tmp.path(), &server.uri(), team_id);

    Mock::given(method("GET"))
        .and(path("/api/requests/req_42"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "request_id": "req_42",
            "request_type": "sample",
            "status": "completed",
            "model_id": "Qwen/Qwen3-30B-A3B",
            "num_prompts": 2,
            "estimated_input_tokens": 100,
            "estimated_output_tokens": 50,
            "output_tokens": 48,
            "cached_tokens": 20,
            "training_tokens": null,
            "created_at": "2026-12-04T09:00:00Z",
            "completed_at": "2026-12-04T09:00:01Z",
            "error": null,
            "training_run_id": "run_01",
            "has_input": true,
            "has_output": true
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/api/requests/req_42/input"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "status": "ok",
            "data": { "prompts": ["hello"] }
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/api/requests/req_42/output"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "status": "ok",
            "data": { "completions": ["world"] }
        })))
        .mount(&server)
        .await;

    let out = river_bin(tmp.path())
        .args(["requests", "get", "req_42", "--fields", "request_id,status"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(
        serde_json::from_slice::<Value>(&out.stdout).unwrap(),
        json!({ "request_id": "req_42", "status": "completed" })
    );

    let out = river_bin(tmp.path())
        .args(["requests", "get", "req_42", "--input", "--json"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(
        serde_json::from_slice::<Value>(&out.stdout).unwrap()["data"]["prompts"][0],
        "hello"
    );

    let out = river_bin(tmp.path())
        .args(["requests", "get", "req_42", "--output", "--json"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(
        serde_json::from_slice::<Value>(&out.stdout).unwrap()["data"]["completions"][0],
        "world"
    );
}

#[tokio::test]
async fn projects_full_contract_including_auto_revision_update() {
    let tmp = TempDir::new().unwrap();
    let server = MockServer::start().await;
    let team_id = Uuid::parse_str(TEST_TEAM_ID).unwrap();
    seed_profile(tmp.path(), &server.uri(), team_id);

    let proj_id = Uuid::new_v4();

    Mock::given(method("GET"))
        .and(path("/api/projects"))
        .and(query_param("limit", "25"))
        .and(query_param("search", "eval"))
        .and(query_param("cursor", "p1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "projects": [{
                "id": proj_id,
                "name": "eval-suite",
                "description": "Eval project",
                "created_by_email": "user@example.com",
                "run_count": 3,
                "last_run_added_at": "2026-12-04T09:00:00Z",
                "created_at": "2026-12-01T00:00:00Z"
            }],
            "next_cursor": null
        })))
        .mount(&server)
        .await;

    let out = river_bin(tmp.path())
        .args([
            "projects", "list", "--limit", "25", "--search", "eval", "--cursor", "p1", "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));

    let project_detail = json!({
        "id": proj_id,
        "name": "eval-suite",
        "description": "Eval project",
        "created_by_email": "user@example.com",
        "view_settings": { "pinned_metrics": ["reward/mean"] },
        "revision": 4,
        "run_count": 3,
        "created_at": "2026-12-01T00:00:00Z",
        "updated_at": "2026-12-04T09:00:00Z"
    });

    Mock::given(method("GET"))
        .and(path(format!("/api/projects/{proj_id}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(&project_detail))
        .mount(&server)
        .await;

    let out = river_bin(tmp.path())
        .args(["projects", "get", &proj_id.to_string(), "--json"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));

    // projects runs -> POST /api/projects/{id}/runs/query
    Mock::given(method("POST"))
        .and(path(format!("/api/projects/{proj_id}/runs/query")))
        .and(body_json(json!({ "limit": 10, "cursor": "r1" })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "runs": [{
                "cell": "c1",
                "training_run_id": "run_01",
                "name": "sft-v1",
                "base_model": "Qwen/Qwen3-30B-A3B",
                "created_at": "2026-12-04T09:00:00Z",
                "status": "active",
                "color_index": 0,
                "added_at": "2026-12-04T09:05:00Z"
            }],
            "unavailable_runs": [],
            "next_cursor": null
        })))
        .mount(&server)
        .await;

    let out = river_bin(tmp.path())
        .args([
            "projects",
            "runs",
            &proj_id.to_string(),
            "--limit",
            "10",
            "--cursor",
            "r1",
            "--jsonl",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));

    // projects update without --revision fetches revision 4 and PATCHes with it
    Mock::given(method("PATCH"))
        .and(path(format!("/api/projects/{proj_id}")))
        .and(body_json(json!({
            "revision": 4,
            "description": "Updated desc",
            "pinned_metrics": ["train/loss", "reward/mean"]
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": proj_id,
            "name": "eval-suite",
            "description": "Updated desc",
            "created_by_email": "user@example.com",
            "view_settings": { "pinned_metrics": ["train/loss", "reward/mean"] },
            "revision": 5,
            "run_count": 3,
            "created_at": "2026-12-01T00:00:00Z",
            "updated_at": "2026-12-04T10:00:00Z"
        })))
        .mount(&server)
        .await;

    let out = river_bin(tmp.path())
        .args([
            "projects",
            "update",
            &proj_id.to_string(),
            "--description",
            "Updated desc",
            "--pin",
            "train/loss",
            "--pin",
            "reward/mean",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let updated: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(updated["revision"], 5);

    // metric-catalog (accepts bare JSON array and wraps into {"runs": ...})
    let runs_file = tmp.path().join("proj-runs.json");
    fs::write(
        &runs_file,
        serde_json::to_vec(&json!([{ "cell": "c1", "training_run_id": "run_01" }])).unwrap(),
    )
    .unwrap();

    Mock::given(method("POST"))
        .and(path(format!("/api/projects/{proj_id}/metric-catalog")))
        .and(body_json(
            json!({ "runs": [{ "cell": "c1", "training_run_id": "run_01" }] }),
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "metrics": [{
                "name": "train/loss",
                "label": "loss",
                "group": "train",
                "default_x": "history_step",
                "run_count": 1
            }],
            "runs": [],
            "unavailable_runs": []
        })))
        .mount(&server)
        .await;

    let out = river_bin(tmp.path())
        .args([
            "projects",
            "metric-catalog",
            &proj_id.to_string(),
            "--runs-file",
            runs_file.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));

    // metric-series
    let series_file = tmp.path().join("proj-series.json");
    let series_body = json!({
        "runs": [{ "cell": "c1", "training_run_id": "run_01" }],
        "metric": "train/loss",
        "x": "history_step",
        "max_points": 2000
    });
    fs::write(&series_file, serde_json::to_vec(&series_body).unwrap()).unwrap();

    Mock::given(method("POST"))
        .and(path(format!("/api/projects/{proj_id}/metric-series")))
        .and(body_json(&series_body))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "metric": "train/loss",
            "x": "history_step",
            "series": [{
                "training_run_id": "run_01",
                "stream_id": Uuid::new_v4(),
                "points": [],
                "downsampled": false,
                "missing_x": 0
            }]
        })))
        .mount(&server)
        .await;

    let out = river_bin(tmp.path())
        .args([
            "projects",
            "metric-series",
            &proj_id.to_string(),
            "--file",
            series_file.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
}

#[tokio::test]
async fn metrics_v2_and_boards_full_contract() {
    let tmp = TempDir::new().unwrap();
    let server = MockServer::start().await;
    let team_id = Uuid::parse_str(TEST_TEAM_ID).unwrap();
    seed_profile(tmp.path(), &server.uri(), team_id);

    let run_id = Uuid::new_v4();
    let proj_id = Uuid::new_v4();
    let board_id = Uuid::new_v4();

    let sample_run = json!({
        "id": run_id,
        "external_ref": "ext-1",
        "fork_ref": "ext-1",
        "lineage_ref": "ext-1",
        "parent_ref": null,
        "name": "tiny-run-v1",
        "state": "running",
        "config": {},
        "metadata": {},
        "projects": [],
        "last_step": 100,
        "created_at": "2026-12-04T09:00:00Z",
        "updated_at": "2026-12-04T09:10:00Z"
    });

    // runs list
    Mock::given(method("GET"))
        .and(path("/api/metrics-v2/runs"))
        .and(query_param("q", "tiny"))
        .and(query_param("state", "running,finished"))
        .and(query_param("kind", "start"))
        .and(query_param("project", "main"))
        .and(query_param("registered_after", "2026-12-01T00:00:00Z"))
        .and(query_param("limit", "25"))
        .and(query_param("cursor", "mc1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "runs": [sample_run],
            "cursor": null
        })))
        .mount(&server)
        .await;

    let out = river_bin(tmp.path())
        .args([
            "metrics",
            "runs",
            "list",
            "--q",
            "tiny",
            "--state",
            "running",
            "--state",
            "finished",
            "--kind",
            "start",
            "--project",
            "main",
            "--registered-after",
            "2026-12-01T00:00:00Z",
            "--limit",
            "25",
            "--cursor",
            "mc1",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));

    // runs get
    Mock::given(method("GET"))
        .and(path(format!("/api/metrics-v2/runs/{run_id}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "run": sample_run,
            "fork": [sample_run],
            "lineage": [sample_run]
        })))
        .mount(&server)
        .await;

    let out = river_bin(tmp.path())
        .args(["metrics", "runs", "get", &run_id.to_string(), "--json"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));

    // runs metrics
    Mock::given(method("GET"))
        .and(path(format!("/api/metrics-v2/runs/{run_id}/metrics")))
        .and(query_param("q", "loss"))
        .and(query_param("limit", "50"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "metrics": [{
                "metric": "train/loss",
                "series": 1,
                "label_keys": {},
                "points": 100,
                "first_step": 1,
                "last_step": 100
            }],
            "cursor": null,
            "whole": false
        })))
        .mount(&server)
        .await;

    let out = river_bin(tmp.path())
        .args([
            "metrics",
            "runs",
            "metrics",
            &run_id.to_string(),
            "--q",
            "loss",
            "--limit",
            "50",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));

    // projects list & get
    Mock::given(method("GET"))
        .and(path("/api/metrics-v2/projects"))
        .and(query_param("q", "main"))
        .and(query_param("limit", "10"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "projects": [{
                "id": proj_id,
                "name": "main",
                "description": "",
                "run_count": 2,
                "created_at": "2026-12-01T00:00:00Z",
                "updated_at": "2026-12-04T09:00:00Z"
            }],
            "cursor": null
        })))
        .mount(&server)
        .await;

    let out = river_bin(tmp.path())
        .args([
            "metrics", "projects", "list", "--q", "main", "--limit", "10", "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));

    Mock::given(method("GET"))
        .and(path(format!("/api/metrics-v2/projects/{proj_id}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": proj_id,
            "name": "main",
            "description": "Primary",
            "view": { "pinned_metrics": [], "x_axis": null, "label_filters": {} },
            "runs": [],
            "created_at": "2026-12-01T00:00:00Z",
            "updated_at": "2026-12-04T09:00:00Z"
        })))
        .mount(&server)
        .await;

    let out = river_bin(tmp.path())
        .args(["metrics", "projects", "get", &proj_id.to_string(), "--json"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));

    // summary
    Mock::given(method("POST"))
        .and(path("/api/metrics-v2/summary"))
        .and(body_json(json!({
            "run": run_id,
            "metrics": ["train/loss", "eval/loss"]
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "metrics": [{
                "metric": "train/loss",
                "labels": {},
                "last": { "step": 100, "value": 0.42 },
                "min": { "step": 100, "value": 0.42 },
                "max": { "step": 1, "value": 2.5 },
                "steps": 100,
                "nonfinite": 0
            }],
            "truncated": false
        })))
        .mount(&server)
        .await;

    let out = river_bin(tmp.path())
        .args([
            "metrics",
            "summary",
            &run_id.to_string(),
            "--metric",
            "train/loss",
            "--metric",
            "eval/loss",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));

    // series catalog, series lines, query
    let sc_file = tmp.path().join("sc.json");
    let sc_body = json!({ "runs": [run_id], "metric": "train/loss" });
    fs::write(&sc_file, serde_json::to_vec(&sc_body).unwrap()).unwrap();
    Mock::given(method("POST"))
        .and(path("/api/metrics-v2/series/catalog"))
        .and(body_json(&sc_body))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "series": [{ "labels": {}, "forks": 1, "first_step": 1, "last_step": 100 }],
            "cursor": null
        })))
        .mount(&server)
        .await;

    let out = river_bin(tmp.path())
        .args([
            "metrics",
            "series",
            "catalog",
            "--file",
            sc_file.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));

    let sl_file = tmp.path().join("sl.json");
    let sl_body = json!({ "runs": [run_id], "metric": "train/loss", "budget": 500 });
    fs::write(&sl_file, serde_json::to_vec(&sl_body).unwrap()).unwrap();
    Mock::given(method("POST"))
        .and(path("/api/metrics-v2/series/lines"))
        .and(body_json(&sl_body))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "lines": [{
                "fork_ref": "ext-1",
                "runs": [run_id],
                "labels": {},
                "points": [],
                "steps": 100,
                "downsampled": false,
                "nonfinite": 0,
                "missing_x": 0,
                "last": null,
                "min": null,
                "max": null
            }],
            "truncated": false,
            "bucket_width": null
        })))
        .mount(&server)
        .await;

    let out = river_bin(tmp.path())
        .args([
            "metrics",
            "series",
            "lines",
            "--file",
            sl_file.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));

    let q_file = tmp.path().join("mq.json");
    let q_body = json!({
        "spec": { "version": 1, "runs": [{ "run": run_id }], "metrics": ["train/loss"], "stats": ["avg"] },
        "validate_only": true
    });
    fs::write(&q_file, serde_json::to_vec(&q_body).unwrap()).unwrap();
    Mock::given(method("POST"))
        .and(path("/api/metrics-v2/query"))
        .and(body_json(&q_body))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "run_sets": [],
            "empty": [],
            "lines": []
        })))
        .mount(&server)
        .await;

    let out = river_bin(tmp.path())
        .args([
            "metrics",
            "query",
            "--file",
            q_file.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));

    // boards list, get, create (201), replace (200), delete (204 + --yes guard)
    let sample_board = json!({
        "id": board_id,
        "name": "Health Board",
        "description": "Training health",
        "panels": [],
        "created_by": "user@example.com",
        "updated_by": "user@example.com",
        "created_at": "2026-12-04T09:00:00Z",
        "updated_at": "2026-12-04T09:05:00Z"
    });

    Mock::given(method("GET"))
        .and(path("/api/metrics-v2/boards"))
        .and(query_param("q", "Health"))
        .and(query_param("limit", "20"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "boards": [{
                "id": board_id,
                "name": "Health Board",
                "description": "Training health",
                "panel_count": 0,
                "created_by": "user@example.com",
                "updated_by": "user@example.com",
                "created_at": "2026-12-04T09:00:00Z",
                "updated_at": "2026-12-04T09:05:00Z"
            }],
            "next_cursor": null
        })))
        .mount(&server)
        .await;

    let out = river_bin(tmp.path())
        .args([
            "metrics", "boards", "list", "--q", "Health", "--limit", "20", "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));

    Mock::given(method("GET"))
        .and(path(format!("/api/metrics-v2/boards/{board_id}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(&sample_board))
        .mount(&server)
        .await;

    let out = river_bin(tmp.path())
        .args(["metrics", "boards", "get", &board_id.to_string(), "--json"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));

    let board_file = tmp.path().join("board.json");
    let board_body =
        json!({ "name": "Health Board", "description": "Training health", "panels": [] });
    fs::write(&board_file, serde_json::to_vec(&board_body).unwrap()).unwrap();

    Mock::given(method("POST"))
        .and(path("/api/metrics-v2/boards"))
        .and(body_json(&board_body))
        .respond_with(ResponseTemplate::new(201).set_body_json(&sample_board))
        .mount(&server)
        .await;

    let out = river_bin(tmp.path())
        .args([
            "metrics",
            "boards",
            "create",
            "--file",
            board_file.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));

    Mock::given(method("PUT"))
        .and(path(format!("/api/metrics-v2/boards/{board_id}")))
        .and(body_json(&board_body))
        .respond_with(ResponseTemplate::new(200).set_body_json(&sample_board))
        .mount(&server)
        .await;

    let out = river_bin(tmp.path())
        .args([
            "metrics",
            "boards",
            "replace",
            &board_id.to_string(),
            "--file",
            board_file.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));

    Mock::given(method("DELETE"))
        .and(path(format!("/api/metrics-v2/boards/{board_id}")))
        .respond_with(ResponseTemplate::new(204))
        .expect(1)
        .mount(&server)
        .await;

    let out = river_bin(tmp.path())
        .args([
            "metrics",
            "boards",
            "delete",
            &board_id.to_string(),
            "--no-input",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));

    let out = river_bin(tmp.path())
        .args([
            "metrics",
            "boards",
            "delete",
            &board_id.to_string(),
            "--yes",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let deleted: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(deleted["deleted"], true);
}

#[tokio::test]
async fn teams_members_and_invites_target_pinned_team_and_respect_write_exclusions() {
    let tmp = TempDir::new().unwrap();
    let server = MockServer::start().await;
    let team_id = Uuid::parse_str(TEST_TEAM_ID).unwrap();
    seed_profile(tmp.path(), &server.uri(), team_id);

    // 1. Security exclusions: team membership and invitation mutations MUST NOT exist (exit code 2)
    for forbidden in [
        vec!["teams", "delete"],
        vec!["teams", "leave"],
        vec![
            "teams",
            "members",
            "set-role",
            "alice@example.com",
            "--role",
            "admin",
        ],
        vec!["teams", "members", "remove", "alice@example.com", "--yes"],
        vec![
            "teams",
            "invites",
            "create",
            "--email",
            "bob@example.com",
            "--role",
            "admin",
        ],
        vec!["teams", "invites", "revoke", "inv_01", "--yes"],
        vec!["teams", "invites", "import", "--file", "invites.csv"],
    ] {
        let out = river_bin(tmp.path()).args(&forbidden).output().unwrap();
        assert_eq!(
            out.status.code(),
            Some(2),
            "expected usage exit 2 for {forbidden:?}"
        );
    }

    // 2. members list (read-only)
    Mock::given(method("GET"))
        .and(path(format!("/api/teams/{TEST_TEAM_ID}/members")))
        .and(query_param("fresh", "true"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([{
            "team_id": TEST_TEAM_ID,
            "member_email": "alice+ops@example.com",
            "role": "member",
            "created_at": "2026-12-01T00:00:00Z",
            "display_name": "Alice",
            "avatar_url": null
        }])))
        .mount(&server)
        .await;

    let out = river_bin(tmp.path())
        .args([
            "teams",
            "members",
            "list",
            "--fresh",
            "--jsonl",
            "--fields",
            "member_email,role",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(
        serde_json::from_str::<Value>(std::str::from_utf8(&out.stdout).unwrap().trim()).unwrap(),
        json!({ "member_email": "alice+ops@example.com", "role": "member" })
    );

    // 3. invites list (read-only)
    Mock::given(method("GET"))
        .and(path(format!("/api/teams/{TEST_TEAM_ID}/invitations")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([{
            "id": "inv_01",
            "team_id": TEST_TEAM_ID,
            "invitee_email": "bob@example.com",
            "role": "member",
            "invited_by_email": "user@example.com",
            "status": "pending",
            "created_at": "2026-12-04T09:00:00Z",
            "responded_at": null
        }])))
        .mount(&server)
        .await;

    let out = river_bin(tmp.path())
        .args(["teams", "invites", "list", "--json"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let invites: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(invites[0]["invitee_email"], "bob@example.com");
}

#[tokio::test]
async fn deployments_jsonl_preserves_partial_and_total_cell_failure_warnings() {
    let tmp = TempDir::new().unwrap();
    let team_id = Uuid::parse_str(TEST_TEAM_ID).unwrap();

    // 1. Deployments: partial cell failure under --jsonl emits valid data line AND stderr warning
    {
        let server = MockServer::start().await;
        seed_profile(tmp.path(), &server.uri(), team_id);
        Mock::given(method("GET"))
            .and(path("/api/deployments"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "configured": true,
                "read_only": false,
                "data": [{
                    "id": "dep_ok",
                    "model": "deepseek-v3",
                    "base_url": "https://api.river.ai/deployments/dep_ok/v1",
                    "checkpoint": "",
                    "is_base_model": true,
                    "base_model": "deepseek-v3",
                    "topology": "unified",
                    "replicas": { "unified": { "desired": 1, "allocated": 1, "ready": 1, "pending": 0 } },
                    "gpus_per_replica": { "unified": 4 },
                    "phase": "ready",
                    "phase_reason": null,
                    "created_at": "2026-12-04T00:00:00Z",
                    "updated_at": "2026-12-04T00:00:00Z",
                    "cell": "c1",
                    "billing": null
                }],
                "cells": [],
                "cell_errors": [
                    { "cell": "c2", "message": "upstream timeout" }
                ]
            })))
            .mount(&server)
            .await;

        let out = river_bin(tmp.path())
            .args(["deployments", "list", "--jsonl"])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(0));
        let line: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(line["id"], "dep_ok");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("cell c2 error: upstream timeout"),
            "partial cell failure must warn on stderr in --jsonl mode: {stderr:?}"
        );
    }

    // 2. Deployments: total cell failure (empty data, non-empty cell_errors) warns on stderr in --jsonl
    {
        let server = MockServer::start().await;
        seed_profile(tmp.path(), &server.uri(), team_id);
        Mock::given(method("GET"))
            .and(path("/api/deployments"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "configured": true,
                "read_only": false,
                "data": [],
                "cells": [],
                "cell_errors": [
                    { "cell": "c1", "message": "503 unavailable" },
                    { "cell": "c2", "message": "connection refused" }
                ]
            })))
            .mount(&server)
            .await;

        let out = river_bin(tmp.path())
            .args(["deployments", "list", "--jsonl"])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(0));
        assert!(out.stdout.is_empty());
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("cell c1 error: 503 unavailable"));
        assert!(stderr.contains("cell c2 error: connection refused"));
    }
}

#[tokio::test]
async fn help_snapshots_and_deterministic_exit_codes() {
    let tmp = TempDir::new().unwrap();
    let server = MockServer::start().await;
    let team_id = Uuid::parse_str(TEST_TEAM_ID).unwrap();
    seed_profile(tmp.path(), &server.uri(), team_id);

    // Every command tree renders --help with Examples and zero leaked secrets
    let help_targets: &[&[&str]] = &[
        &["--help"],
        &["models", "--help"],
        &["deployments", "--help"],
        &["checkpoints", "--help"],
        &["checkpoints", "download", "--help"],
        &["runs", "--help"],
        &["runs", "metrics", "--help"],
        &["runs", "sessions", "--help"],
        &["requests", "--help"],
        &["projects", "--help"],
        &["metrics", "--help"],
        &["metrics", "runs", "--help"],
        &["metrics", "projects", "--help"],
        &["metrics", "series", "--help"],
        &["metrics", "boards", "--help"],
        &["teams", "--help"],
        &["teams", "members", "--help"],
        &["teams", "invites", "--help"],
    ];

    for args in help_targets {
        let out = river_bin(tmp.path())
            .env("RIVER_CLI_TOKEN", TEST_TOKEN)
            .args(*args)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(0), "failed --help for {args:?}");
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            stdout.contains("Examples:"),
            "missing Examples in --help for {args:?}: {stdout}"
        );
        assert!(
            !stdout.contains(TEST_TOKEN),
            "RIVER_CLI_TOKEN leaked in --help for {args:?}"
        );
    }

    // Smoke-check human-readable table output on models list
    Mock::given(method("GET"))
        .and(path("/api/inference/models"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "configured": true,
            "river_api_base_url": "https://api.river.ai",
            "models": [{ "id": "Qwen/Qwen3-30B-A3B" }]
        })))
        .mount(&server)
        .await;
    let human = river_bin(tmp.path())
        .args(["models", "list"])
        .output()
        .unwrap();
    assert_eq!(human.status.code(), Some(0));
    let human_out = String::from_utf8_lossy(&human.stdout);
    assert!(human_out.contains("Qwen/Qwen3-30B-A3B"));
    assert!(human_out.contains("Configured:"));

    // Unknown top-level commands must fail with exit 2
    let unknown_out = river_bin(tmp.path())
        .args(["nonexistent-command", "--json"])
        .output()
        .unwrap();
    assert_eq!(unknown_out.status.code(), Some(2));

    // Teams help must NOT advertise delete or leave
    let teams_help = river_bin(tmp.path())
        .args(["teams", "--help"])
        .output()
        .unwrap();
    let teams_text = String::from_utf8_lossy(&teams_help.stdout);
    assert!(!teams_text.contains("teams delete"));
    assert!(!teams_text.contains("teams leave"));

    // Deterministic HTTP status -> exit code checks across new routes
    for (status, expected_code, ep_id) in [
        (400u16, 2, "c400"),
        (401, 3, "c401"),
        (403, 3, "c403"),
        (404, 4, "c404"),
        (409, 4, "c409"),
        (410, 4, "c410"),
        (425, 6, "c425"),
        (429, 5, "c429"),
        (503, 6, "c503"),
        (500, 1, "c500"),
    ] {
        Mock::given(method("GET"))
            .and(path(format!("/api/checkpoints/{ep_id}")))
            .respond_with(ResponseTemplate::new(status).set_body_json(json!({
                "error": format!("err_{status}"),
                "message": format!("status {status}")
            })))
            .mount(&server)
            .await;

        let out = river_bin(tmp.path())
            .args(["checkpoints", "get", ep_id, "--json"])
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(expected_code),
            "HTTP {status} should map to exit code {expected_code}"
        );
        assert!(out.stdout.is_empty(), "stdout must be empty on error");
        let err: Value = serde_json::from_slice(&out.stderr).unwrap();
        assert_eq!(err["error"]["http_status"], status);
    }
}

#[tokio::test]
async fn deployments_capabilities_quiet_metrics_projects_and_query_renderers() {
    let tmp = TempDir::new().unwrap();
    let server = MockServer::start().await;
    let team_id = Uuid::parse_str(TEST_TEAM_ID).unwrap();
    seed_profile(tmp.path(), &server.uri(), team_id);

    // `deployments list` human output shows Cell Capabilities + Cell Models even when data is empty,
    // and `--quiet` suppresses cell_errors stderr warnings.
    Mock::given(method("GET"))
        .and(path("/api/deployments"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "configured": true,
            "read_only": false,
            "data": [],
            "cells": [{
                "cell": "c1",
                "enabled": true,
                "base_model_creation": true,
                "pricing_required": false,
                "max_replicas_per_role": 8,
                "max_deployments_per_owner": 4,
                "models": [{
                    "base_model": "Qwen/Qwen3-30B-A3B",
                    "topology": "unified",
                    "can_create": true,
                    "can_create_deployment": true,
                    "can_scale": true,
                    "gpus_per_replica": { "unified": 4 },
                    "pricing": [{
                        "id": 1,
                        "source": "c1",
                        "base_model": "Qwen/Qwen3-30B-A3B",
                        "topology": "unified",
                        "role": "unified",
                        "micro_usd_per_gpu_hour": 5_000_000,
                        "billing_basis": "allocated",
                        "effective_from": "2026-10-01T00:00:00Z"
                    }]
                }]
            }],
            "cell_errors": [{ "cell": "c2", "message": "timeout" }]
        })))
        .mount(&server)
        .await;

    let out = river_bin(tmp.path())
        .args(["deployments", "list"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let human = String::from_utf8(out.stdout).unwrap();
    assert!(human.contains("Cell Capabilities:"), "{human}");
    assert!(human.contains("Cell Models:"), "{human}");
    assert!(human.contains("Qwen/Qwen3-30B-A3B"), "{human}");
    assert!(human.contains("$5.0000"), "{human}");
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(stderr.contains("cell c2 error: timeout"), "{stderr}");

    let out_q = river_bin(tmp.path())
        .args(["deployments", "list", "--quiet"])
        .output()
        .unwrap();
    assert_eq!(out_q.status.code(), Some(0));
    assert!(
        out_q.stderr.is_empty(),
        "expected --quiet to suppress cell_errors"
    );

    // `metrics projects get` renders member runs table in human output.
    let proj_id = Uuid::new_v4();
    let run_id = Uuid::new_v4();
    Mock::given(method("GET"))
        .and(path(format!("/api/metrics-v2/projects/{proj_id}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": proj_id,
            "name": "labels-test",
            "description": "Evaluation project",
            "view": {},
            "runs": [{
                "id": run_id,
                "external_ref": "ext-run-1",
                "fork_ref": "ext-run-1",
                "lineage_ref": "ext-run-1",
                "name": "sft-baseline",
                "state": "finished",
                "last_step": 400,
                "created_at": "2026-12-01T00:00:00Z",
                "updated_at": "2026-12-04T09:00:00Z",
                "added_at": "2026-12-02T12:00:00Z",
                "color_index": 0
            }],
            "created_at": "2026-12-01T00:00:00Z",
            "updated_at": "2026-12-04T09:00:00Z"
        })))
        .mount(&server)
        .await;

    let out = river_bin(tmp.path())
        .args(["metrics", "projects", "get", &proj_id.to_string()])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let proj_human = String::from_utf8(out.stdout).unwrap();
    assert!(proj_human.contains("sft-baseline"), "{proj_human}");
    assert!(proj_human.contains("ext-run-1"), "{proj_human}");
    assert!(proj_human.contains("400"), "{proj_human}");

    // `metrics query` renders summary table in human mode and emits one JSONL line per line.
    let q_body = json!({
        "spec": { "version": 1, "runs": [{ "run": run_id }], "metrics": ["train/loss"] }
    });
    Mock::given(method("POST"))
        .and(path("/api/metrics-v2/query"))
        .and(body_json(&q_body))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "run_sets": [{ "runs": [{ "id": run_id, "name": "sft-baseline", "parent": null }] }],
            "lines": [
                {
                    "run_set": 0,
                    "run": run_id,
                    "metric": "train/loss",
                    "labels": { "split": "train" },
                    "steps": 100,
                    "nonfinite": 0,
                    "missing_x": 0,
                    "points": [
                        { "step": 1, "x": 1.0, "avg": 2.5 },
                        { "step": 100, "x": 100.0, "avg": 0.42 }
                    ],
                    "last": { "step": 100, "value": 0.42 },
                    "min": { "step": 100, "value": 0.42 },
                    "max": { "step": 1, "value": 2.5 }
                },
                {
                    "run_set": 0,
                    "run": run_id,
                    "metric": "eval/loss",
                    "labels": {},
                    "steps": 10,
                    "nonfinite": 0,
                    "missing_x": 0,
                    "value": 0.51,
                    "step": 100,
                    "x": 100.0
                }
            ],
            "empty": [],
            "truncated": false,
            "bucket": { "width": 10 }
        })))
        .mount(&server)
        .await;

    let q_str = serde_json::to_string(&q_body).unwrap();
    let out = river_bin(tmp.path())
        .args(["metrics", "query", "--body", &q_str])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let query_human = String::from_utf8(out.stdout).unwrap();
    assert!(query_human.contains("sft-baseline"), "{query_human}");
    assert!(query_human.contains("train/loss"), "{query_human}");
    assert!(query_human.contains("0.42 @100"), "{query_human}");
    assert!(query_human.contains("reduced"), "{query_human}");
    assert!(query_human.contains("Bucket width: 10"), "{query_human}");

    let out = river_bin(tmp.path())
        .args([
            "metrics",
            "query",
            "--body",
            &q_str,
            "--jsonl",
            "--fields",
            "metric,steps",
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
            json!({ "metric": "train/loss", "steps": 100 }),
            json!({ "metric": "eval/loss", "steps": 10 }),
        ]
    );
}

#[test]
fn all_cli_commands_have_global_options_heading_and_accurate_examples() {
    use clap::CommandFactory;

    fn walk(cmd: &mut clap::Command, path: &mut Vec<String>) {
        let rendered = cmd.render_long_help().to_string();
        let full_path = path.join(" ");

        // Global Options heading appears on every command
        assert!(
            rendered.contains("Global Options:"),
            "missing Global Options heading on '{full_path}':\n{rendered}"
        );

        // Every command and leaf has Examples:
        assert!(
            rendered.contains("Examples:"),
            "missing Examples: section on '{full_path}':\n{rendered}"
        );

        // Every leaf command's Examples must demonstrate that leaf's own command path
        let sub_names: Vec<String> = cmd
            .get_subcommands()
            .filter(|sub| sub.get_name() != "help")
            .map(|sub| sub.get_name().to_string())
            .collect();
        if sub_names.is_empty() {
            let after_examples = rendered.split("Examples:").nth(1).unwrap_or("");
            assert!(
                after_examples.contains(&full_path),
                "leaf '{full_path}' Examples must include its own invocation:\n{rendered}"
            );
        } else {
            for name in sub_names {
                if let Some(sub) = cmd.find_subcommand_mut(&name) {
                    path.push(name);
                    walk(sub, path);
                    path.pop();
                }
            }
        }
    }

    let mut root = river_cli::Cli::command();
    let mut path = vec!["river".to_string()];
    walk(&mut root, &mut path);

    // Verify specific help details:
    let billing_activity = root
        .find_subcommand_mut("billing")
        .unwrap()
        .find_subcommand_mut("activity")
        .unwrap()
        .render_long_help()
        .to_string();
    assert!(
        billing_activity.contains("entry.amount_usd"),
        "billing activity help must include entry.amount_usd:\n{billing_activity}"
    );

    let keys_list = root
        .find_subcommand_mut("keys")
        .unwrap()
        .find_subcommand_mut("list")
        .unwrap()
        .render_long_help()
        .to_string();
    assert!(
        keys_list.contains("1–200"),
        "keys list help must document 1–200:\n{keys_list}"
    );

    // Excluded mutation commands must not exist in the command tree
    assert!(
        root.find_subcommand("keys")
            .unwrap()
            .find_subcommand("create")
            .is_none()
    );
    let teams_cmd = root.find_subcommand("teams").unwrap();
    assert!(teams_cmd.find_subcommand("delete").is_none());
    assert!(teams_cmd.find_subcommand("leave").is_none());
    assert!(
        teams_cmd
            .find_subcommand("members")
            .unwrap()
            .find_subcommand("set-role")
            .is_none()
    );
    assert!(
        teams_cmd
            .find_subcommand("members")
            .unwrap()
            .find_subcommand("remove")
            .is_none()
    );
    assert!(
        teams_cmd
            .find_subcommand("invites")
            .unwrap()
            .find_subcommand("create")
            .is_none()
    );
    assert!(
        teams_cmd
            .find_subcommand("invites")
            .unwrap()
            .find_subcommand("revoke")
            .is_none()
    );
    assert!(
        teams_cmd
            .find_subcommand("invites")
            .unwrap()
            .find_subcommand("import")
            .is_none()
    );

    // Inline JSON examples for metrics series catalog|lines, query, and boards create parse cleanly
    for path_parts in [
        &["metrics", "series", "catalog"][..],
        &["metrics", "series", "lines"][..],
        &["metrics", "query"][..],
        &["metrics", "boards", "create"][..],
    ] {
        let mut cursor = &mut root;
        for part in path_parts {
            cursor = cursor.find_subcommand_mut(part).unwrap();
        }
        let help = cursor.render_long_help().to_string();
        let body_start = help.find("--body '").unwrap_or_else(|| {
            panic!("missing inline --body JSON example on {path_parts:?}:\n{help}")
        });
        let rest = &help[body_start + "--body '".len()..];
        let body_end = rest.find('\'').unwrap();
        let json_example = &rest[..body_end];
        let parsed: Value = serde_json::from_str(json_example).unwrap_or_else(|err| {
            panic!("invalid JSON example on {path_parts:?}: {json_example} ({err})")
        });
        assert!(parsed.is_object());
    }
}
