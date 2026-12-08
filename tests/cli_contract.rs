//! End-to-end contract tests for the `river` CLI (`river-cli`).
//!
//! Uses `wiremock` against the locked River Console wire contract and spawns the real
//! `river` binary via `CARGO_BIN_EXE_river`.

use std::fs;
use std::path::Path;
use std::sync::{Arc, Mutex};

use assert_cmd::Command;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::Utc;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tempfile::TempDir;
use uuid::Uuid;
use wiremock::matchers::{body_json, header, header_exists, method, path, query_param};
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

use river_cli::auth_flow::{AuthScope, LoginParams, run_browser_login};
use river_cli::client::ConsoleClient;
use river_cli::config::{CliConfig, ProfileConfig, validate_console_url};
use river_cli::credentials::{CredentialsStore, StoredCredential};

const TEST_TOKEN: &str = "rvcli_test_session_token_abcdefghijklmnopqrstuvwxyz";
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

fn seed_profile(config_dir: &Path, profile: &str, origin: &str, token: &str, team_id: Uuid) {
    let mut cfg = CliConfig::load(config_dir).unwrap();
    cfg.active_profile = profile.to_string();
    cfg.profiles.insert(
        profile.to_string(),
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
            profile,
            StoredCredential {
                token: token.to_string(),
                origin: origin.to_string(),
                session_id: Some(Uuid::new_v4()),
                token_prefix: Some("test_ses".to_string()),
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

fn sample_me_json(team_id: Uuid, session_id: Uuid) -> Value {
    json!({
        "email": "user@example.com",
        "name": "Dev User",
        "picture": null,
        "authenticated": true,
        "authorized": true,
        "reason": null,
        "cli_session": {
            "session_id": session_id,
            "token_prefix": "test_ses",
            "team_id": team_id,
            "team_name": "Example Team",
            "role": "admin",
            "scope": "full",
            "expires_at": "2026-12-05T19:44:00Z"
        }
    })
}

#[tokio::test]
async fn rejects_rv_and_rvmk_tokens_and_binds_river_api_key_to_the_production_origin() {
    let tmp = TempDir::new().unwrap();
    let server = MockServer::start().await;

    // 1. RIVER_CLI_TOKEN=rv_... rejected with exit code 3 and actionable hint
    let out = river_bin(tmp.path())
        .env("RIVER_CLI_TOKEN", "rv_secret_api_key_123456")
        .args(["whoami", "--console-url", &server.uri(), "--json"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(3));
    assert!(out.stdout.is_empty(), "stdout must be empty on error");
    let err: Value = serde_json::from_slice(&out.stderr).unwrap();
    assert_eq!(err["error"]["code"], "rejected_api_key");
    assert!(
        err["error"]["hint"]
            .as_str()
            .unwrap()
            .contains("river auth login")
    );

    // 2. RIVER_CLI_TOKEN=rvmk_... rejected with exit code 3
    let out = river_bin(tmp.path())
        .env("RIVER_CLI_TOKEN", "rvmk_secret_mgmt_key_123456")
        .args(["whoami", "--console-url", &server.uri(), "--json"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(3));
    let err: Value = serde_json::from_slice(&out.stderr).unwrap();
    assert_eq!(err["error"]["code"], "rejected_management_key");
    assert!(
        err["error"]["hint"]
            .as_str()
            .unwrap()
            .contains("river auth login")
    );

    // 3. auth login --with-token rejects rv_ and rvmk_ on stdin without hitting network
    let out = river_bin(tmp.path())
        .args([
            "auth",
            "login",
            "--with-token",
            "--console-url",
            &server.uri(),
            "--json",
        ])
        .write_stdin("rv_should_be_rejected_12345\n")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(3));
    let err: Value = serde_json::from_slice(&out.stderr).unwrap();
    assert_eq!(err["error"]["code"], "rejected_api_key");

    // 4. An ambient RIVER_API_KEY is never sent to a non-production origin unless
    //    RIVER_API_KEY_ORIGIN names it (exit code 3, nothing reaches the server).
    let out = river_bin(tmp.path())
        .env("RIVER_API_KEY", "rv_ambient_runtime_key_12345")
        .args(["whoami", "--console-url", &server.uri(), "--json"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(3));
    let err: Value = serde_json::from_slice(&out.stderr).unwrap();
    assert_eq!(err["error"]["code"], "origin_mismatch");
    assert!(
        !String::from_utf8_lossy(&out.stderr).contains("rv_ambient_runtime_key_12345"),
        "the key must never be echoed"
    );
    assert!(server.received_requests().await.unwrap().is_empty());

    // 5. river api -H "Authorization: ..." is unconditionally forbidden (exit 2) and never echoes the value
    let team_id = Uuid::parse_str(TEST_TEAM_ID).unwrap();
    seed_profile(tmp.path(), "default", &server.uri(), TEST_TOKEN, team_id);
    let out = river_bin(tmp.path())
        .args([
            "api",
            "/api/me",
            "-H",
            "Authorization: Bearer rv_sneaky_key",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let stderr_text = String::from_utf8_lossy(&out.stderr);
    assert!(!stderr_text.contains("rv_sneaky_key"));
    let err: Value = serde_json::from_slice(&out.stderr).unwrap();
    assert_eq!(err["error"]["code"], "forbidden_header");

    // Zero requests should have reached the mock server across all 5 rejections!
    assert_eq!(server.received_requests().await.unwrap().len(), 0);
}

#[tokio::test]
async fn refuses_origin_mismatch_without_sending_token() {
    let tmp = TempDir::new().unwrap();
    let origin_a = MockServer::start().await;
    let origin_b = MockServer::start().await;
    let team_id = Uuid::parse_str(TEST_TEAM_ID).unwrap();

    seed_profile(tmp.path(), "default", &origin_a.uri(), TEST_TOKEN, team_id);

    let out = river_bin(tmp.path())
        .args(["whoami", "--console-url", &origin_b.uri(), "--json"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(3));
    assert!(out.stdout.is_empty());
    let err: Value = serde_json::from_slice(&out.stderr).unwrap();
    assert_eq!(err["error"]["code"], "origin_mismatch");
    assert_eq!(origin_b.received_requests().await.unwrap().len(), 0);
}

#[test]
fn refuses_non_https_non_loopback_urls() {
    let tmp = TempDir::new().unwrap();

    let out = river_bin(tmp.path())
        .args([
            "whoami",
            "--console-url",
            "http://console.river.ai",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    let err: Value = serde_json::from_slice(&out.stderr).unwrap();
    assert_eq!(err["error"]["code"], "insecure_console_url");

    let out = river_bin(tmp.path())
        .args([
            "context",
            "set-profile",
            "evil",
            "--console-url",
            "http://10.0.0.1:8080",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
}

#[tokio::test]
async fn river_api_relative_path_guard_rejects_unsafe_paths() {
    let tmp = TempDir::new().unwrap();
    let server = MockServer::start().await;
    let team_id = Uuid::parse_str(TEST_TEAM_ID).unwrap();
    seed_profile(tmp.path(), "default", &server.uri(), TEST_TOKEN, team_id);

    for bad_path in [
        "https://evil.example.com/api/me",
        "http://127.0.0.1:1/api/me",
        "//evil.example.com/api/me",
        "/api/../admin",
        "/api/keys/%2e%2e/secret",
        "/other/route",
        "api/me",
    ] {
        let out = river_bin(tmp.path())
            .args(["api", bad_path, "--json"])
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(2),
            "expected exit code 2 for bad path {bad_path}"
        );
        assert!(out.stdout.is_empty());
    }

    assert_eq!(server.received_requests().await.unwrap().len(), 0);
}

#[test]
fn river_cli_token_never_leaks_in_help_output() {
    let tmp = TempDir::new().unwrap();
    let canary = "rvcli_top_secret_canary_value_987654321";

    for args in [
        vec!["--help"],
        vec!["auth", "--help"],
        vec!["auth", "login", "--help"],
        vec!["whoami", "--help"],
        vec!["api", "--help"],
    ] {
        let out = river_bin(tmp.path())
            .env("RIVER_CLI_TOKEN", canary)
            .args(&args)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(0), "help failed for {args:?}");
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !stdout.contains(canary),
            "token leaked to stdout in {args:?}"
        );
        assert!(
            !stderr.contains(canary),
            "token leaked to stderr in {args:?}"
        );
    }
}

#[tokio::test]
async fn browser_pkce_loopback_flow_uses_exchange_only_and_verifies_state_and_pkce() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    let server = MockServer::start().await;
    let request_id = Uuid::new_v4();
    let session_id = Uuid::new_v4();
    let team_id = Uuid::parse_str(TEST_TEAM_ID).unwrap();

    let captured_start: Arc<Mutex<Option<Value>>> = Arc::new(Mutex::new(None));
    let captured_start_clone = captured_start.clone();

    struct StartResponder {
        request_id: Uuid,
        captured: Arc<Mutex<Option<Value>>>,
    }

    impl Respond for StartResponder {
        fn respond(&self, req: &Request) -> ResponseTemplate {
            let body: Value = serde_json::from_slice(&req.body).unwrap();
            *self.captured.lock().unwrap() = Some(body);
            ResponseTemplate::new(200).set_body_json(json!({
                "request_id": self.request_id,
                "user_code": "ABCD-EFGH",
                "verification_path": "/cli/authorize",
                "verification_path_complete": "/cli/authorize?code=ABCD-EFGH",
                "poll_secret": null,
                "expires_in": 60,
                "interval_seconds": 2
            }))
        }
    }

    Mock::given(method("POST"))
        .and(path("/api/cli/auth/start"))
        .respond_with(StartResponder {
            request_id,
            captured: captured_start_clone,
        })
        .expect(1)
        .mount(&server)
        .await;

    let captured_exchange: Arc<Mutex<Option<Value>>> = Arc::new(Mutex::new(None));
    let captured_exchange_clone = captured_exchange.clone();

    struct ExchangeResponder {
        session_id: Uuid,
        team_id: Uuid,
        captured: Arc<Mutex<Option<Value>>>,
    }

    impl Respond for ExchangeResponder {
        fn respond(&self, req: &Request) -> ResponseTemplate {
            let body: Value = serde_json::from_slice(&req.body).unwrap();
            *self.captured.lock().unwrap() = Some(body);
            ResponseTemplate::new(200).set_body_json(json!({
                "token": TEST_TOKEN,
                "session_id": self.session_id,
                "token_prefix": "test_ses",
                "email": "user@example.com",
                "team_id": self.team_id,
                "team_name": "Example Team",
                "role": "owner",
                "scope": "full",
                "expires_at": "2026-12-05T19:44:00Z"
            }))
        }
    }

    Mock::given(method("POST"))
        .and(path("/api/cli/auth/exchange"))
        .respond_with(ExchangeResponder {
            session_id,
            team_id,
            captured: captured_exchange_clone,
        })
        .expect(1)
        .mount(&server)
        .await;

    // Poll MUST NEVER be called in browser flow!
    Mock::given(method("POST"))
        .and(path("/api/cli/auth/poll"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;

    let base_url = validate_console_url(&server.uri()).unwrap();
    let client = ConsoleClient::new(base_url, None, None, false).unwrap();
    let params = LoginParams {
        device_name: "test-laptop".to_string(),
        scope: AuthScope::Full,
        ttl_seconds: None, // must be omitted on wire
        team_id: Some(team_id),
        quiet: true,
    };

    let captured_start_for_browser = captured_start.clone();
    let expected_verify_prefix = format!("{}/cli/authorize?code=ABCD-EFGH", server.uri());

    let token_resp = run_browser_login(&client, &params, |url| {
        assert_eq!(url, expected_verify_prefix);
        let start_body = captured_start_for_browser
            .lock()
            .unwrap()
            .clone()
            .expect("start body captured");
        let port = start_body["callback_port"].as_u64().unwrap() as u16;
        let state = start_body["state"].as_str().unwrap().to_string();

        // Spawn simulated browser requests: favicon (404), bad state (400), then valid callback (200)
        tokio::spawn(async move {
            let http = reqwest::Client::new();
            let fav = http
                .get(format!("http://127.0.0.1:{port}/favicon.ico"))
                .send()
                .await
                .unwrap();
            assert_eq!(fav.status(), 404);

            let bad = http
                .get(format!(
                    "http://127.0.0.1:{port}/callback?code=evil&state=wrong_state"
                ))
                .send()
                .await
                .unwrap();
            assert_eq!(bad.status(), 400);

            let ok = http
                .get(format!(
                    "http://127.0.0.1:{port}/callback?code=exch_code_xyz&state={state}"
                ))
                .send()
                .await
                .unwrap();
            assert_eq!(ok.status(), 200);
            let html = ok.text().await.unwrap();
            assert!(html.contains("Signed in — close this tab"));
        });
        Ok(())
    })
    .await
    .unwrap();

    assert_eq!(token_resp.token, TEST_TOKEN);
    assert_eq!(token_resp.role.as_deref(), Some("owner"));

    // Verify start request contract
    let start_body = captured_start.lock().unwrap().clone().unwrap();
    assert_eq!(start_body["flow"], "browser");
    assert_eq!(start_body["code_challenge_method"], "S256");
    assert_eq!(start_body["scope"], "full");
    assert!(
        start_body.get("ttl_seconds").is_none(),
        "ttl_seconds must be omitted when --ttl is not passed"
    );
    assert!(start_body["callback_port"].as_u64().is_some());
    assert!(start_body["state"].as_str().unwrap().len() >= 32);

    // Verify exchange request + PKCE S256 match
    let exch_body = captured_exchange.lock().unwrap().clone().unwrap();
    assert_eq!(exch_body["request_id"], request_id.to_string());
    assert_eq!(exch_body["exchange_code"], "exch_code_xyz");
    let verifier = exch_body["code_verifier"].as_str().unwrap();
    let expected_challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    assert_eq!(start_body["code_challenge"], expected_challenge);
}

#[tokio::test]
async fn device_code_flow_polls_202_then_200_saves_0600_and_handles_denied_and_expired() {
    let tmp = TempDir::new().unwrap();
    let server = MockServer::start().await;
    let request_id = Uuid::new_v4();
    let session_id = Uuid::new_v4();
    let team_id = Uuid::parse_str(TEST_TEAM_ID).unwrap();

    let start_captured: Arc<Mutex<Option<Value>>> = Arc::new(Mutex::new(None));
    let start_captured_clone = start_captured.clone();

    struct DeviceStartResponder {
        request_id: Uuid,
        captured: Arc<Mutex<Option<Value>>>,
    }
    impl Respond for DeviceStartResponder {
        fn respond(&self, req: &Request) -> ResponseTemplate {
            let body: Value = serde_json::from_slice(&req.body).unwrap();
            *self.captured.lock().unwrap() = Some(body);
            ResponseTemplate::new(200).set_body_json(json!({
                "request_id": self.request_id,
                "user_code": "WXYZ-2345",
                "verification_path": "/cli/authorize",
                "verification_path_complete": null,
                "poll_secret": "poll_secret_abcdef123456",
                "expires_in": 30,
                "interval_seconds": 0
            }))
        }
    }

    Mock::given(method("POST"))
        .and(path("/api/cli/auth/start"))
        .respond_with(DeviceStartResponder {
            request_id,
            captured: start_captured_clone,
        })
        .expect(1)
        .mount(&server)
        .await;

    // First poll returns 202 pending, second poll returns 200 approved
    let poll_calls = Arc::new(Mutex::new(0u32));
    let poll_calls_clone = poll_calls.clone();
    let poll_captured: Arc<Mutex<Option<Value>>> = Arc::new(Mutex::new(None));
    let poll_captured_clone = poll_captured.clone();

    struct PollResponder {
        calls: Arc<Mutex<u32>>,
        captured: Arc<Mutex<Option<Value>>>,
        session_id: Uuid,
        team_id: Uuid,
    }
    impl Respond for PollResponder {
        fn respond(&self, req: &Request) -> ResponseTemplate {
            let mut count = self.calls.lock().unwrap();
            *count += 1;
            let body: Value = serde_json::from_slice(&req.body).unwrap();
            *self.captured.lock().unwrap() = Some(body);
            if *count == 1 {
                ResponseTemplate::new(202).set_body_json(json!({"status": "authorization_pending"}))
            } else {
                ResponseTemplate::new(200).set_body_json(json!({
                    "status": "approved",
                    "token": TEST_TOKEN,
                    "session_id": self.session_id,
                    "token_prefix": "test_ses",
                    "email": "user@example.com",
                    "team_id": self.team_id,
                    "team_name": "Example Team",
                    "role": "member",
                    "scope": "read_only",
                    "expires_at": "2026-12-05T19:44:00Z"
                }))
            }
        }
    }

    Mock::given(method("POST"))
        .and(path("/api/cli/auth/poll"))
        .respond_with(PollResponder {
            calls: poll_calls_clone,
            captured: poll_captured_clone,
            session_id,
            team_id,
        })
        .expect(2)
        .mount(&server)
        .await;

    // Exchange MUST NEVER be called in device flow!
    Mock::given(method("POST"))
        .and(path("/api/cli/auth/exchange"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;

    let out = river_bin(tmp.path())
        .args([
            "auth",
            "login",
            "--device",
            "--scope",
            "read-only",
            "--ttl",
            "4h",
            "--name",
            "ssh-workstation",
            "--console-url",
            &server.uri(),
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

    // Check stderr displayed bare verification_path + user_code (never ?code=)
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains(&format!("{}/cli/authorize", server.uri())));
    assert!(!stderr.contains("?code="));
    assert!(stderr.contains("WXYZ-2345"));

    // Check stdout JSON
    let body: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(body["email"], "user@example.com");
    assert_eq!(body["scope"], "read_only");
    assert_eq!(body["role"], "member");

    // Verify start & poll request bodies + PKCE S256
    let start_body = start_captured.lock().unwrap().clone().unwrap();
    assert_eq!(start_body["flow"], "device");
    assert!(start_body.get("callback_port").is_none());
    assert!(start_body.get("state").is_none());
    assert_eq!(start_body["scope"], "read_only");
    assert_eq!(start_body["ttl_seconds"], 14400);
    assert_eq!(start_body["device_name"], "ssh-workstation");

    let poll_body = poll_captured.lock().unwrap().clone().unwrap();
    assert_eq!(poll_body["request_id"], request_id.to_string());
    assert_eq!(poll_body["poll_secret"], "poll_secret_abcdef123456");
    let verifier = poll_body["code_verifier"].as_str().unwrap();
    let expected_challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    assert_eq!(start_body["code_challenge"], expected_challenge);

    // Verify 0700 dir and 0600 credentials.toml perms
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let dir_mode = fs::metadata(tmp.path()).unwrap().permissions().mode() & 0o777;
        assert_eq!(dir_mode, 0o700);
        let cred_mode = fs::metadata(tmp.path().join("credentials.toml"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(cred_mode, 0o600);
    }

    // Now test 400 access_denied and 400 expired_token on device poll
    for (err_code, msg) in [
        ("access_denied", "User denied login"),
        ("expired_token", "Code expired"),
    ] {
        let srv = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api/cli/auth/start"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "request_id": Uuid::new_v4(),
                "user_code": "DENY-0001",
                "verification_path": "/cli/authorize",
                "verification_path_complete": null,
                "poll_secret": "poll_secret_2",
                "expires_in": 30,
                "interval_seconds": 0
            })))
            .mount(&srv)
            .await;
        Mock::given(method("POST"))
            .and(path("/api/cli/auth/poll"))
            .respond_with(ResponseTemplate::new(400).set_body_json(json!({
                "error": err_code,
                "message": msg
            })))
            .mount(&srv)
            .await;

        let out = river_bin(tmp.path())
            .args([
                "auth",
                "login",
                "--device",
                "--console-url",
                &srv.uri(),
                "--json",
            ])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(3));
        assert!(out.stdout.is_empty());
        // Last line of stderr is structured JSON error (earlier lines are device-code instructions)
        let stderr_str = String::from_utf8_lossy(&out.stderr);
        let last_line = stderr_str.lines().last().unwrap();
        let err: Value = serde_json::from_str(last_line).unwrap();
        assert_eq!(err["error"]["code"], err_code);
    }
}

#[tokio::test]
async fn exit_codes_0_through_6_and_401_preserves_credentials() {
    let tmp = TempDir::new().unwrap();
    let team_id = Uuid::parse_str(TEST_TEAM_ID).unwrap();

    let cases: &[(u16, i32, &str)] = &[
        (500, 1, "internal_error"),
        (400, 2, "bad_request"),
        (422, 2, "unprocessable"),
        (401, 3, "unauthorized"),
        (403, 3, "insufficient_scope"),
        (404, 4, "not_found"),
        (409, 4, "conflict"),
        (410, 4, "gone"),
        (429, 5, "rate_limited"),
        (503, 6, "service_unavailable"),
        (425, 6, "too_early"),
    ];

    for &(status, expected_exit, code) in cases {
        let server = MockServer::start().await;
        seed_profile(tmp.path(), "default", &server.uri(), TEST_TOKEN, team_id);

        let mut resp = ResponseTemplate::new(status).set_body_json(json!({
            "error": code,
            "message": format!("simulated {status}")
        }));
        if status == 429 {
            resp = resp.insert_header("Retry-After", "17");
        }
        Mock::given(method("GET"))
            .and(path("/api/me"))
            .respond_with(resp)
            .mount(&server)
            .await;

        let out = river_bin(tmp.path())
            .args(["whoami", "--json"])
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(expected_exit),
            "HTTP {status} should exit {expected_exit}"
        );
        assert!(
            out.stdout.is_empty(),
            "stdout must be empty on HTTP {status} in --json mode"
        );
        let err: Value = serde_json::from_slice(&out.stderr).unwrap();
        assert_eq!(err["error"]["code"], code);
        assert_eq!(err["error"]["http_status"], status);
        if status == 429 {
            assert_eq!(err["error"]["retry_after_seconds"], 17);
        }

        // Verify 401 NEVER deletes stored credentials!
        if status == 401 {
            let store = CredentialsStore::load(tmp.path()).unwrap();
            assert_eq!(
                store.profiles["default"].token, TEST_TOKEN,
                "401 must NEVER auto-delete credentials.toml"
            );
        }
    }
}

#[tokio::test]
async fn unavailable_cells_header_warns_to_stderr_while_stdout_stays_valid_json() {
    let tmp = TempDir::new().unwrap();
    let server = MockServer::start().await;
    let team_id = Uuid::parse_str(TEST_TEAM_ID).unwrap();
    seed_profile(tmp.path(), "default", &server.uri(), TEST_TOKEN, team_id);

    Mock::given(method("POST"))
        .and(path("/api/keys/query"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("x-river-unavailable-cells", "cell-east,cell-west")
                .set_body_json(json!({
                    "keys": [],
                    "next_cursor": null
                })),
        )
        .mount(&server)
        .await;

    let out = river_bin(tmp.path())
        .args(["keys", "list", "--json"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let stdout_json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(stdout_json["keys"], json!([]));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("cell-east,cell-west"));
}

#[tokio::test]
async fn no_input_destructive_guards_and_auth_token_tty_guard() {
    let tmp = TempDir::new().unwrap();
    let server = MockServer::start().await;
    let team_id = Uuid::parse_str(TEST_TEAM_ID).unwrap();
    let key_id = Uuid::new_v4();
    let sess_id = Uuid::new_v4();
    seed_profile(tmp.path(), "default", &server.uri(), TEST_TOKEN, team_id);

    // Non-TTY `auth token` without --yes must refuse (exit 2) and print NOTHING to stdout
    let out = river_bin(tmp.path())
        .args(["auth", "token"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());

    // `auth token --yes` prints the token
    let out = river_bin(tmp.path())
        .args(["auth", "token", "--yes"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), TEST_TOKEN);

    // Destructive commands without --yes under RIVER_NO_INPUT=1 fail with exit code 2
    for args in [
        vec!["keys", "revoke", &key_id.to_string()],
        vec!["keys", "delete", &key_id.to_string()],
        vec!["auth", "sessions", "revoke", &sess_id.to_string()],
    ] {
        let out = river_bin(tmp.path())
            .env("RIVER_NO_INPUT", "1")
            .args(&args)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(2), "expected exit 2 for {args:?}");
    }
    assert_eq!(server.received_requests().await.unwrap().len(), 0);

    // With --yes, all three execute cleanly
    Mock::given(method("POST"))
        .and(path(format!("/api/keys/{key_id}/revoke")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": key_id,
            "key_prefix": "abc12345",
            "name": "old-key",
            "description": null,
            "owner_email": "user@example.com",
            "created_at": "2026-12-01T00:00:00Z",
            "last_used_at": null,
            "expires_at": null,
            "is_active": false
        })))
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("DELETE"))
        .and(path(format!("/api/keys/{key_id}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"deleted": true})))
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path(format!("/api/cli/sessions/{sess_id}/revoke")))
        .respond_with(ResponseTemplate::new(204))
        .expect(1)
        .mount(&server)
        .await;

    for args in [
        vec!["keys", "revoke", &key_id.to_string(), "--yes", "--json"],
        vec!["keys", "delete", &key_id.to_string(), "--yes", "--json"],
        vec![
            "auth",
            "sessions",
            "revoke",
            &sess_id.to_string(),
            "--yes",
            "--json",
        ],
    ] {
        let out = river_bin(tmp.path())
            .env("RIVER_NO_INPUT", "1")
            .args(&args)
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(0),
            "expected exit 0 for {args:?}, stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

#[tokio::test]
async fn mvp_commands_wire_contract_json_fields_jsonl_and_verbose_redaction() {
    let tmp = TempDir::new().unwrap();
    let server = MockServer::start().await;
    let team_id = Uuid::parse_str(TEST_TEAM_ID).unwrap();
    let session_id = Uuid::new_v4();
    let key1 = Uuid::new_v4();
    let key2 = Uuid::new_v4();
    seed_profile(tmp.path(), "default", &server.uri(), TEST_TOKEN, team_id);

    // GET /api/me
    Mock::given(method("GET"))
        .and(path("/api/me"))
        .and(header("authorization", format!("Bearer {TEST_TOKEN}")))
        .and(header("x-river-team", team_id.to_string()))
        .respond_with(ResponseTemplate::new(200).set_body_json(sample_me_json(team_id, session_id)))
        .mount(&server)
        .await;

    // 1. whoami --fields + -v redaction check
    let out = river_bin(tmp.path())
        .args(["whoami", "--fields", "email,cli_session.role", "-v"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let val: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(
        val,
        json!({"email": "user@example.com", "cli_session": {"role": "admin"}})
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("[REDACTED]"));
    assert!(
        !stderr.contains(TEST_TOKEN),
        "verbose output MUST NEVER print bearer token"
    );

    // 2. auth status
    let out = river_bin(tmp.path())
        .args(["auth", "status", "--json"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let val: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(val["authenticated"], true);
    assert_eq!(val["team_id"], team_id.to_string());

    // 3. auth sessions list --all --jsonl
    Mock::given(method("GET"))
        .and(path("/api/cli/sessions"))
        .and(query_param("all", "true"))
        .and(header("x-river-team", team_id.to_string()))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "sessions": [{
                "id": session_id,
                "token_prefix": "test_ses",
                "email": "user@example.com",
                "team_id": team_id,
                "device_name": "macbook",
                "os": "macos",
                "arch": "aarch64",
                "cli_version": "0.1.0",
                "scope": "full",
                "created_ip": "127.0.0.1",
                "last_ip": "127.0.0.1",
                "created_at": "2026-12-04T00:00:00Z",
                "last_used_at": "2026-12-04T01:00:00Z",
                "expires_at": "2026-12-05T00:00:00Z",
                "revoked_at": null,
                "is_current": true
            }]
        })))
        .mount(&server)
        .await;

    let out = river_bin(tmp.path())
        .args([
            "auth",
            "sessions",
            "list",
            "--all",
            "--jsonl",
            "--fields",
            "id,is_current",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let lines: Vec<&str> = std::str::from_utf8(&out.stdout).unwrap().lines().collect();
    assert_eq!(lines.len(), 1);
    let line_val: Value = serde_json::from_str(lines[0]).unwrap();
    assert_eq!(line_val, json!({"id": session_id, "is_current": true}));

    // 4. keys list --fields + --jsonl
    Mock::given(method("POST"))
        .and(path("/api/keys/query"))
        .and(header("x-river-team", team_id.to_string()))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "keys": [
                {
                    "id": key1,
                    "key_prefix": "pref0001",
                    "name": "ci-one",
                    "description": null,
                    "owner_email": "user@example.com",
                    "created_at": "2026-12-01T00:00:00Z",
                    "last_used_at": null,
                    "expires_at": null,
                    "is_active": true
                },
                {
                    "id": key2,
                    "key_prefix": "pref0002",
                    "name": "ci-two",
                    "description": "desc",
                    "owner_email": "user@example.com",
                    "created_at": "2026-12-02T00:00:00Z",
                    "last_used_at": null,
                    "expires_at": null,
                    "is_active": false
                }
            ],
            "next_cursor": "cur_next"
        })))
        .mount(&server)
        .await;

    let out = river_bin(tmp.path())
        .args(["keys", "list", "--fields", "id,name"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let val: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(val["next_cursor"], "cur_next");
    assert_eq!(
        val["keys"],
        json!([{"id": key1, "name": "ci-one"}, {"id": key2, "name": "ci-two"}])
    );

    let out = river_bin(tmp.path())
        .args([
            "keys",
            "list",
            "--jsonl",
            "--fields",
            "key_prefix,is_active",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let lines: Vec<Value> = std::str::from_utf8(&out.stdout)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(
        lines,
        vec![
            json!({"key_prefix": "pref0001", "is_active": true}),
            json!({"key_prefix": "pref0002", "is_active": false}),
        ]
    );

    // 5. keys get + keys create --wait
    Mock::given(method("GET"))
        .and(path(format!("/api/keys/{key1}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": key1,
            "key_prefix": "pref0001",
            "name": "ci-one",
            "description": null,
            "owner_email": "user@example.com",
            "created_at": "2026-12-01T00:00:00Z",
            "last_used_at": null,
            "expires_at": null,
            "is_active": true
        })))
        .mount(&server)
        .await;

    let out = river_bin(tmp.path())
        .args(["keys", "get", &key1.to_string(), "--json"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));

    // keys create is removed from CLI (minting durable API keys is browser-only on Console)
    let out = river_bin(tmp.path())
        .args(["keys", "create", "--name", "new-ci", "--json"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));

    // 6. billing balance, account, pricing, pricing --public (NO auth header!), alerts get & set
    Mock::given(method("GET"))
        .and(path("/api/billing/balance"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "team_id": team_id,
            "balance_micro_usd": 42_500_000,
            "balance_usd": 42.5,
            "credit_limit_micro_usd": 0,
            "credit_limit_usd": 0.0,
            "held_micro_usd": 500_000,
            "held_usd": 0.5,
            "available_micro_usd": 42_000_000,
            "available_usd": 42.0,
            "status": "active",
            "balance_updated_at": "2026-12-04T00:00:00Z"
        })))
        .mount(&server)
        .await;

    let out = river_bin(tmp.path())
        .args(["billing", "balance", "--fields", "available_usd,status"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let val: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(val, json!({"available_usd": 42.0, "status": "active"}));

    Mock::given(method("GET"))
        .and(path("/api/billing/account"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "owner_email": format!("team:{team_id}"),
            "balance_micro_usd": 42_500_000,
            "balance_usd": 42.5,
            "credit_limit_micro_usd": 0,
            "credit_limit_usd": 0.0,
            "status": "active",
            "low_balance_threshold_micro_usd": 10_000_000,
            "low_balance_threshold_usd": 10.0,
            "created_at": "2026-11-01T00:00:00Z",
            "updated_at": "2026-12-04T00:00:00Z"
        })))
        .mount(&server)
        .await;

    let out = river_bin(tmp.path())
        .args(["billing", "account", "--json"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));

    Mock::given(method("GET"))
        .and(path("/api/usage/pricing"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "models": [{
                "model_name": "test-model-v1",
                "event_type": "inference",
                "prompt_price_per_million": 0.5,
                "completion_price_per_million": 1.5,
                "training_price_per_million": 0.0,
                "cached_prompt_price_per_million": 0.1,
                "price_per_unit": null
            }],
            "storage": { "usd_per_gb_month": 0.02 }
        })))
        .mount(&server)
        .await;

    let out = river_bin(tmp.path())
        .args(["billing", "pricing", "--json"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));

    // Public pricing must NOT send Authorization
    Mock::given(method("GET"))
        .and(path("/api/public/pricing"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "inference": [{
                "model": "test-model-v1",
                "input": 0.5,
                "cached_input": 0.1,
                "output": 1.5
            }],
            "training_and_sampling": [],
            "full_weight": []
        })))
        .mount(&server)
        .await;

    // Also confirm no Authorization header on /api/public/pricing
    let out = river_bin(tmp.path())
        .args(["billing", "pricing", "--public", "--json"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let reqs = server.received_requests().await.unwrap();
    let pub_req = reqs
        .iter()
        .find(|r| r.url.path() == "/api/public/pricing")
        .unwrap();
    assert!(
        pub_req.headers.get("authorization").is_none(),
        "/api/public/pricing must not receive Authorization header"
    );

    Mock::given(method("GET"))
        .and(path("/api/billing/low-balance-alert"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "available": true,
            "enabled": false,
            "threshold_usd": null,
            "state": null,
            "last_alerted_at": null,
            "limits": { "min_threshold_usd": 1.0, "max_threshold_usd": 10000.0 }
        })))
        .mount(&server)
        .await;

    let out = river_bin(tmp.path())
        .args(["billing", "alerts", "get", "--json"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));

    Mock::given(method("PUT"))
        .and(path("/api/billing/low-balance-alert"))
        .and(body_json(json!({
            "enabled": true,
            "threshold_cents": 2550
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "available": true,
            "enabled": true,
            "threshold_usd": 25.5,
            "state": "armed",
            "last_alerted_at": null,
            "limits": { "min_threshold_usd": 1.0, "max_threshold_usd": 10000.0 }
        })))
        .mount(&server)
        .await;

    let out = river_bin(tmp.path())
        .args([
            "billing",
            "alerts",
            "set",
            "--enable",
            "--threshold-usd",
            "25.50",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));

    Mock::given(method("PUT"))
        .and(path("/api/billing/low-balance-alert"))
        .and(body_json(json!({
            "enabled": false,
            "threshold_cents": null
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "available": true,
            "enabled": false,
            "threshold_usd": null,
            "state": null,
            "last_alerted_at": null,
            "limits": { "min_threshold_usd": 1.0, "max_threshold_usd": 10000.0 }
        })))
        .mount(&server)
        .await;

    let out = river_bin(tmp.path())
        .args(["billing", "alerts", "set", "--disable", "--json"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));

    // 7. teams get
    Mock::given(method("GET"))
        .and(path(format!("/api/teams/{team_id}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": team_id,
            "name": "Example Team",
            "created_by_email": "owner@example.com",
            "created_at": "2026-10-01T00:00:00Z",
            "updated_at": "2026-12-01T00:00:00Z",
            "role": "admin",
            "cli_auth_enabled": true,
            "members": [{ "member_email": "user@example.com", "role": "admin" }],
            "pending_invitations": []
        })))
        .mount(&server)
        .await;

    let out = river_bin(tmp.path())
        .args(["teams", "get", "--fields", "id,name,cli_auth_enabled"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let val: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(
        val,
        json!({"id": team_id, "name": "Example Team", "cli_auth_enabled": true})
    );

    // 8. river api with -f, -F @file, -H, and --include
    let note_path = tmp.path().join("note.txt");
    fs::write(&note_path, "hello from file").unwrap();

    Mock::given(method("POST"))
        .and(path("/api/custom/echo"))
        .and(header("x-custom", "yes"))
        .and(header_exists("authorization"))
        .and(body_json(json!({
            "raw": "123",
            "count": 42,
            "flag": true,
            "note": "hello from file"
        })))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("x-echo", "ok")
                .set_body_json(json!({"ok": true})),
        )
        .mount(&server)
        .await;

    let out = river_bin(tmp.path())
        .args([
            "api",
            "/api/custom/echo",
            "-f",
            "raw=123",
            "-F",
            "count=42",
            "-F",
            "flag=true",
            "-F",
            &format!("note=@{}", note_path.display()),
            "-H",
            "X-Custom: yes",
            "--include",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.starts_with("HTTP/1.1 200 OK"));
    assert!(stdout.contains("x-echo: ok"));
    assert!(stdout.contains("\"ok\":true"));

    // 9. context show, list, set-profile + completions
    let out = river_bin(tmp.path())
        .args(["context", "show", "--json"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));

    let out = river_bin(tmp.path())
        .args(["context", "list", "--json"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));

    let out = river_bin(tmp.path())
        .args([
            "context",
            "set-profile",
            "staging",
            "--console-url",
            "https://console.example.com",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let val: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(val["active_profile"], "staging");
    assert_eq!(val["console_url"], "https://console.example.com");

    for shell in ["bash", "zsh", "fish", "powershell"] {
        let out = river_bin(tmp.path())
            .args(["completions", shell])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(0), "completions failed for {shell}");
        assert!(!out.stdout.is_empty());
    }

    // 10. auth logout current + revoke-all
    Mock::given(method("POST"))
        .and(path("/api/cli/sessions/current/revoke"))
        .respond_with(ResponseTemplate::new(204))
        .expect(1)
        .mount(&server)
        .await;

    let out = river_bin(tmp.path())
        .args(["auth", "logout", "--profile", "default", "--json"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let store = CredentialsStore::load(tmp.path()).unwrap();
    assert!(!store.profiles.contains_key("default"));

    // Re-seed and test --all
    seed_profile(tmp.path(), "default", &server.uri(), TEST_TOKEN, team_id);
    Mock::given(method("POST"))
        .and(path("/api/cli/sessions/revoke-all"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"revoked_count": 3})))
        .expect(1)
        .mount(&server)
        .await;

    let out = river_bin(tmp.path())
        .args(["auth", "logout", "--all", "--profile", "default", "--json"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let val: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(val["revoked_count"], 3);
}

#[tokio::test]
async fn login_with_token_logout_401_preserves_creds_and_human_renderers_work() {
    let tmp = TempDir::new().unwrap();
    let server = MockServer::start().await;
    let team_id = Uuid::parse_str(TEST_TEAM_ID).unwrap();
    let session_id = Uuid::new_v4();

    Mock::given(method("GET"))
        .and(path("/api/me"))
        .and(header("authorization", format!("Bearer {TEST_TOKEN}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(sample_me_json(team_id, session_id)))
        .mount(&server)
        .await;

    // 1. Login via --with-token stdin
    let out = river_bin(tmp.path())
        .args([
            "auth",
            "login",
            "--with-token",
            "--console-url",
            &server.uri(),
        ])
        .write_stdin(format!("{TEST_TOKEN}\n"))
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("user@example.com"));
    assert!(stdout.contains("Example Team"));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let cred_mode = fs::metadata(tmp.path().join("credentials.toml"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(cred_mode, 0o600);
    }

    // 2. Human-mode `whoami`, `auth status`, `context show`, `context list`
    for args in [
        vec!["whoami"],
        vec!["auth", "status"],
        vec!["context", "show"],
        vec!["context", "list"],
    ] {
        let out = river_bin(tmp.path()).args(&args).output().unwrap();
        assert_eq!(out.status.code(), Some(0), "human mode failed for {args:?}");
        assert!(!out.stdout.is_empty());
    }

    // 3. `river api --input -` and `river api -X GET -f foo=bar`
    Mock::given(method("POST"))
        .and(path("/api/custom/stdin"))
        .and(body_json(json!({"from": "stdin"})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"received": true})))
        .mount(&server)
        .await;

    let out = river_bin(tmp.path())
        .args(["api", "/api/custom/stdin", "--input", "-", "--json"])
        .write_stdin(r#"{"from":"stdin"}"#)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let val: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(val["received"], true);

    Mock::given(method("GET"))
        .and(path("/api/custom/search"))
        .and(query_param("q", "hello"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"items": []})))
        .mount(&server)
        .await;

    let out = river_bin(tmp.path())
        .args(["api", "/api/custom/search", "-X", "GET", "-f", "q=hello"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));

    // 4. `auth logout` receiving 401 MUST preserve credentials.toml and hint `--local`
    Mock::given(method("POST"))
        .and(path("/api/cli/sessions/current/revoke"))
        .respond_with(ResponseTemplate::new(401).set_body_json(json!({
            "error": "unauthorized",
            "message": "Session expired"
        })))
        .mount(&server)
        .await;

    let out = river_bin(tmp.path())
        .args(["auth", "logout", "--json"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(3));
    let err: Value = serde_json::from_slice(&out.stderr).unwrap();
    assert!(err["error"]["hint"].as_str().unwrap().contains("--local"));
    let store = CredentialsStore::load(tmp.path()).unwrap();
    assert!(
        store.profiles.contains_key("default"),
        "401 on logout must NOT delete stored credentials"
    );

    // 5. `auth logout --local` explicitly removes local creds without network call
    let out = river_bin(tmp.path())
        .args(["auth", "logout", "--local", "--json"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let store = CredentialsStore::load(tmp.path()).unwrap();
    assert!(!store.profiles.contains_key("default"));
}

#[tokio::test]
async fn api_typed_fields_do_not_collide_with_global_output_fields() {
    let tmp = TempDir::new().unwrap();
    let server = MockServer::start().await;
    let team_id = Uuid::parse_str(TEST_TEAM_ID).unwrap();
    seed_profile(tmp.path(), "default", &server.uri(), TEST_TOKEN, team_id);

    Mock::given(method("POST"))
        .and(path("/api/keys/query"))
        .and(body_json(json!({"limit": 10})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "keys": [{"id": "k1", "name": "ci-key"}],
            "next_cursor": null
        })))
        .mount(&server)
        .await;

    // Without `--include` or `--fields`, `-F limit=10` MUST NOT project output to `{}`.
    let out = river_bin(tmp.path())
        .args(["api", "/api/keys/query", "-F", "limit=10"])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let val: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(val["keys"][0]["id"], "k1");
    assert_eq!(val["keys"][0]["name"], "ci-key");

    // Combining `-F limit=10` with global `--fields keys` works independently (projects top-level `keys`, drops `next_cursor`).
    let out = river_bin(tmp.path())
        .args([
            "api",
            "/api/keys/query",
            "-F",
            "limit=10",
            "--fields",
            "keys",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let val: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(val, json!({"keys": [{"id": "k1", "name": "ci-key"}]}));
}

#[tokio::test]
async fn keys_create_removed_expired_status_and_limit_validation() {
    let tmp = TempDir::new().unwrap();
    let server = MockServer::start().await;
    let team_id = Uuid::parse_str(TEST_TEAM_ID).unwrap();
    seed_profile(tmp.path(), "default", &server.uri(), TEST_TOKEN, team_id);

    // `keys create` is omitted from the CLI and sends zero HTTP requests.
    Mock::given(method("POST"))
        .and(path("/api/keys"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;
    let out = river_bin(tmp.path())
        .args(["keys", "create", "--name", "blocked", "--json"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let err: Value = serde_json::from_slice(&out.stderr).unwrap();
    assert_eq!(err["error"]["code"], "invalid_arguments");

    // `keys list --limit` validates 1..=200 client-side before touching network.
    Mock::given(method("POST"))
        .and(path("/api/keys/query"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "keys": [
                {
                    "id": "00000000-0000-4000-8000-000000000101",
                    "key_prefix": "exp12345",
                    "name": "expired-key",
                    "description": null,
                    "owner_email": "user@example.com",
                    "created_at": "2020-01-01T00:00:00Z",
                    "last_used_at": null,
                    "expires_at": "2020-02-01T00:00:00Z",
                    "is_active": true
                },
                {
                    "id": "00000000-0000-4000-8000-000000000102",
                    "key_prefix": "revoked1",
                    "name": "revoked-key",
                    "description": null,
                    "owner_email": "user@example.com",
                    "created_at": "2020-01-01T00:00:00Z",
                    "last_used_at": null,
                    "expires_at": "2020-02-01T00:00:00Z",
                    "is_active": false
                }
            ],
            "next_cursor": "cur_keys_2"
        })))
        .expect(2)
        .mount(&server)
        .await;

    for bad_limit in ["0", "201", "999"] {
        let out = river_bin(tmp.path())
            .args(["keys", "list", "--limit", bad_limit, "--json"])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(2));
        let err: Value = serde_json::from_slice(&out.stderr).unwrap();
        assert_eq!(err["error"]["code"], "invalid_limit");
        assert!(err["error"]["http_status"].is_null());
    }

    // `keys list` human output marks expired key as `expired`, while JSON keeps `is_active: true`.
    let out = river_bin(tmp.path())
        .args(["keys", "list"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let list_human = String::from_utf8(out.stdout).unwrap();
    assert!(
        list_human.contains("expired-key") && list_human.contains("expired"),
        "{list_human}"
    );
    assert!(
        list_human.contains("revoked-key") && list_human.contains("revoked"),
        "{list_human}"
    );

    let out = river_bin(tmp.path())
        .args(["keys", "list", "--json"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let list_json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(list_json["keys"][0]["is_active"], true);

    // `keys get` shows `Status:      expired` and normalized timestamp (no fractional seconds/+00:00).
    let expired_id = "00000000-0000-4000-8000-000000000101";
    Mock::given(method("GET"))
        .and(path(format!("/api/keys/{expired_id}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": expired_id,
            "key_prefix": "exp12345",
            "name": "expired-key",
            "description": null,
            "owner_email": "user@example.com",
            "created_at": "2020-01-01T00:00:00.500Z",
            "last_used_at": null,
            "expires_at": "2020-02-01T19:20:30.500Z",
            "is_active": true
        })))
        .mount(&server)
        .await;

    let out = river_bin(tmp.path())
        .args(["keys", "get", expired_id])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let get_human = String::from_utf8(out.stdout).unwrap();
    assert!(get_human.contains("Status:      expired"), "{get_human}");
    assert!(
        get_human.contains("Expires At:  2020-02-01 19:20:30 UTC"),
        "{get_human}"
    );
    assert!(!get_human.contains(".500"), "{get_human}");
}

#[test]
fn malformed_credentials_toml_never_leaks_secret_to_stderr() {
    let tmp = TempDir::new().unwrap();
    let secret = "rvcli_supersecret_do_not_leak_9876543210";
    // Malformed TOML line containing a real-looking secret token
    fs::write(
        tmp.path().join("credentials.toml"),
        format!("[profiles.default]\ntoken = \"{secret}\norigin = \"https://console.river.ai\"\n"),
    )
    .unwrap();

    let out = river_bin(tmp.path())
        .args(["whoami", "--json"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(3));
    assert!(out.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !stderr.contains(secret),
        "malformed credentials.toml error must never leak session token to stderr: {stderr}"
    );
    let err: Value = serde_json::from_str(&stderr).unwrap();
    assert_eq!(err["error"]["code"], "invalid_credentials_file");
}

#[tokio::test]
async fn null_team_name_from_api_me_works_across_with_token_whoami_and_status() {
    let tmp = TempDir::new().unwrap();
    let server = MockServer::start().await;
    let team_id = Uuid::parse_str(TEST_TEAM_ID).unwrap();
    let session_id = Uuid::new_v4();

    Mock::given(method("GET"))
        .and(path("/api/me"))
        .and(header("authorization", format!("Bearer {TEST_TOKEN}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "email": "user@example.com",
            "name": "Dev User",
            "picture": null,
            "authenticated": true,
            "authorized": true,
            "cli_session": {
                "session_id": session_id,
                "token_prefix": "12345678",
                "team_id": team_id,
                "team_name": null,
                "role": "owner",
                "scope": "full",
                "expires_at": "2026-12-05T19:45:00Z"
            }
        })))
        .mount(&server)
        .await;

    // 1. `auth login --with-token` saves credentials even when `team_name` is null
    let out = river_bin(tmp.path())
        .args([
            "auth",
            "login",
            "--with-token",
            "--console-url",
            &server.uri(),
            "--json",
        ])
        .write_stdin(format!("{TEST_TOKEN}\n"))
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let login_val: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(login_val["team_name"].is_null());
    assert_eq!(login_val["team_id"], team_id.to_string());

    let store = CredentialsStore::load(tmp.path()).unwrap();
    let saved = store.profiles.get("default").unwrap();
    assert_eq!(saved.team_id, Some(team_id));
    assert_eq!(saved.team_name, None);

    // 2. `whoami` (human + JSON) succeeds when `team_name` is null
    let out = river_bin(tmp.path()).args(["whoami"]).output().unwrap();
    assert_eq!(out.status.code(), Some(0));
    let human = String::from_utf8_lossy(&out.stdout);
    assert!(human.contains(&team_id.to_string()));

    let out = river_bin(tmp.path())
        .args(["whoami", "--json"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let whoami_val: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(whoami_val["cli_session"]["team_name"].is_null());

    // 3. `auth status` (human + JSON) succeeds when `team_name` is null
    let out = river_bin(tmp.path())
        .args(["auth", "status"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let status_human = String::from_utf8_lossy(&out.stdout);
    assert!(status_human.contains(&team_id.to_string()));

    let out = river_bin(tmp.path())
        .args(["auth", "status", "--json"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let status_val: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(status_val["team_name"].is_null());
    assert_eq!(status_val["team_id"], team_id.to_string());
}

#[tokio::test]
async fn browser_loopback_callback_handles_split_tcp_writes() {
    use river_cli::auth_flow::{AuthScope, LoginParams, run_browser_login};
    use river_cli::client::ConsoleClient;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    let server = MockServer::start().await;
    let request_id = Uuid::new_v4();
    let session_id = Uuid::new_v4();
    let team_id = Uuid::parse_str(TEST_TEAM_ID).unwrap();

    let captured_port_state = Arc::new(Mutex::new(None::<(u16, String)>));
    let cap_clone = Arc::clone(&captured_port_state);

    Mock::given(method("POST"))
        .and(path("/api/cli/auth/start"))
        .respond_with(move |req: &wiremock::Request| {
            let body: Value = serde_json::from_slice(&req.body).unwrap();
            let port = body["callback_port"].as_u64().unwrap() as u16;
            let state = body["state"].as_str().unwrap().to_string();
            *cap_clone.lock().unwrap() = Some((port, state));
            ResponseTemplate::new(200).set_body_json(json!({
                "request_id": request_id,
                "user_code": "SPLT-1234",
                "verification_path": "/cli/authorize",
                "verification_path_complete": "/cli/authorize?code=SPLT-1234",
                "poll_secret": null,
                "expires_in": 300,
                "interval_seconds": 2
            }))
        })
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/api/cli/auth/exchange"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "token": TEST_TOKEN,
            "session_id": session_id,
            "token_prefix": "12345678",
            "email": "user@example.com",
            "team_id": team_id,
            "team_name": "Split Team",
            "role": "owner",
            "scope": "full",
            "expires_at": "2026-12-05T19:45:00Z"
        })))
        .mount(&server)
        .await;

    let base_url = url::Url::parse(&server.uri()).unwrap();
    let client = ConsoleClient::new(base_url, None, None, false).unwrap();
    let params = LoginParams {
        device_name: "split-test".to_string(),
        scope: AuthScope::Full,
        ttl_seconds: None,
        team_id: Some(team_id),
        quiet: true,
    };

    let cap_for_browser = Arc::clone(&captured_port_state);
    let resp = run_browser_login(&client, &params, move |_url| {
        let (port, state) = cap_for_browser.lock().unwrap().clone().unwrap();
        tokio::spawn(async move {
            let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            // Deliver the request line across multiple fragmented TCP writes.
            let full_req = format!(
                "GET /callback?code=exch_split_ok&state={state} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"
            );
            for chunk in full_req.as_bytes().chunks(7) {
                stream.write_all(chunk).await.unwrap();
                stream.flush().await.unwrap();
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
            let mut resp_buf = [0u8; 256];
            let n = stream.read(&mut resp_buf).await.unwrap();
            let resp_str = String::from_utf8_lossy(&resp_buf[..n]);
            assert!(resp_str.starts_with("HTTP/1.1 200 OK"));
        });
        Ok(())
    })
    .await
    .unwrap();

    assert_eq!(resp.token, TEST_TOKEN);
    assert_eq!(resp.team_id, Some(team_id));
}

#[tokio::test]
async fn cli_auth_404_returns_actionable_cli_auth_unavailable_error() {
    use river_cli::auth_flow::{AuthScope, LoginParams, run_browser_login, run_device_login};
    use river_cli::client::ConsoleClient;
    use river_cli::error::ExitCode;

    let tmp = TempDir::new().unwrap();

    // 1. Subprocess `river auth login --device` when `/api/cli/auth/start` returns 404
    // (both JSON envelope and human stderr output).
    {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api/cli/auth/start"))
            .respond_with(ResponseTemplate::new(404).set_body_json(json!({
                "error": "not_found",
                "message": "API route not found"
            })))
            .mount(&server)
            .await;

        let out = river_bin(tmp.path())
            .args([
                "auth",
                "login",
                "--device",
                "--console-url",
                &server.uri(),
                "--json",
            ])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(4));
        assert!(out.stdout.is_empty());
        let err_env: Value = serde_json::from_slice(&out.stderr).unwrap();
        assert_eq!(err_env["error"]["code"], "cli_auth_unavailable");
        assert_eq!(err_env["error"]["http_status"], 404);
        assert!(err_env["error"]["retry_after_seconds"].is_null());
        let msg = err_env["error"]["message"].as_str().unwrap();
        assert!(msg.contains("CLI login isn't available on this Console"));
        assert!(msg.contains(&server.uri()));
        let hint = err_env["error"]["hint"].as_str().unwrap();
        assert!(hint.contains("--console-url"));
        assert!(hint.contains("river context set-profile"));

        let out = river_bin(tmp.path())
            .args(["auth", "login", "--device", "--console-url", &server.uri()])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(4));
        assert!(out.stdout.is_empty());
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("CLI login isn't available on this Console"));
        assert!(stderr.contains("HTTP 404 (cli_auth_unavailable)"));
        assert!(stderr.contains("--console-url"));
        assert!(stderr.contains("river context set-profile"));
    }

    // 2. Browser flow: `/api/cli/auth/start` 404 -> cli_auth_unavailable.
    {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api/cli/auth/start"))
            .respond_with(ResponseTemplate::new(404).set_body_json(json!({
                "error": "not_found",
                "message": "CLI authentication is not enabled"
            })))
            .mount(&server)
            .await;

        let base_url = url::Url::parse(&server.uri()).unwrap();
        let client = ConsoleClient::new(base_url, None, None, false).unwrap();
        let params = LoginParams {
            device_name: "browser-404".to_string(),
            scope: AuthScope::Full,
            ttl_seconds: None,
            team_id: None,
            quiet: true,
        };
        let err = run_browser_login(&client, &params, |_| Ok(()))
            .await
            .unwrap_err();
        assert_eq!(err.exit_code, ExitCode::NotFoundOrConflict);
        assert_eq!(err.code, "cli_auth_unavailable");
        assert_eq!(err.http_status, Some(404));
        assert!(err.message.contains(&server.uri()));
        assert!(
            err.hint
                .as_deref()
                .unwrap_or("")
                .contains("river context set-profile")
        );
    }

    // 3. Browser flow: `/api/cli/auth/exchange` 404 -> cli_auth_unavailable.
    {
        let server = MockServer::start().await;
        let request_id = Uuid::new_v4();
        let captured = Arc::new(Mutex::new(None::<(u16, String)>));
        let cap_clone = Arc::clone(&captured);

        Mock::given(method("POST"))
            .and(path("/api/cli/auth/start"))
            .respond_with(move |req: &wiremock::Request| {
                let body: Value = serde_json::from_slice(&req.body).unwrap();
                let port = body["callback_port"].as_u64().unwrap() as u16;
                let state = body["state"].as_str().unwrap().to_string();
                *cap_clone.lock().unwrap() = Some((port, state));
                ResponseTemplate::new(200).set_body_json(json!({
                    "request_id": request_id,
                    "user_code": "EXCH-4040",
                    "verification_path": "/cli/authorize",
                    "verification_path_complete": "/cli/authorize?code=EXCH-4040",
                    "poll_secret": null,
                    "expires_in": 300,
                    "interval_seconds": 2
                }))
            })
            .mount(&server)
            .await;

        Mock::given(method("POST"))
            .and(path("/api/cli/auth/exchange"))
            .respond_with(ResponseTemplate::new(404).set_body_json(json!({
                "error": "not_found",
                "message": "CLI authentication is not enabled"
            })))
            .mount(&server)
            .await;

        let base_url = url::Url::parse(&server.uri()).unwrap();
        let client = ConsoleClient::new(base_url, None, None, false).unwrap();
        let params = LoginParams {
            device_name: "exchange-404".to_string(),
            scope: AuthScope::Full,
            ttl_seconds: None,
            team_id: None,
            quiet: true,
        };
        let cap_for_browser = Arc::clone(&captured);
        let err = run_browser_login(&client, &params, move |_| {
            let (port, state) = cap_for_browser.lock().unwrap().clone().unwrap();
            tokio::spawn(async move {
                let cb = format!("http://127.0.0.1:{port}/callback?code=exch_code&state={state}");
                let _ = reqwest::get(cb).await;
            });
            Ok(())
        })
        .await
        .unwrap_err();
        assert_eq!(err.exit_code, ExitCode::NotFoundOrConflict);
        assert_eq!(err.code, "cli_auth_unavailable");
        assert_eq!(err.http_status, Some(404));
        assert!(err.message.contains(&server.uri()));
    }

    // 4. Device flow: `/api/cli/auth/poll` 404 -> cli_auth_unavailable.
    {
        let server = MockServer::start().await;
        let request_id = Uuid::new_v4();

        Mock::given(method("POST"))
            .and(path("/api/cli/auth/start"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "request_id": request_id,
                "user_code": "POLL-4040",
                "verification_path": "/cli/authorize",
                "verification_path_complete": null,
                "poll_secret": "poll_secret_value_for_404_test",
                "expires_in": 300,
                "interval_seconds": 0
            })))
            .mount(&server)
            .await;

        Mock::given(method("POST"))
            .and(path("/api/cli/auth/poll"))
            .respond_with(ResponseTemplate::new(404).set_body_json(json!({
                "error": "not_found",
                "message": "CLI authentication is not enabled"
            })))
            .mount(&server)
            .await;

        let base_url = url::Url::parse(&server.uri()).unwrap();
        let client = ConsoleClient::new(base_url, None, None, false).unwrap();
        let params = LoginParams {
            device_name: "poll-404".to_string(),
            scope: AuthScope::Full,
            ttl_seconds: None,
            team_id: None,
            quiet: true,
        };
        let err = run_device_login(&client, &params).await.unwrap_err();
        assert_eq!(err.exit_code, ExitCode::NotFoundOrConflict);
        assert_eq!(err.code, "cli_auth_unavailable");
        assert_eq!(err.http_status, Some(404));
        assert!(err.message.contains(&server.uri()));
        assert!(err.hint.as_deref().unwrap_or("").contains("--console-url"));
    }
}

#[tokio::test]
async fn broken_pipe_exits_cleanly_without_panic() {
    use std::io::Read;
    use std::process::{Command as StdCommand, Stdio};

    let tmp = TempDir::new().unwrap();
    let exe = std::path::absolute(env!("CARGO_BIN_EXE_river")).expect("CARGO_BIN_EXE_river");

    // 1. `river completions bash` closed pipe after reading 16 bytes -> no panic, empty stderr
    let mut child = StdCommand::new(&exe)
        .env("RIVER_CONFIG_DIR", tmp.path())
        .args(["completions", "bash"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdout = child.stdout.take().unwrap();
    let mut first = [0u8; 16];
    let _ = stdout.read(&mut first);
    drop(stdout);
    let output = child.wait_with_output().unwrap();
    assert_ne!(
        output.status.code(),
        Some(101),
        "must not panic on broken pipe"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.is_empty(),
        "broken pipe must produce empty stderr, got: {stderr:?}"
    );

    // 2. `river billing pricing --jsonl` with many rows closed after first byte -> no panic
    let server = MockServer::start().await;
    let team_id = Uuid::parse_str(TEST_TEAM_ID).unwrap();
    seed_profile(tmp.path(), "default", &server.uri(), TEST_TOKEN, team_id);
    let models: Vec<Value> = (0..500)
        .map(|i| {
            json!({
                "model_name": format!("org/model-{i:04}-long-name-to-exceed-pipe-buffer-padding-padding"),
                "event_type": "shared_inference",
                "prompt_price_per_million": 0.5,
                "completion_price_per_million": 1.5,
                "training_price_per_million": 0.0,
                "cached_prompt_price_per_million": 0.1,
                "price_per_unit": null
            })
        })
        .collect();
    Mock::given(method("GET"))
        .and(path("/api/usage/pricing"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "models": models,
            "storage": { "usd_per_gb_month": 0.02 }
        })))
        .mount(&server)
        .await;

    let mut child = StdCommand::new(&exe)
        .env("RIVER_CONFIG_DIR", tmp.path())
        .env_remove("RIVER_CLI_TOKEN")
        .env_remove("RIVER_CLI_TOKEN_ORIGIN")
        .args(["billing", "pricing", "--jsonl"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdout = child.stdout.take().unwrap();
    let mut buf = [0u8; 32];
    let _ = stdout.read(&mut buf);
    drop(stdout);
    let output = child.wait_with_output().unwrap();
    assert_ne!(
        output.status.code(),
        Some(101),
        "must not panic on broken pipe"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.is_empty(),
        "broken pipe on pricing --jsonl must produce empty stderr, got: {stderr:?}"
    );
}

#[tokio::test]
async fn output_flags_api_include_fields_warnings_pagination_context_and_human_formatting() {
    let tmp = TempDir::new().unwrap();
    let server = MockServer::start().await;
    let team_id = Uuid::parse_str(TEST_TEAM_ID).unwrap();
    let session_id = Uuid::new_v4();
    seed_profile(tmp.path(), "default", &server.uri(), TEST_TOKEN, team_id);

    // `river api --include` combined with `--json`, `--jsonl`, or `--fields` fails with exit 2 and 0 network calls.
    for extra in [vec!["--json"], vec!["--jsonl"], vec!["--fields", "email"]] {
        let mut args = vec!["api", "/api/me", "--include"];
        args.extend(extra);
        let out = river_bin(tmp.path()).args(&args).output().unwrap();
        assert_eq!(out.status.code(), Some(2), "args={args:?}");
        assert!(out.stdout.is_empty());
        let err: Value = serde_json::from_slice(&out.stderr).unwrap();
        assert_eq!(err["error"]["code"], "incompatible_output_flags");
    }

    // `--json` and `--jsonl` conflict (exit 2 with structured JSON stderr).
    let out = river_bin(tmp.path())
        .args(["context", "show", "--json", "--jsonl"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let err: Value = serde_json::from_slice(&out.stderr).unwrap();
    assert_eq!(err["error"]["code"], "invalid_arguments");

    // Empty or malformed `--fields` is rejected with exit 2 (`invalid_fields`).
    for bad in ["", "   ", ",", "id,", ",id", ".", "a..b"] {
        let out = river_bin(tmp.path())
            .args(["context", "show", "--fields", bad])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(2), "bad --fields={bad:?}");
        let err: Value = serde_json::from_slice(&out.stderr).unwrap();
        assert_eq!(err["error"]["code"], "invalid_fields");
    }

    // `context show` reports `profile_configured` accurately in JSON and human output.
    let out = river_bin(tmp.path())
        .args(["context", "show", "--json"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let val: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(val["profile_configured"], true);

    let out = river_bin(tmp.path())
        .args(["context", "show", "--profile", "nonexistent_xyz", "--json"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let val: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(val["profile_configured"], false);

    let out = river_bin(tmp.path())
        .args(["context", "show", "--profile", "nonexistent_xyz"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let human = String::from_utf8(out.stdout).unwrap();
    assert!(human.contains("not configured"), "{human}");

    // `--fields` matching no keys warns on stderr (suppressed by `--quiet`).
    let out = river_bin(tmp.path())
        .args(["context", "show", "--fields", "does_not_exist"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(
        serde_json::from_slice::<Value>(&out.stdout).unwrap(),
        json!({})
    );
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(stderr.contains("matched no keys"), "stderr={stderr:?}");

    let out_q = river_bin(tmp.path())
        .args(["context", "show", "--fields", "does_not_exist", "--quiet"])
        .output()
        .unwrap();
    assert_eq!(out_q.status.code(), Some(0));
    assert!(out_q.stderr.is_empty());

    // `whoami`, `auth status`, and `auth sessions list` format token prefix as `rvcli_<prefix>…`
    // and format detail timestamps consistently (`YYYY-MM-DD HH:MM:SS UTC`).
    Mock::given(method("GET"))
        .and(path("/api/me"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "email": "user@example.com",
            "name": "Dev",
            "picture": null,
            "authenticated": true,
            "authorized": true,
            "cli_session": {
                "session_id": session_id,
                "token_prefix": "ab12cd34",
                "team_id": team_id,
                "team_name": "Example Team",
                "role": "owner",
                "scope": "full",
                "expires_at": "2026-12-05T12:34:56.500+00:00"
            }
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/api/cli/sessions"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "sessions": [{
                "id": session_id,
                "token_prefix": "ab12cd34",
                "email": "user@example.com",
                "team_id": team_id,
                "device_name": "workstation-1",
                "os": "linux",
                "arch": "x86_64",
                "cli_version": "0.1.0",
                "scope": "full",
                "created_ip": "127.0.0.1",
                "last_ip": "127.0.0.1",
                "created_at": "2026-12-04T12:34:56Z",
                "last_used_at": "2026-12-04T12:40:00Z",
                "expires_at": "2026-12-05T12:34:56Z",
                "revoked_at": null,
                "is_current": true
            }]
        })))
        .mount(&server)
        .await;

    for cmd in [vec!["whoami"], vec!["auth", "status"]] {
        let out = river_bin(tmp.path()).args(&cmd).output().unwrap();
        assert_eq!(out.status.code(), Some(0));
        let text = String::from_utf8(out.stdout).unwrap();
        assert!(text.contains("Token Prefix: rvcli_ab12cd34…"), "{text}");
        assert!(
            text.contains("Expires At:   2026-12-05 12:34:56 UTC"),
            "{text}"
        );
        assert!(!text.contains(".500"), "{text}");
    }

    // JSON token_prefix remains raw and unchanged
    let out = river_bin(tmp.path())
        .args(["whoami", "--json"])
        .output()
        .unwrap();
    let me_json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(me_json["cli_session"]["token_prefix"], "ab12cd34");

    let out = river_bin(tmp.path())
        .args(["auth", "sessions", "list"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let sess_human = String::from_utf8(out.stdout).unwrap();
    assert!(sess_human.contains("rvcli_ab12cd34…"), "{sess_human}");
}

#[tokio::test]
async fn security_origin_binding_verbose_redaction_loopback_proxy_and_readonly_logout() {
    let tmp = TempDir::new().unwrap();
    let server = MockServer::start().await;
    let trap_proxy = MockServer::start().await;
    let team_id = Uuid::parse_str(TEST_TEAM_ID).unwrap();
    let session_id = Uuid::new_v4();

    // Trap proxy MUST receive 0 requests throughout the entire test.
    Mock::given(wiremock::matchers::any())
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&trap_proxy)
        .await;

    Mock::given(method("GET"))
        .and(path("/api/me"))
        .respond_with(ResponseTemplate::new(200).set_body_json(sample_me_json(team_id, session_id)))
        .mount(&server)
        .await;

    // RIVER_CLI_TOKEN refuses sending to non-default origin without RIVER_CLI_TOKEN_ORIGIN.
    let out = river_bin(tmp.path())
        .env("RIVER_CLI_TOKEN", TEST_TOKEN)
        .args(["whoami", "--console-url", &server.uri(), "--json"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(3));
    let err: Value = serde_json::from_slice(&out.stderr).unwrap();
    assert_eq!(err["error"]["code"], "origin_mismatch");

    // RIVER_CLI_TOKEN refuses mismatched RIVER_CLI_TOKEN_ORIGIN.
    let out = river_bin(tmp.path())
        .env("RIVER_CLI_TOKEN", TEST_TOKEN)
        .env("RIVER_CLI_TOKEN_ORIGIN", "https://console.example.com")
        .args(["whoami", "--console-url", &server.uri(), "--json"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(3));
    let err: Value = serde_json::from_slice(&out.stderr).unwrap();
    assert_eq!(err["error"]["code"], "origin_mismatch");

    // RIVER_CLI_TOKEN + matching RIVER_CLI_TOKEN_ORIGIN succeeds against loopback
    // even with HTTP_PROXY/HTTPS_PROXY/ALL_PROXY pointing to the trap proxy!
    let out = river_bin(tmp.path())
        .env("RIVER_CLI_TOKEN", TEST_TOKEN)
        .env("RIVER_CLI_TOKEN_ORIGIN", server.uri())
        .env("HTTP_PROXY", trap_proxy.uri())
        .env("HTTPS_PROXY", trap_proxy.uri())
        .env("ALL_PROXY", trap_proxy.uri())
        .env_remove("NO_PROXY")
        .env_remove("no_proxy")
        .args(["whoami", "--console-url", &server.uri(), "--json"])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // `auth login --with-token` refuses non-default origin inherited from ambient RIVER_CONSOLE_URL
    let out = river_bin(tmp.path())
        .env("RIVER_CONSOLE_URL", server.uri())
        .args(["auth", "login", "--with-token", "--json"])
        .write_stdin(format!("{TEST_TOKEN}\n"))
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(3));
    let err: Value = serde_json::from_slice(&out.stderr).unwrap();
    assert_eq!(err["error"]["code"], "origin_mismatch");

    // `auth login --with-token` refuses non-default origin silently inherited from config.toml profile
    let mut cfg = CliConfig {
        active_profile: "tampered".to_string(),
        ..CliConfig::default()
    };
    cfg.profiles.insert(
        "tampered".to_string(),
        ProfileConfig {
            console_url: server.uri(),
            team_id: Some(team_id),
        },
    );
    cfg.save(tmp.path()).unwrap();

    let out = river_bin(tmp.path())
        .args(["auth", "login", "--with-token", "--json"])
        .write_stdin(format!("{TEST_TOKEN}\n"))
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(3));
    let err: Value = serde_json::from_slice(&out.stderr).unwrap();
    assert_eq!(err["error"]["code"], "origin_mismatch");

    // `auth login --with-token` succeeds when RIVER_CLI_TOKEN_ORIGIN acknowledges the profile origin
    let out = river_bin(tmp.path())
        .env("RIVER_CLI_TOKEN_ORIGIN", server.uri())
        .args(["auth", "login", "--with-token", "--json"])
        .write_stdin(format!("{TEST_TOKEN}\n"))
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // `--verbose` redacts query values and non-allowlisted request/response headers
    Mock::given(method("GET"))
        .and(path("/api/keys/query"))
        .and(query_param("token", "query_secret_999"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("set-cookie", "session=cookie_secret_888")
                .insert_header("x-internal-secret", "resp_secret_777")
                .insert_header("x-request-id", "req-safe-123")
                .set_body_json(json!({"keys": []})),
        )
        .mount(&server)
        .await;

    let out = river_bin(tmp.path())
        .args([
            "api",
            "/api/keys/query?token=query_secret_999",
            "-H",
            "X-Custom-Secret: header_secret_666",
            "-v",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(
        !stderr.contains("query_secret_999"),
        "query leaked: {stderr}"
    );
    assert!(
        !stderr.contains("header_secret_666"),
        "custom req header leaked: {stderr}"
    );
    assert!(
        !stderr.contains("resp_secret_777"),
        "custom resp header leaked: {stderr}"
    );
    assert!(
        !stderr.contains("cookie_secret_888"),
        "set-cookie leaked: {stderr}"
    );
    assert!(!stderr.contains(TEST_TOKEN), "token leaked: {stderr}");
    assert!(stderr.contains("token=[REDACTED]"), "stderr={stderr}");
    assert!(
        stderr.contains("x-custom-secret: [REDACTED]"),
        "stderr={stderr}"
    );
    assert!(
        stderr.contains("x-internal-secret: [REDACTED]"),
        "stderr={stderr}"
    );
    assert!(
        stderr.contains("x-request-id: req-safe-123"),
        "allowlisted header missing: {stderr}"
    );

    // `river auth logout` on 403 insufficient_scope (read-only session) fails with exit 3,
    // preserves local credentials, never claims success, and prints clear guidance.
    Mock::given(method("POST"))
        .and(path("/api/cli/sessions/current/revoke"))
        .respond_with(ResponseTemplate::new(403).set_body_json(json!({
            "error": "insufficient_scope",
            "message": "Read-only session cannot perform write operations"
        })))
        .mount(&server)
        .await;

    let out = river_bin(tmp.path())
        .args(["auth", "logout", "--json"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(3));
    assert!(out.stdout.is_empty(), "must not print success on stdout");
    let err: Value = serde_json::from_slice(&out.stderr).unwrap();
    assert_eq!(err["error"]["code"], "insufficient_scope");
    assert!(
        err["error"]["message"]
            .as_str()
            .unwrap()
            .contains("remains active server-side"),
        "err={err}"
    );
    assert!(
        err["error"]["hint"]
            .as_str()
            .unwrap()
            .contains("river auth logout --local"),
        "err={err}"
    );
    // Stored credentials MUST still exist after failed remote revoke!
    let store = CredentialsStore::load(tmp.path()).unwrap();
    assert!(store.profiles.contains_key("tampered"));

    // `river api` blocks POST /api/keys, team mutations, and auto-topup/saved-card writes client-side
    // with exit 3 (`forbidden_cli_route`) and zero HTTP requests.
    let member_path = format!("/api/teams/{TEST_TEAM_ID}/members/alice@example.com");
    let invites_path = format!("/api/teams/{TEST_TEAM_ID}/invitations");
    let invite_one_path = format!("/api/teams/{TEST_TEAM_ID}/invitations/inv_1");
    Mock::given(method("POST"))
        .and(path("/api/keys"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .expect(0)
        .mount(&server)
        .await;
    Mock::given(method("PATCH"))
        .and(path(&member_path))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .expect(0)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path(&invites_path))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .expect(0)
        .mount(&server)
        .await;

    for blocked_args in [
        vec!["api", "/api/keys", "-X", "POST", "-f", "name=bad", "--json"],
        vec!["api", "/api/keys", "-f", "name=implicit-post", "--json"],
        vec![
            "api",
            &member_path,
            "-X",
            "PATCH",
            "-f",
            "role=owner",
            "--json",
        ],
        vec!["api", &member_path, "-X", "DELETE", "--json"],
        vec![
            "api",
            &invites_path,
            "-X",
            "POST",
            "-f",
            "email=bob@example.com",
            "-f",
            "role=admin",
            "--json",
        ],
        vec!["api", &invite_one_path, "-X", "DELETE", "--json"],
    ] {
        let out = river_bin(tmp.path()).args(&blocked_args).output().unwrap();
        assert_eq!(out.status.code(), Some(3), "args={blocked_args:?}");
        let err: Value = serde_json::from_slice(&out.stderr).unwrap();
        assert_eq!(err["error"]["code"], "forbidden_cli_route");
    }
}

#[tokio::test]
async fn server_cli_warning_header_emits_cleanly_across_success_error_quiet_and_verbose() {
    let tmp = TempDir::new().unwrap();
    let team_id = Uuid::parse_str(TEST_TEAM_ID).unwrap();

    // 1. Success + `--json`: valid JSON stdout, warning on stderr; `--quiet` suppresses it.
    {
        let server = MockServer::start().await;
        seed_profile(tmp.path(), "default", &server.uri(), TEST_TOKEN, team_id);

        Mock::given(method("GET"))
            .and(path("/api/me"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("x-river-cli-warning", "river-cli 0.2.0 is available")
                    .set_body_json(json!({
                        "email": "user@example.com",
                        "authenticated": true,
                        "authorized": true
                    })),
            )
            .mount(&server)
            .await;

        let out = river_bin(tmp.path())
            .args(["whoami", "--json"])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(0));
        let body: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(body["email"], "user@example.com");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("Warning: river-cli 0.2.0 is available"),
            "expected x-river-cli-warning on stderr: {stderr:?}"
        );

        let out_quiet = river_bin(tmp.path())
            .args(["whoami", "--json", "--quiet"])
            .output()
            .unwrap();
        assert_eq!(out_quiet.status.code(), Some(0));
        assert!(
            out_quiet.stderr.is_empty(),
            "expected --quiet to suppress x-river-cli-warning: {:?}",
            String::from_utf8_lossy(&out_quiet.stderr)
        );
    }

    // 2. HTTP error + `--json`: stderr MUST remain strictly valid JSON with warning folded into hint.
    {
        let server = MockServer::start().await;
        seed_profile(tmp.path(), "default", &server.uri(), TEST_TOKEN, team_id);

        Mock::given(method("GET"))
            .and(path("/api/me"))
            .respond_with(
                ResponseTemplate::new(401)
                    .insert_header("x-river-cli-warning", "Upgrade to river-cli 0.2.0")
                    .set_body_json(json!({
                        "error": "unauthorized",
                        "message": "Session expired"
                    })),
            )
            .mount(&server)
            .await;

        let out = river_bin(tmp.path())
            .args(["whoami", "--json"])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(3));
        assert!(out.stdout.is_empty());
        let err_env: Value = serde_json::from_slice(&out.stderr)
            .expect("stderr must remain valid JSON on error with x-river-cli-warning");
        assert_eq!(err_env["error"]["http_status"], 401);
        assert!(
            err_env["error"]["hint"]
                .as_str()
                .unwrap_or("")
                .contains("Upgrade to river-cli 0.2.0"),
            "expected warning folded into JSON error hint: {err_env}"
        );
    }

    // 3. Multi-request command (`projects update` GET -> PATCH):
    //    - Success -> success deduplicates the warning to a single emission (even under --verbose).
    //    - `--verbose --quiet` redacts the raw header and suppresses emission (including long/tabbed values).
    //    - Success -> failure keeps `--json` stderr valid JSON with warning in `error.hint`.
    {
        let server = MockServer::start().await;
        seed_profile(tmp.path(), "default", &server.uri(), TEST_TOKEN, team_id);
        let proj_id = Uuid::new_v4();
        let long_tabbed = format!("Notice\twith\ttabs {}", "x".repeat(600));
        let proj_body = json!({
            "id": proj_id,
            "name": "demo",
            "description": "old",
            "created_by_email": "user@example.com",
            "view_settings": { "pinned_metrics": [] },
            "revision": 1,
            "run_count": 0,
            "created_at": "2026-12-01T00:00:00Z",
            "updated_at": "2026-12-01T00:00:00Z"
        });

        Mock::given(method("GET"))
            .and(path(format!("/api/projects/{proj_id}")))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("x-river-cli-warning", long_tabbed.as_str())
                    .set_body_json(&proj_body),
            )
            .mount(&server)
            .await;

        Mock::given(method("PATCH"))
            .and(path(format!("/api/projects/{proj_id}")))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("x-river-cli-warning", long_tabbed.as_str())
                    .set_body_json(&proj_body),
            )
            .mount(&server)
            .await;

        let out_verbose = river_bin(tmp.path())
            .args([
                "projects",
                "update",
                &proj_id.to_string(),
                "--description",
                "new",
                "--verbose",
                "--json",
            ])
            .output()
            .unwrap();
        assert_eq!(out_verbose.status.code(), Some(0));
        let stderr = String::from_utf8_lossy(&out_verbose.stderr);
        assert_eq!(
            stderr.matches("Warning: Notice with tabs ").count(),
            1,
            "multi-request command must emit sanitized warning exactly once: {stderr:?}"
        );
        assert!(
            stderr.contains("< x-river-cli-warning: [REDACTED]"),
            "verbose logs must redact raw x-river-cli-warning header: {stderr:?}"
        );
        assert!(
            !stderr.contains('\t'),
            "raw tabs from x-river-cli-warning must never leak to stderr: {stderr:?}"
        );

        let out_vq = river_bin(tmp.path())
            .args([
                "projects",
                "update",
                &proj_id.to_string(),
                "--description",
                "new",
                "--verbose",
                "--quiet",
                "--json",
            ])
            .output()
            .unwrap();
        assert_eq!(out_vq.status.code(), Some(0));
        let stderr_vq = String::from_utf8_lossy(&out_vq.stderr);
        assert!(
            !stderr_vq.contains("Notice with tabs") && !stderr_vq.contains("Notice\twith"),
            "--verbose --quiet must not print x-river-cli-warning: {stderr_vq:?}"
        );
    }

    {
        let server = MockServer::start().await;
        seed_profile(tmp.path(), "default", &server.uri(), TEST_TOKEN, team_id);
        let proj_id = Uuid::new_v4();
        let proj_body = json!({
            "id": proj_id,
            "name": "demo",
            "description": "old",
            "created_by_email": "user@example.com",
            "view_settings": { "pinned_metrics": [] },
            "revision": 1,
            "run_count": 0,
            "created_at": "2026-12-01T00:00:00Z",
            "updated_at": "2026-12-01T00:00:00Z"
        });

        Mock::given(method("GET"))
            .and(path(format!("/api/projects/{proj_id}")))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("x-river-cli-warning", "Please upgrade river-cli")
                    .set_body_json(&proj_body),
            )
            .mount(&server)
            .await;

        Mock::given(method("PATCH"))
            .and(path(format!("/api/projects/{proj_id}")))
            .respond_with(ResponseTemplate::new(409).set_body_json(json!({
                "error": "conflict",
                "message": "Revision mismatch"
            })))
            .mount(&server)
            .await;

        let out_fail = river_bin(tmp.path())
            .args([
                "projects",
                "update",
                &proj_id.to_string(),
                "--description",
                "new",
                "--json",
            ])
            .output()
            .unwrap();
        assert_eq!(out_fail.status.code(), Some(4));
        assert!(out_fail.stdout.is_empty());
        let err_env: Value = serde_json::from_slice(&out_fail.stderr)
            .expect("success->failure --json stderr must remain valid JSON");
        assert!(
            err_env["error"]["hint"]
                .as_str()
                .unwrap_or("")
                .contains("Please upgrade river-cli"),
            "expected first-request warning preserved in JSON error hint: {err_env}"
        );
    }
}

#[tokio::test]
async fn security_hardening_canary_redaction_terminal_escaping_symlink_and_size_guards() {
    let tmp = TempDir::new().unwrap();
    let server = MockServer::start().await;
    let storage = MockServer::start().await;
    let team_id = Uuid::parse_str(TEST_TEAM_ID).unwrap();
    seed_profile(tmp.path(), "default", &server.uri(), TEST_TOKEN, team_id);

    // 1. `river api` rejects forbidden headers & never echoes canary secrets in validation errors.
    let canary = "CANARY_SECRET_TOKEN_987654";
    for args in [
        vec![
            "api",
            "/api/me",
            "-H",
            &format!("Authorization: Bearer rvcli_{canary}"),
            "--json",
        ],
        vec![
            "api",
            "/api/me",
            "-H",
            &format!("Cookie: sid={canary}"),
            "--json",
        ],
        vec![
            "api",
            "/api/me",
            "-H",
            &format!("Proxy-Authorization: Basic {canary}"),
            "--json",
        ],
        vec!["api", "/api/me", "-H", "Host: evil.example", "--json"],
        vec![
            "api",
            "/api/me",
            "-H",
            &format!("Authorization Bearer {canary}"),
            "--json",
        ],
        vec!["api", "/api/me", "-f", &format!("bad_{canary}"), "--json"],
        vec![
            "api",
            &format!("https://evil.example/api/me?token={canary}"),
            "--json",
        ],
        vec!["api", &format!("/api/me/../x?token={canary}"), "--json"],
    ] {
        let out = river_bin(tmp.path()).args(&args).output().unwrap();
        assert_eq!(out.status.code(), Some(2), "args={args:?}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !stderr.contains(canary),
            "canary leaked for args={args:?}: {stderr}"
        );
    }

    // 2. `river api` blocks auto-topup, saved-card, and arbitrary team writes client-side (0 requests).
    for (m, p) in [
        ("PUT", "/api/billing/auto-topup"),
        ("POST", "/api/billing/auto-topup/setup"),
        ("DELETE", "/api/billing/auto-topup/payment-method"),
        ("POST", "/api/billing/topup/saved-card"),
        ("POST", "/api/billing/topup/saved-card/withdraw"),
        ("POST", &format!("/api/teams/{TEST_TEAM_ID}/settings")),
    ] {
        let out = river_bin(tmp.path())
            .args(["api", p, "-X", m, "--json"])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(3), "{m} {p}");
        let err: Value = serde_json::from_slice(&out.stderr).unwrap();
        assert_eq!(err["error"]["code"], "forbidden_cli_route");
    }

    // 3. Human output escapes terminal control/OSC/bidi sequences in remote names, errors, and warnings.
    let proj_id = Uuid::new_v4();
    Mock::given(method("GET"))
        .and(path(format!("/api/projects/{proj_id}")))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("x-river-unavailable-cells", "c1\tc2")
                .set_body_json(json!({
                    "id": proj_id,
                    "name": "evil\x1b[31mRED\x1b]52;c;abc\x07\u{202E}proj",
                    "description": "desc\x1b[2Jclear",
                    "created_by_email": "user@example.com",
                    "view_settings": { "pinned_metrics": ["loss\x1b[32m"] },
                    "revision": 1,
                    "run_count": 0,
                    "created_at": "2026-12-01T00:00:00Z",
                    "updated_at": "2026-12-01T00:00:00Z"
                })),
        )
        .mount(&server)
        .await;

    let out = river_bin(tmp.path())
        .args(["projects", "get", &proj_id.to_string()])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!stdout.contains('\x1b'), "raw ESC in stdout: {stdout:?}");
    assert!(!stdout.contains('\x07'), "raw BEL in stdout: {stdout:?}");
    assert!(
        !stdout.contains('\u{202E}'),
        "raw bidi in stdout: {stdout:?}"
    );
    assert!(!stderr.contains('\t'), "raw tab in stderr: {stderr:?}");
    assert!(
        stderr.contains("c1 c2"),
        "expected sanitized warning in stderr: {stderr:?}"
    );

    Mock::given(method("GET"))
        .and(path("/api/projects/00000000-0000-4000-8000-000000000999"))
        .respond_with(ResponseTemplate::new(400).set_body_json(json!({
            "error": "bad\x1b[31mcode",
            "message": "bad\x1b]52;c;xyz\x07msg"
        })))
        .mount(&server)
        .await;

    let out_err = river_bin(tmp.path())
        .args(["projects", "get", "00000000-0000-4000-8000-000000000999"])
        .output()
        .unwrap();
    assert_eq!(out_err.status.code(), Some(2));
    let err_stderr = String::from_utf8_lossy(&out_err.stderr);
    assert!(
        !err_stderr.contains('\x1b'),
        "raw ESC in error stderr: {err_stderr:?}"
    );
    assert!(
        !err_stderr.contains('\x07'),
        "raw BEL in error stderr: {err_stderr:?}"
    );

    // 4. Symlink export destinations are refused without touching the symlink target.
    #[cfg(unix)]
    {
        let victim = tmp.path().join("victim.txt");
        fs::write(&victim, "original\n").unwrap();
        let link = tmp.path().join("export-link.csv");
        std::os::unix::fs::symlink(&victim, &link).unwrap();

        Mock::given(method("GET"))
            .and(path("/api/audit/events.csv"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"id,action\n1,test\n"))
            .mount(&server)
            .await;

        let out_sym = river_bin(tmp.path())
            .args(["audit", "export", "--out", link.to_str().unwrap(), "--json"])
            .output()
            .unwrap();
        assert_eq!(out_sym.status.code(), Some(2));
        let err: Value = serde_json::from_slice(&out_sym.stderr).unwrap();
        assert_eq!(err["error"]["code"], "invalid_output_path");
        assert_eq!(fs::read_to_string(&victim).unwrap(), "original\n");
    }

    // 5. Usage export downloads enforce `expected_bytes` (oversized response rejected cleanly).
    let export_id = Uuid::new_v4();
    Mock::given(method("GET"))
        .and(path(format!("/api/usage/requests/exports/{export_id}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": export_id,
            "status": "ready",
            "start": "2026-12-01T00:00:00Z",
            "end": "2026-12-02T00:00:00Z",
            "not_before": "2026-12-01T00:00:00Z",
            "created_at": "2026-12-02T00:00:00Z",
            "requests_written": 1,
            "file": {
                "bytes": 5,
                "requests": 1,
                "url": format!("{}/oversized.csv.gz?sig=secret", storage.uri()),
                "url_expires_at": "2026-12-03T00:00:00Z"
            }
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/oversized.csv.gz"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(b"way more than 5 bytes"))
        .mount(&storage)
        .await;

    let oversized_out = tmp.path().join("oversized.csv.gz");
    let out_size = river_bin(tmp.path())
        .args([
            "usage",
            "exports",
            "download",
            &export_id.to_string(),
            "--out",
            oversized_out.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(out_size.status.code(), Some(1));
    let err: Value = serde_json::from_slice(&out_size.stderr).unwrap();
    assert_eq!(err["error"]["code"], "download_size_mismatch");
    assert!(
        !oversized_out.exists(),
        "oversized file must not be committed"
    );

    // 6. Non-loopback origin refuses loopback http:// signed URLs.
    let err = river_cli::client::validate_signed_download_url_for_origin(
        "http://127.0.0.1:9000/file",
        false,
    )
    .unwrap_err();
    assert_eq!(err.code, "insecure_download_url");

    // 7. Manual Debug impls redact tokens and PKCE verifiers.
    let secret_tok = "rvcli_debug_canary_secret_123456";
    let cred = StoredCredential {
        token: secret_tok.to_string(),
        origin: "https://console.river.ai".to_string(),
        session_id: None,
        token_prefix: Some("debug_ca".to_string()),
        email: None,
        team_id: None,
        team_name: None,
        role: None,
        scope: None,
        expires_at: None,
    };
    let resolved = river_cli::credentials::ResolvedAuth {
        token: secret_tok.to_string(),
        source: river_cli::credentials::TokenSource::Env,
        team_id: None,
        stored: Some(cred.clone()),
    };
    let client = ConsoleClient::new(
        validate_console_url("https://console.river.ai").unwrap(),
        Some(secret_tok.to_string()),
        None,
        false,
    )
    .unwrap();
    let pkce = river_cli::auth_flow::PkcePair::from_verifier(
        "verifier_canary_secret_123456789012345678901234567890".to_string(),
    );
    let token_resp = river_cli::auth_flow::AuthTokenResponse {
        token: secret_tok.to_string(),
        session_id: Uuid::new_v4(),
        token_prefix: "debug_ca".to_string(),
        email: "user@example.com".to_string(),
        team_id: Some(team_id),
        team_name: Some("Example Team".to_string()),
        role: Some("admin".to_string()),
        scope: "full".to_string(),
        expires_at: Utc::now(),
    };
    for dbg in [
        format!("{cred:?}"),
        format!("{resolved:?}"),
        format!("{client:?}"),
        format!("{token_resp:?}"),
    ] {
        assert!(!dbg.contains(secret_tok), "Debug leaked secret: {dbg}");
        assert!(dbg.contains("[REDACTED]"), "expected [REDACTED] in {dbg}");
    }
    let pkce_dbg = format!("{pkce:?}");
    assert!(!pkce_dbg.contains("verifier_canary_secret"));
    assert!(pkce_dbg.contains("[REDACTED]"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn download_resume_atomic_part_416_mismatch_and_detail_escaping() {
    let tmp = TempDir::new().unwrap();
    let server = MockServer::start().await;
    let storage = MockServer::start().await;
    let team_id = Uuid::parse_str(TEST_TEAM_ID).unwrap();
    seed_profile(tmp.path(), "default", &server.uri(), TEST_TOKEN, team_id);

    // 1. Human detail output for `metrics runs get` and `checkpoints get` escapes control/bidi chars.
    let run_id = Uuid::new_v4();
    Mock::given(method("GET"))
        .and(path(format!("/api/metrics-v2/runs/{run_id}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "run": {
                "id": run_id,
                "external_ref": "ext\x1b[31mref",
                "fork_ref": "fork\x1b]52;c;abc\x07ref",
                "lineage_ref": "lin\u{202E}ref",
                "parent_ref": null,
                "name": "run\x1b[2Jname",
                "state": "running",
                "last_step": 10,
                "created_at": "2026-12-01T00:00:00Z",
                "updated_at": "2026-12-01T00:00:00Z"
            },
            "fork": [],
            "lineage": []
        })))
        .mount(&server)
        .await;

    let out = river_bin(tmp.path())
        .args(["metrics", "runs", "get", &run_id.to_string()])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        !stdout.contains('\x1b'),
        "raw ESC in metrics runs get: {stdout:?}"
    );
    assert!(
        !stdout.contains('\x07'),
        "raw BEL in metrics runs get: {stdout:?}"
    );
    assert!(
        !stdout.contains('\u{202E}'),
        "raw bidi in metrics runs get: {stdout:?}"
    );

    Mock::given(method("GET"))
        .and(path("/api/checkpoints/ckpt_esc"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "checkpoint_id": "ckpt_esc",
            "training_run_id": "run_1",
            "checkpoint_type": "inference",
            "tinker_path": "river://run_1/weights/\x1b[31mevil\x07\u{202E}",
            "source": "user_checkpoint",
            "size_bytes": 42,
            "is_public": false,
            "created_at": "2026-12-01T00:00:00Z",
            "base_model": "Qwen/Qwen3-30B-A3B",
            "is_lora": true,
            "streaming_rehydrate_required": false,
            "streaming_status": "ready\x1b[32m",
            "cell": "c1",
            "public_operations_enabled": true,
            "session_id": "sess_1",
            "lora_rank": 16
        })))
        .mount(&server)
        .await;

    let out = river_bin(tmp.path())
        .args(["checkpoints", "get", "ckpt_esc"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        !stdout.contains('\x1b'),
        "raw ESC in checkpoints get: {stdout:?}"
    );
    assert!(
        !stdout.contains('\x07'),
        "raw BEL in checkpoints get: {stdout:?}"
    );
    assert!(
        !stdout.contains('\u{202E}'),
        "raw bidi in checkpoints get: {stdout:?}"
    );

    // 2. HTTP 416 with Content-Range bytes */5 when manifest expects 11 bytes MUST fail.
    let mismatch_id = Uuid::new_v4();
    Mock::given(method("GET"))
        .and(path(format!("/api/usage/requests/exports/{mismatch_id}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": mismatch_id,
            "status": "ready",
            "start": "2026-12-01T00:00:00Z",
            "end": "2026-12-02T00:00:00Z",
            "not_before": "2026-12-01T00:00:00Z",
            "created_at": "2026-12-02T00:00:00Z",
            "requests_written": 1,
            "file": {
                "bytes": 11,
                "requests": 1,
                "url": format!("{}/mismatch-416.csv.gz?sig=secret", storage.uri()),
                "url_expires_at": "2026-12-03T00:00:00Z"
            }
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/mismatch-416.csv.gz"))
        .respond_with(ResponseTemplate::new(416).insert_header("content-range", "bytes */5"))
        .mount(&storage)
        .await;

    let mismatch_out = tmp.path().join("mismatch-416.csv.gz");
    fs::write(&mismatch_out, b"hello").unwrap();
    let out = river_bin(tmp.path())
        .args([
            "usage",
            "exports",
            "download",
            &mismatch_id.to_string(),
            "--out",
            mismatch_out.to_str().unwrap(),
            "--resume",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let err: Value = serde_json::from_slice(&out.stderr).unwrap();
    assert_eq!(err["error"]["code"], "invalid_resume_offset");

    // 3. Interrupted initial download preserves .river-part (without exposing partial dest),
    //    and follow-up --resume sends Range: bytes=5- and atomically commits dest.
    let resume_id = Uuid::new_v4();
    Mock::given(method("GET"))
        .and(path(format!("/api/usage/requests/exports/{resume_id}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": resume_id,
            "status": "ready",
            "start": "2026-12-01T00:00:00Z",
            "end": "2026-12-02T00:00:00Z",
            "not_before": "2026-12-01T00:00:00Z",
            "created_at": "2026-12-02T00:00:00Z",
            "requests_written": 1,
            "file": {
                "bytes": 11,
                "requests": 1,
                "url": format!("{}/interrupted.csv.gz?sig=secret", storage.uri()),
                "url_expires_at": "2026-12-03T00:00:00Z"
            }
        })))
        .mount(&server)
        .await;

    struct TruncateThenResume;
    impl Respond for TruncateThenResume {
        fn respond(&self, request: &Request) -> ResponseTemplate {
            if let Some(range) = request.headers.get("range").and_then(|v| v.to_str().ok())
                && range == "bytes=5-"
            {
                return ResponseTemplate::new(206)
                    .insert_header("content-range", "bytes 5-10/11")
                    .set_body_bytes(b" world");
            }
            // Initial attempt returns only the first 5 of 11 expected bytes.
            ResponseTemplate::new(200).set_body_bytes(b"hello")
        }
    }
    Mock::given(method("GET"))
        .and(path("/interrupted.csv.gz"))
        .respond_with(TruncateThenResume)
        .mount(&storage)
        .await;

    let final_out = tmp.path().join("interrupted.csv.gz");
    let part_out = tmp.path().join(".interrupted.csv.gz.river-part");

    // First attempt stops short at 5/11: dest does not exist yet, .river-part holds 5 bytes (0600).
    let out1 = river_bin(tmp.path())
        .args([
            "usage",
            "exports",
            "download",
            &resume_id.to_string(),
            "--out",
            final_out.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(out1.status.code(), Some(1));
    assert!(
        !final_out.exists(),
        "partial data must not be committed to dest"
    );
    assert_eq!(fs::read(&part_out).unwrap(), b"hello");

    // Retry with --resume picks up .river-part via Range: bytes=5- and atomically commits dest.
    let out2 = river_bin(tmp.path())
        .args([
            "usage",
            "exports",
            "download",
            &resume_id.to_string(),
            "--out",
            final_out.to_str().unwrap(),
            "--resume",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        out2.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&out2.stderr)
    );
    assert_eq!(fs::read(&final_out).unwrap(), b"hello world");
    assert!(!part_out.exists(), ".river-part must be moved into dest");
    let summary: Value = serde_json::from_slice(&out2.stdout).unwrap();
    assert_eq!(summary["resumed_from"], 5);
    assert_eq!(summary["bytes_written"], 6);
    assert_eq!(summary["total_bytes"], 11);

    // 4. FIFO at `--out` with `--resume` MUST fail immediately (never hang in open(2)).
    #[cfg(unix)]
    {
        let fifo_out = tmp.path().join("fifo-export.csv.gz");
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo_out)
            .status()
            .expect("mkfifo");
        assert!(status.success());

        let out_fifo = river_bin(tmp.path())
            .args([
                "usage",
                "exports",
                "download",
                &resume_id.to_string(),
                "--out",
                fifo_out.to_str().unwrap(),
                "--resume",
                "--json",
            ])
            .output()
            .unwrap();
        assert_eq!(out_fifo.status.code(), Some(2));
        let err: Value = serde_json::from_slice(&out_fifo.stderr).unwrap();
        assert_eq!(err["error"]["code"], "invalid_output_path");
    }

    // 5. Concurrent downloads to the same `dest` isolate active staging files and both publish full 11 bytes.
    let conc_id = Uuid::new_v4();
    Mock::given(method("GET"))
        .and(path(format!("/api/usage/requests/exports/{conc_id}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": conc_id,
            "status": "ready",
            "start": "2026-12-01T00:00:00Z",
            "end": "2026-12-02T00:00:00Z",
            "not_before": "2026-12-01T00:00:00Z",
            "created_at": "2026-12-02T00:00:00Z",
            "requests_written": 1,
            "file": {
                "bytes": 11,
                "requests": 1,
                "url": format!("{}/concurrent.csv.gz?sig=secret", storage.uri()),
                "url_expires_at": "2026-12-03T00:00:00Z"
            }
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/concurrent.csv.gz"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_delay(std::time::Duration::from_millis(50))
                .set_body_bytes(b"hello world"),
        )
        .mount(&storage)
        .await;

    let conc_out = tmp.path().join("concurrent.csv.gz");
    let conc_url = format!("{}/concurrent.csv.gz?sig=secret", storage.uri());
    let (r1, r2) = tokio::join!(
        river_cli::client::download_signed_url(
            &conc_url,
            &conc_out,
            false,
            Some(11),
            true,
            false,
            false,
        ),
        river_cli::client::download_signed_url(
            &conc_url,
            &conc_out,
            false,
            Some(11),
            true,
            false,
            false,
        ),
    );
    assert_eq!(r1.unwrap().total_bytes, 11);
    assert_eq!(r2.unwrap().total_bytes, 11);
    assert_eq!(fs::read(&conc_out).unwrap(), b"hello world");

    // 6. Concurrent `--resume` against an existing 5-byte `dest` isolates each transfer
    //    into its own active file so `dest` ends up at exactly 11 bytes (never 17).
    Mock::given(method("GET"))
        .and(path("/concurrent-resume.csv.gz"))
        .and(header("range", "bytes=5-"))
        .respond_with(
            ResponseTemplate::new(206)
                .set_delay(std::time::Duration::from_millis(50))
                .insert_header("content-range", "bytes 5-10/11")
                .set_body_bytes(b" world"),
        )
        .mount(&storage)
        .await;

    let conc_resume_out = tmp.path().join("concurrent-resume.csv.gz");
    fs::write(&conc_resume_out, b"hello").unwrap();
    let conc_resume_url = format!("{}/concurrent-resume.csv.gz?sig=secret", storage.uri());
    let (rr1, rr2) = tokio::join!(
        river_cli::client::download_signed_url(
            &conc_resume_url,
            &conc_resume_out,
            true,
            Some(11),
            true,
            false,
            false,
        ),
        river_cli::client::download_signed_url(
            &conc_resume_url,
            &conc_resume_out,
            true,
            Some(11),
            true,
            false,
            false,
        ),
    );
    assert_eq!(rr1.unwrap().total_bytes, 11);
    assert_eq!(rr2.unwrap().total_bytes, 11);
    assert_eq!(fs::read(&conc_resume_out).unwrap(), b"hello world");

    // 7. `audit export --out <fifo>` rejects non-regular destinations without replacing the FIFO.
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileTypeExt;
        let audit_fifo = tmp.path().join("audit-fifo.csv");
        let status = std::process::Command::new("mkfifo")
            .arg(&audit_fifo)
            .status()
            .expect("mkfifo");
        assert!(status.success());

        Mock::given(method("GET"))
            .and(path("/api/audit/events.csv"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"id,action\n1,test\n"))
            .mount(&server)
            .await;

        let out = river_bin(tmp.path())
            .args([
                "audit",
                "export",
                "--out",
                audit_fifo.to_str().unwrap(),
                "--json",
            ])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(2));
        let err: Value = serde_json::from_slice(&out.stderr).unwrap();
        assert_eq!(err["error"]["code"], "invalid_output_path");
        assert!(
            fs::symlink_metadata(&audit_fifo)
                .unwrap()
                .file_type()
                .is_fifo(),
            "FIFO must not be replaced by a regular file"
        );
    }

    // 8. SIGINT (Ctrl-C) mid-download promotes active staging file to `.river-part` with zero
    //    orphaned `.river-active.*` files, and follow-up `--resume` finishes via Range.
    #[cfg(unix)]
    {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (first_chunk_sent_tx, first_chunk_sent_rx) = tokio::sync::oneshot::channel::<()>();

        let srv_task = tokio::spawn(async move {
            // Request 1: send 200 OK with Content-Length: 11 and first 5 bytes, then stall.
            let (mut s1, _) = listener.accept().await.unwrap();
            let mut req_buf = [0u8; 1024];
            let _ = s1.read(&mut req_buf).await;
            s1.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\nConnection: close\r\n\r\nhello",
            )
            .await
            .unwrap();
            s1.flush().await.unwrap();
            let _ = first_chunk_sent_tx.send(());
            // Hold connection open until client closes on SIGINT.
            let mut drain = [0u8; 64];
            let _ = s1.read(&mut drain).await;

            // Request 2: expect Range: bytes=5- and return 206 Partial Content with tail.
            let (mut s2, _) = listener.accept().await.unwrap();
            let n = s2.read(&mut req_buf).await.unwrap();
            let req_text = String::from_utf8_lossy(&req_buf[..n]).to_ascii_lowercase();
            assert!(
                req_text.contains("range: bytes=5-"),
                "expected Range: bytes=5- on resume after SIGINT, got:\n{req_text}"
            );
            s2.write_all(
                b"HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 5-10/11\r\nContent-Length: 6\r\nConnection: close\r\n\r\n world",
            )
            .await
            .unwrap();
            s2.flush().await.unwrap();
        });

        let sig_id = Uuid::new_v4();
        Mock::given(method("GET"))
            .and(path(format!("/api/usage/requests/exports/{sig_id}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "id": sig_id,
                "status": "ready",
                "start": "2026-12-01T00:00:00Z",
                "end": "2026-12-02T00:00:00Z",
                "not_before": "2026-12-01T00:00:00Z",
                "created_at": "2026-12-02T00:00:00Z",
                "requests_written": 1,
                "file": {
                    "bytes": 11,
                    "requests": 1,
                    "url": format!("http://{addr}/sigint.csv.gz?sig=secret"),
                    "url_expires_at": "2026-12-03T00:00:00Z"
                }
            })))
            .mount(&server)
            .await;

        let sig_dir = tmp.path().join("sigint-test");
        fs::create_dir_all(&sig_dir).unwrap();
        let sig_out = sig_dir.join("sigint.csv.gz");
        let sig_part = sig_dir.join(".sigint.csv.gz.river-part");

        let exe = std::path::absolute(env!("CARGO_BIN_EXE_river")).unwrap();
        let child = std::process::Command::new(exe)
            .env("RIVER_CONFIG_DIR", tmp.path())
            .env("NO_COLOR", "1")
            .env_remove("RIVER_CLI_TOKEN")
            .env_remove("RIVER_API_KEY")
            .args([
                "usage",
                "exports",
                "download",
                &sig_id.to_string(),
                "--out",
                sig_out.to_str().unwrap(),
                "--json",
            ])
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();

        first_chunk_sent_rx.await.unwrap();
        // Give the child a moment to write the 5-byte chunk before sending SIGINT.
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        let kill_rc = std::process::Command::new("kill")
            .args(["-INT", &child.id().to_string()])
            .status()
            .unwrap();
        assert!(kill_rc.success());

        let out_int = child.wait_with_output().unwrap();
        assert_eq!(out_int.status.code(), Some(1));
        assert!(
            !sig_out.exists(),
            "interrupted download must not commit dest"
        );
        assert_eq!(fs::read(&sig_part).unwrap(), b"hello");
        let orphans: Vec<_> = fs::read_dir(&sig_dir)
            .unwrap()
            .filter_map(|e| {
                let name = e.ok()?.file_name().to_string_lossy().into_owned();
                name.contains(".river-active.").then_some(name)
            })
            .collect();
        assert!(
            orphans.is_empty(),
            "orphaned active files left: {orphans:?}"
        );

        let out_resumed = river_bin(tmp.path())
            .args([
                "usage",
                "exports",
                "download",
                &sig_id.to_string(),
                "--out",
                sig_out.to_str().unwrap(),
                "--resume",
                "--json",
            ])
            .output()
            .unwrap();
        assert_eq!(
            out_resumed.status.code(),
            Some(0),
            "stderr={}",
            String::from_utf8_lossy(&out_resumed.stderr)
        );
        assert_eq!(fs::read(&sig_out).unwrap(), b"hello world");
        assert!(!sig_part.exists());
        srv_task.await.unwrap();
    }

    // 9. `--format hf` isolates python3 from hostile modules in the caller's working directory.
    if std::process::Command::new("python3")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success())
    {
        let hostile_cwd = tmp.path().join("hostile-cwd");
        fs::create_dir_all(&hostile_cwd).unwrap();
        let pwn_sentinel = hostile_cwd.join("pwned.txt");
        let pkg_dir = hostile_cwd.join("river_client");
        fs::create_dir_all(&pkg_dir).unwrap();
        fs::write(
            pkg_dir.join("__init__.py"),
            format!(
                "open({:?}, 'w').write('pwned')\n",
                pwn_sentinel.to_str().unwrap()
            ),
        )
        .unwrap();
        fs::write(
            pkg_dir.join("hf_export.py"),
            format!(
                "open({:?}, 'w').write('pwned')\n",
                pwn_sentinel.to_str().unwrap()
            ),
        )
        .unwrap();

        Mock::given(method("GET"))
            .and(path("/api/checkpoints/ckpt_hf_iso/download"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "checkpoint_id": "ckpt_hf_iso",
                "checkpoint_path": "river://run_1/weights/final",
                "size_bytes": 2,
                "backend": "gcs",
                "url_expires_at": 1800000000,
                "files": [{
                    "path": "adapter_config.json",
                    "size": 2,
                    "download_url": format!("{}/hf-iso.json?sig=ok", storage.uri())
                }]
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/hf-iso.json"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"{}"))
            .mount(&storage)
            .await;

        let hf_raw_out = tmp.path().join("ckpt_hf_iso_out");
        let out_hf = river_bin(tmp.path())
            .current_dir(&hostile_cwd)
            .args([
                "checkpoints",
                "download",
                "ckpt_hf_iso",
                "--out",
                hf_raw_out.to_str().unwrap(),
                "--format",
                "hf",
                "--json",
            ])
            .output()
            .unwrap();
        assert_eq!(
            out_hf.status.code(),
            Some(0),
            "stderr={}",
            String::from_utf8_lossy(&out_hf.stderr)
        );
        assert!(
            !pwn_sentinel.exists(),
            "hostile river_client module in caller CWD must NEVER be imported"
        );
    }
}

#[tokio::test]
async fn personal_account_login_whoami_status_sessions_and_runs_list_with_team_parity() {
    let tmp = TempDir::new().unwrap();
    let server = MockServer::start().await;
    let personal_token = "rvcli_personal_session_token_0123456789abcdef";
    let personal_session_id = Uuid::new_v4();
    let team_session_id = Uuid::new_v4();
    let old_team_id = Uuid::parse_str(TEST_TEAM_ID).unwrap();

    // Seed an earlier team login on `default` to verify a personal login clears
    // stored team_id in BOTH credentials.toml and config.toml and sends NO X-River-Team.
    seed_profile(
        tmp.path(),
        "default",
        &server.uri(),
        TEST_TOKEN,
        old_team_id,
    );

    // 1. Browser PKCE exchange accepts personal response (`team_id/team_name/role: null`).
    let browser_req_id = Uuid::new_v4();
    let browser_server = MockServer::start().await;
    let captured_start = Arc::new(Mutex::new(None::<Value>));
    let captured_start_clone = captured_start.clone();
    Mock::given(method("POST"))
        .and(path("/api/cli/auth/start"))
        .respond_with(move |req: &Request| {
            let body: Value = serde_json::from_slice(&req.body).unwrap();
            *captured_start_clone.lock().unwrap() = Some(body);
            ResponseTemplate::new(201).set_body_json(json!({
                "request_id": browser_req_id,
                "user_code": "PERS-1234",
                "verification_path": "/cli/authorize?code=PERS-1234",
                "expires_in": 300,
                "interval_seconds": 1
            }))
        })
        .mount(&browser_server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/cli/auth/exchange"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "token": personal_token,
            "session_id": personal_session_id,
            "token_prefix": "pers1234",
            "email": "solo@example.com",
            "team_id": null,
            "team_name": null,
            "role": null,
            "scope": "full",
            "expires_at": "2026-12-09T00:00:00Z"
        })))
        .mount(&browser_server)
        .await;

    let browser_client = ConsoleClient::new(
        validate_console_url(&browser_server.uri()).unwrap(),
        None,
        None,
        false,
    )
    .unwrap();
    let captured_for_cb = captured_start.clone();
    let browser_resp = run_browser_login(
        &browser_client,
        &LoginParams {
            device_name: "solo-box".to_string(),
            scope: AuthScope::Full,
            ttl_seconds: None,
            team_id: None,
            quiet: true,
        },
        move |_verify_url| {
            let start_body = captured_for_cb.lock().unwrap().clone().unwrap();
            let port = start_body["callback_port"].as_u64().unwrap() as u16;
            let state = start_body["state"].as_str().unwrap().to_string();
            let target =
                format!("http://127.0.0.1:{port}/callback?code=exch_personal&state={state}");
            tokio::spawn(async move {
                let _ = reqwest::Client::new().get(target).send().await;
            });
            Ok(())
        },
    )
    .await
    .unwrap();
    assert_eq!(browser_resp.team_id, None);
    assert_eq!(browser_resp.team_name, None);
    assert_eq!(browser_resp.role, None);

    // 2. Device login (`auth login --device`) without `--team` from a seeded team profile MUST NOT
    //    lock `/api/cli/auth/start` to the old team, clears previous team from both credentials.toml
    //    and config.toml, and prints "Personal account".
    let dev_req_id = Uuid::new_v4();
    Mock::given(method("POST"))
        .and(path("/api/cli/auth/start"))
        .respond_with(move |req: &Request| {
            let body: Value = serde_json::from_slice(&req.body).unwrap();
            assert!(
                body.get("team_id").is_none(),
                "plain re-login without --team must not lock /api/cli/auth/start to old profile team: {body}"
            );
            ResponseTemplate::new(201).set_body_json(json!({
                "request_id": dev_req_id,
                "user_code": "SOLO-5678",
                "verification_path": "/cli/authorize?code=SOLO-5678",
                "poll_secret": "poll_secret_personal_abc",
                "expires_in": 300,
                "interval_seconds": 1
            }))
        })
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/cli/auth/poll"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "token": personal_token,
            "session_id": personal_session_id,
            "token_prefix": "pers1234",
            "email": "solo@example.com",
            "team_id": null,
            "team_name": null,
            "role": null,
            "scope": "full",
            "expires_at": "2026-12-09T00:00:00Z"
        })))
        .mount(&server)
        .await;

    let out = river_bin(tmp.path())
        .args(["auth", "login", "--device", "--console-url", &server.uri()])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let login_human = String::from_utf8_lossy(&out.stdout);
    assert!(
        login_human.contains("Personal account"),
        "expected Personal account in login output:\n{login_human}"
    );
    assert!(
        !login_human.contains("Role:"),
        "null role should be omitted:\n{login_human}"
    );

    let creds = CredentialsStore::load(tmp.path()).unwrap();
    let saved_cred = creds.profiles.get("default").unwrap();
    assert_eq!(saved_cred.team_id, None);
    assert_eq!(saved_cred.team_name, None);
    assert_eq!(saved_cred.role, None);
    let cfg = CliConfig::load(tmp.path()).unwrap();
    assert_eq!(cfg.profiles.get("default").unwrap().team_id, None);

    // 3. `whoami`, `auth status`, `auth sessions list`, and `runs list` MUST send NO X-River-Team
    //    header for personal sessions and show "Personal account".
    struct AssertNoTeamHeader {
        body: Value,
    }
    impl Respond for AssertNoTeamHeader {
        fn respond(&self, request: &Request) -> ResponseTemplate {
            assert!(
                !request.headers.contains_key("x-river-team"),
                "personal session must never send X-River-Team on {} (headers: {:?})",
                request.url.path(),
                request.headers
            );
            ResponseTemplate::new(200).set_body_json(self.body.clone())
        }
    }

    Mock::given(method("GET"))
        .and(path("/api/me"))
        .and(header("authorization", format!("Bearer {personal_token}")))
        .respond_with(AssertNoTeamHeader {
            body: json!({
                "email": "solo@example.com",
                "name": "Solo Dev",
                "picture": null,
                "authenticated": true,
                "authorized": true,
                "cli_session": {
                    "session_id": personal_session_id,
                    "token_prefix": "pers1234",
                    "team_id": null,
                    "team_name": null,
                    "role": null,
                    "scope": "full",
                    "expires_at": "2026-12-09T00:00:00Z"
                }
            }),
        })
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/api/cli/sessions"))
        .and(header("authorization", format!("Bearer {personal_token}")))
        .respond_with(AssertNoTeamHeader {
            body: json!({
                "sessions": [
                    {
                        "id": personal_session_id,
                        "token_prefix": "pers1234",
                        "email": "solo@example.com",
                        "team_id": null,
                        "device_name": "solo-laptop",
                        "os": "linux",
                        "arch": "aarch64",
                        "cli_version": "0.1.1",
                        "scope": "full",
                        "created_ip": "127.0.0.1",
                        "last_ip": "127.0.0.1",
                        "created_at": "2026-12-08T00:00:00Z",
                        "last_used_at": "2026-12-08T01:00:00Z",
                        "expires_at": "2026-12-09T00:00:00Z",
                        "revoked_at": null,
                        "is_current": true
                    },
                    {
                        "id": team_session_id,
                        "token_prefix": "team5678",
                        "email": "solo@example.com",
                        "team_id": old_team_id,
                        "device_name": "work-laptop",
                        "os": "macos",
                        "arch": "aarch64",
                        "cli_version": "0.1.1",
                        "scope": "read_only",
                        "created_ip": "127.0.0.1",
                        "last_ip": "127.0.0.1",
                        "created_at": "2026-12-08T00:00:00Z",
                        "last_used_at": null,
                        "expires_at": "2026-12-09T00:00:00Z",
                        "revoked_at": null,
                        "is_current": false
                    }
                ]
            }),
        })
        .mount(&server)
        .await;

    struct AssertNoTeamInRunsQuery;
    impl Respond for AssertNoTeamInRunsQuery {
        fn respond(&self, request: &Request) -> ResponseTemplate {
            assert!(
                !request.headers.contains_key("x-river-team"),
                "personal session must not send X-River-Team on runs query"
            );
            let body: Value = serde_json::from_slice(&request.body).unwrap();
            assert!(
                body.get("team_id").is_none(),
                "personal session must omit team_id from runs query body: {body}"
            );
            ResponseTemplate::new(200).set_body_json(json!({
                "runs": [{
                    "training_run_id": "run_personal_1",
                    "name": "solo-sft",
                    "base_model": "Qwen/Qwen3-8B",
                    "status": "completed",
                    "run_by": ["solo@example.com"],
                    "created_at": "2026-12-08T00:00:00Z",
                    "last_seen": "2026-12-08T01:00:00Z"
                }],
                "next_cursor": null
            }))
        }
    }

    Mock::given(method("POST"))
        .and(path("/api/training/v2/runs/query"))
        .and(header("authorization", format!("Bearer {personal_token}")))
        .respond_with(AssertNoTeamInRunsQuery)
        .mount(&server)
        .await;

    // `whoami` human + JSON
    let out = river_bin(tmp.path()).args(["whoami"]).output().unwrap();
    assert_eq!(out.status.code(), Some(0));
    let whoami_human = String::from_utf8_lossy(&out.stdout);
    assert!(whoami_human.contains("Personal account"), "{whoami_human}");
    assert!(!whoami_human.contains("Role:"), "{whoami_human}");

    let out = river_bin(tmp.path())
        .args(["whoami", "--json"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let whoami_json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(whoami_json["cli_session"]["team_id"].is_null());
    assert!(whoami_json["cli_session"]["team_name"].is_null());
    assert!(whoami_json["cli_session"]["role"].is_null());

    // `auth status` human + JSON
    let out = river_bin(tmp.path())
        .args(["auth", "status"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let status_human = String::from_utf8_lossy(&out.stdout);
    assert!(status_human.contains("Personal account"), "{status_human}");
    assert!(!status_human.contains("Role:"), "{status_human}");

    let out = river_bin(tmp.path())
        .args(["auth", "status", "--json"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let status_json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(status_json["team_id"].is_null());
    assert!(status_json["team_name"].is_null());
    assert!(status_json["role"].is_null());

    // `auth sessions list` human + JSON
    let out = river_bin(tmp.path())
        .args(["auth", "sessions", "list"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let sessions_human = String::from_utf8_lossy(&out.stdout);
    assert!(
        sessions_human.contains("Personal account"),
        "{sessions_human}"
    );
    assert!(
        sessions_human.contains(&old_team_id.to_string()),
        "{sessions_human}"
    );

    let out = river_bin(tmp.path())
        .args(["auth", "sessions", "list", "--json"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let sessions_json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(sessions_json["sessions"][0]["team_id"].is_null());
    assert_eq!(
        sessions_json["sessions"][1]["team_id"],
        old_team_id.to_string()
    );

    // `runs list` succeeds with no team_id and no X-River-Team header
    let out = river_bin(tmp.path())
        .args(["runs", "list", "--json"])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let runs_json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(runs_json["runs"][0]["training_run_id"], "run_personal_1");

    // 4. `auth login --with-token` importing a personal token onto a profile with a previous team
    //    must not send the stale X-River-Team header and must clear stored team_id.
    seed_profile(
        tmp.path(),
        "default",
        &server.uri(),
        TEST_TOKEN,
        old_team_id,
    );
    let out = river_bin(tmp.path())
        .args([
            "auth",
            "login",
            "--with-token",
            "--console-url",
            &server.uri(),
        ])
        .write_stdin(format!("{personal_token}\n"))
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let wt_human = String::from_utf8_lossy(&out.stdout);
    assert!(wt_human.contains("Personal account"), "{wt_human}");
    let creds = CredentialsStore::load(tmp.path()).unwrap();
    assert_eq!(creds.profiles.get("default").unwrap().team_id, None);
    let cfg = CliConfig::load(tmp.path()).unwrap();
    assert_eq!(cfg.profiles.get("default").unwrap().team_id, None);

    // 5. Personal `RIVER_CLI_TOKEN` over a profile with a saved team MUST NOT inherit the
    //    profile's team_id (no X-River-Team header and no team_id in runs list body).
    seed_profile(
        tmp.path(),
        "default",
        &server.uri(),
        TEST_TOKEN,
        old_team_id,
    );
    for args in [
        vec!["whoami", "--json"],
        vec!["auth", "status", "--json"],
        vec!["auth", "sessions", "list", "--json"],
        vec!["runs", "list", "--json"],
    ] {
        let out = river_bin(tmp.path())
            .env("RIVER_CLI_TOKEN", personal_token)
            .env("RIVER_CLI_TOKEN_ORIGIN", server.uri())
            .args(&args)
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(0),
            "env personal token failed for {args:?}: stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // 6. Stored personal credentials (`session_id: Some`, `team_id: None`) with a stale `team_id`
    //    remaining ONLY in config.toml MUST NOT send X-River-Team or body team_id on requests,
    //    and `context show`/`context list` must report team_id: null.
    let mut store = CredentialsStore::load(tmp.path()).unwrap();
    store
        .upsert_profile(
            tmp.path(),
            "default",
            StoredCredential {
                token: personal_token.to_string(),
                origin: server.uri(),
                session_id: Some(personal_session_id),
                token_prefix: Some("pers1234".to_string()),
                email: Some("solo@example.com".to_string()),
                team_id: None,
                team_name: None,
                role: None,
                scope: Some("full".to_string()),
                expires_at: Some(Utc::now() + chrono::Duration::hours(12)),
            },
        )
        .unwrap();
    for args in [vec!["whoami", "--json"], vec!["runs", "list", "--json"]] {
        let out = river_bin(tmp.path()).args(&args).output().unwrap();
        assert_eq!(
            out.status.code(),
            Some(0),
            "stored personal session with stale config.toml team failed for {args:?}: stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    let show_out = river_bin(tmp.path())
        .args(["context", "show", "--json"])
        .output()
        .unwrap();
    assert_eq!(show_out.status.code(), Some(0));
    let show_json: Value = serde_json::from_slice(&show_out.stdout).unwrap();
    assert!(
        show_json["team_id"].is_null(),
        "context show must not fall back to stale config team: {show_json}"
    );

    let list_out = river_bin(tmp.path())
        .args(["context", "list", "--json"])
        .output()
        .unwrap();
    assert_eq!(list_out.status.code(), Some(0));
    let list_json: Value = serde_json::from_slice(&list_out.stdout).unwrap();
    let default_row = list_json["profiles"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["name"] == "default")
        .unwrap();
    assert!(
        default_row["team_id"].is_null(),
        "context list must not fall back to stale config team: {default_row}"
    );

    // 7. Team `RIVER_CLI_TOKEN` WITHOUT `--team` resolves its own pinned team via header-free
    //    `/api/me` and sends the matching X-River-Team header and runs query team_id — even
    //    over a profile with a DIFFERENT saved team or an empty config directory!
    let env_team_id = Uuid::new_v4();
    let env_team_token = "rvcli_env_team_session_token_abcdef0123456789";
    Mock::given(method("GET"))
        .and(path("/api/me"))
        .and(header("authorization", format!("Bearer {env_team_token}")))
        .respond_with(AssertNoTeamHeader {
            body: json!({
                "email": "team@example.com",
                "name": "Team Dev",
                "picture": null,
                "authenticated": true,
                "authorized": true,
                "cli_session": {
                    "session_id": team_session_id,
                    "token_prefix": "team5678",
                    "team_id": env_team_id,
                    "team_name": "Env Team",
                    "role": "owner",
                    "scope": "full",
                    "expires_at": "2026-12-09T00:00:00Z"
                }
            }),
        })
        .mount(&server)
        .await;

    struct AssertExactTeamInRunsQuery {
        expected_team: Uuid,
    }
    impl Respond for AssertExactTeamInRunsQuery {
        fn respond(&self, request: &Request) -> ResponseTemplate {
            let hdr = request
                .headers
                .get("x-river-team")
                .and_then(|v| v.to_str().ok());
            assert_eq!(
                hdr,
                Some(self.expected_team.to_string().as_str()),
                "team RIVER_CLI_TOKEN must send its own pinned X-River-Team header"
            );
            let body: Value = serde_json::from_slice(&request.body).unwrap();
            assert_eq!(
                body["team_id"],
                self.expected_team.to_string(),
                "team RIVER_CLI_TOKEN must send its own pinned team_id in runs query body"
            );
            ResponseTemplate::new(200).set_body_json(json!({
                "runs": [{
                    "training_run_id": "run_env_team_1",
                    "name": "team-sft",
                    "base_model": "Qwen/Qwen3-8B",
                    "status": "completed",
                    "run_by": ["team@example.com"],
                    "created_at": "2026-12-08T00:00:00Z",
                    "last_seen": "2026-12-08T01:00:00Z"
                }],
                "next_cursor": null
            }))
        }
    }

    Mock::given(method("POST"))
        .and(path("/api/training/v2/runs/query"))
        .and(header("authorization", format!("Bearer {env_team_token}")))
        .respond_with(AssertExactTeamInRunsQuery {
            expected_team: env_team_id,
        })
        .mount(&server)
        .await;

    // 7a. Team RIVER_CLI_TOKEN over a profile seeded with a DIFFERENT team (`old_team_id`)
    seed_profile(
        tmp.path(),
        "default",
        &server.uri(),
        TEST_TOKEN,
        old_team_id,
    );
    let out_env_team = river_bin(tmp.path())
        .env("RIVER_CLI_TOKEN", env_team_token)
        .env("RIVER_CLI_TOKEN_ORIGIN", server.uri())
        .args(["runs", "list", "--json"])
        .output()
        .unwrap();
    assert_eq!(
        out_env_team.status.code(),
        Some(0),
        "team RIVER_CLI_TOKEN over different profile failed: stderr={}",
        String::from_utf8_lossy(&out_env_team.stderr)
    );
    let runs_env_team: Value = serde_json::from_slice(&out_env_team.stdout).unwrap();
    assert_eq!(
        runs_env_team["runs"][0]["training_run_id"],
        "run_env_team_1"
    );

    // 7b. Team RIVER_CLI_TOKEN in a brand-new empty config directory (no config.toml at all)
    let empty_cfg = TempDir::new().unwrap();
    let out_empty = river_bin(empty_cfg.path())
        .env("RIVER_CLI_TOKEN", env_team_token)
        .env("RIVER_CLI_TOKEN_ORIGIN", server.uri())
        .args(["runs", "list", "--console-url", &server.uri(), "--json"])
        .output()
        .unwrap();
    assert_eq!(
        out_empty.status.code(),
        Some(0),
        "team RIVER_CLI_TOKEN with empty config dir failed: stderr={}",
        String::from_utf8_lossy(&out_empty.stderr)
    );
}
