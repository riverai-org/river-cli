//! Strictly separated browser PKCE loopback and device-code authentication flows.
//!
//! Security invariants:
//! - Browser flow binds `127.0.0.1:0`, sends `callback_port` + random 32B `state`,
//!   opens `{console_url}{verification_path_complete}`, validates `state` in constant time,
//!   and completes ONLY via `POST /api/cli/auth/exchange` (never `/poll`).
//! - Device flow sends NO `callback_port` or `state`, prints bare `{console_url}{verification_path}`
//!   and `user_code` to stderr, and completes ONLY via `POST /api/cli/auth/poll` (never `/exchange`).
//! - Both flows use PKCE S256 (`BASE64URL(SHA256(code_verifier))`).
//! - Verification paths returned by Console are validated as safe relative paths before joining onto
//!   the CLI's own validated `console_url`.

use std::io::IsTerminal;
use std::time::{Duration, Instant};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::{DateTime, Utc};
use rand::RngExt;
use reqwest::{Method, StatusCode, header::HeaderMap};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use url::Url;
use uuid::Uuid;

use crate::client::{ConsoleClient, http_response_to_error};
use crate::config::canonical_origin;
use crate::credentials::validate_cli_token;
use crate::error::{CliError, CliResult, ExitCode};

/// Login flow kind on the Console wire contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthFlowKind {
    Browser,
    Device,
}

/// CLI session scope on the Console wire contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, clap::ValueEnum)]
#[serde(rename_all = "snake_case")]
pub enum AuthScope {
    #[value(name = "full")]
    Full,
    #[value(name = "read-only", alias = "read_only")]
    ReadOnly,
}

impl AuthScope {
    pub const fn as_wire_str(self) -> &'static str {
        match self {
            Self::Full => "full",
            Self::ReadOnly => "read_only",
        }
    }
}

/// PKCE S256 verifier + challenge pair.
#[derive(Clone)]
pub struct PkcePair {
    pub verifier: String,
    pub challenge: String,
    pub method: &'static str,
}

impl std::fmt::Debug for PkcePair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PkcePair")
            .field("verifier", &"[REDACTED]")
            .field("challenge", &self.challenge)
            .field("method", &self.method)
            .finish()
    }
}

impl PkcePair {
    pub fn generate() -> Self {
        let mut bytes = [0u8; 32];
        rand::rng().fill(&mut bytes);
        let verifier = URL_SAFE_NO_PAD.encode(bytes);
        Self::from_verifier(verifier)
    }

    pub fn from_verifier(verifier: String) -> Self {
        let digest = Sha256::digest(verifier.as_bytes());
        let challenge = URL_SAFE_NO_PAD.encode(digest);
        Self {
            verifier,
            challenge,
            method: "S256",
        }
    }
}

/// Generate a random 32-byte URL-safe base64url OAuth `state` token.
pub fn generate_state() -> String {
    let mut bytes = [0u8; 32];
    rand::rng().fill(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Detect whether to use browser loopback flow or device-code flow.
///
/// Auto-selects device flow when:
/// - `--no-browser` or `--device` is set, OR
/// - `SSH_CONNECTION` or `SSH_TTY` is set and non-empty, OR
/// - Linux without `DISPLAY` or `WAYLAND_DISPLAY`, OR
/// - stdin is not a terminal.
pub fn detect_flow(force_device: bool) -> AuthFlowKind {
    detect_flow_with(
        force_device,
        std::env::consts::OS,
        std::io::stdin().is_terminal(),
        |name| std::env::var_os(name).is_some_and(|v| !v.is_empty()),
    )
}

pub fn detect_flow_with(
    force_device: bool,
    os: &str,
    stdin_is_tty: bool,
    env_is_set: impl Fn(&str) -> bool,
) -> AuthFlowKind {
    if force_device || !stdin_is_tty {
        return AuthFlowKind::Device;
    }
    let remote = env_is_set("SSH_CONNECTION") || env_is_set("SSH_TTY");
    let has_display =
        matches!(os, "macos" | "windows") || env_is_set("DISPLAY") || env_is_set("WAYLAND_DISPLAY");
    if remote || !has_display {
        AuthFlowKind::Device
    } else {
        AuthFlowKind::Browser
    }
}

/// Parameters supplied to `run_browser_login` / `run_device_login`.
#[derive(Debug, Clone)]
pub struct LoginParams {
    pub device_name: String,
    pub scope: AuthScope,
    pub ttl_seconds: Option<u64>,
    pub team_id: Option<Uuid>,
    pub quiet: bool,
}

#[derive(Debug, Serialize)]
struct StartAuthRequest {
    flow: AuthFlowKind,
    code_challenge: String,
    code_challenge_method: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    callback_port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    state: Option<String>,
    device_name: String,
    os: String,
    arch: String,
    cli_version: String,
    scope: AuthScope,
    #[serde(skip_serializing_if = "Option::is_none")]
    ttl_seconds: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    team_id: Option<Uuid>,
}

#[derive(Deserialize)]
pub struct StartAuthResponse {
    pub request_id: Uuid,
    pub user_code: String,
    pub verification_path: String,
    #[serde(default)]
    pub verification_path_complete: Option<String>,
    #[serde(default)]
    pub poll_secret: Option<String>,
    pub expires_in: u64,
    pub interval_seconds: u64,
}

impl std::fmt::Debug for StartAuthResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StartAuthResponse")
            .field("request_id", &self.request_id)
            .field("user_code", &self.user_code)
            .field("verification_path", &self.verification_path)
            .field(
                "verification_path_complete",
                &self
                    .verification_path_complete
                    .as_ref()
                    .map(|_| "[REDACTED]"),
            )
            .field(
                "poll_secret",
                &self.poll_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .field("expires_in", &self.expires_in)
            .field("interval_seconds", &self.interval_seconds)
            .finish()
    }
}

#[derive(Serialize)]
struct ExchangeAuthRequest {
    request_id: Uuid,
    exchange_code: String,
    code_verifier: String,
}

impl std::fmt::Debug for ExchangeAuthRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExchangeAuthRequest")
            .field("request_id", &self.request_id)
            .field("exchange_code", &"[REDACTED]")
            .field("code_verifier", &"[REDACTED]")
            .finish()
    }
}

#[derive(Serialize)]
struct PollAuthRequest {
    request_id: Uuid,
    poll_secret: String,
    code_verifier: String,
}

impl std::fmt::Debug for PollAuthRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PollAuthRequest")
            .field("request_id", &self.request_id)
            .field("poll_secret", &"[REDACTED]")
            .field("code_verifier", &"[REDACTED]")
            .finish()
    }
}

/// Token + session metadata returned by `/api/cli/auth/exchange` and approved `/api/cli/auth/poll`.
#[derive(Clone, Serialize, Deserialize)]
pub struct AuthTokenResponse {
    pub token: String,
    pub session_id: Uuid,
    pub token_prefix: String,
    pub email: String,
    #[serde(default)]
    pub team_id: Option<Uuid>,
    #[serde(default)]
    pub team_name: Option<String>,
    #[serde(default)]
    pub role: Option<String>,
    pub scope: String,
    pub expires_at: DateTime<Utc>,
}

impl std::fmt::Debug for AuthTokenResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthTokenResponse")
            .field("token", &"[REDACTED]")
            .field("session_id", &self.session_id)
            .field("token_prefix", &self.token_prefix)
            .field("email", &self.email)
            .field("team_id", &self.team_id)
            .field("team_name", &self.team_name)
            .field("role", &self.role)
            .field("scope", &self.scope)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// Build an actionable error when `/api/cli/auth/*` returns HTTP 404.
///
/// Console returns `404` on `/api/cli/auth/*` when CLI auth is not enabled on the
/// target Console origin.
fn cli_auth_unavailable_error(client: &ConsoleClient) -> CliError {
    let origin = canonical_origin(client.base_url());
    CliError {
        exit_code: ExitCode::NotFoundOrConflict,
        code: "cli_auth_unavailable".to_string(),
        http_status: Some(404),
        message: format!("CLI login isn't available on this Console ({origin})."),
        hint: Some(
            "Use `--console-url <URL>` or `river context set-profile <name> --console-url <URL>` to target a Console with CLI auth enabled."
                .to_string(),
        ),
        retry_after_seconds: None,
    }
}

fn map_cli_auth_error(client: &ConsoleClient, err: CliError) -> CliError {
    if err.http_status == Some(404) {
        cli_auth_unavailable_error(client)
    } else {
        err
    }
}

/// Join a Console-returned relative verification path (e.g. `/cli/authorize?code=...`)
/// onto the CLI's own validated `console_url`, refusing any cross-origin or non-relative path.
pub fn join_verification_path(console_url: &Url, relative_path: &str) -> CliResult<Url> {
    let trimmed = relative_path.trim();
    if !trimmed.starts_with('/')
        || trimmed.starts_with("//")
        || trimmed.contains("://")
        || trimmed.contains('\\')
        || trimmed
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(CliError::network(
            "invalid_verification_path",
            "Server returned an invalid verification path.",
            None,
        ));
    }

    let joined = console_url.join(trimmed).map_err(|err| {
        CliError::network(
            "invalid_verification_path",
            format!("Failed to join verification path: {err}"),
            None,
        )
    })?;

    if canonical_origin(&joined) != canonical_origin(console_url) {
        return Err(CliError::network(
            "invalid_verification_path",
            "Server verification path resolved to a different origin.",
            None,
        ));
    }
    Ok(joined)
}

/// Execute the browser PKCE loopback login flow.
///
/// Strictly separated from device flow: binds `127.0.0.1:0`, opens `{console_url}{verification_path_complete}`,
/// verifies `state` in constant time on `/callback`, and exchanges via `POST /api/cli/auth/exchange`.
pub async fn run_browser_login(
    client: &ConsoleClient,
    params: &LoginParams,
    open_browser: impl FnOnce(&str) -> Result<(), String>,
) -> CliResult<AuthTokenResponse> {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.map_err(|err| {
        CliError::io(format!(
            "Failed to bind local loopback callback listener on 127.0.0.1:0: {err}"
        ))
    })?;
    let callback_port = listener
        .local_addr()
        .map_err(|err| {
            CliError::io(format!(
                "Failed to inspect loopback listener address: {err}"
            ))
        })?
        .port();

    let pkce = PkcePair::generate();
    let state = generate_state();

    let start_req = StartAuthRequest {
        flow: AuthFlowKind::Browser,
        code_challenge: pkce.challenge.clone(),
        code_challenge_method: pkce.method,
        callback_port: Some(callback_port),
        state: Some(state.clone()),
        device_name: params.device_name.clone(),
        os: std::env::consts::OS.to_string(),
        arch: std::env::consts::ARCH.to_string(),
        cli_version: env!("CARGO_PKG_VERSION").to_string(),
        scope: params.scope,
        ttl_seconds: params.ttl_seconds,
        team_id: params.team_id,
    };

    let start_resp: StartAuthResponse = client
        .post_json("/api/cli/auth/start", &start_req, false, false)
        .await
        .map_err(|err| map_cli_auth_error(client, err))?;

    let verify_rel = start_resp
        .verification_path_complete
        .as_deref()
        .unwrap_or(&start_resp.verification_path);
    let verify_url = join_verification_path(client.base_url(), verify_rel)?;

    if !params.quiet {
        eprintln!("Opening browser to authenticate with River Console...");
        eprintln!("  URL:  {verify_url}");
        eprintln!("  Code: {}", start_resp.user_code);
        eprintln!("Verify the code in your browser matches before approving.");
    }

    if let Err(err) = open_browser(verify_url.as_str())
        && !params.quiet
    {
        eprintln!("Could not open browser automatically ({err}). Open the URL above manually.");
    }

    let timeout = Duration::from_secs(start_resp.expires_in.clamp(1, 600));
    let exchange_code = wait_for_loopback_callback(listener, &state, timeout).await?;

    let exchange_req = ExchangeAuthRequest {
        request_id: start_resp.request_id,
        exchange_code,
        code_verifier: pkce.verifier,
    };

    let mut token_resp: AuthTokenResponse = client
        .post_json("/api/cli/auth/exchange", &exchange_req, false, false)
        .await
        .map_err(|err| map_cli_auth_error(client, err))?;
    token_resp.token = validate_cli_token(&token_resp.token)?;
    Ok(token_resp)
}

/// Execute the headless / SSH device-code login flow.
///
/// Strictly separated from browser flow: sends no `callback_port` or `state`, prints bare
/// `{console_url}{verification_path}` and `user_code` prominently to stderr, and polls
/// `POST /api/cli/auth/poll` until approved, denied, or expired.
pub async fn run_device_login(
    client: &ConsoleClient,
    params: &LoginParams,
) -> CliResult<AuthTokenResponse> {
    let pkce = PkcePair::generate();

    let start_req = StartAuthRequest {
        flow: AuthFlowKind::Device,
        code_challenge: pkce.challenge.clone(),
        code_challenge_method: pkce.method,
        callback_port: None,
        state: None,
        device_name: params.device_name.clone(),
        os: std::env::consts::OS.to_string(),
        arch: std::env::consts::ARCH.to_string(),
        cli_version: env!("CARGO_PKG_VERSION").to_string(),
        scope: params.scope,
        ttl_seconds: params.ttl_seconds,
        team_id: params.team_id,
    };

    let start_resp: StartAuthResponse = client
        .post_json("/api/cli/auth/start", &start_req, false, false)
        .await
        .map_err(|err| map_cli_auth_error(client, err))?;

    let poll_secret = start_resp.poll_secret.ok_or_else(|| {
        CliError::network(
            "missing_poll_secret",
            "Console did not return a poll_secret for device-code login.",
            None,
        )
    })?;

    // Device flow MUST display only the bare verification_path (never verification_path_complete).
    let verify_url = join_verification_path(client.base_url(), &start_resp.verification_path)?;

    eprintln!("To sign in, open this URL in a browser:");
    eprintln!("  {verify_url}");
    eprintln!();
    eprintln!("Then manually enter this verification code:");
    eprintln!(
        "  {}",
        crate::output::sanitize_terminal_text(&start_resp.user_code)
    );
    eprintln!();
    if !params.quiet {
        eprintln!("Waiting for approval...");
    }

    let deadline = Instant::now() + Duration::from_secs(start_resp.expires_in.max(1));
    let interval = Duration::from_secs(start_resp.interval_seconds.max(1));

    let poll_req = PollAuthRequest {
        request_id: start_resp.request_id,
        poll_secret,
        code_verifier: pkce.verifier,
    };
    let poll_body = serde_json::to_vec(&poll_req)
        .map_err(|err| CliError::io(format!("Failed to serialize poll request: {err}")))?;

    loop {
        if !interval.is_zero() {
            let now = Instant::now();
            if now >= deadline {
                return Err(CliError::auth(
                    "expired_token",
                    "Login request expired before approval.",
                    Some("Run 'river auth login' to start a new login request.".to_string()),
                ));
            }
            tokio::time::sleep(interval.min(deadline - now)).await;
        }

        let resp = client
            .send_raw(
                Method::POST,
                "/api/cli/auth/poll",
                &[],
                &HeaderMap::new(),
                Some(poll_body.clone()),
                Some("application/json"),
                false,
                false,
            )
            .await?;

        match resp.status {
            StatusCode::ACCEPTED => {
                // 202 Pending — keep polling until deadline.
                if Instant::now() >= deadline {
                    return Err(CliError::auth(
                        "expired_token",
                        "Login request expired before approval.",
                        Some("Run 'river auth login' to start a new login request.".to_string()),
                    ));
                }
            }
            StatusCode::OK => {
                let mut token_resp: AuthTokenResponse = serde_json::from_slice(&resp.body)
                    .map_err(|err| {
                        CliError::network(
                            "invalid_response_json",
                            format!("Failed to parse approved auth response: {err}"),
                            None,
                        )
                    })?;
                token_resp.token = validate_cli_token(&token_resp.token)?;
                return Ok(token_resp);
            }
            StatusCode::BAD_REQUEST => {
                let err_val = serde_json::from_slice::<serde_json::Value>(&resp.body).ok();
                let code = err_val
                    .as_ref()
                    .and_then(|v| v.get("error"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("bad_request");
                let msg = err_val
                    .as_ref()
                    .and_then(|v| v.get("message"))
                    .and_then(|v| v.as_str());
                match code {
                    "access_denied" => {
                        return Err(CliError::auth(
                            "access_denied",
                            msg.unwrap_or("Login request was denied."),
                            Some("Run 'river auth login' to try again.".to_string()),
                        ));
                    }
                    "expired_token" => {
                        return Err(CliError::auth(
                            "expired_token",
                            msg.unwrap_or("Login request expired before approval."),
                            Some(
                                "Run 'river auth login' to start a new login request.".to_string(),
                            ),
                        ));
                    }
                    _ => return Err(http_response_to_error(&resp)),
                }
            }
            StatusCode::TOO_MANY_REQUESTS => {
                let err = http_response_to_error(&resp);
                if let Some(wait_secs) = err.retry_after_seconds {
                    let wait = Duration::from_secs(wait_secs);
                    let now = Instant::now();
                    if now + wait < deadline {
                        tokio::time::sleep(wait).await;
                        continue;
                    }
                }
                return Err(err);
            }
            StatusCode::NOT_FOUND => return Err(cli_auth_unavailable_error(client)),
            _ => return Err(http_response_to_error(&resp)),
        }
    }
}

/// Accept connections on the bound loopback listener until a valid `/callback?code=...&state=...`
/// arrives with constant-time verified `state`, or the timeout elapses.
async fn wait_for_loopback_callback(
    listener: TcpListener,
    expected_state: &str,
    timeout: Duration,
) -> CliResult<String> {
    let deadline = tokio::time::Instant::now() + timeout;

    loop {
        let now = tokio::time::Instant::now();
        if now >= deadline {
            return Err(CliError::auth(
                "login_timeout",
                "Timed out waiting for browser authentication callback.",
                Some(
                    "Run 'river auth login' again, or use 'river auth login --device' if the browser cannot reach 127.0.0.1."
                        .to_string(),
                ),
            ));
        }

        let remaining = deadline - now;
        let accept_res = tokio::time::timeout(remaining, listener.accept()).await;
        let (mut stream, _) = match accept_res {
            Ok(Ok(conn)) => conn,
            Ok(Err(err)) => {
                return Err(CliError::io(format!(
                    "Loopback callback listener error: {err}"
                )));
            }
            Err(_) => {
                return Err(CliError::auth(
                    "login_timeout",
                    "Timed out waiting for browser authentication callback.",
                    Some("Run 'river auth login' again.".to_string()),
                ));
            }
        };

        // Accumulate the HTTP request line until CRLF/LF (bounded to 8 KiB and 5 s total)
        // so callbacks delivered across multiple TCP writes are parsed reliably.
        let mut buf = Vec::with_capacity(1024);
        let read_deadline = Instant::now() + Duration::from_secs(5);
        let mut chunk = [0u8; 1024];
        loop {
            if buf.contains(&b'\n') || buf.len() >= 8192 {
                break;
            }
            let Some(read_rem) = read_deadline.checked_duration_since(Instant::now()) else {
                break;
            };
            let max_read = (8192 - buf.len()).min(chunk.len());
            match tokio::time::timeout(read_rem, stream.read(&mut chunk[..max_read])).await {
                Ok(Ok(0)) => break,
                Ok(Ok(n)) => buf.extend_from_slice(&chunk[..n]),
                _ => break,
            }
        }
        if buf.is_empty() {
            continue;
        }
        let request_str = String::from_utf8_lossy(&buf);
        let Some(first_line) = request_str
            .split_once('\n')
            .map(|(line, _)| line.trim_end_matches('\r'))
        else {
            let _ = write_http_response(
                &mut stream,
                "400 Bad Request",
                "<!doctype html><html><body><p>Incomplete request line.</p></body></html>",
            )
            .await;
            continue;
        };

        let mut parts = first_line.split_whitespace();
        let method = parts.next().unwrap_or("");
        let target = parts.next().unwrap_or("");

        if method != "GET" {
            let _ = write_http_response(
                &mut stream,
                "405 Method Not Allowed",
                "<!doctype html><html><body><p>Method not allowed.</p></body></html>",
            )
            .await;
            continue;
        }

        let (path_part, query_part) = match target.split_once('?') {
            Some((p, q)) => (p, q),
            None => (target, ""),
        };

        if path_part != "/callback" {
            let _ = write_http_response(
                &mut stream,
                "404 Not Found",
                "<!doctype html><html><body><p>Not found.</p></body></html>",
            )
            .await;
            continue;
        }

        let mut code: Option<String> = None;
        let mut state: Option<String> = None;
        let mut error_param: Option<String> = None;

        for (k, v) in url::form_urlencoded::parse(query_part.as_bytes()) {
            match k.as_ref() {
                "code" => code = Some(v.into_owned()),
                "state" => state = Some(v.into_owned()),
                "error" => error_param = Some(v.into_owned()),
                _ => {}
            }
        }

        // Validate `state` using constant-time byte comparison BEFORE acting on code or error.
        let state_valid = state.as_deref().is_some_and(|got| {
            let got_bytes = got.as_bytes();
            let exp_bytes = expected_state.as_bytes();
            got_bytes.len() == exp_bytes.len() && bool::from(got_bytes.ct_eq(exp_bytes))
        });

        if !state_valid {
            let _ = write_http_response(
                &mut stream,
                "400 Bad Request",
                "<!doctype html><html><body><h1>Invalid state</h1><p>State verification failed. Please retry from your terminal.</p></body></html>",
            )
            .await;
            continue;
        }

        if let Some(err_code) = error_param {
            let _ = write_http_response(
                &mut stream,
                "200 OK",
                "<!doctype html><html><body><h1>Sign-in cancelled</h1><p>You may close this tab.</p></body></html>",
            )
            .await;
            return Err(CliError::auth(
                err_code,
                "Authentication was not approved in the browser.",
                Some("Run 'river auth login' to try again.".to_string()),
            ));
        }

        if let Some(exchange_code) = code.filter(|c| !c.is_empty()) {
            let _ = write_http_response(
                &mut stream,
                "200 OK",
                "<!doctype html><html><body><h1>Signed in</h1><p>Signed in — close this tab.</p></body></html>",
            )
            .await;
            return Ok(exchange_code);
        }

        let _ = write_http_response(
            &mut stream,
            "400 Bad Request",
            "<!doctype html><html><body><p>Missing authorization code.</p></body></html>",
        )
        .await;
    }
}

async fn write_http_response(
    stream: &mut tokio::net::TcpStream,
    status: &str,
    html_body: &str,
) -> std::io::Result<()> {
    let response = format!(
        "HTTP/1.1 {status}\r\n\
         Content-Type: text/html; charset=utf-8\r\n\
         Cache-Control: no-store\r\n\
         Connection: close\r\n\
         Content-Length: {}\r\n\r\n\
         {html_body}",
        html_body.len()
    );
    stream.write_all(response.as_bytes()).await?;
    stream.flush().await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::validate_console_url;

    #[test]
    fn pkce_s256_matches_rfc_7636_test_vector() {
        // RFC 7636 Appendix B test vector
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk".to_string();
        let pkce = PkcePair::from_verifier(verifier);
        assert_eq!(pkce.method, "S256");
        assert_eq!(
            pkce.challenge,
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );

        let generated = PkcePair::generate();
        assert_eq!(generated.verifier.len(), 43);
        assert_eq!(generated.challenge.len(), 43);
        assert_ne!(generated.verifier, generated.challenge);
    }

    #[test]
    fn flow_detection_handles_ssh_headless_tty_and_flags() {
        assert_eq!(
            detect_flow_with(true, "macos", true, |_| false),
            AuthFlowKind::Device
        );
        assert_eq!(
            detect_flow_with(false, "macos", false, |_| false),
            AuthFlowKind::Device
        );
        assert_eq!(
            detect_flow_with(false, "macos", true, |k| k == "SSH_CONNECTION"),
            AuthFlowKind::Device
        );
        assert_eq!(
            detect_flow_with(false, "macos", true, |k| k == "SSH_TTY"),
            AuthFlowKind::Device
        );
        assert_eq!(
            detect_flow_with(false, "linux", true, |_| false),
            AuthFlowKind::Device
        );
        assert_eq!(
            detect_flow_with(false, "linux", true, |k| k == "DISPLAY"),
            AuthFlowKind::Browser
        );
        assert_eq!(
            detect_flow_with(false, "linux", true, |k| k == "WAYLAND_DISPLAY"),
            AuthFlowKind::Browser
        );
        assert_eq!(
            detect_flow_with(false, "macos", true, |_| false),
            AuthFlowKind::Browser
        );
    }

    #[test]
    fn join_verification_path_rejects_cross_origin_and_non_relative() {
        let base = validate_console_url("https://console.river.ai").unwrap();
        assert_eq!(
            join_verification_path(&base, "/cli/authorize")
                .unwrap()
                .as_str(),
            "https://console.river.ai/cli/authorize"
        );
        assert_eq!(
            join_verification_path(&base, "/cli/authorize?code=ABCD-EFGH")
                .unwrap()
                .as_str(),
            "https://console.river.ai/cli/authorize?code=ABCD-EFGH"
        );

        assert!(join_verification_path(&base, "https://evil.com/cli/authorize").is_err());
        assert!(join_verification_path(&base, "//evil.com/cli/authorize").is_err());
        assert!(join_verification_path(&base, "javascript:alert(1)").is_err());
        assert!(join_verification_path(&base, "cli/authorize").is_err());
    }
}
