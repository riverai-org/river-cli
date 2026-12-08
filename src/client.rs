//! HTTP client for River Console with rustls TLS, redacting verbose logs,
//! `x-river-unavailable-cells` and `x-river-cli-warning` warnings, relative `/api/` path safety,
//! and deterministic errors.

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use indicatif::{ProgressBar, ProgressStyle};
use percent_encoding::percent_decode_str;
use rand::RngExt;
use reqwest::header::{
    AUTHORIZATION, CONTENT_RANGE, CONTENT_TYPE, HeaderMap, HeaderName, HeaderValue, LOCATION,
    RANGE, RETRY_AFTER,
};
use reqwest::{Client, Method, StatusCode};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::Value;
use url::{Host, Url};
use uuid::Uuid;

use crate::commands::{ExportWriter, reject_non_regular_destination};
use crate::config::canonical_origin;
use crate::error::{CliError, CliResult};
use crate::output::sanitize_terminal_text;

pub const UNAVAILABLE_CELLS_HEADER: &str = "x-river-unavailable-cells";
pub const CLI_WARNING_HEADER: &str = "x-river-cli-warning";
pub const TEAM_HEADER: &str = "X-River-Team";

const MAX_CLI_WARNING_CHARS: usize = 512;

static PENDING_CLI_WARNING: Mutex<Option<String>> = Mutex::new(None);

/// Record the first non-empty sanitized `x-river-cli-warning` header seen during
/// this CLI invocation. Deferred until command exit so structured `--json` errors
/// can fold the notice into `error.hint` without emitting non-JSON text on stderr.
fn record_cli_warning(raw: &str) {
    let Some(warning) = sanitize_cli_warning(raw) else {
        return;
    };
    let mut slot = PENDING_CLI_WARNING
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if slot.is_none() {
        *slot = Some(warning);
    }
}

/// Take any deferred `x-river-cli-warning` notice recorded during the invocation.
pub fn take_cli_warning() -> Option<String> {
    PENDING_CLI_WARNING
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .take()
}

/// Raw HTTP response returned by `ConsoleClient::send_raw`.
#[derive(Debug)]
pub struct RawResponse {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Vec<u8>,
}

/// Metadata returned after streaming an authenticated Console GET response to a writer.
#[derive(Debug)]
pub struct StreamedApiResponse {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub bytes_written: u64,
}

/// Summary returned after streaming a credential-free signed URL download to disk.
#[derive(Debug, Clone, Serialize)]
pub struct SignedDownloadResult {
    pub bytes_written: u64,
    pub resumed_from: u64,
    pub total_bytes: u64,
    pub already_complete: bool,
}

/// Authenticated (or anonymous for public/auth-start routes) River Console HTTP client.
#[derive(Clone)]
pub struct ConsoleClient {
    http: Client,
    base_url: Url,
    token: Option<String>,
    team_id: Option<Uuid>,
    resolve_env_team: bool,
    resolved_env_team: Arc<tokio::sync::OnceCell<Option<Uuid>>>,
    verbose: bool,
}

impl std::fmt::Debug for ConsoleClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConsoleClient")
            .field("base_url", &self.base_url)
            .field("token", &self.token.as_ref().map(|_| "[REDACTED]"))
            .field("team_id", &self.team_id)
            .field("resolve_env_team", &self.resolve_env_team)
            .field("verbose", &self.verbose)
            .finish()
    }
}

impl ConsoleClient {
    pub fn new(
        base_url: Url,
        token: Option<String>,
        team_id: Option<Uuid>,
        verbose: bool,
    ) -> CliResult<Self> {
        let mut builder = Client::builder()
            .user_agent(format!("river-cli/{}", env!("CARGO_PKG_VERSION")))
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(15))
            .timeout(Duration::from_secs(60));
        if is_loopback_url(&base_url) {
            builder = builder.no_proxy();
        }
        let http = builder.build().map_err(|err| {
            CliError::network(
                "http_client_init_failed",
                format!("Failed to initialize HTTP client: {err}"),
                None,
            )
        })?;

        Ok(Self {
            http,
            base_url,
            token,
            team_id,
            resolve_env_team: false,
            resolved_env_team: Arc::new(tokio::sync::OnceCell::new()),
            verbose,
        })
    }

    /// Enable lazy header-free `/api/me` resolution for an environment `RIVER_CLI_TOKEN`
    /// that did not specify an explicit `--team` / `RIVER_TEAM` override.
    pub fn with_env_team_resolution(mut self) -> Self {
        self.resolve_env_team = true;
        self
    }

    /// Resolve the effective `team_id` for this client, querying header-free `/api/me` once
    /// when using an un-overridden `RIVER_CLI_TOKEN` so team tokens send their own pinned
    /// `X-River-Team` and personal tokens send none.
    pub async fn resolve_effective_team_id(&self) -> CliResult<Option<Uuid>> {
        if self.team_id.is_some() || !self.resolve_env_team || self.token.is_none() {
            return Ok(self.team_id);
        }
        let resolved = self
            .resolved_env_team
            .get_or_try_init(|| async {
                let raw = self
                    .send_raw_with_team(
                        Method::GET,
                        "/api/me",
                        &[],
                        &HeaderMap::new(),
                        None,
                        None,
                        true,
                        None,
                    )
                    .await?;
                if !raw.status.is_success() {
                    return Err(http_response_to_error(&raw));
                }
                let val: Value = serde_json::from_slice(&raw.body).map_err(|err| {
                    CliError::network(
                        "invalid_response_json",
                        format!(
                            "Failed parsing /api/me response while resolving token scope: {err}"
                        ),
                        None,
                    )
                })?;
                let team_id = val
                    .get("cli_session")
                    .and_then(|s| s.get("team_id"))
                    .and_then(Value::as_str)
                    .map(Uuid::parse_str)
                    .transpose()
                    .map_err(|err| {
                        CliError::network(
                            "invalid_response_json",
                            format!("Invalid team_id UUID in /api/me response: {err}"),
                            None,
                        )
                    })?;
                Ok::<Option<Uuid>, CliError>(team_id)
            })
            .await?;
        Ok(*resolved)
    }

    fn emit_response_warnings(&self, resp_headers: &HeaderMap) {
        // Surface `x-river-unavailable-cells` as a warning on stderr (never stdout).
        if let Some(unavailable) = resp_headers
            .get(UNAVAILABLE_CELLS_HEADER)
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|v| !v.is_empty())
        {
            eprintln!(
                "Warning: partial results; unavailable cells: {}",
                sanitize_terminal_text(unavailable)
            );
        }

        // Capture `x-river-cli-warning` (server-driven CLI upgrade/deprecation notices)
        // for controlled emission once at command exit (respecting `--quiet` and JSON errors).
        if let Some(raw_warning) = resp_headers
            .get(CLI_WARNING_HEADER)
            .and_then(|v| v.to_str().ok())
        {
            record_cli_warning(raw_warning);
        }
    }

    pub fn base_url(&self) -> &Url {
        &self.base_url
    }

    pub fn team_id(&self) -> Option<Uuid> {
        self.team_id
    }

    /// Execute an HTTP request against a validated relative `/api/...` path and return the raw response.
    ///
    /// NOTE: On `401` (or any error), this client NEVER modifies or deletes local credentials.
    #[allow(clippy::too_many_arguments)]
    pub async fn send_raw(
        &self,
        method: Method,
        api_path: &str,
        query: &[(String, String)],
        extra_headers: &HeaderMap,
        body: Option<Vec<u8>>,
        content_type: Option<&str>,
        include_auth: bool,
        include_team: bool,
    ) -> CliResult<RawResponse> {
        let url = build_safe_api_url(&self.base_url, api_path, query)?;
        let effective_team = if !include_team || !include_auth {
            None
        } else if self.team_id.is_some() {
            self.team_id
        } else if self.resolve_env_team && url.path() != "/api/me" {
            self.resolve_effective_team_id().await?
        } else {
            None
        };
        self.send_raw_with_team(
            method,
            api_path,
            query,
            extra_headers,
            body,
            content_type,
            include_auth,
            effective_team,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn send_raw_with_team(
        &self,
        method: Method,
        api_path: &str,
        query: &[(String, String)],
        extra_headers: &HeaderMap,
        body: Option<Vec<u8>>,
        content_type: Option<&str>,
        include_auth: bool,
        team_id: Option<Uuid>,
    ) -> CliResult<RawResponse> {
        let url = build_safe_api_url(&self.base_url, api_path, query)?;

        let mut headers = HeaderMap::new();
        if include_auth && let Some(ref token) = self.token {
            let value = HeaderValue::from_str(&format!("Bearer {token}")).map_err(|_| {
                CliError::auth(
                    "invalid_token_header",
                    "CLI token contains invalid header characters.",
                    None,
                )
            })?;
            headers.insert(AUTHORIZATION, value);
        }
        if let Some(team_id) = team_id {
            let value = HeaderValue::from_str(&team_id.to_string()).map_err(|_| {
                CliError::usage("invalid_team_header", "Invalid team UUID header.", None)
            })?;
            headers.insert(HeaderName::from_static("x-river-team"), value);
        }
        if let Some(ct) = content_type {
            let value = HeaderValue::from_str(ct).map_err(|_| {
                CliError::usage(
                    "invalid_header",
                    format!("Invalid Content-Type '{ct}'."),
                    None,
                )
            })?;
            headers.insert(CONTENT_TYPE, value);
        }
        for (name, value) in extra_headers {
            if is_forbidden_custom_header(name) {
                return Err(CliError::usage(
                    "forbidden_header",
                    format!("Custom '{name}' headers are not allowed."),
                    Some(
                        "Authentication is managed automatically via 'river auth login' or RIVER_API_KEY."
                            .to_string(),
                    ),
                ));
            }
            headers.insert(name.clone(), value.clone());
        }

        if self.verbose {
            log_request_redacted(&method, &url, &headers);
        }

        let mut req = self
            .http
            .request(method.clone(), url.clone())
            .headers(headers);
        if let Some(bytes) = body {
            req = req.body(bytes);
        }

        let response = req.send().await.map_err(|err| {
            let err = err.without_url();
            let safe_path = redact_api_path_for_error(api_path);
            let hint = if err.is_timeout() {
                Some("Request timed out. Check network connectivity and retry.".to_string())
            } else if err.is_connect() {
                Some(format!(
                    "Could not connect to {}. Verify --console-url and network connectivity.",
                    canonical_origin(&self.base_url)
                ))
            } else {
                None
            };
            CliError::network(
                "network_error",
                format!("HTTP request failed ({method} {safe_path}): {err}"),
                hint,
            )
        })?;

        let status = response.status();
        let resp_headers = response.headers().clone();
        let resp_bytes = response.bytes().await.map_err(|err| {
            let err = err.without_url();
            CliError::network(
                "response_read_error",
                format!("Failed reading HTTP response body: {err}"),
                None,
            )
        })?;

        if self.verbose {
            log_response_redacted(status, &resp_headers, resp_bytes.len());
        }

        self.emit_response_warnings(&resp_headers);

        Ok(RawResponse {
            status,
            headers: resp_headers,
            body: resp_bytes.to_vec(),
        })
    }

    pub async fn get_json<T: DeserializeOwned>(&self, api_path: &str) -> CliResult<T> {
        self.get_json_with_query(api_path, &[]).await
    }

    pub async fn get_json_with_query<T: DeserializeOwned>(
        &self,
        api_path: &str,
        query: &[(String, String)],
    ) -> CliResult<T> {
        let resp = self
            .send_raw(
                Method::GET,
                api_path,
                query,
                &HeaderMap::new(),
                None,
                None,
                true,
                true,
            )
            .await?;
        parse_json_or_error(resp)
    }

    pub async fn get_public_json<T: DeserializeOwned>(&self, api_path: &str) -> CliResult<T> {
        let resp = self
            .send_raw(
                Method::GET,
                api_path,
                &[],
                &HeaderMap::new(),
                None,
                None,
                false,
                false,
            )
            .await?;
        parse_json_or_error(resp)
    }

    pub async fn post_json<B: Serialize, T: DeserializeOwned>(
        &self,
        api_path: &str,
        body: &B,
        include_auth: bool,
        include_team: bool,
    ) -> CliResult<T> {
        let bytes = serde_json::to_vec(body)
            .map_err(|err| CliError::io(format!("Failed to serialize request JSON: {err}")))?;
        let resp = self
            .send_raw(
                Method::POST,
                api_path,
                &[],
                &HeaderMap::new(),
                Some(bytes),
                Some("application/json"),
                include_auth,
                include_team,
            )
            .await?;
        parse_json_or_error(resp)
    }

    pub async fn put_json<B: Serialize, T: DeserializeOwned>(
        &self,
        api_path: &str,
        body: &B,
    ) -> CliResult<T> {
        let bytes = serde_json::to_vec(body)
            .map_err(|err| CliError::io(format!("Failed to serialize request JSON: {err}")))?;
        let resp = self
            .send_raw(
                Method::PUT,
                api_path,
                &[],
                &HeaderMap::new(),
                Some(bytes),
                Some("application/json"),
                true,
                true,
            )
            .await?;
        parse_json_or_error(resp)
    }

    pub async fn post_empty_json<T: DeserializeOwned>(&self, api_path: &str) -> CliResult<T> {
        let resp = self
            .send_raw(
                Method::POST,
                api_path,
                &[],
                &HeaderMap::new(),
                None,
                None,
                true,
                true,
            )
            .await?;
        parse_json_or_error(resp)
    }

    pub async fn post_no_content(&self, api_path: &str) -> CliResult<()> {
        let resp = self
            .send_raw(
                Method::POST,
                api_path,
                &[],
                &HeaderMap::new(),
                None,
                None,
                true,
                true,
            )
            .await?;
        if resp.status.is_success() {
            Ok(())
        } else {
            Err(http_response_to_error(&resp))
        }
    }

    pub async fn patch_json<B: Serialize, T: DeserializeOwned>(
        &self,
        api_path: &str,
        body: &B,
    ) -> CliResult<T> {
        let bytes = serde_json::to_vec(body)
            .map_err(|err| CliError::io(format!("Failed to serialize request JSON: {err}")))?;
        let resp = self
            .send_raw(
                Method::PATCH,
                api_path,
                &[],
                &HeaderMap::new(),
                Some(bytes),
                Some("application/json"),
                true,
                true,
            )
            .await?;
        parse_json_or_error(resp)
    }

    pub async fn delete_json<T: DeserializeOwned>(&self, api_path: &str) -> CliResult<T> {
        let resp = self
            .send_raw(
                Method::DELETE,
                api_path,
                &[],
                &HeaderMap::new(),
                None,
                None,
                true,
                true,
            )
            .await?;
        parse_json_or_error(resp)
    }

    pub async fn delete_json_with_body<B: Serialize, T: DeserializeOwned>(
        &self,
        api_path: &str,
        body: &B,
    ) -> CliResult<T> {
        let bytes = serde_json::to_vec(body)
            .map_err(|err| CliError::io(format!("Failed to serialize request JSON: {err}")))?;
        let resp = self
            .send_raw(
                Method::DELETE,
                api_path,
                &[],
                &HeaderMap::new(),
                Some(bytes),
                Some("application/json"),
                true,
                true,
            )
            .await?;
        parse_json_or_error(resp)
    }

    pub async fn delete_no_content(&self, api_path: &str) -> CliResult<()> {
        let resp = self
            .send_raw(
                Method::DELETE,
                api_path,
                &[],
                &HeaderMap::new(),
                None,
                None,
                true,
                true,
            )
            .await?;
        if resp.status.is_success() {
            Ok(())
        } else {
            Err(http_response_to_error(&resp))
        }
    }

    /// Download a validated external signed URL directly to `dest` without sending
    /// `Authorization`, `X-River-Team`, or `Referer` headers, following bounded validated
    /// redirects (e.g., API server signed file endpoint -> 302 -> GCS) and verifying exact byte length.
    pub async fn download_signed_url_to_file(
        &self,
        raw_url: &str,
        dest: &Path,
        expected_size: u64,
    ) -> CliResult<u64> {
        let url =
            validate_signed_download_url_for_origin(raw_url, is_loopback_url(&self.base_url))?;

        if self.verbose {
            eprintln!(
                "> GET {}{} [signed query redacted]",
                canonical_origin(&url),
                url.path()
            );
        }

        let mut response = send_signed_get(&url, &HeaderMap::new())
            .await
            .map_err(|err| {
                if err.code == "download_network_error" {
                    CliError::network(
                        "download_network_error",
                        format!(
                            "Failed downloading signed object from {}{}: {}",
                            canonical_origin(&url),
                            url.path(),
                            err.message
                        ),
                        None,
                    )
                } else {
                    err
                }
            })?;

        let status = response.status();
        if self.verbose {
            eprintln!("< HTTP {status} (signed download)");
        }
        if !status.is_success() {
            let headers = response.headers().clone();
            let body = response
                .bytes()
                .await
                .map(|b| b.to_vec())
                .unwrap_or_default();
            return Err(http_response_to_error(&RawResponse {
                status,
                headers,
                body,
            }));
        }

        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(dest).map_err(|err| {
            CliError::io(format!(
                "Failed to create staging file '{}': {err}",
                dest.display()
            ))
        })?;
        enforce_private_file_handle(&file, dest)?;

        let mut written: u64 = 0;
        while let Some(chunk) = response.chunk().await.map_err(|err| {
            let err = err.without_url();
            CliError::network(
                "download_stream_error",
                format!("Failed reading signed download stream: {err}"),
                None,
            )
        })? {
            let next_total = written.checked_add(chunk.len() as u64).ok_or_else(|| {
                CliError::network(
                    "download_size_mismatch",
                    "Downloaded file size overflowed expected bounds.".to_string(),
                    None,
                )
            })?;
            if next_total > expected_size {
                return Err(CliError::network(
                    "download_size_mismatch",
                    format!(
                        "Downloaded bytes ({next_total}+) exceeded manifest size ({expected_size} bytes) for '{}'.",
                        dest.display()
                    ),
                    Some("Retry the download; staging directory was cleaned up.".to_string()),
                ));
            }
            file.write_all(&chunk).map_err(|err| {
                CliError::io(format!(
                    "Failed writing downloaded bytes to '{}': {err}",
                    dest.display()
                ))
            })?;
            written = next_total;
        }

        file.flush().map_err(|err| {
            CliError::io(format!(
                "Failed flushing downloaded file '{}': {err}",
                dest.display()
            ))
        })?;

        if written != expected_size {
            return Err(CliError::network(
                "download_size_mismatch",
                format!(
                    "Downloaded file size mismatch for '{}': expected {expected_size} bytes, got {written} bytes.",
                    dest.display()
                ),
                Some("Retry the download; staging directory was cleaned up.".to_string()),
            ));
        }

        Ok(written)
    }

    /// Stream an authenticated GET response from a validated `/api/...` route into a writer.
    ///
    /// `make_writer` is invoked only AFTER a `2xx` HTTP status is received, so failed requests
    /// never create or truncate an output file. Surfaces `x-river-unavailable-cells` warnings to stderr.
    pub async fn stream_get_to_writer<F>(
        &self,
        api_path: &str,
        query: &[(String, String)],
        make_writer: F,
    ) -> CliResult<StreamedApiResponse>
    where
        F: FnOnce(&HeaderMap) -> CliResult<ExportWriter>,
    {
        let url = build_safe_api_url(&self.base_url, api_path, query)?;

        let effective_team = self.resolve_effective_team_id().await?;
        let mut headers = HeaderMap::new();
        if let Some(ref token) = self.token {
            let value = HeaderValue::from_str(&format!("Bearer {token}")).map_err(|_| {
                CliError::auth(
                    "invalid_token_header",
                    "CLI token contains invalid header characters.",
                    None,
                )
            })?;
            headers.insert(AUTHORIZATION, value);
        }
        if let Some(team_id) = effective_team {
            let value = HeaderValue::from_str(&team_id.to_string()).map_err(|_| {
                CliError::usage("invalid_team_header", "Invalid team UUID header.", None)
            })?;
            headers.insert(HeaderName::from_static("x-river-team"), value);
        }

        if self.verbose {
            log_request_redacted(&Method::GET, &url, &headers);
        }

        let mut response = self
            .http
            .request(Method::GET, url)
            .headers(headers)
            .send()
            .await
            .map_err(|err| {
                let err = err.without_url();
                let safe_path = redact_api_path_for_error(api_path);
                let hint = if err.is_timeout() {
                    Some("Request timed out. Check network connectivity and retry.".to_string())
                } else if err.is_connect() {
                    Some(format!(
                        "Could not connect to {}. Verify --console-url and network connectivity.",
                        canonical_origin(&self.base_url)
                    ))
                } else {
                    None
                };
                CliError::network(
                    "network_error",
                    format!("HTTP request failed (GET {safe_path}): {err}"),
                    hint,
                )
            })?;

        let status = response.status();
        let resp_headers = response.headers().clone();

        if !status.is_success() {
            let body = response
                .bytes()
                .await
                .map_err(|err| {
                    let err = err.without_url();
                    CliError::network(
                        "response_read_error",
                        format!("Failed reading HTTP response body: {err}"),
                        None,
                    )
                })?
                .to_vec();
            if self.verbose {
                log_response_redacted(status, &resp_headers, body.len());
            }
            self.emit_response_warnings(&resp_headers);
            return Err(http_response_to_error(&RawResponse {
                status,
                headers: resp_headers,
                body,
            }));
        }

        self.emit_response_warnings(&resp_headers);

        let mut writer = make_writer(&resp_headers)?;
        let mut bytes_written: u64 = 0;
        while let Some(chunk) = response.chunk().await.map_err(|err| {
            let err = err.without_url();
            CliError::network(
                "response_read_error",
                format!("Failed reading streamed HTTP response: {err}"),
                None,
            )
        })? {
            writer
                .write_all(&chunk)
                .map_err(|err| CliError::io(format!("Failed writing streamed response: {err}")))?;
            bytes_written = bytes_written.saturating_add(chunk.len() as u64);
        }
        writer.finish()?;

        if self.verbose {
            log_response_redacted(
                status,
                &resp_headers,
                usize::try_from(bytes_written).unwrap_or(usize::MAX),
            );
        }

        Ok(StreamedApiResponse {
            status,
            headers: resp_headers,
            bytes_written,
        })
    }
}

/// Returns true if a caller-supplied custom header is forbidden on `river api` / `send_raw`.
pub fn is_forbidden_custom_header(name: &HeaderName) -> bool {
    matches!(
        name.as_str(),
        "authorization" | "proxy-authorization" | "cookie" | "host"
    )
}

/// Validate an external signed download URL (or external HTTPS handoff URL).
///
/// Enforces `https://` for all hosts, allowing explicit loopback `http://`
/// (`127.0.0.1`, `localhost`, `[::1]`) only when `allow_loopback_http` is true
/// (e.g., when talking to a local loopback Console in tests).
pub fn validate_signed_download_url_for_origin(
    raw: &str,
    allow_loopback_http: bool,
) -> CliResult<Url> {
    let trimmed = raw.trim();
    let parsed = Url::parse(trimmed).map_err(|err| {
        CliError::usage(
            "invalid_download_url",
            format!("Refusing invalid download URL: {err}"),
            Some("Expected an absolute https:// URL.".to_string()),
        )
    })?;

    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(CliError::usage(
            "invalid_download_url",
            "Refusing download URL containing embedded credentials.",
            None,
        ));
    }

    let Some(host) = parsed.host() else {
        return Err(CliError::usage(
            "invalid_download_url",
            "Refusing download URL without a host.",
            None,
        ));
    };

    match parsed.scheme() {
        "https" => Ok(parsed),
        "http" => {
            if allow_loopback_http && is_explicit_loopback(&host) {
                Ok(parsed)
            } else {
                Err(CliError::usage(
                    "insecure_download_url",
                    "Refusing insecure http:// download URL: HTTPS is required.",
                    Some("Only https:// URLs are permitted.".to_string()),
                ))
            }
        }
        other => Err(CliError::usage(
            "invalid_download_url",
            format!("Refusing unsupported download URL scheme '{other}://'."),
            Some("Only https:// URLs are permitted.".to_string()),
        )),
    }
}

/// Validate an external signed download URL allowing explicit loopback `http://`.
pub fn validate_signed_download_url(raw: &str) -> CliResult<Url> {
    validate_signed_download_url_for_origin(raw, true)
}

fn is_explicit_loopback(host: &Host<&str>) -> bool {
    match host {
        Host::Domain(domain) => domain.eq_ignore_ascii_case("localhost"),
        Host::Ipv4(ip) => *ip == Ipv4Addr::LOCALHOST,
        Host::Ipv6(ip) => *ip == Ipv6Addr::LOCALHOST,
    }
}

pub fn is_loopback_url(url: &Url) -> bool {
    url.host().is_some_and(|host| match host {
        Host::Domain(domain) => domain.eq_ignore_ascii_case("localhost"),
        Host::Ipv4(ip) => ip.is_loopback(),
        Host::Ipv6(ip) => ip.is_loopback(),
    })
}

/// Build a single-hop credential-free, Referer-free HTTP client for a signed download hop.
///
/// Uses `Policy::none()` so every redirect hop is explicitly validated before following,
/// and scopes `.no_proxy()` strictly to loopback destinations so a loopback endpoint
/// redirecting to remote object storage still honors outbound proxy configuration.
fn build_signed_hop_client(hop_url: &Url) -> CliResult<Client> {
    let mut builder = Client::builder()
        .user_agent(format!("river-cli/{}", env!("CARGO_PKG_VERSION")))
        .referer(false)
        .connect_timeout(Duration::from_secs(15))
        .read_timeout(Duration::from_secs(120))
        .redirect(reqwest::redirect::Policy::none());
    if is_loopback_url(hop_url) {
        builder = builder.no_proxy();
    }
    builder.build().map_err(|err| {
        CliError::network(
            "http_client_init_failed",
            format!("Failed to initialize download HTTP client: {err}"),
            None,
        )
    })
}

/// Send a credential-free signed GET, manually following up to 5 validated redirects
/// with per-destination loopback proxy bypass.
async fn send_signed_get(initial_url: &Url, headers: &HeaderMap) -> CliResult<reqwest::Response> {
    const MAX_REDIRECTS: usize = 5;
    let initial_is_loopback_http = initial_url.scheme() == "http" && is_loopback_url(initial_url);
    let mut current_url = initial_url.clone();

    for hops in 0..=MAX_REDIRECTS {
        let http = build_signed_hop_client(&current_url)?;
        let response = http
            .get(current_url.clone())
            .headers(headers.clone())
            .send()
            .await
            .map_err(|err| {
                let err = err.without_url();
                CliError::network(
                    "download_network_error",
                    format!("Signed URL download failed: {err}"),
                    Some(
                        "Retry the command; use --resume to continue a partial download."
                            .to_string(),
                    ),
                )
            })?;

        if !response.status().is_redirection() {
            return Ok(response);
        }

        if hops >= MAX_REDIRECTS {
            return Err(CliError::network(
                "download_network_error",
                "Too many redirects while downloading signed URL.",
                None,
            ));
        }

        let location = response
            .headers()
            .get(LOCATION)
            .and_then(|v| v.to_str().ok())
            .ok_or_else(|| {
                CliError::network(
                    "download_network_error",
                    "Signed download redirect is missing a valid Location header.",
                    None,
                )
            })?;
        let next = current_url.join(location).map_err(|_| {
            CliError::network(
                "download_network_error",
                "Signed download redirect Location could not be resolved.",
                None,
            )
        })?;
        let safe_scheme = match (next.scheme(), next.host()) {
            ("https", Some(_)) => true,
            ("http", Some(host)) => initial_is_loopback_http && is_explicit_loopback(&host),
            _ => false,
        };
        if !safe_scheme || !next.username().is_empty() || next.password().is_some() {
            return Err(CliError::network(
                "download_network_error",
                "Refusing insecure or invalid redirect target while downloading signed URL.",
                None,
            ));
        }
        current_url = next;
    }

    Err(CliError::network(
        "download_network_error",
        "Too many redirects while downloading signed URL.",
        None,
    ))
}

struct TempFileGuard {
    path: Option<PathBuf>,
}

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }

    fn disarm(&mut self) {
        self.path = None;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if let Some(path) = self.path.take() {
            let _ = fs::remove_file(path);
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ResumeTarget {
    ClaimedPartFile,
    DestFile,
}

fn partial_staging_path(dest: &Path) -> PathBuf {
    let parent = dest
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = dest
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("download");
    parent.join(format!(".{file_name}.river-part"))
}

fn unique_active_staging_path(dest: &Path) -> PathBuf {
    let parent = dest
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = dest
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("download");
    let suffix: u64 = rand::rng().random();
    parent.join(format!(
        ".{file_name}.river-active.{:x}.{suffix:016x}",
        std::process::id()
    ))
}

fn reject_non_regular_if_exists(path: &Path) -> CliResult<()> {
    reject_non_regular_destination(path)
}

async fn wait_for_interrupt() {
    #[cfg(unix)]
    {
        let mut sigterm =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = async {
                if let Some(ref mut s) = sigterm {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

fn open_regular_nofollow(path: &Path, append: bool) -> CliResult<Option<File>> {
    let mut opts = OpenOptions::new();
    if append {
        opts.append(true);
    } else {
        opts.read(true);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // O_NONBLOCK ensures a FIFO at `path` never blocks inside open(2)
        // before we inspect the descriptor's file type.
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    match opts.open(path) {
        Ok(file) => {
            let meta = file.metadata().map_err(|err| {
                CliError::io(format!("Failed to inspect '{}': {err}", path.display()))
            })?;
            if !meta.file_type().is_file() {
                return Err(CliError::usage(
                    "invalid_output_path",
                    format!("Refusing non-regular file path '{}'.", path.display()),
                    Some("Pass a regular file path.".to_string()),
                ));
            }
            Ok(Some(file))
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        #[cfg(unix)]
        Err(err) if err.raw_os_error() == Some(libc::ELOOP) => Err(CliError::usage(
            "invalid_output_path",
            format!("Refusing to access symbolic link '{}'.", path.display()),
            Some("Pass a regular file path instead of a symlink.".to_string()),
        )),
        #[cfg(unix)]
        Err(err) if err.raw_os_error() == Some(libc::ENXIO) => Err(CliError::usage(
            "invalid_output_path",
            format!("Refusing non-regular file path '{}'.", path.display()),
            Some("Pass a regular file path.".to_string()),
        )),
        Err(err) => Err(CliError::io(format!(
            "Failed to open '{}': {err}",
            path.display()
        ))),
    }
}

fn create_unique_active_file(dest: &Path) -> CliResult<(File, PathBuf)> {
    if let Some(parent) = dest.parent().filter(|p| !p.as_os_str().is_empty())
        && parent != Path::new(".")
    {
        fs::create_dir_all(parent).map_err(|err| {
            CliError::io(format!(
                "Failed to create output directory '{}': {err}",
                parent.display()
            ))
        })?;
    }
    for _ in 0..16 {
        let candidate = unique_active_staging_path(dest);
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        }
        match opts.open(&candidate) {
            Ok(file) => {
                if let Err(err) = enforce_private_file_handle(&file, dest) {
                    drop(file);
                    let _ = fs::remove_file(&candidate);
                    return Err(err);
                }
                return Ok((file, candidate));
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => {
                return Err(CliError::io(format!(
                    "Failed to create staging file for '{}': {err}",
                    dest.display()
                )));
            }
        }
    }
    Err(CliError::io(format!(
        "Failed to allocate a unique staging file for '{}'.",
        dest.display()
    )))
}

fn claim_part_file_exclusively(part_path: &Path, dest: &Path) -> CliResult<Option<(PathBuf, u64)>> {
    let Some(part_file) = open_regular_nofollow(part_path, false)? else {
        return Ok(None);
    };
    let len = part_file
        .metadata()
        .map_err(|err| {
            CliError::io(format!(
                "Failed to inspect partial file '{}' for --resume: {err}",
                part_path.display()
            ))
        })?
        .len();
    drop(part_file);
    if len == 0 {
        return Ok(None);
    }

    // Atomically move `.river-part` to an exclusive per-transfer path so concurrent
    // transfers can never overwrite or publish each other's active staging file.
    for _ in 0..16 {
        let active = unique_active_staging_path(dest);
        if fs::symlink_metadata(&active).is_ok() {
            continue;
        }
        match fs::rename(part_path, &active) {
            Ok(()) => {
                let Some(claimed) = open_regular_nofollow(&active, false)? else {
                    return Ok(None);
                };
                let claimed_len = claimed
                    .metadata()
                    .map_err(|err| {
                        CliError::io(format!(
                            "Failed to inspect claimed partial file '{}': {err}",
                            active.display()
                        ))
                    })?
                    .len();
                return Ok(Some((active, claimed_len)));
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(err) => {
                return Err(CliError::io(format!(
                    "Failed claiming partial file '{}' for --resume: {err}",
                    part_path.display()
                )));
            }
        }
    }
    Err(CliError::io(format!(
        "Failed allocating exclusive staging path to resume '{}'.",
        dest.display()
    )))
}

fn save_active_as_resumable_part(active_path: &Path, part_path: &Path) {
    if reject_non_regular_if_exists(part_path).is_ok() {
        let _ = fs::rename(active_path, part_path);
    }
}

/// Stream a file from an external signed URL to `dest` with ZERO River credentials.
///
/// Security invariants:
/// - Uses an isolated credential-free `reqwest::Client` that NEVER sends `Authorization`
///   or `X-River-Team` (nor `Cookie`).
/// - Enforces `https://` everywhere (allowing explicit loopback `http://` only when
///   `allow_loopback_http` is true, and never downgrading an `https://` URL to `http://`).
/// - Refuses symlinks and non-regular files (using `O_NOFOLLOW | O_NONBLOCK` on Unix)
///   and isolates each active transfer in a unique `0600` `.river-active.<pid>.<rand>` file
///   before atomically renaming into `dest`.
/// - On mid-stream interruption after receiving partial bytes, promotes the exclusive
///   active file to sibling `0600` `.river-part` so a follow-up `--resume` can continue
///   with HTTP `Range`, while discarding corrupt/oversized partials.
/// - Enforces `expected_bytes` when supplied across `200`, `206`, and `416` responses.
/// - Redacts signed query parameters in `--verbose` logs.
pub async fn download_signed_url(
    raw_url: &str,
    dest: &Path,
    resume: bool,
    expected_bytes: Option<u64>,
    allow_loopback_http: bool,
    verbose: bool,
    show_progress: bool,
) -> CliResult<SignedDownloadResult> {
    let url = validate_signed_download_url_for_origin(raw_url, allow_loopback_http)?;
    let part_path = partial_staging_path(dest);
    reject_non_regular_if_exists(dest)?;
    reject_non_regular_if_exists(&part_path)?;

    let mut claimed_active: Option<(PathBuf, TempFileGuard)> = None;
    let mut dest_resume_file: Option<File> = None;
    let (resume_target, resume_offset) = if resume {
        // Inspect existing `dest` first; only claim `.river-part` when `dest` does not exist
        // or `.river-part` is strictly newer than `dest`.
        let opened_dest = open_regular_nofollow(dest, false)?;
        let dest_meta = match opened_dest.as_ref() {
            Some(f) => Some(f.metadata().map_err(|err| {
                CliError::io(format!(
                    "Failed to inspect existing file '{}' for --resume: {err}",
                    dest.display()
                ))
            })?),
            None => None,
        };
        let part_meta = match open_regular_nofollow(&part_path, false)? {
            Some(f) => Some(f.metadata().map_err(|err| {
                CliError::io(format!(
                    "Failed to inspect partial file '{}' for --resume: {err}",
                    part_path.display()
                ))
            })?),
            None => None,
        };
        let prefer_part = match (&dest_meta, &part_meta) {
            (None, Some(pm)) => pm.len() > 0,
            (Some(dm), Some(pm)) => {
                pm.len() > 0
                    && pm
                        .modified()
                        .ok()
                        .zip(dm.modified().ok())
                        .is_some_and(|(pt, dt)| pt > dt)
            }
            _ => false,
        };

        if prefer_part && let Some((active, len)) = claim_part_file_exclusively(&part_path, dest)? {
            claimed_active = Some((active.clone(), TempFileGuard::new(active)));
            (Some(ResumeTarget::ClaimedPartFile), len)
        } else if let Some(dm) = dest_meta
            && dm.len() > 0
        {
            dest_resume_file = opened_dest;
            (Some(ResumeTarget::DestFile), dm.len())
        } else {
            (None, 0)
        }
    } else {
        (None, 0)
    };

    if let Some(expected) = expected_bytes
        && resume_offset > expected
    {
        return Err(CliError::usage(
            "invalid_resume_offset",
            format!(
                "Existing partial file for '{}' ({resume_offset} bytes) exceeds expected export size ({expected} bytes) for --resume.",
                dest.display()
            ),
            Some("Re-run without --resume to download a fresh copy.".to_string()),
        ));
    }

    let mut headers = HeaderMap::new();
    if resume_offset > 0 {
        let range_val =
            HeaderValue::from_str(&format!("bytes={resume_offset}-")).map_err(|err| {
                CliError::io(format!(
                    "Failed to build Range header for offset {resume_offset}: {err}"
                ))
            })?;
        headers.insert(RANGE, range_val);
    }

    if verbose {
        log_signed_request_redacted(&url, &headers);
    }

    let interrupt = wait_for_interrupt();
    tokio::pin!(interrupt);

    let mut response = tokio::select! {
        biased;
        _ = &mut interrupt => {
            if let Some((active_path, mut guard)) = claimed_active.take() {
                save_active_as_resumable_part(&active_path, &part_path);
                guard.disarm();
            }
            return Err(CliError::network(
                "download_interrupted",
                "Download interrupted before completion.",
                Some("Re-run with --resume to continue from any saved partial bytes.".to_string()),
            ));
        }
        res = send_signed_get(&url, &headers) => match res {
            Ok(resp) => resp,
            Err(err) => {
                if let Some((active_path, mut guard)) = claimed_active.take() {
                    save_active_as_resumable_part(&active_path, &part_path);
                    guard.disarm();
                }
                return Err(err);
            }
        },
    };

    let status = response.status();
    let resp_headers = response.headers().clone();

    if status == StatusCode::RANGE_NOT_SATISFIABLE && resume_offset > 0 {
        let remote_total = resp_headers
            .get(CONTENT_RANGE)
            .and_then(|v| v.to_str().ok())
            .and_then(parse_content_range_total);
        let matches_remote = remote_total.is_none_or(|rt| rt == resume_offset);
        let matches_expected = expected_bytes.is_none_or(|exp| exp == resume_offset);
        let confirmed_complete = remote_total == Some(resume_offset)
            || (remote_total.is_none() && expected_bytes == Some(resume_offset));

        if matches_remote && matches_expected && confirmed_complete {
            let active_path = match (&resume_target, &claimed_active) {
                (Some(ResumeTarget::ClaimedPartFile), Some((p, _))) => p.as_path(),
                _ => dest,
            };
            let existing = if resume_target == Some(ResumeTarget::DestFile) {
                dest_resume_file.take().ok_or_else(|| {
                    CliError::io(format!(
                        "Existing file '{}' was not open before completion check.",
                        dest.display()
                    ))
                })?
            } else {
                open_regular_nofollow(active_path, false)?.ok_or_else(|| {
                    CliError::io(format!(
                        "Partial file '{}' disappeared before completion check.",
                        active_path.display()
                    ))
                })?
            };
            let actual_len = existing
                .metadata()
                .map_err(|err| {
                    CliError::io(format!(
                        "Failed to verify size of '{}': {err}",
                        active_path.display()
                    ))
                })?
                .len();
            if actual_len != resume_offset {
                return Err(CliError::usage(
                    "invalid_resume_offset",
                    format!(
                        "File '{}' changed size during --resume (expected {resume_offset} bytes, found {actual_len} bytes).",
                        active_path.display()
                    ),
                    Some("Re-run without --resume to download a fresh copy.".to_string()),
                ));
            }
            enforce_private_file_handle(&existing, dest)?;
            if let Some((claimed_path, mut guard)) = claimed_active.take() {
                existing.sync_all().map_err(|err| {
                    CliError::io(format!("Failed syncing '{}': {err}", dest.display()))
                })?;
                drop(existing);
                reject_non_regular_if_exists(dest)?;
                fs::rename(&claimed_path, dest).map_err(|err| {
                    CliError::io(format!(
                        "Failed moving completed download into '{}': {err}",
                        dest.display()
                    ))
                })?;
                guard.disarm();
            }
            if verbose {
                log_response_redacted(status, &resp_headers, 0);
            }
            return Ok(SignedDownloadResult {
                bytes_written: 0,
                resumed_from: resume_offset,
                total_bytes: resume_offset,
                already_complete: true,
            });
        }
        return Err(CliError::usage(
            "invalid_resume_offset",
            format!(
                "Existing partial file for '{}' ({resume_offset} bytes) does not match expected remote size for --resume.",
                dest.display()
            ),
            Some("Re-run without --resume to download a fresh copy.".to_string()),
        ));
    }

    let (mut file, effective_resume_offset, mut staged_active): (
        File,
        u64,
        Option<(PathBuf, TempFileGuard)>,
    ) = match status {
        StatusCode::PARTIAL_CONTENT if resume_offset > 0 => {
            if let Some(cr) = resp_headers
                .get(CONTENT_RANGE)
                .and_then(|v| v.to_str().ok())
            {
                let expected_prefix = format!("bytes {resume_offset}-");
                if !cr.trim().starts_with(&expected_prefix) {
                    return Err(CliError::network(
                        "unexpected_content_range",
                        format!(
                            "Server returned unexpected Content-Range '{}' for resume offset {resume_offset}.",
                            sanitize_terminal_text(cr)
                        ),
                        Some("Re-run without --resume to download a fresh copy.".to_string()),
                    ));
                }
                if let (Some(expected), Some(remote_total)) =
                    (expected_bytes, parse_content_range_total(cr))
                    && remote_total != expected
                {
                    return Err(CliError::network(
                        "download_size_mismatch",
                        format!(
                            "Remote Content-Range total ({remote_total} bytes) does not match expected export size ({expected} bytes)."
                        ),
                        Some("Re-run without --resume to download a fresh copy.".to_string()),
                    ));
                }
            }
            let (file, staged) = if let Some((active_path, guard)) = claimed_active.take() {
                let file = open_regular_nofollow(&active_path, true)?.ok_or_else(|| {
                    CliError::io(format!(
                        "Partial file '{}' disappeared before resume append.",
                        active_path.display()
                    ))
                })?;
                let actual_len = file
                    .metadata()
                    .map_err(|err| {
                        CliError::io(format!(
                            "Failed to verify size of '{}': {err}",
                            active_path.display()
                        ))
                    })?
                    .len();
                if actual_len != resume_offset {
                    return Err(CliError::usage(
                        "invalid_resume_offset",
                        format!(
                            "File '{}' changed size before resume append (expected {resume_offset} bytes, found {actual_len} bytes).",
                            active_path.display()
                        ),
                        Some("Re-run without --resume to download a fresh copy.".to_string()),
                    ));
                }
                enforce_private_file_handle(&file, dest)?;
                (file, Some((active_path, guard)))
            } else {
                // Copy the verified prefix from the already-opened `dest` descriptor into an
                // exclusive active staging file so concurrent `--resume` invocations never
                // re-open or append into the same destination inode.
                let mut src = dest_resume_file.take().ok_or_else(|| {
                    CliError::io(format!(
                        "Existing file '{}' was not open for resume copy.",
                        dest.display()
                    ))
                })?;
                let actual_len = src
                    .metadata()
                    .map_err(|err| {
                        CliError::io(format!(
                            "Failed to verify size of '{}': {err}",
                            dest.display()
                        ))
                    })?
                    .len();
                if actual_len != resume_offset {
                    return Err(CliError::usage(
                        "invalid_resume_offset",
                        format!(
                            "File '{}' changed size before resume copy (expected {resume_offset} bytes, found {actual_len} bytes).",
                            dest.display()
                        ),
                        Some("Re-run without --resume to download a fresh copy.".to_string()),
                    ));
                }
                let (mut active_file, active_path) = create_unique_active_file(dest)?;
                let guard = TempFileGuard::new(active_path.clone());
                let copied = std::io::copy(&mut src, &mut active_file).map_err(|err| {
                    CliError::io(format!(
                        "Failed staging existing bytes from '{}' for --resume: {err}",
                        dest.display()
                    ))
                })?;
                if copied != resume_offset {
                    return Err(CliError::usage(
                        "invalid_resume_offset",
                        format!(
                            "File '{}' changed size while staging --resume prefix (expected {resume_offset} bytes, copied {copied} bytes).",
                            dest.display()
                        ),
                        Some("Re-run without --resume to download a fresh copy.".to_string()),
                    ));
                }
                (active_file, Some((active_path, guard)))
            };
            (file, resume_offset, staged)
        }
        StatusCode::OK => {
            drop(claimed_active.take());
            reject_non_regular_if_exists(dest)?;
            let (file, active_path) = create_unique_active_file(dest)?;
            let guard = TempFileGuard::new(active_path.clone());
            (file, 0, Some((active_path, guard)))
        }
        _ => {
            if let Some((active_path, mut guard)) = claimed_active.take() {
                save_active_as_resumable_part(&active_path, &part_path);
                guard.disarm();
            }
            let body = response
                .bytes()
                .await
                .map(|b| b.to_vec())
                .unwrap_or_default();
            if verbose {
                log_response_redacted(status, &resp_headers, body.len());
            }
            let mut err = http_response_to_error(&RawResponse {
                status,
                headers: resp_headers,
                body,
            });
            if status == StatusCode::FORBIDDEN || status == StatusCode::GONE {
                err.hint = Some(
                    "The signed download link may have expired or been deleted. Re-run the command to mint a fresh link."
                        .to_string(),
                );
            }
            return Err(err);
        }
    };

    let progress_total = response
        .content_length()
        .map(|rem| effective_resume_offset.saturating_add(rem))
        .or(expected_bytes);

    let progress_bar = if show_progress {
        let pb = match progress_total {
            Some(total) => {
                let pb = ProgressBar::new(total);
                pb.set_style(
                    ProgressStyle::with_template(
                        "{spinner:.cyan} {bytes}/{total_bytes} ({bytes_per_sec}, {eta})",
                    )
                    .unwrap_or_else(|_| ProgressStyle::default_bar()),
                );
                pb.set_position(effective_resume_offset);
                pb
            }
            None => {
                let pb = ProgressBar::new_spinner();
                pb.set_style(
                    ProgressStyle::with_template("{spinner:.cyan} {bytes} downloaded")
                        .unwrap_or_else(|_| ProgressStyle::default_spinner()),
                );
                pb
            }
        };
        Some(pb)
    } else {
        None
    };

    let mut bytes_written: u64 = 0;
    while let Some(chunk) = tokio::select! {
        biased;
        _ = &mut interrupt => {
            if let Some(ref pb) = progress_bar {
                pb.finish_and_clear();
            }
            let _ = file.flush();
            drop(file);
            if effective_resume_offset.saturating_add(bytes_written) > 0
                && let Some((active_path, mut guard)) = staged_active.take()
            {
                save_active_as_resumable_part(&active_path, &part_path);
                guard.disarm();
            }
            return Err(CliError::network(
                "download_interrupted",
                "Download interrupted; partial progress saved.",
                Some("Re-run with --resume to continue from the downloaded bytes.".to_string()),
            ));
        }
        res = response.chunk() => match res {
            Ok(chunk) => chunk,
            Err(err) => {
                if let Some(ref pb) = progress_bar {
                    pb.finish_and_clear();
                }
                let _ = file.flush();
                drop(file);
                // Promote our exclusive active file to `.river-part` so `--resume` can continue
                // without exposing an incomplete file at `dest`.
                if effective_resume_offset.saturating_add(bytes_written) > 0
                    && let Some((active_path, mut guard)) = staged_active.take()
                {
                    save_active_as_resumable_part(&active_path, &part_path);
                    guard.disarm();
                }
                let err = err.without_url();
                return Err(CliError::network(
                    "download_read_error",
                    format!("Download interrupted while reading response: {err}"),
                    Some("Re-run with --resume to continue from the downloaded bytes.".to_string()),
                ));
            }
        },
    } {
        let next_written = bytes_written
            .checked_add(chunk.len() as u64)
            .ok_or_else(|| {
                if let Some(ref pb) = progress_bar {
                    pb.finish_and_clear();
                }
                CliError::network(
                    "download_size_mismatch",
                    "Downloaded file size overflowed expected bounds.".to_string(),
                    None,
                )
            })?;
        let next_total = effective_resume_offset
            .checked_add(next_written)
            .ok_or_else(|| {
                if let Some(ref pb) = progress_bar {
                    pb.finish_and_clear();
                }
                CliError::network(
                    "download_size_mismatch",
                    "Downloaded file size overflowed expected bounds.".to_string(),
                    None,
                )
            })?;
        if let Some(expected) = expected_bytes
            && next_total > expected
        {
            if let Some(ref pb) = progress_bar {
                pb.finish_and_clear();
            }
            return Err(CliError::network(
                "download_size_mismatch",
                format!(
                    "Downloaded bytes ({next_total}+) exceeded expected export size ({expected} bytes) for '{}'.",
                    dest.display()
                ),
                Some("Re-run without --resume to download a fresh copy.".to_string()),
            ));
        }
        file.write_all(&chunk).map_err(|err| {
            if let Some(ref pb) = progress_bar {
                pb.finish_and_clear();
            }
            CliError::io(format!("Failed writing to '{}': {err}", dest.display()))
        })?;
        bytes_written = next_written;
        if let Some(ref pb) = progress_bar {
            pb.set_position(next_total);
        }
    }

    file.flush()
        .map_err(|err| CliError::io(format!("Failed flushing '{}': {err}", dest.display())))?;

    if let Some(pb) = progress_bar {
        pb.finish_and_clear();
    }

    let total_bytes = effective_resume_offset.saturating_add(bytes_written);
    if let Some(expected) = expected_bytes
        && total_bytes != expected
    {
        drop(file);
        // If the server closed cleanly short of `expected` after delivering partial
        // bytes, promote our exclusive active file to `.river-part` for `--resume`.
        if total_bytes > 0
            && total_bytes < expected
            && let Some((active_path, mut guard)) = staged_active.take()
        {
            save_active_as_resumable_part(&active_path, &part_path);
            guard.disarm();
        }
        return Err(CliError::network(
            "download_size_mismatch",
            format!(
                "Downloaded file size mismatch for '{}': expected {expected} bytes, got {total_bytes} bytes.",
                dest.display()
            ),
            Some("Retry the download; use --resume if a partial file exists.".to_string()),
        ));
    }

    if let Some((active_path, mut guard)) = staged_active.take() {
        let on_disk_len = file
            .metadata()
            .map_err(|err| CliError::io(format!("Failed inspecting '{}': {err}", dest.display())))?
            .len();
        if on_disk_len != total_bytes {
            return Err(CliError::network(
                "download_size_mismatch",
                format!(
                    "Staged file size mismatch for '{}': expected {total_bytes} bytes, found {on_disk_len} bytes.",
                    dest.display()
                ),
                Some("Re-run without --resume to download a fresh copy.".to_string()),
            ));
        }
        file.sync_all()
            .map_err(|err| CliError::io(format!("Failed syncing '{}': {err}", dest.display())))?;
        enforce_private_file_handle(&file, dest)?;
        drop(file);
        reject_non_regular_if_exists(dest)?;
        fs::rename(&active_path, dest).map_err(|err| {
            CliError::io(format!(
                "Failed moving downloaded file into '{}': {err}",
                dest.display()
            ))
        })?;
        guard.disarm();
    }

    if verbose {
        log_response_redacted(
            status,
            &resp_headers,
            usize::try_from(bytes_written).unwrap_or(usize::MAX),
        );
    }

    Ok(SignedDownloadResult {
        bytes_written,
        resumed_from: effective_resume_offset,
        total_bytes,
        already_complete: false,
    })
}

fn enforce_private_file_handle(file: &File, display_path: &Path) -> CliResult<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|err| {
                CliError::io(format!(
                    "Failed to set 0600 permissions on '{}': {err}",
                    display_path.display()
                ))
            })?;
    }
    #[cfg(not(unix))]
    {
        let _ = (file, display_path);
    }
    Ok(())
}

fn parse_content_range_total(header_val: &str) -> Option<u64> {
    let (_, total_str) = header_val.trim().rsplit_once('/')?;
    if total_str == "*" {
        return None;
    }
    total_str.trim().parse::<u64>().ok()
}

const SAFE_REQUEST_HEADERS: &[&str] = &[
    "accept",
    "accept-encoding",
    "content-length",
    "content-type",
    "range",
    "user-agent",
    "x-river-team",
];

const SAFE_RESPONSE_HEADERS: &[&str] = &[
    "cache-control",
    "content-encoding",
    "content-length",
    "content-range",
    "content-type",
    "date",
    "etag",
    "retry-after",
    "server",
    "vary",
    "x-request-id",
    "x-river-export-truncated",
    "x-river-unavailable-cells",
];

fn sanitize_cli_warning(raw: &str) -> Option<String> {
    let cleaned: String = raw
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let collapsed = cleaned.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.is_empty() {
        return None;
    }
    let truncated: String = collapsed.chars().take(MAX_CLI_WARNING_CHARS).collect();
    Some(truncated)
}

fn is_safe_header(name: &HeaderName, allowlist: &[&str]) -> bool {
    let lower = name.as_str();
    allowlist.contains(&lower)
}

fn redact_url_for_log(url: &Url) -> String {
    let mut base = url.clone();
    let raw_query = base.query().map(ToString::to_string);
    base.set_query(None);
    base.set_fragment(None);
    let Some(query) = raw_query else {
        return base.to_string();
    };
    if query.is_empty() {
        return format!("{base}?");
    }
    let redacted_pairs = query
        .split('&')
        .map(|segment| match segment.split_once('=') {
            Some((key, _)) if !key.is_empty() => format!("{key}=[REDACTED]"),
            _ => "[REDACTED]".to_string(),
        })
        .collect::<Vec<_>>()
        .join("&");
    format!("{base}?{redacted_pairs}")
}

fn redact_api_path_for_error(raw_path: &str) -> String {
    match raw_path.split_once('?') {
        Some((path, _)) => format!("{path}?[REDACTED]"),
        None => raw_path.to_string(),
    }
}

fn log_signed_request_redacted(url: &Url, headers: &HeaderMap) {
    let mut safe_url = url.clone();
    let had_query = safe_url.query().is_some();
    safe_url.set_query(None);
    safe_url.set_fragment(None);
    if had_query {
        eprintln!("> GET {safe_url}?[REDACTED]");
    } else {
        eprintln!("> GET {safe_url}");
    }
    for (name, value) in headers {
        if is_safe_header(name, SAFE_REQUEST_HEADERS)
            && let Ok(v) = value.to_str()
        {
            eprintln!("> {name}: {v}");
        } else {
            eprintln!("> {name}: [REDACTED]");
        }
    }
}

/// Validate that `raw_path` is a safe relative `/api/...` path (no scheme, no `//host`,
/// no `..` traversal, no backslashes or fragments).
pub fn validate_api_path(raw_path: &str) -> CliResult<String> {
    let trimmed = raw_path.trim();
    if trimmed.is_empty() {
        return Err(CliError::usage(
            "invalid_api_path",
            "API path cannot be empty.",
            Some("Provide a relative path starting with '/api/', e.g. /api/me".to_string()),
        ));
    }
    if trimmed.contains("://") || trimmed.starts_with("//") || !trimmed.starts_with("/api/") {
        return Err(CliError::usage(
            "invalid_api_path",
            "Refusing unsafe API path: path must be a relative '/api/...' path.",
            Some(
                "Pass a relative path such as /api/me or /api/keys/query without scheme or host."
                    .to_string(),
            ),
        ));
    }
    if trimmed.contains('#')
        || trimmed.contains('\\')
        || trimmed
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(CliError::usage(
            "invalid_api_path",
            "API path contains forbidden characters.",
            None,
        ));
    }

    let path_only = trimmed.split('?').next().unwrap_or(trimmed);
    for segment in path_only.split('/') {
        if segment == "." || segment == ".." {
            return Err(CliError::usage(
                "invalid_api_path",
                "Refusing path traversal segment in API path.",
                None,
            ));
        }
        let decoded = percent_decode_str(segment).decode_utf8_lossy();
        if decoded == "."
            || decoded == ".."
            || decoded.contains('/')
            || decoded.contains('\\')
            || decoded.contains('\0')
        {
            return Err(CliError::usage(
                "invalid_api_path",
                "Refusing encoded path traversal or separator in API path.",
                None,
            ));
        }
    }

    Ok(trimmed.to_string())
}

/// Join a validated relative `/api/...` path + optional query parameters onto `base_url`,
/// re-verifying origin invariance and `/api/` prefix after WHATWG URL resolution.
pub fn build_safe_api_url(
    base_url: &Url,
    raw_path: &str,
    extra_query: &[(String, String)],
) -> CliResult<Url> {
    let safe_path = validate_api_path(raw_path)?;
    let redacted_path = redact_api_path_for_error(&safe_path);
    let mut joined = base_url.join(&safe_path).map_err(|err| {
        CliError::usage(
            "invalid_api_path",
            format!("Failed to build request URL for '{redacted_path}': {err}"),
            None,
        )
    })?;

    if canonical_origin(&joined) != canonical_origin(base_url)
        || !joined.path().starts_with("/api/")
    {
        return Err(CliError::usage(
            "invalid_api_path",
            format!("Resolved URL for '{redacted_path}' escaped the Console '/api/' origin."),
            None,
        ));
    }

    if !extra_query.is_empty() {
        let mut pairs = joined.query_pairs_mut();
        for (k, v) in extra_query {
            pairs.append_pair(k, v);
        }
    }

    Ok(joined)
}

pub fn parse_json_or_error<T: DeserializeOwned>(resp: RawResponse) -> CliResult<T> {
    if !resp.status.is_success() {
        return Err(http_response_to_error(&resp));
    }
    serde_json::from_slice(&resp.body).map_err(|err| {
        CliError::network(
            "invalid_response_json",
            format!("Failed to parse JSON response from Console: {err}"),
            None,
        )
    })
}

pub fn http_response_to_error(resp: &RawResponse) -> CliError {
    let status = resp.status.as_u16();
    let header_retry_after = resp
        .headers
        .get(RETRY_AFTER)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok());

    if let Ok(json_val) = serde_json::from_slice::<Value>(&resp.body) {
        let code = json_val
            .get("error")
            .and_then(Value::as_str)
            .map(ToString::to_string)
            .unwrap_or_else(|| default_error_code(status));
        let message = json_val
            .get("message")
            .and_then(Value::as_str)
            .map(ToString::to_string)
            .unwrap_or_else(|| {
                resp.status
                    .canonical_reason()
                    .unwrap_or("HTTP error")
                    .to_string()
            });
        let retry_after = json_val
            .get("retry_after_seconds")
            .and_then(Value::as_u64)
            .or(header_retry_after);
        return CliError::from_http(status, code, message, retry_after);
    }

    let body_text = String::from_utf8_lossy(&resp.body);
    let trimmed = body_text.trim();
    let message = if trimmed.is_empty() {
        format!(
            "HTTP {} {}",
            status,
            resp.status.canonical_reason().unwrap_or("Error")
        )
    } else {
        let snippet: String = trimmed.chars().take(300).collect();
        format!("HTTP {status}: {snippet}")
    };

    CliError::from_http(
        status,
        default_error_code(status),
        message,
        header_retry_after,
    )
}

fn default_error_code(status: u16) -> String {
    match status {
        400 => "bad_request",
        401 => "unauthorized",
        403 => "forbidden",
        404 => "not_found",
        409 => "conflict",
        410 => "gone",
        422 => "unprocessable_entity",
        425 => "too_early",
        429 => "rate_limited",
        503 => "service_unavailable",
        500..=599 => "server_error",
        _ => "http_error",
    }
    .to_string()
}

fn log_request_redacted(method: &Method, url: &Url, headers: &HeaderMap) {
    eprintln!("> {method} {}", redact_url_for_log(url));
    for (name, value) in headers {
        if is_safe_header(name, SAFE_REQUEST_HEADERS)
            && let Ok(v) = value.to_str()
        {
            eprintln!("> {name}: {v}");
        } else {
            eprintln!("> {name}: [REDACTED]");
        }
    }
}

fn log_response_redacted(status: StatusCode, headers: &HeaderMap, body_len: usize) {
    eprintln!("< HTTP {status} ({body_len} bytes)");
    for (name, value) in headers {
        if is_safe_header(name, SAFE_RESPONSE_HEADERS)
            && let Ok(v) = value.to_str()
        {
            eprintln!("< {name}: {v}");
        } else {
            eprintln!("< {name}: [REDACTED]");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::validate_console_url;
    use crate::error::ExitCode;

    #[test]
    fn relative_api_path_guard_allows_safe_paths_and_rejects_attacks() {
        assert_eq!(validate_api_path("/api/me").unwrap(), "/api/me");
        assert_eq!(
            validate_api_path("/api/keys/query?limit=10").unwrap(),
            "/api/keys/query?limit=10"
        );

        for bad in [
            "",
            "api/me",
            "/me",
            "https://evil.com/api/me",
            "http://127.0.0.1/api/me",
            "//evil.com/api/me",
            "/api/../admin",
            "/api/keys/../../secret",
            "/api/%2e%2e/secret",
            "/api/keys/%2fetc",
            "/api/keys\\..\\admin",
            "/api/me#frag",
            "/api/me with space",
        ] {
            let err = validate_api_path(bad).unwrap_err();
            assert_eq!(err.exit_code, ExitCode::Usage, "expected Usage for {bad:?}");
        }
    }

    #[test]
    fn build_safe_api_url_preserves_origin() {
        let base = validate_console_url("https://console.river.ai").unwrap();
        let u = build_safe_api_url(&base, "/api/cli/sessions", &[("all".into(), "true".into())])
            .unwrap();
        assert_eq!(
            u.as_str(),
            "https://console.river.ai/api/cli/sessions?all=true"
        );
    }

    #[test]
    fn signed_download_url_enforces_https_or_loopback() {
        assert!(
            validate_signed_download_url(
                "https://storage.googleapis.com/bucket/export.csv.gz?X-Goog-Signature=abc"
            )
            .is_ok()
        );
        assert!(validate_signed_download_url("http://127.0.0.1:9000/file.csv.gz?sig=1").is_ok());
        assert!(validate_signed_download_url("http://localhost:8080/file.csv.gz").is_ok());
        assert!(validate_signed_download_url("http://[::1]:8080/file.csv.gz").is_ok());

        for bad in [
            "http://storage.googleapis.com/bucket/export.csv.gz",
            "http://10.0.0.1/export.csv.gz",
            "http://localhost.evil.com/export.csv.gz",
            "/api/usage/requests/exports/123",
            "ftp://storage.googleapis.com/export.csv.gz",
            "https://user:pass@storage.googleapis.com/export.csv.gz",
        ] {
            let err = validate_signed_download_url(bad).unwrap_err();
            assert_eq!(err.exit_code, ExitCode::Usage, "expected Usage for {bad:?}");
        }
    }

    #[test]
    fn parses_content_range_total() {
        assert_eq!(parse_content_range_total("bytes */1024"), Some(1024));
        assert_eq!(parse_content_range_total("bytes 512-1023/1024"), Some(1024));
        assert_eq!(parse_content_range_total("bytes 0-10/*"), None);
        assert_eq!(parse_content_range_total("invalid"), None);
    }

    #[test]
    fn redacts_query_values_and_enforces_header_allowlists() {
        let u =
            Url::parse("https://console.river.ai/api/keys?limit=10&token=secret_val#frag").unwrap();
        assert_eq!(
            redact_url_for_log(&u),
            "https://console.river.ai/api/keys?limit=[REDACTED]&token=[REDACTED]"
        );

        let bare = Url::parse("https://console.river.ai/api/foo?rawsecret").unwrap();
        assert_eq!(
            redact_url_for_log(&bare),
            "https://console.river.ai/api/foo?[REDACTED]"
        );

        let plain = Url::parse("https://console.river.ai/api/me").unwrap();
        assert_eq!(
            redact_url_for_log(&plain),
            "https://console.river.ai/api/me"
        );

        assert!(is_safe_header(
            &HeaderName::from_static("x-river-team"),
            SAFE_REQUEST_HEADERS
        ));
        assert!(is_safe_header(&CONTENT_TYPE, SAFE_REQUEST_HEADERS));
        assert!(!is_safe_header(&AUTHORIZATION, SAFE_REQUEST_HEADERS));
        assert!(!is_safe_header(
            &HeaderName::from_static("x-custom-secret"),
            SAFE_REQUEST_HEADERS
        ));
        assert!(is_safe_header(
            &HeaderName::from_static("x-request-id"),
            SAFE_RESPONSE_HEADERS
        ));
        assert!(!is_safe_header(
            &HeaderName::from_static("x-river-cli-warning"),
            SAFE_RESPONSE_HEADERS
        ));
        assert!(!is_safe_header(
            &HeaderName::from_static("set-cookie"),
            SAFE_RESPONSE_HEADERS
        ));
        assert!(!is_safe_header(
            &HeaderName::from_static("location"),
            SAFE_RESPONSE_HEADERS
        ));
        assert!(!is_safe_header(
            &HeaderName::from_static("x-internal-token"),
            SAFE_RESPONSE_HEADERS
        ));
    }

    #[test]
    fn identifies_loopback_urls() {
        assert!(is_loopback_url(
            &Url::parse("http://127.0.0.1:8080/api/me").unwrap()
        ));
        assert!(is_loopback_url(
            &Url::parse("http://localhost:3000/api/me").unwrap()
        ));
        assert!(is_loopback_url(
            &Url::parse("http://[::1]:8080/api/me").unwrap()
        ));
        assert!(is_loopback_url(
            &Url::parse("https://127.0.0.1:8443/api/me").unwrap()
        ));
        assert!(!is_loopback_url(
            &Url::parse("https://console.river.ai/api/me").unwrap()
        ));
        assert!(!is_loopback_url(
            &Url::parse("https://localhost.evil.com/api/me").unwrap()
        ));
    }

    #[test]
    fn sanitizes_cli_warning_header() {
        assert_eq!(sanitize_cli_warning("   \t\r\n  "), None);
        assert_eq!(
            sanitize_cli_warning("  Upgrade\x1b[31m\n\t to v0.2.0  ").as_deref(),
            Some("Upgrade [31m to v0.2.0")
        );
        let long = "a".repeat(MAX_CLI_WARNING_CHARS + 50);
        assert_eq!(
            sanitize_cli_warning(&long).unwrap().chars().count(),
            MAX_CLI_WARNING_CHARS
        );
    }
}
