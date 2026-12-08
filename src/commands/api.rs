//! `river api` — authenticated escape hatch for any allowed River Console `/api/...` route.
//!
//! Security invariants:
//! - Accepts ONLY relative `/api/...` paths (rejects schemes, `//host`, and `..` path traversal).
//! - Blocks API key creation (`POST /api/keys`, `PUT /api/keys/{id}`), team writes (`/api/teams*`),
//!   and billing auto-topup / saved-card writes client-side (matching Console's server-side policy).
//! - Sends only the resolved credential: a validated `rvcli_` session token or, without a
//!   session, `RIVER_API_KEY`. Custom `Authorization`, `Proxy-Authorization`, `Cookie`, and `Host`
//!   headers are rejected.
//! - Surfaces `x-river-unavailable-cells` warnings to stderr.

use std::fs;
use std::io::{self, Read, Write};
use std::str::FromStr;

use clap::Args;
use percent_encoding::percent_decode_str;
use reqwest::Method;
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use serde_json::{Map, Value};

use crate::client::{http_response_to_error, is_forbidden_custom_header, validate_api_path};
use crate::commands::AppContext;
use crate::error::{CliError, CliResult};

#[derive(Debug, Args)]
#[command(
    about = "Send an authenticated request to a River Console /api/... endpoint",
    after_help = "Examples:\n  river api /api/me\n  river api /api/keys/query -X POST -F limit=10 -f status=active\n  river api /api/billing/low-balance-alert -X PUT --input alert.json\n  echo '{\"limit\":5}' | river api /api/keys/query -X POST --input -\n  river api /api/billing/balance --include"
)]
pub struct ApiArgs {
    /// Relative River Console API path (must start with /api/)
    pub path: String,

    /// HTTP method (defaults to GET, or POST when fields or --input are supplied)
    #[arg(short = 'X', long = "method", value_name = "METHOD")]
    pub method: Option<String>,

    /// Add a raw string parameter as key=value (JSON body field, or query param with explicit -X GET)
    #[arg(short = 'f', long = "raw-field", value_name = "KEY=VALUE")]
    pub raw_fields: Vec<String>,

    /// Add a typed parameter as key=value (bool, null, number, string, or @file / @- for file contents)
    #[arg(
        id = "typed_field",
        short = 'F',
        long = "field",
        value_name = "KEY=VALUE"
    )]
    pub typed_fields: Vec<String>,

    /// Add a custom HTTP request header (Header-Name: Value)
    #[arg(short = 'H', long = "header", value_name = "HEADER:VALUE")]
    pub headers: Vec<String>,

    /// Read raw request body from a file path, or '-' for stdin
    #[arg(long, value_name = "FILE|-", conflicts_with_all = ["raw_fields", "typed_field"])]
    pub input: Option<String>,

    /// Include HTTP status line and response headers in output
    #[arg(short = 'i', long)]
    pub include: bool,
}

pub async fn run(ctx: &AppContext, args: ApiArgs) -> CliResult<()> {
    if args.include && ctx.output.is_json_mode() {
        return Err(CliError::usage(
            "incompatible_output_flags",
            "Cannot combine --include with --json, --jsonl, or --fields because raw HTTP status and headers are written to stdout.",
            Some(
                "Omit --include to emit structured JSON, or omit --json/--jsonl/--fields to inspect raw HTTP headers."
                    .to_string(),
            ),
        ));
    }

    // Validate relative `/api/...` path BEFORE resolving auth or building requests.
    let safe_path = validate_api_path(&args.path)?;

    let has_body_inputs =
        args.input.is_some() || !args.raw_fields.is_empty() || !args.typed_fields.is_empty();

    let explicit_method = args.method.is_some();
    let method_str = args
        .method
        .as_deref()
        .unwrap_or(if has_body_inputs { "POST" } else { "GET" })
        .to_ascii_uppercase();

    let method = Method::from_str(&method_str).map_err(|_| {
        CliError::usage(
            "invalid_http_method",
            format!("Invalid HTTP method '{method_str}'."),
            Some("Use GET, POST, PUT, PATCH, DELETE, or HEAD.".to_string()),
        )
    })?;

    enforce_cli_api_policy(&method, &safe_path)?;

    let extra_headers = parse_headers(&args.headers)?;

    let mut query: Vec<(String, String)> = Vec::new();
    let mut body_bytes: Option<Vec<u8>> = None;
    let mut content_type: Option<&str> = None;

    if let Some(input_src) = &args.input {
        let bytes = read_input_source(input_src)?;
        body_bytes = Some(bytes);
        if !extra_headers.contains_key(reqwest::header::CONTENT_TYPE) {
            content_type = Some("application/json");
        }
    } else if !args.raw_fields.is_empty() || !args.typed_fields.is_empty() {
        if explicit_method && (method == Method::GET || method == Method::HEAD) {
            for kv in &args.raw_fields {
                let (k, v) = split_kv(kv)?;
                query.push((k.to_string(), v.to_string()));
            }
            for kv in &args.typed_fields {
                let (k, v) = split_kv(kv)?;
                let resolved = resolve_typed_field_to_query(v)?;
                query.push((k.to_string(), resolved));
            }
        } else {
            let mut map = Map::new();
            for kv in &args.raw_fields {
                let (k, v) = split_kv(kv)?;
                map.insert(k.to_string(), Value::String(v.to_string()));
            }
            for kv in &args.typed_fields {
                let (k, v) = split_kv(kv)?;
                let parsed = parse_typed_field(v)?;
                map.insert(k.to_string(), parsed);
            }
            body_bytes = Some(
                serde_json::to_vec(&Value::Object(map))
                    .map_err(|e| CliError::io(format!("Failed to encode JSON body: {e}")))?,
            );
            if !extra_headers.contains_key(reqwest::header::CONTENT_TYPE) {
                content_type = Some("application/json");
            }
        }
    }

    let (client, _) = ctx.authed_client()?;
    let resp = client
        .send_raw(
            method,
            &safe_path,
            &query,
            &extra_headers,
            body_bytes,
            content_type,
            true,
            true,
        )
        .await?;

    if !resp.status.is_success() {
        return Err(http_response_to_error(&resp));
    }

    if args.include {
        println!(
            "HTTP/1.1 {} {}",
            resp.status.as_u16(),
            resp.status.canonical_reason().unwrap_or("")
        );
        for (name, value) in &resp.headers {
            if let Ok(v) = value.to_str() {
                println!("{name}: {v}");
            }
        }
        println!();
        match io::stdout().write_all(&resp.body) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::BrokenPipe => return Ok(()),
            Err(e) => {
                return Err(CliError::io(format!(
                    "Failed writing response to stdout: {e}"
                )));
            }
        }
        if !resp.body.is_empty() && !resp.body.ends_with(b"\n") {
            println!();
        }
        return Ok(());
    }

    if resp.body.is_empty() {
        return Ok(());
    }

    if let Ok(json_val) = serde_json::from_slice::<Value>(&resp.body) {
        ctx.output.emit_value(&json_val, || {
            match serde_json::to_string_pretty(&json_val) {
                Ok(pretty) => println!("{pretty}"),
                Err(_) => {
                    let _ = io::stdout().write_all(&resp.body);
                }
            }
        })
    } else {
        match io::stdout().write_all(&resp.body) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::BrokenPipe => Ok(()),
            Err(e) => Err(CliError::io(format!(
                "Failed writing response to stdout: {e}"
            ))),
        }
    }
}

fn split_kv(raw: &str) -> CliResult<(&str, &str)> {
    let Some((k, v)) = raw.split_once('=') else {
        return Err(CliError::usage(
            "invalid_field",
            "Invalid field format: expected KEY=VALUE.",
            None,
        ));
    };
    if k.is_empty() {
        return Err(CliError::usage(
            "invalid_field",
            "Invalid field format: key cannot be empty.",
            None,
        ));
    }
    Ok((k, v))
}

fn parse_typed_field(raw: &str) -> CliResult<Value> {
    if let Some(file_spec) = raw.strip_prefix('@') {
        let bytes = read_input_source(file_spec)?;
        let text = String::from_utf8(bytes).map_err(|err| {
            CliError::usage(
                "invalid_utf8_field",
                format!("File '{file_spec}' is not valid UTF-8: {err}"),
                None,
            )
        })?;
        return Ok(Value::String(text));
    }
    match raw {
        "true" => Ok(Value::Bool(true)),
        "false" => Ok(Value::Bool(false)),
        "null" => Ok(Value::Null),
        _ => {
            if let Ok(int_val) = raw.parse::<i64>() {
                return Ok(Value::Number(int_val.into()));
            }
            if let Ok(float_val) = raw.parse::<f64>()
                && let Some(num) = serde_json::Number::from_f64(float_val)
            {
                return Ok(Value::Number(num));
            }
            Ok(Value::String(raw.to_string()))
        }
    }
}

fn resolve_typed_field_to_query(raw: &str) -> CliResult<String> {
    if let Some(file_spec) = raw.strip_prefix('@') {
        let bytes = read_input_source(file_spec)?;
        return String::from_utf8(bytes).map_err(|err| {
            CliError::usage(
                "invalid_utf8_field",
                format!("File '{file_spec}' is not valid UTF-8: {err}"),
                None,
            )
        });
    }
    Ok(raw.to_string())
}

fn read_input_source(src: &str) -> CliResult<Vec<u8>> {
    if src == "-" {
        let mut buf = Vec::new();
        io::stdin()
            .read_to_end(&mut buf)
            .map_err(|err| CliError::io(format!("Failed to read from stdin: {err}")))?;
        Ok(buf)
    } else {
        fs::read(src).map_err(|err| {
            CliError::usage(
                "input_file_read_error",
                format!("Failed to read input file '{src}': {err}"),
                None,
            )
        })
    }
}

fn parse_headers(raw_headers: &[String]) -> CliResult<HeaderMap> {
    let mut map = HeaderMap::new();
    for raw in raw_headers {
        let Some((name_str, val_str)) = raw.split_once(':') else {
            return Err(CliError::usage(
                "invalid_header",
                "Invalid header format: expected 'Header-Name: Value'.",
                None,
            ));
        };
        let name = HeaderName::from_bytes(name_str.trim().as_bytes()).map_err(|_| {
            CliError::usage(
                "invalid_header",
                "Invalid header name: contains illegal characters.",
                None,
            )
        })?;
        if is_forbidden_custom_header(&name) {
            return Err(CliError::usage(
                "forbidden_header",
                format!("Custom '{name}' headers are not allowed in 'river api'."),
                Some(
                    "Authentication is managed automatically via 'river auth login' or RIVER_API_KEY."
                        .to_string(),
                ),
            ));
        }

        let trimmed_val = val_str.trim();
        let value = HeaderValue::from_str(trimmed_val).map_err(|_| {
            CliError::usage(
                "invalid_header",
                format!("Invalid value for header '{name}': contains illegal characters."),
                None,
            )
        })?;
        map.insert(name, value);
    }
    Ok(map)
}

/// Client-side security policy for `river api` matching Console's CLI session policy:
/// blocks API key creation/edit, all non-GET team routes, and billing auto-topup /
/// saved-card writes before any HTTP request is sent.
fn enforce_cli_api_policy(method: &Method, safe_path: &str) -> CliResult<()> {
    let path_only = safe_path.split('?').next().unwrap_or(safe_path);
    let segments: Vec<String> = path_only
        .split('/')
        .filter(|s| !s.is_empty())
        .map(|s| {
            percent_decode_str(s)
                .decode_utf8_lossy()
                .to_ascii_lowercase()
        })
        .collect();
    let is_read = *method == Method::GET || *method == Method::HEAD;

    // Block mutations on /api/keys (API key minting) and PUT /api/keys/{id}.
    // `POST /api/keys/query`, `POST /api/keys/{id}/revoke`, and `DELETE /api/keys/{id}` remain allowed.
    if !is_read && segments.len() == 2 && segments[0] == "api" && segments[1] == "keys" {
        return Err(CliError::auth(
            "forbidden_cli_route",
            "Refusing POST /api/keys: creating API keys is disabled in the River CLI.",
            Some("Create API keys in River Console using a browser session.".to_string()),
        ));
    }
    if *method == Method::PUT
        && segments.len() == 3
        && segments[0] == "api"
        && segments[1] == "keys"
    {
        return Err(CliError::auth(
            "forbidden_cli_route",
            "Refusing PUT /api/keys/{id}: updating API keys is disabled in the River CLI.",
            Some("Manage API keys in River Console using a browser session.".to_string()),
        ));
    }

    // Block all non-GET/HEAD routes under /api/teams*.
    if !is_read && segments.len() >= 2 && segments[0] == "api" && segments[1] == "teams" {
        return Err(CliError::auth(
            "forbidden_cli_route",
            format!("Refusing {method} {path_only}: team mutations are disabled in the River CLI."),
            Some(
                "Manage team membership and settings in River Console using a browser session."
                    .to_string(),
            ),
        ));
    }

    // Block all non-GET/HEAD routes under /api/billing/auto-topup* and /api/billing/topup/saved-card*.
    let is_blocked_billing_write = !is_read
        && segments.len() >= 3
        && segments[0] == "api"
        && segments[1] == "billing"
        && (segments[2] == "auto-topup"
            || (segments.len() >= 4 && segments[2] == "topup" && segments[3] == "saved-card"));
    if is_blocked_billing_write {
        return Err(CliError::auth(
            "forbidden_cli_route",
            format!(
                "Refusing {method} {path_only}: payment method and auto-topup mutations are disabled in the River CLI."
            ),
            Some(
                "Manage payment methods and auto-topup in River Console using a browser session."
                    .to_string(),
            ),
        ));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::ExitCode;

    #[test]
    fn cli_api_policy_blocks_key_team_and_billing_writes() {
        for (m, p) in [
            (Method::POST, "/api/keys"),
            (Method::POST, "/api/keys/"),
            (Method::POST, "/api/%6beys"),
            (Method::POST, "/api/keys?foo=1"),
            (
                Method::PUT,
                "/api/keys/11111111-2222-3333-4444-555555555555",
            ),
            (Method::POST, "/api/teams"),
            (
                Method::DELETE,
                "/api/teams/00000000-0000-4000-8000-000000000001",
            ),
            (
                Method::POST,
                "/api/teams/00000000-0000-4000-8000-000000000001/leave",
            ),
            (
                Method::PATCH,
                "/api/teams/00000000-0000-4000-8000-000000000001/members/alice@example.com",
            ),
            (
                Method::DELETE,
                "/api/teams/00000000-0000-4000-8000-000000000001/members/alice@example.com",
            ),
            (
                Method::POST,
                "/api/teams/00000000-0000-4000-8000-000000000001/invitations",
            ),
            (
                Method::DELETE,
                "/api/teams/00000000-0000-4000-8000-000000000001/invitations/inv_1",
            ),
            (
                Method::POST,
                "/api/teams/00000000-0000-4000-8000-000000000001/settings",
            ),
            (Method::PUT, "/api/billing/auto-topup"),
            (Method::POST, "/api/billing/auto-topup/setup"),
            (Method::DELETE, "/api/billing/auto-topup/payment-method"),
            (Method::POST, "/api/billing/topup/saved-card"),
            (Method::POST, "/api/billing/topup/saved-card/withdraw"),
        ] {
            let err = enforce_cli_api_policy(&m, p).unwrap_err();
            assert_eq!(err.exit_code, ExitCode::Auth, "{m} {p}");
            assert_eq!(err.code, "forbidden_cli_route", "{m} {p}");
        }

        for (m, p) in [
            (Method::GET, "/api/keys"),
            (Method::POST, "/api/keys/query"),
            (
                Method::POST,
                "/api/keys/11111111-2222-3333-4444-555555555555/revoke",
            ),
            (
                Method::DELETE,
                "/api/keys/11111111-2222-3333-4444-555555555555",
            ),
            (
                Method::GET,
                "/api/teams/00000000-0000-4000-8000-000000000001",
            ),
            (
                Method::GET,
                "/api/teams/00000000-0000-4000-8000-000000000001/members",
            ),
            (
                Method::GET,
                "/api/teams/00000000-0000-4000-8000-000000000001/invitations",
            ),
            (Method::GET, "/api/billing/auto-topup"),
            (Method::POST, "/api/billing/topup/intent"),
        ] {
            assert!(enforce_cli_api_policy(&m, p).is_ok(), "{m} {p}");
        }
    }

    #[test]
    fn parse_headers_and_fields_reject_forbidden_and_never_echo_secrets() {
        let canary = "CANARY_SECRET_XYZ_98765";

        for bad_hdr in [
            format!("Authorization: Bearer rvcli_{canary}"),
            format!("authorization: Bearer {canary}"),
            format!("Proxy-Authorization: Basic {canary}"),
            format!("Cookie: session={canary}"),
            "Host: evil.example".to_string(),
        ] {
            let err = parse_headers(&[bad_hdr]).unwrap_err();
            assert_eq!(err.exit_code, ExitCode::Usage);
            assert_eq!(err.code, "forbidden_header");
            assert!(
                !err.message.contains(canary),
                "leaked canary: {}",
                err.message
            );
        }

        for malformed_hdr in [
            format!("Authorization Bearer {canary}"),
            format!("Bad Header {canary}: value"),
            format!("X-Custom: bad\r\n{canary}"),
        ] {
            let err = parse_headers(&[malformed_hdr]).unwrap_err();
            assert_eq!(err.exit_code, ExitCode::Usage);
            assert_eq!(err.code, "invalid_header");
            assert!(
                !err.message.contains(canary),
                "leaked canary: {}",
                err.message
            );
        }

        for malformed_field in [format!("no_equals_{canary}"), format!("={canary}")] {
            let err = split_kv(&malformed_field).unwrap_err();
            assert_eq!(err.exit_code, ExitCode::Usage);
            assert_eq!(err.code, "invalid_field");
            assert!(
                !err.message.contains(canary),
                "leaked canary: {}",
                err.message
            );
        }

        for bad_path in [
            format!("https://evil.example/api/me?token={canary}"),
            format!("/api/me/../x?token={canary}"),
            format!("/api/me/%2e%2e/x?token={canary}"),
            format!("/api/me?token={canary}#frag"),
        ] {
            let err = validate_api_path(&bad_path).unwrap_err();
            assert_eq!(err.exit_code, ExitCode::Usage);
            assert_eq!(err.code, "invalid_api_path");
            assert!(
                !err.message.contains(canary),
                "leaked canary: {}",
                err.message
            );
        }
    }
}
