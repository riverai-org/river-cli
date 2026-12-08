//! Deterministic CLI exit codes and structured error rendering.
//!
//! Exit code contract:
//! - `0`: Success
//! - `1`: Server / network / internal error (`5xx`, transport failure, I/O)
//! - `2`: Usage / validation / missing flag (`400`, `422`, clap parse error, missing `--yes` under `--no-input`)
//! - `3`: Authentication / authorization / role / scope / team-gate / rejected `rv_` key (`401`, `403`)
//! - `4`: Not found / conflict / gone (`404`, `409`, `410`)
//! - `5`: Rate limited (`429`)
//! - `6`: Unavailable / pending (`503`, `425`)

use std::io::IsTerminal;

use owo_colors::OwoColorize;
use serde::Serialize;

/// Stable process exit codes returned by `river`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ExitCode {
    Ok = 0,
    ServerOrNetwork = 1,
    Usage = 2,
    Auth = 3,
    NotFoundOrConflict = 4,
    RateLimited = 5,
    Unavailable = 6,
}

impl ExitCode {
    pub const fn as_i32(self) -> i32 {
        self as i32
    }

    /// Map an HTTP status code to a deterministic CLI exit code.
    pub const fn from_http_status(status: u16) -> Self {
        match status {
            400 | 422 => Self::Usage,
            401 | 403 => Self::Auth,
            404 | 409 | 410 => Self::NotFoundOrConflict,
            429 => Self::RateLimited,
            425 | 503 => Self::Unavailable,
            500..=599 => Self::ServerOrNetwork,
            402 | 405..=408 | 411..=424 | 426..=428 | 430..=499 => Self::Usage,
            _ => Self::ServerOrNetwork,
        }
    }
}

/// Structured error envelope emitted to stderr in `--json` / `--jsonl` mode.
#[derive(Debug, Clone, Serialize)]
pub struct ErrorEnvelope<'a> {
    pub error: ErrorBody<'a>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ErrorBody<'a> {
    pub code: &'a str,
    pub http_status: Option<u16>,
    pub message: &'a str,
    pub hint: Option<&'a str>,
    pub retry_after_seconds: Option<u64>,
}

/// Unified error type for all `river` commands.
#[derive(Debug, Clone, thiserror::Error)]
#[error("{message}")]
pub struct CliError {
    pub exit_code: ExitCode,
    pub code: String,
    pub http_status: Option<u16>,
    pub message: String,
    pub hint: Option<String>,
    pub retry_after_seconds: Option<u64>,
}

impl CliError {
    pub fn usage(
        code: impl Into<String>,
        message: impl Into<String>,
        hint: Option<String>,
    ) -> Self {
        Self {
            exit_code: ExitCode::Usage,
            code: code.into(),
            http_status: None,
            message: message.into(),
            hint,
            retry_after_seconds: None,
        }
    }

    pub fn auth(code: impl Into<String>, message: impl Into<String>, hint: Option<String>) -> Self {
        Self {
            exit_code: ExitCode::Auth,
            code: code.into(),
            http_status: None,
            message: message.into(),
            hint,
            retry_after_seconds: None,
        }
    }

    pub fn network(
        code: impl Into<String>,
        message: impl Into<String>,
        hint: Option<String>,
    ) -> Self {
        Self {
            exit_code: ExitCode::ServerOrNetwork,
            code: code.into(),
            http_status: None,
            message: message.into(),
            hint,
            retry_after_seconds: None,
        }
    }

    pub fn io(message: impl Into<String>) -> Self {
        Self {
            exit_code: ExitCode::ServerOrNetwork,
            code: "io_error".to_string(),
            http_status: None,
            message: message.into(),
            hint: None,
            retry_after_seconds: None,
        }
    }

    pub fn unavailable(
        code: impl Into<String>,
        message: impl Into<String>,
        hint: Option<String>,
    ) -> Self {
        Self {
            exit_code: ExitCode::Unavailable,
            code: code.into(),
            http_status: None,
            message: message.into(),
            hint,
            retry_after_seconds: None,
        }
    }

    pub fn from_http(
        status: u16,
        code: String,
        message: String,
        retry_after_seconds: Option<u64>,
    ) -> Self {
        let exit_code = ExitCode::from_http_status(status);
        let hint = default_http_hint(status, &code, &message, retry_after_seconds);
        Self {
            exit_code,
            code,
            http_status: Some(status),
            message,
            hint,
            retry_after_seconds,
        }
    }

    /// Render the error to stderr (never stdout).
    pub fn print_to_stderr(&self, json_mode: bool) {
        if json_mode {
            let envelope = ErrorEnvelope {
                error: ErrorBody {
                    code: &self.code,
                    http_status: self.http_status,
                    message: &self.message,
                    hint: self.hint.as_deref(),
                    retry_after_seconds: self.retry_after_seconds,
                },
            };
            match serde_json::to_string(&envelope) {
                Ok(serialized) => eprintln!("{serialized}"),
                Err(_) => eprintln!(
                    "{{\"error\":{{\"code\":\"internal_error\",\"http_status\":null,\"message\":\"failed to serialize error\",\"hint\":null,\"retry_after_seconds\":null}}}}"
                ),
            }
            return;
        }

        let color = std::io::stderr().is_terminal() && std::env::var_os("NO_COLOR").is_none();
        let safe_message = crate::output::sanitize_terminal_text(&self.message);
        let safe_code = crate::output::sanitize_terminal_text(&self.code);
        if color {
            eprintln!("{} {}", "Error:".red().bold(), safe_message);
        } else {
            eprintln!("Error: {safe_message}");
        }
        if let Some(status) = self.http_status {
            eprintln!("  HTTP {status} ({safe_code})");
        }
        if let Some(retry) = self.retry_after_seconds {
            eprintln!("  Retry after: {retry}s");
        }
        if let Some(hint) = &self.hint {
            let safe_hint = crate::output::sanitize_terminal_text(hint);
            if color {
                eprintln!("{} {safe_hint}", "Hint:".yellow().bold());
            } else {
                eprintln!("Hint: {safe_hint}");
            }
        }
    }
}

fn default_http_hint(
    status: u16,
    code: &str,
    message: &str,
    retry_after_seconds: Option<u64>,
) -> Option<String> {
    match status {
        401 => Some(
            "Run 'river auth login' to authenticate with a fresh CLI session. Stored credentials were not removed."
                .to_string(),
        ),
        403 => {
            if code == "insufficient_scope" {
                Some(
                    "This CLI session has read_only scope. Re-authenticate with 'river auth login --scope full'."
                        .to_string(),
                )
            } else if message.to_ascii_lowercase().contains("team") {
                Some(
                    "Check your active team with 'river whoami' or authenticate for the intended team with 'river auth login --team <UUID>'."
                        .to_string(),
                )
            } else {
                Some(
                    "Verify your team role (Owner/Admin/Member), pinned team, and session scope with 'river whoami'."
                        .to_string(),
                )
            }
        }
        429 => {
            if let Some(secs) = retry_after_seconds {
                Some(format!("Rate limit exceeded. Retry after {secs} seconds."))
            } else {
                Some("Rate limit exceeded. Wait before retrying.".to_string())
            }
        }
        425 => Some("Resource is still pending. Retry shortly.".to_string()),
        503 => Some("Service is temporarily unavailable. Retry shortly.".to_string()),
        _ => None,
    }
}

pub type CliResult<T> = Result<T, CliError>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn http_status_maps_to_deterministic_exit_codes() {
        assert_eq!(ExitCode::from_http_status(400), ExitCode::Usage);
        assert_eq!(ExitCode::from_http_status(422), ExitCode::Usage);
        assert_eq!(ExitCode::from_http_status(401), ExitCode::Auth);
        assert_eq!(ExitCode::from_http_status(403), ExitCode::Auth);
        assert_eq!(
            ExitCode::from_http_status(404),
            ExitCode::NotFoundOrConflict
        );
        assert_eq!(
            ExitCode::from_http_status(409),
            ExitCode::NotFoundOrConflict
        );
        assert_eq!(
            ExitCode::from_http_status(410),
            ExitCode::NotFoundOrConflict
        );
        assert_eq!(ExitCode::from_http_status(429), ExitCode::RateLimited);
        assert_eq!(ExitCode::from_http_status(425), ExitCode::Unavailable);
        assert_eq!(ExitCode::from_http_status(503), ExitCode::Unavailable);
        assert_eq!(ExitCode::from_http_status(500), ExitCode::ServerOrNetwork);
        assert_eq!(ExitCode::from_http_status(502), ExitCode::ServerOrNetwork);
    }

    #[test]
    fn json_error_envelope_contains_exact_keys() {
        let err = CliError::from_http(
            429,
            "rate_limited".to_string(),
            "Too many requests".to_string(),
            Some(12),
        );
        let env = ErrorEnvelope {
            error: ErrorBody {
                code: &err.code,
                http_status: err.http_status,
                message: &err.message,
                hint: err.hint.as_deref(),
                retry_after_seconds: err.retry_after_seconds,
            },
        };
        let value = serde_json::to_value(&env).unwrap();
        let obj = value.get("error").unwrap().as_object().unwrap();
        assert_eq!(obj.get("code").unwrap(), "rate_limited");
        assert_eq!(obj.get("http_status").unwrap(), 429);
        assert_eq!(obj.get("message").unwrap(), "Too many requests");
        assert!(obj.get("hint").unwrap().is_string());
        assert_eq!(obj.get("retry_after_seconds").unwrap(), 12);
        assert_eq!(obj.len(), 5);
    }
}
