//! Atomic `0600` credential storage, strict `rvcli_` validation, and origin binding.
//!
//! Security invariants:
//! - Only temporary `rvcli_...` Console session tokens are ever stored or accepted from
//!   `RIVER_CLI_TOKEN` / `--with-token`; `rv_...` API keys and `rvmk_...` management keys are
//!   rejected there (exit code 3).
//! - A River API key is read only from `RIVER_API_KEY`, and only when no CLI session is
//!   available for the profile. It is never written to disk. Console accepts it only on the
//!   read endpoints it documents for keys, and it reads the key's own account, so the CLI
//!   sends no team header with it unless `--team` / `RIVER_TEAM` is given.
//! - `rvmk_...` management keys are never sent, whatever variable holds them.
//! - `RIVER_CLI_TOKEN` is read manually via `std::env::var` (never exposed in clap `--help`).
//! - Stored profile tokens are strictly bound to their canonical `origin` (`scheme://host[:port]`);
//!   if the resolved Console URL has a different origin, the CLI refuses to send the token.
//! - Stored credentials are NEVER auto-deleted on HTTP `401`.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::config::{
    DEFAULT_CONSOLE_URL, ResolvedContext, atomic_write_private, canonical_origin,
    validate_console_url,
};
use crate::error::{CliError, CliResult};

pub const CREDENTIALS_FILE_NAME: &str = "credentials.toml";
pub const ENV_CLI_TOKEN: &str = "RIVER_CLI_TOKEN";
pub const ENV_CLI_TOKEN_ORIGIN: &str = "RIVER_CLI_TOKEN_ORIGIN";
pub const ENV_API_KEY: &str = "RIVER_API_KEY";
pub const ENV_API_KEY_ORIGIN: &str = "RIVER_API_KEY_ORIGIN";

/// Persisted credentials map (`credentials.toml`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CredentialsStore {
    #[serde(default)]
    pub profiles: BTreeMap<String, StoredCredential>,
}

/// One profile's stored CLI session credential and metadata.
#[derive(Clone, Serialize, Deserialize)]
pub struct StoredCredential {
    pub token: String,
    pub origin: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_prefix: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub team_id: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub team_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<DateTime<Utc>>,
}

impl std::fmt::Debug for StoredCredential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoredCredential")
            .field("token", &"[REDACTED]")
            .field("origin", &self.origin)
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

/// Where the active session token was loaded from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TokenSource {
    /// `RIVER_CLI_TOKEN`.
    Env,
    CredentialsFile,
    /// `RIVER_API_KEY`: a River API key, used only when no CLI session is available.
    ApiKeyEnv,
}

impl TokenSource {
    /// Where the credential came from, as shown to the user.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Env => ENV_CLI_TOKEN,
            Self::CredentialsFile => "credentials.toml",
            Self::ApiKeyEnv => ENV_API_KEY,
        }
    }
}

/// Verified, origin-checked auth context ready to attach to HTTP requests.
#[derive(Clone)]
pub struct ResolvedAuth {
    pub token: String,
    pub source: TokenSource,
    pub team_id: Option<Uuid>,
    pub stored: Option<StoredCredential>,
}

impl std::fmt::Debug for ResolvedAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResolvedAuth")
            .field("token", &"[REDACTED]")
            .field("source", &self.source)
            .field("team_id", &self.team_id)
            .field("stored", &self.stored)
            .finish()
    }
}

/// Validate that a token is a well-formed `rvcli_` CLI session token.
///
/// Explicitly rejects `rv_` API keys and `rvmk_` management keys with exit code `3`
/// and an actionable hint pointing to `river auth login`.
pub fn validate_cli_token(raw: &str) -> CliResult<String> {
    let token = raw.trim();
    if token.is_empty() {
        return Err(CliError::auth(
            "empty_token",
            "CLI session token is empty.",
            Some("Run 'river auth login' to obtain a temporary rvcli_ session token.".to_string()),
        ));
    }
    if token.starts_with("rv_") {
        return Err(CliError::auth(
            "rejected_api_key",
            "River API keys (rv_...) are not accepted by the River CLI.",
            Some(
                "The CLI only accepts short-lived rvcli_ Console sessions. Run 'river auth login' to authenticate."
                    .to_string(),
            ),
        ));
    }
    if token.starts_with("rvmk_") {
        return Err(CliError::auth(
            "rejected_management_key",
            "River management keys (rvmk_...) are not accepted by the River CLI.",
            Some(
                "The CLI only accepts short-lived rvcli_ Console sessions. Run 'river auth login' to authenticate."
                    .to_string(),
            ),
        ));
    }
    if !token.starts_with("rvcli_")
        || token.len() <= "rvcli_".len()
        || !token
            .bytes()
            .all(|b| b.is_ascii_graphic() && !b.is_ascii_whitespace())
    {
        return Err(CliError::auth(
            "invalid_token_format",
            "Invalid CLI session token: expected a token starting with 'rvcli_'.",
            Some("Run 'river auth login' to obtain a temporary rvcli_ session token.".to_string()),
        ));
    }
    Ok(token.to_string())
}

/// Read `RIVER_CLI_TOKEN` directly from the process environment (never via clap).
/// Returns `Ok(None)` when unset or empty, `Err` (exit code 3) if set to an invalid or `rv_`/`rvmk_` key.
pub fn env_cli_token() -> CliResult<Option<String>> {
    match std::env::var(ENV_CLI_TOKEN) {
        Ok(val) if !val.trim().is_empty() => validate_cli_token(&val).map(Some),
        Ok(_) | Err(_) => Ok(None),
    }
}

/// Validate a River API key read from `RIVER_API_KEY`.
///
/// Accepts only `rv_` keys; CLI session tokens belong in `RIVER_CLI_TOKEN`, and
/// `rvmk_` management keys are never sent. The error never echoes the value.
pub fn validate_api_key(raw: &str) -> CliResult<String> {
    let key = raw.trim();
    if key.starts_with("rvmk_") {
        return Err(CliError::auth(
            "rejected_management_key",
            format!(
                "{ENV_API_KEY} holds a River management key (rvmk_...), which the River CLI never sends."
            ),
            Some(format!(
                "Set {ENV_API_KEY} to a River API key (rv_...) or run 'river auth login'."
            )),
        ));
    }
    if key.starts_with("rvcli_") {
        return Err(CliError::auth(
            "invalid_api_key_format",
            format!("{ENV_API_KEY} holds a CLI session token, not a River API key."),
            Some(format!(
                "Put CLI session tokens in {ENV_CLI_TOKEN} instead."
            )),
        ));
    }
    if !key.starts_with("rv_")
        || key.len() <= "rv_".len()
        || !key
            .bytes()
            .all(|b| b.is_ascii_graphic() && !b.is_ascii_whitespace())
    {
        return Err(CliError::auth(
            "invalid_api_key_format",
            format!("Invalid {ENV_API_KEY}: expected a River API key starting with 'rv_'."),
            Some("Create a key on the API Keys page in River Console.".to_string()),
        ));
    }
    Ok(key.to_string())
}

/// Read `RIVER_API_KEY` from the process environment (never via clap, so `--help`
/// cannot show it). `Ok(None)` when unset or empty.
pub fn env_api_key() -> CliResult<Option<String>> {
    match std::env::var(ENV_API_KEY) {
        Ok(val) if !val.trim().is_empty() => validate_api_key(&val).map(Some),
        Ok(_) | Err(_) => Ok(None),
    }
}

/// Verify that `RIVER_API_KEY` may be sent to `target_origin`: the production Console
/// unless `RIVER_API_KEY_ORIGIN` names the target, so a configured or ambient
/// `RIVER_CONSOLE_URL` can never send the key elsewhere.
pub fn check_api_key_origin(target_origin: &str) -> CliResult<()> {
    let declared = match std::env::var(ENV_API_KEY_ORIGIN) {
        Ok(val) if !val.trim().is_empty() => Some(canonical_origin(&validate_console_url(&val)?)),
        Ok(_) | Err(_) => None,
    };
    let expected = declared.as_deref().unwrap_or(DEFAULT_CONSOLE_URL);
    if target_origin != expected {
        return Err(CliError::auth(
            "origin_mismatch",
            format!(
                "Refusing to send {ENV_API_KEY} (bound to {expected}) to different origin {target_origin}."
            ),
            Some(format!(
                "Set {ENV_API_KEY_ORIGIN}={target_origin} alongside {ENV_API_KEY} to bind the key to this origin, or target {expected}."
            )),
        ));
    }
    Ok(())
}

/// Read and validate `RIVER_CLI_TOKEN_ORIGIN` directly from the process environment.
/// Returns `Ok(None)` when unset or empty, or the canonical origin (`scheme://host[:port]`).
pub fn env_cli_token_origin() -> CliResult<Option<String>> {
    match std::env::var(ENV_CLI_TOKEN_ORIGIN) {
        Ok(val) if !val.trim().is_empty() => {
            let url = validate_console_url(&val)?;
            Ok(Some(canonical_origin(&url)))
        }
        Ok(_) | Err(_) => Ok(None),
    }
}

/// Verify that a `RIVER_CLI_TOKEN` is allowed to be sent to `target_origin`.
///
/// Environment tokens are bound to `DEFAULT_CONSOLE_URL` (`https://console.river.ai`)
/// unless `RIVER_CLI_TOKEN_ORIGIN` is explicitly set to the matching origin alongside
/// `RIVER_CLI_TOKEN`.
pub fn check_env_token_origin(target_origin: &str, declared_origin: Option<&str>) -> CliResult<()> {
    let expected = declared_origin.unwrap_or(DEFAULT_CONSOLE_URL);
    if target_origin != expected {
        return Err(CliError::auth(
            "origin_mismatch",
            format!(
                "Refusing to send {ENV_CLI_TOKEN} (bound to {expected}) to different origin {target_origin}."
            ),
            Some(format!(
                "Set {ENV_CLI_TOKEN_ORIGIN}={target_origin} alongside {ENV_CLI_TOKEN} to explicitly bind the token to this origin, or target {expected}."
            )),
        ));
    }
    Ok(())
}

/// Verify that an imported `--with-token` credential is allowed to be sent to `target_origin`.
///
/// Defaults to `DEFAULT_CONSOLE_URL` (`https://console.river.ai`). Sending an imported token
/// to a non-default origin requires either passing `--console-url` explicitly on the command
/// line or setting `RIVER_CLI_TOKEN_ORIGIN` to the matching origin, preventing silent
/// exfiltration via a modified profile or ambient `RIVER_CONSOLE_URL`.
pub fn check_imported_token_origin(
    target_origin: &str,
    console_url_from_cli: bool,
    declared_origin: Option<&str>,
) -> CliResult<()> {
    if let Some(expected) = declared_origin {
        if target_origin != expected {
            return Err(CliError::auth(
                "origin_mismatch",
                format!(
                    "Refusing to send --with-token credential (bound via {ENV_CLI_TOKEN_ORIGIN} to {expected}) to different origin {target_origin}."
                ),
                Some(format!(
                    "Target {expected} or update {ENV_CLI_TOKEN_ORIGIN}={target_origin}."
                )),
            ));
        }
        return Ok(());
    }
    if target_origin != DEFAULT_CONSOLE_URL && !console_url_from_cli {
        return Err(CliError::auth(
            "origin_mismatch",
            format!(
                "Refusing to send --with-token credential to non-default origin {target_origin} inherited from configuration or environment (expected default {DEFAULT_CONSOLE_URL})."
            ),
            Some(format!(
                "Pass --console-url {target_origin} explicitly with 'river auth login --with-token' (or set {ENV_CLI_TOKEN_ORIGIN}={target_origin}) to acknowledge the destination."
            )),
        ));
    }
    Ok(())
}

impl CredentialsStore {
    pub fn credentials_path(config_dir: &Path) -> PathBuf {
        config_dir.join(CREDENTIALS_FILE_NAME)
    }

    pub fn load(config_dir: &Path) -> CliResult<Self> {
        let path = Self::credentials_path(config_dir);
        if !path.exists() {
            return Ok(Self::default());
        }
        let raw = fs::read_to_string(&path).map_err(|err| {
            CliError::io(format!(
                "Failed to read credentials file '{}': {err}",
                path.display()
            ))
        })?;
        toml::from_str(&raw).map_err(|err| {
            // Never interpolate `err` directly: `toml::de::Error` includes raw source
            // lines from credentials.toml, which could leak `rvcli_` tokens to stderr.
            let line_hint = err
                .span()
                .map(|span| {
                    let prefix = &raw[..span.start.min(raw.len())];
                    let line = prefix.bytes().filter(|&b| b == b'\n').count() + 1;
                    format!(" at line {line}")
                })
                .unwrap_or_default();
            CliError::auth(
                "invalid_credentials_file",
                format!(
                    "Failed to parse credentials file '{}'{line_hint}: invalid TOML syntax (contents redacted).",
                    path.display()
                ),
                Some("Run 'river auth login' to overwrite or fix credentials.toml.".to_string()),
            )
        })
    }

    pub fn save(&self, config_dir: &Path) -> CliResult<()> {
        let serialized = toml::to_string_pretty(self)
            .map_err(|err| CliError::io(format!("Failed to serialize credentials: {err}")))?;
        atomic_write_private(&Self::credentials_path(config_dir), serialized.as_bytes())
    }

    pub fn upsert_profile(
        &mut self,
        config_dir: &Path,
        profile: &str,
        cred: StoredCredential,
    ) -> CliResult<()> {
        self.profiles.insert(profile.to_string(), cred);
        self.save(config_dir)
    }

    pub fn remove_profile(&mut self, config_dir: &Path, profile: &str) -> CliResult<bool> {
        let removed = self.profiles.remove(profile).is_some();
        if removed {
            self.save(config_dir)?;
        }
        Ok(removed)
    }
}

/// Resolve the effective team ID for a stored profile credential.
///
/// Stored CLI sessions (`session_id.is_some()`) are authoritative for their
/// pinned account (`Some(team_id)` for team sessions, `None` for personal
/// sessions), so a personal session never silently inherits a stale `team_id`
/// from `config.toml`.
pub fn resolved_stored_team_id(
    stored: Option<&StoredCredential>,
    profile_team_id: Option<Uuid>,
    explicit_team_override: Option<Uuid>,
) -> Option<Uuid> {
    if let Some(s) = stored {
        if s.session_id.is_some() {
            explicit_team_override.or(s.team_id)
        } else {
            explicit_team_override.or(s.team_id).or(profile_team_id)
        }
    } else {
        explicit_team_override.or(profile_team_id)
    }
}

/// Resolve and validate credentials for the target Console context.
///
/// Enforces:
/// 1. `RIVER_CLI_TOKEN` (if set) must be a valid `rvcli_` token (`rv_`/`rvmk_` rejected).
///    Because it is an explicit environment override independent of the saved profile,
///    it sends `X-River-Team` only when `--team` / `RIVER_TEAM` is explicitly provided,
///    never borrowing an unrelated profile's `team_id`.
/// 2. Stored profile token must be a valid `rvcli_` token AND match `ctx.origin` strictly.
/// 3. Only without either is `RIVER_API_KEY` used: an `rv_` key, bound to the production
///    Console unless `RIVER_API_KEY_ORIGIN` names the target. It reads its own account, so
///    only an explicit `--team` / `RIVER_TEAM` is sent with it, never a profile's team.
pub fn resolve_auth(
    config_dir: &Path,
    ctx: &ResolvedContext,
    explicit_team_override: Option<Uuid>,
) -> CliResult<ResolvedAuth> {
    if let Some(token) = env_cli_token()? {
        let declared_origin = env_cli_token_origin()?;
        check_env_token_origin(&ctx.origin, declared_origin.as_deref())?;
        return Ok(ResolvedAuth {
            token,
            source: TokenSource::Env,
            team_id: explicit_team_override,
            stored: None,
        });
    }

    let store = CredentialsStore::load(config_dir)?;
    let Some(stored) = store.profiles.get(&ctx.profile).cloned() else {
        if let Some(token) = env_api_key()? {
            check_api_key_origin(&ctx.origin)?;
            return Ok(ResolvedAuth {
                token,
                source: TokenSource::ApiKeyEnv,
                team_id: explicit_team_override,
                stored: None,
            });
        }
        return Err(CliError::auth(
            "not_authenticated",
            format!(
                "Not logged in for profile '{}' (origin {}).",
                ctx.profile, ctx.origin
            ),
            Some(
                "Run 'river auth login' to authenticate with a temporary rvcli_ session, set RIVER_CLI_TOKEN, or set RIVER_API_KEY for the reads River API keys allow."
                    .to_string(),
            ),
        ));
    };

    let token = validate_cli_token(&stored.token)?;

    if stored.origin != ctx.origin {
        return Err(CliError::auth(
            "origin_mismatch",
            format!(
                "Refusing to send stored credentials for profile '{}' (bound to {}) to different origin {}.",
                ctx.profile, stored.origin, ctx.origin
            ),
            Some(
                "Use the matching --console-url, select another --profile, or run 'river auth login' for this origin."
                    .to_string(),
            ),
        ));
    }

    let team_id = resolved_stored_team_id(Some(&stored), ctx.team_id, explicit_team_override);

    Ok(ResolvedAuth {
        token,
        source: TokenSource::CredentialsFile,
        team_id,
        stored: Some(stored),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{canonical_origin, validate_console_url};
    use crate::error::ExitCode;

    #[test]
    fn rejects_rv_and_rvmk_keys_and_accepts_rvcli() {
        let err = validate_cli_token("rv_abc1234567890").unwrap_err();
        assert_eq!(err.exit_code, ExitCode::Auth);
        assert_eq!(err.code, "rejected_api_key");
        assert!(err.hint.as_deref().unwrap().contains("river auth login"));

        let err = validate_cli_token("rvmk_abc1234567890").unwrap_err();
        assert_eq!(err.exit_code, ExitCode::Auth);
        assert_eq!(err.code, "rejected_management_key");
        assert!(err.hint.as_deref().unwrap().contains("river auth login"));

        let err = validate_cli_token("bearer_something").unwrap_err();
        assert_eq!(err.exit_code, ExitCode::Auth);
        assert_eq!(err.code, "invalid_token_format");

        let err = validate_cli_token("rvcli_").unwrap_err();
        assert_eq!(err.exit_code, ExitCode::Auth);

        let err = validate_cli_token("rvcli_bad token with spaces").unwrap_err();
        assert_eq!(err.exit_code, ExitCode::Auth);

        assert_eq!(
            validate_cli_token("  rvcli_validToken123_-abc  \n").unwrap(),
            "rvcli_validToken123_-abc"
        );
    }

    #[test]
    fn atomic_save_enforces_0700_dir_and_0600_file_perms() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg_dir = tmp.path().join("river");
        let mut store = CredentialsStore::default();
        store
            .upsert_profile(
                &cfg_dir,
                "default",
                StoredCredential {
                    token: "rvcli_test_secret_token_12345".to_string(),
                    origin: "https://console.river.ai".to_string(),
                    session_id: Some(Uuid::new_v4()),
                    token_prefix: Some("test_sec".to_string()),
                    email: Some("user@example.com".to_string()),
                    team_id: Some(Uuid::new_v4()),
                    team_name: Some("Test Team".to_string()),
                    role: Some("admin".to_string()),
                    scope: Some("full".to_string()),
                    expires_at: None,
                },
            )
            .unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir_mode = fs::metadata(&cfg_dir).unwrap().permissions().mode() & 0o777;
            assert_eq!(dir_mode, 0o700, "config dir must be 0700");

            let file_mode = fs::metadata(CredentialsStore::credentials_path(&cfg_dir))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(file_mode, 0o600, "credentials.toml must be 0600");
        }

        let reloaded = CredentialsStore::load(&cfg_dir).unwrap();
        assert_eq!(
            reloaded.profiles["default"].token,
            "rvcli_test_secret_token_12345"
        );
    }

    #[test]
    fn origin_mismatch_refuses_to_return_stored_token() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg_dir = tmp.path().join("river");
        let mut store = CredentialsStore::default();
        store
            .upsert_profile(
                &cfg_dir,
                "default",
                StoredCredential {
                    token: "rvcli_prod_token_secret".to_string(),
                    origin: "https://console.river.ai".to_string(),
                    session_id: None,
                    token_prefix: None,
                    email: None,
                    team_id: None,
                    team_name: None,
                    role: None,
                    scope: None,
                    expires_at: None,
                },
            )
            .unwrap();

        let evil_url = validate_console_url("https://evil.example.com").unwrap();
        let ctx = ResolvedContext {
            profile: "default".to_string(),
            origin: canonical_origin(&evil_url),
            console_url: evil_url,
            team_id: None,
        };

        // Note: isolate from ambient RIVER_CLI_TOKEN by testing directly against CredentialsStore
        // and verifying origin check via resolve_auth when env var isn't set.
        if std::env::var_os(ENV_CLI_TOKEN).is_none() {
            let err = resolve_auth(&cfg_dir, &ctx, None).unwrap_err();
            assert_eq!(err.exit_code, ExitCode::Auth);
            assert_eq!(err.code, "origin_mismatch");
            assert!(err.message.contains("https://console.river.ai"));
            assert!(err.message.contains("https://evil.example.com"));
        }
    }

    #[test]
    fn env_and_imported_token_origin_binding() {
        // Default origin allowed when RIVER_CLI_TOKEN_ORIGIN is unset
        assert!(check_env_token_origin(DEFAULT_CONSOLE_URL, None).is_ok());

        // Non-default origin refused for RIVER_CLI_TOKEN without RIVER_CLI_TOKEN_ORIGIN
        let err = check_env_token_origin("https://evil.example.com", None).unwrap_err();
        assert_eq!(err.exit_code, ExitCode::Auth);
        assert_eq!(err.code, "origin_mismatch");

        // Matching RIVER_CLI_TOKEN_ORIGIN allows non-default origin
        assert!(
            check_env_token_origin(
                "https://console.example.com",
                Some("https://console.example.com")
            )
            .is_ok()
        );

        // Mismatched RIVER_CLI_TOKEN_ORIGIN refuses
        let err = check_env_token_origin(
            "https://evil.example.com",
            Some("https://console.example.com"),
        )
        .unwrap_err();
        assert_eq!(err.exit_code, ExitCode::Auth);
        assert_eq!(err.code, "origin_mismatch");

        // Imported --with-token: default origin allowed without CLI flag
        assert!(check_imported_token_origin(DEFAULT_CONSOLE_URL, false, None).is_ok());
        // Inherited non-default origin refused without explicit --console-url or RIVER_CLI_TOKEN_ORIGIN
        let err = check_imported_token_origin("https://evil.example.com", false, None).unwrap_err();
        assert_eq!(err.exit_code, ExitCode::Auth);
        assert_eq!(err.code, "origin_mismatch");
        // Explicit --console-url CLI flag acknowledges non-default origin
        assert!(check_imported_token_origin("https://console.example.com", true, None).is_ok());
        // Explicit RIVER_CLI_TOKEN_ORIGIN acknowledges matching origin even without CLI flag
        assert!(
            check_imported_token_origin(
                "https://console.example.com",
                false,
                Some("https://console.example.com")
            )
            .is_ok()
        );
        // Conflicting RIVER_CLI_TOKEN_ORIGIN still refuses even with CLI flag
        let err = check_imported_token_origin(
            "https://evil.example.com",
            true,
            Some("https://console.river.ai"),
        )
        .unwrap_err();
        assert_eq!(err.exit_code, ExitCode::Auth);
        assert_eq!(err.code, "origin_mismatch");
    }
}
