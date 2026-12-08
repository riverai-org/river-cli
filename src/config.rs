//! Unified configuration storage, URL/origin validation, and duration parsing.
//!
//! Config directory precedence on both macOS and Linux:
//! 1. `$RIVER_CONFIG_DIR`
//! 2. `$XDG_CONFIG_HOME/river`
//! 3. `$HOME/.config/river`

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};

use rand::RngExt;
use serde::{Deserialize, Serialize};
use url::{Host, Url};
use uuid::Uuid;

use crate::error::{CliError, CliResult};

pub const DEFAULT_CONSOLE_URL: &str = "https://console.river.ai";
pub const DEFAULT_PROFILE: &str = "default";
pub const CONFIG_FILE_NAME: &str = "config.toml";

/// Persisted CLI configuration (`config.toml`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CliConfig {
    #[serde(default = "default_profile_name")]
    pub active_profile: String,
    #[serde(default)]
    pub profiles: BTreeMap<String, ProfileConfig>,
}

impl Default for CliConfig {
    fn default() -> Self {
        Self {
            active_profile: DEFAULT_PROFILE.to_string(),
            profiles: BTreeMap::new(),
        }
    }
}

fn default_profile_name() -> String {
    DEFAULT_PROFILE.to_string()
}

/// Per-profile settings in `config.toml`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProfileConfig {
    #[serde(default = "default_console_url_string")]
    pub console_url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub team_id: Option<Uuid>,
}

fn default_console_url_string() -> String {
    DEFAULT_CONSOLE_URL.to_string()
}

/// Resolve the unified configuration directory:
/// `$RIVER_CONFIG_DIR` -> `$XDG_CONFIG_HOME/river` -> `$HOME/.config/river`.
pub fn resolve_config_dir() -> CliResult<PathBuf> {
    resolve_config_dir_with(|name| std::env::var_os(name))
}

pub fn resolve_config_dir_with(
    get_var: impl Fn(&str) -> Option<std::ffi::OsString>,
) -> CliResult<PathBuf> {
    if let Some(dir) = get_var("RIVER_CONFIG_DIR")
        && !dir.is_empty()
    {
        return Ok(PathBuf::from(dir));
    }
    if let Some(xdg) = get_var("XDG_CONFIG_HOME")
        && !xdg.is_empty()
    {
        return Ok(PathBuf::from(xdg).join("river"));
    }
    if let Some(home) = get_var("HOME")
        && !home.is_empty()
    {
        return Ok(PathBuf::from(home).join(".config").join("river"));
    }
    Err(CliError::usage(
        "missing_config_dir",
        "Could not determine River config directory.",
        Some("Set RIVER_CONFIG_DIR, XDG_CONFIG_HOME, or HOME.".to_string()),
    ))
}

/// Validate a profile name.
pub fn validate_profile_name(name: &str) -> CliResult<&str> {
    if name.is_empty()
        || name.len() > 64
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(CliError::usage(
            "invalid_profile_name",
            format!("Invalid profile name '{name}'."),
            Some("Profile names must be 1–64 ASCII letters, digits, '.', '-', or '_'.".to_string()),
        ));
    }
    Ok(name)
}

/// Validate a River Console base URL.
///
/// Enforces `https://` everywhere except explicit loopback hosts
/// (`127.0.0.1`, `localhost`, `[::1]`). Rejects embedded credentials,
/// queries, fragments, and non-root paths.
pub fn validate_console_url(raw: &str) -> CliResult<Url> {
    let trimmed = raw.trim();
    let parsed = Url::parse(trimmed).map_err(|err| {
        CliError::usage(
            "invalid_console_url",
            format!("Invalid console URL '{raw}': {err}"),
            Some("Provide a full URL such as https://console.river.ai".to_string()),
        )
    })?;

    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(CliError::usage(
            "invalid_console_url",
            "Console URL must not contain embedded username or password credentials.",
            None,
        ));
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(CliError::usage(
            "invalid_console_url",
            "Console URL must not contain a query string or fragment.",
            None,
        ));
    }
    if parsed.path() != "/" && !parsed.path().is_empty() {
        return Err(CliError::usage(
            "invalid_console_url",
            format!(
                "Console URL must be an origin without a path prefix (got '{}').",
                parsed.path()
            ),
            Some("Use the origin only, e.g. https://console.river.ai".to_string()),
        ));
    }

    let Some(host) = parsed.host() else {
        return Err(CliError::usage(
            "invalid_console_url",
            format!("Console URL '{raw}' is missing a host."),
            None,
        ));
    };

    match parsed.scheme() {
        "https" => {}
        "http" => {
            if !is_explicit_loopback(&host) {
                return Err(CliError::usage(
                    "insecure_console_url",
                    format!(
                        "Refusing insecure http:// console URL '{raw}': HTTPS is required for non-loopback hosts."
                    ),
                    Some(
                        "Use https:// (plain http:// is allowed only for 127.0.0.1, localhost, or [::1])."
                            .to_string(),
                    ),
                ));
            }
        }
        other => {
            return Err(CliError::usage(
                "invalid_console_url",
                format!("Unsupported console URL scheme '{other}://'."),
                Some("Use https:// (or http:// for local loopback development).".to_string()),
            ));
        }
    }

    Ok(parsed)
}

fn is_explicit_loopback(host: &Host<&str>) -> bool {
    match host {
        Host::Domain(domain) => domain.eq_ignore_ascii_case("localhost"),
        Host::Ipv4(ip) => *ip == Ipv4Addr::LOCALHOST,
        Host::Ipv6(ip) => *ip == Ipv6Addr::LOCALHOST,
    }
}

/// Return the canonical `scheme://host[:port]` origin string for a validated URL.
pub fn canonical_origin(url: &Url) -> String {
    url.origin().ascii_serialization()
}

/// Ensure a directory exists with `0700` permissions on Unix.
pub fn ensure_private_dir(dir: &Path) -> CliResult<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(dir).map_err(|err| {
        CliError::io(format!(
            "Failed to create config directory '{}': {err}",
            dir.display()
        ))
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).map_err(|err| {
            CliError::io(format!(
                "Failed to set 0700 permissions on '{}': {err}",
                dir.display()
            ))
        })?;
    }
    Ok(())
}

/// Atomically write bytes to `path` inside a `0700` parent directory with `0600`
/// permissions from creation (avoiding any window with looser permissions).
pub fn atomic_write_private(path: &Path, contents: &[u8]) -> CliResult<()> {
    let parent = path.parent().ok_or_else(|| {
        CliError::io(format!(
            "Target path '{}' has no parent directory.",
            path.display()
        ))
    })?;
    ensure_private_dir(parent)?;

    let file_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("file");

    let mut rng = rand::rng();
    let suffix: u64 = rng.random();
    let tmp_path = parent.join(format!(".{file_name}.tmp.{suffix:016x}"));

    let write_result = (|| -> std::io::Result<()> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp_path)?;
        file.write_all(contents)?;
        file.sync_all()?;
        drop(file);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600))?;
        }
        fs::rename(&tmp_path, path)?;
        Ok(())
    })();

    if let Err(err) = write_result {
        let _ = fs::remove_file(&tmp_path);
        return Err(CliError::io(format!(
            "Failed to write '{}': {err}",
            path.display()
        )));
    }
    Ok(())
}

impl CliConfig {
    pub fn config_path(config_dir: &Path) -> PathBuf {
        config_dir.join(CONFIG_FILE_NAME)
    }

    pub fn load(config_dir: &Path) -> CliResult<Self> {
        let path = Self::config_path(config_dir);
        if !path.exists() {
            return Ok(Self::default());
        }
        let raw = fs::read_to_string(&path).map_err(|err| {
            CliError::io(format!(
                "Failed to read config file '{}': {err}",
                path.display()
            ))
        })?;
        toml::from_str(&raw).map_err(|err| {
            CliError::usage(
                "invalid_config_file",
                format!("Failed to parse config file '{}': {err}", path.display()),
                Some("Fix or remove the malformed config.toml file.".to_string()),
            )
        })
    }

    pub fn save(&self, config_dir: &Path) -> CliResult<()> {
        let serialized = toml::to_string_pretty(self)
            .map_err(|err| CliError::io(format!("Failed to serialize config: {err}")))?;
        atomic_write_private(&Self::config_path(config_dir), serialized.as_bytes())
    }

    /// Resolve active profile name, console URL, and default team ID from CLI flags + config.
    pub fn resolve_context(
        &self,
        profile_override: Option<&str>,
        console_url_override: Option<&str>,
        team_override: Option<Uuid>,
    ) -> CliResult<ResolvedContext> {
        let profile = match profile_override {
            Some(p) => validate_profile_name(p)?.to_string(),
            None => {
                let active = if self.active_profile.is_empty() {
                    DEFAULT_PROFILE
                } else {
                    self.active_profile.as_str()
                };
                validate_profile_name(active)?.to_string()
            }
        };

        let profile_cfg = self.profiles.get(&profile);
        let raw_url = console_url_override
            .or_else(|| profile_cfg.map(|p| p.console_url.as_str()))
            .unwrap_or(DEFAULT_CONSOLE_URL);
        let console_url = validate_console_url(raw_url)?;
        let origin = canonical_origin(&console_url);
        let team_id = team_override.or_else(|| profile_cfg.and_then(|p| p.team_id));

        Ok(ResolvedContext {
            profile,
            console_url,
            origin,
            team_id,
        })
    }
}

/// Resolved target context for a CLI invocation.
#[derive(Debug, Clone)]
pub struct ResolvedContext {
    pub profile: String,
    pub console_url: Url,
    pub origin: String,
    pub team_id: Option<Uuid>,
}

/// Parse a human duration string such as `30m`, `4h`, `1d`, `3600s`, or `3600` into seconds.
pub fn parse_duration_seconds(raw: &str) -> CliResult<u64> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(CliError::usage(
            "invalid_duration",
            "Duration cannot be empty.",
            Some("Examples: 30m, 4h, 1d, 3600s".to_string()),
        ));
    }

    let (num_str, multiplier) = if let Some(s) = trimmed.strip_suffix('s') {
        (s, 1u64)
    } else if let Some(s) = trimmed.strip_suffix('m') {
        (s, 60u64)
    } else if let Some(s) = trimmed.strip_suffix('h') {
        (s, 3600u64)
    } else if let Some(s) = trimmed.strip_suffix('d') {
        (s, 86_400u64)
    } else {
        (trimmed, 1u64)
    };

    let value: u64 = num_str.parse().map_err(|_| {
        CliError::usage(
            "invalid_duration",
            format!("Invalid duration '{raw}'."),
            Some("Use a positive integer optionally suffixed with s, m, h, or d (e.g. 4h, 30m, 86400s).".to_string()),
        )
    })?;

    if value == 0 {
        return Err(CliError::usage(
            "invalid_duration",
            "Duration must be greater than zero.",
            None,
        ));
    }

    value.checked_mul(multiplier).ok_or_else(|| {
        CliError::usage(
            "invalid_duration",
            format!("Duration '{raw}' overflows maximum range."),
            None,
        )
    })
}

/// Parse a decimal USD amount (up to 2 decimal places) into exact integer cents.
pub fn parse_usd_to_cents(raw: &str) -> CliResult<i64> {
    let trimmed = raw.trim().strip_prefix('$').unwrap_or(raw.trim());
    if trimmed.is_empty() || trimmed.starts_with('-') || trimmed.starts_with('+') {
        return Err(CliError::usage(
            "invalid_usd_amount",
            format!("Invalid USD amount '{raw}'."),
            Some("Provide a non-negative dollar amount such as 25 or 25.50.".to_string()),
        ));
    }

    let mut parts = trimmed.split('.');
    let dollars_str = parts.next().unwrap_or("");
    let frac_str = parts.next();
    if parts.next().is_some() {
        return Err(CliError::usage(
            "invalid_usd_amount",
            format!("Invalid USD amount '{raw}'."),
            Some("Provide a non-negative dollar amount such as 25 or 25.50.".to_string()),
        ));
    }

    if dollars_str.is_empty() && frac_str.is_none_or(str::is_empty) {
        return Err(CliError::usage(
            "invalid_usd_amount",
            format!("Invalid USD amount '{raw}'."),
            None,
        ));
    }

    let dollars: i64 = if dollars_str.is_empty() {
        0
    } else {
        if !dollars_str.bytes().all(|b| b.is_ascii_digit()) {
            return Err(CliError::usage(
                "invalid_usd_amount",
                format!("Invalid USD amount '{raw}'."),
                None,
            ));
        }
        dollars_str.parse().map_err(|_| {
            CliError::usage(
                "invalid_usd_amount",
                format!("USD amount '{raw}' is out of range."),
                None,
            )
        })?
    };

    let cents: i64 = match frac_str {
        None | Some("") => 0,
        Some(f) if f.len() == 1 && f.bytes().all(|b| b.is_ascii_digit()) => {
            let digit: i64 = f.parse().unwrap();
            digit * 10
        }
        Some(f) if f.len() == 2 && f.bytes().all(|b| b.is_ascii_digit()) => f.parse().unwrap(),
        Some(_) => {
            return Err(CliError::usage(
                "invalid_usd_amount",
                format!("USD amount '{raw}' must have at most 2 decimal places."),
                Some("Examples: 10, 25.5, 25.50".to_string()),
            ));
        }
    };

    dollars
        .checked_mul(100)
        .and_then(|d| d.checked_add(cents))
        .ok_or_else(|| {
            CliError::usage(
                "invalid_usd_amount",
                format!("USD amount '{raw}' is out of range."),
                None,
            )
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsString;

    #[test]
    fn config_dir_precedence() {
        let p = resolve_config_dir_with(|k| match k {
            "RIVER_CONFIG_DIR" => Some(OsString::from("/custom/river")),
            "XDG_CONFIG_HOME" => Some(OsString::from("/xdg")),
            "HOME" => Some(OsString::from("/home/u")),
            _ => None,
        })
        .unwrap();
        assert_eq!(p, PathBuf::from("/custom/river"));

        let p = resolve_config_dir_with(|k| match k {
            "XDG_CONFIG_HOME" => Some(OsString::from("/xdg")),
            "HOME" => Some(OsString::from("/home/u")),
            _ => None,
        })
        .unwrap();
        assert_eq!(p, PathBuf::from("/xdg/river"));

        let p = resolve_config_dir_with(|k| match k {
            "HOME" => Some(OsString::from("/home/u")),
            _ => None,
        })
        .unwrap();
        assert_eq!(p, PathBuf::from("/home/u/.config/river"));
    }

    #[test]
    fn https_and_loopback_validation() {
        let u = validate_console_url("https://console.river.ai").unwrap();
        assert_eq!(canonical_origin(&u), "https://console.river.ai");

        let u = validate_console_url("https://console.river.ai:443/").unwrap();
        assert_eq!(canonical_origin(&u), "https://console.river.ai");

        let u = validate_console_url("https://console.river.ai:8443").unwrap();
        assert_eq!(canonical_origin(&u), "https://console.river.ai:8443");

        assert!(validate_console_url("http://127.0.0.1:8080").is_ok());
        assert!(validate_console_url("http://localhost:3000").is_ok());
        assert!(validate_console_url("http://[::1]:8080").is_ok());

        // Non-loopback http MUST be rejected
        let err = validate_console_url("http://console.river.ai").unwrap_err();
        assert_eq!(err.exit_code, crate::error::ExitCode::Usage);
        assert_eq!(err.code, "insecure_console_url");

        assert!(validate_console_url("http://10.0.0.1:8080").is_err());
        assert!(validate_console_url("http://localhost.evil.com").is_err());
        assert!(validate_console_url("ftp://console.river.ai").is_err());
        assert!(validate_console_url("https://user:pass@console.river.ai").is_err());
        assert!(validate_console_url("https://console.river.ai/subpath").is_err());
        assert!(validate_console_url("https://console.river.ai?foo=bar").is_err());
    }

    #[test]
    fn duration_parsing() {
        assert_eq!(parse_duration_seconds("60").unwrap(), 60);
        assert_eq!(parse_duration_seconds("45s").unwrap(), 45);
        assert_eq!(parse_duration_seconds("30m").unwrap(), 1800);
        assert_eq!(parse_duration_seconds("4h").unwrap(), 14_400);
        assert_eq!(parse_duration_seconds("1d").unwrap(), 86_400);
        assert!(parse_duration_seconds("0h").is_err());
        assert!(parse_duration_seconds("-5m").is_err());
        assert!(parse_duration_seconds("abc").is_err());
    }

    #[test]
    fn usd_to_cents_parsing() {
        assert_eq!(parse_usd_to_cents("25").unwrap(), 2500);
        assert_eq!(parse_usd_to_cents("25.5").unwrap(), 2550);
        assert_eq!(parse_usd_to_cents("25.50").unwrap(), 2550);
        assert_eq!(parse_usd_to_cents("$0.05").unwrap(), 5);
        assert_eq!(parse_usd_to_cents("0").unwrap(), 0);
        assert!(parse_usd_to_cents("-5").is_err());
        assert!(parse_usd_to_cents("1.234").is_err());
        assert!(parse_usd_to_cents("abc").is_err());
    }
}
