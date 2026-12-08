//! Command implementations and shared runtime context.

pub mod api;
pub mod audit;
pub mod auth;
pub mod billing;
pub mod checkpoints;
pub mod completions;
pub mod context;
pub mod deployments;
pub mod keys;
pub mod metrics;
pub mod models;
pub mod projects;
pub mod requests;
pub mod runs;
pub mod teams;
pub mod usage;
pub mod whoami;

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use rand::RngExt;
use serde_json::Value;
use uuid::Uuid;

use crate::client::ConsoleClient;
use crate::config::{CliConfig, ResolvedContext};
use crate::credentials::{ResolvedAuth, TokenSource, resolve_auth};
use crate::error::{CliError, CliResult};
use crate::output::OutputConfig;

const PATH_SEGMENT_ENCODE_SET: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'~');

/// Shared execution context passed to every command handler.
#[derive(Debug, Clone)]
pub struct AppContext {
    pub config_dir: PathBuf,
    pub config: CliConfig,
    pub resolved: ResolvedContext,
    pub explicit_team: Option<Uuid>,
    pub explicit_console_url: Option<String>,
    /// True only when `--console-url` was explicitly passed on the CLI command line
    /// (not inherited from `RIVER_CONSOLE_URL` or `config.toml`).
    pub console_url_from_cli: bool,
    pub output: OutputConfig,
}

impl AppContext {
    /// Resolve and validate credentials (origin-checked, `rvcli_` only).
    pub fn resolve_auth(&self) -> CliResult<ResolvedAuth> {
        resolve_auth(&self.config_dir, &self.resolved, self.explicit_team)
    }

    /// Build an authenticated `ConsoleClient` using the resolved `rvcli_` session token.
    pub fn authed_client(&self) -> CliResult<(ConsoleClient, ResolvedAuth)> {
        let auth = self.resolve_auth()?;
        let mut client = ConsoleClient::new(
            self.resolved.console_url.clone(),
            Some(auth.token.clone()),
            auth.team_id,
            self.output.verbose,
        )?;
        if auth.source == TokenSource::Env && auth.team_id.is_none() {
            client = client.with_env_team_resolution();
        }
        Ok((client, auth))
    }

    /// Build an unauthenticated `ConsoleClient` for public or auth-start routes.
    pub fn public_client(&self) -> CliResult<ConsoleClient> {
        ConsoleClient::new(
            self.resolved.console_url.clone(),
            None,
            None,
            self.output.verbose,
        )
    }

    /// Require a resolved team UUID (from positional arg, `--team`, stored session, or profile config).
    pub fn require_team_id(&self, auth: &ResolvedAuth, arg: Option<Uuid>) -> CliResult<Uuid> {
        arg.or(auth.team_id).ok_or_else(|| {
            CliError::usage(
                "missing_team_id",
                "No team ID specified and none is pinned on the current session or profile.",
                Some(
                    "Pass --team <UUID>, set RIVER_TEAM, or run 'river auth login --team <UUID>'."
                        .to_string(),
                ),
            )
        })
    }
}

/// Validate and RFC-3986 percent-encode one URL path segment so user arguments
/// cannot inject path separators, traversal segments, query strings, or fragments.
pub fn encode_path_segment(name: &str, value: &str) -> CliResult<String> {
    let trimmed = value.trim();
    if trimmed.is_empty()
        || trimmed == "."
        || trimmed == ".."
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains('\0')
        || trimmed.bytes().any(|b| b.is_ascii_control())
    {
        return Err(CliError::usage(
            "invalid_argument",
            format!("Invalid {name} '{value}'."),
            None,
        ));
    }
    Ok(utf8_percent_encode(trimmed, PATH_SEGMENT_ENCODE_SET).to_string())
}

/// Read UTF-8 text from a file path, or from stdin when `src == "-"`.
pub fn read_text_source(src: &str) -> CliResult<String> {
    if src == "-" {
        let mut buf = String::new();
        io::stdin()
            .read_to_string(&mut buf)
            .map_err(|err| CliError::io(format!("Failed reading stdin: {err}")))?;
        Ok(buf)
    } else {
        fs::read_to_string(src).map_err(|err| {
            CliError::usage(
                "input_file_read_error",
                format!("Failed reading input file '{src}': {err}"),
                None,
            )
        })
    }
}

/// Parse a JSON request body from `--file <FILE|->` or inline `--body <JSON>`.
pub fn read_json_input(
    file: Option<&str>,
    body: Option<&str>,
    missing_hint: &str,
) -> CliResult<Value> {
    let raw = match (file, body) {
        (Some(path), None) => read_text_source(path)?,
        (None, Some(inline)) => inline.to_string(),
        (Some(_), Some(_)) => {
            return Err(CliError::usage(
                "conflicting_arguments",
                "Specify either --file or --body, not both.",
                None,
            ));
        }
        (None, None) => {
            return Err(CliError::usage(
                "missing_request_body",
                "Missing JSON request payload.",
                Some(missing_hint.to_string()),
            ));
        }
    };
    serde_json::from_str(&raw).map_err(|err| {
        CliError::usage(
            "invalid_json_input",
            format!("Failed to parse JSON input: {err}"),
            Some("Provide valid JSON via --file <path> (or '-') or --body '<json>'.".to_string()),
        )
    })
}

/// Format a byte count for human-readable terminal display.
pub fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut size = bytes as f64;
    let mut idx = 0usize;
    while size >= 1024.0 && idx + 1 < UNITS.len() {
        size /= 1024.0;
        idx += 1;
    }
    if idx == 0 {
        format!("{bytes} B")
    } else {
        format!("{size:.1} {}", UNITS[idx])
    }
}

/// Reject an existing symbolic link or non-regular file (FIFO, socket, device, directory)
/// at `path` so atomic exports never follow symlinks or replace special files.
pub fn reject_non_regular_destination(path: &Path) -> CliResult<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(CliError::usage(
            "invalid_output_path",
            format!("Refusing to write to symbolic link '{}'.", path.display()),
            Some("Pass a regular file path instead of a symlink.".to_string()),
        )),
        Ok(meta) if !meta.file_type().is_file() => Err(CliError::usage(
            "invalid_output_path",
            format!("Refusing non-regular file path '{}'.", path.display()),
            Some("Pass a regular file path (or '-' for stdout).".to_string()),
        )),
        Ok(_) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(CliError::io(format!(
            "Failed to inspect output path '{}': {err}",
            path.display()
        ))),
    }
}

/// Export stream sink that either writes to stdout (ignoring broken pipes) or stages
/// atomically into a `0600` temp file before renaming to the destination path.
pub enum ExportWriter {
    Stdout(StdoutIgnoreBrokenPipe),
    File(AtomicExportFile),
}

impl Write for ExportWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Self::Stdout(w) => w.write(buf),
            Self::File(w) => w.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Stdout(w) => w.flush(),
            Self::File(w) => w.flush(),
        }
    }
}

impl ExportWriter {
    /// Flush, fsync, and atomically rename a staged file to its final destination.
    pub fn finish(self) -> CliResult<()> {
        match self {
            Self::Stdout(mut w) => w
                .flush()
                .map_err(|err| CliError::io(format!("Failed flushing output: {err}"))),
            Self::File(w) => w.finish(),
        }
    }
}

pub struct AtomicExportFile {
    file: Option<File>,
    tmp_path: PathBuf,
    dest_path: PathBuf,
    committed: bool,
}

impl Write for AtomicExportFile {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.file
            .as_mut()
            .ok_or_else(|| io::Error::other("export file already closed"))?
            .write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file
            .as_mut()
            .ok_or_else(|| io::Error::other("export file already closed"))?
            .flush()
    }
}

impl AtomicExportFile {
    fn finish(mut self) -> CliResult<()> {
        let mut file = self
            .file
            .take()
            .ok_or_else(|| CliError::io("Export file already closed."))?;
        file.flush().map_err(|err| {
            CliError::io(format!(
                "Failed flushing '{}': {err}",
                self.dest_path.display()
            ))
        })?;
        file.sync_all().map_err(|err| {
            CliError::io(format!(
                "Failed syncing '{}': {err}",
                self.dest_path.display()
            ))
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(0o600))
                .map_err(|err| {
                    CliError::io(format!(
                        "Failed to set 0600 permissions on '{}': {err}",
                        self.dest_path.display()
                    ))
                })?;
        }
        drop(file);
        reject_non_regular_destination(&self.dest_path)?;
        fs::rename(&self.tmp_path, &self.dest_path).map_err(|err| {
            CliError::io(format!(
                "Failed to move export into '{}': {err}",
                self.dest_path.display()
            ))
        })?;
        self.committed = true;
        Ok(())
    }
}

impl Drop for AtomicExportFile {
    fn drop(&mut self) {
        self.file.take();
        if !self.committed {
            let _ = fs::remove_file(&self.tmp_path);
        }
    }
}

/// Open where an exported file goes: stdout for `-` (a closed pipe ends the
/// copy quietly), otherwise a fresh `0600` temp file in the destination's parent
/// directory renamed atomically into place on `finish()`. Refuses symlink
/// destinations and never creates or truncates the output file on failed requests.
pub fn open_export_writer(out: &str) -> CliResult<ExportWriter> {
    if out == "-" {
        return Ok(ExportWriter::Stdout(StdoutIgnoreBrokenPipe));
    }
    let path = Path::new(out);
    reject_non_regular_destination(path)?;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if parent != Path::new(".") {
        fs::create_dir_all(parent).map_err(|err| {
            CliError::io(format!(
                "Failed to create output directory '{}': {err}",
                parent.display()
            ))
        })?;
    }
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("export");
    let mut rng = rand::rng();
    for _ in 0..16 {
        let suffix: u64 = rng.random();
        let tmp_path = parent.join(format!(".{file_name}.tmp.{suffix:016x}"));
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        match opts.open(&tmp_path) {
            Ok(file) => {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    if let Err(err) = file.set_permissions(fs::Permissions::from_mode(0o600)) {
                        drop(file);
                        let _ = fs::remove_file(&tmp_path);
                        return Err(CliError::io(format!(
                            "Failed to set 0600 permissions on '{}': {err}",
                            path.display()
                        )));
                    }
                }
                return Ok(ExportWriter::File(AtomicExportFile {
                    file: Some(file),
                    tmp_path,
                    dest_path: path.to_path_buf(),
                    committed: false,
                }));
            }
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(err) => {
                return Err(CliError::io(format!(
                    "Failed to create output file '{}': {err}",
                    path.display()
                )));
            }
        }
    }
    Err(CliError::io(format!(
        "Failed to allocate a temporary staging file for '{}'.",
        path.display()
    )))
}

pub struct StdoutIgnoreBrokenPipe;

impl Write for StdoutIgnoreBrokenPipe {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match io::stdout().write(buf) {
            Ok(n) => Ok(n),
            Err(err) if err.kind() == io::ErrorKind::BrokenPipe => Ok(buf.len()),
            Err(err) => Err(err),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match io::stdout().flush() {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == io::ErrorKind::BrokenPipe => Ok(()),
            Err(err) => Err(err),
        }
    }
}
