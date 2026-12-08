//! Output formatting (`--json`, `--fields`, `--jsonl`, human tables) and interactive confirmation.

use std::borrow::Cow;
use std::fmt;
use std::io::{self, BufRead, IsTerminal, Write};

use chrono::{DateTime, Utc};
use comfy_table::{ContentArrangement, Table, presets::UTF8_FULL_CONDENSED};
use serde_json::{Map, Value, json};

use crate::error::{CliError, CliResult};

const PAGINATION_KEYS: [&str; 4] = ["next_cursor", "next_before_id", "next_before", "cursor"];

/// Output and interactivity configuration derived from global CLI flags.
#[derive(Debug, Clone)]
pub struct OutputConfig {
    pub json: bool,
    pub jsonl: bool,
    pub fields: Option<Vec<String>>,
    pub quiet: bool,
    pub verbose: bool,
    pub yes: bool,
    pub no_input: bool,
}

impl OutputConfig {
    pub fn is_json_mode(&self) -> bool {
        self.json || self.jsonl || self.fields.is_some()
    }

    pub fn is_non_interactive(&self) -> bool {
        self.no_input || !io::stdin().is_terminal()
    }

    /// Require confirmation for destructive actions.
    ///
    /// - With `--yes`: succeeds immediately.
    /// - In `--no-input` mode or non-TTY stdin: fails with exit code `2` and actionable hint.
    /// - In interactive TTY mode: prompts on stderr and requires `y` / `yes`.
    pub fn confirm_destructive(&self, prompt: &str, hint: &str) -> CliResult<()> {
        if self.yes {
            return Ok(());
        }
        if self.is_non_interactive() {
            return Err(CliError::usage(
                "confirmation_required",
                format!("Confirmation required to {prompt}, but running in non-interactive mode."),
                Some(hint.to_string()),
            ));
        }

        eprint!("{prompt}? [y/N]: ");
        io::stderr()
            .flush()
            .map_err(|e| CliError::io(format!("Failed to flush stderr: {e}")))?;
        let mut line = String::new();
        io::stdin()
            .lock()
            .read_line(&mut line)
            .map_err(|e| CliError::io(format!("Failed to read confirmation: {e}")))?;
        let answer = line.trim().to_ascii_lowercase();
        if answer == "y" || answer == "yes" {
            Ok(())
        } else {
            Err(CliError::usage("cancelled", "Operation cancelled.", None))
        }
    }

    /// Emit a single JSON object/value, or run `human` renderer in human mode.
    pub fn emit_value(&self, value: &Value, human: impl FnOnce()) -> CliResult<()> {
        if self.jsonl {
            let projected = match &self.fields {
                Some(fields) => {
                    let (val, unmatched, total) = project_value_tracked(value, fields);
                    self.warn_unmatched_fields(fields, unmatched, total);
                    val
                }
                None => value.clone(),
            };
            let line = serde_json::to_string(&projected)
                .map_err(|e| CliError::io(format!("Failed to serialize JSONL: {e}")))?;
            write_stdout_line(&line)?;
            return Ok(());
        }
        if self.json || self.fields.is_some() {
            let projected = match &self.fields {
                Some(fields) => {
                    let (val, unmatched, total) = project_value_tracked(value, fields);
                    self.warn_unmatched_fields(fields, unmatched, total);
                    val
                }
                None => value.clone(),
            };
            let formatted = serde_json::to_string_pretty(&projected)
                .map_err(|e| CliError::io(format!("Failed to serialize JSON: {e}")))?;
            write_stdout_line(&formatted)?;
            return Ok(());
        }
        human();
        Ok(())
    }

    /// Emit a list-envelope response (e.g. `{"keys": [...], "next_cursor": ...}` or `{"sessions": [...]}`).
    ///
    /// - `--jsonl`: emits one compact JSON line per element in `envelope[items_key]`.
    ///   If the envelope contains a non-null pagination cursor (`next_cursor`, `next_before_id`,
    ///   `next_before`, or `cursor`), emits `{"pagination":{...}}` to stderr unless `--quiet`.
    /// - `--json` / `--fields`: if `--fields` selects item fields rather than envelope fields,
    ///   projects each object inside `envelope[items_key]` while preserving sibling metadata.
    /// - Human mode: runs `human`.
    pub fn emit_list(
        &self,
        envelope: &Value,
        items_key: &str,
        human: impl FnOnce(),
    ) -> CliResult<()> {
        if self.jsonl {
            let items = envelope
                .get(items_key)
                .and_then(Value::as_array)
                .or_else(|| envelope.as_array());
            if let Some(items) = items {
                let mut unmatched = 0usize;
                let mut total = 0usize;
                for item in items {
                    let projected = match &self.fields {
                        Some(fields) => {
                            let (val, item_unmatched, item_total) =
                                project_value_tracked(item, fields);
                            unmatched += item_unmatched;
                            total += item_total;
                            val
                        }
                        None => item.clone(),
                    };
                    let line = serde_json::to_string(&projected)
                        .map_err(|e| CliError::io(format!("Failed to serialize JSONL: {e}")))?;
                    write_stdout_line(&line)?;
                }
                if let Some(fields) = &self.fields {
                    self.warn_unmatched_fields(fields, unmatched, total);
                }
                self.emit_jsonl_pagination(envelope);
            } else {
                self.emit_value(envelope, || {})?;
            }
            return Ok(());
        }

        if self.json || self.fields.is_some() {
            let projected = match &self.fields {
                Some(fields) => {
                    let (val, unmatched, total) =
                        project_list_envelope_tracked(envelope, items_key, fields);
                    self.warn_unmatched_fields(fields, unmatched, total);
                    val
                }
                None => envelope.clone(),
            };
            let formatted = serde_json::to_string_pretty(&projected)
                .map_err(|e| CliError::io(format!("Failed to serialize JSON: {e}")))?;
            write_stdout_line(&formatted)?;
            return Ok(());
        }

        human();
        Ok(())
    }

    fn warn_unmatched_fields(&self, fields: &[String], unmatched: usize, total: usize) {
        if unmatched == 0 || total == 0 || self.quiet {
            return;
        }
        let joined = fields
            .iter()
            .map(|f| f.trim())
            .filter(|f| !f.is_empty())
            .collect::<Vec<_>>()
            .join(",");
        if unmatched == total {
            eprintln!("Warning: --fields ({joined}) matched no keys.");
        } else {
            eprintln!(
                "Warning: --fields ({joined}) matched no keys on {unmatched} of {total} objects."
            );
        }
    }

    fn emit_jsonl_pagination(&self, envelope: &Value) {
        if self.quiet {
            return;
        }
        if let Some(pagination) = extract_pagination_metadata(envelope)
            && let Ok(line) = serde_json::to_string(&json!({ "pagination": pagination }))
        {
            eprintln!("{line}");
        }
    }
}

/// Write a single line to stdout, treating `BrokenPipe` as a clean no-op.
pub fn write_stdout_line(line: &str) -> CliResult<()> {
    let mut out = io::stdout().lock();
    match writeln!(out, "{line}") {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::BrokenPipe => Ok(()),
        Err(err) => Err(CliError::io(format!("Failed writing to stdout: {err}"))),
    }
}

/// Extract non-null pagination cursor fields from a list envelope, if present.
pub fn extract_pagination_metadata(envelope: &Value) -> Option<Map<String, Value>> {
    let obj = envelope.as_object()?;
    let mut pagination = Map::new();
    for &key in &PAGINATION_KEYS {
        if let Some(val) = obj.get(key)
            && !val.is_null()
            && val.as_str().is_none_or(|s| !s.is_empty())
        {
            pagination.insert(key.to_string(), val.clone());
        }
    }
    if pagination.is_empty() {
        None
    } else {
        Some(pagination)
    }
}

/// Returns true for Unicode bidirectional override/isolate format characters that can
/// spoof rendered terminal text order.
fn is_bidi_control(ch: char) -> bool {
    matches!(
        ch,
        '\u{061C}'
            | '\u{200E}'
            | '\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
    )
}

/// Escape terminal control characters (C0, DEL, C1 including ANSI ESC/CSI/OSC, and Unicode bidi
/// controls) and flatten line breaks/tabs into spaces for safe single-line human terminal output.
pub fn sanitize_terminal_text(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\t' | '\n' | '\r' => out.push(' '),
            c if c.is_control() || is_bidi_control(c) => {
                out.push_str(&format!("\\u{{{:04X}}}", c as u32));
            }
            c => out.push(c),
        }
    }
    out
}

/// Borrow `raw` when it contains no terminal control characters or line breaks; otherwise return
/// an escaped single-line copy.
pub fn sanitize_terminal_str(raw: &str) -> Cow<'_, str> {
    if raw
        .chars()
        .any(|c| c.is_control() || is_bidi_control(c) || matches!(c, '\t' | '\n' | '\r'))
    {
        Cow::Owned(sanitize_terminal_text(raw))
    } else {
        Cow::Borrowed(raw)
    }
}

/// Styled human-readable table that escapes terminal control characters in every cell.
pub struct SafeTable(Table);

impl SafeTable {
    pub fn add_row<I, S>(&mut self, row: I) -> &mut Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let sanitized: Vec<String> = row
            .into_iter()
            .map(|cell| sanitize_terminal_text(cell.as_ref()))
            .collect();
        self.0.add_row(sanitized);
        self
    }
}

impl fmt::Display for SafeTable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// Create a consistently styled table for human output.
pub fn new_table(headers: &[&str]) -> SafeTable {
    let mut table = Table::new();
    table
        .load_style(UTF8_FULL_CONDENSED)
        .set_content_arrangement(ContentArrangement::Dynamic)
        .set_header(headers);
    SafeTable(table)
}

/// Format an optional string cleanly and safely for single-line human display.
pub fn fmt_opt_str(opt: Option<&str>) -> Cow<'_, str> {
    match opt.filter(|s| !s.is_empty()) {
        Some(s) => sanitize_terminal_str(s),
        None => Cow::Borrowed("-"),
    }
}

/// Format a UTC timestamp consistently for human detail views (`YYYY-MM-DD HH:MM:SS UTC`).
pub fn fmt_timestamp(dt: DateTime<Utc>) -> String {
    dt.format("%Y-%m-%d %H:%M:%S UTC").to_string()
}

/// Format an optional UTC timestamp for human detail views, returning `fallback` when absent.
pub fn fmt_opt_timestamp(dt: Option<DateTime<Utc>>, fallback: &str) -> String {
    dt.map(fmt_timestamp)
        .unwrap_or_else(|| fallback.to_string())
}

/// Format an RFC3339 timestamp string for human display, falling back to a sanitized string if unparseable.
pub fn fmt_timestamp_str(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return "-".to_string();
    }
    DateTime::parse_from_rfc3339(trimmed)
        .map(|dt| fmt_timestamp(dt.with_timezone(&Utc)))
        .unwrap_or_else(|_| sanitize_terminal_text(trimmed))
}

/// Format a CLI session token prefix for human display, matching Console (`rvcli_<prefix>…`).
pub fn fmt_cli_token_prefix(prefix: &str) -> String {
    let trimmed = sanitize_terminal_text(prefix.trim().trim_end_matches('…'));
    if trimmed.is_empty() {
        return "-".to_string();
    }
    if trimmed.starts_with("rvcli_") {
        format!("{trimmed}…")
    } else {
        format!("rvcli_{trimmed}…")
    }
}

/// Project selected fields (including dot-separated nested paths) from a JSON value.
pub fn project_value(value: &Value, fields: &[String]) -> Value {
    project_value_tracked(value, fields).0
}

fn project_value_tracked(value: &Value, fields: &[String]) -> (Value, usize, usize) {
    let normalized: Vec<&str> = fields
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .collect();
    if normalized.is_empty() {
        return (value.clone(), 0, 0);
    }

    match value {
        Value::Array(items) => {
            let mut unmatched = 0usize;
            let mut total = 0usize;
            let projected = items
                .iter()
                .map(|item| {
                    let (v, u, t) = project_object_or_value_tracked(item, &normalized);
                    unmatched += u;
                    total += t;
                    v
                })
                .collect();
            (Value::Array(projected), unmatched, total)
        }
        _ => project_object_or_value_tracked(value, &normalized),
    }
}

#[cfg(test)]
fn project_list_envelope(envelope: &Value, items_key: &str, fields: &[String]) -> Value {
    project_list_envelope_tracked(envelope, items_key, fields).0
}

fn project_list_envelope_tracked(
    envelope: &Value,
    items_key: &str,
    fields: &[String],
) -> (Value, usize, usize) {
    let normalized: Vec<&str> = fields
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .collect();
    if normalized.is_empty() {
        return (envelope.clone(), 0, 0);
    }

    if let Some(obj) = envelope.as_object() {
        let matches_top_level = normalized.iter().any(|field| {
            let head = field.split('.').next().unwrap_or(field);
            obj.contains_key(head)
        });
        if matches_top_level {
            return project_object_or_value_tracked(envelope, &normalized);
        }
        if let Some(Value::Array(items)) = obj.get(items_key) {
            let mut out = obj.clone();
            let mut unmatched = 0usize;
            let mut total = 0usize;
            let projected_items = items
                .iter()
                .map(|item| {
                    let (v, u, t) = project_object_or_value_tracked(item, &normalized);
                    unmatched += u;
                    total += t;
                    v
                })
                .collect();
            out.insert(items_key.to_string(), Value::Array(projected_items));
            return (Value::Object(out), unmatched, total);
        }
    }

    project_value_tracked(envelope, fields)
}

fn project_object_or_value_tracked(value: &Value, fields: &[&str]) -> (Value, usize, usize) {
    let Some(obj) = value.as_object() else {
        return (value.clone(), 0, 0);
    };
    let mut out = Map::new();
    for field in fields {
        let parts: Vec<&str> = field.split('.').filter(|p| !p.is_empty()).collect();
        if parts.is_empty() {
            continue;
        }
        if let Some(found) = lookup_path(obj, &parts) {
            insert_path(&mut out, &parts, found.clone());
        }
    }
    let total = usize::from(!obj.is_empty());
    let unmatched = usize::from(!obj.is_empty() && out.is_empty());
    (Value::Object(out), unmatched, total)
}

fn lookup_path<'a>(obj: &'a Map<String, Value>, parts: &[&str]) -> Option<&'a Value> {
    let first = *parts.first()?;
    let mut current = obj.get(first)?;
    for part in &parts[1..] {
        current = current.as_object()?.get(*part)?;
    }
    Some(current)
}

fn insert_path(target: &mut Map<String, Value>, parts: &[&str], val: Value) {
    let Some((&head, rest)) = parts.split_first() else {
        return;
    };
    if rest.is_empty() {
        target.insert(head.to_string(), val);
        return;
    }
    let entry = target
        .entry(head.to_string())
        .or_insert_with(|| Value::Object(Map::new()));
    if !entry.is_object() {
        *entry = Value::Object(Map::new());
    }
    if let Some(map) = entry.as_object_mut() {
        insert_path(map, rest, val);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn projects_flat_and_nested_fields() {
        let val = json!({
            "email": "user@example.com",
            "authenticated": true,
            "cli_session": {
                "team_id": "00000000-0000-4000-8000-000000000001",
                "role": "admin",
                "scope": "full"
            }
        });
        let fields = vec!["email".to_string(), "cli_session.team_id".to_string()];
        let out = project_value(&val, &fields);
        assert_eq!(
            out,
            json!({
                "email": "user@example.com",
                "cli_session": {
                    "team_id": "00000000-0000-4000-8000-000000000001"
                }
            })
        );
    }

    #[test]
    fn projects_list_envelope_items_when_fields_target_items() {
        let env = json!({
            "keys": [
                { "id": "k1", "name": "alpha", "is_active": true },
                { "id": "k2", "name": "beta", "is_active": false }
            ],
            "next_cursor": "abc"
        });
        let fields = vec!["id".to_string(), "name".to_string()];
        let out = project_list_envelope(&env, "keys", &fields);
        assert_eq!(
            out,
            json!({
                "keys": [
                    { "id": "k1", "name": "alpha" },
                    { "id": "k2", "name": "beta" }
                ],
                "next_cursor": "abc"
            })
        );
    }

    #[test]
    fn tracks_unmatched_fields_and_extracts_pagination_metadata() {
        let val = json!({"email": "user@example.com", "role": "owner"});
        let (projected, unmatched, total) =
            project_value_tracked(&val, &["does_not_exist".to_string()]);
        assert_eq!(projected, json!({}));
        assert_eq!(unmatched, 1);
        assert_eq!(total, 1);

        let empty_obj = json!({});
        let (_, unmatched, total) =
            project_value_tracked(&empty_obj, &["does_not_exist".to_string()]);
        assert_eq!(unmatched, 0);
        assert_eq!(total, 0);

        let page = json!({"keys": [], "next_cursor": "cur_1", "cursor": null});
        let meta = extract_pagination_metadata(&page).unwrap();
        assert_eq!(meta.len(), 1);
        assert_eq!(meta["next_cursor"], "cur_1");

        let last_page = json!({"keys": [], "next_cursor": null});
        assert!(extract_pagination_metadata(&last_page).is_none());
    }

    #[test]
    fn formats_timestamps_and_cli_token_prefix() {
        let dt = DateTime::parse_from_rfc3339("2026-12-05T12:34:56+00:00")
            .unwrap()
            .with_timezone(&Utc);
        assert_eq!(fmt_timestamp(dt), "2026-12-05 12:34:56 UTC");
        assert_eq!(
            fmt_timestamp_str("2026-12-05T12:34:56+00:00"),
            "2026-12-05 12:34:56 UTC"
        );
        assert_eq!(fmt_timestamp_str(""), "-");
        assert_eq!(fmt_cli_token_prefix("ab12cd34"), "rvcli_ab12cd34…");
        assert_eq!(fmt_cli_token_prefix("rvcli_ab12cd34"), "rvcli_ab12cd34…");
        assert_eq!(fmt_cli_token_prefix("rvcli_ab12cd34…"), "rvcli_ab12cd34…");
        assert_eq!(fmt_cli_token_prefix(""), "-");
    }

    #[test]
    fn sanitizes_terminal_control_and_bidi_sequences() {
        let evil = "proj\x1b[31mRED\x1b]52;c;abc\x07\r\n\u{202E}spoof";
        let clean = sanitize_terminal_text(evil);
        assert!(!clean.contains('\x1b'));
        assert!(!clean.contains('\x07'));
        assert!(!clean.contains('\r'));
        assert!(!clean.contains('\n'));
        assert!(!clean.contains('\u{202E}'));
        assert!(clean.contains("\\u{001B}[31mRED"));
        assert!(clean.contains("\\u{202E}spoof"));

        let mut table = new_table(&["Name"]);
        table.add_row(vec![evil]);
        let rendered = table.to_string();
        assert!(!rendered.contains('\x1b'));
        assert!(!rendered.contains('\x07'));
        assert!(rendered.contains("\\u{001B}"));
    }
}
