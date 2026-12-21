//! Thread-safe, append-only, hash-chained JSONL audit logger with rotation
//! and deterministic secret redaction.
//!
//! By default, audit logs are written outside the Git repository to
//! `%LOCALAPPDATA%\SentinelAI\audit\audit.jsonl`, rotated at 10 MiB while
//! retaining up to 5 archived files.

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use sha2::{Digest, Sha256};

use crate::contracts::AuditEvent;
use crate::policy::hex_encode;

/// Default maximum size of the active audit file before rotation (10 MiB).
pub const DEFAULT_MAX_AUDIT_BYTES: u64 = 10 * 1024 * 1024;
/// Default number of rotated audit archive files retained.
pub const DEFAULT_MAX_ROTATED_FILES: usize = 5;

const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// Error returned when the audit log cannot be initialized, rotated, or written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditError {
    message: String,
}

impl AuditError {
    fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl fmt::Display for AuditError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for AuditError {}

#[derive(Debug)]
struct AuditState {
    last_event_hash: String,
    current_bytes: u64,
    initialized: bool,
}

/// Thread-safe append-only JSONL logger with SHA-256 hash chaining and rotation.
pub struct AuditLogger {
    path: PathBuf,
    max_bytes: u64,
    max_rotated_files: usize,
    state: Mutex<AuditState>,
}

impl AuditLogger {
    /// Resolves the default audit log path (`%LOCALAPPDATA%\SentinelAI\audit\audit.jsonl`).
    pub fn default_log_path() -> PathBuf {
        let base = std::env::var_os("LOCALAPPDATA")
            .filter(|val| !val.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        base.join("SentinelAI").join("audit").join("audit.jsonl")
    }

    /// Creates an [`AuditLogger`] at `path` with 10 MiB rotation and 5 archives.
    pub fn new(path: PathBuf) -> Self {
        Self::with_rotation(path, DEFAULT_MAX_AUDIT_BYTES, DEFAULT_MAX_ROTATED_FILES)
    }

    /// Creates an [`AuditLogger`] at `path` with custom rotation thresholds.
    pub fn with_rotation(path: PathBuf, max_bytes: u64, max_rotated_files: usize) -> Self {
        Self {
            path,
            max_bytes: max_bytes.max(128),
            max_rotated_files,
            state: Mutex::new(AuditState {
                last_event_hash: GENESIS_HASH.to_owned(),
                current_bytes: 0,
                initialized: false,
            }),
        }
    }

    /// Returns the active audit log file path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Scrubs secrets, chains `prev_event_hash`, rotates if needed, and appends
    /// the event as a single flushed JSONL line.
    pub fn log_event(&self, mut event: AuditEvent) -> Result<(), AuditError> {
        redact_audit_event(&mut event);

        let mut guard = self
            .state
            .lock()
            .map_err(|_| AuditError::new("AuditLogger mutex poisoned."))?;

        if !guard.initialized {
            self.initialize_state_locked(&mut guard)?;
        }

        event.prev_event_hash = guard.last_event_hash.clone();
        let line = serde_json::to_string(&event)
            .map_err(|err| AuditError::new(format!("Failed to serialize audit event: {err}")))?;
        let line_bytes_len = (line.len() + 1) as u64;

        if guard.current_bytes > 0 && guard.current_bytes + line_bytes_len > self.max_bytes {
            self.rotate_locked(&mut guard)?;
        }

        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent).map_err(|err| {
                AuditError::new(format!(
                    "Failed to create audit directory {}: {err}",
                    parent.display()
                ))
            })?;
        }

        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
            .map_err(|err| {
                AuditError::new(format!(
                    "Failed to open audit log {}: {err}",
                    self.path.display()
                ))
            })?;

        writeln!(file, "{line}").map_err(|err| {
            AuditError::new(format!(
                "Failed to write audit log {}: {err}",
                self.path.display()
            ))
        })?;
        file.flush().map_err(|err| {
            AuditError::new(format!(
                "Failed to flush audit log {}: {err}",
                self.path.display()
            ))
        })?;

        guard.last_event_hash = sha256_hex(line.as_bytes());
        guard.current_bytes += line_bytes_len;
        Ok(())
    }

    fn initialize_state_locked(&self, state: &mut AuditState) -> Result<(), AuditError> {
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent).map_err(|err| {
                AuditError::new(format!(
                    "Failed to create audit directory {}: {err}",
                    parent.display()
                ))
            })?;
        }

        if self.path.exists() {
            let metadata = fs::metadata(&self.path).map_err(|err| {
                AuditError::new(format!(
                    "Failed to stat audit log {}: {err}",
                    self.path.display()
                ))
            })?;
            state.current_bytes = metadata.len();

            if metadata.len() > 0 {
                let file = File::open(&self.path).map_err(|err| {
                    AuditError::new(format!(
                        "Failed to open existing audit log {}: {err}",
                        self.path.display()
                    ))
                })?;
                let reader = BufReader::new(file);
                let mut last_line: Option<String> = None;
                for line_result in reader.lines() {
                    let line = line_result.map_err(|err| {
                        AuditError::new(format!(
                            "Failed to read existing audit log {}: {err}",
                            self.path.display()
                        ))
                    })?;
                    if !line.trim().is_empty() {
                        last_line = Some(line);
                    }
                }
                if let Some(last) = last_line {
                    state.last_event_hash = sha256_hex(last.as_bytes());
                }
            }
        }

        state.initialized = true;
        Ok(())
    }

    fn rotate_locked(&self, state: &mut AuditState) -> Result<(), AuditError> {
        if self.max_rotated_files == 0 {
            if self.path.exists() {
                fs::remove_file(&self.path).map_err(|err| {
                    AuditError::new(format!("Failed to remove audit log during rotation: {err}"))
                })?;
            }
            state.current_bytes = 0;
            return Ok(());
        }

        let oldest = rotated_path(&self.path, self.max_rotated_files);
        if oldest.exists() {
            fs::remove_file(&oldest).map_err(|err| {
                AuditError::new(format!(
                    "Failed to prune oldest audit archive {}: {err}",
                    oldest.display()
                ))
            })?;
        }

        for idx in (1..self.max_rotated_files).rev() {
            let src = rotated_path(&self.path, idx);
            if src.exists() {
                let dst = rotated_path(&self.path, idx + 1);
                fs::rename(&src, &dst).map_err(|err| {
                    AuditError::new(format!(
                        "Failed to rotate {} -> {}: {err}",
                        src.display(),
                        dst.display()
                    ))
                })?;
            }
        }

        if self.path.exists() {
            let dst = rotated_path(&self.path, 1);
            fs::rename(&self.path, &dst).map_err(|err| {
                AuditError::new(format!(
                    "Failed to rotate {} -> {}: {err}",
                    self.path.display(),
                    dst.display()
                ))
            })?;
        }

        state.current_bytes = 0;
        Ok(())
    }
}

/// Returns the rotated archive path (`<path>.<index>`).
pub fn rotated_path(base: &Path, index: usize) -> PathBuf {
    let mut os = base.as_os_str().to_os_string();
    os.push(format!(".{index}"));
    PathBuf::from(os)
}

/// Deterministically redacts Bearer tokens and `API_KEY` / `TOKEN` / `SECRET` /
/// `PASSWORD` credential assignments so sensitive values never reach disk.
pub fn redact_secrets(input: &str) -> String {
    let mut current = redact_bearer_tokens(input);
    for key in ["API_KEY", "TOKEN", "SECRET", "PASSWORD"] {
        current = redact_kv_secret(&current, key);
    }
    current
}

fn redact_audit_event(event: &mut AuditEvent) {
    event.request_id = redact_secrets(&event.request_id);
    event.preview_id = event.preview_id.as_deref().map(redact_secrets);
    event.execution_id = event.execution_id.as_deref().map(redact_secrets);
    event.request_digest = event.request_digest.as_deref().map(redact_secrets);
    event.operation = redact_secrets(&event.operation);
    event.status = redact_secrets(&event.status);
    event.detail = event.detail.as_deref().map(redact_secrets);
}

fn redact_bearer_tokens(input: &str) -> String {
    let lower = input.to_ascii_lowercase();
    let needle = "bearer ";
    let mut out = String::with_capacity(input.len());
    let mut cursor = 0usize;

    while let Some(rel_idx) = lower[cursor..].find(needle) {
        let match_start = cursor + rel_idx;
        let boundary_ok = match_start == 0
            || !input[..match_start]
                .chars()
                .next_back()
                .is_some_and(char::is_alphanumeric);

        if !boundary_ok {
            let next = match_start + needle.len();
            out.push_str(&input[cursor..next]);
            cursor = next;
            continue;
        }

        out.push_str(&input[cursor..match_start]);
        let after_prefix = match_start + needle.len();
        out.push_str(&input[match_start..after_prefix]);

        let token_start = skip_horizontal_spaces(input, after_prefix);
        out.push_str(&input[after_prefix..token_start]);

        let token_end = scan_secret_value_end(input, token_start);
        if token_end > token_start {
            out.push_str("[REDACTED]");
            cursor = token_end;
        } else {
            cursor = token_start;
        }
    }

    out.push_str(&input[cursor..]);
    out
}

fn redact_kv_secret(input: &str, key_suffix: &str) -> String {
    let upper = input.to_ascii_uppercase();
    let mut out = String::with_capacity(input.len());
    let mut cursor = 0usize;

    while let Some(rel_idx) = upper[cursor..].find(key_suffix) {
        let key_end = cursor + rel_idx + key_suffix.len();
        let key_start = find_identifier_start(&upper, cursor + rel_idx);

        let before_ok = key_start == 0
            || !upper[..key_start]
                .chars()
                .next_back()
                .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
        let after_bytes = &input.as_bytes()[key_end..];
        let sep_len = if after_bytes.starts_with(b"=") || after_bytes.starts_with(b":") {
            1
        } else {
            0
        };

        if !before_ok || sep_len == 0 {
            out.push_str(&input[cursor..key_end]);
            cursor = key_end;
            continue;
        }

        let sep_end = key_end + sep_len;
        let val_start = skip_horizontal_spaces(input, sep_end);
        out.push_str(&input[cursor..val_start]);

        let (val_end, quoted) = scan_kv_value_end(input, val_start);
        if val_end > val_start {
            if quoted {
                out.push_str("\"[REDACTED]\"");
            } else {
                out.push_str("[REDACTED]");
            }
            cursor = val_end;
        } else {
            cursor = val_start;
        }
    }

    out.push_str(&input[cursor..]);
    out
}

fn find_identifier_start(upper: &str, mut idx: usize) -> usize {
    let bytes = upper.as_bytes();
    while idx > 0 {
        let prev = bytes[idx - 1];
        if prev.is_ascii_alphanumeric() || prev == b'_' {
            idx -= 1;
        } else {
            break;
        }
    }
    idx
}

fn skip_horizontal_spaces(input: &str, mut idx: usize) -> usize {
    let bytes = input.as_bytes();
    while idx < bytes.len() && (bytes[idx] == b' ' || bytes[idx] == b'\t') {
        idx += 1;
    }
    idx
}

fn scan_secret_value_end(input: &str, start: usize) -> usize {
    let mut end = start;
    for (offset, ch) in input[start..].char_indices() {
        if ch.is_whitespace() || matches!(ch, '"' | '\'' | ',' | ';') {
            return start + offset;
        }
        end = start + offset + ch.len_utf8();
    }
    end
}

fn scan_kv_value_end(input: &str, start: usize) -> (usize, bool) {
    let rest = &input[start..];
    if let Some(quote) = rest.chars().next().filter(|c| *c == '"' || *c == '\'') {
        let after_open = start + quote.len_utf8();
        if let Some(close_rel) = input[after_open..].find(quote) {
            return (after_open + close_rel + quote.len_utf8(), true);
        }
        return (input.len(), true);
    }
    (scan_secret_value_end(input, start), false)
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    hex_encode(&digest)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contracts::AuditStage;

    #[test]
    fn redacts_bearer_and_kv_secrets_deterministically() {
        let raw = "auth failed for Bearer sk-live-12345, OPENAI_API_KEY=sk-proj-999, token: tok_abc, secret=\"s3cr3t\", password='p@ss!'";
        let scrubbed = redact_secrets(raw);
        assert!(!scrubbed.contains("sk-live-12345"));
        assert!(!scrubbed.contains("sk-proj-999"));
        assert!(!scrubbed.contains("tok_abc"));
        assert!(!scrubbed.contains("s3cr3t"));
        assert!(!scrubbed.contains("p@ss!"));
        assert!(scrubbed.contains("Bearer [REDACTED]"));
        assert!(scrubbed.contains("OPENAI_API_KEY=[REDACTED]"));
        assert!(scrubbed.contains("token: [REDACTED]"));
        assert!(scrubbed.contains("secret=\"[REDACTED]\""));
        assert!(scrubbed.contains("password=\"[REDACTED]\""));
    }

    #[test]
    fn hash_chains_and_rotates_with_max_archive_count() {
        let dir =
            std::env::temp_dir().join(format!("sentinelai_audit_unit_{}", uuid::Uuid::new_v4()));
        let log_path = dir.join("audit.jsonl");
        let logger = AuditLogger::with_rotation(log_path.clone(), 300, 2);

        for i in 0..8 {
            let event = AuditEvent {
                event_id: format!("evt-{i}"),
                timestamp_utc: "2026-12-15T15:30:00Z".to_owned(),
                stage: AuditStage::PreviewRequested,
                request_id: format!("req-{i}"),
                preview_id: None,
                execution_id: None,
                request_digest: None,
                operation: "get_memory_info".to_owned(),
                status: "Previewed".to_owned(),
                detail: Some("API_KEY=secret123".to_owned()),
                prev_event_hash: String::new(),
            };
            logger.log_event(event).expect("audit write should succeed");
        }

        assert!(log_path.exists());
        assert!(rotated_path(&log_path, 1).exists());
        assert!(rotated_path(&log_path, 2).exists());
        assert!(!rotated_path(&log_path, 3).exists());

        let active = fs::read_to_string(&log_path).expect("read active log");
        assert!(!active.contains("secret123"));

        let _ = fs::remove_dir_all(&dir);
    }
}
