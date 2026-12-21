//! Safe, policy-validated Windows filesystem operations and reversible undo execution.
//!
//! Every function in this module re-validates paths through [`crate::policy::validate_path`]
//! against [`PolicyConfig`] immediately before touching the filesystem (TOCTOU guard),
//! enforces [`ConflictPolicy::FailIfExists`] (never silently overwriting targets),
//! routes deletions exclusively through Windows Recycle Bin (`trash`), and emits
//! structured [`UndoRecord`]s for reversible mutations.

use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, BufWriter, ErrorKind, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use chrono::{DateTime, SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::contracts::{
    BatchUndoMove, ConflictPolicy, ErrorCode, FsMutationDiff, UndoInverseAction, UndoRecord,
    UndoState,
};
use crate::policy::{
    MAX_DIR_ENTRIES, MAX_FIND_FILES_RESULTS, MAX_READ_TEXT_BYTES, MAX_RECYCLE_BIN_PATHS,
    PathValidationMode, PolicyConfig, ValidatedPathInfo, category_for_filename,
    is_reparse_point_attributes, validate_path, validate_safe_single_filename,
};

#[cfg(windows)]
use std::os::windows::fs::MetadataExt;

const FILE_ATTRIBUTE_HIDDEN: u32 = 0x0002;
const IO_BUFFER_SIZE: usize = 64 * 1024;

/// Structured error returned by filesystem operations, mapped directly to [`ErrorCode`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FsOpError {
    pub code: ErrorCode,
    pub message: String,
}

impl FsOpError {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    pub fn into_engine_err(self) -> (ErrorCode, String) {
        (self.code, self.message)
    }

    fn from_io(context: &str, err: io::Error) -> Self {
        let code = match err.kind() {
            ErrorKind::NotFound => ErrorCode::NotFound,
            ErrorKind::AlreadyExists => ErrorCode::ConflictExists,
            _ => ErrorCode::IoFailed,
        };
        Self::new(code, format!("{context}: {err}"))
    }
}

impl fmt::Display for FsOpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{}] {}", self.code, self.message)
    }
}

impl std::error::Error for FsOpError {}

/// Single entry returned by [`list_directory`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectoryEntryInfo {
    pub name: String,
    pub canonical_path: String,
    pub kind: String,
    pub size_bytes: Option<u64>,
    pub is_hidden: bool,
    pub is_reparse_point: bool,
    pub modified_utc: Option<String>,
}

/// Output payload returned by [`list_directory`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectoryListing {
    pub path: String,
    pub entries: Vec<DirectoryEntryInfo>,
    pub returned_count: usize,
    pub total_entries_seen: usize,
    pub truncated: bool,
}

/// Single matched file returned by [`find_files`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FoundFileInfo {
    pub name: String,
    pub canonical_path: String,
    pub size_bytes: u64,
    pub modified_utc: Option<String>,
}

/// Output payload returned by [`find_files`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FindFilesResult {
    pub root_path: String,
    pub matches: Vec<FoundFileInfo>,
    pub returned_count: usize,
    pub truncated: bool,
    pub skipped_reparse_entries: usize,
}

/// Output payload returned by [`get_file_metadata`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileMetadataInfo {
    pub path: String,
    pub exists: bool,
    pub is_file: bool,
    pub is_dir: bool,
    pub is_reparse_point: bool,
    pub is_hidden: bool,
    pub is_readonly: bool,
    pub size_bytes: u64,
    pub created_utc: Option<String>,
    pub modified_utc: Option<String>,
    pub accessed_utc: Option<String>,
}

/// Output payload returned by [`read_text_file`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadTextFileResult {
    pub path: String,
    pub offset: u64,
    pub bytes_read: usize,
    pub total_size_bytes: u64,
    pub eof: bool,
    pub truncated: bool,
    pub content: String,
}

/// Output payload returned by [`create_directory`], [`rename_item`], [`copy_item`],
/// [`move_item`], and [`organize_by_category`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FsMutationResult {
    pub operation: String,
    pub summary: String,
    pub diffs: Vec<FsMutationDiff>,
    #[serde(skip_serializing)]
    pub undo_record: Option<UndoRecord>,
}

/// Output payload returned by [`move_to_recycle_bin`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecycleBinResult {
    pub recycled_paths: Vec<String>,
    pub count: usize,
}

/// Output payload returned by [`execute_undo`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UndoExecutionResult {
    pub undo_id: String,
    pub new_state: UndoState,
    pub description: String,
    pub affected_paths: Vec<String>,
}

/// Lists entries in a validated directory without following reparse points.
pub fn list_directory(
    path: &str,
    max_entries: usize,
    include_hidden: bool,
    config: &PolicyConfig,
) -> Result<DirectoryListing, FsOpError> {
    if !(1..=MAX_DIR_ENTRIES).contains(&max_entries) {
        return Err(FsOpError::new(
            ErrorCode::PathValidationFailed,
            format!("list_directory max_entries must be 1..={MAX_DIR_ENTRIES}, got {max_entries}."),
        ));
    }

    let dir_info = validate_fs_path(path, config, PathValidationMode::ExistingDir)?;
    let read_dir = fs::read_dir(&dir_info.canonical_path)
        .map_err(|err| FsOpError::from_io("Failed to read directory", err))?;

    let mut entries = Vec::new();
    for entry_res in read_dir {
        let entry =
            entry_res.map_err(|err| FsOpError::from_io("Failed reading directory entry", err))?;
        let entry_path = entry.path();
        let meta = fs::symlink_metadata(&entry_path)
            .map_err(|err| FsOpError::from_io("Failed inspecting directory entry", err))?;
        let name = entry.file_name().to_string_lossy().into_owned();
        let is_hidden = is_hidden_entry(&name, &meta);
        if !include_hidden && is_hidden {
            continue;
        }

        let is_reparse = is_reparse_metadata(&meta);
        let kind = if is_reparse {
            "reparse_point"
        } else if meta.is_dir() {
            "dir"
        } else if meta.is_file() {
            "file"
        } else {
            "other"
        };

        entries.push(DirectoryEntryInfo {
            name,
            canonical_path: strip_unc_lossy(&entry_path),
            kind: kind.to_owned(),
            size_bytes: if meta.is_file() && !is_reparse {
                Some(meta.len())
            } else {
                None
            },
            is_hidden,
            is_reparse_point: is_reparse,
            modified_utc: meta.modified().ok().map(system_time_to_utc),
        });
    }

    entries.sort_by(|a, b| {
        let a_dir = a.kind == "dir";
        let b_dir = b.kind == "dir";
        b_dir
            .cmp(&a_dir)
            .then_with(|| {
                a.name
                    .to_ascii_lowercase()
                    .cmp(&b.name.to_ascii_lowercase())
            })
            .then_with(|| a.name.cmp(&b.name))
    });

    let total_entries_seen = entries.len();
    let truncated = total_entries_seen > max_entries;
    entries.truncate(max_entries);
    let returned_count = entries.len();

    Ok(DirectoryListing {
        path: dir_info.canonical_display,
        entries,
        returned_count,
        total_entries_seen,
        truncated,
    })
}

/// Searches under a validated directory for regular files matching optional name
/// substring/glob and extension filters, skipping reparse subtrees and sensitive paths.
pub fn find_files(
    root_path: &str,
    name_pattern: Option<&str>,
    extension: Option<&str>,
    max_results: usize,
    config: &PolicyConfig,
) -> Result<FindFilesResult, FsOpError> {
    if !(1..=MAX_FIND_FILES_RESULTS).contains(&max_results) {
        return Err(FsOpError::new(
            ErrorCode::PathValidationFailed,
            format!(
                "find_files max_results must be 1..={MAX_FIND_FILES_RESULTS}, got {max_results}."
            ),
        ));
    }

    let root_info = validate_fs_path(root_path, config, PathValidationMode::ExistingDir)?;
    let normalized_ext =
        extension.map(|ext| ext.trim().trim_start_matches('.').to_ascii_lowercase());

    let mut stack = vec![root_info.canonical_path.clone()];
    let mut matches = Vec::new();
    let mut skipped_reparse_entries = 0usize;
    let mut truncated = false;

    while let Some(current_dir) = stack.pop() {
        let read_dir = match fs::read_dir(&current_dir) {
            Ok(rd) => rd,
            Err(_) => continue,
        };

        let mut children: Vec<PathBuf> = read_dir
            .filter_map(Result::ok)
            .map(|entry| entry.path())
            .collect();
        children.sort_by(|a, b| {
            a.to_string_lossy()
                .to_ascii_lowercase()
                .cmp(&b.to_string_lossy().to_ascii_lowercase())
        });

        let mut subdirs_to_push = Vec::new();
        for child in children {
            let meta = match fs::symlink_metadata(&child) {
                Ok(m) => m,
                Err(_) => continue,
            };
            if is_reparse_metadata(&meta) {
                skipped_reparse_entries += 1;
                continue;
            }

            let child_str = strip_unc_lossy(&child);
            if meta.is_dir() {
                if validate_path(&child_str, config, PathValidationMode::ExistingDir).is_ok() {
                    subdirs_to_push.push(child);
                }
                continue;
            }

            if !meta.is_file() {
                continue;
            }

            let Some(file_name) = child.file_name().and_then(|n| n.to_str()) else {
                continue;
            };

            if let Some(pat) = name_pattern
                && !matches_name_pattern(file_name, pat)
            {
                continue;
            }

            if let Some(ref wanted_ext) = normalized_ext {
                let actual_ext = child
                    .extension()
                    .and_then(|e| e.to_str())
                    .map(|e| e.to_ascii_lowercase());
                if actual_ext.as_deref() != Some(wanted_ext.as_str()) {
                    continue;
                }
            }

            let Ok(validated_file) =
                validate_path(&child_str, config, PathValidationMode::ExistingFile)
            else {
                continue;
            };

            if matches.len() >= max_results {
                truncated = true;
                break;
            }

            matches.push(FoundFileInfo {
                name: file_name.to_owned(),
                canonical_path: validated_file.canonical_display,
                size_bytes: meta.len(),
                modified_utc: meta.modified().ok().map(system_time_to_utc),
            });
        }

        if truncated {
            break;
        }

        // Push in reverse so stack pop visits directories in sorted order.
        for dir in subdirs_to_push.into_iter().rev() {
            stack.push(dir);
        }
    }

    let returned_count = matches.len();
    Ok(FindFilesResult {
        root_path: root_info.canonical_display,
        matches,
        returned_count,
        truncated,
        skipped_reparse_entries,
    })
}

/// Reads metadata for an existing validated file or directory.
pub fn get_file_metadata(path: &str, config: &PolicyConfig) -> Result<FileMetadataInfo, FsOpError> {
    let info = validate_fs_path(path, config, PathValidationMode::ExistingAny)?;
    let meta = fs::symlink_metadata(&info.canonical_path)
        .map_err(|err| FsOpError::from_io("Failed reading file metadata", err))?;

    let name = info
        .canonical_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("");

    Ok(FileMetadataInfo {
        path: info.canonical_display,
        exists: info.exists,
        is_file: meta.is_file(),
        is_dir: meta.is_dir(),
        is_reparse_point: is_reparse_metadata(&meta),
        is_hidden: is_hidden_entry(name, &meta),
        is_readonly: meta.permissions().readonly(),
        size_bytes: if meta.is_file() { meta.len() } else { 0 },
        created_utc: meta.created().ok().map(system_time_to_utc),
        modified_utc: meta.modified().ok().map(system_time_to_utc),
        accessed_utc: meta.accessed().ok().map(system_time_to_utc),
    })
}

/// Reads a bounded UTF-8 text slice from a validated file, rejecting binary or
/// invalid UTF-8 files cleanly.
pub fn read_text_file(
    path: &str,
    max_bytes: usize,
    offset: u64,
    config: &PolicyConfig,
) -> Result<ReadTextFileResult, FsOpError> {
    if !(1..=MAX_READ_TEXT_BYTES).contains(&max_bytes) {
        return Err(FsOpError::new(
            ErrorCode::OutputLimitExceeded,
            format!(
                "read_text_file max_bytes must be between 1 and {MAX_READ_TEXT_BYTES}, got {max_bytes}."
            ),
        ));
    }

    let info = validate_fs_path(path, config, PathValidationMode::ExistingFile)?;
    let mut file = File::open(&info.canonical_path)
        .map_err(|err| FsOpError::from_io("Failed opening file", err))?;
    let meta = file
        .metadata()
        .map_err(|err| FsOpError::from_io("Failed reading open file metadata", err))?;
    if !meta.is_file() {
        return Err(FsOpError::new(
            ErrorCode::PathValidationFailed,
            format!("Target is not a regular file: {}", info.canonical_display),
        ));
    }

    let total_size_bytes = meta.len();
    if offset >= total_size_bytes {
        return Ok(ReadTextFileResult {
            path: info.canonical_display,
            offset,
            bytes_read: 0,
            total_size_bytes,
            eof: true,
            truncated: false,
            content: String::new(),
        });
    }

    file.seek(SeekFrom::Start(offset))
        .map_err(|err| FsOpError::from_io("Failed seeking file offset", err))?;

    let mut buffer = vec![0u8; max_bytes];
    let mut total_read = 0usize;
    while total_read < max_bytes {
        let n = file
            .read(&mut buffer[total_read..])
            .map_err(|err| FsOpError::from_io("Failed reading file contents", err))?;
        if n == 0 {
            break;
        }
        total_read += n;
    }
    buffer.truncate(total_read);

    if buffer.contains(&0) {
        return Err(FsOpError::new(
            ErrorCode::NotSupported,
            format!(
                "Refusing to read binary file (NUL byte detected): {}",
                info.canonical_display
            ),
        ));
    }

    let (content, valid_bytes) = match std::str::from_utf8(&buffer) {
        Ok(text) => (text.to_owned(), buffer.len()),
        Err(err) if err.error_len().is_none() && err.valid_up_to() > 0 => {
            // Bounded read ended mid-codepoint; trim back to the last complete UTF-8 scalar.
            let valid_len = err.valid_up_to();
            let text = std::str::from_utf8(&buffer[..valid_len]).map_err(|e| {
                FsOpError::new(ErrorCode::NotSupported, format!("Invalid UTF-8 text: {e}"))
            })?;
            (text.to_owned(), valid_len)
        }
        Err(_) => {
            return Err(FsOpError::new(
                ErrorCode::NotSupported,
                format!(
                    "File is not valid UTF-8 text (binary or unsupported encoding): {}",
                    info.canonical_display
                ),
            ));
        }
    };

    let end_pos = offset.saturating_add(valid_bytes as u64);
    let eof = end_pos >= total_size_bytes;

    Ok(ReadTextFileResult {
        path: info.canonical_display,
        offset,
        bytes_read: valid_bytes,
        total_size_bytes,
        eof,
        truncated: !eof,
        content,
    })
}

/// Creates a new directory without overwriting existing paths and emits a reversible [`UndoRecord`].
pub fn create_directory(path: &str, config: &PolicyConfig) -> Result<FsMutationResult, FsOpError> {
    let info = validate_fs_path(path, config, PathValidationMode::AnyOrNew)?;
    if info.exists {
        return Err(FsOpError::new(
            ErrorCode::ConflictExists,
            format!("Target already exists: {}", info.canonical_display),
        ));
    }

    let parent = info.canonical_path.parent().ok_or_else(|| {
        FsOpError::new(
            ErrorCode::PathValidationFailed,
            "Directory path has no parent directory.",
        )
    })?;
    if !parent.exists() {
        return Err(FsOpError::new(
            ErrorCode::NotFound,
            format!("Parent directory does not exist: {}", parent.display()),
        ));
    }

    fs::create_dir(&info.canonical_path)
        .map_err(|err| FsOpError::from_io("Failed creating directory", err))?;

    let diff = FsMutationDiff {
        op: "create_directory".to_owned(),
        src_canonical: info.canonical_display.clone(),
        dst_canonical: None,
        bytes: None,
        conflict_detected: false,
        reversible_via_undo: true,
    };

    let mut details = BTreeMap::new();
    details.insert("path".to_owned(), info.canonical_display.clone());

    let undo = UndoRecord {
        undo_id: Uuid::new_v4().to_string(),
        inverse_action: UndoInverseAction::DeleteEmptyDir {
            path: info.canonical_display.clone(),
        },
        created_at_utc: now_utc_string(),
        state: UndoState::Available,
        description: format!(
            "Remove newly created empty directory {}",
            info.canonical_display
        ),
        details,
    };

    Ok(FsMutationResult {
        operation: "create_directory".to_owned(),
        summary: format!("Created directory {}", info.canonical_display),
        diffs: vec![diff],
        undo_record: Some(undo),
    })
}

/// Renames an existing file or directory within its parent directory under [`ConflictPolicy::FailIfExists`].
pub fn rename_item(
    source_path: &str,
    new_name: &str,
    _conflict_policy: ConflictPolicy,
    config: &PolicyConfig,
) -> Result<FsMutationResult, FsOpError> {
    validate_safe_single_filename(new_name)
        .map_err(|msg| FsOpError::new(ErrorCode::PathValidationFailed, msg))?;

    let src_info = validate_fs_path(source_path, config, PathValidationMode::ExistingAny)?;
    if is_exact_allowed_root(&src_info.canonical_path, config) {
        return Err(FsOpError::new(
            ErrorCode::PolicyDenied,
            "Cannot rename a configured allowed root directory.",
        ));
    }

    let parent = src_info.canonical_path.parent().ok_or_else(|| {
        FsOpError::new(
            ErrorCode::PathValidationFailed,
            "Source path has no parent directory.",
        )
    })?;
    let dest_raw = parent.join(new_name);
    let dest_str = dest_raw.to_string_lossy().into_owned();
    let dst_info = validate_fs_path(&dest_str, config, PathValidationMode::AnyOrNew)?;

    if dst_info.exists {
        return Err(FsOpError::new(
            ErrorCode::ConflictExists,
            format!(
                "Destination already exists under ConflictPolicy::FailIfExists: {}",
                dst_info.canonical_display
            ),
        ));
    }

    let bytes = fs::symlink_metadata(&src_info.canonical_path)
        .ok()
        .filter(|m| m.is_file())
        .map(|m| m.len());

    fs::rename(&src_info.canonical_path, &dst_info.canonical_path)
        .map_err(|err| FsOpError::from_io("Failed renaming item", err))?;

    let diff = FsMutationDiff {
        op: "rename_item".to_owned(),
        src_canonical: src_info.canonical_display.clone(),
        dst_canonical: Some(dst_info.canonical_display.clone()),
        bytes,
        conflict_detected: false,
        reversible_via_undo: true,
    };

    let mut details = BTreeMap::new();
    details.insert(
        "current_path".to_owned(),
        dst_info.canonical_display.clone(),
    );
    details.insert(
        "original_path".to_owned(),
        src_info.canonical_display.clone(),
    );

    let undo = UndoRecord {
        undo_id: Uuid::new_v4().to_string(),
        inverse_action: UndoInverseAction::RenameBack {
            current_path: dst_info.canonical_display.clone(),
            original_path: src_info.canonical_display.clone(),
        },
        created_at_utc: now_utc_string(),
        state: UndoState::Available,
        description: format!(
            "Rename {} back to {}",
            dst_info.canonical_display, src_info.canonical_display
        ),
        details,
    };

    Ok(FsMutationResult {
        operation: "rename_item".to_owned(),
        summary: format!(
            "Renamed {} -> {}",
            src_info.canonical_display, dst_info.canonical_display
        ),
        diffs: vec![diff],
        undo_record: Some(undo),
    })
}

/// Copies a validated file or directory without overwriting existing destinations.
///
/// File copies produce an [`UndoInverseAction::RemoveExactHashCopy`] record bound
/// to the copied file's SHA-256 digest. Directory copies are not automatically undone.
pub fn copy_item(
    source_path: &str,
    dest_path: &str,
    _conflict_policy: ConflictPolicy,
    config: &PolicyConfig,
) -> Result<FsMutationResult, FsOpError> {
    let src_info = validate_fs_path(source_path, config, PathValidationMode::ExistingAny)?;
    let dst_info = validate_fs_path(dest_path, config, PathValidationMode::AnyOrNew)?;

    if dst_info.exists {
        return Err(FsOpError::new(
            ErrorCode::ConflictExists,
            format!(
                "Destination already exists under ConflictPolicy::FailIfExists: {}",
                dst_info.canonical_display
            ),
        ));
    }

    let dst_parent = dst_info.canonical_path.parent().ok_or_else(|| {
        FsOpError::new(
            ErrorCode::PathValidationFailed,
            "Destination path has no parent directory.",
        )
    })?;
    if !dst_parent.exists() {
        return Err(FsOpError::new(
            ErrorCode::NotFound,
            format!(
                "Destination parent directory does not exist: {}",
                dst_parent.display()
            ),
        ));
    }

    if src_info.is_file {
        let (bytes_copied, sha256_hex) =
            copy_file_fail_if_exists(&src_info.canonical_path, &dst_info.canonical_path)?;

        let diff = FsMutationDiff {
            op: "copy_item".to_owned(),
            src_canonical: src_info.canonical_display.clone(),
            dst_canonical: Some(dst_info.canonical_display.clone()),
            bytes: Some(bytes_copied),
            conflict_detected: false,
            reversible_via_undo: true,
        };

        let mut details = BTreeMap::new();
        details.insert("copied_path".to_owned(), dst_info.canonical_display.clone());
        details.insert("expected_sha256".to_owned(), sha256_hex.clone());

        let undo = UndoRecord {
            undo_id: Uuid::new_v4().to_string(),
            inverse_action: UndoInverseAction::RemoveExactHashCopy {
                copied_path: dst_info.canonical_display.clone(),
                expected_sha256: sha256_hex,
            },
            created_at_utc: now_utc_string(),
            state: UndoState::Available,
            description: format!(
                "Remove copied file {} (only if SHA-256 matches)",
                dst_info.canonical_display
            ),
            details,
        };

        return Ok(FsMutationResult {
            operation: "copy_item".to_owned(),
            summary: format!(
                "Copied {} -> {} ({bytes_copied} bytes)",
                src_info.canonical_display, dst_info.canonical_display
            ),
            diffs: vec![diff],
            undo_record: Some(undo),
        });
    }

    if path_is_within_case_insensitive(&dst_info.canonical_path, &src_info.canonical_path) {
        return Err(FsOpError::new(
            ErrorCode::PathValidationFailed,
            "Cannot copy a directory into itself or one of its descendants.",
        ));
    }

    let total_bytes =
        copy_dir_recursive_safe(&src_info.canonical_path, &dst_info.canonical_path, config)?;

    let diff = FsMutationDiff {
        op: "copy_item".to_owned(),
        src_canonical: src_info.canonical_display.clone(),
        dst_canonical: Some(dst_info.canonical_display.clone()),
        bytes: Some(total_bytes),
        conflict_detected: false,
        reversible_via_undo: false,
    };

    Ok(FsMutationResult {
        operation: "copy_item".to_owned(),
        summary: format!(
            "Copied directory {} -> {} ({total_bytes} bytes)",
            src_info.canonical_display, dst_info.canonical_display
        ),
        diffs: vec![diff],
        undo_record: None,
    })
}

/// Moves a validated file or directory without overwriting existing destinations.
pub fn move_item(
    source_path: &str,
    dest_path: &str,
    _conflict_policy: ConflictPolicy,
    config: &PolicyConfig,
) -> Result<FsMutationResult, FsOpError> {
    let src_info = validate_fs_path(source_path, config, PathValidationMode::ExistingAny)?;
    if is_exact_allowed_root(&src_info.canonical_path, config) {
        return Err(FsOpError::new(
            ErrorCode::PolicyDenied,
            "Cannot move a configured allowed root directory.",
        ));
    }

    let dst_info = validate_fs_path(dest_path, config, PathValidationMode::AnyOrNew)?;
    if src_info.is_dir
        && path_is_within_case_insensitive(&dst_info.canonical_path, &src_info.canonical_path)
    {
        return Err(FsOpError::new(
            ErrorCode::PathValidationFailed,
            "Cannot move a directory into itself or one of its descendants.",
        ));
    }

    if dst_info.exists {
        return Err(FsOpError::new(
            ErrorCode::ConflictExists,
            format!(
                "Destination already exists under ConflictPolicy::FailIfExists: {}",
                dst_info.canonical_display
            ),
        ));
    }

    let dst_parent = dst_info.canonical_path.parent().ok_or_else(|| {
        FsOpError::new(
            ErrorCode::PathValidationFailed,
            "Destination path has no parent directory.",
        )
    })?;
    if !dst_parent.exists() {
        return Err(FsOpError::new(
            ErrorCode::NotFound,
            format!(
                "Destination parent directory does not exist: {}",
                dst_parent.display()
            ),
        ));
    }

    let bytes = fs::symlink_metadata(&src_info.canonical_path)
        .ok()
        .filter(|m| m.is_file())
        .map(|m| m.len());

    move_path_fail_if_exists(
        &src_info.canonical_path,
        &dst_info.canonical_path,
        src_info.is_file,
    )?;

    let diff = FsMutationDiff {
        op: "move_item".to_owned(),
        src_canonical: src_info.canonical_display.clone(),
        dst_canonical: Some(dst_info.canonical_display.clone()),
        bytes,
        conflict_detected: false,
        reversible_via_undo: true,
    };

    let mut details = BTreeMap::new();
    details.insert(
        "current_path".to_owned(),
        dst_info.canonical_display.clone(),
    );
    details.insert(
        "original_path".to_owned(),
        src_info.canonical_display.clone(),
    );

    let undo = UndoRecord {
        undo_id: Uuid::new_v4().to_string(),
        inverse_action: UndoInverseAction::MoveBack {
            current_path: dst_info.canonical_display.clone(),
            original_path: src_info.canonical_display.clone(),
        },
        created_at_utc: now_utc_string(),
        state: UndoState::Available,
        description: format!(
            "Move {} back to {}",
            dst_info.canonical_display, src_info.canonical_display
        ),
        details,
    };

    Ok(FsMutationResult {
        operation: "move_item".to_owned(),
        summary: format!(
            "Moved {} -> {}",
            src_info.canonical_display, dst_info.canonical_display
        ),
        diffs: vec![diff],
        undo_record: Some(undo),
    })
}

/// Computes the deterministic top-level file organization plan for `root_dir`.
pub fn build_organize_plan(
    root_dir: &Path,
    config: &PolicyConfig,
) -> Result<Vec<FsMutationDiff>, FsOpError> {
    let entries = fs::read_dir(root_dir).map_err(|err| {
        FsOpError::from_io("Failed reading directory for organize_by_category", err)
    })?;

    let mut file_names = Vec::new();
    for entry_res in entries {
        let entry =
            entry_res.map_err(|err| FsOpError::from_io("Failed reading directory entry", err))?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)
            .map_err(|err| FsOpError::from_io("Failed inspecting directory entry", err))?;
        if is_reparse_metadata(&meta) || !meta.is_file() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with('.') {
            continue;
        }
        file_names.push(name);
    }

    file_names.sort_by(|a, b| {
        a.to_ascii_lowercase()
            .cmp(&b.to_ascii_lowercase())
            .then_with(|| a.cmp(b))
    });

    let mut diffs = Vec::with_capacity(file_names.len());
    for name in file_names {
        let src_str = root_dir.join(&name).to_string_lossy().into_owned();
        let src_info = validate_fs_path(&src_str, config, PathValidationMode::ExistingFile)?;
        let category = category_for_filename(&name);
        let dst_str = root_dir
            .join(category)
            .join(&name)
            .to_string_lossy()
            .into_owned();
        let dst_info = validate_fs_path(&dst_str, config, PathValidationMode::AnyOrNew)?;
        let bytes = fs::symlink_metadata(&src_info.canonical_path)
            .ok()
            .map(|m| m.len());

        diffs.push(FsMutationDiff {
            op: "organize_move".to_owned(),
            src_canonical: src_info.canonical_display,
            dst_canonical: Some(dst_info.canonical_display),
            bytes,
            conflict_detected: dst_info.exists,
            reversible_via_undo: true,
        });
    }

    Ok(diffs)
}

/// Organizes top-level non-dot files inside `root_path` into deterministic category folders.
///
/// When `expected_plan` is provided (from the approved [`OperationPreview::planned_diffs`]),
/// execution re-computes the plan and fails closed if any file or conflict changed between
/// preview and execution.
pub fn organize_by_category(
    root_path: &str,
    _conflict_policy: ConflictPolicy,
    expected_plan: Option<&[FsMutationDiff]>,
    config: &PolicyConfig,
) -> Result<FsMutationResult, FsOpError> {
    let root_info = validate_fs_path(root_path, config, PathValidationMode::ExistingDir)?;
    let current_plan = build_organize_plan(&root_info.canonical_path, config)?;

    if let Some(preview_plan) = expected_plan
        && !plans_match(preview_plan, &current_plan)
    {
        return Err(FsOpError::new(
            ErrorCode::ConflictExists,
            "Directory contents changed since organize_by_category preview; re-preview required.",
        ));
    }

    if let Some(conflict) = current_plan.iter().find(|d| d.conflict_detected) {
        return Err(FsOpError::new(
            ErrorCode::ConflictExists,
            format!(
                "Destination already exists under ConflictPolicy::FailIfExists: {}",
                conflict.dst_canonical.as_deref().unwrap_or("<unknown>")
            ),
        ));
    }

    let mut created_dirs: Vec<PathBuf> = Vec::new();
    let mut completed_moves: Vec<BatchUndoMove> = Vec::new();

    for diff in &current_plan {
        let Some(dst_str) = diff.dst_canonical.as_deref() else {
            return Err(FsOpError::new(
                ErrorCode::InternalError,
                "Planned organize_move diff missing destination path.",
            ));
        };
        let src_path = Path::new(&diff.src_canonical);
        let dst_path = Path::new(dst_str);

        if let Some(cat_dir) = dst_path.parent() {
            if !cat_dir.exists() {
                if let Err(err) = fs::create_dir(cat_dir) {
                    rollback_batch_moves(&completed_moves, &created_dirs);
                    return Err(FsOpError::from_io(
                        "Failed creating category directory",
                        err,
                    ));
                }
                created_dirs.push(cat_dir.to_path_buf());
            } else {
                let meta = match fs::symlink_metadata(cat_dir) {
                    Ok(m) => m,
                    Err(err) => {
                        rollback_batch_moves(&completed_moves, &created_dirs);
                        return Err(FsOpError::from_io(
                            "Failed inspecting category directory",
                            err,
                        ));
                    }
                };
                if is_reparse_metadata(&meta) || !meta.is_dir() {
                    rollback_batch_moves(&completed_moves, &created_dirs);
                    return Err(FsOpError::new(
                        ErrorCode::PathValidationFailed,
                        format!(
                            "Category destination is not a safe directory: {}",
                            cat_dir.display()
                        ),
                    ));
                }
            }
        }

        if dst_path.exists() {
            rollback_batch_moves(&completed_moves, &created_dirs);
            return Err(FsOpError::new(
                ErrorCode::ConflictExists,
                format!("Destination appeared concurrently: {dst_str}"),
            ));
        }

        if let Err(err) = fs::rename(src_path, dst_path) {
            rollback_batch_moves(&completed_moves, &created_dirs);
            return Err(FsOpError::from_io("Failed moving file into category", err));
        }

        completed_moves.push(BatchUndoMove {
            current_path: dst_str.to_owned(),
            original_path: diff.src_canonical.clone(),
        });
    }

    let moved_count = completed_moves.len();
    let undo_record = if completed_moves.is_empty() {
        None
    } else {
        let mut details = BTreeMap::new();
        details.insert("moved_count".to_owned(), moved_count.to_string());
        details.insert("root_path".to_owned(), root_info.canonical_display.clone());
        Some(UndoRecord {
            undo_id: Uuid::new_v4().to_string(),
            inverse_action: UndoInverseAction::BatchMoveBack {
                moves: completed_moves,
            },
            created_at_utc: now_utc_string(),
            state: UndoState::Available,
            description: format!(
                "Restore {moved_count} organized file(s) in {}",
                root_info.canonical_display
            ),
            details,
        })
    };

    Ok(FsMutationResult {
        operation: "organize_by_category".to_owned(),
        summary: format!(
            "Organized {moved_count} file(s) in {}",
            root_info.canonical_display
        ),
        diffs: current_plan,
        undo_record,
    })
}

/// Sends validated files or directories to the Windows Recycle Bin using `trash`
/// (never performs permanent deletion).
pub fn move_to_recycle_bin(
    paths: &[String],
    config: &PolicyConfig,
) -> Result<RecycleBinResult, FsOpError> {
    if paths.is_empty() || paths.len() > MAX_RECYCLE_BIN_PATHS {
        return Err(FsOpError::new(
            ErrorCode::PathValidationFailed,
            format!(
                "move_to_recycle_bin requires 1..={MAX_RECYCLE_BIN_PATHS} paths, got {}.",
                paths.len()
            ),
        ));
    }

    let mut canonical_paths = Vec::with_capacity(paths.len());
    let mut canonical_displays = Vec::with_capacity(paths.len());

    for raw in paths {
        let info = validate_fs_path(raw, config, PathValidationMode::ExistingAny)?;
        if is_exact_allowed_root(&info.canonical_path, config) {
            return Err(FsOpError::new(
                ErrorCode::PolicyDenied,
                format!(
                    "Cannot send configured allowed root directory to Recycle Bin: {}",
                    info.canonical_display
                ),
            ));
        }
        canonical_paths.push(info.canonical_path);
        canonical_displays.push(info.canonical_display);
    }

    trash::delete_all(&canonical_paths).map_err(|err| {
        FsOpError::new(
            ErrorCode::IoFailed,
            format!("Failed moving item(s) to Windows Recycle Bin: {err}"),
        )
    })?;

    let count = canonical_displays.len();
    Ok(RecycleBinResult {
        recycled_paths: canonical_displays,
        count,
    })
}

/// Executes a recorded [`UndoRecord`] after verifying state, paths, conflicts,
/// emptiness, and SHA-256 content hashes.
pub fn execute_undo(
    record: &UndoRecord,
    config: &PolicyConfig,
) -> Result<UndoExecutionResult, FsOpError> {
    if record.state != UndoState::Available {
        return Err(FsOpError::new(
            ErrorCode::UndoFailed,
            format!(
                "Undo record {} is not available (current state: {}).",
                record.undo_id, record.state
            ),
        ));
    }

    let affected_paths = match &record.inverse_action {
        UndoInverseAction::DeleteEmptyDir { path } => {
            let info = validate_undo_path(path, config, PathValidationMode::ExistingDir)?;
            if is_exact_allowed_root(&info.canonical_path, config) {
                return Err(FsOpError::new(
                    ErrorCode::UndoFailed,
                    "Refusing to remove a configured allowed root directory.",
                ));
            }
            let mut entries = fs::read_dir(&info.canonical_path)
                .map_err(|err| FsOpError::from_io("Failed reading directory for undo", err))?;
            if entries.next().is_some() {
                return Err(FsOpError::new(
                    ErrorCode::UndoFailed,
                    format!(
                        "Cannot undo directory creation because {} is no longer empty.",
                        info.canonical_display
                    ),
                ));
            }
            fs::remove_dir(&info.canonical_path)
                .map_err(|err| FsOpError::from_io("Failed removing empty directory", err))?;
            vec![info.canonical_display]
        }
        UndoInverseAction::RenameBack {
            current_path,
            original_path,
        }
        | UndoInverseAction::MoveBack {
            current_path,
            original_path,
        } => {
            let cur_info =
                validate_undo_path(current_path, config, PathValidationMode::ExistingAny)?;
            let orig_info =
                validate_undo_path(original_path, config, PathValidationMode::AnyOrNew)?;
            if orig_info.exists {
                return Err(FsOpError::new(
                    ErrorCode::ConflictExists,
                    format!(
                        "Cannot undo move/rename because original path already exists: {}",
                        orig_info.canonical_display
                    ),
                ));
            }
            let orig_parent = orig_info.canonical_path.parent().ok_or_else(|| {
                FsOpError::new(
                    ErrorCode::UndoFailed,
                    "Original path has no parent directory.",
                )
            })?;
            if !orig_parent.exists() {
                return Err(FsOpError::new(
                    ErrorCode::UndoFailed,
                    format!(
                        "Original parent directory no longer exists: {}",
                        orig_parent.display()
                    ),
                ));
            }
            move_path_fail_if_exists(
                &cur_info.canonical_path,
                &orig_info.canonical_path,
                cur_info.is_file,
            )?;
            vec![cur_info.canonical_display, orig_info.canonical_display]
        }
        UndoInverseAction::RemoveExactHashCopy {
            copied_path,
            expected_sha256,
        } => {
            let info = validate_undo_path(copied_path, config, PathValidationMode::ExistingFile)?;
            let actual_sha256 = compute_file_sha256(&info.canonical_path)?;
            if !actual_sha256.eq_ignore_ascii_case(expected_sha256) {
                return Err(FsOpError::new(
                    ErrorCode::UndoFailed,
                    format!(
                        "Refusing to remove copied file {} because SHA-256 changed (expected {expected_sha256}, got {actual_sha256}).",
                        info.canonical_display
                    ),
                ));
            }
            fs::remove_file(&info.canonical_path)
                .map_err(|err| FsOpError::from_io("Failed removing exact hash copy", err))?;
            vec![info.canonical_display]
        }
        UndoInverseAction::BatchMoveBack { moves } => {
            if moves.is_empty() {
                return Err(FsOpError::new(
                    ErrorCode::UndoFailed,
                    "BatchMoveBack contains no moves to revert.",
                ));
            }

            let mut validated_pairs = Vec::with_capacity(moves.len());
            for item in moves {
                let cur_info = validate_undo_path(
                    &item.current_path,
                    config,
                    PathValidationMode::ExistingFile,
                )?;
                let orig_info =
                    validate_undo_path(&item.original_path, config, PathValidationMode::AnyOrNew)?;
                if orig_info.exists {
                    return Err(FsOpError::new(
                        ErrorCode::ConflictExists,
                        format!(
                            "Cannot undo batch move because original path already exists: {}",
                            orig_info.canonical_display
                        ),
                    ));
                }
                validated_pairs.push((cur_info, orig_info));
            }

            let mut moved_paths = Vec::with_capacity(validated_pairs.len() * 2);
            let mut completed_rollbacks: Vec<BatchUndoMove> = Vec::new();
            for (cur_info, orig_info) in validated_pairs {
                if let Err(err) = fs::rename(&cur_info.canonical_path, &orig_info.canonical_path) {
                    rollback_batch_moves(&completed_rollbacks, &[]);
                    return Err(FsOpError::from_io("Failed reverting organized file", err));
                }
                completed_rollbacks.push(BatchUndoMove {
                    current_path: orig_info.canonical_display.clone(),
                    original_path: cur_info.canonical_display.clone(),
                });
                moved_paths.push(cur_info.canonical_display);
                moved_paths.push(orig_info.canonical_display);
            }
            moved_paths
        }
    };

    Ok(UndoExecutionResult {
        undo_id: record.undo_id.clone(),
        new_state: UndoState::Applied,
        description: record.description.clone(),
        affected_paths,
    })
}

/// Computes lowercase hex SHA-256 digest of a regular file using streaming I/O.
pub fn compute_file_sha256(path: &Path) -> Result<String, FsOpError> {
    let file = File::open(path)
        .map_err(|err| FsOpError::from_io("Failed opening file for SHA-256", err))?;
    let mut reader = BufReader::with_capacity(IO_BUFFER_SIZE, file);
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; IO_BUFFER_SIZE];
    loop {
        let n = reader
            .read(&mut buf)
            .map_err(|err| FsOpError::from_io("Failed reading file for SHA-256", err))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    Ok(hex_encode(&digest))
}

fn validate_fs_path(
    raw: &str,
    config: &PolicyConfig,
    mode: PathValidationMode,
) -> Result<ValidatedPathInfo, FsOpError> {
    validate_path(raw, config, mode).map_err(|msg| {
        let code = if msg.starts_with("Path does not exist:") {
            ErrorCode::NotFound
        } else if msg.starts_with("Target already exists:") {
            ErrorCode::ConflictExists
        } else {
            ErrorCode::PathValidationFailed
        };
        FsOpError::new(code, msg)
    })
}

fn validate_undo_path(
    raw: &str,
    config: &PolicyConfig,
    mode: PathValidationMode,
) -> Result<ValidatedPathInfo, FsOpError> {
    validate_path(raw, config, mode).map_err(|msg| FsOpError::new(ErrorCode::UndoFailed, msg))
}

fn copy_file_fail_if_exists(src: &Path, dst: &Path) -> Result<(u64, String), FsOpError> {
    let src_file =
        File::open(src).map_err(|err| FsOpError::from_io("Failed opening source file", err))?;
    let mut reader = BufReader::with_capacity(IO_BUFFER_SIZE, src_file);

    let dst_file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(dst)
        .map_err(|err| FsOpError::from_io("Failed creating destination file", err))?;
    let mut writer = BufWriter::with_capacity(IO_BUFFER_SIZE, dst_file);

    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; IO_BUFFER_SIZE];
    let mut total_bytes = 0u64;

    loop {
        let n = match reader.read(&mut buf) {
            Ok(n) => n,
            Err(err) => {
                drop(writer);
                let _ = fs::remove_file(dst);
                return Err(FsOpError::from_io("Failed reading source file", err));
            }
        };
        if n == 0 {
            break;
        }
        if let Err(err) = writer.write_all(&buf[..n]) {
            drop(writer);
            let _ = fs::remove_file(dst);
            return Err(FsOpError::from_io("Failed writing destination file", err));
        }
        hasher.update(&buf[..n]);
        total_bytes = total_bytes.saturating_add(n as u64);
    }

    if let Err(err) = writer.flush() {
        drop(writer);
        let _ = fs::remove_file(dst);
        return Err(FsOpError::from_io("Failed flushing destination file", err));
    }

    let expected_sha = hex_encode(&hasher.finalize());
    drop(writer);

    let verified_sha = compute_file_sha256(dst)?;
    if verified_sha != expected_sha {
        let _ = fs::remove_file(dst);
        return Err(FsOpError::new(
            ErrorCode::IoFailed,
            "Destination SHA-256 verification failed after copy.",
        ));
    }

    Ok((total_bytes, expected_sha))
}

fn copy_dir_recursive_safe(
    src_root: &Path,
    dst_root: &Path,
    config: &PolicyConfig,
) -> Result<u64, FsOpError> {
    fs::create_dir(dst_root)
        .map_err(|err| FsOpError::from_io("Failed creating destination directory", err))?;

    let mut total_bytes = 0u64;
    let mut stack = vec![(src_root.to_path_buf(), dst_root.to_path_buf())];

    while let Some((src_dir, dst_dir)) = stack.pop() {
        let entries = fs::read_dir(&src_dir)
            .map_err(|err| FsOpError::from_io("Failed reading source directory", err))?;
        for entry_res in entries {
            let entry = entry_res
                .map_err(|err| FsOpError::from_io("Failed reading directory entry", err))?;
            let src_child = entry.path();
            let meta = fs::symlink_metadata(&src_child)
                .map_err(|err| FsOpError::from_io("Failed inspecting source child", err))?;
            if is_reparse_metadata(&meta) {
                continue;
            }
            let src_child_str = strip_unc_lossy(&src_child);
            if validate_path(&src_child_str, config, PathValidationMode::ExistingAny).is_err() {
                continue;
            }
            let dst_child = dst_dir.join(entry.file_name());
            if meta.is_dir() {
                fs::create_dir(&dst_child)
                    .map_err(|err| FsOpError::from_io("Failed creating destination subdir", err))?;
                stack.push((src_child, dst_child));
            } else if meta.is_file() {
                let (bytes, _) = copy_file_fail_if_exists(&src_child, &dst_child)?;
                total_bytes = total_bytes.saturating_add(bytes);
            }
        }
    }

    Ok(total_bytes)
}

fn move_path_fail_if_exists(src: &Path, dst: &Path, is_file: bool) -> Result<(), FsOpError> {
    if dst.exists() {
        return Err(FsOpError::new(
            ErrorCode::ConflictExists,
            format!("Destination already exists: {}", dst.display()),
        ));
    }
    match fs::rename(src, dst) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == ErrorKind::CrossesDevices && is_file => {
            let _ = copy_file_fail_if_exists(src, dst)?;
            fs::remove_file(src).map_err(|rm_err| {
                FsOpError::from_io("Copied across volumes but failed removing source", rm_err)
            })
        }
        Err(err) => Err(FsOpError::from_io("Failed moving item", err)),
    }
}

fn rollback_batch_moves(completed_moves: &[BatchUndoMove], created_dirs: &[PathBuf]) {
    for mv in completed_moves.iter().rev() {
        let cur = Path::new(&mv.current_path);
        let orig = Path::new(&mv.original_path);
        if cur.exists() && !orig.exists() {
            let _ = fs::rename(cur, orig);
        }
    }
    for dir in created_dirs.iter().rev() {
        if let Ok(mut entries) = fs::read_dir(dir)
            && entries.next().is_none()
        {
            let _ = fs::remove_dir(dir);
        }
    }
}

fn plans_match(expected: &[FsMutationDiff], actual: &[FsMutationDiff]) -> bool {
    if expected.len() != actual.len() {
        return false;
    }
    expected.iter().zip(actual.iter()).all(|(a, b)| {
        a.op == b.op
            && a.src_canonical == b.src_canonical
            && a.dst_canonical == b.dst_canonical
            && a.bytes == b.bytes
    })
}

fn matches_name_pattern(filename: &str, pattern: &str) -> bool {
    let fname_lower = filename.to_ascii_lowercase();
    let pat_lower = pattern.to_ascii_lowercase();
    if pat_lower.contains('*') || pat_lower.contains('?') {
        wildcard_match_chars(
            &pat_lower.chars().collect::<Vec<_>>(),
            &fname_lower.chars().collect::<Vec<_>>(),
        )
    } else {
        fname_lower.contains(&pat_lower)
    }
}

fn wildcard_match_chars(pattern: &[char], text: &[char]) -> bool {
    let (mut p_idx, mut t_idx) = (0usize, 0usize);
    let mut star_idx: Option<usize> = None;
    let mut match_idx = 0usize;

    while t_idx < text.len() {
        if p_idx < pattern.len() && (pattern[p_idx] == '?' || pattern[p_idx] == text[t_idx]) {
            p_idx += 1;
            t_idx += 1;
        } else if p_idx < pattern.len() && pattern[p_idx] == '*' {
            star_idx = Some(p_idx);
            match_idx = t_idx;
            p_idx += 1;
        } else if let Some(star_p) = star_idx {
            p_idx = star_p + 1;
            match_idx += 1;
            t_idx = match_idx;
        } else {
            return false;
        }
    }

    while p_idx < pattern.len() && pattern[p_idx] == '*' {
        p_idx += 1;
    }
    p_idx == pattern.len()
}

fn is_reparse_metadata(meta: &fs::Metadata) -> bool {
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        is_reparse_point_attributes(meta.file_attributes())
    }
    #[cfg(not(windows))]
    {
        false
    }
}

fn is_hidden_entry(name: &str, meta: &fs::Metadata) -> bool {
    if name.starts_with('.') {
        return true;
    }
    #[cfg(windows)]
    {
        (meta.file_attributes() & FILE_ATTRIBUTE_HIDDEN) != 0
    }
    #[cfg(not(windows))]
    {
        let _ = meta;
        false
    }
}

fn is_exact_allowed_root(canonical_path: &Path, config: &PolicyConfig) -> bool {
    let p_parts = normalized_components_lower(canonical_path);
    config
        .allowed_roots
        .iter()
        .any(|root| normalized_components_lower(root) == p_parts)
}

fn path_is_within_case_insensitive(path: &Path, root: &Path) -> bool {
    let p_parts = normalized_components_lower(path);
    let r_parts = normalized_components_lower(root);
    !r_parts.is_empty() && p_parts.len() >= r_parts.len() && p_parts[..r_parts.len()] == r_parts[..]
}

fn normalized_components_lower(path: &Path) -> Vec<String> {
    strip_unc_lossy(path)
        .split(['\\', '/'])
        .filter(|s| !s.is_empty())
        .map(|s| s.to_ascii_lowercase())
        .collect()
}

fn strip_unc_lossy(path: &Path) -> String {
    let s = path.to_string_lossy();
    if let Some(stripped) = s.strip_prefix(r"\\?\") {
        stripped.to_owned()
    } else {
        s.into_owned()
    }
}

fn system_time_to_utc(st: SystemTime) -> String {
    let dt: DateTime<Utc> = st.into();
    dt.to_rfc3339_opts(SecondsFormat::Secs, true)
}

fn now_utc_string() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true)
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}
