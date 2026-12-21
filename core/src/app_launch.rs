//! Closed-allowlist Windows desktop application launcher.
//!
//! Launches only explicitly allowlisted Windows built-in applications
//! ([`AllowlistedAppId`]) directly via [`std::process::Command`] without
//! invoking `cmd.exe /c`, `powershell.exe -Command`, or arbitrary user paths.

use std::fmt;
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde::{Deserialize, Serialize};

use crate::contracts::{AllowlistedAppId, ErrorCode};
use crate::policy::{PathValidationMode, PolicyConfig, validate_path};

const NOTEPAD_TEXT_PROBE_BYTES: usize = 8_192;

/// Structured error returned when application validation or launch fails.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppLaunchError {
    pub code: ErrorCode,
    pub message: String,
}

impl AppLaunchError {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    pub fn into_engine_err(self) -> (ErrorCode, String) {
        (self.code, self.message)
    }
}

impl fmt::Display for AppLaunchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{}] {}", self.code, self.message)
    }
}

impl std::error::Error for AppLaunchError {}

/// Resolved, validated executable path and argument vector prior to process spawn.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedAppCommand {
    pub app: AllowlistedAppId,
    pub executable_path: PathBuf,
    pub arguments: Vec<String>,
    pub target_canonical: Option<String>,
}

/// Result returned by [`launch_application`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppLaunchResult {
    pub app: AllowlistedAppId,
    pub executable_path: String,
    pub arguments: Vec<String>,
    pub target_canonical: Option<String>,
    pub pid: u32,
    pub launched: bool,
}

/// Validates `app` and optional `target_path` against `config` and resolves the
/// exact Windows executable and argument list without spawning a process.
pub fn resolve_launch_command(
    app: AllowlistedAppId,
    target_path: Option<&str>,
    config: &PolicyConfig,
) -> Result<ResolvedAppCommand, AppLaunchError> {
    let system_root = discover_system_root();

    match (app, target_path) {
        (AllowlistedAppId::Calculator, Some(_)) => Err(AppLaunchError::new(
            ErrorCode::PathValidationFailed,
            "Calculator does not accept a target_path argument.",
        )),
        (AllowlistedAppId::Calculator, None) => {
            let exe = verify_system_executable(system_root.join("System32").join("calc.exe"))?;
            Ok(ResolvedAppCommand {
                app,
                executable_path: exe,
                arguments: Vec::new(),
                target_canonical: None,
            })
        }
        (AllowlistedAppId::Explorer, None) => Err(AppLaunchError::new(
            ErrorCode::PathValidationFailed,
            "Explorer requires an explicit validated target_path directory.",
        )),
        (AllowlistedAppId::Explorer, Some(raw_dir)) => {
            let info = validate_path(raw_dir, config, PathValidationMode::ExistingDir)
                .map_err(|msg| AppLaunchError::new(ErrorCode::PathValidationFailed, msg))?;
            let exe = verify_system_executable(system_root.join("explorer.exe"))?;
            Ok(ResolvedAppCommand {
                app,
                executable_path: exe,
                arguments: vec![info.canonical_display.clone()],
                target_canonical: Some(info.canonical_display),
            })
        }
        (AllowlistedAppId::Notepad, None) => {
            let exe = verify_system_executable(system_root.join("System32").join("notepad.exe"))?;
            Ok(ResolvedAppCommand {
                app,
                executable_path: exe,
                arguments: Vec::new(),
                target_canonical: None,
            })
        }
        (AllowlistedAppId::Notepad, Some(raw_file)) => {
            let info = validate_path(raw_file, config, PathValidationMode::ExistingFile)
                .map_err(|msg| AppLaunchError::new(ErrorCode::PathValidationFailed, msg))?;
            validate_safe_notepad_file(&info.canonical_path, &info.canonical_display)?;
            let exe = verify_system_executable(system_root.join("System32").join("notepad.exe"))?;
            Ok(ResolvedAppCommand {
                app,
                executable_path: exe,
                arguments: vec![info.canonical_display.clone()],
                target_canonical: Some(info.canonical_display),
            })
        }
    }
}

/// Validates and launches an allowlisted Windows desktop application directly via
/// [`std::process::Command`] (never via a shell interpreter).
pub fn launch_application(
    app: AllowlistedAppId,
    target_path: Option<&str>,
    config: &PolicyConfig,
) -> Result<AppLaunchResult, AppLaunchError> {
    let resolved = resolve_launch_command(app, target_path, config)?;

    let child = Command::new(&resolved.executable_path)
        .args(&resolved.arguments)
        .spawn()
        .map_err(|err| {
            AppLaunchError::new(
                ErrorCode::AppLaunchFailed,
                format!(
                    "Failed launching {} ({}): {err}",
                    resolved.app,
                    resolved.executable_path.display()
                ),
            )
        })?;

    Ok(AppLaunchResult {
        app: resolved.app,
        executable_path: strip_unc_lossy(&resolved.executable_path),
        arguments: resolved.arguments,
        target_canonical: resolved.target_canonical,
        pid: child.id(),
        launched: true,
    })
}

fn discover_system_root() -> PathBuf {
    std::env::var_os("SystemRoot")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"))
}

fn verify_system_executable(candidate: PathBuf) -> Result<PathBuf, AppLaunchError> {
    let meta = std::fs::symlink_metadata(&candidate).map_err(|err| {
        AppLaunchError::new(
            ErrorCode::AppLaunchFailed,
            format!(
                "Allowlisted executable not found at {}: {err}",
                candidate.display()
            ),
        )
    })?;
    if !meta.is_file() {
        return Err(AppLaunchError::new(
            ErrorCode::AppLaunchFailed,
            format!(
                "Allowlisted executable path is not a regular file: {}",
                candidate.display()
            ),
        ));
    }
    Ok(candidate)
}

fn validate_safe_notepad_file(path: &Path, display: &str) -> Result<(), AppLaunchError> {
    if let Some(ext) = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_ascii_lowercase())
        && matches!(
            ext.as_str(),
            "exe" | "dll" | "sys" | "msi" | "bat" | "cmd" | "ps1" | "vbs" | "scr" | "com"
        )
    {
        return Err(AppLaunchError::new(
            ErrorCode::PathValidationFailed,
            format!("Refusing to open binary/executable file type `.{ext}` in Notepad: {display}"),
        ));
    }

    let mut file = File::open(path).map_err(|err| {
        AppLaunchError::new(
            ErrorCode::IoFailed,
            format!("Failed inspecting target file {display}: {err}"),
        )
    })?;
    let mut probe = vec![0u8; NOTEPAD_TEXT_PROBE_BYTES];
    let n = file.read(&mut probe).map_err(|err| {
        AppLaunchError::new(
            ErrorCode::IoFailed,
            format!("Failed reading target file {display}: {err}"),
        )
    })?;
    probe.truncate(n);

    if probe.contains(&0) {
        return Err(AppLaunchError::new(
            ErrorCode::PathValidationFailed,
            format!("Refusing to open binary file (NUL byte detected) in Notepad: {display}"),
        ));
    }

    Ok(())
}

fn strip_unc_lossy(path: &Path) -> String {
    let s = path.to_string_lossy();
    if let Some(stripped) = s.strip_prefix(r"\\?\") {
        stripped.to_owned()
    } else {
        s.into_owned()
    }
}
