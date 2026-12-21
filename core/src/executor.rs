//! Bounded, allowlisted native process execution for SentinelAI (Milestone 5A).
//!
//! Unlike `cmd /c` or `powershell -Command`, this module:
//! - Accepts only a closed [`AllowlistedToolId`] enum (no arbitrary commands or scripts).
//! - Rejects shell metacharacters and control characters on every argument.
//! - Clears inherited environment variables (`env_clear`) and passes only minimal
//!   Windows execution variables (`SystemRoot`, `PATH`).
//! - Assigns each spawned child process to a Windows Job Object configured with
//!   `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` so child process trees terminate if
//!   the job handle is closed, timed out, or cancelled.
//! - Enforces bounded timeouts (`500..=30_000` ms), live cancellation via
//!   [`CancellationHandle`], and bounded stdout+stderr capture (`1_024..=262_144` bytes).

use std::ffi::c_void;
use std::fmt;
use std::io::Read;
use std::mem::size_of;
use std::os::windows::io::AsRawHandle;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use uuid::Uuid;
use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
    SetInformationJobObject, TerminateJobObject,
};
use windows::core::PCWSTR;

/// Minimum allowed execution timeout in milliseconds.
pub const MIN_TIMEOUT_MS: u64 = 500;
/// Maximum allowed execution timeout in milliseconds.
pub const MAX_TIMEOUT_MS: u64 = 30_000;
/// Minimum combined stdout+stderr capture budget in bytes.
pub const MIN_OUTPUT_BYTES: usize = 1_024;
/// Maximum combined stdout+stderr capture budget in bytes.
pub const MAX_OUTPUT_BYTES: usize = 262_144;

const POLL_INTERVAL: Duration = Duration::from_millis(10);
const SHELL_METACHARACTERS: &[char] = &[
    '&', '|', ';', '>', '<', '`', '$', '(', ')', '!', '"', '\'', '^', '%',
];

/// Closed allowlist of developer/diagnostic CLI tools SentinelAI may execute.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AllowlistedToolId {
    RustcVersion,
    CargoVersion,
    PythonVersion,
    SystemHostname,
    WhereBinary,
}

impl AllowlistedToolId {
    /// Returns the canonical tool identifier string.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::RustcVersion => "rustc_version",
            Self::CargoVersion => "cargo_version",
            Self::PythonVersion => "python_version",
            Self::SystemHostname => "system_hostname",
            Self::WhereBinary => "where_binary",
        }
    }
}

/// Structured execution request for an allowlisted diagnostic tool.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolExecutionRequest {
    pub tool: AllowlistedToolId,
    #[serde(default)]
    pub args: Vec<String>,
    pub timeout_ms: u64,
    pub max_output_bytes: usize,
}

/// Cooperative cross-thread cancellation token for a single execution.
#[derive(Debug, Clone)]
pub struct CancellationHandle {
    operation_id: Uuid,
    cancelled: Arc<AtomicBool>,
}

impl CancellationHandle {
    /// Creates a new handle bound to `operation_id`.
    pub fn new(operation_id: Uuid) -> Self {
        Self {
            operation_id,
            cancelled: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Signals cancellation so any running child process is terminated promptly.
    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
    }

    /// Returns `true` once [`CancellationHandle::cancel`] has been called.
    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::SeqCst)
    }

    /// Returns the UUID associated with this execution handle.
    pub fn operation_id(&self) -> Uuid {
        self.operation_id
    }
}

impl Default for CancellationHandle {
    fn default() -> Self {
        Self::new(Uuid::new_v4())
    }
}

/// Post-execution state describing process cleanup / side-effect guarantees.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RecoveryMetadata {
    ProcessTerminated,
    CleanNoSideEffects,
    InterruptedNeedsCheck,
}

/// High-level outcome of a bounded tool execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ExecutionOutcome {
    Succeeded,
    Failed,
    TimedOut,
    Cancelled,
    OutputTruncated,
}

/// Result returned by [`execute_allowlisted_tool`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoundedExecutionResult {
    pub operation_id: Uuid,
    pub tool: AllowlistedToolId,
    pub outcome: ExecutionOutcome,
    pub exit_code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    pub output_truncated: bool,
    pub duration_ms: u64,
    pub recovery: RecoveryMetadata,
}

/// Error returned when tool arguments are invalid or spawning/job setup fails.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExecutorError {
    InvalidArgument(String),
    SpawnFailed(String),
    JobObjectFailed(String),
}

impl fmt::Display for ExecutorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidArgument(msg) => write!(f, "invalid argument: {msg}"),
            Self::SpawnFailed(msg) => write!(f, "process spawn failed: {msg}"),
            Self::JobObjectFailed(msg) => write!(f, "job object setup failed: {msg}"),
        }
    }
}

impl std::error::Error for ExecutorError {}

/// Clamps requested timeout into `[MIN_TIMEOUT_MS, MAX_TIMEOUT_MS]`.
pub fn clamp_timeout_ms(timeout_ms: u64) -> u64 {
    timeout_ms.clamp(MIN_TIMEOUT_MS, MAX_TIMEOUT_MS)
}

/// Clamps combined stdout+stderr output limit into `[MIN_OUTPUT_BYTES, MAX_OUTPUT_BYTES]`.
pub fn clamp_max_output_bytes(max_output_bytes: usize) -> usize {
    max_output_bytes.clamp(MIN_OUTPUT_BYTES, MAX_OUTPUT_BYTES)
}

/// Rejects empty values, NUL/control characters, and shell metacharacters.
pub fn validate_safe_argument(arg: &str) -> Result<(), ExecutorError> {
    if arg.is_empty() {
        return Err(ExecutorError::InvalidArgument(
            "argument must not be empty".to_string(),
        ));
    }

    for ch in arg.chars() {
        if ch == '\0' || ch == '\r' || ch == '\n' || ch.is_control() {
            return Err(ExecutorError::InvalidArgument(
                "argument contains disallowed control or newline characters".to_string(),
            ));
        }
        if SHELL_METACHARACTERS.contains(&ch) {
            return Err(ExecutorError::InvalidArgument(format!(
                "argument contains disallowed shell metacharacter '{ch}'"
            )));
        }
    }

    Ok(())
}

fn validate_binary_name(name: &str) -> Result<(), ExecutorError> {
    validate_safe_argument(name)?;
    if name.len() > 64 {
        return Err(ExecutorError::InvalidArgument(
            "binary name exceeds 64 characters".to_string(),
        ));
    }
    if !name
        .chars()
        .all(|ch| ch.is_ascii_alphanumeric() || ch == '-' || ch == '_')
    {
        return Err(ExecutorError::InvalidArgument(
            "binary name must contain only ASCII letters, digits, '-' or '_'".to_string(),
        ));
    }
    Ok(())
}

fn build_allowlisted_command(request: &ToolExecutionRequest) -> Result<Command, ExecutorError> {
    for arg in &request.args {
        validate_safe_argument(arg)?;
    }

    let (program, fixed_args): (&str, Vec<&str>) = match request.tool {
        AllowlistedToolId::RustcVersion => {
            ensure_no_args(&request.args, request.tool)?;
            ("rustc", vec!["--version"])
        }
        AllowlistedToolId::CargoVersion => {
            ensure_no_args(&request.args, request.tool)?;
            ("cargo", vec!["--version"])
        }
        AllowlistedToolId::PythonVersion => {
            ensure_no_args(&request.args, request.tool)?;
            ("python", vec!["--version"])
        }
        AllowlistedToolId::SystemHostname => {
            ensure_no_args(&request.args, request.tool)?;
            ("hostname", Vec::new())
        }
        AllowlistedToolId::WhereBinary => {
            if request.args.len() != 1 {
                return Err(ExecutorError::InvalidArgument(
                    "WhereBinary requires exactly 1 binary name argument".to_string(),
                ));
            }
            validate_binary_name(&request.args[0])?;
            ("where.exe", vec![request.args[0].as_str()])
        }
    };

    let mut command = Command::new(program);
    command.args(fixed_args);
    apply_minimal_windows_env(&mut command);
    Ok(command)
}

fn ensure_no_args(args: &[String], tool: AllowlistedToolId) -> Result<(), ExecutorError> {
    if !args.is_empty() {
        return Err(ExecutorError::InvalidArgument(format!(
            "{} does not accept extra arguments",
            tool.as_str()
        )));
    }
    Ok(())
}

fn apply_minimal_windows_env(command: &mut Command) {
    command.env_clear();
    for key in ["SystemRoot", "PATH", "PATHEXT"] {
        if let Some(value) = std::env::var_os(key) {
            command.env(key, value);
        }
    }
}

/// Executes an allowlisted tool inside a Windows Job Object with bounded timeout,
/// bounded output capture, and cooperative cancellation.
pub fn execute_allowlisted_tool(
    request: &ToolExecutionRequest,
    cancellation: &CancellationHandle,
) -> Result<BoundedExecutionResult, ExecutorError> {
    let command = build_allowlisted_command(request)?;
    let timeout = Duration::from_millis(clamp_timeout_ms(request.timeout_ms));
    let max_output_bytes = clamp_max_output_bytes(request.max_output_bytes);

    run_bounded_command(
        command,
        request.tool,
        timeout,
        max_output_bytes,
        cancellation,
    )
}

struct SharedCaptureBudget {
    remaining: usize,
    truncated: bool,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}

impl SharedCaptureBudget {
    fn new(max_total_bytes: usize) -> Self {
        Self {
            remaining: max_total_bytes,
            truncated: false,
            stdout: Vec::new(),
            stderr: Vec::new(),
        }
    }

    fn push_chunk(&mut self, is_stdout: bool, chunk: &[u8]) {
        if chunk.is_empty() {
            return;
        }
        let allowed = chunk.len().min(self.remaining);
        if allowed > 0 {
            if is_stdout {
                self.stdout.extend_from_slice(&chunk[..allowed]);
            } else {
                self.stderr.extend_from_slice(&chunk[..allowed]);
            }
            self.remaining -= allowed;
        }
        if allowed < chunk.len() {
            self.truncated = true;
        }
    }
}

fn spawn_pipe_reader<R: Read + Send + 'static>(
    mut reader: R,
    is_stdout: bool,
    budget: Arc<Mutex<SharedCaptureBudget>>,
) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        let mut buf = [0u8; 4096];
        loop {
            match reader.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if let Ok(mut guard) = budget.lock() {
                        guard.push_chunk(is_stdout, &buf[..n]);
                    }
                    // Continue draining until EOF so the child process cannot block on full pipes.
                }
            }
        }
    })
}

/// RAII wrapper ensuring the Windows Job Object handle (and with
/// `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, any assigned process tree) is closed.
struct JobObjectGuard {
    handle: HANDLE,
}

impl JobObjectGuard {
    fn create_kill_on_close() -> Result<Self, ExecutorError> {
        // SAFETY: `CreateJobObjectW` creates an unnamed job object; handle validity is checked before wrapping.
        let handle = unsafe { CreateJobObjectW(None, PCWSTR::null()) }
            .map_err(|err| ExecutorError::JobObjectFailed(format!("CreateJobObjectW: {err}")))?;

        let guard = Self { handle };

        let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;

        // SAFETY: `guard.handle` is valid and `limits` matches `JobObjectExtendedLimitInformation`.
        unsafe {
            SetInformationJobObject(
                guard.handle,
                JobObjectExtendedLimitInformation,
                (&raw const limits).cast::<c_void>(),
                size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            )
        }
        .map_err(|err| ExecutorError::JobObjectFailed(format!("SetInformationJobObject: {err}")))?;

        Ok(guard)
    }

    fn assign_child(&self, child: &Child) -> Result<(), ExecutorError> {
        let process_handle = HANDLE(child.as_raw_handle());
        // SAFETY: `self.handle` is an open job object and `process_handle` is a live child process handle.
        unsafe { AssignProcessToJobObject(self.handle, process_handle) }.map_err(|err| {
            ExecutorError::JobObjectFailed(format!("AssignProcessToJobObject: {err}"))
        })
    }

    fn terminate(&self, exit_code: u32) {
        // SAFETY: `self.handle` is an open job object; errors during best-effort cleanup are ignored by caller.
        let _ = unsafe { TerminateJobObject(self.handle, exit_code) };
    }
}

impl Drop for JobObjectGuard {
    fn drop(&mut self) {
        // SAFETY: `self.handle` was returned by `CreateJobObjectW` and is closed once on drop.
        let _ = unsafe { CloseHandle(self.handle) };
    }
}

fn terminate_child_and_job(job: &JobObjectGuard, child: &mut Child) {
    job.terminate(1);
    let _ = child.kill();
    let _ = child.wait();
}

fn run_bounded_command(
    mut command: Command,
    tool: AllowlistedToolId,
    timeout: Duration,
    max_output_bytes: usize,
    cancellation: &CancellationHandle,
) -> Result<BoundedExecutionResult, ExecutorError> {
    if cancellation.is_cancelled() {
        return Ok(BoundedExecutionResult {
            operation_id: cancellation.operation_id(),
            tool,
            outcome: ExecutionOutcome::Cancelled,
            exit_code: None,
            stdout: String::new(),
            stderr: String::new(),
            output_truncated: false,
            duration_ms: 0,
            recovery: RecoveryMetadata::CleanNoSideEffects,
        });
    }

    let job = JobObjectGuard::create_kill_on_close()?;
    let started = Instant::now();

    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = command
        .spawn()
        .map_err(|err| ExecutorError::SpawnFailed(err.to_string()))?;

    if let Err(err) = job.assign_child(&child) {
        let _ = child.kill();
        let _ = child.wait();
        return Err(err);
    }

    let budget = Arc::new(Mutex::new(SharedCaptureBudget::new(max_output_bytes)));
    let stdout_handle = child
        .stdout
        .take()
        .map(|out| spawn_pipe_reader(out, true, Arc::clone(&budget)));
    let stderr_handle = child
        .stderr
        .take()
        .map(|err_pipe| spawn_pipe_reader(err_pipe, false, Arc::clone(&budget)));

    let mut outcome_override: Option<(ExecutionOutcome, RecoveryMetadata)> = None;
    let mut exit_code: Option<i32> = None;

    loop {
        if cancellation.is_cancelled() {
            terminate_child_and_job(&job, &mut child);
            outcome_override = Some((
                ExecutionOutcome::Cancelled,
                RecoveryMetadata::ProcessTerminated,
            ));
            break;
        }

        if started.elapsed() >= timeout {
            terminate_child_and_job(&job, &mut child);
            outcome_override = Some((
                ExecutionOutcome::TimedOut,
                RecoveryMetadata::ProcessTerminated,
            ));
            break;
        }

        match child.try_wait() {
            Ok(Some(status)) => {
                exit_code = status.code();
                break;
            }
            Ok(None) => thread::sleep(POLL_INTERVAL),
            Err(_) => {
                terminate_child_and_job(&job, &mut child);
                outcome_override = Some((
                    ExecutionOutcome::Failed,
                    RecoveryMetadata::InterruptedNeedsCheck,
                ));
                break;
            }
        }
    }

    if let Some(handle) = stdout_handle {
        let _ = handle.join();
    }
    if let Some(handle) = stderr_handle {
        let _ = handle.join();
    }

    let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    let (stdout, stderr, output_truncated) = match budget.lock() {
        Ok(guard) => (
            String::from_utf8_lossy(&guard.stdout).into_owned(),
            String::from_utf8_lossy(&guard.stderr).into_owned(),
            guard.truncated,
        ),
        Err(poisoned) => {
            let guard = poisoned.into_inner();
            (
                String::from_utf8_lossy(&guard.stdout).into_owned(),
                String::from_utf8_lossy(&guard.stderr).into_owned(),
                guard.truncated,
            )
        }
    };

    let (outcome, recovery) = match outcome_override {
        Some(pair) => pair,
        None if output_truncated => (
            ExecutionOutcome::OutputTruncated,
            RecoveryMetadata::CleanNoSideEffects,
        ),
        None if exit_code == Some(0) => (
            ExecutionOutcome::Succeeded,
            RecoveryMetadata::CleanNoSideEffects,
        ),
        None => (
            ExecutionOutcome::Failed,
            RecoveryMetadata::CleanNoSideEffects,
        ),
    };

    Ok(BoundedExecutionResult {
        operation_id: cancellation.operation_id(),
        tool,
        outcome,
        exit_code,
        stdout,
        stderr,
        output_truncated,
        duration_ms,
        recovery,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_shell_metacharacters_and_control_chars() {
        for bad in [
            "",
            "cargo & calc",
            "foo|bar",
            "foo;bar",
            "foo>out",
            "foo<in",
            "foo`bar`",
            "foo$bar",
            "foo\nbar",
            "foo\rbar",
            "foo\0bar",
        ] {
            assert!(
                validate_safe_argument(bad).is_err(),
                "should reject {bad:?}"
            );
        }

        assert!(validate_safe_argument("python").is_ok());
        assert!(validate_safe_argument("cargo-clippy_1").is_ok());
    }

    #[test]
    fn pre_cancelled_handle_never_spawns_process() {
        let handle = CancellationHandle::default();
        handle.cancel();

        let request = ToolExecutionRequest {
            tool: AllowlistedToolId::SystemHostname,
            args: Vec::new(),
            timeout_ms: 5_000,
            max_output_bytes: 4_096,
        };

        let result = execute_allowlisted_tool(&request, &handle)
            .expect("pre-cancelled execution should return Cancelled result");
        assert_eq!(result.outcome, ExecutionOutcome::Cancelled);
        assert_eq!(result.recovery, RecoveryMetadata::CleanNoSideEffects);
        assert_eq!(result.exit_code, None);
    }

    #[test]
    fn timeout_terminates_sleeping_child_via_job_object() {
        let mut command = Command::new("powershell.exe");
        // Strictly inside #[cfg(test)] to simulate a slow child process without network/ICMP dependency.
        command.args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "Start-Sleep -Seconds 15",
        ]);
        apply_minimal_windows_env(&mut command);

        let handle = CancellationHandle::default();
        let result = run_bounded_command(
            command,
            AllowlistedToolId::SystemHostname,
            Duration::from_millis(250),
            MIN_OUTPUT_BYTES,
            &handle,
        )
        .expect("timed-out child should be terminated cleanly");

        assert_eq!(result.outcome, ExecutionOutcome::TimedOut);
        assert_eq!(result.recovery, RecoveryMetadata::ProcessTerminated);
        assert!(result.duration_ms < 10_000);
    }

    #[test]
    fn live_cancellation_terminates_running_child_promptly() {
        let mut command = Command::new("powershell.exe");
        command.args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "Start-Sleep -Seconds 15",
        ]);
        apply_minimal_windows_env(&mut command);

        let handle = CancellationHandle::default();
        let canceller = handle.clone();
        let trigger = thread::spawn(move || {
            thread::sleep(Duration::from_millis(150));
            canceller.cancel();
        });

        let result = run_bounded_command(
            command,
            AllowlistedToolId::SystemHostname,
            Duration::from_secs(20),
            MIN_OUTPUT_BYTES,
            &handle,
        )
        .expect("cancelled child should be terminated cleanly");

        trigger.join().expect("canceller thread should finish");
        assert_eq!(result.outcome, ExecutionOutcome::Cancelled);
        assert_eq!(result.recovery, RecoveryMetadata::ProcessTerminated);
        assert!(result.duration_ms < 10_000);
    }

    #[test]
    fn output_exceeding_budget_sets_output_truncated_flag() {
        let mut command = Command::new("where.exe");
        command.args(["/R", "C:\\Windows\\System32\\drivers", "*.sys"]);
        apply_minimal_windows_env(&mut command);

        let handle = CancellationHandle::default();
        let result = run_bounded_command(
            command,
            AllowlistedToolId::SystemHostname,
            Duration::from_secs(5),
            128,
            &handle,
        )
        .expect("chatty child should be captured safely");

        assert!(result.output_truncated);
        assert_eq!(result.outcome, ExecutionOutcome::OutputTruncated);
        assert!(result.stdout.len() + result.stderr.len() <= 128);
    }
}
