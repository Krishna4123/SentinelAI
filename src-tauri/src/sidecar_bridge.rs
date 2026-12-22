//! Stdio JSON-RPC 2.0 client for SentinelAI's Python AI/News/Voice sidecar.
//!
//! Spawns `.venv\Scripts\python.exe -u -m sentinelai.sidecar` with piped stdin/stdout
//! (zero TCP ports) and enforces per-call timeouts via a dedicated stdout reader thread.

use std::io::{BufRead, BufReader, BufWriter, Write};
#[cfg(windows)]
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::Value;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Default timeout for sidecar health checks.
pub const SIDECAR_PING_TIMEOUT: Duration = Duration::from_secs(5);
/// Default timeout for AI/news/voice sidecar RPC requests.
pub const SIDECAR_CALL_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug, Serialize)]
struct JsonRpcRequest<'a> {
    jsonrpc: &'static str,
    id: u64,
    method: &'a str,
    params: Value,
}

#[derive(Debug, Deserialize)]
struct JsonRpcError {
    code: i64,
    message: String,
}

#[derive(Debug, Deserialize)]
struct JsonRpcResponse {
    id: Option<Value>,
    result: Option<Value>,
    error: Option<JsonRpcError>,
}

/// Live stdio subprocess handle for `python -m sentinelai.sidecar`.
pub struct SidecarProcess {
    child: Child,
    stdin: Option<BufWriter<ChildStdin>>,
    stdout_rx: Receiver<Result<String, String>>,
    next_id: AtomicU64,
    python_executable: PathBuf,
}

impl SidecarProcess {
    /// Spawns the Python sidecar using [`resolve_sidecar_environment`].
    pub fn spawn_default() -> Result<Self, String> {
        let (python_exe, work_dir) = resolve_sidecar_environment();
        Self::spawn(&python_exe, work_dir.as_deref())
    }

    /// Spawns the Python sidecar with an explicit Python executable and optional working directory.
    pub fn spawn(python_exe: &Path, work_dir: Option<&Path>) -> Result<Self, String> {
        let mut command = Command::new(python_exe);
        command
            .args(["-u", "-m", "sentinelai.sidecar"])
            .env("PYTHONIOENCODING", "utf-8")
            .env("PYTHONUTF8", "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit());

        if let Some(dir) = work_dir {
            command.current_dir(dir);
        }

        #[cfg(windows)]
        command.creation_flags(CREATE_NO_WINDOW);

        let mut child = command.spawn().map_err(|err| {
            format!(
                "Failed to spawn Python sidecar ({}): {err}",
                python_exe.display()
            )
        })?;

        let child_stdin = child
            .stdin
            .take()
            .ok_or_else(|| "Sidecar stdin pipe unavailable".to_string())?;
        let child_stdout = child
            .stdout
            .take()
            .ok_or_else(|| "Sidecar stdout pipe unavailable".to_string())?;

        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            let mut reader = BufReader::new(child_stdout);
            let mut line = String::new();
            loop {
                line.clear();
                match reader.read_line(&mut line) {
                    Ok(0) => {
                        let _ = tx.send(Err("Sidecar closed stdout unexpectedly".to_string()));
                        break;
                    }
                    Ok(_) => {
                        let trimmed = line.trim().to_string();
                        if trimmed.is_empty() {
                            continue;
                        }
                        if tx.send(Ok(trimmed)).is_err() {
                            break;
                        }
                    }
                    Err(err) => {
                        let _ = tx.send(Err(format!("Sidecar stdout read error: {err}")));
                        break;
                    }
                }
            }
        });

        Ok(Self {
            child,
            stdin: Some(BufWriter::new(child_stdin)),
            stdout_rx: rx,
            next_id: AtomicU64::new(1),
            python_executable: python_exe.to_path_buf(),
        })
    }

    /// Returns the resolved Python executable path used to launch this sidecar.
    pub fn python_executable(&self) -> &Path {
        &self.python_executable
    }

    fn is_alive(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }

    /// Sends one newline-delimited JSON-RPC 2.0 request and waits up to `timeout`.
    pub fn call(
        &mut self,
        method: &str,
        params: Value,
        timeout: Duration,
    ) -> Result<Value, String> {
        if !self.is_alive() {
            return Err("Python sidecar process is not running".to_string());
        }

        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let req = JsonRpcRequest {
            jsonrpc: "2.0",
            id,
            method,
            params,
        };
        let encoded = serde_json::to_string(&req)
            .map_err(|err| format!("Failed to serialize JSON-RPC request: {err}"))?;

        let writer = self
            .stdin
            .as_mut()
            .ok_or_else(|| "Sidecar stdin is closed".to_string())?;
        writer
            .write_all(encoded.as_bytes())
            .and_then(|_| writer.write_all(b"\n"))
            .and_then(|_| writer.flush())
            .map_err(|err| format!("Failed to write to Python sidecar stdin: {err}"))?;

        let line = self
            .stdout_rx
            .recv_timeout(timeout)
            .map_err(|_| format!("Python sidecar timed out after {} ms", timeout.as_millis()))??;

        parse_json_rpc_response(&line, id)
    }
}

impl Drop for SidecarProcess {
    fn drop(&mut self) {
        // Close stdin first to signal clean EOF exit.
        let _ = self.stdin.take();
        for _ in 0..5 {
            if !self.is_alive() {
                return;
            }
            thread::sleep(Duration::from_millis(20));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Calls a sidecar method through a shared `Mutex<Option<SidecarProcess>>`,
/// lazily spawning or restarting the sidecar if absent or unhealthy.
pub fn call_sidecar(
    slot: &Mutex<Option<SidecarProcess>>,
    method: &str,
    params: Value,
    timeout: Duration,
) -> Result<Value, String> {
    let mut guard = slot
        .lock()
        .map_err(|_| "Sidecar state lock poisoned".to_string())?;

    let needs_spawn = match guard.as_mut() {
        Some(proc) => !proc.is_alive(),
        None => true,
    };

    if needs_spawn {
        *guard = None;
        *guard = Some(SidecarProcess::spawn_default()?);
    }

    let proc = guard
        .as_mut()
        .ok_or_else(|| "Sidecar failed to initialize".to_string())?;

    let result = proc.call(method, params, timeout);
    if result.is_err() {
        // Drop and clean up a stalled or broken sidecar so the next request recovers cleanly.
        *guard = None;
    }
    result
}

/// Parses and validates a single JSON-RPC 2.0 response line against `expected_id`.
pub fn parse_json_rpc_response(line: &str, expected_id: u64) -> Result<Value, String> {
    let parsed: JsonRpcResponse = serde_json::from_str(line)
        .map_err(|err| format!("Malformed JSON-RPC response from sidecar: {err}"))?;

    let matches_id = parsed
        .id
        .as_ref()
        .and_then(Value::as_u64)
        .is_some_and(|got| got == expected_id);
    if !matches_id {
        return Err(format!(
            "Sidecar JSON-RPC response id mismatch (expected {expected_id})"
        ));
    }

    if let Some(err) = parsed.error {
        return Err(format!("Sidecar error ({}): {}", err.code, err.message));
    }

    parsed
        .result
        .ok_or_else(|| "Sidecar JSON-RPC response missing result field".to_string())
}

/// Resolves `(python_executable, workspace_root)` for the Python sidecar.
pub fn resolve_sidecar_environment() -> (PathBuf, Option<PathBuf>) {
    let workspace_root = find_workspace_root();

    if let Some(explicit) = std::env::var_os("SENTINELAI_PYTHON")
        && !explicit.is_empty()
    {
        return (PathBuf::from(explicit), workspace_root);
    }

    if let Some(ref root) = workspace_root {
        let venv_python = root.join(".venv").join("Scripts").join("python.exe");
        if venv_python.exists() {
            return (venv_python, workspace_root);
        }
        let posix_venv_python = root.join(".venv").join("bin").join("python");
        if posix_venv_python.exists() {
            return (posix_venv_python, workspace_root);
        }
    }

    (PathBuf::from("python"), workspace_root)
}

fn find_workspace_root() -> Option<PathBuf> {
    let mut candidates = Vec::new();
    if let Ok(cwd) = std::env::current_dir() {
        candidates.push(cwd);
    }
    if let Ok(exe) = std::env::current_exe()
        && let Some(parent) = exe.parent()
    {
        candidates.push(parent.to_path_buf());
    }

    for start in candidates {
        for ancestor in start.ancestors() {
            if ancestor.join("pyproject.toml").is_file()
                && ancestor.join("src").join("sentinelai").is_dir()
            {
                return Some(ancestor.to_path_buf());
            }
        }
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_valid_json_rpc_result_and_rejects_mismatched_id_or_error() {
        let ok = r#"{"jsonrpc":"2.0","id":7,"result":{"status":"ok"}}"#;
        let val = parse_json_rpc_response(ok, 7).expect("matching id should succeed");
        assert_eq!(val["status"], "ok");

        let wrong_id = r#"{"jsonrpc":"2.0","id":8,"result":{"status":"ok"}}"#;
        assert!(parse_json_rpc_response(wrong_id, 7).is_err());

        let rpc_err =
            r#"{"jsonrpc":"2.0","id":7,"error":{"code":-32602,"message":"Invalid params"}}"#;
        let err_msg = parse_json_rpc_response(rpc_err, 7).expect_err("error object must fail");
        assert!(err_msg.contains("-32602"));
        assert!(err_msg.contains("Invalid params"));
    }
}
