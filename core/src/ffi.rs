use std::path::PathBuf;

use pyo3::exceptions::{PyRuntimeError, PyValueError};
use pyo3::prelude::*;

use crate::audit::AuditLogger;
use crate::contracts::PermissionDecision;
use crate::engine::SentinelEngine as CoreSentinelEngine;
use crate::net_policy::{FeedPolicyConfig, validate_feed_url as core_validate_feed_url};
use crate::policy::PolicyConfig;

/// Python-callable wrapper around [`crate::used_memory_percent`].
///
/// PyO3 converts Python `int` arguments into Rust `u64` (raising `TypeError`
/// for non-integers and `OverflowError` for negative values or integers above
/// `u64::MAX`) and converts Rust `Option<u8>` into Python `int | None`.
#[pyfunction]
fn used_memory_percent(total_bytes: u64, available_bytes: u64) -> Option<u8> {
    crate::used_memory_percent(total_bytes, available_bytes)
}

/// Validates an external RSS/Atom feed URL against SentinelAI's HTTPS and SSRF policy.
///
/// Returns a JSON string representing [`crate::net_policy::ValidatedUrl`]
/// (`normalized_url`, `host`, `port`, `path_and_query`), or raises `ValueError`
/// when the URL is rejected by policy.
#[pyfunction]
#[pyo3(signature = (url, allowed_domains=None))]
fn validate_feed_url(url: &str, allowed_domains: Option<Vec<String>>) -> PyResult<String> {
    let config = match allowed_domains {
        Some(domains) => FeedPolicyConfig::with_allowed_domains(domains),
        None => FeedPolicyConfig::default(),
    };
    let validated = core_validate_feed_url(url, &config)
        .map_err(|err| PyValueError::new_err(err.to_string()))?;
    serde_json::to_string(&validated).map_err(|err| {
        PyRuntimeError::new_err(format!("Failed to serialize validated feed URL: {err}"))
    })
}

/// Thread-safe Python FFI wrapper around [`CoreSentinelEngine`].
///
/// Releases the Python GIL during preview validation and operation execution so
/// blocking OS inspection or filesystem work does not stall other Python threads.
#[pyclass(frozen, name = "SentinelEngine")]
struct PySentinelEngine {
    inner: CoreSentinelEngine,
}

#[pymethods]
impl PySentinelEngine {
    #[new]
    #[pyo3(signature = (audit_path=None, approval_ttl_secs=120, allowed_roots=None))]
    fn new(
        audit_path: Option<String>,
        approval_ttl_secs: i64,
        allowed_roots: Option<Vec<String>>,
    ) -> PyResult<Self> {
        if approval_ttl_secs <= 0 {
            return Err(PyValueError::new_err(
                "approval_ttl_secs must be greater than 0",
            ));
        }

        let inner = match (audit_path, allowed_roots) {
            (path_opt, Some(roots)) => {
                let resolved_audit_path = path_opt
                    .map(PathBuf::from)
                    .unwrap_or_else(AuditLogger::default_log_path);
                let policy_config =
                    PolicyConfig::with_roots(roots.into_iter().map(PathBuf::from).collect());
                CoreSentinelEngine::with_policy(
                    resolved_audit_path,
                    approval_ttl_secs,
                    policy_config,
                )
            }
            (Some(path), None) => {
                CoreSentinelEngine::with_config(PathBuf::from(path), approval_ttl_secs)
            }
            (None, None) if approval_ttl_secs == crate::approval::DEFAULT_APPROVAL_TTL_SECS => {
                CoreSentinelEngine::new()
            }
            (None, None) => {
                CoreSentinelEngine::with_config(AuditLogger::default_log_path(), approval_ttl_secs)
            }
        };

        Ok(Self { inner })
    }

    /// Returns the active audit JSONL log file path.
    fn audit_log_path(&self) -> String {
        self.inner.audit_log_path().display().to_string()
    }

    /// Returns the canonicalized filesystem roots allowed by policy.
    fn allowed_roots(&self) -> Vec<String> {
        self.inner
            .policy_config()
            .allowed_roots
            .iter()
            .map(|p| p.display().to_string())
            .collect()
    }

    /// Returns all recorded undo entries serialized as a JSON array string.
    fn list_undo_records(&self) -> PyResult<String> {
        let records = self.inner.list_undo_records();
        serde_json::to_string(&records).map_err(|err| {
            PyRuntimeError::new_err(format!("Failed to serialize undo records: {err}"))
        })
    }

    /// Returns a single recorded undo entry serialized as JSON, or `None` if absent.
    fn get_undo_record(&self, undo_id: &str) -> PyResult<Option<String>> {
        match self.inner.get_undo_record(undo_id) {
            Some(record) => serde_json::to_string(&record).map(Some).map_err(|err| {
                PyRuntimeError::new_err(format!("Failed to serialize undo record: {err}"))
            }),
            None => Ok(None),
        }
    }

    /// Evaluates an `OperationRequest` JSON string and returns an `OperationPreview` JSON string.
    fn preview_operation(&self, py: Python<'_>, request_json: &str) -> PyResult<String> {
        let preview = py
            .detach(|| self.inner.preview_json(request_json))
            .map_err(PyValueError::new_err)?;
        serde_json::to_string(&preview)
            .map_err(|err| PyRuntimeError::new_err(format!("Failed to serialize preview: {err}")))
    }

    /// Consumes a `PermissionDecision` JSON string, revalidates, executes, and returns `ExecutionResult` JSON.
    fn execute_with_decision(&self, py: Python<'_>, decision_json: &str) -> PyResult<String> {
        let decision: PermissionDecision = serde_json::from_str(decision_json).map_err(|err| {
            PyValueError::new_err(format!("Invalid PermissionDecision JSON: {err}"))
        })?;
        let result = py.detach(|| self.inner.execute_with_decision(decision));
        serde_json::to_string(&result)
            .map_err(|err| PyRuntimeError::new_err(format!("Failed to serialize result: {err}")))
    }

    /// Signals cooperative cancellation for an active operation (`preview_id` or `execution_id`).
    fn cancel_operation(&self, operation_id: &str) -> bool {
        self.inner.cancel_operation(operation_id)
    }
}

/// Native Rust extension module exposed as `sentinelai._core`.
#[pymodule]
fn _core(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(used_memory_percent, m)?)?;
    m.add_function(wrap_pyfunction!(validate_feed_url, m)?)?;
    m.add_class::<PySentinelEngine>()?;
    m.add("__version__", env!("CARGO_PKG_VERSION"))?;
    Ok(())
}
