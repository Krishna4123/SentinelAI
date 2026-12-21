//! Orchestration engine connecting policy validation, single-use approvals,
//! native Windows telemetry, filesystem/app execution, undo tracking, and
//! hash-chained audit logging.
//!
//! [`SentinelEngine`] is `Send + Sync` so both pure-Rust callers and PyO3 FFI
//! bindings can share one engine instance safely across threads.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use chrono::{DateTime, SecondsFormat, Utc};
use serde::Serialize;
use uuid::Uuid;

use crate::app_launch;
use crate::approval::{ApprovalFailure, ApprovalStore, ClockFn, DEFAULT_APPROVAL_TTL_SECS};
use crate::audit::AuditLogger;
use crate::contracts::{
    AllowlistedToolId, AuditEvent, AuditStage, ErrorCode, ExecutionResult, ExecutionStatus,
    OperationPreview, OperationRequest, OperationType, PermissionDecision, PolicyCheckResult,
    UndoRecord, UndoState,
};
use crate::executor::{
    self, CancellationHandle, ExecutionOutcome, ExecutorError, ToolExecutionRequest,
};
use crate::fs_ops;
use crate::policy::{PolicyConfig, build_preview_with_config, validate_request_with_config};
use crate::sysmon;

#[derive(Debug)]
struct EngineOpOutput {
    payload: serde_json::Value,
    undo_record: Option<UndoRecord>,
}

/// Thread-safe core execution engine enforcing SentinelAI's approval pipeline.
pub struct SentinelEngine {
    approvals: ApprovalStore,
    audit: AuditLogger,
    policy_config: PolicyConfig,
    undo_store: Mutex<HashMap<String, UndoRecord>>,
    active_cancellations: Mutex<HashMap<String, CancellationHandle>>,
    clock: ClockFn,
}

impl SentinelEngine {
    /// Creates a [`SentinelEngine`] using the default `%LOCALAPPDATA%` audit log,
    /// 120-second approval TTL, and default [`PolicyConfig`].
    pub fn new() -> Self {
        Self::with_config(AuditLogger::default_log_path(), DEFAULT_APPROVAL_TTL_SECS)
    }

    /// Creates a [`SentinelEngine`] with an explicit audit log path and approval TTL.
    pub fn with_config(audit_path: PathBuf, approval_ttl_secs: i64) -> Self {
        Self::with_policy(audit_path, approval_ttl_secs, PolicyConfig::default())
    }

    /// Creates a [`SentinelEngine`] with an explicit audit log path, approval TTL,
    /// and [`PolicyConfig`] allowed filesystem roots.
    pub fn with_policy(
        audit_path: PathBuf,
        approval_ttl_secs: i64,
        policy_config: PolicyConfig,
    ) -> Self {
        Self::with_full_config(
            audit_path,
            approval_ttl_secs,
            policy_config,
            Arc::new(Utc::now),
        )
    }

    /// Creates a [`SentinelEngine`] with an injectable UTC clock (for deterministic tests).
    pub fn with_clock(audit_path: PathBuf, approval_ttl_secs: i64, clock: ClockFn) -> Self {
        Self::with_full_config(
            audit_path,
            approval_ttl_secs,
            PolicyConfig::default(),
            clock,
        )
    }

    /// Creates a [`SentinelEngine`] with explicit audit log path, approval TTL,
    /// [`PolicyConfig`], and injectable UTC clock.
    pub fn with_full_config(
        audit_path: PathBuf,
        approval_ttl_secs: i64,
        policy_config: PolicyConfig,
        clock: ClockFn,
    ) -> Self {
        Self {
            approvals: ApprovalStore::with_clock(approval_ttl_secs, Arc::clone(&clock)),
            audit: AuditLogger::new(audit_path),
            policy_config,
            undo_store: Mutex::new(HashMap::new()),
            active_cancellations: Mutex::new(HashMap::new()),
            clock,
        }
    }

    /// Returns the active audit log path.
    pub fn audit_log_path(&self) -> &Path {
        self.audit.path()
    }

    /// Returns the active [`PolicyConfig`].
    pub fn policy_config(&self) -> &PolicyConfig {
        &self.policy_config
    }

    /// Signals cancellation for an in-flight bounded operation keyed by
    /// `preview_id` or `execution_id`. Returns `true` if a matching handle was found.
    pub fn cancel_operation(&self, operation_id: &str) -> bool {
        let Ok(guard) = self.active_cancellations.lock() else {
            return false;
        };
        if let Some(handle) = guard.get(operation_id) {
            handle.cancel();
            true
        } else {
            false
        }
    }

    /// Looks up a recorded [`UndoRecord`] by `undo_id`.
    pub fn get_undo_record(&self, undo_id: &str) -> Option<UndoRecord> {
        self.undo_store
            .lock()
            .ok()
            .and_then(|guard| guard.get(undo_id).cloned())
    }

    /// Lists all recorded [`UndoRecord`] entries sorted deterministically by `created_at_utc`
    /// then `undo_id`.
    pub fn list_undo_records(&self) -> Vec<UndoRecord> {
        let mut records: Vec<UndoRecord> = self
            .undo_store
            .lock()
            .map(|guard| guard.values().cloned().collect())
            .unwrap_or_default();
        records.sort_by(|a, b| {
            a.created_at_utc
                .cmp(&b.created_at_utc)
                .then_with(|| a.undo_id.cmp(&b.undo_id))
        });
        records
    }

    /// Evaluates an [`OperationRequest`], logs preview/denial audit events, and
    /// registers a single-use approval entry when policy permits the operation.
    pub fn preview_request(&self, request: OperationRequest) -> OperationPreview {
        let op_name = request.operation.canonical_name().to_owned();
        let req_id = request.request_id.clone();

        let register_res =
            self.approvals
                .register_preview(request, |req, preview_id, nonce, expires_at| {
                    let (mut policy, mut preview) = build_preview_with_config(
                        req,
                        &self.policy_config,
                        preview_id,
                        nonce,
                        expires_at,
                    );

                    if policy.allowed
                        && let OperationType::UndoOperation { undo_id } = &req.operation
                    {
                        match self.lookup_available_undo(undo_id) {
                            Ok(record) => {
                                preview.resolved_arguments.insert(
                                    "undo_description".to_owned(),
                                    record.description.clone(),
                                );
                                preview.expected_effects.push(format!(
                                    "Reverts prior operation: {}",
                                    record.description
                                ));
                            }
                            Err(reason) => {
                                policy.allowed = false;
                                policy.denial_reason = Some(reason.clone());
                                preview.policy_allowed = false;
                                preview.denial_reason = Some(reason.clone());
                                preview.approval_nonce = None;
                                preview.expected_effects.clear();
                                preview
                                    .risks
                                    .push(format!("Policy blocked request: {reason}"));
                            }
                        }
                    }

                    (policy, preview)
                });

        let (policy, mut preview) = match register_res {
            Ok(pair) => pair,
            Err(err) => {
                let preview_id = Uuid::new_v4().to_string();
                let mut denied = OperationPreview {
                    preview_id,
                    request_id: req_id,
                    request_digest: String::new(),
                    policy_allowed: false,
                    denial_reason: Some(err),
                    operation_label: "Internal approval store failure".to_owned(),
                    resolved_arguments: Default::default(),
                    expected_effects: Vec::new(),
                    risks: vec!["Approval store unavailable; execution denied.".to_owned()],
                    risk_level: crate::contracts::RiskLevel::High,
                    approval_nonce: None,
                    expires_at_utc: self.now_utc_string(),
                    canonical_targets: Vec::new(),
                    planned_diffs: Vec::new(),
                };
                self.best_effort_audit(
                    AuditStage::PolicyDenied,
                    &denied.request_id,
                    Some(denied.preview_id.clone()),
                    None,
                    None,
                    &op_name,
                    "Denied",
                    denied.denial_reason.clone(),
                );
                denied.approval_nonce = None;
                return denied;
            }
        };

        self.best_effort_audit(
            AuditStage::PreviewRequested,
            &preview.request_id,
            Some(preview.preview_id.clone()),
            None,
            Some(preview.request_digest.clone()),
            &op_name,
            if policy.allowed { "Allowed" } else { "Denied" },
            policy.denial_reason.clone(),
        );

        if !policy.allowed {
            self.best_effort_audit(
                AuditStage::PolicyDenied,
                &preview.request_id,
                Some(preview.preview_id.clone()),
                None,
                Some(preview.request_digest.clone()),
                &op_name,
                "Denied",
                policy.denial_reason.clone(),
            );
            preview.approval_nonce = None;
        }

        preview
    }

    /// Parses untrusted JSON into an [`OperationRequest`] (default-deny on unknown
    /// operations, unknown fields, or malformed JSON) and builds its preview.
    pub fn preview_json(&self, request_json: &str) -> Result<OperationPreview, String> {
        let request: OperationRequest = serde_json::from_str(request_json).map_err(|err| {
            let reason = format!("Rejected malformed or disallowed OperationRequest JSON: {err}");
            self.best_effort_audit(
                AuditStage::PolicyDenied,
                "unknown",
                None,
                None,
                None,
                "unknown",
                "Denied",
                Some(reason.clone()),
            );
            reason
        })?;
        Ok(self.preview_request(request))
    }

    /// Consumes a one-time [`PermissionDecision`], revalidates approval and policy
    /// (TOCTOU guard), executes the approved operation, and writes audit records.
    pub fn execute_with_decision(&self, decision: PermissionDecision) -> ExecutionResult {
        let execution_id = Uuid::new_v4().to_string();
        let started_at_utc = self.now_utc_string();
        let timer = Instant::now();

        let approved = match self.approvals.consume_and_revalidate(&decision, |req| {
            validate_request_with_config(req, &self.policy_config)
        }) {
            Ok(approved) => approved,
            Err(failure) => {
                return self.handle_approval_failure(
                    failure,
                    execution_id,
                    started_at_utc,
                    elapsed_ms(&timer),
                );
            }
        };

        let request = &approved.request;
        let policy = &approved.policy;
        let op_name = policy.canonical_operation.clone();

        if let Err(err) = self.record_audit(
            AuditStage::ApprovalGranted,
            &request.request_id,
            Some(decision.preview_id.clone()),
            Some(execution_id.clone()),
            Some(policy.request_digest.clone()),
            &op_name,
            "Approved",
            decision.reason.clone(),
        ) {
            return ExecutionResult {
                execution_id,
                request_id: request.request_id.clone(),
                preview_id: decision.preview_id,
                status: ExecutionStatus::Failed,
                started_at_utc,
                finished_at_utc: self.now_utc_string(),
                duration_ms: elapsed_ms(&timer),
                exit_code: Some(1),
                payload: None,
                output_truncated: false,
                error_code: Some(ErrorCode::InternalError),
                error_message: Some(format!("Audit log failure blocked execution: {err}")),
                undo_record: None,
            };
        }

        if let Err(err) = self.record_audit(
            AuditStage::ExecutionStarted,
            &request.request_id,
            Some(decision.preview_id.clone()),
            Some(execution_id.clone()),
            Some(policy.request_digest.clone()),
            &op_name,
            "Started",
            None,
        ) {
            return ExecutionResult {
                execution_id,
                request_id: request.request_id.clone(),
                preview_id: decision.preview_id,
                status: ExecutionStatus::Failed,
                started_at_utc,
                finished_at_utc: self.now_utc_string(),
                duration_ms: elapsed_ms(&timer),
                exit_code: Some(1),
                payload: None,
                output_truncated: false,
                error_code: Some(ErrorCode::InternalError),
                error_message: Some(format!("Audit log failure blocked execution: {err}")),
                undo_record: None,
            };
        }

        if let OperationType::RunAllowlistedTool { tool, args } = &request.operation {
            let result = self.execute_allowlisted_tool_op(
                *tool,
                args,
                policy,
                &request.request_id,
                &decision.preview_id,
                &execution_id,
                started_at_utc,
                &timer,
            );
            self.best_effort_audit(
                AuditStage::ExecutionFinished,
                &result.request_id,
                Some(result.preview_id.clone()),
                Some(result.execution_id.clone()),
                Some(policy.request_digest.clone()),
                &op_name,
                &result.status.to_string(),
                result.error_message.clone(),
            );
            return result;
        }

        let exec_outcome = self.execute_operation(&request.operation, policy);
        let duration_ms = elapsed_ms(&timer);
        let finished_at_utc = self.now_utc_string();

        let result = match exec_outcome {
            Ok(output) => {
                if let Some(record) = &output.undo_record
                    && record.state == UndoState::Available
                {
                    self.store_undo_record(record.clone());
                }

                let encoded_len = serde_json::to_vec(&output.payload)
                    .map(|bytes| bytes.len())
                    .unwrap_or(usize::MAX);
                if encoded_len > policy.effective_max_output_bytes {
                    ExecutionResult {
                        execution_id: execution_id.clone(),
                        request_id: request.request_id.clone(),
                        preview_id: decision.preview_id.clone(),
                        status: ExecutionStatus::OutputTruncated,
                        started_at_utc,
                        finished_at_utc,
                        duration_ms,
                        exit_code: None,
                        payload: None,
                        output_truncated: true,
                        error_code: Some(ErrorCode::OutputLimitExceeded),
                        error_message: Some(format!(
                            "Serialized payload ({encoded_len} bytes) exceeded max_output_bytes ({}).",
                            policy.effective_max_output_bytes
                        )),
                        undo_record: output.undo_record,
                    }
                } else {
                    ExecutionResult {
                        execution_id: execution_id.clone(),
                        request_id: request.request_id.clone(),
                        preview_id: decision.preview_id.clone(),
                        status: ExecutionStatus::Succeeded,
                        started_at_utc,
                        finished_at_utc,
                        duration_ms,
                        exit_code: Some(0),
                        payload: Some(output.payload),
                        output_truncated: false,
                        error_code: None,
                        error_message: None,
                        undo_record: output.undo_record,
                    }
                }
            }
            Err((error_code, error_message)) => {
                let (status, exit_code) = if matches!(
                    error_code,
                    ErrorCode::PolicyDenied | ErrorCode::PathValidationFailed
                ) {
                    (ExecutionStatus::Denied, None)
                } else {
                    (ExecutionStatus::Failed, Some(1))
                };
                ExecutionResult {
                    execution_id: execution_id.clone(),
                    request_id: request.request_id.clone(),
                    preview_id: decision.preview_id.clone(),
                    status,
                    started_at_utc,
                    finished_at_utc,
                    duration_ms,
                    exit_code,
                    payload: None,
                    output_truncated: false,
                    error_code: Some(error_code),
                    error_message: Some(error_message),
                    undo_record: None,
                }
            }
        };

        self.best_effort_audit(
            AuditStage::ExecutionFinished,
            &result.request_id,
            Some(result.preview_id.clone()),
            Some(result.execution_id.clone()),
            Some(policy.request_digest.clone()),
            &op_name,
            &result.status.to_string(),
            result.error_message.clone(),
        );

        result
    }

    fn execute_operation(
        &self,
        operation: &OperationType,
        policy: &PolicyCheckResult,
    ) -> Result<EngineOpOutput, (ErrorCode, String)> {
        match operation {
            OperationType::SystemMemoryStatus => {
                let stats = sysmon::get_memory_stats().map_err(sysmon_err)?;
                Ok(EngineOpOutput {
                    payload: wrap_object("memory", &stats)?,
                    undo_record: None,
                })
            }
            OperationType::SystemCpuStatus => {
                let stats = sysmon::get_cpu_stats().map_err(sysmon_err)?;
                Ok(EngineOpOutput {
                    payload: wrap_object("cpu", &stats)?,
                    undo_record: None,
                })
            }
            OperationType::SystemDiskStatus => {
                let disks = sysmon::get_disk_volumes().map_err(sysmon_err)?;
                Ok(EngineOpOutput {
                    payload: wrap_object("disks", &disks)?,
                    undo_record: None,
                })
            }
            OperationType::SystemNetworkStatus => {
                let network = sysmon::get_network_stats().map_err(sysmon_err)?;
                Ok(EngineOpOutput {
                    payload: wrap_object("network", &network)?,
                    undo_record: None,
                })
            }
            OperationType::SystemUptimeOsInfo => {
                let os_uptime = sysmon::get_os_uptime_info().map_err(sysmon_err)?;
                Ok(EngineOpOutput {
                    payload: wrap_object("os_uptime", &os_uptime)?,
                    undo_record: None,
                })
            }
            OperationType::SystemInfoSummary => {
                let summary = sysmon::get_system_summary().map_err(sysmon_err)?;
                Ok(EngineOpOutput {
                    payload: serde_json::to_value(summary)
                        .map_err(|err| (ErrorCode::InternalError, err.to_string()))?,
                    undo_record: None,
                })
            }
            OperationType::ListProcesses {
                name_filter,
                max_results,
            } => {
                let processes = sysmon::try_list_processes(name_filter.as_deref(), *max_results)
                    .map_err(sysmon_err)?;
                let count = processes.len();
                let payload = serde_json::to_value(serde_json::json!({
                    "processes": processes,
                    "count": count,
                }))
                .map_err(|err| (ErrorCode::InternalError, err.to_string()))?;
                Ok(EngineOpOutput {
                    payload,
                    undo_record: None,
                })
            }
            OperationType::ListDirectory {
                path,
                max_entries,
                include_hidden,
            } => {
                let listing = fs_ops::list_directory(
                    path,
                    *max_entries,
                    *include_hidden,
                    &self.policy_config,
                )
                .map_err(fs_ops::FsOpError::into_engine_err)?;
                Ok(EngineOpOutput {
                    payload: to_json_value(&listing)?,
                    undo_record: None,
                })
            }
            OperationType::FindFiles {
                root_path,
                name_pattern,
                extension,
                max_results,
            } => {
                let found = fs_ops::find_files(
                    root_path,
                    name_pattern.as_deref(),
                    extension.as_deref(),
                    *max_results,
                    &self.policy_config,
                )
                .map_err(fs_ops::FsOpError::into_engine_err)?;
                Ok(EngineOpOutput {
                    payload: to_json_value(&found)?,
                    undo_record: None,
                })
            }
            OperationType::GetFileMetadata { path } => {
                let meta = fs_ops::get_file_metadata(path, &self.policy_config)
                    .map_err(fs_ops::FsOpError::into_engine_err)?;
                Ok(EngineOpOutput {
                    payload: to_json_value(&meta)?,
                    undo_record: None,
                })
            }
            OperationType::ReadTextFile {
                path,
                max_bytes,
                offset,
            } => {
                let text = fs_ops::read_text_file(path, *max_bytes, *offset, &self.policy_config)
                    .map_err(fs_ops::FsOpError::into_engine_err)?;
                Ok(EngineOpOutput {
                    payload: to_json_value(&text)?,
                    undo_record: None,
                })
            }
            OperationType::CreateDirectory { path } => {
                let mut_res = fs_ops::create_directory(path, &self.policy_config)
                    .map_err(fs_ops::FsOpError::into_engine_err)?;
                Ok(EngineOpOutput {
                    payload: to_json_value(&mut_res)?,
                    undo_record: mut_res.undo_record,
                })
            }
            OperationType::RenameItem {
                source_path,
                new_name,
                conflict_policy,
            } => {
                let mut_res = fs_ops::rename_item(
                    source_path,
                    new_name,
                    *conflict_policy,
                    &self.policy_config,
                )
                .map_err(fs_ops::FsOpError::into_engine_err)?;
                Ok(EngineOpOutput {
                    payload: to_json_value(&mut_res)?,
                    undo_record: mut_res.undo_record,
                })
            }
            OperationType::CopyItem {
                source_path,
                dest_path,
                conflict_policy,
            } => {
                let mut_res = fs_ops::copy_item(
                    source_path,
                    dest_path,
                    *conflict_policy,
                    &self.policy_config,
                )
                .map_err(fs_ops::FsOpError::into_engine_err)?;
                Ok(EngineOpOutput {
                    payload: to_json_value(&mut_res)?,
                    undo_record: mut_res.undo_record,
                })
            }
            OperationType::MoveItem {
                source_path,
                dest_path,
                conflict_policy,
            } => {
                let mut_res = fs_ops::move_item(
                    source_path,
                    dest_path,
                    *conflict_policy,
                    &self.policy_config,
                )
                .map_err(fs_ops::FsOpError::into_engine_err)?;
                Ok(EngineOpOutput {
                    payload: to_json_value(&mut_res)?,
                    undo_record: mut_res.undo_record,
                })
            }
            OperationType::OrganizeByCategory {
                root_path,
                conflict_policy,
            } => {
                let mut_res = fs_ops::organize_by_category(
                    root_path,
                    *conflict_policy,
                    Some(&policy.planned_diffs),
                    &self.policy_config,
                )
                .map_err(fs_ops::FsOpError::into_engine_err)?;
                Ok(EngineOpOutput {
                    payload: to_json_value(&mut_res)?,
                    undo_record: mut_res.undo_record,
                })
            }
            OperationType::MoveToRecycleBin { paths } => {
                let recycled = fs_ops::move_to_recycle_bin(paths, &self.policy_config)
                    .map_err(fs_ops::FsOpError::into_engine_err)?;
                Ok(EngineOpOutput {
                    payload: to_json_value(&recycled)?,
                    undo_record: None,
                })
            }
            OperationType::UndoOperation { undo_id } => self.execute_undo_by_id(undo_id),
            OperationType::LaunchApplication { app, target_path } => {
                let launch_res = app_launch::launch_application(
                    *app,
                    target_path.as_deref(),
                    &self.policy_config,
                )
                .map_err(app_launch::AppLaunchError::into_engine_err)?;
                Ok(EngineOpOutput {
                    payload: to_json_value(&launch_res)?,
                    undo_record: None,
                })
            }
            OperationType::RunAllowlistedTool { .. } => Err((
                ErrorCode::InternalError,
                "RunAllowlistedTool must be dispatched through execute_allowlisted_tool_op."
                    .to_owned(),
            )),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn execute_allowlisted_tool_op(
        &self,
        tool: AllowlistedToolId,
        args: &[String],
        policy: &PolicyCheckResult,
        request_id: &str,
        preview_id: &str,
        execution_id: &str,
        started_at_utc: String,
        timer: &Instant,
    ) -> ExecutionResult {
        let op_uuid = Uuid::parse_str(execution_id).unwrap_or_else(|_| Uuid::new_v4());
        let cancel_handle = CancellationHandle::new(op_uuid);

        struct CancellationCleanup<'a> {
            store: &'a Mutex<HashMap<String, CancellationHandle>>,
            keys: [String; 2],
        }

        impl Drop for CancellationCleanup<'_> {
            fn drop(&mut self) {
                if let Ok(mut guard) = self.store.lock() {
                    for key in &self.keys {
                        guard.remove(key);
                    }
                }
            }
        }

        if let Ok(mut guard) = self.active_cancellations.lock() {
            guard.insert(preview_id.to_owned(), cancel_handle.clone());
            guard.insert(execution_id.to_owned(), cancel_handle.clone());
        }
        let _cleanup = CancellationCleanup {
            store: &self.active_cancellations,
            keys: [preview_id.to_owned(), execution_id.to_owned()],
        };

        let tool_req = ToolExecutionRequest {
            tool,
            args: args.to_vec(),
            timeout_ms: policy.effective_timeout_ms,
            max_output_bytes: policy.effective_max_output_bytes,
        };

        let exec_res = executor::execute_allowlisted_tool(&tool_req, &cancel_handle);
        let duration_ms = elapsed_ms(timer);
        let finished_at_utc = self.now_utc_string();

        match exec_res {
            Ok(bounded) => {
                let payload = serde_json::to_value(&bounded).ok();
                let (status, error_code, error_message) = match bounded.outcome {
                    ExecutionOutcome::Succeeded => (ExecutionStatus::Succeeded, None, None),
                    ExecutionOutcome::Failed => (
                        ExecutionStatus::Failed,
                        Some(ErrorCode::IoFailed),
                        Some(format!(
                            "Tool `{}` exited with status {:?} (recovery: {:?}).",
                            bounded.tool.as_str(),
                            bounded.exit_code,
                            bounded.recovery
                        )),
                    ),
                    ExecutionOutcome::TimedOut => (
                        ExecutionStatus::TimedOut,
                        Some(ErrorCode::TimedOut),
                        Some(format!(
                            "Tool `{}` timed out after {} ms (recovery: {:?}).",
                            bounded.tool.as_str(),
                            bounded.duration_ms,
                            bounded.recovery
                        )),
                    ),
                    ExecutionOutcome::Cancelled => (
                        ExecutionStatus::RejectedOrCancelled,
                        Some(ErrorCode::UserCancelled),
                        Some(format!(
                            "Tool `{}` was cancelled (recovery: {:?}).",
                            bounded.tool.as_str(),
                            bounded.recovery
                        )),
                    ),
                    ExecutionOutcome::OutputTruncated => (
                        ExecutionStatus::OutputTruncated,
                        Some(ErrorCode::OutputLimitExceeded),
                        Some(format!(
                            "Tool `{}` output exceeded max_output_bytes ({}) and was truncated (recovery: {:?}).",
                            bounded.tool.as_str(),
                            policy.effective_max_output_bytes,
                            bounded.recovery
                        )),
                    ),
                };

                ExecutionResult {
                    execution_id: execution_id.to_owned(),
                    request_id: request_id.to_owned(),
                    preview_id: preview_id.to_owned(),
                    status,
                    started_at_utc,
                    finished_at_utc,
                    duration_ms,
                    exit_code: bounded.exit_code,
                    payload,
                    output_truncated: bounded.output_truncated,
                    error_code,
                    error_message,
                    undo_record: None,
                }
            }
            Err(err) => {
                let (status, error_code) = match err {
                    ExecutorError::InvalidArgument(_) => {
                        (ExecutionStatus::Denied, ErrorCode::PolicyDenied)
                    }
                    ExecutorError::SpawnFailed(_) => (ExecutionStatus::Failed, ErrorCode::IoFailed),
                    ExecutorError::JobObjectFailed(_) => {
                        (ExecutionStatus::Failed, ErrorCode::InternalError)
                    }
                };
                ExecutionResult {
                    execution_id: execution_id.to_owned(),
                    request_id: request_id.to_owned(),
                    preview_id: preview_id.to_owned(),
                    status,
                    started_at_utc,
                    finished_at_utc,
                    duration_ms,
                    exit_code: Some(1),
                    payload: None,
                    output_truncated: false,
                    error_code: Some(error_code),
                    error_message: Some(err.to_string()),
                    undo_record: None,
                }
            }
        }
    }

    fn lookup_available_undo(&self, undo_id: &str) -> Result<UndoRecord, String> {
        let guard = self
            .undo_store
            .lock()
            .map_err(|_| "UndoStore mutex poisoned.".to_owned())?;
        let Some(record) = guard.get(undo_id) else {
            return Err(format!("Unknown undo_id `{undo_id}`."));
        };
        if record.state != UndoState::Available {
            return Err(format!(
                "UndoRecord `{undo_id}` is not available (current state: {}).",
                record.state
            ));
        }
        Ok(record.clone())
    }

    fn store_undo_record(&self, record: UndoRecord) {
        if let Ok(mut guard) = self.undo_store.lock() {
            guard.insert(record.undo_id.clone(), record);
        }
    }

    fn execute_undo_by_id(&self, undo_id: &str) -> Result<EngineOpOutput, (ErrorCode, String)> {
        // Atomically claim the Available undo record before running filesystem I/O
        // so two concurrent approvals cannot double-execute the same undo_id.
        let mut record = {
            let mut guard = self.undo_store.lock().map_err(|_| {
                (
                    ErrorCode::InternalError,
                    "UndoStore mutex poisoned.".to_owned(),
                )
            })?;
            let Some(existing) = guard.remove(undo_id) else {
                return Err((
                    ErrorCode::UndoFailed,
                    format!("Unknown or already-in-flight undo_id `{undo_id}`."),
                ));
            };
            if existing.state != UndoState::Available {
                let state = existing.state;
                guard.insert(undo_id.to_owned(), existing);
                return Err((
                    ErrorCode::UndoFailed,
                    format!("UndoRecord `{undo_id}` is not available (state: {state})."),
                ));
            }
            existing
        };

        match fs_ops::execute_undo(&record, &self.policy_config) {
            Ok(undo_res) => {
                record.state = undo_res.new_state;
                self.store_undo_record(record.clone());
                Ok(EngineOpOutput {
                    payload: to_json_value(&undo_res)?,
                    undo_record: Some(record),
                })
            }
            Err(err) => {
                // Restore the unclaimed Available record if undo failed safely.
                self.store_undo_record(record);
                Err(err.into_engine_err())
            }
        }
    }

    fn handle_approval_failure(
        &self,
        failure: ApprovalFailure,
        execution_id: String,
        started_at_utc: String,
        duration_ms: u64,
    ) -> ExecutionResult {
        let finished_at_utc = self.now_utc_string();

        match failure {
            ApprovalFailure::Rejected {
                preview_id,
                request_id,
                request_digest,
                operation,
                reason,
            } => {
                self.best_effort_audit(
                    AuditStage::ApprovalRejected,
                    &request_id,
                    Some(preview_id.clone()),
                    Some(execution_id.clone()),
                    Some(request_digest),
                    &operation,
                    "RejectedOrCancelled",
                    Some(reason.clone()),
                );
                ExecutionResult {
                    execution_id,
                    request_id,
                    preview_id,
                    status: ExecutionStatus::RejectedOrCancelled,
                    started_at_utc,
                    finished_at_utc,
                    duration_ms,
                    exit_code: None,
                    payload: None,
                    output_truncated: false,
                    error_code: Some(ErrorCode::UserRejected),
                    error_message: Some(reason),
                    undo_record: None,
                }
            }
            ApprovalFailure::Cancelled {
                preview_id,
                request_id,
                request_digest,
                operation,
                reason,
            } => {
                self.best_effort_audit(
                    AuditStage::ApprovalCancelled,
                    &request_id,
                    Some(preview_id.clone()),
                    Some(execution_id.clone()),
                    Some(request_digest),
                    &operation,
                    "RejectedOrCancelled",
                    Some(reason.clone()),
                );
                ExecutionResult {
                    execution_id,
                    request_id,
                    preview_id,
                    status: ExecutionStatus::RejectedOrCancelled,
                    started_at_utc,
                    finished_at_utc,
                    duration_ms,
                    exit_code: None,
                    payload: None,
                    output_truncated: false,
                    error_code: Some(ErrorCode::UserCancelled),
                    error_message: Some(reason),
                    undo_record: None,
                }
            }
            ApprovalFailure::Invalidated {
                preview_id,
                request_id,
                request_digest,
                operation,
                reason,
            } => {
                let req_id = request_id.unwrap_or_else(|| "unknown".to_owned());
                let op_name = operation.unwrap_or_else(|| "unknown".to_owned());
                self.best_effort_audit(
                    AuditStage::ApprovalInvalidated,
                    &req_id,
                    Some(preview_id.clone()),
                    Some(execution_id.clone()),
                    Some(request_digest),
                    &op_name,
                    "Denied",
                    Some(reason.clone()),
                );
                ExecutionResult {
                    execution_id,
                    request_id: req_id,
                    preview_id,
                    status: ExecutionStatus::Denied,
                    started_at_utc,
                    finished_at_utc,
                    duration_ms,
                    exit_code: None,
                    payload: None,
                    output_truncated: false,
                    error_code: Some(ErrorCode::ApprovalInvalidated),
                    error_message: Some(reason),
                    undo_record: None,
                }
            }
            ApprovalFailure::PolicyDenied {
                preview_id,
                request_id,
                request_digest,
                operation,
                reason,
            } => {
                self.best_effort_audit(
                    AuditStage::PolicyDenied,
                    &request_id,
                    Some(preview_id.clone()),
                    Some(execution_id.clone()),
                    Some(request_digest),
                    &operation,
                    "Denied",
                    Some(reason.clone()),
                );
                ExecutionResult {
                    execution_id,
                    request_id,
                    preview_id,
                    status: ExecutionStatus::Denied,
                    started_at_utc,
                    finished_at_utc,
                    duration_ms,
                    exit_code: None,
                    payload: None,
                    output_truncated: false,
                    error_code: Some(ErrorCode::PolicyDenied),
                    error_message: Some(reason),
                    undo_record: None,
                }
            }
            ApprovalFailure::Internal { preview_id, reason } => ExecutionResult {
                execution_id,
                request_id: "unknown".to_owned(),
                preview_id,
                status: ExecutionStatus::Failed,
                started_at_utc,
                finished_at_utc,
                duration_ms,
                exit_code: Some(1),
                payload: None,
                output_truncated: false,
                error_code: Some(ErrorCode::InternalError),
                error_message: Some(reason),
                undo_record: None,
            },
        }
    }

    fn now_utc_string(&self) -> String {
        let now: DateTime<Utc> = (self.clock)();
        now.to_rfc3339_opts(SecondsFormat::Secs, true)
    }

    #[allow(clippy::too_many_arguments)]
    fn record_audit(
        &self,
        stage: AuditStage,
        request_id: &str,
        preview_id: Option<String>,
        execution_id: Option<String>,
        request_digest: Option<String>,
        operation: &str,
        status: &str,
        detail: Option<String>,
    ) -> Result<(), crate::audit::AuditError> {
        let event = AuditEvent {
            event_id: Uuid::new_v4().to_string(),
            timestamp_utc: self.now_utc_string(),
            stage,
            request_id: request_id.to_owned(),
            preview_id,
            execution_id,
            request_digest,
            operation: operation.to_owned(),
            status: status.to_owned(),
            detail,
            prev_event_hash: String::new(),
        };
        self.audit.log_event(event)
    }

    #[allow(clippy::too_many_arguments)]
    fn best_effort_audit(
        &self,
        stage: AuditStage,
        request_id: &str,
        preview_id: Option<String>,
        execution_id: Option<String>,
        request_digest: Option<String>,
        operation: &str,
        status: &str,
        detail: Option<String>,
    ) {
        let _ = self.record_audit(
            stage,
            request_id,
            preview_id,
            execution_id,
            request_digest,
            operation,
            status,
            detail,
        );
    }
}

impl Default for SentinelEngine {
    fn default() -> Self {
        Self::new()
    }
}

fn elapsed_ms(timer: &Instant) -> u64 {
    u64::try_from(timer.elapsed().as_millis()).unwrap_or(u64::MAX)
}

fn to_json_value<T: Serialize>(value: &T) -> Result<serde_json::Value, (ErrorCode, String)> {
    serde_json::to_value(value).map_err(|err| (ErrorCode::InternalError, err.to_string()))
}

fn wrap_object<T: Serialize>(
    key: &str,
    value: &T,
) -> Result<serde_json::Value, (ErrorCode, String)> {
    let inner = to_json_value(value)?;
    let mut map = serde_json::Map::new();
    map.insert(key.to_owned(), inner);
    Ok(serde_json::Value::Object(map))
}

fn sysmon_err(err: sysmon::SysmonError) -> (ErrorCode, String) {
    (ErrorCode::SysmonFailed, err.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn engine_is_send_and_sync() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<SentinelEngine>();
    }
}
