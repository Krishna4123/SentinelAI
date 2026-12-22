use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};

use chrono::{DateTime, Duration, Utc};
use sentinelai_core::approval::DEFAULT_APPROVAL_TTL_SECS;
use sentinelai_core::audit::{AuditLogger, rotated_path};
use sentinelai_core::contracts::{
    AllowlistedAppId, AllowlistedToolId, AuditEvent, AuditStage, ConflictPolicy, DecisionKind,
    ErrorCode, ExecutionStatus, OperationPreview, OperationRequest, OperationType,
    PermissionDecision, RequestSource, RiskLevel, UndoState,
};
use sentinelai_core::engine::SentinelEngine;
use sentinelai_core::policy::PolicyConfig;
use sha2::{Digest, Sha256};
use uuid::Uuid;

struct TempAuditDir {
    dir: PathBuf,
}

impl TempAuditDir {
    fn new(label: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("sentinelai_it_{label}_{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).expect("should create temp audit directory");
        Self { dir }
    }

    fn log_path(&self) -> PathBuf {
        self.dir.join("audit.jsonl")
    }
}

impl Drop for TempAuditDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn make_request(operation: OperationType) -> OperationRequest {
    OperationRequest {
        request_id: format!("req-{}", Uuid::new_v4()),
        created_at_utc: "2026-12-15T15:30:00Z".to_owned(),
        source: RequestSource::UserCli,
        user_intent_summary: "Inspect host telemetry".to_owned(),
        operation,
        timeout_ms: 5_000,
        max_output_bytes: 65_536,
    }
}

fn approve_preview(preview: &OperationPreview) -> PermissionDecision {
    PermissionDecision {
        preview_id: preview.preview_id.clone(),
        request_digest: preview.request_digest.clone(),
        approval_nonce: preview
            .approval_nonce
            .clone()
            .expect("allowed preview must carry an approval_nonce"),
        decision: DecisionKind::Approved,
        reason: None,
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(digest.len() * 2);
    for b in digest {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

#[test]
fn approved_telemetry_operations_execute_real_sysmon_apis() {
    let temp = TempAuditDir::new("telemetry");
    let engine = SentinelEngine::with_config(temp.log_path(), DEFAULT_APPROVAL_TTL_SECS);

    let operations = [
        ("memory", OperationType::SystemMemoryStatus),
        ("cpu", OperationType::SystemCpuStatus),
        ("disks", OperationType::SystemDiskStatus),
        ("network", OperationType::SystemNetworkStatus),
        ("os_uptime", OperationType::SystemUptimeOsInfo),
        (
            "processes",
            OperationType::ListProcesses {
                name_filter: None,
                max_results: 5,
            },
        ),
    ];

    for (expected_key, op) in operations {
        let preview = engine.preview_request(make_request(op));
        assert!(preview.policy_allowed);
        assert!(preview.approval_nonce.is_some());

        let result = engine.execute_with_decision(approve_preview(&preview));
        assert_eq!(
            result.status,
            ExecutionStatus::Succeeded,
            "op={expected_key} failed: {result:?}"
        );
        assert_eq!(result.exit_code, Some(0));
        assert!(!result.output_truncated);
        assert!(result.error_code.is_none());

        let payload = result.payload.expect("succeeded execution returns payload");
        let obj = payload.as_object().expect("payload must be a JSON object");
        assert!(
            obj.contains_key(expected_key),
            "expected key `{expected_key}` in payload {obj:?}"
        );
    }

    let summary_preview = engine.preview_request(make_request(OperationType::SystemInfoSummary));
    assert!(summary_preview.policy_allowed);
    let summary_result = engine.execute_with_decision(approve_preview(&summary_preview));
    assert_eq!(summary_result.status, ExecutionStatus::Succeeded);
    let summary_payload = summary_result.payload.expect("summary payload");
    let summary_obj = summary_payload.as_object().expect("summary JSON object");
    for key in ["memory", "cpu", "disks", "network", "os_uptime"] {
        assert!(summary_obj.contains_key(key));
    }
}

#[test]
fn explicit_rejection_and_cancellation_prevent_execution_and_consume_preview() {
    let temp = TempAuditDir::new("reject_cancel");
    let engine = SentinelEngine::with_config(temp.log_path(), DEFAULT_APPROVAL_TTL_SECS);

    for (kind, expected_code) in [
        (DecisionKind::Rejected, ErrorCode::UserRejected),
        (DecisionKind::Cancelled, ErrorCode::UserCancelled),
    ] {
        let preview = engine.preview_request(make_request(OperationType::SystemMemoryStatus));
        assert!(preview.policy_allowed);
        let nonce = preview.approval_nonce.clone().expect("nonce");

        let denied = engine.execute_with_decision(PermissionDecision {
            preview_id: preview.preview_id.clone(),
            request_digest: preview.request_digest.clone(),
            approval_nonce: nonce.clone(),
            decision: kind,
            reason: Some(format!("User chose {kind}")),
        });
        assert_eq!(denied.status, ExecutionStatus::RejectedOrCancelled);
        assert_eq!(denied.error_code, Some(expected_code));
        assert!(denied.payload.is_none());
        assert!(denied.exit_code.is_none());

        // Attempting to approve the already-rejected/cancelled preview later must fail.
        let retry = engine.execute_with_decision(PermissionDecision {
            preview_id: preview.preview_id,
            request_digest: preview.request_digest,
            approval_nonce: nonce,
            decision: DecisionKind::Approved,
            reason: None,
        });
        assert_eq!(retry.status, ExecutionStatus::Denied);
        assert_eq!(retry.error_code, Some(ErrorCode::ApprovalInvalidated));
        assert!(retry.payload.is_none());
    }
}

#[test]
fn unknown_and_malformed_json_requests_are_denied_by_default() {
    let temp = TempAuditDir::new("malformed");
    let engine = SentinelEngine::with_config(temp.log_path(), DEFAULT_APPROVAL_TTL_SECS);

    let valid_json = r#"{
        "request_id": "req-json-1",
        "created_at_utc": "2026-12-15T15:30:00Z",
        "source": {"kind": "user_cli"},
        "user_intent_summary": "Check RAM",
        "operation": {"operation": "get_memory_info", "parameters": {}}
    }"#;
    let valid_preview = engine
        .preview_json(valid_json)
        .expect("canonical get_memory_info JSON should deserialize");
    assert!(valid_preview.policy_allowed);

    let unknown_op = r#"{
        "request_id": "req-json-2",
        "created_at_utc": "2026-12-15T15:30:00Z",
        "source": {"kind": "model_proposal", "model_id": "qwen2.5", "prompt_hash": "abc"},
        "user_intent_summary": "Run shell",
        "operation": {"operation": "run_powershell", "parameters": {"script": "Get-Process"}}
    }"#;
    assert!(engine.preview_json(unknown_op).is_err());

    let extra_param = r#"{
        "request_id": "req-json-3",
        "created_at_utc": "2026-12-15T15:30:00Z",
        "source": {"kind": "desktop_ui"},
        "user_intent_summary": "Memory",
        "operation": {"operation": "get_memory_info", "parameters": {"unexpected": 1}}
    }"#;
    assert!(engine.preview_json(extra_param).is_err());

    assert!(engine.preview_json("{not valid json").is_err());
}

#[test]
fn invalid_list_processes_arguments_are_denied_and_cannot_execute() {
    let temp = TempAuditDir::new("invalid_args");
    let engine = SentinelEngine::with_config(temp.log_path(), DEFAULT_APPROVAL_TTL_SECS);

    let invalid_ops = [
        OperationType::ListProcesses {
            name_filter: None,
            max_results: 0,
        },
        OperationType::ListProcesses {
            name_filter: None,
            max_results: 201,
        },
        OperationType::ListProcesses {
            name_filter: Some("proc\0name".to_owned()),
            max_results: 10,
        },
        OperationType::ListProcesses {
            name_filter: Some("proc\nname".to_owned()),
            max_results: 10,
        },
        OperationType::ListProcesses {
            name_filter: Some("x".repeat(129)),
            max_results: 10,
        },
    ];

    for op in invalid_ops {
        let preview = engine.preview_request(make_request(op));
        assert!(!preview.policy_allowed);
        assert!(preview.denial_reason.is_some());
        assert!(preview.approval_nonce.is_none());

        // Even if someone tries to forge an approval for the denied preview_id, execution is blocked.
        let forged = engine.execute_with_decision(PermissionDecision {
            preview_id: preview.preview_id,
            request_digest: preview.request_digest,
            approval_nonce: "forged-nonce".to_owned(),
            decision: DecisionKind::Approved,
            reason: None,
        });
        assert_eq!(forged.status, ExecutionStatus::Denied);
        assert_eq!(forged.error_code, Some(ErrorCode::ApprovalInvalidated));
        assert!(forged.payload.is_none());
    }
}

#[test]
fn tampered_digest_wrong_nonce_and_replay_invalidate_approval() {
    let temp = TempAuditDir::new("tamper_replay");
    let engine = SentinelEngine::with_config(temp.log_path(), DEFAULT_APPROVAL_TTL_SECS);

    // 1. Tampered request_digest
    let p1 = engine.preview_request(make_request(OperationType::SystemMemoryStatus));
    let mut bad_digest = approve_preview(&p1);
    bad_digest.request_digest = "0".repeat(64);
    let r1 = engine.execute_with_decision(bad_digest);
    assert_eq!(r1.status, ExecutionStatus::Denied);
    assert_eq!(r1.error_code, Some(ErrorCode::ApprovalInvalidated));
    assert!(r1.payload.is_none());

    // 2. Wrong approval_nonce
    let p2 = engine.preview_request(make_request(OperationType::SystemDiskStatus));
    let mut bad_nonce = approve_preview(&p2);
    bad_nonce.approval_nonce = Uuid::new_v4().to_string();
    let r2 = engine.execute_with_decision(bad_nonce);
    assert_eq!(r2.status, ExecutionStatus::Denied);
    assert_eq!(r2.error_code, Some(ErrorCode::ApprovalInvalidated));
    assert!(r2.payload.is_none());

    // 3. Replayed valid approval (first succeeds, second returns ApprovalInvalidated)
    let p3 = engine.preview_request(make_request(OperationType::SystemUptimeOsInfo));
    let decision = approve_preview(&p3);
    let first = engine.execute_with_decision(decision.clone());
    assert_eq!(first.status, ExecutionStatus::Succeeded);
    let replay = engine.execute_with_decision(decision);
    assert_eq!(replay.status, ExecutionStatus::Denied);
    assert_eq!(replay.error_code, Some(ErrorCode::ApprovalInvalidated));
    assert!(replay.payload.is_none());
}

#[test]
fn expired_ttl_returns_approval_invalidated_without_sleeping() {
    let temp = TempAuditDir::new("expired_ttl");
    let elapsed_secs = Arc::new(AtomicI64::new(0));
    let elapsed_clone = Arc::clone(&elapsed_secs);
    let base = DateTime::parse_from_rfc3339("2026-12-15T15:00:00Z")
        .expect("valid RFC3339")
        .with_timezone(&Utc);

    let engine = SentinelEngine::with_clock(
        temp.log_path(),
        60,
        Arc::new(move || base + Duration::seconds(elapsed_clone.load(Ordering::SeqCst))),
    );

    let preview = engine.preview_request(make_request(OperationType::SystemMemoryStatus));
    assert!(preview.policy_allowed);

    elapsed_secs.store(61, Ordering::SeqCst);

    let expired_res = engine.execute_with_decision(approve_preview(&preview));
    assert_eq!(expired_res.status, ExecutionStatus::Denied);
    assert_eq!(expired_res.error_code, Some(ErrorCode::ApprovalInvalidated));
    assert!(expired_res.payload.is_none());
}

#[test]
fn audit_jsonl_is_hash_chained_redacts_secrets_and_rotates() {
    let temp = TempAuditDir::new("audit_chain");
    let engine = SentinelEngine::with_config(temp.log_path(), DEFAULT_APPROVAL_TTL_SECS);

    let preview = engine.preview_request(make_request(OperationType::SystemMemoryStatus));
    let mut decision = approve_preview(&preview);
    decision.reason = Some(
        "Bearer sk-secret-token API_KEY=ak-123 TOKEN=tok-456 SECRET=sec-789 PASSWORD=pw-000"
            .to_owned(),
    );
    let result = engine.execute_with_decision(decision);
    assert_eq!(result.status, ExecutionStatus::Succeeded);

    let contents = fs::read_to_string(temp.log_path()).expect("audit.jsonl should exist");
    for secret in ["sk-secret-token", "ak-123", "tok-456", "sec-789", "pw-000"] {
        assert!(
            !contents.contains(secret),
            "secret `{secret}` leaked to audit log!"
        );
    }

    let lines: Vec<&str> = contents.lines().filter(|l| !l.trim().is_empty()).collect();
    assert!(
        lines.len() >= 4,
        "expected preview + grant + start + finish"
    );

    let mut expected_prev_hash = "0".repeat(64);
    for line in lines {
        let parsed: AuditEvent = serde_json::from_str(line).expect("valid audit JSONL line");
        assert_eq!(parsed.prev_event_hash, expected_prev_hash);
        expected_prev_hash = sha256_hex(line.as_bytes());
    }

    // Verify rotation cap directly via AuditLogger::with_rotation
    let rot_dir = TempAuditDir::new("audit_rotation");
    let rot_path = rot_dir.log_path();
    let logger = AuditLogger::with_rotation(rot_path.clone(), 280, 3);
    for i in 0..15 {
        logger
            .log_event(AuditEvent {
                event_id: format!("evt-{i}"),
                timestamp_utc: "2026-12-15T15:30:00Z".to_owned(),
                stage: AuditStage::ExecutionFinished,
                request_id: format!("req-{i}"),
                preview_id: Some(format!("prev-{i}")),
                execution_id: Some(format!("exec-{i}")),
                request_digest: Some("a".repeat(64)),
                operation: "get_memory_info".to_owned(),
                status: "Succeeded".to_owned(),
                detail: Some("Bearer supersecret123".to_owned()),
                prev_event_hash: String::new(),
            })
            .expect("rotation log write should succeed");
    }

    assert!(rot_path.exists());
    assert!(rotated_path(&rot_path, 1).exists());
    assert!(rotated_path(&rot_path, 2).exists());
    assert!(rotated_path(&rot_path, 3).exists());
    assert!(!rotated_path(&rot_path, 4).exists());
}

#[test]
fn approved_filesystem_and_undo_pipeline_executes_and_reverts_cleanly() {
    let temp = TempAuditDir::new("m3_fs_undo");
    let workspace = temp.dir.join("workspace");
    fs::create_dir_all(&workspace).expect("create workspace dir");
    let engine = SentinelEngine::with_policy(
        temp.log_path(),
        DEFAULT_APPROVAL_TTL_SECS,
        PolicyConfig::with_roots(vec![workspace.clone()]),
    );

    // 1. Create directory
    let sub_dir = workspace.join("project");
    let mkdir_prev = engine.preview_request(make_request(OperationType::CreateDirectory {
        path: sub_dir.to_string_lossy().into_owned(),
    }));
    assert!(mkdir_prev.policy_allowed);
    assert_eq!(mkdir_prev.planned_diffs.len(), 1);
    assert!(mkdir_prev.planned_diffs[0].reversible_via_undo);
    let mkdir_res = engine.execute_with_decision(approve_preview(&mkdir_prev));
    assert_eq!(mkdir_res.status, ExecutionStatus::Succeeded);
    assert!(sub_dir.is_dir());
    let mkdir_undo_id = mkdir_res
        .undo_record
        .expect("create_directory emits undo_record")
        .undo_id;

    // 2. Write a seed file, copy it, read it, organize by category, then undo
    let src_file = workspace.join("notes.txt");
    fs::write(&src_file, "SentinelAI Milestone 3 notes").expect("write notes.txt");
    let copied_file = sub_dir.join("notes_copy.txt");

    let copy_prev = engine.preview_request(make_request(OperationType::CopyItem {
        source_path: src_file.to_string_lossy().into_owned(),
        dest_path: copied_file.to_string_lossy().into_owned(),
        conflict_policy: ConflictPolicy::FailIfExists,
    }));
    assert!(copy_prev.policy_allowed);
    let copy_res = engine.execute_with_decision(approve_preview(&copy_prev));
    assert_eq!(copy_res.status, ExecutionStatus::Succeeded);
    assert!(copied_file.is_file());
    let copy_undo_id = copy_res
        .undo_record
        .expect("copy_item emits undo_record")
        .undo_id;

    let read_prev = engine.preview_request(make_request(OperationType::ReadTextFile {
        path: copied_file.to_string_lossy().into_owned(),
        max_bytes: 1024,
        offset: 0,
    }));
    assert!(read_prev.policy_allowed);
    let read_res = engine.execute_with_decision(approve_preview(&read_prev));
    assert_eq!(read_res.status, ExecutionStatus::Succeeded);
    let read_payload = read_res.payload.expect("read payload");
    assert_eq!(
        read_payload.get("content").and_then(|v| v.as_str()),
        Some("SentinelAI Milestone 3 notes")
    );

    // 3. Organize top-level files in workspace
    let org_prev = engine.preview_request(make_request(OperationType::OrganizeByCategory {
        root_path: workspace.to_string_lossy().into_owned(),
        conflict_policy: ConflictPolicy::FailIfExists,
    }));
    assert!(org_prev.policy_allowed);
    assert_eq!(org_prev.planned_diffs.len(), 1);
    let org_res = engine.execute_with_decision(approve_preview(&org_prev));
    assert_eq!(org_res.status, ExecutionStatus::Succeeded);
    let organized_file = workspace.join("Documents").join("notes.txt");
    assert!(organized_file.is_file());
    assert!(!src_file.exists());
    let org_undo_id = org_res
        .undo_record
        .expect("organize_by_category emits undo_record")
        .undo_id;

    // 4. Undo organize_by_category -> CopyItem -> CreateDirectory
    for undo_id in [&org_undo_id, &copy_undo_id, &mkdir_undo_id] {
        let undo_prev = engine.preview_request(make_request(OperationType::UndoOperation {
            undo_id: undo_id.clone(),
        }));
        assert!(undo_prev.policy_allowed, "undo {undo_id} should be allowed");
        let undo_res = engine.execute_with_decision(approve_preview(&undo_prev));
        assert_eq!(undo_res.status, ExecutionStatus::Succeeded);
        let updated = undo_res.undo_record.expect("undo returns updated record");
        assert_eq!(updated.state, UndoState::Applied);
    }

    assert!(src_file.is_file());
    assert!(!organized_file.exists());
    assert!(!copied_file.exists());
    assert!(!sub_dir.exists());

    // Replaying an already-applied undo_id must be denied at preview time
    let replay_undo_prev = engine.preview_request(make_request(OperationType::UndoOperation {
        undo_id: org_undo_id,
    }));
    assert!(!replay_undo_prev.policy_allowed);
    assert!(replay_undo_prev.approval_nonce.is_none());
}

#[test]
fn rejected_filesystem_mutation_never_touches_disk() {
    let temp = TempAuditDir::new("m3_reject");
    let workspace = temp.dir.join("workspace");
    fs::create_dir_all(&workspace).expect("create workspace dir");
    let engine = SentinelEngine::with_policy(
        temp.log_path(),
        DEFAULT_APPROVAL_TTL_SECS,
        PolicyConfig::with_roots(vec![workspace.clone()]),
    );

    let new_dir = workspace.join("should_not_exist");
    let prev = engine.preview_request(make_request(OperationType::CreateDirectory {
        path: new_dir.to_string_lossy().into_owned(),
    }));
    assert!(prev.policy_allowed);

    let rejected = engine.execute_with_decision(PermissionDecision {
        preview_id: prev.preview_id,
        request_digest: prev.request_digest,
        approval_nonce: prev.approval_nonce.expect("nonce"),
        decision: DecisionKind::Rejected,
        reason: Some("Declined folder creation".to_owned()),
    });
    assert_eq!(rejected.status, ExecutionStatus::RejectedOrCancelled);
    assert!(!new_dir.exists());
}

#[test]
fn unsafe_windows_paths_and_ntfs_junction_denied_by_engine() {
    let temp = TempAuditDir::new("m3_paths");
    let workspace = temp.dir.join("workspace");
    let real_outside = temp.dir.join("outside_secret");
    let junction = workspace.join("linked_dir");
    fs::create_dir_all(&workspace).expect("create workspace");
    fs::create_dir_all(&real_outside).expect("create outside_secret");
    fs::write(workspace.join(".env"), "SECRET=123").expect("write .env");

    let status = Command::new("cmd")
        .args([
            "/C",
            "mklink",
            "/J",
            &junction.to_string_lossy(),
            &real_outside.to_string_lossy(),
        ])
        .status()
        .expect("run mklink /J");
    assert!(status.success());

    let engine = SentinelEngine::with_policy(
        temp.log_path(),
        DEFAULT_APPROVAL_TTL_SECS,
        PolicyConfig::with_roots(vec![workspace.clone()]),
    );

    let blocked_paths = [
        r"C:\Windows\System32\drivers\etc\hosts".to_owned(),
        workspace.join(".env").to_string_lossy().into_owned(),
        format!(r"{}\..\outside_secret", workspace.display()),
        junction.to_string_lossy().into_owned(),
    ];

    for bad_path in blocked_paths {
        let prev = engine.preview_request(make_request(OperationType::GetFileMetadata {
            path: bad_path.clone(),
        }));
        assert!(!prev.policy_allowed, "path `{bad_path}` must be denied");
        assert!(prev.approval_nonce.is_none());
    }
}

#[test]
fn toctou_conflict_drift_between_preview_and_execution_is_blocked() {
    let temp = TempAuditDir::new("m3_toctou");
    let workspace = temp.dir.join("workspace");
    fs::create_dir_all(&workspace).expect("create workspace");
    let src = workspace.join("a.txt");
    let dst = workspace.join("b.txt");
    fs::write(&src, "source content").expect("write a.txt");

    let engine = SentinelEngine::with_policy(
        temp.log_path(),
        DEFAULT_APPROVAL_TTL_SECS,
        PolicyConfig::with_roots(vec![workspace.clone()]),
    );

    let prev = engine.preview_request(make_request(OperationType::CopyItem {
        source_path: src.to_string_lossy().into_owned(),
        dest_path: dst.to_string_lossy().into_owned(),
        conflict_policy: ConflictPolicy::FailIfExists,
    }));
    assert!(prev.policy_allowed);

    // Simulate TOCTOU race: destination appears after preview but before execution.
    fs::write(&dst, "preexisting target").expect("write colliding destination");

    let result = engine.execute_with_decision(approve_preview(&prev));
    assert_eq!(result.status, ExecutionStatus::Denied);
    assert_eq!(result.error_code, Some(ErrorCode::PolicyDenied));
    assert_eq!(
        fs::read_to_string(&dst).expect("dst should remain intact"),
        "preexisting target"
    );
}

#[test]
fn launch_application_policy_enforced_through_engine() {
    let temp = TempAuditDir::new("m3_app_launch");
    let workspace = temp.dir.join("workspace");
    fs::create_dir_all(&workspace).expect("create workspace");
    let note = workspace.join("readme.txt");
    let exe = workspace.join("tool.exe");
    fs::write(&note, "hello").expect("write readme.txt");
    fs::write(&exe, b"MZ").expect("write fake exe");

    let engine = SentinelEngine::with_policy(
        temp.log_path(),
        DEFAULT_APPROVAL_TTL_SECS,
        PolicyConfig::with_roots(vec![workspace.clone()]),
    );

    let calc_with_target = engine.preview_request(make_request(OperationType::LaunchApplication {
        app: AllowlistedAppId::Calculator,
        target_path: Some(note.to_string_lossy().into_owned()),
    }));
    assert!(!calc_with_target.policy_allowed);

    let explorer_outside = engine.preview_request(make_request(OperationType::LaunchApplication {
        app: AllowlistedAppId::Explorer,
        target_path: Some(r"C:\Windows".to_owned()),
    }));
    assert!(!explorer_outside.policy_allowed);

    // Valid Notepad preview succeeds; reject cleanly without spawning a GUI window.
    let notepad_valid = engine.preview_request(make_request(OperationType::LaunchApplication {
        app: AllowlistedAppId::Notepad,
        target_path: Some(note.to_string_lossy().into_owned()),
    }));
    assert!(notepad_valid.policy_allowed);
    let cancelled = engine.execute_with_decision(PermissionDecision {
        preview_id: notepad_valid.preview_id,
        request_digest: notepad_valid.request_digest,
        approval_nonce: notepad_valid.approval_nonce.expect("nonce"),
        decision: DecisionKind::Cancelled,
        reason: Some("Test cancellation without GUI spawn".to_owned()),
    });
    assert_eq!(cancelled.status, ExecutionStatus::RejectedOrCancelled);

    // Notepad target pointing to .exe is blocked at execution by app_launch validation.
    let notepad_exe = engine.preview_request(make_request(OperationType::LaunchApplication {
        app: AllowlistedAppId::Notepad,
        target_path: Some(exe.to_string_lossy().into_owned()),
    }));
    assert!(notepad_exe.policy_allowed);
    let exe_res = engine.execute_with_decision(approve_preview(&notepad_exe));
    assert_eq!(exe_res.status, ExecutionStatus::Denied);
    assert_eq!(exe_res.error_code, Some(ErrorCode::PathValidationFailed));
}

#[test]
fn run_allowlisted_tool_approved_execution_writes_audit_log() {
    let temp = TempAuditDir::new("m5_tool_exec");
    let engine = SentinelEngine::with_config(temp.log_path(), DEFAULT_APPROVAL_TTL_SECS);

    for tool in [
        AllowlistedToolId::SystemHostname,
        AllowlistedToolId::CargoVersion,
    ] {
        let mut req = make_request(OperationType::RunAllowlistedTool {
            tool,
            args: Vec::new(),
        });
        req.timeout_ms = 15_000;
        let preview = engine.preview_request(req);
        assert!(preview.policy_allowed);
        assert_eq!(preview.risk_level, RiskLevel::Medium);
        assert_eq!(preview.operation_label, "Run allowlisted diagnostic tool");
        assert!(preview.approval_nonce.is_some());

        let result = engine.execute_with_decision(approve_preview(&preview));
        assert_eq!(
            result.status,
            ExecutionStatus::Succeeded,
            "tool={tool:?} failed: {result:?}"
        );
        assert_eq!(result.exit_code, Some(0));
        assert!(!result.output_truncated);
        assert!(result.error_code.is_none());

        let payload = result.payload.expect("tool execution must return payload");
        let stdout = payload
            .get("stdout")
            .and_then(|v| v.as_str())
            .expect("payload must contain stdout");
        assert!(!stdout.trim().is_empty(), "stdout should not be empty");
        assert_eq!(
            payload.get("recovery").and_then(|v| v.as_str()),
            Some("CleanNoSideEffects")
        );
    }

    let raw_log = fs::read_to_string(temp.log_path()).expect("audit log must exist");
    let events: Vec<AuditEvent> = raw_log
        .lines()
        .map(|line| serde_json::from_str(line).expect("valid AuditEvent JSONL"))
        .collect();
    assert!(events.iter().any(|e| e.operation == "run_allowlisted_tool"
        && e.stage == AuditStage::ExecutionFinished
        && e.status == "Succeeded"));
    assert!(!engine.cancel_operation("non-existent-op-id"));
}

#[test]
fn run_allowlisted_tool_policy_denies_metacharacters_extra_args_and_rejection() {
    let temp = TempAuditDir::new("m5_tool_policy");
    let engine = SentinelEngine::with_config(temp.log_path(), DEFAULT_APPROVAL_TTL_SECS);

    // 1. Shell metacharacters '|' and '&' on WhereBinary are denied by policy.
    for bad_arg in ["cmd|whoami", "cmd&whoami", "cargo;calc"] {
        let preview = engine.preview_request(make_request(OperationType::RunAllowlistedTool {
            tool: AllowlistedToolId::WhereBinary,
            args: vec![bad_arg.to_owned()],
        }));
        assert!(!preview.policy_allowed, "should deny {bad_arg}");
        assert!(preview.denial_reason.is_some());
        assert!(preview.approval_nonce.is_none());
    }

    // 2. Extra arg on RustcVersion is denied by policy.
    let extra_arg = engine.preview_request(make_request(OperationType::RunAllowlistedTool {
        tool: AllowlistedToolId::RustcVersion,
        args: vec!["--verbose".to_owned()],
    }));
    assert!(!extra_arg.policy_allowed);
    assert!(extra_arg.denial_reason.is_some());
    assert!(extra_arg.approval_nonce.is_none());

    // 3. Explicit Rejection prevents execution and cannot be replayed.
    let valid_json = r#"{
        "request_id": "req-tool-json-1",
        "created_at_utc": "2026-12-21T14:00:00Z",
        "source": {"kind": "user_cli"},
        "user_intent_summary": "Locate cargo binary",
        "operation": {
            "operation": "run_allowlisted_tool",
            "parameters": {
                "tool": "where_binary",
                "args": ["cargo"]
            }
        }
    }"#;
    let preview = engine
        .preview_json(valid_json)
        .expect("run_allowlisted_tool JSON should deserialize");
    assert!(preview.policy_allowed);
    let nonce = preview.approval_nonce.clone().expect("nonce");

    let rejected = engine.execute_with_decision(PermissionDecision {
        preview_id: preview.preview_id.clone(),
        request_digest: preview.request_digest.clone(),
        approval_nonce: nonce.clone(),
        decision: DecisionKind::Rejected,
        reason: Some("User rejected tool execution".to_owned()),
    });
    assert_eq!(rejected.status, ExecutionStatus::RejectedOrCancelled);
    assert_eq!(rejected.error_code, Some(ErrorCode::UserRejected));
    assert!(rejected.payload.is_none());

    // Replay after rejection must fail.
    let replay = engine.execute_with_decision(PermissionDecision {
        preview_id: preview.preview_id,
        request_digest: preview.request_digest,
        approval_nonce: nonce,
        decision: DecisionKind::Approved,
        reason: None,
    });
    assert_eq!(replay.status, ExecutionStatus::Denied);
    assert_eq!(replay.error_code, Some(ErrorCode::ApprovalInvalidated));
}
