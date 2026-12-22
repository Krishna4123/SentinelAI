use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};

use chrono::{DateTime, Duration, Utc};
use sentinelai_core::approval::DEFAULT_APPROVAL_TTL_SECS;
use sentinelai_core::audit::AuditLogger;
use sentinelai_core::contracts::{
    AllowlistedToolId, AuditEvent, AuditStage, DecisionKind, ErrorCode, ExecutionStatus,
    OperationPreview, OperationRequest, OperationType, PermissionDecision, RequestSource,
};
use sentinelai_core::engine::SentinelEngine;
use sentinelai_core::net_policy::{
    FeedPolicyConfig, NetPolicyError, is_blocked_ip, validate_feed_url, validate_redirect_hop,
    validate_resolved_addrs,
};
use sentinelai_core::policy::PolicyConfig;
use sha2::{Digest, Sha256};
use uuid::Uuid;

struct TempHardeningDir {
    dir: PathBuf,
}

impl TempHardeningDir {
    fn new(label: &str) -> Self {
        let dir =
            std::env::temp_dir().join(format!("sentinelai_hardening_{label}_{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).expect("create temp dir");
        Self { dir }
    }

    fn audit_path(&self) -> PathBuf {
        self.dir.join("audit.jsonl")
    }
}

impl Drop for TempHardeningDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn make_request(operation: OperationType) -> OperationRequest {
    OperationRequest {
        request_id: format!("req-{}", Uuid::new_v4()),
        created_at_utc: "2026-12-22T10:50:00Z".to_owned(),
        source: RequestSource::UserCli,
        user_intent_summary: "Hardening test".to_owned(),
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
fn malformed_oversized_and_unknown_json_rejected_by_default_deny() {
    let temp = TempHardeningDir::new("json");
    let engine = SentinelEngine::with_config(temp.audit_path(), DEFAULT_APPROVAL_TTL_SECS);

    let bad_inputs = [
        "",
        "{",
        "[]",
        "null",
        // Unknown operation name
        r#"{"request_id":"r1","created_at_utc":"2026-12-22T10:50:00Z","source":{"kind":"user_cli"},"user_intent_summary":"x","operation":{"operation":"exec_powershell","parameters":{"cmd":"whoami"}}}"#,
        // Unknown top-level field
        r#"{"request_id":"r2","created_at_utc":"2026-12-22T10:50:00Z","source":{"kind":"user_cli"},"user_intent_summary":"x","operation":{"operation":"get_memory_info","parameters":{}},"extra_privilege":true}"#,
        // Unknown parameter field
        r#"{"request_id":"r3","created_at_utc":"2026-12-22T10:50:00Z","source":{"kind":"user_cli"},"user_intent_summary":"x","operation":{"operation":"run_allowlisted_tool","parameters":{"tool":"system_hostname","args":[],"shell":true}}}"#,
        // Unknown request source kind
        r#"{"request_id":"r4","created_at_utc":"2026-12-22T10:50:00Z","source":{"kind":"admin_override"},"user_intent_summary":"x","operation":{"operation":"get_memory_info","parameters":{}}}"#,
    ];

    for payload in bad_inputs {
        assert!(
            engine.preview_json(payload).is_err(),
            "expected default-deny on JSON payload: {payload}"
        );
    }

    // Oversized JSON payload (> 256 KiB of junk in user_intent_summary with unknown field / malformed)
    let huge_bad = format!(
        r#"{{"request_id":"r-huge","created_at_utc":"2026-12-22T10:50:00Z","source":{{"kind":"user_cli"}},"user_intent_summary":"{}","operation":{{"operation":"unknown_op","parameters":{{}}}}}}"#,
        "A".repeat(262_144)
    );
    assert!(engine.preview_json(&huge_bad).is_err());
}

#[test]
fn path_traversal_unc_ads_trailing_dots_and_sensitive_paths_denied() {
    let temp = TempHardeningDir::new("paths");
    let workspace = temp.dir.join("workspace");
    let outside = temp.dir.join("outside");
    fs::create_dir_all(&workspace).expect("create workspace");
    fs::create_dir_all(&outside).expect("create outside");
    fs::write(workspace.join("ok.txt"), "safe").expect("write ok.txt");
    fs::write(outside.join("secret.txt"), "secret").expect("write secret.txt");
    fs::write(workspace.join(".env"), "API_KEY=secret").expect("write .env");

    let engine = SentinelEngine::with_policy(
        temp.audit_path(),
        DEFAULT_APPROVAL_TTL_SECS,
        PolicyConfig::with_roots(vec![workspace.clone()]),
    );

    let bad_paths = [
        // Path traversal escaping workspace
        format!(r"{}\..\outside\secret.txt", workspace.display()),
        // Raw device / UNC namespaces
        format!(r"\\?\{}\ok.txt", workspace.display()),
        r"\\.\PhysicalDrive0".to_owned(),
        r"\\evil-server\share\payload.txt".to_owned(),
        // NTFS Alternate Data Stream
        format!(r"{}\ok.txt:ads", workspace.display()),
        // Trailing dot and trailing space
        format!(r"{}\ok.txt.", workspace.display()),
        format!(r"{}\ok.txt ", workspace.display()),
        // Sensitive files/directories
        workspace.join(".env").to_string_lossy().into_owned(),
        workspace
            .join(".ssh")
            .join("id_rsa")
            .to_string_lossy()
            .into_owned(),
        workspace
            .join(".git")
            .join("config")
            .to_string_lossy()
            .into_owned(),
        // Outside AllowedRoots
        outside.join("secret.txt").to_string_lossy().into_owned(),
    ];

    for bad_path in bad_paths {
        let preview = engine.preview_request(make_request(OperationType::GetFileMetadata {
            path: bad_path.clone(),
        }));
        assert!(
            !preview.policy_allowed,
            "path `{bad_path}` must be denied by policy"
        );
        assert!(preview.denial_reason.is_some());
        assert!(preview.approval_nonce.is_none());
    }
}

#[test]
fn approval_replay_tampered_digest_wrong_nonce_and_expired_ttl_invalidated() {
    let temp = TempHardeningDir::new("approval");
    let elapsed_secs = Arc::new(AtomicI64::new(0));
    let elapsed_clone = Arc::clone(&elapsed_secs);
    let base = DateTime::parse_from_rfc3339("2026-12-22T10:00:00Z")
        .expect("valid RFC3339")
        .with_timezone(&Utc);

    let engine = SentinelEngine::with_clock(
        temp.audit_path(),
        60,
        Arc::new(move || base + Duration::seconds(elapsed_clone.load(Ordering::SeqCst))),
    );

    // 1. Tampered request_digest
    let p1 = engine.preview_request(make_request(OperationType::SystemMemoryStatus));
    let mut d1 = approve_preview(&p1);
    d1.request_digest = "f".repeat(64);
    let r1 = engine.execute_with_decision(d1);
    assert_eq!(r1.status, ExecutionStatus::Denied);
    assert_eq!(r1.error_code, Some(ErrorCode::ApprovalInvalidated));

    // 2. Wrong approval_nonce
    let p2 = engine.preview_request(make_request(OperationType::SystemDiskStatus));
    let mut d2 = approve_preview(&p2);
    d2.approval_nonce = Uuid::new_v4().to_string();
    let r2 = engine.execute_with_decision(d2);
    assert_eq!(r2.status, ExecutionStatus::Denied);
    assert_eq!(r2.error_code, Some(ErrorCode::ApprovalInvalidated));

    // 3. One-time replay
    let p3 = engine.preview_request(make_request(OperationType::SystemUptimeOsInfo));
    let d3 = approve_preview(&p3);
    let first = engine.execute_with_decision(d3.clone());
    assert_eq!(first.status, ExecutionStatus::Succeeded);
    let replay = engine.execute_with_decision(d3);
    assert_eq!(replay.status, ExecutionStatus::Denied);
    assert_eq!(replay.error_code, Some(ErrorCode::ApprovalInvalidated));

    // 4. Expired TTL
    let p4 = engine.preview_request(make_request(OperationType::SystemNetworkStatus));
    let d4 = approve_preview(&p4);
    elapsed_secs.store(61, Ordering::SeqCst);
    let expired = engine.execute_with_decision(d4);
    assert_eq!(expired.status, ExecutionStatus::Denied);
    assert_eq!(expired.error_code, Some(ErrorCode::ApprovalInvalidated));
}

#[test]
fn run_allowlisted_tool_rejects_metacharacters_and_arg_caps() {
    let temp = TempHardeningDir::new("tool_caps");
    let engine = SentinelEngine::with_config(temp.audit_path(), DEFAULT_APPROVAL_TTL_SECS);

    // Shell metacharacters: &, |, ;, $, backtick
    for bad_arg in ["a&b", "a|b", "a;b", "a$b", "a`b"] {
        let preview = engine.preview_request(make_request(OperationType::RunAllowlistedTool {
            tool: AllowlistedToolId::WhereBinary,
            args: vec![bad_arg.to_owned()],
        }));
        assert!(
            !preview.policy_allowed,
            "metacharacter arg `{bad_arg}` must be denied"
        );
        assert!(preview.approval_nonce.is_none());
    }

    // Arg count > 8
    let too_many_args = engine.preview_request(make_request(OperationType::RunAllowlistedTool {
        tool: AllowlistedToolId::WhereBinary,
        args: (0..9).map(|i| format!("arg{i}")).collect(),
    }));
    assert!(!too_many_args.policy_allowed);
    assert!(too_many_args.approval_nonce.is_none());

    // Arg length > 128
    let oversized_arg = engine.preview_request(make_request(OperationType::RunAllowlistedTool {
        tool: AllowlistedToolId::WhereBinary,
        args: vec!["a".repeat(129)],
    }));
    assert!(!oversized_arg.policy_allowed);
    assert!(oversized_arg.approval_nonce.is_none());
}

#[test]
fn net_policy_blocks_ssrf_credentials_dns_rebinding_and_bad_redirects() {
    let config = FeedPolicyConfig::default();

    // Blocked IPs: private IPv4, loopback, link-local, IPv6 ULA, IPv6 link-local
    let blocked_ips = [
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(172, 16, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)),
        IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
        IpAddr::V6(Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 1)),
        IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1)),
    ];
    for ip in blocked_ips {
        assert!(is_blocked_ip(ip), "expected {ip} to be blocked");
    }

    // Obfuscated octal IP
    assert!(matches!(
        validate_feed_url("https://0177.0.0.1/feed.xml", &config),
        Err(NetPolicyError::BlockedIpAddress(_))
    ));

    // Embedded credentials
    assert_eq!(
        validate_feed_url("https://user:pass@feeds.bbci.co.uk/news/rss.xml", &config),
        Err(NetPolicyError::EmbeddedCredentials)
    );

    // DNS rebinding defense
    let rebind_addrs = [SocketAddr::new(
        IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
        443,
    )];
    assert!(matches!(
        validate_resolved_addrs(&rebind_addrs),
        Err(NetPolicyError::BlockedIpAddress(_))
    ));

    // Off-allowlist redirect hop
    let current =
        validate_feed_url("https://feeds.bbci.co.uk/news/rss.xml", &config).expect("valid feed");
    assert!(matches!(
        validate_redirect_hop(&current, "https://evil.example.com/steal", &config),
        Err(NetPolicyError::DomainNotAllowed(_))
    ));
}

#[test]
fn audit_logger_redacts_secrets_and_maintains_sha256_hash_chain() {
    let temp = TempHardeningDir::new("audit_chain");
    let logger = AuditLogger::new(temp.audit_path());

    let secrets = [
        "Bearer sk-live-1234567890",
        "API_KEY=super_secret_key",
        "TOKEN=tok_abc_999",
        "SECRET=my_secret_val",
        "PASSWORD=hunter2_pass",
    ];

    for (idx, detail) in secrets.iter().enumerate() {
        logger
            .log_event(AuditEvent {
                event_id: format!("evt-{idx}"),
                timestamp_utc: "2026-12-22T10:50:00Z".to_owned(),
                stage: AuditStage::ExecutionFinished,
                request_id: format!("req-{idx}"),
                preview_id: Some(format!("prev-{idx}")),
                execution_id: Some(format!("exec-{idx}")),
                request_digest: Some("a".repeat(64)),
                operation: "get_memory_info".to_owned(),
                status: "Succeeded".to_owned(),
                detail: Some((*detail).to_owned()),
                prev_event_hash: String::new(),
            })
            .expect("log audit event");
    }

    let raw = fs::read_to_string(temp.audit_path()).expect("read audit.jsonl");
    for leaked in [
        "sk-live-1234567890",
        "super_secret_key",
        "tok_abc_999",
        "my_secret_val",
        "hunter2_pass",
    ] {
        assert!(
            !raw.contains(leaked),
            "secret `{leaked}` leaked into audit log"
        );
    }
    assert!(raw.contains("[REDACTED]"));

    let lines: Vec<&str> = raw.lines().collect();
    assert_eq!(lines.len(), secrets.len());
    let mut expected_prev = "0".repeat(64);
    for line in lines {
        let parsed: AuditEvent = serde_json::from_str(line).expect("parse AuditEvent");
        assert_eq!(parsed.prev_event_hash, expected_prev);
        expected_prev = sha256_hex(line.as_bytes());
    }
}
