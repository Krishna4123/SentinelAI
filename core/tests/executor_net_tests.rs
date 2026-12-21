use std::net::SocketAddr;
use std::thread;

use sentinelai_core::executor::{
    AllowlistedToolId, CancellationHandle, ExecutionOutcome, ExecutorError, MAX_OUTPUT_BYTES,
    MAX_TIMEOUT_MS, MIN_OUTPUT_BYTES, MIN_TIMEOUT_MS, RecoveryMetadata, ToolExecutionRequest,
    clamp_max_output_bytes, clamp_timeout_ms, execute_allowlisted_tool, validate_safe_argument,
};
use sentinelai_core::net_policy::{
    DEFAULT_FEED_TIMEOUT_MS, DEFAULT_MAX_FEED_BYTES, FeedPolicyConfig, NetPolicyError,
    is_blocked_ip, validate_feed_url, validate_redirect_hop, validate_resolved_addrs,
};

#[test]
fn executes_allowlisted_system_hostname_and_cargo_and_rustc_version() {
    let cancel_host = CancellationHandle::default();
    let hostname_req = ToolExecutionRequest {
        tool: AllowlistedToolId::SystemHostname,
        args: Vec::new(),
        timeout_ms: 5_000,
        max_output_bytes: 4_096,
    };
    let host_res =
        execute_allowlisted_tool(&hostname_req, &cancel_host).expect("hostname tool should run");
    assert_eq!(host_res.outcome, ExecutionOutcome::Succeeded);
    assert_eq!(host_res.exit_code, Some(0));
    assert_eq!(host_res.recovery, RecoveryMetadata::CleanNoSideEffects);
    assert!(!host_res.stdout.trim().is_empty());
    assert!(!host_res.output_truncated);

    let cancel_cargo = CancellationHandle::default();
    let cargo_req = ToolExecutionRequest {
        tool: AllowlistedToolId::CargoVersion,
        args: Vec::new(),
        timeout_ms: 5_000,
        max_output_bytes: 4_096,
    };
    let cargo_res =
        execute_allowlisted_tool(&cargo_req, &cancel_cargo).expect("cargo --version should run");
    assert_eq!(cargo_res.outcome, ExecutionOutcome::Succeeded);
    assert_eq!(cargo_res.exit_code, Some(0));
    assert!(cargo_res.stdout.to_ascii_lowercase().contains("cargo"));

    let cancel_rustc = CancellationHandle::default();
    let rustc_req = ToolExecutionRequest {
        tool: AllowlistedToolId::RustcVersion,
        args: Vec::new(),
        timeout_ms: 5_000,
        max_output_bytes: 4_096,
    };
    let rustc_res =
        execute_allowlisted_tool(&rustc_req, &cancel_rustc).expect("rustc --version should run");
    assert_eq!(rustc_res.outcome, ExecutionOutcome::Succeeded);
    assert_eq!(rustc_res.exit_code, Some(0));
    assert!(rustc_res.stdout.to_ascii_lowercase().contains("rustc"));
}

#[test]
fn where_binary_rejects_shell_metacharacters_and_extra_args() {
    let cancel = CancellationHandle::default();
    for bad_arg in [
        "cargo & calc",
        "cargo|findstr",
        "cargo;whoami",
        "cargo>out.txt",
        "cargo<in.txt",
        "cargo`id`",
        "cargo$PATH",
        "cargo\ncalc",
        "cargo\rcalc",
        "cargo\0calc",
        "../cargo",
    ] {
        let req = ToolExecutionRequest {
            tool: AllowlistedToolId::WhereBinary,
            args: vec![bad_arg.to_string()],
            timeout_ms: 5_000,
            max_output_bytes: 4_096,
        };
        let err = execute_allowlisted_tool(&req, &cancel)
            .expect_err("unsafe WhereBinary argument must be rejected");
        assert!(matches!(err, ExecutorError::InvalidArgument(_)));
    }

    for tool in [
        AllowlistedToolId::RustcVersion,
        AllowlistedToolId::CargoVersion,
        AllowlistedToolId::PythonVersion,
        AllowlistedToolId::SystemHostname,
    ] {
        let extra_arg_req = ToolExecutionRequest {
            tool,
            args: vec!["--print".to_string()],
            timeout_ms: 5_000,
            max_output_bytes: 4_096,
        };
        assert!(matches!(
            execute_allowlisted_tool(&extra_arg_req, &cancel),
            Err(ExecutorError::InvalidArgument(_))
        ));
    }

    let missing_binary_arg_req = ToolExecutionRequest {
        tool: AllowlistedToolId::WhereBinary,
        args: Vec::new(),
        timeout_ms: 5_000,
        max_output_bytes: 4_096,
    };
    assert!(matches!(
        execute_allowlisted_tool(&missing_binary_arg_req, &cancel),
        Err(ExecutorError::InvalidArgument(_))
    ));

    assert!(validate_safe_argument("cargo").is_ok());
    assert_eq!(clamp_timeout_ms(10), MIN_TIMEOUT_MS);
    assert_eq!(clamp_timeout_ms(999_999), MAX_TIMEOUT_MS);
    assert_eq!(clamp_max_output_bytes(16), MIN_OUTPUT_BYTES);
    assert_eq!(clamp_max_output_bytes(10_000_000), MAX_OUTPUT_BYTES);
}

#[test]
fn where_binary_finds_cargo_executable_and_handles_pre_cancellation() {
    let active_cancel = CancellationHandle::default();
    let where_req = ToolExecutionRequest {
        tool: AllowlistedToolId::WhereBinary,
        args: vec!["cargo".to_string()],
        timeout_ms: 5_000,
        max_output_bytes: 4_096,
    };
    let res =
        execute_allowlisted_tool(&where_req, &active_cancel).expect("where.exe cargo should run");
    assert_eq!(res.outcome, ExecutionOutcome::Succeeded);
    assert!(res.stdout.to_ascii_lowercase().contains("cargo"));

    let missing_req = ToolExecutionRequest {
        tool: AllowlistedToolId::WhereBinary,
        args: vec!["nonexistent_sentinel_binary_xyz".to_string()],
        timeout_ms: 5_000,
        max_output_bytes: 4_096,
    };
    let missing_res =
        execute_allowlisted_tool(&missing_req, &active_cancel).expect("where.exe should exit 1");
    assert_eq!(missing_res.outcome, ExecutionOutcome::Failed);
    assert_eq!(missing_res.exit_code, Some(1));
    assert_eq!(missing_res.recovery, RecoveryMetadata::CleanNoSideEffects);

    let cross_thread_cancel = CancellationHandle::default();
    let cloned = cross_thread_cancel.clone();
    thread::spawn(move || {
        cloned.cancel();
    })
    .join()
    .expect("canceller thread should finish");
    assert!(cross_thread_cancel.is_cancelled());
    let cancelled_res = execute_allowlisted_tool(&where_req, &cross_thread_cancel)
        .expect("cancelled call should return Cancelled cleanly");
    assert_eq!(cancelled_res.outcome, ExecutionOutcome::Cancelled);
    assert_eq!(cancelled_res.recovery, RecoveryMetadata::CleanNoSideEffects);
    assert!(cancelled_res.stdout.is_empty());
}

#[test]
fn net_policy_enforces_https_allowlist_ssrf_dns_rebinding_and_redirects() {
    let config = FeedPolicyConfig {
        allowed_domains: vec!["python.org".to_string(), "docs.rs".to_string()],
        max_response_bytes: DEFAULT_MAX_FEED_BYTES,
        timeout_ms: DEFAULT_FEED_TIMEOUT_MS,
    };

    let valid = validate_feed_url(
        "https://blog.python.org/feeds/posts/default?alt=rss",
        &config,
    )
    .expect("allowlisted subdomain should validate");
    assert_eq!(valid.host, "blog.python.org");
    assert_eq!(valid.port, 443);

    // Default config provides public-news defaults.
    let default_cfg = FeedPolicyConfig::default();
    assert!(validate_feed_url("https://feeds.bbci.co.uk/news/rss.xml", &default_cfg).is_ok());

    // Non-HTTPS and credential confusion rejected.
    assert!(matches!(
        validate_feed_url("http://python.org/feed.xml", &config),
        Err(NetPolicyError::DisallowedScheme(_))
    ));
    assert!(matches!(
        validate_feed_url("file:///C:/Windows/win.ini", &config),
        Err(NetPolicyError::DisallowedScheme(_))
    ));
    assert_eq!(
        validate_feed_url("https://admin:secret@python.org/feed.xml", &config),
        Err(NetPolicyError::EmbeddedCredentials)
    );
    assert_eq!(
        validate_feed_url("https://python.org@127.0.0.1/feed.xml", &config),
        Err(NetPolicyError::EmbeddedCredentials)
    );

    // Unallowlisted domain and suffix-without-dot spoofing rejected.
    assert!(matches!(
        validate_feed_url("https://evil.example.com/rss.xml", &config),
        Err(NetPolicyError::DomainNotAllowed(_))
    ));
    assert!(matches!(
        validate_feed_url("https://evilpython.org/rss.xml", &config),
        Err(NetPolicyError::DomainNotAllowed(_))
    ));

    // SSRF IP ranges (including obfuscated notations) blocked directly and via DNS resolution check.
    for blocked in [
        "127.0.0.1",
        "10.1.2.3",
        "172.16.5.4",
        "192.168.0.1",
        "169.254.169.254",
        "::1",
        "fc00::1",
        "fe80::1",
        "::ffff:127.0.0.1",
    ] {
        assert!(is_blocked_ip(blocked.parse().unwrap()));
    }
    for obfuscated in [
        "https://2130706433/rss.xml",
        "https://0177.0.0.1/rss.xml",
        "https://127.1/rss.xml",
        "https://0x7f.0.0.1/rss.xml",
    ] {
        assert!(matches!(
            validate_feed_url(obfuscated, &config),
            Err(NetPolicyError::BlockedIpAddress(_))
        ));
    }

    let public_ip: SocketAddr = "151.101.1.63:443".parse().unwrap();
    let private_ip: SocketAddr = "10.0.0.5:443".parse().unwrap();
    assert!(validate_resolved_addrs(&[public_ip]).is_ok());
    assert!(matches!(
        validate_resolved_addrs(&[public_ip, private_ip]),
        Err(NetPolicyError::BlockedIpAddress(_))
    ));
    assert_eq!(
        validate_resolved_addrs(&[]),
        Err(NetPolicyError::EmptyResolvedAddresses)
    );

    // Redirect hop re-validation.
    assert!(validate_redirect_hop(&valid, "https://docs.rs/releases.atom", &config).is_ok());
    assert!(validate_redirect_hop(&valid, "/atom.xml", &config).is_ok());
    assert!(validate_redirect_hop(&valid, "https://attacker.tld/feed.xml", &config).is_err());
    assert!(validate_redirect_hop(&valid, "http://python.org/feed.xml", &config).is_err());
    assert!(validate_redirect_hop(&valid, "//127.0.0.1/admin", &config).is_err());
}
