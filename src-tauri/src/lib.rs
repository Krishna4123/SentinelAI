//! Tauri v2 desktop backend for SentinelAI.
//!
//! Owns the authoritative [`SentinelEngine`] instance, audit log inspection,
//! privacy/consent settings, validated external HTTPS browser opening, and the
//! stdio JSON-RPC bridge to the Python AI/News/Voice sidecar.

pub mod sidecar_bridge;

use std::fs::File;
use std::io::{BufRead, BufReader};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::process::Command;
use std::str::FromStr;
use std::sync::{Arc, Mutex};

use sentinelai_core::contracts::{
    ExecutionResult, OperationPreview, PermissionDecision, UndoRecord,
};
use sentinelai_core::engine::SentinelEngine;
use sentinelai_core::net_policy::is_blocked_ip;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::sidecar_bridge::{
    SIDECAR_CALL_TIMEOUT, SIDECAR_PING_TIMEOUT, SidecarProcess, call_sidecar,
};

const MAX_AUDIT_HISTORY_LIMIT: usize = 500;
const MAX_NEWS_STORIES: usize = 50;

/// User-controlled privacy and AI provider settings stored in Tauri state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrivacySettings {
    pub mic_consent: bool,
    pub external_ai_consent: bool,
    pub ai_provider: String,
    #[serde(default)]
    pub ai_model: String,
    #[serde(default)]
    pub ai_base_url: Option<String>,
}

impl Default for PrivacySettings {
    fn default() -> Self {
        Self {
            mic_consent: false,
            external_ai_consent: false,
            ai_provider: "none".to_string(),
            ai_model: String::new(),
            ai_base_url: None,
        }
    }
}

/// Top-level health and runtime status exposed to the desktop UI.
#[derive(Debug, Clone, Serialize)]
pub struct AppStatusDto {
    pub rust_core_ready: bool,
    pub sidecar_ready: bool,
    pub sidecar_status: Option<String>,
    pub app_version: String,
    pub audit_log_path: String,
    pub allowed_roots_count: usize,
    pub sidecar_health: Option<Value>,
    pub sidecar_error: Option<String>,
}

/// Policy configuration summary exposed to Settings / Files views.
#[derive(Debug, Clone, Serialize)]
pub struct PolicyInfoDto {
    pub allowed_roots: Vec<String>,
    pub allow_appdata_audit_bypass: bool,
}

/// Shared Tauri application state.
pub struct AppState {
    pub engine: Arc<SentinelEngine>,
    pub sidecar: Arc<Mutex<Option<SidecarProcess>>>,
    pub privacy: Arc<Mutex<PrivacySettings>>,
}

impl AppState {
    /// Creates [`AppState`] backed by the default [`SentinelEngine`].
    pub fn new() -> Self {
        Self::with_engine(Arc::new(SentinelEngine::new()))
    }

    /// Creates [`AppState`] with a custom [`SentinelEngine`] (useful for tests).
    pub fn with_engine(engine: Arc<SentinelEngine>) -> Self {
        Self {
            engine,
            sidecar: Arc::new(Mutex::new(None)),
            privacy: Arc::new(Mutex::new(PrivacySettings::default())),
        }
    }
}

impl Default for AppState {
    fn default() -> Self {
        Self::new()
    }
}

async fn run_sidecar_async(
    sidecar: Arc<Mutex<Option<SidecarProcess>>>,
    method: &'static str,
    params: Value,
    timeout: std::time::Duration,
) -> Result<Value, String> {
    tauri::async_runtime::spawn_blocking(move || call_sidecar(&sidecar, method, params, timeout))
        .await
        .map_err(|err| format!("Sidecar task failed: {err}"))?
}

pub mod commands {
    use super::*;

    #[tauri::command]
    pub async fn get_app_status(state: tauri::State<'_, AppState>) -> Result<AppStatusDto, String> {
        let audit_log_path = state.engine.audit_log_path().display().to_string();
        let allowed_roots_count = state.engine.policy_config().allowed_roots.len();
        let sidecar = Arc::clone(&state.sidecar);

        let ping_res =
            run_sidecar_async(sidecar, "health.ping", json!({}), SIDECAR_PING_TIMEOUT).await;

        let (sidecar_ready, sidecar_health, sidecar_error) = match ping_res {
            Ok(val) => (true, Some(val), None),
            Err(err) => (false, None, Some(err)),
        };
        let sidecar_status = if sidecar_ready {
            Some("Connected".to_string())
        } else {
            sidecar_error.clone()
        };

        Ok(AppStatusDto {
            rust_core_ready: true,
            sidecar_ready,
            sidecar_status,
            app_version: env!("CARGO_PKG_VERSION").to_string(),
            audit_log_path,
            allowed_roots_count,
            sidecar_health,
            sidecar_error,
        })
    }

    #[tauri::command]
    pub fn preview_operation(
        state: tauri::State<'_, AppState>,
        request_json: String,
    ) -> Result<OperationPreview, String> {
        state.engine.preview_json(&request_json)
    }

    #[tauri::command]
    pub async fn execute_with_decision(
        state: tauri::State<'_, AppState>,
        decision_json: String,
    ) -> Result<ExecutionResult, String> {
        let decision: PermissionDecision = serde_json::from_str(&decision_json)
            .map_err(|err| format!("Invalid PermissionDecision JSON: {err}"))?;
        let engine = Arc::clone(&state.engine);

        tauri::async_runtime::spawn_blocking(move || engine.execute_with_decision(decision))
            .await
            .map_err(|err| format!("Execution task failed: {err}"))
    }

    #[tauri::command]
    pub fn cancel_operation(state: tauri::State<'_, AppState>, operation_id: String) -> bool {
        state.engine.cancel_operation(&operation_id)
    }

    #[tauri::command]
    pub fn list_undo_records(state: tauri::State<'_, AppState>) -> Vec<UndoRecord> {
        state.engine.list_undo_records()
    }

    #[tauri::command]
    pub fn read_audit_history(
        state: tauri::State<'_, AppState>,
        limit: usize,
    ) -> Result<Vec<Value>, String> {
        read_audit_history_from_path(state.engine.audit_log_path(), limit)
    }

    #[tauri::command]
    pub fn get_policy_info(state: tauri::State<'_, AppState>) -> PolicyInfoDto {
        let policy = state.engine.policy_config();
        PolicyInfoDto {
            allowed_roots: policy
                .allowed_roots
                .iter()
                .map(|p| p.display().to_string())
                .collect(),
            allow_appdata_audit_bypass: policy.allow_appdata_audit_bypass,
        }
    }

    #[tauri::command]
    pub fn get_privacy_settings(
        state: tauri::State<'_, AppState>,
    ) -> Result<PrivacySettings, String> {
        state
            .privacy
            .lock()
            .map(|guard| guard.clone())
            .map_err(|_| "Privacy settings lock poisoned".to_string())
    }

    #[tauri::command]
    pub fn update_privacy_settings(
        state: tauri::State<'_, AppState>,
        settings: PrivacySettings,
    ) -> Result<PrivacySettings, String> {
        let validated = validate_privacy_settings(settings)?;
        let mut guard = state
            .privacy
            .lock()
            .map_err(|_| "Privacy settings lock poisoned".to_string())?;
        *guard = validated.clone();
        Ok(validated)
    }

    #[tauri::command]
    pub async fn interpret_intent(
        state: tauri::State<'_, AppState>,
        prompt: String,
    ) -> Result<Value, String> {
        if prompt.trim().is_empty() {
            return Err("Prompt must not be empty".to_string());
        }

        let privacy = state
            .privacy
            .lock()
            .map_err(|_| "Privacy settings lock poisoned".to_string())?
            .clone();

        let allowed_roots: Vec<String> = state
            .engine
            .policy_config()
            .allowed_roots
            .iter()
            .map(|p| p.display().to_string())
            .collect();

        let params = json!({
            "prompt": prompt,
            "provider": privacy.ai_provider,
            "model": if privacy.ai_model.is_empty() { Value::Null } else { json!(privacy.ai_model) },
            "base_url": privacy.ai_base_url,
            "allowed_roots": allowed_roots,
        });

        run_sidecar_async(
            Arc::clone(&state.sidecar),
            "ai.interpret",
            params,
            SIDECAR_CALL_TIMEOUT,
        )
        .await
    }

    #[tauri::command]
    pub async fn fetch_news_briefing(
        state: tauri::State<'_, AppState>,
        categories: Vec<String>,
        max_stories: usize,
        offline_only: bool,
    ) -> Result<Value, String> {
        let privacy = state
            .privacy
            .lock()
            .map_err(|_| "Privacy settings lock poisoned".to_string())?
            .clone();

        let params = json!({
            "categories": if categories.is_empty() { Value::Null } else { json!(categories) },
            "max_stories": max_stories.clamp(1, MAX_NEWS_STORIES),
            "offline_only": offline_only,
            "provider": privacy.ai_provider,
            "model": if privacy.ai_model.is_empty() { Value::Null } else { json!(privacy.ai_model) },
            "base_url": privacy.ai_base_url,
        });

        run_sidecar_async(
            Arc::clone(&state.sidecar),
            "news.briefing",
            params,
            SIDECAR_CALL_TIMEOUT,
        )
        .await
    }

    #[tauri::command]
    pub async fn list_voice_devices(state: tauri::State<'_, AppState>) -> Result<Value, String> {
        run_sidecar_async(
            Arc::clone(&state.sidecar),
            "voice.devices",
            json!({}),
            SIDECAR_CALL_TIMEOUT,
        )
        .await
    }

    #[tauri::command]
    pub async fn speak_text(
        state: tauri::State<'_, AppState>,
        text: String,
    ) -> Result<Value, String> {
        if text.trim().is_empty() {
            return Err("Text to speak must not be empty".to_string());
        }
        run_sidecar_async(
            Arc::clone(&state.sidecar),
            "voice.speak",
            json!({ "text": text }),
            SIDECAR_CALL_TIMEOUT,
        )
        .await
    }

    #[tauri::command]
    pub async fn stop_speaking(state: tauri::State<'_, AppState>) -> Result<Value, String> {
        run_sidecar_async(
            Arc::clone(&state.sidecar),
            "voice.stop",
            json!({}),
            SIDECAR_PING_TIMEOUT,
        )
        .await
    }

    #[tauri::command]
    pub async fn get_voice_ptt_status(state: tauri::State<'_, AppState>) -> Result<Value, String> {
        let mic_consent = state
            .privacy
            .lock()
            .map_err(|_| "Privacy settings lock poisoned".to_string())?
            .mic_consent;
        run_sidecar_async(
            Arc::clone(&state.sidecar),
            "voice.ptt_status",
            json!({ "mic_permission_granted": mic_consent }),
            SIDECAR_PING_TIMEOUT,
        )
        .await
    }

    #[tauri::command]
    pub async fn voice_ptt_start(
        state: tauri::State<'_, AppState>,
        device_index: Option<u32>,
        wake_word_enabled: Option<bool>,
    ) -> Result<Value, String> {
        start_voice_ptt_with(&state, device_index, wake_word_enabled).await
    }

    #[tauri::command]
    pub async fn voice_ptt_stop(state: tauri::State<'_, AppState>) -> Result<Value, String> {
        let privacy = state
            .privacy
            .lock()
            .map_err(|_| "Privacy settings lock poisoned".to_string())?
            .clone();

        let params = json!({
            "provider": privacy.ai_provider,
            "model": if privacy.ai_model.is_empty() { Value::Null } else { json!(privacy.ai_model) },
            "base_url": privacy.ai_base_url,
        });

        run_sidecar_async(
            Arc::clone(&state.sidecar),
            "voice.ptt_stop",
            params,
            SIDECAR_CALL_TIMEOUT,
        )
        .await
    }

    #[tauri::command]
    pub async fn voice_ptt_cancel(state: tauri::State<'_, AppState>) -> Result<Value, String> {
        run_sidecar_async(
            Arc::clone(&state.sidecar),
            "voice.ptt_cancel",
            json!({}),
            SIDECAR_PING_TIMEOUT,
        )
        .await
    }

    #[tauri::command]
    pub fn open_external_news_url(url: String) -> Result<(), String> {
        let validated = validate_external_https_url(&url)?;
        Command::new("rundll32.exe")
            .args(["url.dll,FileProtocolHandler", &validated])
            .spawn()
            .map(|_| ())
            .map_err(|err| format!("Failed to open external browser: {err}"))
    }
}

/// Enforces `PrivacySettings.mic_consent` before invoking sidecar `voice.ptt_start`.
pub async fn start_voice_ptt_with(
    state: &AppState,
    device_index: Option<u32>,
    wake_word_enabled: Option<bool>,
) -> Result<Value, String> {
    let mic_consent = state
        .privacy
        .lock()
        .map_err(|_| "Privacy settings lock poisoned".to_string())?
        .mic_consent;

    if !mic_consent {
        return Err(
            "Microphone consent is disabled; enable Mic Consent in Settings before recording"
                .to_string(),
        );
    }

    let params = json!({
        "mic_permission_granted": true,
        "device_index": device_index,
        "wake_word_enabled": wake_word_enabled.unwrap_or(false),
    });

    run_sidecar_async(
        Arc::clone(&state.sidecar),
        "voice.ptt_start",
        params,
        SIDECAR_CALL_TIMEOUT,
    )
    .await
}

/// Validates and normalizes `PrivacySettings` before updating application state.
pub fn validate_privacy_settings(mut settings: PrivacySettings) -> Result<PrivacySettings, String> {
    settings.ai_provider = settings.ai_provider.trim().to_ascii_lowercase();
    match settings.ai_provider.as_str() {
        "none" | "ollama" | "openai_local" => {}
        other => {
            return Err(format!(
                "Unsupported AI provider '{other}'; expected 'none', 'ollama', or 'openai_local'"
            ));
        }
    }

    settings.ai_model = settings.ai_model.trim().to_string();

    if let Some(raw_url) = settings
        .ai_base_url
        .take()
        .map(|u| u.trim().to_string())
        .filter(|u| !u.is_empty())
    {
        let lower = raw_url.to_ascii_lowercase();
        if !(lower.starts_with("http://127.0.0.1")
            || lower.starts_with("http://localhost")
            || lower.starts_with("https://"))
        {
            return Err(
                "ai_base_url must use https:// or local http://127.0.0.1 / http://localhost"
                    .to_string(),
            );
        }
        settings.ai_base_url = Some(raw_url);
    }

    Ok(settings)
}

/// Reads up to `limit` most recent JSONL entries from `audit_path`, returning an
/// empty vector if the file does not exist yet.
pub fn read_audit_history_from_path(audit_path: &Path, limit: usize) -> Result<Vec<Value>, String> {
    let capped = limit.min(MAX_AUDIT_HISTORY_LIMIT);
    if capped == 0 || !audit_path.exists() {
        return Ok(Vec::new());
    }

    let file = File::open(audit_path).map_err(|err| format!("Failed to open audit log: {err}"))?;
    let reader = BufReader::new(file);
    let mut entries = Vec::new();

    for line_res in reader.lines() {
        let line = line_res.map_err(|err| format!("Failed to read audit log line: {err}"))?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let parsed: Value = serde_json::from_str(trimmed)
            .map_err(|err| format!("Malformed JSON line in audit log: {err}"))?;
        entries.push(parsed);
    }

    if entries.len() > capped {
        let drain_count = entries.len() - capped;
        entries.drain(0..drain_count);
    }
    Ok(entries)
}

/// Validates an external article URL before handing it to the OS browser.
///
/// Requires `https://`, rejects credentials, whitespace/control chars,
/// backslashes, and private/loopback/link-local/obfuscated IP targets.
pub fn validate_external_https_url(raw_url: &str) -> Result<String, String> {
    if raw_url.is_empty() {
        return Err("URL must not be empty".to_string());
    }
    if raw_url != raw_url.trim()
        || raw_url
            .chars()
            .any(|ch| ch.is_control() || ch.is_whitespace())
    {
        return Err("URL must not contain whitespace or control characters".to_string());
    }
    if raw_url.contains('\\') {
        return Err("URL must not contain backslashes".to_string());
    }

    let scheme_sep = raw_url
        .find("://")
        .or_else(|| raw_url.find(':'))
        .ok_or_else(|| "URL is missing a scheme".to_string())?;
    let scheme = &raw_url[..scheme_sep];
    if !scheme.eq_ignore_ascii_case("https") || !raw_url[scheme_sep..].starts_with("://") {
        return Err(format!(
            "Disallowed URL scheme '{}'; only https:// links can be opened",
            scheme.to_ascii_lowercase()
        ));
    }

    let after_scheme = &raw_url[scheme_sep + 3..];
    let without_fragment = after_scheme
        .split_once('#')
        .map_or(after_scheme, |(before, _)| before);
    let authority_end = without_fragment
        .find(['/', '?'])
        .unwrap_or(without_fragment.len());
    let authority = &without_fragment[..authority_end];
    let rest = &after_scheme[authority_end..];

    if authority.is_empty() {
        return Err("URL is missing a host".to_string());
    }
    if authority.contains('@') {
        return Err("URLs with embedded credentials are prohibited".to_string());
    }

    let host = extract_host_from_authority(authority)?;
    if is_blocked_or_obfuscated_host(&host) {
        return Err(format!("Blocked private or disallowed host '{host}'"));
    }

    Ok(format!("https://{authority}{rest}"))
}

fn extract_host_from_authority(authority: &str) -> Result<String, String> {
    if let Some(rest) = authority.strip_prefix('[') {
        let close = rest
            .find(']')
            .ok_or_else(|| "Unclosed IPv6 bracket in URL".to_string())?;
        let ipv6_str = &rest[..close];
        let after = &rest[close + 1..];
        if let Some(port_str) = after.strip_prefix(':') {
            validate_port_str(port_str)?;
        } else if !after.is_empty() {
            return Err("Unexpected characters after IPv6 host".to_string());
        }
        Ipv6Addr::from_str(ipv6_str).map_err(|_| "Invalid IPv6 host literal".to_string())?;
        return Ok(ipv6_str.to_ascii_lowercase());
    }

    if authority.contains('[') || authority.contains(']') {
        return Err("Malformed brackets in URL authority".to_string());
    }

    match authority.rsplit_once(':') {
        Some((host, port_str)) => {
            if host.is_empty() || host.contains(':') {
                return Err("Invalid host in URL".to_string());
            }
            validate_port_str(port_str)?;
            Ok(host.to_ascii_lowercase())
        }
        None => Ok(authority.to_ascii_lowercase()),
    }
}

fn validate_port_str(port_str: &str) -> Result<(), String> {
    let port: u16 = port_str
        .parse()
        .map_err(|_| "Invalid TCP port in URL".to_string())?;
    if port == 0 {
        return Err("TCP port 0 is invalid".to_string());
    }
    Ok(())
}

fn is_blocked_or_obfuscated_host(host: &str) -> bool {
    if host.eq_ignore_ascii_case("localhost") || host.ends_with(".localhost") {
        return true;
    }
    if let Ok(v4) = Ipv4Addr::from_str(host) {
        return is_blocked_ip(IpAddr::V4(v4));
    }
    if let Ok(v6) = Ipv6Addr::from_str(host) {
        return is_blocked_ip(IpAddr::V6(v6));
    }

    let labels: Vec<&str> = host.split('.').collect();
    !labels.is_empty()
        && labels.len() <= 4
        && labels.iter().all(|label| {
            !label.is_empty()
                && if let Some(hex) = label
                    .strip_prefix("0x")
                    .or_else(|| label.strip_prefix("0X"))
                {
                    !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit())
                } else {
                    label.bytes().all(|b| b.is_ascii_digit())
                }
        })
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .manage(AppState::new())
        .invoke_handler(tauri::generate_handler![
            commands::get_app_status,
            commands::preview_operation,
            commands::execute_with_decision,
            commands::cancel_operation,
            commands::list_undo_records,
            commands::read_audit_history,
            commands::get_policy_info,
            commands::get_privacy_settings,
            commands::update_privacy_settings,
            commands::interpret_intent,
            commands::fetch_news_briefing,
            commands::list_voice_devices,
            commands::speak_text,
            commands::stop_speaking,
            commands::get_voice_ptt_status,
            commands::voice_ptt_start,
            commands::voice_ptt_stop,
            commands::voice_ptt_cancel,
            commands::open_external_news_url,
        ])
        .run(tauri::generate_context!())
        .expect("error while running SentinelAI Tauri application");
}

#[cfg(test)]
mod tests {
    use super::*;
    use sentinelai_core::contracts::{DecisionKind, ExecutionStatus};
    use sentinelai_core::policy::PolicyConfig;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn unique_temp_dir(prefix: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!("{prefix}_{}_{}", std::process::id(), nanos));
        fs::create_dir_all(&dir).expect("temp dir should be created");
        dir
    }

    #[test]
    fn open_external_news_url_validator_enforces_https_and_blocks_ssrf_and_scripts() {
        assert_eq!(
            validate_external_https_url("HTTPS://www.bbc.com/news/world-123?ref=rss&x=1#top")
                .expect("valid https news article URL should pass"),
            "https://www.bbc.com/news/world-123?ref=rss&x=1#top"
        );

        for bad in [
            "",
            "http://www.bbc.com/news",
            "javascript:alert(1)",
            "file:///C:/Windows/win.ini",
            "data:text/html,<script>alert(1)</script>",
            "https://user:pass@www.bbc.com/news",
            "https://127.0.0.1/admin",
            "https://169.254.169.254/latest/meta-data/",
            "https://[::1]/",
            "https://localhost/admin",
            "https://2130706433/admin",
            "https://0177.0.0.1/admin",
            "https://www.bbc.com/news\\..\\secret",
        ] {
            assert!(
                validate_external_https_url(bad).is_err(),
                "expected rejection for {bad:?}"
            );
        }
    }

    #[test]
    fn read_audit_history_handles_missing_file_and_returns_last_limit_lines() {
        let dir = unique_temp_dir("sentinelai_tauri_audit");
        let audit_path = dir.join("audit.jsonl");

        assert!(
            read_audit_history_from_path(&audit_path, 50)
                .expect("missing file should yield empty vec")
                .is_empty()
        );

        fs::write(
            &audit_path,
            "{\"seq\":1}\n{\"seq\":2}\n\n{\"seq\":3}\n{\"seq\":4}\n",
        )
        .expect("audit lines should be written");

        let last_two =
            read_audit_history_from_path(&audit_path, 2).expect("audit read should succeed");
        assert_eq!(last_two.len(), 2);
        assert_eq!(last_two[0]["seq"], 3);
        assert_eq!(last_two[1]["seq"], 4);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn app_state_preview_approve_execute_and_audit_flow() {
        let dir = unique_temp_dir("sentinelai_tauri_engine");
        let audit_path = dir.join("audit.jsonl");
        let engine = Arc::new(SentinelEngine::with_policy(
            audit_path.clone(),
            120,
            PolicyConfig::with_roots(vec![dir.clone()]),
        ));
        let state = AppState::with_engine(Arc::clone(&engine));

        let req_json = json!({
            "request_id": "req-tauri-1",
            "created_at_utc": "2026-12-21T00:00:00Z",
            "source": { "kind": "desktop_ui" },
            "user_intent_summary": "check memory usage",
            "operation": { "operation": "get_memory_info" }
        })
        .to_string();

        let preview = state
            .engine
            .preview_json(&req_json)
            .expect("preview should succeed");
        assert!(preview.policy_allowed);
        let nonce = preview
            .approval_nonce
            .clone()
            .expect("allowed preview must include nonce");

        let decision = PermissionDecision {
            preview_id: preview.preview_id.clone(),
            request_digest: preview.request_digest.clone(),
            approval_nonce: nonce,
            decision: DecisionKind::Approved,
            reason: Some("approved in test".to_string()),
        };

        let result = state.engine.execute_with_decision(decision);
        assert_eq!(result.status, ExecutionStatus::Succeeded);
        assert!(result.payload.is_some());

        // Rejected flow must not execute.
        let req2_json = json!({
            "request_id": "req-tauri-2",
            "created_at_utc": "2026-12-21T00:00:01Z",
            "source": { "kind": "desktop_ui" },
            "user_intent_summary": "check memory usage",
            "operation": { "operation": "get_memory_info" }
        })
        .to_string();
        let preview2 = state
            .engine
            .preview_json(&req2_json)
            .expect("second preview should succeed");
        let reject_decision = PermissionDecision {
            preview_id: preview2.preview_id,
            request_digest: preview2.request_digest,
            approval_nonce: preview2.approval_nonce.expect("nonce"),
            decision: DecisionKind::Rejected,
            reason: Some("user declined".to_string()),
        };
        let rejected_res = state.engine.execute_with_decision(reject_decision);
        assert_eq!(rejected_res.status, ExecutionStatus::RejectedOrCancelled);
        assert!(rejected_res.payload.is_none());

        let audit_entries =
            read_audit_history_from_path(&audit_path, 20).expect("audit history should parse");
        assert!(audit_entries.len() >= 5);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn privacy_settings_validates_provider_and_base_url() {
        let ok = validate_privacy_settings(PrivacySettings {
            mic_consent: true,
            external_ai_consent: false,
            ai_provider: "OLLAMA".to_string(),
            ai_model: " qwen2.5:3b ".to_string(),
            ai_base_url: Some("http://127.0.0.1:11434".to_string()),
        })
        .expect("valid local ollama settings should pass");
        assert_eq!(ok.ai_provider, "ollama");
        assert_eq!(ok.ai_model, "qwen2.5:3b");

        assert!(
            validate_privacy_settings(PrivacySettings {
                ai_provider: "arbitrary_eval".to_string(),
                ..PrivacySettings::default()
            })
            .is_err()
        );
        assert!(
            validate_privacy_settings(PrivacySettings {
                ai_provider: "ollama".to_string(),
                ai_base_url: Some("http://169.254.169.254/".to_string()),
                ..PrivacySettings::default()
            })
            .is_err()
        );
    }

    #[test]
    fn voice_ptt_start_rejects_when_mic_consent_is_disabled() {
        let dir = unique_temp_dir("sentinelai_tauri_voice_consent");
        let audit_path = dir.join("audit.jsonl");
        let engine = Arc::new(SentinelEngine::with_policy(
            audit_path,
            120,
            PolicyConfig::with_roots(vec![dir.clone()]),
        ));
        let state = AppState::with_engine(engine);

        let err = tauri::async_runtime::block_on(start_voice_ptt_with(&state, Some(0), Some(true)))
            .expect_err("voice_ptt_start must reject when mic_consent is false");
        assert!(err.contains("Microphone consent is disabled"));
        assert!(
            state.sidecar.lock().expect("sidecar mutex").is_none(),
            "sidecar must not be spawned when mic_consent is false"
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
