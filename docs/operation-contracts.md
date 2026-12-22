# SentinelAI Operation Contracts & Sidecar JSON-RPC Schemas

SentinelAI's core pipeline contracts are defined in Rust (`core/src/contracts.rs`) and mirrored as read-only DTOs in Python (`src/sentinelai/models.py`) and TypeScript (`ui/src/types.ts`). JSON is the wire format across both the PyO3 FFI boundary (`core/src/ffi.rs` <-> `src/sentinelai/bridge.py`) and the Tauri v2 desktop backend (`src-tauri/`).

---

## 1. `OperationRequest` & `OperationType`

### `OperationRequest`

Submitted by Python (`SentinelClient.build_request_json` / `IntentProposal.to_request_dict`) or the Tauri UI to Rust (`SentinelEngine.preview_json` / `preview_operation`):

```json
{
  "request_id": "550e8400-e29b-41d4-a716-446655440000",
  "created_at_utc": "2026-12-15T15:40:00Z",
  "source": { "kind": "user_cli" },
  "user_intent_summary": "Inspect system memory usage",
  "operation": {
    "operation": "get_memory_info",
    "parameters": {}
  }
}
```

| Field | Type | Notes |
| :--- | :--- | :--- |
| `request_id` | `string` (UUID) | Non-empty, no control characters |
| `created_at_utc` | `string` (ISO-8601 UTC) | Request timestamp |
| `source` | `RequestSource` | `{"kind": "user_cli"}`, `{"kind": "desktop_ui"}`, or `{"kind": "model_proposal", "model_id": "...", "prompt_hash": "..."}` |
| `user_intent_summary` | `string` | Untrusted display note; excluded from `request_digest` |
| `operation` | `OperationType` | Tagged object `{"operation": "<name>", "parameters": {...}}` (`#[serde(deny_unknown_fields)]`) |
| `timeout_ms` *(optional)* | `u64` | Default `5_000`, clamped to `500..=30_000` |
| `max_output_bytes` *(optional)* | `usize` | Default `65_536`, clamped to `1_024..=1_048_576` (executor tool cap: `1_024..=262_144`) |

### `OperationType` Variants (19 Closed Variants)

**System Telemetry (Milestone 2)**:

| Canonical `operation` | `parameters` | Description |
| :--- | :--- | :--- |
| `get_memory_info` | `{}` | Physical & swap memory stats (`MemoryStats`) |
| `get_cpu_info` | `{}` | CPU cores, brand, global & per-core usage (`CpuStats`) |
| `get_disk_info` | `{}` | Mounted disk volumes & capacity (`DiskVolume[]`) |
| `get_network_info` | `{}` | Network interface rx/tx byte counters (`NetworkInterfaceStats[]`) |
| `get_os_uptime` | `{}` | OS name/version/kernel/host & uptime (`OsUptimeInfo`) |
| `get_system_summary` | `{}` | Aggregated `SystemSummary` snapshot |
| `list_processes` | `{"name_filter": str \| null, "max_results": int}` | Bounded process list (`max_results` in `1..=200`) |

**Filesystem, Recycle Bin, Undo & Allowlisted Apps (Milestone 3)**:

- Read-only FS: `list_directory`, `find_files`, `get_file_metadata`, `read_text_file`
- Non-overwriting mutating FS (`ConflictPolicy::FailIfExists`): `create_directory`, `rename_item`, `copy_item`, `move_item`, `organize_by_category`, `move_to_recycle_bin`
- Recovery & apps: `undo_operation`, `launch_application` (`AllowlistedAppId`: `Notepad`, `Calculator`, `Explorer`)

**Bounded Allowlisted Tool Execution (Milestone 5A)**:

| Canonical `operation` | `parameters` | Rules & Constraints |
| :--- | :--- | :--- |
| `run_allowlisted_tool` | `{"tool": AllowlistedToolId, "args": list[str]}` | Runs inside Windows Job Object (`KILL_ON_JOB_CLOSE`) with cleared env |

- `tool` values (snake_case or PascalCase aliases):
  - `rustc_version` (`RustcVersion`) — requires `args: []`
  - `cargo_version` (`CargoVersion`) — requires `args: []`
  - `python_version` (`PythonVersion`) — requires `args: []`
  - `system_hostname` (`SystemHostname`) — requires `args: []`
  - `where_binary` (`WhereBinary`) — requires exactly `1` ASCII `[A-Za-z0-9_-]` binary name (`<= 64` chars)
- `args` policy bounds: max `8` items, each `<= 128` chars, passing `validate_safe_argument` (no shell metacharacters `& | ; > < \` $ ( ) ! " ' ^ %` or control characters).
- Example `OperationRequest.operation`:

```json
{
  "operation": "run_allowlisted_tool",
  "parameters": {
    "tool": "system_hostname",
    "args": []
  }
}
```

- `ExecutionResult.payload` on execution (`BoundedExecutionResult`):
  - `operation_id` (UUID), `tool` (PascalCase enum name e.g. `"SystemHostname"`), `outcome` (`"Succeeded" | "Failed" | "TimedOut" | "Cancelled" | "OutputTruncated"`), `exit_code` (`int | null`), `stdout` (`string`), `stderr` (`string`), `output_truncated` (`bool`), `duration_ms` (`int`), `recovery` (`"ProcessTerminated" | "CleanNoSideEffects" | "InterruptedNeedsCheck"`).

---

## 2. `OperationPreview` / `OperationPreviewView`

Returned by Rust `SentinelEngine.preview_operation` and parsed into `OperationPreviewView` in Python:

| Field | Type | Notes |
| :--- | :--- | :--- |
| `preview_id` | `string` (UUID) | Single-use key in `ApprovalStore` |
| `request_id` | `string` | Echoes `OperationRequest.request_id` |
| `request_digest` | `string` (SHA-256 hex) | Canonical hash of request + policy version (`"v1"`) |
| `policy_allowed` | `bool` | `false` if denied by policy |
| `denial_reason` | `string \| null` | Present when `policy_allowed == false` |
| `operation_label` | `string` | Fixed Rust template description |
| `resolved_arguments` | `dict[str, str]` | Normalized/clamped arguments |
| `expected_effects` | `list[str]` | Human-readable side effects |
| `risks` | `list[str]` | Human-readable risks |
| `risk_level` | `"Low" \| "Medium" \| "High" \| "Critical"` | Policy risk classification |
| `approval_nonce` | `string \| null` | Issued only when `policy_allowed == true` |
| `expires_at_utc` | `string` | UTC expiration timestamp (default +120s) |
| `canonical_targets` | `list[str]` | Canonicalized target labels/paths |
| `planned_diffs` | `list[FsMutationDiff]` | Per-item FS mutation diffs (`op`, `src_canonical`, `dst_canonical`, `bytes`, `conflict_detected`, `reversible_via_undo`) |

---

## 3. `PermissionDecision` / `PermissionDecisionPayload`

Constructed after the explicit user gate and validated with `#[serde(deny_unknown_fields)]` in Rust:

```json
{
  "preview_id": "...",
  "request_digest": "...",
  "approval_nonce": "...",
  "decision": "Approved",
  "reason": null
}
```

- `decision`: `"Approved" | "Rejected" | "Cancelled"` (Rust also defines `"Expired"`).
- `reason`: optional `string | null`.

---

## 4. `ExecutionResult` / `ExecutionResultView`

Returned by Rust `SentinelEngine.execute_with_decision`:

| Field | Type | Notes |
| :--- | :--- | :--- |
| `execution_id` | `string` (UUID) | Unique execution ID |
| `request_id` | `string` | Associated request ID (or `"unknown"` if invalidated before lookup) |
| `preview_id` | `string` | Associated preview ID |
| `status` | `ExecutionStatus` | `"Succeeded" \| "Failed" \| "Denied" \| "RejectedOrCancelled" \| "TimedOut" \| "OutputTruncated"` |
| `started_at_utc` | `string` | UTC start timestamp |
| `finished_at_utc` | `string` | UTC finish timestamp |
| `duration_ms` | `int` | Elapsed milliseconds |
| `exit_code` | `int \| null` | `0` on success, `1` on execution failure, `null` if denied/rejected |
| `payload` | `dict \| null` | Structured JSON result (e.g., `{"memory": {...}}` or `BoundedExecutionResult`) |
| `output_truncated` | `bool` | `true` when serialized payload exceeded `max_output_bytes` |
| `error_code` | `ErrorCode \| null` | `PolicyDenied`, `ApprovalInvalidated`, `UserRejected`, `UserCancelled`, `SysmonFailed`, `OutputLimitExceeded`, `TimedOut`, `InternalError` |
| `error_message` | `string \| null` | Human-readable error detail |
| `undo_record` | `UndoRecord \| null` | Inverse recovery metadata (`undo_id`, `inverse_action`, `created_at_utc`, `state`, `description`, `details`) |

---

## 5. PyO3 FFI Additions (`core/src/ffi.rs` & `src/sentinelai/bridge.py`)

- `SentinelClient.cancel_operation(operation_id: str) -> bool`: Signals cooperative cancellation (`CancellationHandle::cancel`) for an active `preview_id` or `execution_id`.
- `validate_feed_url(url: str, allowed_domains: Sequence[str] | None = None) -> dict[str, Any]`: Validates an external RSS/Atom feed URL through `core/src/net_policy.rs`, returning `{"normalized_url": str, "host": str, "port": int, "path_and_query": str}` or raising `ValueError` on `NetPolicyError`.

---

## 6. `AuditEvent` (`audit.jsonl`)

Each line in `%LOCALAPPDATA%\SentinelAI\audit\audit.jsonl` is an `AuditEvent` JSON object:

- `event_id`: UUID
- `timestamp_utc`: UTC ISO-8601 timestamp
- `stage`: `PreviewRequested | PolicyDenied | ApprovalGranted | ApprovalRejected | ApprovalCancelled | ApprovalInvalidated | ExecutionStarted | ExecutionFinished`
- `request_id`, `preview_id`, `execution_id`, `request_digest`, `operation`, `status`, `detail` (secret-redacted)
- `prev_event_hash`: SHA-256 hex digest of the preceding JSONL line

---

## 7. Python Sidecar Stdio JSON-RPC 2.0 Contracts (`src/sentinelai/sidecar.py`)

Launched by `src-tauri/src/sidecar_bridge.rs` via `python -u -m sentinelai.sidecar` over **piped `stdin` / `stdout`** (line-delimited JSON-RPC 2.0; zero open TCP ports; all logs directed to `stderr`; error messages scrubbed via `redact_secrets`).

### Error Codes

| Code | Meaning |
| :--- | :--- |
| `-32700` | Parse error (malformed JSON line) |
| `-32600` | Invalid Request (`jsonrpc != "2.0"` or missing `method`) |
| `-32601` | Method not found |
| `-32602` | Invalid params (`ValueError`, `TypeError`, `IntentInterpretationError`, `FeedValidationError`) |
| `-32000` | Sidecar runtime/policy error (`MicPermissionError`, `AudioCaptureError`, `SttError`, `TtsError`, `ProviderError`, unexpected error) |

### Supported Methods

| Method | Request `params` | Response `result` |
| :--- | :--- | :--- |
| `health.ping` | `{}` | `{"status": "ok", "version": "0.1.0", "python_pid": int}` |
| `ai.interpret` | `{"prompt": str, "provider"?: "none" \| "ollama" \| "openai_local", "model"?: str \| null, "base_url"?: str \| null, "allowed_roots"?: list[str] \| null}` | `{"requests": [OperationRequest...], "provider_id": str, "notes": str}` *(untrusted proposals only; deterministic proposals set `source: {"kind": "desktop_ui"}`)* |
| `news.briefing` | `{"categories"?: list[str] \| null, "max_stories"?: int, "offline_only"?: bool, "provider"?: str, "model"?: str \| null, "base_url"?: str \| null}` | `{"retrieved_facts": [NewsItem...], "summary": {"text": str, "highlights": [str], "summary_source": str, "is_ai_generated": bool}, "from_cache": bool, "stale": bool, "offline": bool, "generated_utc": str, "cached_at_utc": str \| null, "errors": [str]}` |
| `voice.devices` | `{}` | `{"devices": [{"index": int, "name": str, "max_input_channels": int, "default_samplerate": float, "is_default": bool}]}` |
| `voice.speak` | `{"text": str}` | `{"spoken": true, "backend_id": str}` |
| `voice.stop` | `{}` | `{"stopped": true, "backend_id": str}` |
| `voice.ptt_status` | `{"mic_permission_granted"?: bool}` | `{"state": ListeningState, "mic_permission_granted": bool, "max_duration_secs": 30.0, "recording_active": bool}` |
| `voice.ptt_start` | `{"mic_permission_granted": bool, "device_index"?: int \| null, "wake_word_enabled"?: bool}` | `{"state": "LISTENING", "recording_active": true}` *(rejects with `-32000` if `mic_permission_granted` is not `true`)* |
| `voice.ptt_stop` | `{"provider"?: str, "model"?: str \| null, "base_url"?: str \| null}` | `{"state": "IDLE", "transcript": {"text": str, "language": str, "confidence": float \| null, "backend_id": str, "duration_s": float, "untrusted_input": true} \| null, "requests": [OperationRequest...], "notes": str}` |
| `voice.ptt_cancel` | `{}` | `{"state": "CANCELLED", "recording_active": false}` |
