# SentinelAI Operation Contracts

SentinelAI's pipeline contracts are defined in Rust (`core/src/contracts.rs`) and mirrored as read-only DTOs in Python (`src/sentinelai/models.py`). JSON is the wire format across the PyO3 FFI boundary (`core/src/ffi.rs` <-> `src/sentinelai/bridge.py`).

---

## 1. `OperationRequest` & `OperationType`

### `OperationRequest`

Submitted by Python (`SentinelClient.build_request_json`) to Rust (`SentinelEngine.preview_operation`):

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
| `operation` | `OperationType` | Tagged object `{"operation": "<name>", "parameters": {...}}` |
| `timeout_ms` *(optional)* | `u64` | Default `5_000`, clamped to `500..=30_000` |
| `max_output_bytes` *(optional)* | `usize` | Default `65_536`, clamped to `1_024..=1_048_576` |

### `OperationType` Variants

**Verified (Milestone 2)**:

| Canonical `operation` | `parameters` | Description |
| :--- | :--- | :--- |
| `get_memory_info` | `{}` | Physical & swap memory stats (`MemoryStats`) |
| `get_cpu_info` | `{}` | CPU cores, brand, global & per-core usage (`CpuStats`) |
| `get_disk_info` | `{}` | Mounted disk volumes & capacity (`DiskVolume[]`) |
| `get_network_info` | `{}` | Network interface rx/tx byte counters (`NetworkInterfaceStats[]`) |
| `get_os_uptime` | `{}` | OS name/version/kernel/host & uptime (`OsUptimeInfo`) |
| `get_system_summary` | `{}` | Aggregated `SystemSummary` snapshot |
| `list_processes` | `{"name_filter": str \| null, "max_results": int}` | Bounded process list (`max_results` in `1..=200`) |

**Planned / Wave 3A (Milestone 3)**:

- Read-only FS: `list_directory`, `find_files`, `get_file_metadata`, `read_text_file`
- Non-overwriting mutating FS (`ConflictPolicy::FailIfExists`): `create_directory`, `rename_item`, `copy_item`, `move_item`, `organize_by_category`, `move_to_recycle_bin`
- Recovery & apps: `undo_operation`, `launch_application` (`AllowlistedAppId`: `Notepad`, `Calculator`, `Explorer`)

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
| `planned_diffs` *(Milestone 3)* | `list[FsMutationDiff]` | Per-item FS mutation diffs (`op`, `src_canonical`, `dst_canonical`, `bytes`, `conflict_detected`, `reversible_via_undo`) |

---

## 3. `PermissionDecision` / `PermissionDecisionPayload`

Constructed in Python after the `[y/N]` gate and validated with `#[serde(deny_unknown_fields)]` in Rust:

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
| `payload` | `dict \| null` | Structured JSON result (e.g., `{"memory": {...}}`) |
| `output_truncated` | `bool` | `true` when serialized payload exceeded `max_output_bytes` |
| `error_code` | `ErrorCode \| null` | `PolicyDenied`, `ApprovalInvalidated`, `UserRejected`, `UserCancelled`, `SysmonFailed`, `OutputLimitExceeded`, `TimedOut`, `InternalError` |
| `error_message` | `string \| null` | Human-readable error detail |
| `undo_record` *(Milestone 3)* | `UndoRecord \| null` | Inverse recovery metadata (`undo_id`, `inverse_action`, `created_at_utc`, `state`, `description`, `details`) |

---

## 5. `AuditEvent` (`audit.jsonl`)

Each line in `%LOCALAPPDATA%\SentinelAI\audit\audit.jsonl` is an `AuditEvent` JSON object:

- `event_id`: UUID
- `timestamp_utc`: UTC ISO-8601 timestamp
- `stage`: `PreviewRequested | PolicyDenied | ApprovalGranted | ApprovalRejected | ApprovalCancelled | ApprovalInvalidated | ExecutionStarted | ExecutionFinished`
- `request_id`, `preview_id`, `execution_id`, `request_digest`, `operation`, `status`, `detail` (secret-redacted)
- `prev_event_hash`: SHA-256 hex digest of the preceding JSONL line

