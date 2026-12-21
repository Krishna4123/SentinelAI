# SentinelAI Security Model

SentinelAI treats natural-language prompts, model outputs, filenames, and tool output as **untrusted data**. Trusted Rust code (`core/src/`) enforces default-deny validation, single-use authorization, bounded execution, and audit logging.

---

## 1. Default-Deny Policy (`core/src/contracts.rs`, `core/src/policy.rs`)

- **Closed operation allowlist**: `OperationType` is a closed Rust enum with a custom `Deserialize` implementation and `#[serde(deny_unknown_fields)]`. Unknown operation names, extra JSON keys, or unexpected parameters fail closed before reaching execution.
- **Policy versioning & bounds clamping** (`POLICY_VERSION = "v1"`):
  - `timeout_ms` is clamped to `500..=30_000` (default `5_000`).
  - `max_output_bytes` is clamped to `1_024..=1_048_576` (default `65_536`); oversized payloads fail with `OutputTruncated` / `OutputLimitExceeded`.
  - `list_processes` requires `max_results` in `1..=200` and rejects `name_filter` values longer than `128` characters/bytes or containing control characters / NUL (`\0`).
- **Untrusted intent isolation**: `OperationRequest.user_intent_summary` is treated strictly as an annotation and is excluded from policy authority and `request_digest` calculation.

---

## 2. Cryptographic Digest, Single-Use Nonce, TTL & TOCTOU Revalidation (`core/src/approval.rs`)

Every allowed operation preview enters a thread-safe `ApprovalStore`:

1. **Canonical SHA-256 `request_digest`**: Computed over `policy_version`, `request_id`, `source`, `canonical_operation`, `resolved_arguments`, `canonical_targets`, `effective_timeout_ms`, and `effective_max_output_bytes`.
2. **Single-use `approval_nonce` & short TTL**: `register_preview` generates a fresh UUID `preview_id` and `approval_nonce`, storing the pending entry with `expires_at = now + ttl_seconds` (`DEFAULT_APPROVAL_TTL_SECS = 120`). Denied previews never receive an `approval_nonce`.
3. **Atomic consumption & verification**: `consume_and_revalidate` removes `preview_id` from the `Mutex<HashMap<...>>` atomically on the first decision so a preview can never be replayed:
   - `DecisionKind::Rejected` or `DecisionKind::Cancelled` immediately returns `RejectedOrCancelled` (`UserRejected` / `UserCancelled`) without executing anything and without automatic retry.
   - Missing/already-consumed `preview_id`, expired TTL (`now > expires_at`), `request_digest` mismatch, or constant-time `approval_nonce` mismatch all fail closed with `ApprovalFailure::Invalidated` (`ErrorCode::ApprovalInvalidated`).
4. **Pre-execution TOCTOU revalidation**: Even after digest, nonce, and TTL succeed, `ApprovalStore` re-runs `validate_request` immediately before execution so state drift between preview and execution cannot bypass policy.

---

## 3. Windows Path, Reparse-Point, ADS & UNC Validation (Milestone 3 Policy Design)

Filesystem operations (introduced in Milestone 3) add strict Windows path normalization and containment checks before preview and again at TOCTOU revalidation:

1. **Raw lexical rejection** (before any filesystem call): Reject empty paths, NUL bytes, control characters, `..` traversal components, raw `\\?\` extended prefixes, `\\.\` device paths, UNC shares (`\\server\share`), NTFS alternate data streams (`:` outside the drive letter `C:\`), and trailing dots/spaces on path components.
2. **Reparse-point walk**: Inspect every existing path component (and existing parent components for paths being created) via `std::fs::symlink_metadata()` and `FILE_ATTRIBUTE_REPARSE_POINT` to default-deny symlinks, NTFS junctions, and mount points.
3. **Canonicalization & `\\?\` stripping**: Call `std::fs::canonicalize()`, reject `\\?\UNC\...`, and strip `\\?\` consistently into normalized `C:\...` `PathBuf` values for display and allowlist comparison.
4. **Safe-root containment & sensitive-path blocklist**: Enforce case-insensitive Windows prefix containment inside configured `PolicyConfig::allowed_roots` and block sensitive targets (`.env*`, `*.pem`, `*.key`, `*.pfx`, `*.p12`, `.git`, `.ssh`, `C:\Windows`, `Program Files`, and credential/browser storage).
5. **Non-destructive mutation rules**: Mutating operations use `ConflictPolicy::FailIfExists` (no silent overwrites), deletions go to the Windows Recycle Bin (`trash`, never hard delete), and `UndoOperation` requires a fresh `OperationPreview` + explicit user approval (with SHA-256 hash verification for `RemoveExactHashCopy`).

---

## 4. No Unrestricted Shell Execution

- System telemetry (`core/src/sysmon.rs`) uses native Win32 APIs via `sysinfo`—zero PowerShell or `cmd.exe` subprocesses.
- Python `eval`/`exec`, `subprocess(..., shell=True)`, `cmd /c`, and `powershell -Command` are banned.
- Future application launching (`core/src/app_launch.rs`, Milestone 3) uses a closed `AllowlistedAppId` enum invoked directly via `std::process::Command` without shell interpolation.

---

## 5. Tamper-Evident Audit Logging (`core/src/audit.rs`, `core/src/engine.rs`)

- **Location**: Defaults to `%LOCALAPPDATA%\SentinelAI\audit\audit.jsonl` (outside the Git repository).
- **Hash chaining**: Each JSONL record stores `prev_event_hash` equal to the SHA-256 hex digest of the previous line (starting from a 64-zero genesis hash).
- **Rotation**: Rotates at `10 MiB` (`DEFAULT_MAX_AUDIT_BYTES`), retaining up to `5` archived files (`DEFAULT_MAX_ROTATED_FILES`).
- **Secret redaction**: Deterministically scrubs `Bearer <token>` and `API_KEY=...`, `TOKEN=...`, `SECRET=...`, `PASSWORD=...` patterns before writing to disk.
- **Fail-closed execution**: `SentinelEngine::execute_with_decision` aborts execution (`ErrorCode::InternalError`) if recording `ApprovalGranted` or `ExecutionStarted` fails.

---

## 6. Single-Process PyO3 Trust-Boundary Limits

Because PyO3 loads `sentinelai._core` into the same OS process as the Python interpreter:

- Rust enforces policy, approval nonces, path validation, and audit logging **for all operations routed through `sentinelai_core`**.
- An in-process Rust extension is **not** an OS-level sandbox against compromised or malicious Python code running in the same process. SentinelAI therefore keeps all security logic in Rust and forbids bypassing `SentinelClient` / `sentinelai_core` in Python application code.

