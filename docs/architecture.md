# SentinelAI Architecture

## 1. Hybrid Python–Rust Boundary

SentinelAI separates untrusted AI/application orchestration from trusted system policy and execution:

| Layer | Location | Responsibility | Trust Level |
| :--- | :--- | :--- | :--- |
| **Rust Core** | `core/src/` (`sentinelai_core`) | Typed contracts, default-deny allowlist, Windows path/reparse validation, SHA-256 request digesting, single-use approval nonces, OS telemetry, bounded process execution, append-only audit log | **Trusted policy & execution core** |
| **PyO3 FFI Bridge** | `core/src/ffi.rs` (`sentinelai._core`), `src/sentinelai/bridge.py`, `src/sentinelai/_core.pyi` | Marshals Python types across FFI, releases the GIL during blocking/cancellable Rust calls, surfaces typed Python errors | **Thin boundary** |
| **Python App & AI** | `src/sentinelai/` | CLI/orchestration, DTO display formatting, local/opt-in LLM adapters, intent parsing into `OperationRequest` proposals | **Untrusted orchestration** |
| **Desktop UI** *(Phase 6+)* | Evaluation target: Tauri v2 (preferred) vs PySide6 | Renders `OperationPreview` verbatim and collects one-time human approval | **Presentation & approval gate** |

### Crate & Build Separation

- `core/Cargo.toml` defines `[lib] name = "sentinelai_core"` with `crate-type = ["cdylib", "rlib"]`.
- Pure-Rust modules compile into the `rlib` target without linking `libpython`, so `cargo test` and `cargo clippy` run fast and independently.
- `core/src/ffi.rs` is gated behind `#[cfg(feature = "extension-module")]`, enabled only when Maturin builds the `cdylib` (`_core.cp312-win_amd64.pyd`).

### Honest Process-Boundary Note

Because PyO3 loads `sentinelai._core` into the same OS process as Python, Rust enforces policy only for operations routed through `sentinelai_core`. It is **not** an OS-level sandbox against compromised Python code in the same process. Python code must never reimplement policy checks or bypass Rust with direct subprocess/filesystem calls for system actions.

---

## 2. The 11-Step Approval Pipeline

Every system operation—including read-only inspection—follows a strict 11-step lifecycle:

```text
 1. User input
 2. Intent interpretation        (Python AI / CLI produces untrusted proposal)
 3. OperationRequest             (Typed request sent to Rust)
 4. Rust policy check            (Default-deny allowlist, path/reparse/blocklist validation)
 5. OperationPreview             (Rust builds canonical preview, effects, risks, SHA-256 digest, nonce, TTL)
 6. User authorization           (User inspects verbatim preview -> Approved | Rejected | Cancelled)
 7. Revalidation                 (Rust verifies unused nonce, matching digest, unexpired TTL, and TOCTOU path recheck)
 8. Controlled execution         (Rust executes bounded native API or allowlisted direct binary; GIL released)
 9. ExecutionResult / Error      (Structured output, exit code, duration, truncation flag)
10. AuditEvent                   (Append-only rotating JSONL with secret redaction)
11. Cancellation / Recovery      (Live handle cancellation, Job Object termination, explicit undo preview if applicable)
```

### Core Safety Invariants

- **One-time exact authorization**: Approval is bound to `(preview_id, request_digest, approval_nonce)` with a short TTL. Any change invalidates approval; rejected or cancelled requests are never retried automatically.
- **Windows path normalization (`core/src/policy.rs`, upcoming)**:
  1. Reject empty paths, NUL bytes, raw `\\?\`, `\\.\` device paths, and `\\server\share` UNC paths before filesystem access.
  2. Walk path components via `symlink_metadata()` to block `FILE_ATTRIBUTE_REPARSE_POINT` (symlinks, junctions, mount points) by default.
  3. Canonicalize with `std::fs::canonicalize()`, reject `\\?\UNC\...`, and strip `\\?\` consistently into normalized `C:\...` paths for case-insensitive allowlist checks and display.
  4. Enforce sensitive-path blocklists (`.env*`, `*.pem`, `*.key`, `*.pfx`, `.git/`, `.ssh/`, `C:\Windows`, `Program Files`) and re-run validation at step 7 (TOCTOU protection).
- **Bounded execution & audit**: Child processes (Phase 5) run via direct `Command::new` (never `cmd /c` or `powershell -Command`) inside Windows Job Objects (`KILL_ON_JOB_CLOSE`) with hard timeouts and output caps. Audit logs write outside Git (`%LOCALAPPDATA%\SentinelAI\audit\audit.jsonl`) with size rotation and secret scrubbing.

---

## 3. Target Hardware Profile & Local AI Constraints

SentinelAI is designed and verified against the developer workstation:

- **OS**: Microsoft Windows 11 Pro (64-bit)
- **CPU**: Intel Core i7-8850H @ 2.60 GHz (6 cores / 12 logical processors)
- **System RAM**: ~16 GB (`15.76 GB`)
- **GPUs**:
  - NVIDIA Quadro P1000 (**4 GB VRAM**)
  - Intel UHD Graphics 630 (1 GB)

### Scheduling & Resource Implications

- **Local LLM headroom**: Local inference (Phase 4, e.g. Ollama on `127.0.0.1:11434` or `llama-server`) targets 3B–4B `Q4_K_M` models (~2.2–2.8 GB VRAM) with CPU fallback so the 4 GB Quadro P1000 and 16 GB RAM retain headroom for Windows and the desktop UI.
- **Voice mutual exclusion (Phase 6B)**: GPU speech-to-text must **never** be loaded into the 4 GB Quadro P1000 alongside the local LLM. Voice capture defaults to CPU INT8 STT (`whisper.cpp` / `faster-whisper`) + CPU TTS (`piper`/SAPI), or uses an explicit `ModelSlotLock` to evict the LLM before using GPU STT.
- **External model opt-in**: Local inference is the default; sending local files, execution output, or personal data to an external model requires explicit user consent.

