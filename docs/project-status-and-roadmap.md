# SentinelAI — Detailed Project Status, Inventory & Future Roadmap

> **Snapshot date:** 2026-12-22  
> **Repository:** `D:\Projects\AI-Projects\SentinelAI`  
> **Git HEAD:** `a7e51ea` (`feat: initialize SentinelAI core engine and project structure`)  
> **Overall Completion:** **~85–90% implemented** | **~82% independently verified**  
> **Current Phase:** Milestone 6 (Tauri v2 Desktop UI) — Python sidecar (`81/81` pytest), `ui/dist` (`0` TS errors), and `src-tauri/` (`cargo fmt`/`clippy`/`test` `5/5`) all pass; awaiting `@tauri-apps/cli` install + live desktop window E2E launch & Milestone 7 hardening/packaging.

---

## 1. Executive Summary

SentinelAI is a **local-first, security-hardened hybrid Python + Rust Windows desktop assistant**. Instead of giving an LLM unrestricted shell access, every operation flows through a typed, default-deny Rust execution core (`sentinelai_core`) enforcing strict schema validation, Windows path/reparse/ADS/UNC containment, SHA-256 request-digest binding, single-use `approval_nonce`s, pre-execution TOCTOU revalidation, Windows Job Object process limits, and SHA-256 hash-chained, secret-redacted JSONL audit logging.

### High-Level Progress by Milestone

| Milestone | Scope | Implementation | Verification | Status |
| :--- | :--- | :---: | :---: | :--- |
| **M0** | Repository Audit, Architecture & Contracts | 100% | 100% | Complete & Verified |
| **M1** | Hybrid Python + Rust Foundation (PyO3 + Maturin) | 100% | 100% | Complete & Verified |
| **M2** | Windows System Monitoring & Secure Execution Pipeline | 100% | 100% | Complete & Verified |
| **M3** | Filesystem, Recycle Bin, Undo & Allowlisted App Control | 100% | ~91% (sandbox caveat) | Complete; 4 Windows sandbox tests need native PowerShell re-run |
| **M4** | AI Intelligence Layer (Deterministic + LLM + Planner) | 100% | 100% | Complete & Verified |
| **M5** | Bounded Process Executor, SSRF Guard, News, Voice & CLI | 100% | 100% | Complete & Verified |
| **M6** | Tauri v2 Desktop UI (`ui/`, `sidecar.py`, `src-tauri/`) | ~95% | ~85% | `sidecar.py`, `ui/dist`, & `src-tauri/` all pass build/tests; live window E2E pending |
| **M7** | Hardening, Optimization, Full Docs & Windows Packaging | 0% | 0% | Not Started |

**Visual Progress**

```text
M0 Audit & Architecture       [####################] 100%  Verified
M1 PyO3 + Maturin Foundation  [####################] 100%  Verified
M2 Sysmon & Security Pipeline [####################] 100%  Verified
M3 Filesystem, Undo & Apps    [####################] 100%  Verified (native PS rerun pending for 4 tests)
M4 AI Intent & Planner Layer  [####################] 100%  Verified
M5 Executor, SSRF, News, Voice[####################] 100%  Verified
M6 Tauri v2 Desktop UI        [###################-]  95%  sidecar, ui/dist & src-tauri tests pass; live launch pending
M7 Hardening & Packaging      [--------------------]   0%  Planned
```

---

## 2. Verified Environment & Target Hardware Baseline

| Component | Observed Value | Notes |
| :--- | :--- | :--- |
| **OS** | Microsoft Windows 11 Pro (`10.0.26300`, Build `26300`, 64-bit) | Native x64 desktop target |
| **CPU** | Intel Core i7-8850H @ 2.60 GHz (6 cores / 12 logical) | Used for CPU INT8 STT & fallback inference |
| **RAM** | `15.76 GB` | Constrains concurrent loaded AI models |
| **GPUs** | NVIDIA Quadro P1000 (`4 GB` VRAM) + Intel UHD Graphics 630 | Local LLM capped around 3B–4B Q4_K_M; CPU STT default |
| **Rust / Cargo** | `rustc 1.100.1`, `cargo 1.100.1`, `clippy 0.1.100`, `rustfmt 1.11.0-stable` | `stable-x86_64-pc-windows-msvc` |
| **C++ Toolchain** | VS 2022 Community MSVC `14.44.35207`, Windows SDK `10.0.26100.0` | `vcvars64.bat` needed in some sandboxed shells |
| **Python / uv** | Python `3.12.4`, `uv 0.9.30` | `.venv` isolated from Anaconda base |
| **Node / npm** | Node `v20.20.0`, npm `10.8.2` | Ready for Vite + React + TS & `@tauri-apps/cli` |
| **WebView2** | Microsoft Edge WebView2 Runtime `159.0.4402.72` | Already installed on host for Tauri v2 |
| **Git** | `git version 2.46.2.windows.1` | HEAD `a7e51ea` (with M5B + M6 uncommitted files) |
| **Dev Tools** | Antigravity IDE, Herdr, OpenCode | Dev tools only — zero runtime dependency |

### Known Environment Gotchas
- **`CONDA_PREFIX` vs `VIRTUAL_ENV`**: When Anaconda sets `CONDA_PREFIX` in the ambient PowerShell shell, `uv run maturin develop` fails unless you run `Remove-Item Env:CONDA_PREFIX -ErrorAction SilentlyContinue` first.
- **Anaconda global `pytest`**: Global `C:\Users\Dell\anaconda3\Scripts\pytest.exe` previously shadowed `uv run pytest`. Always prefer `.\.venv\Scripts\python.exe -m pytest -v`.
- **Windows NTFS Symlinks (`360 Total Security` / sandbox)**: Pytest's default `tmpdir` plugin creates NTFS symlinks, which triggered security restrictions. Fixed permanently via `addopts = "-p no:tmpdir"` in `pyproject.toml` and a plain `tempfile.TemporaryDirectory` `tmp_path` fixture in `tests/conftest.py`.
- **`mklink /J` & `%TEMP%` Recycle Bin inside sandbox**: Sandboxed shells return `Access is denied.` for `mklink /J` and `0x80270021` for `trash::delete_all` on `%TEMP%`. Those tests passed before the sandbox restriction and should be re-confirmed in native PowerShell.

---

## 3. Architecture Overview

SentinelAI supports **two entry surfaces** sharing the exact same Rust policy & execution engine (`sentinelai_core`):

1. **CLI & Python API Surface**: Python CLI / AI / Voice / News → PyO3 native extension (`sentinelai._core`) → `sentinelai_core` (`cdylib`).
2. **Tauri v2 Desktop Surface (Option A — Selected)**: React/TS UI (`ui/dist`) → Tauri v2 Rust backend (`src-tauri/`) → `sentinelai_core` (`rlib`) **directly in Rust**, spawning Python (`python -m sentinelai.sidecar`) strictly over **line-delimited stdio JSON-RPC 2.0** (zero open TCP ports!) for AI intent interpretation, news briefings, and voice/TTS.

```mermaid
flowchart LR
    UI["Tauri v2 Desktop UI (ui/dist)"] -->|Tauri IPC| TAURI["src-tauri (Rust Backend)"]
    CLI["CLI (sentinelai)"] -->|PyO3 _core| CORE["sentinelai_core (Trusted Rust Engine)"]
    TAURI -->|Direct rlib call| CORE
    TAURI <-->|Stdio JSON-RPC 2.0<br/>No TCP Ports| PY["Python Sidecar<br/>(AI, News, Voice/TTS)"]
    PY -.->|Untrusted Proposals Only| TAURI
    CORE --> SYSMON["Windows Telemetry (sysinfo)"]
    CORE --> FS["Safe FS, Recycle Bin & Undo"]
    CORE --> EXEC["Bounded Process Executor (Job Objects)"]
    CORE --> NET["SSRF / URL Policy Guard"]
    CORE --> AUDIT["Hash-Chained Redacted audit.jsonl"]
```

### Mandatory 11-Step Execution Pipeline
Every operation (typed, natural-language, voice, dashboard, or file manager) follows:

1. **User input** (text, CLI flag, UI action, or voice transcript)
2. **Intent interpretation** (deterministic offline rules or untrusted LLM JSON proposal)
3. **Structured `OperationRequest`** (closed `OperationType` enum with `deny_unknown_fields`)
4. **Rust validation & policy checks** (parameter bounds, Windows path/reparse/ADS/UNC checks, sensitive blocklist)
5. **`OperationPreview`** (SHA-256 `request_digest`, canonical targets, `planned_diffs`, risk level, effects, risks, single-use `approval_nonce`, `120s` TTL)
6. **Explicit user authorization** (`[y/N]` in CLI or Approve/Reject click in Tauri — never auto-approved)
7. **Final revalidation (TOCTOU guard)** (atomic nonce consume, constant-time nonce match, digest match, TTL check, re-validate paths/plans)
8. **Controlled execution** (`sysmon`, `fs_ops`, `app_launch`, or `executor` with Job Objects/timeouts/cancellation)
9. **Structured `ExecutionResult` / `ExecutionError`** (status, exit code, payload, `output_truncated`, `undo_record`)
10. **Tamper-evident `AuditEvent`** (`%LOCALAPPDATA%\SentinelAI\audit\audit.jsonl`, SHA-256 hash chain, secret redaction, `10 MiB × 5` rotation, fail-closed pre-execution write)
11. **Cancellation & Recovery metadata** (`CancellationHandle`, `UndoRecord`, `RecoveryMetadata`)

### Honest Trust-Boundary Statement
- **PyO3 CLI path**: Python and Rust share one OS process; `sentinelai_core` enforces policy for calls routed through it, not against compromised in-process Python code.
- **Tauri v2 Desktop path**: Stronger isolation — the trusted Rust core and approval UI surface live in `src-tauri/`, while Python AI/News/Voice runs out-of-process over stdio JSON-RPC and can only return *proposals* (never execute OS commands).

---

## 4. Detailed Completion Status by Milestone

### Milestone 0 — Repository Audit & Architecture (100% Complete & Verified)
- Audited existing repo, `AGENTS.md`, `opencode.json`, Git state, hardware, and toolchains.
- Identified older 6-test `used_memory_percent` implementation and missing `.venv` dev tools.
- Defined the 11-step pipeline, shared typed contracts, exclusive file-ownership matrix, and Milestone 1–7 plan.
- Identified security mismatch in untracked `.opencode/agents/sentinel-coder.md` (`permissions:` list vs OpenCode v1 `permission:` map).

### Milestone 1 — Hybrid Python + Rust Foundation (100% Complete & Verified)
- Hardened `used_memory_percent(total_bytes: u64, available_bytes: u64) -> Option<u8>` in `core/src/lib.rs`:
  - Returns `None` for `total_bytes == 0` and `available_bytes > total_bytes` (`checked_sub`).
  - Uses overflow-safe `u128::from(...)` arithmetic and checked `u8::try_from(percent).ok()`.
  - Documents integer truncation (`1/3 -> 33`, `999/1000 -> 99`) with Python-oriented `///` doc comments & doctest.
  - Removed obsolete Cargo template `add` and `tests::it_works`.
  - Added 7 unit tests + 1 doctest.
- Configured PyO3 (`0.30.1`, optional behind `extension-module` feature) + Maturin (`1.16.0`) with `crate-type = ["cdylib", "rlib"]` so `cargo test` runs without linking `libpython`.
- Built `src/sentinelai/_core.cp312-win_amd64.pyd`, `src/sentinelai/_core.pyi`, `src/sentinelai/bridge.py`, and `tests/test_milestone1.py` (12 passing tests).
- Installed dev tooling in `.venv` (`pytest 9.2.0`, `ruff 0.17.7`, `maturin 1.16.0`).

### Milestone 2 — Windows System Monitoring & Secure Execution Pipeline (100% Complete & Verified)
- Implemented native Windows telemetry in `core/src/sysmon.rs` using `sysinfo = "0.40.5"` (**zero PowerShell subprocesses**):
  - `MemoryStats` (feeds real bytes into `used_memory_percent`), `CpuStats` (two-refresh `MINIMUM_CPU_UPDATE_INTERVAL`), `DiskVolume`, `NetworkInterfaceStats`, `OsUptimeInfo`, `ProcessSummary`, `SystemSummary`.
- Implemented core security pipeline modules:
  - `core/src/contracts.rs`: closed `OperationType`, `OperationRequest`, `OperationPreview`, `PermissionDecision`, `ExecutionResult`, `AuditEvent`.
  - `core/src/policy.rs`: default-deny validation, `POLICY_VERSION = "v1"`, SHA-256 `request_digest` ignoring untrusted `user_intent_summary`, parameter clamping.
  - `core/src/approval.rs`: thread-safe single-use `ApprovalStore` with `120s` TTL, injectable clock, constant-time nonce check, TOCTOU policy revalidation.
  - `core/src/audit.rs`: SHA-256 hash-chained JSONL `AuditLogger`, secret redaction (`Bearer`, `API_KEY`, `TOKEN`, `SECRET`, `PASSWORD`), `10 MiB` × 5 file rotation.
  - `core/src/engine.rs`: `Send + Sync` `SentinelEngine` orchestrating preview → approve/reject → revalidate → execute → audit.
- Exposed `SentinelEngine` via PyO3 (`py.detach` GIL release) in `core/src/ffi.rs` and `SentinelClient` in `src/sentinelai/bridge.py`.
- Implemented `src/sentinelai/models.py`, `src/sentinelai/display.py`, and `src/sentinelai/cli.py` (`ram`, `cpu`, `disk`, `network`, `uptime`, `summary`, `processes`, `memory-percent`) with mandatory `Approve execution? [y/N]: ` gate (no `--yes` flag).
- Added `tests/test_models.py` (14 tests) and `tests/test_milestone2.py` (8 tests) + `core/tests/security_pipeline.rs` (initially 7 tests).
- Added `*.pdb` to `.gitignore` and wrote `README.md`, `docs/architecture.md`, `docs/python-rust-integration.md`.

### Milestone 3 — Filesystem, Recycle Bin, Undo & Allowlisted App Control (100% Implemented; Sandbox Caveat Noted)
- Extended `contracts.rs` to **19 closed `OperationType` variants** (`ConflictPolicy::FailIfExists`, `AllowlistedAppId`, `FsMutationDiff`, `UndoInverseAction`, `UndoRecord`).
- Extended `policy.rs` with `PolicyConfig` (default roots: `Desktop`, `Documents`, `Downloads`, `Pictures`; injectable roots for tests) and full Windows `validate_path`:
  - Rejects empty, NUL/control chars, `..`, raw `\\?\`, `\\.\`, UNC `\\server\share`, NTFS ADS `:`, trailing dots/spaces, and reserved Windows device names.
  - Walks every path component via `symlink_metadata()` to block `FILE_ATTRIBUTE_REPARSE_POINT` (symlinks, NTFS junctions, mount points).
  - Canonicalizes, rejects `\\?\UNC\`, strips `\\?\` consistently, enforces case-insensitive root containment, and blocks `.env*`, `*.pem`/`*.key`/`*.pfx`/`*.p12`, `.git`, `.ssh`, `Windows`, `Program Files`, and `AppData` credential/browser/`SentinelAI\audit` paths.
- Implemented `core/src/fs_ops.rs`:
  - Read-only: `list_directory`, `find_files`, `get_file_metadata`, `read_text_file`.
  - Mutating (never silently overwrites): `create_directory`, `rename_item`, `copy_item` (`OpenOptions::create_new(true)` + post-copy SHA-256 verification), `move_item`, `organize_by_category` (deterministic preview plan + TOCTOU `plans_match` check + mid-batch rollback), `move_to_recycle_bin` (`trash = "5.4.2"` Windows `IFileOperation`, never hard-delete), and `execute_undo` (`DeleteEmptyDir`, `RenameBack`, `MoveBack`, `RemoveExactHashCopy` with SHA-256 check, `BatchMoveBack`, requiring fresh preview + approval).
- Implemented `core/src/app_launch.rs`:
  - Direct `std::process::Command` launcher allowlisted strictly to `Notepad` (optional safe non-executable file), `Calculator` (no target), and `Explorer` (existing safe directory) — zero `cmd /c` or `powershell -Command`.
- Exposed `allowed_roots`, `list_undo_records`, `get_undo_record` in `ffi.rs` & `bridge.py`.
- Added CLI subcommands: `ls`, `find`, `stat`, `read`, `mkdir`, `rename`, `copy`, `move`, `organize`, `trash`, `undo`, `launch`, and `session` (`interactive` alias for same-session undo).
- Wrote `docs/security-model.md`, `docs/operation-contracts.md`, `core/tests/filesystem_tests.rs` (8 tests), and `tests/test_milestone3.py` (4 tests).

### Milestone 4 — AI Intelligence Layer (100% Complete & Verified)
- `src/sentinelai/ai/provider.py`:
  - `LLMProvider` protocol, `NullProvider` (offline default), `LocalOllamaProvider` (stdlib `urllib.request`, `http://127.0.0.1:11434`, default `qwen2.5:3b` for 4 GB VRAM), `OpenAICompatibleLocalProvider` (loopback-only for `llama-server`), and opt-in `RemoteLLMProvider` (`https://` + explicit `egress_consent_granted` / `consent_callback` gate + secret scrubbing in exceptions).
- `src/sentinelai/ai/context.py`: `ConversationContext` (`max_turns=10` sliding window) and `redact_secrets` (`Bearer`, `API_KEY`/`TOKEN`/`SECRET`/`PASSWORD`, `sk-`/`ghp_`/`AIza`).
- `src/sentinelai/ai/intent.py`:
  - `IntentInterpreter` with **14+ offline deterministic command rules** (RAM, CPU, disk, network, uptime, summary, processes, `list_directory`, `find_files`, `create_directory`, `read_text_file`, `launch_application`, `undo_operation`) — works with zero LLM/internet!
  - Untrusted LLM JSON fallback (`strip_markdown_fences`, `parse_llm_operation_payload`, tagged `source={"kind": "model_proposal", "model_id", "prompt_hash"}`).
- `src/sentinelai/ai/planner.py`: `TaskPlanner`, `ExecutionPlan`, `PlanStep` — every step executes individually through Rust `preview_operation` → explicit user approval → `execute_with_decision`, halting immediately on denial/rejection/failure.
- Fixed Windows pytest symlink issue via `pyproject.toml` (`addopts = "-p no:tmpdir"`) + `tests/conftest.py` plain `TemporaryDirectory` fixture.
- Added `tests/test_milestone4.py` (19 tests). Verified in `#92` (`57 passed`).

### Milestone 5 — Bounded Process Executor, SSRF Guard, News, Voice & CLI Integration (100% Complete & Verified)
- **5A Bounded Process Executor (`core/src/executor.rs`, `core/tests/executor_net_tests.rs`)**:
  - Closed `AllowlistedToolId` enum (`RustcVersion`, `CargoVersion`, `PythonVersion`, `SystemHostname`, `WhereBinary`).
  - `validate_safe_argument` rejects shell metacharacters & control chars; `WhereBinary` restricted to 1 ASCII `[A-Za-z0-9_-]` arg (`<= 64` chars), others accept 0 args.
  - `env_clear()` + minimal Windows env, Windows Job Object (`windows = "0.62.2"`, `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`), hard timeout (`500..=30_000` ms), bounded stdout+stderr (`1_024..=262_144` bytes + `output_truncated`), `CancellationHandle`, `RecoveryMetadata`.
- **5C SSRF & URL Policy (`core/src/net_policy.rs`)**:
  - `FeedPolicyConfig` (`DEFAULT_ALLOWED_FEED_DOMAINS`, `DEFAULT_MAX_FEED_BYTES`, `DEFAULT_FEED_TIMEOUT_MS`).
  - `validate_feed_url` (HTTPS-only, no embedded credentials, domain allowlist, blocks private/loopback/link-local/CGNAT/documentation/reserved/IPv4-mapped/IPv6-embedded/obfuscated IPs like `0177.0.0.1` or `127.1`).
  - `validate_resolved_addrs` (DNS-rebinding defense) and `validate_redirect_hop` (redirect allowlist re-validation).
- **Engine & FFI Wiring**:
  - Wired `RunAllowlistedTool` + `SentinelEngine::cancel_operation` into `contracts.rs`, `policy.rs`, `engine.rs`, and `security_pipeline.rs` (`#106`).
  - Exposed `cancel_operation` and `validate_feed_url` in `core/src/ffi.rs`, `src/sentinelai/_core.pyi`, and `src/sentinelai/bridge.py` (`#107`).
- **5C News & Information (`src/sentinelai/info/*`, `tests/test_information.py`)**:
  - `feeds.py`: 5 categories (`technology`, `ai`, `business`, `india`, `world`), 14 default HTTPS feeds, `BriefingPreferences`, bounded `fetch_feed` (`10s` timeout, `2 MiB` cap, `_AllowlistRedirectHandler` max 3 redirects).
  - `parser.py`: `defusedxml.ElementTree` RSS 2.0 & Atom parser (blocks XXE/billion laughs), `_PlainTextHTMLParser` strips `<script>`/`<style>`/`<iframe>`, `validate_display_url` (`http`/`https` only), deduplication, `untrusted_external_content=True`, prompt fencing delimiters.
  - `cache.py`: atomic JSON cache (`%LOCALAPPDATA%\SentinelAI\cache\news_cache.json`), TTL `stale` flag, offline fallback.
  - `briefing.py`: `NewsBriefingService` strictly separates `retrieved_facts` from `BriefingSummary` and rejects action-shaped LLM outputs (`operation`/`parameters`/`steps`/`command`) back to `extractive_fallback`.
- **5B Voice Interaction (`src/sentinelai/voice/*`, `tests/test_voice.py`)**:
  - `audio_capture.py`: `MicDeviceInfo`, `list_input_devices()` (`sounddevice`), `ListeningState`, RMS VAD, `PushToTalkRecorder` (`mic_permission_granted` gate raising `MicPermissionError`, `30.0s` cap, cancel support).
  - `stt.py`: `VoiceTranscript` (`untrusted_input=True`), `NullSttBackend`, `FasterWhisperCpuBackend` (lazy import, CPU `int8` `base.en` default, requires explicit `model_path` or `allow_download=True`), optional `WakeWordFilter`.
  - `tts.py`: `NullTtsBackend`, `Pyttsx3TtsBackend` (Windows SAPI5 wrapper with `speak`/`stop`).
  - `scheduler.py`: `ModelSlotLock` (allows `cpu_stt` + `gpu_llm`; prevents concurrent `gpu_stt` + `gpu_llm` on 4 GB Quadro P1000).
  - `pipeline.py`: `VoiceCommandPipeline` — transcript ALWAYS passes through `IntentInterpreter` → Rust `preview_operation` → explicit user approval → `execute_with_decision`.
- **CLI Integration & Docs**:
  - Extended `src/sentinelai/cli.py` with `ask`, `tool`, `news`, `voice-devices`, and `voice-ask` (all gated by `[y/N]` and explicit mic consent).
  - Added `tests/test_milestone5.py` (5 tests) and `docs/ui-evaluation.md` (recommending **Tauri v2**, approved by user).
  - Independently verified in `#109` (`76 passed in 4.84s`).

### Milestone 6 — Tauri v2 Desktop UI (~95% Implemented; Live Window Launch Pending)
- **Python Stdio Sidecar (100% Complete & Verified in `#114`)**:
  - `src/sentinelai/sidecar.py`: line-delimited JSON-RPC 2.0 over `stdin`/`stdout` (zero open TCP ports, logs strictly to `stderr`, `redact_secrets` on errors). Methods: `health.ping`, `ai.interpret`, `news.briefing`, `voice.devices`, `voice.speak`, `voice.stop`, `voice.ptt_status`.
  - `tests/test_sidecar.py`: 5 tests including real subprocess stdio roundtrip (`81 passed in 6.00s`).
- **Frontend UI `ui/` (100% Built & Type-Checked in `#119`)**:
  - Vite `6.0.5` + React `18.3.1` + TypeScript `5.7.2`, minimal Jarvis-inspired dark theme, zero bloated UI frameworks.
  - Built cleanly to `ui/dist`: `index.html` (`0.42 kB`), CSS (`8.10 kB`), JS (`187.80 kB`), `0` TS errors, `0` npm vulnerabilities (`73` packages).
  - Components: `TopBar` (status pills, 8 pipeline states, 6 tabs), `ApprovalPanel` (verbatim `OperationPreview`, conflicts, reversibility, digest, Approve/Reject, Cancel), `AssistantView` (chat + voice bar + PTT + TTS), `SysMonView` (RAM/CPU/Disk/Net/OS/Processes), `FilesView` (browse/find/read/mkdir/rename/copy/move/organize/trash/undo), `NewsView` (facts vs AI summary + `https://` links), `AuditView` (`audit.jsonl` table), `SettingsView` (AI provider, model, mic consent, egress consent, allowed roots).
  - Non-deceptive standalone browser fallback banner (`"Desktop backend disconnected — launch via Tauri"`).
- **Tauri v2 Rust Backend `src-tauri/` (100% Built & Unit-Tested in `#127`)**:
  - Files created on disk: `src-tauri/Cargo.toml`, `Cargo.lock`, `build.rs`, `tauri.conf.json`, `capabilities/default.json`, `icons/{32x32.png,128x128.png,icon.ico}`, `gen/schemas/*.json`, `src/{lib.rs,main.rs,sidecar_bridge.rs}`.
  - Links `sentinelai_core` directly as an `rlib` dependency.
  - Exposes 16 `#[tauri::command]` handlers in `pub mod commands` (the 15 UI commands plus `get_voice_ptt_status`), with `AppStatusDto` and `PrivacySettings.ai_model` aligned to `ui/src/types.ts`.
  - Passed `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings` (`0` warnings), and `cargo test` (**5 passed; 0 failed**).
  - Remaining M6 step: install `@tauri-apps/cli`, wire live PTT record/stop/transcribe RPC in `sidecar.py`, and run a live Tauri desktop window E2E smoke test.

### Milestone 7 — Hardening, Optimization, Documentation & Windows Packaging (0% Started)
Not yet started (detailed in Section 9).

---

## 5. Complete Module & File Inventory

### Rust Core (`core/`)
| File | Responsibility | Status |
| :--- | :--- | :--- |
| `core/Cargo.toml` / `Cargo.lock` | Crate `sentinelai_core` (`cdylib` + `rlib`), `edition = "2024"`, optional `pyo3` | Verified |
| `core/src/lib.rs` | `used_memory_percent` + module exports | Verified (7 unit + 1 doctest) |
| `core/src/ffi.rs` | PyO3 `_core` module (`SentinelEngine`, `used_memory_percent`, `cancel_operation`, `validate_feed_url`) | Verified |
| `core/src/sysmon.rs` | Native Windows RAM/CPU/disk/network/OS/process telemetry (`sysinfo`) | Verified |
| `core/src/contracts.rs` | 19 closed `OperationType` variants, request/preview/decision/result/audit/undo types | Verified |
| `core/src/policy.rs` | Default-deny validator, Windows path/reparse/ADS/UNC checks, `PolicyConfig`, SHA-256 digest | Verified (1 sandbox junction caveat) |
| `core/src/approval.rs` | Single-use `ApprovalStore`, `120s` TTL, constant-time nonce, TOCTOU revalidation | Verified |
| `core/src/audit.rs` | Hash-chained JSONL `AuditLogger`, secret redaction, `10 MiB × 5` rotation | Verified |
| `core/src/engine.rs` | `SentinelEngine` orchestrator + `UndoStore` + `CancellationHandle` registry | Verified |
| `core/src/fs_ops.rs` | Read-only + mutating FS ops, `FailIfExists`, `organize_by_category`, Recycle Bin, Undo | Verified |
| `core/src/app_launch.rs` | Closed allowlist launcher (`Notepad`, `Calculator`, `Explorer`) without shell | Verified |
| `core/src/executor.rs` | Bounded tool execution, Windows Job Objects, timeout, cancel, output cap | Verified |
| `core/src/net_policy.rs` | HTTPS allowlist, SSRF IP/obfuscated-IP/IPv6 checks, DNS-rebinding & redirect validation | Verified |
| `core/tests/filesystem_tests.rs` | 8 FS/Unicode/junction/locked-file/Recycle Bin/undo integration tests | 6/8 in sandbox (8/8 pre-restart) |
| `core/tests/security_pipeline.rs` | 14 end-to-end policy/approval/replay/expiry/audit/tool tests | 13/14 in sandbox (`mklink /J`) |
| `core/tests/executor_net_tests.rs` | 4 bounded tool & SSRF/redirect tests | 4/4 Verified |

### Python Application (`src/sentinelai/`)
| File | Responsibility | Status |
| :--- | :--- | :--- |
| `src/sentinelai/__init__.py` | Public exports + CLI `main` delegation | Verified |
| `src/sentinelai/_core.pyi` | Type stubs for Rust `_core` extension | Verified |
| `src/sentinelai/bridge.py` | Typed `SentinelClient`, `used_memory_percent`, `core_version`, `validate_feed_url` | Verified |
| `src/sentinelai/models.py` | Frozen DTO views (`OperationPreviewView`, `FsMutationDiffView`, `UndoRecordView`, `ExecutionResultView`) | Verified |
| `src/sentinelai/display.py` | Terminal formatters for previews, diffs, results, telemetry, undo hints | Verified |
| `src/sentinelai/cli.py` | Full CLI (`ram`, `cpu`, `disk`, `network`, `uptime`, `summary`, `processes`, `ls`, `find`, `stat`, `read`, `mkdir`, `rename`, `copy`, `move`, `organize`, `trash`, `undo`, `launch`, `session`, `ask`, `tool`, `news`, `voice-devices`, `voice-ask`) | Verified |
| `src/sentinelai/sidecar.py` | Stdio JSON-RPC 2.0 server for Tauri v2 backend | Verified |
| `src/sentinelai/ai/{__init__,provider,context,intent,planner}.py` | Local/opt-in LLM providers, secret redaction, sliding window, offline deterministic intent + multi-step planner | Verified |
| `src/sentinelai/info/{__init__,feeds,parser,cache,briefing}.py` | 14 HTTPS RSS/Atom feeds, `defusedxml` parser, HTML sanitizer, dedup, JSON cache, prompt-injection-isolated briefing | Verified |
| `src/sentinelai/voice/{__init__,audio_capture,stt,tts,scheduler,pipeline}.py` | `sounddevice` PTT, explicit mic consent, RMS VAD, lazy CPU STT, `pyttsx3` TTS, `ModelSlotLock`, approval-gated pipeline | Verified |
| `src/sentinelai/_core.cp312-win_amd64.pyd` | Compiled native Windows extension (gitignored) | Built & Verified |

### Python Tests (`tests/` — 81/81 Passing)
| File | Coverage | Count |
| :--- | :--- | :---: |
| `tests/conftest.py` | Plain `TemporaryDirectory` `tmp_path` fixture (zero NTFS symlinks) | — |
| `tests/test_milestone1.py` | `_core`, `bridge`, truncation, overflow, error conversions, CLI | 12 |
| `tests/test_models.py` | DTO JSON round-trips, Milestone 3 diffs/undo, display formatting | 14 |
| `tests/test_milestone2.py` | Real Windows telemetry, reject/cancel, replay/tamper/expiry, invalid args, CLI | 8 |
| `tests/test_milestone3.py` | Unicode FS read/write, conflicts, undo, path/ADS/UNC blocks, app launch, session | 4 |
| `tests/test_milestone4.py` | Offline deterministic intents, mocked LLM/planner, prompt-injection block, egress consent | 19 |
| `tests/test_voice.py` | Mic consent gate, PTT/cancel states, VAD, `ModelSlotLock`, wake word, voice pipeline | 7 |
| `tests/test_information.py` | RSS/Atom, XXE rejection, `javascript:` block, dedup, cache/offline, prompt injection | 7 |
| `tests/test_milestone5.py` | CLI `ask`, `tool`, `news --offline`, `voice-devices`/`voice-ask`, `validate_feed_url` FFI | 5 |
| `tests/test_sidecar.py` | JSON-RPC handlers, malformed errors, real subprocess stdio roundtrip | 5 |
| **Total** | | **81 passed** |

### Desktop Backend (`src-tauri/`) & Frontend (`ui/`)
| Path | Responsibility | Status |
| :--- | :--- | :--- |
| `src-tauri/Cargo.toml` / `Cargo.lock` | `sentinelai-desktop` Tauri v2 crate linking `sentinelai_core` | Verified (`#127`) |
| `src-tauri/build.rs` / `tauri.conf.json` / `capabilities/default.json` | Tauri v2 build config (`frontendDist: "../ui/dist"`, `withGlobalTauri: false`, strict CSP) | Verified (`#127`) |
| `src-tauri/icons/{32x32.png,128x128.png,icon.ico}` | Desktop app icons | Created |
| `src-tauri/src/{main.rs,lib.rs,sidecar_bridge.rs}` | 16 `#[tauri::command]` handlers, `AppState`, stdio JSON-RPC bridge | Verified (`5/5` Rust tests, `#127`) |
| `ui/package.json` / `package-lock.json` / `vite.config.ts` / `tsconfig.json` | Vite 6 + React 18 + TS 5.7 | Verified (`npm install`, `tsc`, `build`) |
| `ui/src/{main.tsx,App.tsx,api.ts,types.ts,utils/format.ts}` | App shell, Tauri IPC wrapper, DTO types | Verified |
| `ui/src/components/{TopBar,ApprovalPanel,AssistantView,SysMonView,FilesView,NewsView,AuditView,SettingsView}.tsx` | All 6 desktop views + Approval Panel | Verified (TS + Vite build) |
| `ui/src/styles/{theme.css,app.css}` | Minimal dark Jarvis-inspired theme | Verified |
| `ui/dist/{index.html,assets/*}` | Compiled production frontend bundle | Verified (`187.80 kB` JS, `8.10 kB` CSS) |

### Documentation (`docs/` & root)
- `README.md` — Needs refresh to cover Milestones 4–6 & Tauri launch instructions (currently reflects M1–M2).
- `docs/architecture.md` — Hybrid architecture & 11-step pipeline.
- `docs/python-rust-integration.md` — `uv` + `maturin` + `PyO3` + Rust learning guide.
- `docs/security-model.md` — Threat model, approval binding, path rules, audit log, process boundary.
- `docs/operation-contracts.md` — Typed wire contracts (needs refresh for `run_allowlisted_tool` & sidecar JSON-RPC).
- `docs/setup-workspace.md` — OpenCode V1 workspace setup guide.
- `docs/ui-evaluation.md` — Tauri v2 vs PySide6 vs localhost web evaluation.
- `docs/project-status-and-roadmap.md` — This document.

---

## 6. Dependency Inventory

### Rust (`core/Cargo.toml`)
- `sysinfo = "0.40.5"` (`disk`, `network`, `system`) — Native Win32 telemetry (no PowerShell)
- `serde = "1.0.230"` (`derive`), `serde_json = "1.0.157"` — Strict JSON serialization
- `sha2 = "0.11.3"` — Request digests, audit chain, copy/undo verification
- `uuid = "1.29.3"` (`v4`, `serde`) — Nonces and IDs
- `chrono = "0.4.46"` (`clock`, `serde`) — UTC timestamps & TTL checks
- `trash = "5.4.2"` — Windows `IFileOperation` Recycle Bin
- `windows = "0.62.2"` (`Win32_Foundation`, `Win32_Security`, `Win32_System_JobObjects`, `Win32_System_Threading`) — Job Objects
- `pyo3 = "0.30.1"` *(optional, behind `extension-module`)* — Python bindings
- *(Check `url` crate in `core/Cargo.toml` — `net_policy.rs` was written without adding `url`, using custom zero-extra-dep URL parsing.)*

### Rust Desktop (`src-tauri/Cargo.toml`)
- `tauri = "2"`, `tauri-build = "2"`, `serde = "1"`, `serde_json = "1"`, `sentinelai_core = { package = "core", path = "../core" }`

### Python (`pyproject.toml` / `.venv`)
- **Runtime**: `defusedxml>=0.7.1`, `numpy>=2.5.5`, `pyttsx3>=2.99`, `sounddevice>=0.5.6`
- **Dev**: `maturin>=1.16.0`, `pytest>=9.2.0`, `ruff>=0.17.7`
- **NOT installed yet (by design / awaiting approval)**: `faster-whisper` (`ctranslate2` + `onnxruntime` ~40 MB wheels) or `vosk` (~13.4 MB wheel); STT/LLM model weights (never auto-downloaded).

### Frontend (`ui/package.json`)
- **Runtime**: `@tauri-apps/api ^2.2.0`, `react ^18.3.1`, `react-dom ^18.3.1`
- **Dev**: `@types/react ^18.3.0`, `@types/react-dom ^18.3.0`, `@vitejs/plugin-react ^4.3.4`, `typescript ^5.7.2`, `vite ^6.0.5`
- **NOT installed yet**: `@tauri-apps/cli` (needed for `npx tauri dev` / `npx tauri build` — much faster than compiling `cargo-tauri` from source).

---

## 7. Exact Verification Results & Honest Caveats

### Passing (Observed)
- `.\.venv\Scripts\python.exe -m pytest -v` → **exit 0 (`81 passed in 6.00s`)** (`#114`)
- `.\.venv\Scripts\ruff.exe format --check src tests` → **exit 0 (`33 files already formatted`)** (`#114`)
- `.\.venv\Scripts\ruff.exe check src tests` → **exit 0 (`All checks passed!`)** (`#114`)
- `ui/`: `npm install` (**73 packages, 0 vulnerabilities**), `npx tsc --noEmit` (**0 errors**), `npm run build` (**exit 0**, `ui/dist` generated) (`#119`)
- `cargo fmt --manifest-path src-tauri/Cargo.toml --check` → **exit 0** (`#127`)
- `cargo clippy --manifest-path src-tauri/Cargo.toml --all-targets -- -D warnings` → **exit 0 (`0` warnings)** (`#127`)
- `cargo test --manifest-path src-tauri/Cargo.toml` → **exit 0 (`5 passed; 0 failed`)** (`#127`)
- `cargo fmt --manifest-path core/Cargo.toml --check` → **exit 0** (`#109`)
- `cargo clippy --manifest-path core/Cargo.toml --all-targets -- -D warnings` → **exit 0** (`#109`)
- `PYO3_PYTHON=D:\Projects\AI-Projects\SentinelAI\.venv\Scripts\python.exe cargo clippy --manifest-path core/Cargo.toml --features extension-module --all-targets -- -D warnings` → **exit 0** (`#109`)
- `cargo test --manifest-path core/Cargo.toml --lib -- executor:: net_policy::` → **exit 0 (`10 passed; 0 failed`)** (`#109`)
- `cargo test --manifest-path core/Cargo.toml --test executor_net_tests` → **exit 0 (`4 passed; 0 failed`)** (`#109`)
- `core/tests/security_pipeline.rs` → both Milestone 5 `run_allowlisted_tool_*` tests **passed** (`13 passed; 1 failed` due solely to sandbox `mklink /J`) (`#109`)

### Caveats / Not Yet Verified
1. **Live Tauri desktop window E2E test**: `src-tauri/` unit tests and `ui/dist` build pass independently (`#119`, `#127`), but the live desktop window has not yet been launched (`@tauri-apps/cli` not installed yet).
2. **Sandbox-blocked Windows tests (`mklink /J` & `%TEMP%` Recycle Bin)**: 4 tests (`detects_reparse_attribute_bit_and_windows_junctions`, `junctions_are_skipped_by_find_files_and_blocked_by_operations`, `unsafe_windows_paths_and_ntfs_junction_denied_by_engine`, `move_to_recycle_bin_recycles_disposable_file_and_blocks_roots`) failed inside the sandbox with `Access is denied.` / `0x80270021` (all passed pre-restart in `#68`/`#70`). Needs one native PowerShell run to re-confirm.
3. **Live local LLM (`Ollama` / `llama-server`) & real microphone/STT**: Tested with mocks/null adapters; no large model weights downloaded yet.

---

## 8. Detailed Future Plans & Roadmap

### Phase A — Finish & Verify Milestone 6 (Immediate Next Work)
1. **`src-tauri/` unit/build check — Done (`#127`)**:
   - `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, and `cargo test` (`5 passed; 0 failed`) all passed. Next: verify sidecar process cleanup on app exit during live run.
2. **Install `@tauri-apps/cli` in `ui/`**:
   - Run `npm install --save-dev @tauri-apps/cli` inside `ui/` (downloads prebuilt CLI binary in seconds, avoiding a long `cargo install tauri-cli` compile).
3. **Live Desktop App Smoke & E2E Testing**:
   - Launch `npx tauri dev` (or build release binary) and test all 6 views end-to-end against real `sentinelai_core` + Python sidecar:
     - TopBar status pills (Rust Core Ready + Sidecar Ready).
     - System Monitor: RAM/CPU/Disk/Net/OS/Processes through `ApprovalPanel`.
     - Files: Browse safe roots, Search, Create Folder, Conflict detection, Undo.
     - Assistant: Natural-language `"show my ram usage"` → Plan → Approve → Result; prompt injection blocked.
     - News Briefing: Offline/cached & live HTTPS allowlisted fetch + external `https://` link launch.
     - Audit History: Verify live entries populate from `%LOCALAPPDATA%\SentinelAI\audit\audit.jsonl`.
     - Settings: Provider selection, mic consent gate, external egress consent gate, allowed roots display.
4. **Wire Live Voice PTT Capture in Sidecar (`src/sentinelai/sidecar.py`)**:
   - Currently `voice.ptt_status`, `voice.devices`, `voice.speak`, and `voice.stop` are exposed. Wire actual Push-to-Talk record/stop/transcribe RPC commands cleanly so the UI PTT button captures audio only when `mic_permission_granted == true` and returns an untrusted `VoiceTranscript` to Rust for preview/approval.
5. **Independent Milestone 6 QA Verification**:
   - Review `src-tauri/` CSP, capabilities, command parameter validation, sidecar JSON-RPC error handling, and verify Python sidecar cannot execute OS operations directly.

### Phase B — Milestone 7: Hardening, Optimization & Windows Packaging
1. **Native PowerShell Full Test Pass**:
   - Run `cargo test --manifest-path core/Cargo.toml` outside the sandbox to verify all 4 `mklink /J` & Recycle Bin tests + doctest pass.
2. **Cross-Module Security & Adversarial Audit**:
   - Fuzz/test malformed JSON-RPC payloads, oversized sidecar messages, path traversal/ADS/reparse races, XSS/injection in news headlines rendered by React, CSP enforcement in WebView2, redirect spoofing, and secret redaction across logs/UI/errors.
3. **Hardware Tuning & Optional Model Integration (16 GB RAM / 4 GB Quadro P1000)**:
   - Measure idle RAM/CPU of Tauri + WebView2 + Python sidecar vs CLI.
   - Document & optionally validate **Ollama** (`qwen2.5:3b` / `llama3.2:3b` Q4_K_M, ~2.2–2.8 GB VRAM, CPU fallback).
   - Select & document optional CPU STT (`vosk` ~13 MB wheel + ~40–50 MB model vs `faster-whisper` `base.en` INT8 CPU ~40 MB wheels + ~145 MB model), verifying `ModelSlotLock` prevents VRAM contention.
4. **Windows Installer Packaging**:
   - Build installable Windows bundle via Tauri (`npx tauri build` → MSI / NSIS `.exe` installer).
   - Design clean sidecar Python runtime discovery/bundling strategy (so the installed app works reliably with or without ambient Anaconda `CONDA_PREFIX` — e.g. locating bundled runtime or configured `.venv`).
5. **Documentation & Release Hygiene**:
   - Update `README.md` with Milestones 1–7, CLI + Desktop usage, and screenshots.
   - Update `docs/operation-contracts.md` with `run_allowlisted_tool` and sidecar JSON-RPC 2.0 contracts.
   - Create `docs/testing-guide.md`, `docs/user-guide.md`, and `docs/release-instructions.md`.
   - Reconcile `.opencode/agents/sentinel-coder.md` (`permissions:` list → OpenCode v1 `permission:` map) and add `ui/tsconfig.tsbuildinfo` / build artifacts review to `.gitignore`.

### Phase C — Post-MVP Roadmap (v0.2+ Future Enhancements)
- **Persistent Undo Store**: SQLite/JSONL signed undo metadata so `undo <id>` works across separate CLI invocations and app restarts (with staleness & SHA-256 verification before revert).
- **Windows Credential Manager Integration**: Store optional remote AI API keys securely in OS keychain (`keyring` / Win32 CredWrite) instead of environment variables.
- **Custom RSS Feed Manager UI**: Add/remove/test user-configured HTTPS feeds in Settings with live SSRF validation feedback.
- **Configurable Safe Roots UI**: Add/remove allowed filesystem roots in Settings with Rust policy validation.
- **Streaming LLM Responses**: Stream non-executable conversational replies smoothly while still buffering/validating structured `OperationRequest` proposals strictly before preview.
- **Optional Wake-Word Daemon (Opt-in)**: Lightweight offline wake-word detection behind an explicit privacy toggle with persistent visible tray/mic indicator.
- **System Tray & Global Hotkey**: Quick summon shortcut (e.g. `Ctrl+Alt+Space`) for fast local desktop access.
- **GitHub CI & Automated Releases**: GitHub Actions Windows runner executing `cargo fmt/clippy/test`, `ruff`, `pytest`, `tsc`, `vite build`, and tagged installer builds.
- **Rust Learning Companion**: Annotated walkthroughs covering every Rust concept used across `core/` and `src-tauri/` (`Option`/`Result`, ownership/borrowing, `Mutex`/`Arc`, `serde`, Win32 Job Objects, `tokio`/async only if needed in Tauri).

---

## 9. Quick Commands You Can Run Now (Native PowerShell)

```powershell
# 1. Run full Rust core tests (confirms mklink /J & Recycle Bin tests outside sandbox)
cargo test --manifest-path core/Cargo.toml

# 2. Check & test Tauri v2 desktop backend
cargo fmt --manifest-path src-tauri/Cargo.toml --check
cargo clippy --manifest-path src-tauri/Cargo.toml --all-targets -- -D warnings
cargo test --manifest-path src-tauri/Cargo.toml

# 3. Run Python lint, format & all 81 tests (avoids Anaconda global pytest)
.\.venv\Scripts\ruff.exe format --check src tests
.\.venv\Scripts\ruff.exe check src tests
.\.venv\Scripts\python.exe -m pytest -v

# 4. Rebuild PyO3 extension after Rust changes (clears CONDA_PREFIX collision)
Remove-Item Env:CONDA_PREFIX -ErrorAction SilentlyContinue
uv run --no-sync maturin develop

# 5. Rebuild frontend UI bundle
cd ui; npx tsc --noEmit; npm run build; cd ..

# 6. Install Tauri CLI (when ready for Milestone 6 launch/packaging)
cd ui; npm install --save-dev @tauri-apps/cli; npx tauri dev
```

---

## 10. Current Open Blockers & Uncommitted Git State

- **Git working tree (on top of `a7e51ea`)**: Modified (`core/src/ffi.rs`, `core/tests/security_pipeline.rs`, `docs/ui-evaluation.md`, `src/sentinelai/_core.pyi`, `src/sentinelai/bridge.py`, `src/sentinelai/cli.py`) and untracked (`src-tauri/*`, `ui/*`, `src/sentinelai/sidecar.py`, `tests/test_milestone5.py`, `tests/test_sidecar.py`, `docs/project-status-and-roadmap.md`). Nothing pushed to any remote.
- **Packaging prerequisite**: `@tauri-apps/cli` not installed yet, and Python sidecar bundling strategy for standalone Windows `.exe`/MSI install is not yet finalized.
- **Model weights**: No local LLM (e.g., Ollama `qwen2.5:3b`) or STT model weights (e.g., `faster-whisper` / `vosk`) are downloaded yet — requires explicit user approval before downloading large models.
