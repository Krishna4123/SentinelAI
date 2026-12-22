# SentinelAI

SentinelAI is a local-first Windows desktop assistant that turns natural-language and voice requests into understandable, explicitly approved system operations.

It is built as a hybrid **Python + Rust** application with two interfaces sharing the same trusted Rust policy and execution engine (`sentinelai_core`):

- **Rust Core (`core/`)**: Owns the default-deny operation allowlist, Windows path/reparse/ADS/UNC validation, SHA-256 request digests, single-use approval nonces (120s TTL + TOCTOU revalidation), native Windows telemetry (`sysinfo`), non-overwriting filesystem ops & Recycle Bin (`trash`), Windows Job Object bounded tool execution, SSRF/URL guards, and hash-chained JSONL audit logs.
- **Tauri v2 Desktop App (`src-tauri/` + `ui/`)**: Native Windows WebView2 UI linking `sentinelai_core` (`rlib`) directly in Rust and spawning Python as a line-delimited **stdio JSON-RPC 2.0 sidecar** (`python -m sentinelai.sidecar`) with zero open TCP ports.
- **Python CLI & AI/News/Voice Layer (`src/sentinelai/`)**: Connects to `sentinelai._core` via PyO3/Maturin for CLI commands, local-first intent interpretation (`IntentInterpreter` + `TaskPlanner`), `defusedxml` RSS/Atom news briefings, and consent-gated voice capture/TTS.

---

## Security-First Principles

- **Explicit one-time approval**: Every system operation—including read-only inspection—displays its exact operation, arguments, canonical targets, planned filesystem diffs, expected effects, and risks before execution (`Approve execution? [y/N]: ` in CLI or **Approve / Reject** in the Desktop UI).
- **Default-deny allowlist**: `OperationType` is a closed enum (`19` variants) with `#[serde(deny_unknown_fields)]`. Arbitrary scripts, hard deletion, registry edits, and privilege escalation are excluded.
- **No unrestricted shell execution**: SentinelAI never runs model output via `eval`/`exec`, `shell=True`, `cmd /c`, or `powershell -Command`. Diagnostic CLI tools (`rustc_version`, `cargo_version`, `python_version`, `system_hostname`, `where_binary`) run directly inside Windows Job Objects (`KILL_ON_JOB_CLOSE`) with timeouts and output caps.
- **Untrusted data isolation**: Natural-language prompts, voice transcripts (`untrusted_input=True`), filenames, external RSS/Atom feeds (`untrusted_external_content=True`), and tool outputs are treated strictly as data—never authority to bypass policy.
- **Explicit startup & privacy gates**: Microphone capture requires explicit `mic_consent` / `mic_permission_granted`, external AI egress requires explicit consent, and no large STT or LLM model weights are downloaded automatically.

---

## Implemented Capabilities (Milestones 1–6)

- **Milestone 1 — Core Foundation & PyO3 Bridge**: Overflow-safe `used_memory_percent` (`core/src/lib.rs`), `cdylib` + `rlib` crate setup, PyO3 `_core` extension (`core/src/ffi.rs`, `src/sentinelai/_core.pyi`, `src/sentinelai/bridge.py`).
- **Milestone 2 — Native Telemetry & Approval Pipeline**: Windows RAM, CPU, disk, network, OS/uptime, and bounded process listing (`core/src/sysmon.rs`), `ApprovalStore`, `AuditLogger` (`%LOCALAPPDATA%\SentinelAI\audit\audit.jsonl`), and `SentinelEngine`.
- **Milestone 3 — Safe Filesystem, Recycle Bin, Undo & Allowlisted Apps**: `ls`, `find`, `stat`, `read`, `mkdir`, `rename`, `copy`, `move`, `organize`, `trash` (Windows Recycle Bin), `undo`, `launch` (`Notepad`, `Calculator`, `Explorer`), and interactive `session`.
- **Milestone 4 — Local-First AI Layer**: Offline deterministic `IntentInterpreter` rules, `TaskPlanner` multi-step plans with per-step approval, `ConversationContext` with secret redaction, local `Ollama` / loopback OpenAI-compatible adapters, and opt-in remote LLM egress consent.
- **Milestone 5 — Bounded Tools, SSRF Guard, News, Voice & CLI**:
  - Bounded process executor (`core/src/executor.rs`) and `run_allowlisted_tool` (`cli tool ...`) + `cancel_operation`.
  - Rust SSRF/redirect/DNS-rebinding policy (`core/src/net_policy.rs`) + Python `defusedxml` news briefing service (`src/sentinelai/info/`, `cli news`).
  - Consent-gated push-to-talk recorder, CPU-first `FasterWhisperCpuBackend` / `NullSttBackend`, Windows SAPI5 `Pyttsx3TtsBackend`, `ModelSlotLock`, and `VoiceCommandPipeline` (`cli voice-devices`, `cli voice-ask`).
- **Milestone 6 — Tauri v2 Desktop Application**:
  - Line-delimited stdio JSON-RPC 2.0 sidecar (`src/sentinelai/sidecar.py`).
  - Rust Tauri v2 backend (`src-tauri/`) with strict CSP (`withGlobalTauri: false`), `AppState`, audit history, `https://`-only news opener, and Rust-enforced `mic_consent`.
  - Dark-themed Vite + React + TypeScript UI (`ui/`) with 6 tabs (`Assistant`, `System Monitor`, `Files`, `News Briefing`, `Audit History`, `Settings`) and verbatim `ApprovalPanel`.

---

## Hardware Guidance (`16 GB RAM` / `4 GB Quadro P1000`)

SentinelAI is tuned for workstations with ~16 GB RAM and a 4 GB VRAM GPU:

- **Default offline mode (`provider: "none"`)**: Uses deterministic rules and consumes minimal RAM with **0 GB VRAM**.
- **Optional local LLM (`ollama`)**: Target 3B–4B `Q4_K_M` models such as `qwen2.5:3b` (~2.2–2.8 GB VRAM) so Windows and WebView2 retain comfortable headroom.
- **Optional local voice STT**: Prefer CPU `int8` inference (`faster-whisper` `base.en` or `vosk`) so the 4 GB Quadro P1000 VRAM stays reserved for the LLM; `ModelSlotLock` (`src/sentinelai/voice/scheduler.py`) enforces mutual exclusion if GPU STT is ever enabled.

---

## Quick Start (Windows x64)

### 1. Environment Setup & Rust Extension Build

```powershell
# Sync Python dependencies in .venv
uv sync

# Unset CONDA_PREFIX if Anaconda is active, then build the PyO3 extension
Remove-Item Env:CONDA_PREFIX -ErrorAction SilentlyContinue
uv run --no-sync maturin develop
```

### 2. Run the CLI

```powershell
.\.venv\Scripts\python.exe -m sentinelai --help
.\.venv\Scripts\python.exe -m sentinelai ram
.\.venv\Scripts\python.exe -m sentinelai ask "show ram usage"
.\.venv\Scripts\python.exe -m sentinelai tool system_hostname
.\.venv\Scripts\python.exe -m sentinelai news --offline
```

### 3. Build & Launch the Tauri v2 Desktop App

```powershell
# Build the frontend bundle (ui/dist)
Set-Location ui
npm install
npx tsc --noEmit
npm run build
Set-Location ..

# Launch in dev mode from the repository root (load VS vcvars64.bat if link.exe is not on PATH)
.\ui\node_modules\.bin\tauri.cmd dev
```

If you already built the debug desktop executable (`src-tauri\target\debug\sentinelai-desktop.exe`), launch it directly from the repository root or with `SENTINELAI_PYTHON` pointing to `.venv\Scripts\python.exe`.

---

## Documentation

- [User Guide (CLI & Tauri v2 Desktop UI)](docs/user-guide.md)
- [Testing Guide (Rust, Python, Frontend & Native Windows Reruns)](docs/testing-guide.md)
- [Release & Packaging Instructions](docs/release-instructions.md)
- [Architecture & Hardware Profile](docs/architecture.md)
- [Security Model & Trust Boundaries](docs/security-model.md)
- [Operation Contracts & Sidecar JSON-RPC Schemas](docs/operation-contracts.md)
- [Python–Rust Integration & Learning Guide](docs/python-rust-integration.md)
- [Desktop UI Evaluation (Tauri v2 vs PySide6)](docs/ui-evaluation.md)
- [Workspace Setup (OpenCode)](docs/setup-workspace.md)
- [Project Status & Roadmap](docs/project-status-and-roadmap.md)
