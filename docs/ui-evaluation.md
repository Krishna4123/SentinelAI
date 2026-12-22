# Milestone 6 Desktop UI & Milestone 5 Footprint Evaluation

This document evaluates Desktop UI architectures for SentinelAI Milestone 6 on the target Windows workstation and records the verified `.venv` and PyPI/crates.io footprint checks for Milestone 5B (CPU STT) and Milestone 6 (Desktop UI).

---

## 1. Target Workstation & Verified Local Toolchain

- **OS / Hardware** (from `docs/architecture.md`): Windows 11 Pro (x64), Intel Core i7-8850H, ~16 GB system RAM (`15.76 GB`), NVIDIA Quadro P1000 (**4 GB VRAM**), Intel UHD Graphics 630 (1 GB).
- **Verified Local Environment** (observed directly in workspace):
  - **Python**: `3.12.4` in `.venv` (managed by `uv 0.9.30`, editable `sentinelai 0.1.0` + compiled PyO3 `sentinelai._core`).
  - **Rust**: `cargo 1.100.1`; `core/Cargo.toml` defines `[lib] name = "sentinelai_core"` with `crate-type = ["cdylib", "rlib"]` and optional `pyo3` (`default = []`), so `sentinelai_core` already builds cleanly as a pure-Rust `rlib` without Python.
  - **Frontend / WebView**: `node v20.20.0`, `npm 10.8.2`, and `Microsoft Edge WebView2 Runtime 159.0.4402.72` are already installed on Windows.
  - **Tauri CLI**: `cargo-tauri` is **not** yet installed (`cargo tauri --version` returned `error: no such command: tauri`).

---

## 2. Verified `.venv` & Dependency Footprint (No Heavy Packages Installed)

### Current `.venv` Status

All dependencies currently declared in `pyproject.toml` are installed cleanly in `.venv`, and `defusedxml`, `numpy`, `pyttsx3`, `sounddevice`, `sentinelai`, and `sentinelai._core` all import without errors:

| Package | Installed Version | Role |
| :--- | :--- | :--- |
| `defusedxml` | `0.7.1` | Safe XML/RSS feed parsing (Milestone 5C) |
| `numpy` | `2.5.5` | Audio array handling (Milestone 5B) |
| `pyttsx3` | `2.99` | Windows SAPI5 offline TTS wrapper (Milestone 5B) |
| `sounddevice` | `0.5.6` | Microphone input capture (Milestone 5B) |
| `pytest` / `ruff` / `maturin` | `9.2.0` / `0.17.7` / `1.16.0` | Dev test, lint/format, and PyO3 build toolchain |
| `sentinelai` | `0.1.0` (editable) | Python package + compiled `sentinelai._core` |

### PyPI / crates.io Availability & Footprint Check

Queried directly from PyPI and crates.io metadata without installing heavy packages into `.venv`:

| Candidate | Latest Version Checked | Windows (`win_amd64` / `cp312`) Wheel Footprint | Transitive / Runtime Notes |
| :--- | :--- | :--- | :--- |
| `faster-whisper` (CPU STT) | `1.2.1` | `1.07 MB` (`py3-none-any`) + `ctranslate2` (`22.48 MB`, `cp312-win_amd64`) + `onnxruntime` (`15.93 MB`, `cp312-win_amd64`) | Also pulls `av>=11`, `huggingface-hub>=0.21`, `tokenizers<1`, `tqdm`. Leaves 4 GB Quadro P1000 VRAM free when configured for CPU `int8` (`base.en`). |
| `vosk` (CPU STT) | `0.3.45` | `13.35 MB` (`py3-none-win_amd64`) | Pulls `cffi`, `requests`, `tqdm`, `srt`, `websockets`; lightweight offline CPU option, lower transcription accuracy than Whisper models. |
| `PySide6` (Desktop UI) | `6.12.1` | Meta-wheel `0.0 MB` pulling `PySide6-Essentials` (`78.11 MB`) + `PySide6-Addons` (`38.67 MB`) + `shiboken6` (`1.22 MB`) = **~118 MB** before `PySide6_WebEngine` & `PySide6_Pdf` (`6.12.1.140`) | Total wheel download sits in the **~100–150+ MB** range (or ~79.3 MB if pinning `PySide6-Essentials` + `shiboken6` only without WebEngine/Addons). |
| `tauri` / `tauri-cli` | `2.13.1` (`max_stable`) | Rust crates (`crates.io`) + system `WebView2 Runtime 159.0.4402.72` already present on Windows | Zero Python wheel bloat in `.venv`; requires `cargo install tauri-cli` (`cargo-tauri`) + a Node/npm frontend build (`node v20.20.0`, `npm 10.8.2` already present). |

---

## 3. Desktop UI Architecture Evaluation (Milestone 6)

Any Milestone 6 UI must preserve SentinelAI's core safety invariants (`docs/security-model.md`, `docs/operation-contracts.md`):

- Render Rust-generated `OperationPreview` fields (`operation_label`, `resolved_arguments`, `canonical_targets`, `expected_effects`, `risks`, `risk_level`, `planned_diffs`, `expires_at_utc`) **verbatim**.
- Collect explicit, one-time human authorization (`Approved` / `Rejected` / `Cancelled`) bound to `(preview_id, request_digest, approval_nonce)` with `RequestSource::DesktopUi` (`{"kind": "desktop_ui"}`).
- Never bypass `SentinelEngine`, never auto-approve, and never silently retry rejected/cancelled requests.

### Option A: Tauri v2 (Rust Shell + System WebView2 + Python Sidecar)

- **Architecture**:
  - A Rust Tauri v2 desktop binary links `sentinelai_core` directly as an `rlib` (already supported by `core/Cargo.toml` without `pyo3` or `libpython`).
  - The Tauri Rust backend owns `SentinelEngine`, `ApprovalStore`, path/reparse/SSRF policy, process Job Object execution, and `AuditLogger`.
  - The approval modal is driven directly by Rust IPC commands (`preview_operation`, `execute_with_decision`, `list_undo_records`), so the Python AI/voice/news runtime cannot forge or intercept an approval state in the same process.
  - Python (`src/sentinelai/ai/`, `voice/`, RSS summarization) runs as a managed child sidecar over **stdio JSON-RPC** (stdin/stdout pipes—zero listening TCP sockets).
- **Resource Footprint on Target Hardware**:
  - Uses Windows' preinstalled `Microsoft Edge WebView2 Runtime` (`159.0.4402.72`); typical UI RAM overhead is **~50–100 MB**, leaving headroom on 16 GB RAM for local 3B–4B `Q4_K_M` LLMs and CPU `int8` STT.
  - Does not consume NVIDIA Quadro P1000 VRAM for heavy UI rendering beyond standard OS compositing.
- **Strengths**:
  - **Strongest trust boundary**: Separates untrusted Python AI/STT/network orchestration from the trusted Rust approval modal and execution engine across an OS process boundary (unlike in-process PyO3).
  - **Zero Python UI wheel bloat**: Keeps `.venv` focused on AI/voice libraries.
  - **Existing `rlib` & Node readiness**: `core/Cargo.toml` already outputs `rlib`, and `node v20.20.0`, `npm 10.8.2`, and WebView2 are already present.
- **Tradeoffs / Costs**:
  - Requires installing `cargo-tauri` (`tauri-cli` `2.13.1`), adding a `src-tauri/` Rust crate and a small frontend bundle (`HTML/CSS/TypeScript`), and maintaining a stdio JSON-RPC framing/supervision layer for the Python sidecar.
  - Introduces a second build step (`npm run build` + `cargo tauri build/dev`) compared to pure-Python UIs.
  - **Educational value for SentinelAI**: Fits the project's Rust learning goal by exercising real Rust async/IPC commands, state management (`tauri::State<SentinelEngine>`), and process supervision.

### Option B: PySide6 / Qt (Python-Native Desktop UI + PyO3 `sentinelai._core`)

- **Architecture**:
  - Python hosts the Qt event loop (`QApplication`) and calls `SentinelClient` (`src/sentinelai/bridge.py`) over the existing PyO3 `cdylib` (`sentinelai._core`).
  - No Node.js build pipeline, no WebView2, and no stdio JSON-RPC sidecar protocol.
- **Resource Footprint on Target Hardware**:
  - `PySide6` (`6.12.1`) pulls ~118 MB of core wheels (`PySide6-Essentials` + `PySide6-Addons` + `shiboken6`) plus `PySide6_WebEngine`/`PySide6_Pdf` (`~100–150+ MB` total; can be trimmed to ~79 MB if using `PySide6-Essentials` alone).
- **Strengths**:
  - Fastest initial UI prototype: pure Python widgets, single language for UI + AI + voice, direct in-process calls to `SentinelClient`.
  - No `cargo-tauri` or frontend toolchain maintenance.
- **Tradeoffs / Costs**:
  - **Weaker process isolation**: UI widgets, approval dialogs, untrusted AI/STT parsing, and `sentinelai._core` all share one Python process. As documented in `docs/security-model.md`, PyO3 cannot protect against compromised Python code in the same process altering UI state or memory before calling Rust.
  - **Threading friction**: Qt's main-thread signal/slot loop must carefully coordinate with blocking Python voice capture, local LLM inference, and PyO3 `py.detach(...)` calls.
  - **Less Rust ownership**: Shifts UI state and approval presentation back into Python rather than leveraging the Rust `rlib` directly.

### Option C: Localhost Web Server (Python HTTP/WebSocket Server + Browser UI) — Discouraged

- **Architecture**:
  - Python serves a web UI on `http://127.0.0.1:<port>` (e.g., FastAPI/uvicorn + WebSockets) opened in a system browser.
- **Why Discouraged for SentinelAI**:
  - **TCP port & local attack surface**: Any local process on the machine can probe or connect to `127.0.0.1:<port>`.
  - **CSRF / Origin / DNS-rebinding exposure**: Browser tabs from untrusted sites can attempt cross-origin or DNS-rebinding requests against localhost endpoints unless strict per-session bearer tokens, `Origin`/`Host` validation, and CORS lock-downs are implemented and audited.
  - **Poor desktop UX for approval gating**: Browser tabs cannot guarantee foreground focus or OS-window ownership for urgent single-use approval prompts (with a 120s TTL), and stray tabs outlive backend shutdowns.

---

## 4. Comparison Summary

| Criterion | Option A: Tauri v2 | Option B: PySide6 / Qt | Option C: Localhost Web |
| :--- | :--- | :--- | :--- |
| **Security & Trust Boundary** | **Best** — Rust owns `SentinelEngine` + approval UI; Python isolated in stdio sidecar | **Moderate** — Single Python process shares UI, AI, and PyO3 core | **Weakest** — Exposes loopback TCP port; CSRF/Origin risks |
| **Network Surface** | Zero open TCP ports (Tauri IPC + stdio pipes) | Zero open TCP ports | Open `127.0.0.1:<port>` socket |
| **Memory & Wheel Footprint** | ~50–100 MB RAM (system WebView2 `159.0.4402.72`); 0 MB PyPI wheels | ~100–150+ MB PyPI wheels (`PySide6` 6.12.1) | Python HTTP stack + full browser tab |
| **4 GB VRAM Impact** | Minimal (no bundled Chromium; leaves VRAM for local LLM) | Minimal unless `WebEngine` is loaded | Browser GPU process overhead |
| **Build & Maintenance** | Higher initial setup (`cargo-tauri` + TS/HTML frontend + stdio JSON-RPC) | Low setup (Python-only `.venv` dependency) | Moderate setup + ongoing auth/CORS hardening |
| **Rust Learning Alignment** | High (`rlib` integration, Tauri commands, Rust sidecar lifecycle) | Low (Rust stays behind existing PyO3 bridge) | Low |

---

## 5. Recommendation

**Recommended Path: Option A — Tauri v2** (with `PySide6-Essentials` as an explicit fallback only if a rapid Python-only prototype is preferred before adding frontend tooling).

### Why Option A Is the Cleanest Maintainable Choice

1. **Matches SentinelAI's security architecture**: Linking `sentinelai_core` (`rlib`) directly inside Tauri keeps `ApprovalStore`, `OperationPreview` generation, path/SSRF checks, Job Object execution, and `AuditLogger` inside the trusted Rust process, while demoting Python AI/voice/feed orchestration to a stdio JSON-RPC sidecar with **no open TCP port**.
2. **Fits the workstation's existing stack and hardware limits**: `node v20.20.0`, `npm 10.8.2`, `cargo 1.100.1`, and `WebView2 Runtime 159.0.4402.72` are already installed, and `core/Cargo.toml` already builds `rlib`. Reusing system WebView2 keeps UI RAM around ~50–100 MB and leaves the 4 GB Quadro P1000 free for local inference (`3B–4B Q4_K_M`) alongside CPU `int8` STT.
3. **Avoids Option C's local TCP risks**: Never exposes approval or execution endpoints on localhost ports.

### Concrete Tradeoffs & Rollout Guardrails

- **Accepted cost**: Installing `cargo install tauri-cli` (one-time) and maintaining a minimal frontend (vanilla TypeScript + Vite or plain ESM without heavy frameworks) plus a narrow, schema-versioned stdio JSON-RPC protocol between Tauri and Python (`intent -> OperationRequest` proposals, voice status, feed summaries).
- **Non-negotiable invariant**: Even with Tauri v2, the Python sidecar never executes `PermissionDecision` directly; Tauri submits `OperationRequest` to its in-process `SentinelEngine`, displays the returned `OperationPreview` in a native/WebView2 approval modal, and calls `execute_with_decision` only after explicit user interaction.
- **When to choose Option B (`PySide6-Essentials`) instead**: Only if the developer intentionally decides to defer Node/frontend builds and accept single-process Python hosting for an earlier Milestone 6 prototype—in which case `PySide6-Essentials` (`78.11 MB`) + `shiboken6` (`1.22 MB`) should be preferred over full `PySide6` (`WebEngine`/`Addons`) to keep wheel size lean.

