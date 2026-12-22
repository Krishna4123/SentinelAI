# SentinelAI User Guide (CLI & Desktop UI)

SentinelAI turns requests into transparent, Rust-validated operation previews and waits for your explicit approval before inspecting or modifying anything on your Windows machine.

---

## 1. Core Safety Workflow

Whether you use the CLI or the Tauri v2 Desktop App, every system operation follows the same rule:

1. **Preview first**: Rust builds an `OperationPreview` showing the exact operation, normalized arguments, canonical file paths, planned filesystem diffs (conflicts and reversibility), expected effects, and risks.
2. **Explicit one-time approval**: You review the preview and approve or reject it before the 120-second TTL expires. Rejecting or cancelling never retries automatically.
3. **Audit log**: Every preview, decision, execution, and error is recorded in `%LOCALAPPDATA%\SentinelAI\audit\audit.jsonl` with secrets redacted.

---

## 2. Using the CLI (`sentinelai`)

Run all CLI commands from the repository root using `.venv`:

```powershell
.\.venv\Scripts\python.exe -m sentinelai <command> [options]
```

Optional global flag (repeatable): `--allowed-root <PATH>` restricts filesystem commands to specific safe root folders instead of the default user folders (`Desktop`, `Documents`, `Downloads`, `Pictures`).

### System Monitoring Commands (Approval Required)

```powershell
# Inspect RAM, CPU, disks, network, OS uptime, or full system summary
.\.venv\Scripts\python.exe -m sentinelai ram
.\.venv\Scripts\python.exe -m sentinelai cpu
.\.venv\Scripts\python.exe -m sentinelai disk
.\.venv\Scripts\python.exe -m sentinelai network
.\.venv\Scripts\python.exe -m sentinelai uptime
.\.venv\Scripts\python.exe -m sentinelai summary

# List bounded running processes (1..=200)
.\.venv\Scripts\python.exe -m sentinelai processes --filter python --limit 10

# Pure calculation helper (no OS access)
.\.venv\Scripts\python.exe -m sentinelai memory-percent --total 8000 --available 2000
```

At `Approve execution? [y/N]: `, type `y` (or `yes`) to execute, or press Enter / type `n` to reject.

### Safe Filesystem, Recycle Bin, Undo & App Launch Commands

```powershell
# Read-only inspection
.\.venv\Scripts\python.exe -m sentinelai ls "C:\Users\Dell\Documents" --limit 50
.\.venv\Scripts\python.exe -m sentinelai find "C:\Users\Dell\Documents" --ext txt --limit 20
.\.venv\Scripts\python.exe -m sentinelai stat "C:\Users\Dell\Documents\notes.txt"
.\.venv\Scripts\python.exe -m sentinelai read "C:\Users\Dell\Documents\notes.txt" --max-bytes 4096 --offset 0

# Non-overwriting mutations (FailIfExists) & Windows Recycle Bin
.\.venv\Scripts\python.exe -m sentinelai mkdir "C:\Users\Dell\Documents\Reports"
.\.venv\Scripts\python.exe -m sentinelai rename "C:\Users\Dell\Documents\old.txt" "new.txt"
.\.venv\Scripts\python.exe -m sentinelai copy "C:\Users\Dell\Documents\a.txt" "C:\Users\Dell\Documents\b.txt"
.\.venv\Scripts\python.exe -m sentinelai move "C:\Users\Dell\Documents\b.txt" "C:\Users\Dell\Documents\Reports\b.txt"
.\.venv\Scripts\python.exe -m sentinelai organize "C:\Users\Dell\Downloads"
.\.venv\Scripts\python.exe -m sentinelai trash "C:\Users\Dell\Documents\old_draft.txt"

# Launch allowlisted Windows apps (notepad | calculator | explorer)
.\.venv\Scripts\python.exe -m sentinelai launch calculator
.\.venv\Scripts\python.exe -m sentinelai launch explorer --target "C:\Users\Dell\Documents"
```

### Interactive Session (`session` / `interactive`) & `undo`

Undo records are tracked per `SentinelEngine` session in memory. To perform actions and revert one using its `undo_id`, run an interactive session:

```powershell
.\.venv\Scripts\python.exe -m sentinelai session
```

Inside `sentinelai> `, enter commands like `mkdir C:\Users\Dell\Documents\TempDemo` and then `undo <undo_id>` (each command still shows its preview and asks `Approve execution? [y/N]: `). Type `exit` or `quit` to leave.

### Natural Language (`ask`), Allowlisted Tools (`tool`), News (`news`) & Voice

```powershell
# Offline deterministic rules (no LLM required)
.\.venv\Scripts\python.exe -m sentinelai ask "show ram usage"

# Optional local Ollama model (e.g., qwen2.5:3b on 4 GB VRAM)
.\.venv\Scripts\python.exe -m sentinelai ask "summarize my top python processes" --provider ollama --model qwen2.5:3b

# Bounded allowlisted diagnostic tools (rustc_version, cargo_version, python_version, system_hostname, where_binary)
.\.venv\Scripts\python.exe -m sentinelai tool system_hostname
.\.venv\Scripts\python.exe -m sentinelai tool where_binary python

# Read-only news briefing (categories: technology, ai, business, india, world)
.\.venv\Scripts\python.exe -m sentinelai news --category technology --category ai --max-stories 5
.\.venv\Scripts\python.exe -m sentinelai news --offline

# Voice devices & consent-gated push-to-talk
.\.venv\Scripts\python.exe -m sentinelai voice-devices
.\.venv\Scripts\python.exe -m sentinelai voice-ask
.\.venv\Scripts\python.exe -m sentinelai voice-ask --wake-word --mic-consent
```

Without `--mic-consent`, `voice-ask` explicitly prompts you before enabling microphone access for that single command.

---

## 3. Using the Tauri v2 Desktop App

### Launching the Desktop App

From the repository root:

```powershell
# Development launch (starts Tauri window backed by ui/dist or Vite dev server)
.\ui\node_modules\.bin\tauri.cmd dev

# Or run the compiled debug binary directly
.\src-tauri\target\debug\sentinelai-desktop.exe
```

> **Note:** Opening `ui/dist` in a normal web browser without Tauri displays `"Desktop backend disconnected — launch via Tauri"` and blocks execution—no operations are faked.

### Top Status Bar & Pipeline States

The top bar shows live health pills for **Rust Core** and the **Python Sidecar**, plus the current pipeline state (`Idle`, `Listening`, `Processing`, `Understanding`, `Planning`, `Waiting for Approval`, `Executing`, `Succeeded`, `Failed`, `Cancelled`).

### The 6 Desktop Tabs

1. **Assistant**:
   - Type a natural-language prompt and submit to see the proposed `OperationRequest` plan steps (`ai.interpret`). Nothing executes automatically—each proposed step opens in the **Approval Panel**.
   - **Voice Bar**: Select an input microphone (`voice.devices`), check the **Mic Consent** indicator (must be enabled in **Settings** first), click **Push-to-Talk** (`Listening` -> `Processing` -> untrusted transcript badge -> `Waiting for Approval`) or **Cancel Voice**, and toggle TTS Speak/Stop.
2. **System Monitor**:
   - Quick-action cards for RAM, CPU (including per-core usage), Disks, Network, OS/Uptime, and Processes. Every refresh request passes through Rust `preview_operation` and the Approval Panel.
3. **Files**:
   - Browse configured allowed roots (`list_directory`), search (`find_files`), inspect file stats/text (`get_file_metadata`, `read_text_file`), create folders, rename/copy/move/organize (`FailIfExists`), move to Windows Recycle Bin, and trigger **Undo** from the session's Undo History (`list_undo_records` -> `undo_operation`).
4. **News Briefing**:
   - Select categories (`technology`, `ai`, `business`, `india`, `world`), toggle **Offline Only**, and view **Retrieved Facts** (title, source, timestamp, clickable `https://` links opened via Rust `open_external_news_url`) strictly separated from the **AI-Generated Summary** (`summary_source` badge).
5. **Audit History**:
   - Inspect recent `AuditEvent` entries read directly from `%LOCALAPPDATA%\SentinelAI\audit\audit.jsonl` (timestamp, stage, operation, canonical targets, status, duration, error code).
6. **Settings**:
   - **AI Provider**: Choose `none` (offline deterministic rules), `ollama` (default `qwen2.5:3b` for 4 GB VRAM), or `openai_local` (loopback URL).
   - **Mic Consent**: Explicitly grant or revoke microphone recording permission (enforced in both Rust `src-tauri` and Python `sidecar.py`).
   - **External AI Egress Consent**: Explicitly control whether external AI egress is permitted.
   - **Allowed Roots**: Read-only display of Rust `PolicyConfig` canonical filesystem roots.

### Using the Approval Panel

Whenever an operation is pending, the **Approval Panel** displays the Rust `OperationPreview` verbatim:

- Operation label, risk level badge (`Low` / `Medium` / `High` / `Critical`), and expiration countdown (`120s` TTL).
- Resolved arguments, canonical targets, and per-item `planned_diffs` (with conflict and reversibility badges).
- Expected effects, risks, and truncated SHA-256 `request_digest`.
- Click **Approve** to execute once via `execute_with_decision`, **Reject / Cancel** to abort without retrying, or **Cancel Execution** while a bounded tool is running (`cancel_operation`).
