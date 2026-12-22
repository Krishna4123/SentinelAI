# SentinelAI Release & Packaging Instructions

This guide documents how to build and package SentinelAI on Windows 11 / Windows 10 (x64), how the Tauri desktop app discovers the Python sidecar at runtime, and known packaging limitations.

---

## 1. Toolchain Requirements (Windows x64)

- **Rust**: `rustc 1.85+` (`stable-x86_64-pc-windows-msvc`, verified with `1.100.1`)
- **Visual Studio 2022 C++ Build Tools**: MSVC `cl.exe`/`link.exe` + Windows SDK
- **Python**: `3.12+` (verified with `3.12.4`) and `uv` (`0.9.30+`)
- **Node.js & npm**: Node `20+` (`v20.20.0`), npm `10+` (`10.8.2`)
- **WebView2**: Microsoft Edge WebView2 Runtime (verified `159.0.4402.72`; preinstalled on Windows 11)
- **Tauri CLI**: Installed locally in `ui/` devDependencies (`@tauri-apps/cli`, `tauri-cli 2.13.1`)
- **Optional Windows Installer Bundlers** *(required only when generating `.msi` / NSIS `.exe` installers)*: NSIS (`makensis.exe`) and/or WiX Toolset (`light.exe` / `candle.exe`)

---

## 2. Step-by-Step Build Workflow

Run all commands from the repository root (`D:\Projects\AI-Projects\SentinelAI`) unless noted otherwise.

### Step 1: Sync `.venv` & Build the PyO3 Python Extension

```powershell
uv sync
Remove-Item Env:CONDA_PREFIX -ErrorAction SilentlyContinue
uv run --no-sync maturin develop --release
```

Verify Python imports cleanly:

```powershell
.\.venv\Scripts\python.exe -c "import defusedxml, numpy, pyttsx3, sounddevice, sentinelai, sentinelai._core; print('OK')"
```

### Step 2: Build the Frontend Production Bundle (`ui/dist`)

```powershell
Set-Location ui
npm install
npx tsc --noEmit
npm run build
Set-Location ..
```

Verify `ui\dist\index.html` and `ui\dist\assets\*` are updated before compiling `src-tauri/`.

### Step 3: Build the Tauri v2 Desktop Release Binary

If `link.exe` is not on your ambient `PATH`, load Visual Studio 2022 `vcvars64.bat` in the same command:

```powershell
cmd.exe /c 'call "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat" && cargo build --manifest-path D:\Projects\AI-Projects\SentinelAI\src-tauri\Cargo.toml --release'
```

Output executable: `src-tauri\target\release\sentinelai-desktop.exe`.

For a debug Tauri build without installer bundling (always invoke `tauri.cmd` from the **repository root**, not inside `ui/`, because `src-tauri\tauri.conf.json` sits under the repo root):

```powershell
cmd.exe /c 'call "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat" && cd /d D:\Projects\AI-Projects\SentinelAI && ui\node_modules\.bin\tauri.cmd build --debug --no-bundle'
```

### Step 4: Windows Installer Packaging (NSIS / MSI)

`src-tauri/tauri.conf.json` currently sets `"bundle": { "active": false, "targets": "all", ... }` so development builds do not fail when NSIS/WiX bundlers are absent. To produce Windows installers:

1. Ensure NSIS and/or WiX Toolset are installed on the build machine.
2. Enable `"active": true` (and set `"targets": ["nsis", "msi"]` if desired) in `src-tauri/tauri.conf.json`.
3. Run the release bundle command from the repository root in native PowerShell (with internet access if Tauri downloads NSIS/WiX helper tools on first run):
   ```powershell
   cmd.exe /c 'call "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat" && cd /d D:\Projects\AI-Projects\SentinelAI && ui\node_modules\.bin\tauri.cmd build'
   ```
   > **Note:** Running `tauri build` inside an offline/sandboxed shell may hang on Tauri's CLI version/bundle checks. Run packaging commands in a standard native Windows PowerShell terminal.

---

## 3. Python Sidecar Runtime Discovery

At runtime, `src-tauri/src/sidecar_bridge.rs` (`resolve_sidecar_environment`) locates the Python interpreter for `python -u -m sentinelai.sidecar` in this order:

1. **`SENTINELAI_PYTHON` environment variable**: If set and non-empty, spawns that exact Python executable.
2. **Workspace `.venv` discovery**: Walks ancestors of the current working directory and `current_exe()` looking for `pyproject.toml` + `src\sentinelai`, and selects `.venv\Scripts\python.exe` if present.
3. **Fallback**: Falls back to `python` on `PATH` (suitable only when `sentinelai` and its runtime dependencies are installed in that Python environment).

---

## 4. Known Packaging & Runtime Limitations

1. **Standalone Python Runtime Not Bundled Yet**: The Tauri release executable links `sentinelai_core` natively (`rlib`), but `ai.interpret`, `news.briefing`, and `voice.*` still spawn Python (`sentinelai.sidecar`). An end-user machine without the repository `.venv` needs either `SENTINELAI_PYTHON` pointing to a Python 3.12+ environment with `sentinelai` installed, or a bundled embeddable Python runtime added in a future packaging pass.
2. **Optional ML/STT Model Weights**: Neither Ollama weights (e.g., `qwen2.5:3b`) nor `faster-whisper` / `vosk` STT packages/models are bundled in the installer. Offline deterministic commands and SAPI5 TTS (`pyttsx3`) work immediately; local STT requires configuring `faster-whisper` and setting `SENTINELAI_STT_MODEL_PATH` to a pre-downloaded local model directory.
3. **Session-Scoped Undo Store**: `UndoRecord` entries are stored in `SentinelEngine`'s in-memory `Mutex<HashMap<...>>` and reset when the CLI `session` or desktop app exits.
4. **Trust-Boundary Distinction**: In the Tauri v2 desktop app, the approval modal and `SentinelEngine` run in the Rust desktop process while Python is isolated to stdio JSON-RPC proposals. In the CLI (`python -m sentinelai`), Python and `sentinelai._core` (PyO3) share one OS process.
