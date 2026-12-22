# SentinelAI Testing Guide

This guide documents how to run every Rust, Python, and Frontend verification suite in SentinelAI, along with known Windows sandbox caveats and native PowerShell rerun commands.

---

## 1. Prerequisites & Environment Notes

- **MSVC Linker (`vcvars64.bat`)**: If `link.exe` is not on your ambient `PATH` when building `core/` or `src-tauri/`, load Visual Studio 2022 Build Tools first:
  ```powershell
  cmd.exe /c 'call "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat" && cargo test --manifest-path core/Cargo.toml'
  ```
- **Anaconda `CONDA_PREFIX` vs `.venv`**: Unset `CONDA_PREFIX` before running `maturin develop`, and invoke `.\.venv\Scripts\python.exe` / `.\.venv\Scripts\ruff.exe` directly so global Anaconda tools never shadow `.venv`:
  ```powershell
  Remove-Item Env:CONDA_PREFIX -ErrorAction SilentlyContinue
  ```
- **Windows Pytest Symlink Fix**: `pyproject.toml` configures `addopts = "-p no:tmpdir"`, and `tests/conftest.py` overrides `tmp_path` using `tempfile.TemporaryDirectory` so tests never create Windows NTFS symlinks inside temporary directories.

---

## 2. Rust Core (`core/`)

Run formatting, lints (both pure `rlib` and PyO3 `extension-module`), and unit/integration tests:

```powershell
cargo fmt --manifest-path core/Cargo.toml --check
cargo clippy --manifest-path core/Cargo.toml --all-targets -- -D warnings

$env:PYO3_PYTHON = "D:\Projects\AI-Projects\SentinelAI\.venv\Scripts\python.exe"
cargo clippy --manifest-path core/Cargo.toml --features extension-module --all-targets -- -D warnings

cargo test --manifest-path core/Cargo.toml
```

Targeted Rust test suites:

```powershell
cargo test --manifest-path core/Cargo.toml --lib -- executor:: net_policy::
cargo test --manifest-path core/Cargo.toml --test executor_net_tests
cargo test --manifest-path core/Cargo.toml --test security_pipeline
cargo test --manifest-path core/Cargo.toml --test filesystem_tests
```

---

## 3. Tauri v2 Desktop Backend (`src-tauri/`)

`src-tauri/build.rs` expects `ui/dist` to exist when building or running tests (`../ui/dist` configured in `src-tauri/tauri.conf.json`). Ensure `npm run build` in `ui/` has been run at least once, then run:

```powershell
cargo fmt --manifest-path src-tauri/Cargo.toml --check
cargo clippy --manifest-path src-tauri/Cargo.toml --all-targets -- -D warnings
cargo test --manifest-path src-tauri/Cargo.toml
```

---

## 4. Python Lint, Format & Test Suite (`src/` + `tests/`)

If you modified Rust code in `core/` (`core/src/ffi.rs`, `contracts.rs`, `engine.rs`, etc.), rebuild `sentinelai._core` into `.venv` first:

```powershell
Remove-Item Env:CONDA_PREFIX -ErrorAction SilentlyContinue
uv run --no-sync maturin develop
```

Then run Ruff and `pytest`:

```powershell
.\.venv\Scripts\ruff.exe format --check src tests
.\.venv\Scripts\ruff.exe check src tests
.\.venv\Scripts\python.exe -m pytest -v
```

### Python Test Coverage

- `tests/test_milestone1.py`: PyO3 `_core` exports, `used_memory_percent` truncation/overflow/error conversions, CLI `memory-percent`.
- `tests/test_models.py`: DTO JSON round-trips, Milestone 3 diffs/undo serialization, display formatting.
- `tests/test_milestone2.py`: Real Windows telemetry, rejection/cancellation, replay/tamper/TTL expiry, parameter bounds, CLI approval flow.
- `tests/test_milestone3.py`: Unicode filesystem ops, non-overwrite conflicts, undo, ADS/UNC/path security, allowlisted app launch, `session` undo.
- `tests/test_milestone4.py`: Offline deterministic intents, mocked LLM & multi-step planner, prompt-injection rejection, remote egress consent & secret redaction.
- `tests/test_information.py`: RSS/Atom parsing, `defusedxml` XXE/billion-laughs blocking, `javascript:` link rejection, deduplication, cache/offline fallback, briefing fact/summary separation.
- `tests/test_voice.py`: Mic permission denial, PTT lifecycle, RMS VAD, `ModelSlotLock`, wake-word stripping, end-to-end voice pipeline.
- `tests/test_milestone5.py`: CLI `ask`, `tool`, `news --offline`, `voice-devices`/`voice-ask`, `validate_feed_url` FFI.
- `tests/test_sidecar.py`: Stdio JSON-RPC 2.0 handlers, `voice.ptt_start`/`stop`/`cancel`, malformed payload handling, secret redaction, live subprocess stdio roundtrip.

---

## 5. Frontend TypeScript & Vite Build (`ui/`)

```powershell
Set-Location ui
npx tsc --noEmit
npm run build
Set-Location ..
```

---

## 6. Native PowerShell Rerun for Sandbox-Blocked Windows Tests

Restricted/sandboxed shells block Windows NTFS junction creation (`mklink /J` -> `Access is denied.`) and shell Recycle Bin calls on `%TEMP%` (`0x80270021`). The following **4 Rust tests** require a standard native Windows PowerShell terminal (outside an isolated sandbox) to run end-to-end:

1. `policy::tests::detects_reparse_attribute_bit_and_windows_junctions` (`core/src/policy.rs`)
2. `junctions_are_skipped_by_find_files_and_blocked_by_operations` (`core/tests/filesystem_tests.rs`)
3. `unsafe_windows_paths_and_ntfs_junction_denied_by_engine` (`core/tests/security_pipeline.rs`)
4. `move_to_recycle_bin_recycles_disposable_file_and_blocks_roots` (`core/tests/filesystem_tests.rs`)

Run them directly in native Windows PowerShell:

```powershell
Set-Location D:\Projects\AI-Projects\SentinelAI
cargo test --manifest-path core/Cargo.toml -- --nocapture
```
