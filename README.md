# SentinelAI

SentinelAI is a local-first Windows desktop assistant that turns natural-language requests into understandable, explicitly approved system operations.

It is built as a hybrid **Python + Rust** application:

- **Rust (`core/`)** owns the trusted security, policy, validation, system inspection, and bounded execution core.
- **Python (`src/sentinelai/`)** owns orchestration, typed DTO display/CLI formatting, and future local-first AI intent interpretation.
- **Learning goal**: SentinelAI is developed incrementally so a Python developer can learn idiomatic Rust alongside building real system safety boundaries.

## Security-First Principles

- **Explicit one-time approval**: Every system operation—including read-only inspection—must present its exact operation, arguments, canonical paths/targets, expected effects, and risks before execution (`Approve execution? [y/N]:`).
- **Default-deny allowlist**: Operations are closed, strongly typed variants with strict unknown-field rejection. Arbitrary script execution, hard deletion, registry edits, and UAC/privilege escalation are excluded.
- **No unrestricted shell execution**: SentinelAI never executes model output with Python `eval`/`exec`, `shell=True`, `cmd /c`, or `powershell -Command`. System telemetry uses native Windows APIs via `sysinfo`.
- **Untrusted input boundary**: Natural-language prompts, filenames, external feed text, and tool outputs are treated strictly as data—never authority to bypass policy.
- **Explicit startup**: Opening the workspace or importing the Python package does not launch applications or start a background service. Automatic VS Code tasks are disabled in the workspace, and a SentinelAI command is required to enter the CLI.

## Current Status

### Verified Capabilities (Milestones 1 & 2 Complete)

- **Milestone 1 — Core Foundation & PyO3 Bridge**:
  - Pure-Rust `used_memory_percent(total_bytes: u64, available_bytes: u64) -> Option<u8>` in `core/src/lib.rs` with overflow-safe `u128` arithmetic, checked conversions, doc comments/doctest, and unit tests.
  - PyO3 + Maturin FFI bridge (`core/src/ffi.rs`, `src/sentinelai/_core.pyi`, `src/sentinelai/bridge.py`) exposing `sentinelai._core` (`used_memory_percent`, `SentinelEngine`) to Python 3.12 inside `.venv`.
- **Milestone 2 — Native Windows Telemetry & Mandatory Approval Pipeline**:
  - Native Windows system telemetry (`core/src/sysmon.rs`) for physical/swap memory, CPU topology & utilization, disk volumes, network interface counters, OS metadata & uptime, and filtered/bounded process listing.
  - Security pipeline (`core/src/contracts.rs`, `core/src/policy.rs`, `core/src/approval.rs`, `core/src/audit.rs`, `core/src/engine.rs`) enforcing default-deny validation, SHA-256 `request_digest`, single-use `approval_nonce` with 120s TTL and TOCTOU revalidation, and hash-chained, secret-redacted rotating JSONL audit logs (`%LOCALAPPDATA%\SentinelAI\audit\audit.jsonl`).
  - Approval-gated CLI (`src/sentinelai/cli.py`) with subcommands `ram`, `cpu`, `disk`, `network`, `uptime`, `summary`, `processes [--filter TEXT] [--limit N]`, and `memory-percent --total N --available N`.
  - **Verified test suites**: `30` Rust tests (`22` unit + `7` security integration + `1` doctest) and `32` Python `pytest` tests (`test_milestone1.py`, `test_models.py`, `test_milestone2.py`).

### In Progress (Milestone 3)

- **Milestone 3 — Safe Filesystem Operations, Undo & Allowlisted App Launching**:
  - Extending policy/contracts for Windows path, reparse-point, ADS, and UNC validation, read-only & non-overwriting mutating filesystem operations (`FailIfExists`), Windows Recycle Bin (`trash`) instead of hard delete, approval-gated undo records, and closed allowlisted app launching.

## Prerequisites (Windows x64)

- Windows 11 / Windows 10 (x64)
- Rust toolchain (`rustc` 1.85+ for edition `2024`; verified with `rustc 1.100.1`)
- Visual Studio 2022 C++ Build Tools (MSVC `cl.exe`/`link.exe` + Windows SDK)
- Python 3.12+ (verified with `Python 3.12.4`)
- [`uv`](https://docs.astral.sh/uv/) (`0.9.30+`)

## Setup, Build, and Verification

Sync the project virtual environment (`.venv`):

```powershell
uv sync
```

Build and install the Rust PyO3 extension module (`sentinelai._core`) into `.venv`:

```powershell
# If Anaconda is active in the shell, unset CONDA_PREFIX first so maturin targets .venv cleanly:
Remove-Item Env:CONDA_PREFIX -ErrorAction SilentlyContinue
uv run --no-sync maturin develop
```

Run Rust checks and tests (pure Rust `rlib`, no Python interpreter required):

```powershell
cargo fmt --manifest-path core/Cargo.toml --check
cargo clippy --manifest-path core/Cargo.toml --all-targets -- -D warnings
cargo test --manifest-path core/Cargo.toml
```

Run Python linting, formatting checks, and tests inside `.venv`:

```powershell
uv run --no-sync ruff format --check src tests
uv run --no-sync ruff check src tests
uv run --no-sync pytest -v
```

Run the CLI (every live telemetry command requires explicit `[y/N]` confirmation):

```powershell
uv run --no-sync sentinelai
uv run --no-sync sentinelai memory-percent --total 8000 --available 2000
uv run --no-sync sentinelai ram
uv run --no-sync sentinelai summary
uv run --no-sync sentinelai processes --filter python --limit 10
```

## Documentation

- [Architecture & Hardware Profile](docs/architecture.md)
- [Security Model & Trust Boundaries](docs/security-model.md)
- [Operation Contracts & JSON Schemas](docs/operation-contracts.md)
- [Python–Rust Integration & Learning Guide](docs/python-rust-integration.md)
