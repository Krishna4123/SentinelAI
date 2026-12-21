# Python–Rust Integration & Learning Guide

This guide explains how SentinelAI connects Python (`uv`, `pytest`, `ruff`) with Rust (`cargo`, `PyO3`, `maturin`), and maps the Rust concepts used in Milestone 1 back to familiar Python concepts.

---

## 1. How `uv`, `maturin`, and `PyO3` Fit Together

| Tool | Role |
| :--- | :--- |
| **`uv`** | Manages `.venv` (Python 3.12.4), pins dependencies in `pyproject.toml` / `uv.lock`, and runs `pytest` and `ruff` inside the isolated environment. |
| **`maturin`** | Acts as the PEP 517 `[build-backend]` in `pyproject.toml`, invokes `cargo` to compile `core/` into a Windows Python extension (`.pyd`), and installs it into `.venv`. |
| **`PyO3`** | Rust crate (`0.30.1`) providing `#[pyfunction]`, `#[pymodule]`, and type conversions between Python objects and Rust values. |

### `rlib` vs `cdylib` (`core/Cargo.toml`)

```toml
[lib]
name = "sentinelai_core"
crate-type = ["cdylib", "rlib"]

[dependencies]
pyo3 = { version = "0.30.1", optional = true }

[features]
default = []
extension-module = ["dep:pyo3", "pyo3/extension-module"]
```

- **`rlib`**: A pure Rust library target. Because `pyo3` is `optional = true` and `default = []`, `cargo test --manifest-path core/Cargo.toml` compiles and runs pure Rust tests without needing `python312.lib` on the linker path.
- **`cdylib`**: A C-compatible dynamic library (`_core.cp312-win_amd64.pyd` on Windows). Maturin enables `--features extension-module` (configured under `[tool.maturin]` in `pyproject.toml`) so `core/src/ffi.rs` compiles and exports `PyInit__core`.

### Windows + Anaconda Gotcha (`CONDA_PREFIX` vs `VIRTUAL_ENV`)

On machines with Anaconda installed, `CONDA_PREFIX` may be set in the ambient PowerShell environment while `uv run` sets `VIRTUAL_ENV` to `.venv`. `maturin develop` intentionally errors if both are set at once:

```text
Caused by: Both VIRTUAL_ENV and CONDA_PREFIX are set. Please unset one of them
```

Unset `CONDA_PREFIX` in the current PowerShell session before running `maturin develop`:

```powershell
Remove-Item Env:CONDA_PREFIX -ErrorAction SilentlyContinue
uv run maturin develop
```

### Type Stubs and the Python Bridge

- `src/sentinelai/_core.pyi` declares the static Python types (`__version__: str` and `used_memory_percent(total_bytes: int, available_bytes: int) -> int | None`) for editors, linters, and type checkers because `.pyd` binaries do not carry Python source annotations.
- `src/sentinelai/bridge.py` wraps `sentinelai._core` with explicit Python validation:
  - In Python, `bool` is a subclass of `int` (`isinstance(True, int)` is `True`). `bridge.used_memory_percent` explicitly rejects `bool` and non-`int` inputs with `TypeError`.
  - Negative integers raise `ValueError` in `bridge.py` (whereas calling `_core.used_memory_percent(-1, 0)` directly raises `OverflowError` from PyO3's unsigned `u64` conversion).
  - Values above `u64::MAX` (`2**64 - 1`) raise `OverflowError` across the FFI boundary.

---

## 2. Rust Concepts Used in Milestone 1 (`core/src/lib.rs`)

Below is how the implementation of `used_memory_percent` maps to Python:

```rust
pub fn used_memory_percent(total_bytes: u64, available_bytes: u64) -> Option<u8> {
    if total_bytes == 0 {
        return None;
    }

    let used_bytes = total_bytes.checked_sub(available_bytes)?;
    let percent = (u128::from(used_bytes) * 100) / u128::from(total_bytes);

    u8::try_from(percent).ok()
}
```

### 1. Fixed-width integers (`u64`, `u128`, `u8`) vs Python `int`

- Python `int` has arbitrary precision; it grows automatically and never overflows.
- Rust integers have fixed bit widths: `u64` (`0..=2^64 - 1`), `u128` (`0..=2^128 - 1`), and `u8` (`0..=255`).
- Computing `used_bytes * 100` directly in `u64` would overflow (panic in debug builds, wrap in release builds) when `total_bytes` is near `u64::MAX`. Widening with `u128::from(...)` guarantees `used_bytes * 100` fits without overflow.

### 2. `Option<u8>` vs `int | None`

- Python uses `None` dynamically (e.g., `int | None`).
- Rust represents optional values explicitly in the type system with `Option<T>` (`Some(value)` or `None`). The caller cannot use the `u8` without handling the `None` case.
- PyO3 automatically converts Rust `Option<u8>` into Python `int | None`.

### 3. `checked_sub` and the `?` operator

- Subtracting a larger `u64` from a smaller `u64` (`available_bytes > total_bytes`) would underflow.
- `total_bytes.checked_sub(available_bytes)` returns `Option<u64>`: `Some(diff)` if `available_bytes <= total_bytes`, or `None` otherwise.
- The trailing `?` means: if `None`, return `None` from `used_memory_percent` immediately; if `Some(diff)`, unwrap `diff` into `used_bytes`.

### 4. `u8::try_from(percent).ok()` instead of `as u8`

- In Rust, `percent as u8` silently truncates to the low 8 bits if `percent > 255`.
- `u8::try_from(percent)` returns `Result<u8, TryFromIntError>` (checked conversion), and `.ok()` converts `Ok(v)` / `Err(_)` into `Option<u8>` (`Some(v)` / `None`), making out-of-range values impossible to silently truncate.

### 5. Integer division truncation

- Integer division `/` on unsigned integers truncates toward zero, matching Python's `//` on non-negative integers:
  - `1 / 3` used (`total_bytes = 3, available_bytes = 2`) -> `Some(33)`
  - `999 / 1000` used (`total_bytes = 1000, available_bytes = 1`) -> `Some(99)`

### 6. Documentation tests and `#[cfg(test)]`

- `///` doc comments appear in `cargo doc`, and code blocks under `# Examples` are compiled and executed automatically by `cargo test` (using the library target name `sentinelai_core::used_memory_percent`).
- `#[cfg(test)] mod tests { ... }` compiles unit tests only during `cargo test`, keeping test code out of release binaries and Python wheels.

