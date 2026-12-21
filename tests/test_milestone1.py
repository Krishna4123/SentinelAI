"""Milestone 1 tests for SentinelAI Rust core bindings, Python bridge, and CLI."""

import pytest

import sentinelai
from sentinelai import _core, bridge


@pytest.mark.parametrize(
    "func", [_core.used_memory_percent, bridge.used_memory_percent]
)
def test_used_memory_percent_valid_and_edge_cases(func) -> None:
    """Verify valid calculations, boundary values, truncation, and u64::MAX safety."""
    assert func(8_000, 2_000) == 75
    assert func(16_000, 12_000) == 25

    # Zero total -> None
    assert func(0, 0) is None
    assert func(0, 1) is None

    # available > total -> None
    assert func(8_000, 9_000) is None
    assert func(2**64 - 2, 2**64 - 1) is None

    # available == total -> 0
    assert func(8_000, 8_000) == 0
    assert func(2**64 - 1, 2**64 - 1) == 0

    # available == 0 -> 100
    assert func(8_000, 0) == 100
    assert func(1, 0) == 100

    # Integer truncation toward zero
    assert func(3, 2) == 33
    assert func(1_000, 1) == 99
    assert func(1_000, 999) == 0

    # Max u64 without overflow
    u64_max = 2**64 - 1
    assert func(u64_max, 0) == 100
    assert func(u64_max, u64_max // 2) == 50


def test_package_exports_and_versions() -> None:
    """Verify package exports and core version string."""
    assert sentinelai.used_memory_percent is bridge.used_memory_percent
    assert sentinelai.core_version is bridge.core_version
    assert bridge.core_version() == _core.__version__ == "0.1.0"


def test_error_conversion_bridge_and_core() -> None:
    """Verify TypeError, ValueError, and OverflowError behavior across bridge and _core."""
    # Booleans must be rejected as TypeError by the Python bridge
    with pytest.raises(TypeError):
        bridge.used_memory_percent(True, 0)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        bridge.used_memory_percent(8_000, False)  # type: ignore[arg-type]

    # Non-integer strings raise TypeError in both bridge and _core
    with pytest.raises(TypeError):
        bridge.used_memory_percent("8000", 2_000)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        _core.used_memory_percent("8000", 2_000)  # type: ignore[arg-type]

    # Negative integers raise ValueError in bridge, OverflowError in _core
    with pytest.raises(ValueError):
        bridge.used_memory_percent(-1, 0)
    with pytest.raises(ValueError):
        bridge.used_memory_percent(8_000, -1)
    with pytest.raises(OverflowError):
        _core.used_memory_percent(-1, 0)
    with pytest.raises(OverflowError):
        _core.used_memory_percent(8_000, -1)

    # Values exceeding u64::MAX raise OverflowError in both bridge and _core
    too_large = 2**64
    with pytest.raises(OverflowError):
        bridge.used_memory_percent(too_large, 0)
    with pytest.raises(OverflowError):
        bridge.used_memory_percent(8_000, too_large)
    with pytest.raises(OverflowError):
        _core.used_memory_percent(too_large, 0)
    with pytest.raises(OverflowError):
        _core.used_memory_percent(8_000, too_large)


def test_cli_default_invocation(capsys: pytest.CaptureFixture[str]) -> None:
    """Default `sentinelai` invocation exits 0 and prints versions + sample call."""
    exit_code = sentinelai.main([])
    captured = capsys.readouterr()

    assert exit_code == 0
    assert "SentinelAI" in captured.out
    assert f"Rust core: {bridge.core_version()}" in captured.out
    assert "75%" in captured.out
    assert captured.err == ""


def test_cli_memory_percent_valid(capsys: pytest.CaptureFixture[str]) -> None:
    """Valid `memory-percent` invocation exits 0 and prints the calculated percentage."""
    exit_code = sentinelai.main(
        ["memory-percent", "--total", "8000", "--available", "2000"]
    )
    captured = capsys.readouterr()

    assert exit_code == 0
    assert "75%" in captured.out
    assert captured.err == ""


@pytest.mark.parametrize(
    ("total", "available"),
    [
        ("0", "0"),
        ("0", "1"),
        ("8000", "9000"),
    ],
)
def test_cli_memory_percent_none_edge_cases(
    capsys: pytest.CaptureFixture[str],
    total: str,
    available: str,
) -> None:
    """Invalid/zero total or available > total returns non-zero exit code and stderr."""
    exit_code = sentinelai.main(
        ["memory-percent", "--total", total, "--available", available]
    )
    captured = capsys.readouterr()

    assert exit_code != 0
    assert captured.out == ""
    assert "Error:" in captured.err


@pytest.mark.parametrize(
    ("total", "available"),
    [
        ("-1", "0"),
        ("8000", "-5"),
        (str(2**64), "0"),
    ],
)
def test_cli_memory_percent_invalid_integer_ranges(
    capsys: pytest.CaptureFixture[str],
    total: str,
    available: str,
) -> None:
    """Negative or > u64::MAX values return non-zero exit code and stderr error."""
    exit_code = sentinelai.main(
        ["memory-percent", "--total", total, "--available", available]
    )
    captured = capsys.readouterr()

    assert exit_code != 0
    assert captured.out == ""
    assert "Error:" in captured.err
