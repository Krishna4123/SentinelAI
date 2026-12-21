"""Shared pytest configuration and symlink-free temporary directory fixture."""

import tempfile
from collections.abc import Iterator
from pathlib import Path

import pytest


@pytest.fixture
def tmp_path() -> Iterator[Path]:
    """Create a plain temporary directory without Windows NTFS symlinks."""
    with tempfile.TemporaryDirectory(prefix="sentinelai_test_") as tmp_dir:
        yield Path(tmp_dir)
