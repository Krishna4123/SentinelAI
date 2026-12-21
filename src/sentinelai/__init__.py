"""SentinelAI Python package and CLI entry point."""

from importlib.metadata import PackageNotFoundError, version

from sentinelai.bridge import SentinelClient, core_version, used_memory_percent
from sentinelai.cli import main

try:
    __version__ = version("sentinelai")
except PackageNotFoundError:
    __version__ = "0.1.0"

__all__ = [
    "SentinelClient",
    "__version__",
    "core_version",
    "main",
    "used_memory_percent",
]
