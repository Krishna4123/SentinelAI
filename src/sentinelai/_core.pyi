"""Type stubs for the compiled Rust extension module `sentinelai._core`."""

from collections.abc import Sequence

__version__: str

def used_memory_percent(total_bytes: int, available_bytes: int) -> int | None:
    """Calculate whole-number used memory percentage (0..=100), or None if invalid."""

def validate_feed_url(
    url: str,
    allowed_domains: Sequence[str] | None = None,
) -> str:
    """Validate an HTTPS feed URL via Rust SSRF policy and return ValidatedUrl JSON."""

class SentinelEngine:
    """Compiled Rust policy, approval, telemetry, filesystem, and audit engine."""

    def __init__(
        self,
        audit_path: str | None = None,
        approval_ttl_secs: int = 120,
        allowed_roots: Sequence[str] | None = None,
    ) -> None: ...
    def audit_log_path(self) -> str:
        """Return the active JSONL audit log path."""

    def allowed_roots(self) -> list[str]:
        """Return the canonicalized filesystem roots allowed by policy."""

    def list_undo_records(self) -> str:
        """Return all recorded undo entries as a JSON array string."""

    def get_undo_record(self, undo_id: str) -> str | None:
        """Return a recorded undo entry as a JSON string, or None if not found."""

    def preview_operation(self, request_json: str) -> str:
        """Evaluate an `OperationRequest` JSON string and return `OperationPreview` JSON."""

    def execute_with_decision(self, decision_json: str) -> str:
        """Revalidate a `PermissionDecision` JSON string, execute, and return `ExecutionResult` JSON."""

    def cancel_operation(self, operation_id: str) -> bool:
        """Signal cooperative cancellation for an active operation ID."""
