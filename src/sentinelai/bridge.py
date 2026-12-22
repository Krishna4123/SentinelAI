"""Typed Python bridge to the compiled SentinelAI Rust core (`sentinelai._core`)."""

import json
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import uuid4

from sentinelai import _core
from sentinelai.models import (
    ExecutionResultView,
    OperationPreviewView,
    PermissionDecisionPayload,
    UndoRecordView,
)

__all__ = [
    "SentinelClient",
    "core_version",
    "used_memory_percent",
    "validate_feed_url",
]

_REQUEST_SOURCE_MAP: dict[str, dict[str, str]] = {
    "UserCli": {"kind": "user_cli"},
    "user_cli": {"kind": "user_cli"},
    "DesktopUi": {"kind": "desktop_ui"},
    "desktop_ui": {"kind": "desktop_ui"},
}


def _require_non_negative_int(value: int, name: str) -> int:
    """Validate that a Python argument is a non-negative `int` (excluding `bool`).

    In Python, `bool` is a subclass of `int` (`isinstance(True, int)` is `True`).
    Validating explicitly prevents booleans from silently crossing the FFI
    boundary and surfaces a clear `ValueError` for negative counts before PyO3
    attempts `u64` conversion (which raises `OverflowError` for values > `u64::MAX`).
    """
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{name} must be an int, got {type(value).__name__}")
    if value < 0:
        raise ValueError(f"{name} must be non-negative, got {value}")
    return value


def _normalize_allowed_roots(
    allowed_roots: Sequence[str | Path] | None,
) -> list[str] | None:
    """Convert an optional sequence of root paths to strings without validating policy."""
    if allowed_roots is None:
        return None
    if isinstance(allowed_roots, (str, bytes, Path)):
        raise TypeError(
            "allowed_roots must be a sequence of str | Path, "
            f"got {type(allowed_roots).__name__}"
        )
    normalized: list[str] = []
    for idx, root in enumerate(allowed_roots):
        if isinstance(root, Path):
            normalized.append(str(root))
        elif isinstance(root, str):
            normalized.append(root)
        else:
            raise TypeError(
                f"allowed_roots[{idx}] must be str | Path, got {type(root).__name__}"
            )
    return normalized


def core_version() -> str:
    """Return the version string compiled into `sentinelai._core`."""
    return str(_core.__version__)


def used_memory_percent(total_bytes: int, available_bytes: int) -> int | None:
    """Calculate used memory as a whole-number percentage (`0..=100`).

    Delegates to the Rust implementation in `sentinelai._core`:
    - Returns `None` when `total_bytes == 0`.
    - Returns `None` when `available_bytes > total_bytes`.
    - Truncates fractional percentages toward zero (e.g., `1 / 3` -> `33`).

    Raises:
        TypeError: If either argument is not an `int` (including `bool`).
        ValueError: If either argument is negative.
        OverflowError: If either argument exceeds Rust `u64::MAX`.
    """
    total = _require_non_negative_int(total_bytes, "total_bytes")
    available = _require_non_negative_int(available_bytes, "available_bytes")
    return _core.used_memory_percent(total, available)


def validate_feed_url(
    url: str,
    allowed_domains: Sequence[str] | None = None,
) -> dict[str, Any]:
    """Validate an HTTPS feed URL via Rust's SSRF and domain-allowlist policy.

    Returns a dictionary parsed from Rust `ValidatedUrl` JSON containing
    `normalized_url`, `host`, `port`, and `path_and_query`.

    Raises:
        TypeError: If `url` is not a `str` or `allowed_domains` is invalid.
        ValueError: If the URL violates Rust's HTTPS/SSRF/allowlist policy.
    """
    if not isinstance(url, str):
        raise TypeError(f"url must be a str, got {type(url).__name__}")
    resolved_domains: list[str] | None = None
    if allowed_domains is not None:
        if isinstance(allowed_domains, (str, bytes, Path)):
            raise TypeError(
                "allowed_domains must be a sequence of str, "
                f"got {type(allowed_domains).__name__}"
            )
        resolved_domains = []
        for idx, domain in enumerate(allowed_domains):
            if not isinstance(domain, str):
                raise TypeError(
                    f"allowed_domains[{idx}] must be str, got {type(domain).__name__}"
                )
            resolved_domains.append(domain)
    raw = _core.validate_feed_url(url, resolved_domains)
    parsed = json.loads(raw)
    if not isinstance(parsed, dict):
        raise TypeError(
            f"Expected JSON object for validated feed URL, got {type(parsed).__name__}"
        )
    return parsed


class SentinelClient:
    """Typed Python orchestration client wrapping `_core.SentinelEngine`.

    This bridge only constructs request JSON and parses Rust-produced preview,
    execution, and undo DTOs. Policy checks, path validation, approval nonces,
    and execution remain owned by Rust.
    """

    def __init__(
        self,
        audit_path: str | Path | None = None,
        approval_ttl_secs: int = 120,
        allowed_roots: Sequence[str | Path] | None = None,
    ) -> None:
        if isinstance(approval_ttl_secs, bool) or not isinstance(
            approval_ttl_secs, int
        ):
            raise TypeError(
                f"approval_ttl_secs must be an int, got {type(approval_ttl_secs).__name__}"
            )
        if approval_ttl_secs <= 0:
            raise ValueError(
                f"approval_ttl_secs must be greater than 0, got {approval_ttl_secs}"
            )

        resolved_path = str(audit_path) if audit_path is not None else None
        resolved_roots = _normalize_allowed_roots(allowed_roots)
        self._engine = _core.SentinelEngine(
            audit_path=resolved_path,
            approval_ttl_secs=approval_ttl_secs,
            allowed_roots=resolved_roots,
        )

    @property
    def audit_log_path(self) -> str:
        """Return the active audit JSONL log file path."""
        return self._engine.audit_log_path()

    @property
    def allowed_roots(self) -> tuple[str, ...]:
        """Return the canonicalized filesystem roots allowed by Rust policy."""
        return tuple(self._engine.allowed_roots())

    def list_undo_records(self) -> list[UndoRecordView]:
        """Return all recorded undo entries tracked by the Rust engine."""
        raw = self._engine.list_undo_records()
        parsed = json.loads(raw)
        if not isinstance(parsed, list):
            raise TypeError(
                f"Expected JSON list for undo records, got {type(parsed).__name__}"
            )
        records: list[UndoRecordView] = []
        for idx, item in enumerate(parsed):
            if not isinstance(item, dict):
                raise TypeError(
                    f"Undo record at index {idx} must be a dict, got {type(item).__name__}"
                )
            records.append(UndoRecordView.from_dict(item))
        return records

    def get_undo_record(self, undo_id: str) -> UndoRecordView | None:
        """Look up a single undo entry by ID, or return `None` if not present."""
        if not isinstance(undo_id, str):
            raise TypeError(f"undo_id must be a str, got {type(undo_id).__name__}")
        raw = self._engine.get_undo_record(undo_id)
        if raw is None:
            return None
        parsed = json.loads(raw)
        if not isinstance(parsed, dict):
            raise TypeError(
                f"Expected JSON object for undo record, got {type(parsed).__name__}"
            )
        return UndoRecordView.from_dict(parsed)

    def build_request_json(
        self,
        operation: str,
        parameters: dict[str, Any] | None = None,
        *,
        source: str = "UserCli",
        user_intent_summary: str = "",
        timeout_ms: int | None = None,
        max_output_bytes: int | None = None,
    ) -> str:
        """Build a serialized `OperationRequest` JSON string for Rust validation."""
        if not isinstance(operation, str) or not operation:
            raise ValueError("operation must be a non-empty string")
        if parameters is not None and not isinstance(parameters, dict):
            raise TypeError(
                f"parameters must be dict | None, got {type(parameters).__name__}"
            )
        if source not in _REQUEST_SOURCE_MAP:
            allowed = ", ".join(sorted(_REQUEST_SOURCE_MAP))
            raise ValueError(
                f"Unsupported source {source!r}; expected one of: {allowed}"
            )
        if not isinstance(user_intent_summary, str):
            raise TypeError(
                f"user_intent_summary must be a str, got {type(user_intent_summary).__name__}"
            )

        payload: dict[str, Any] = {
            "request_id": str(uuid4()),
            "created_at_utc": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "source": _REQUEST_SOURCE_MAP[source],
            "user_intent_summary": user_intent_summary,
            "operation": {
                "operation": operation,
                "parameters": {} if parameters is None else dict(parameters),
            },
        }
        if timeout_ms is not None:
            payload["timeout_ms"] = _require_non_negative_int(timeout_ms, "timeout_ms")
        if max_output_bytes is not None:
            payload["max_output_bytes"] = _require_non_negative_int(
                max_output_bytes, "max_output_bytes"
            )
        return json.dumps(payload)

    def preview_operation(self, request_json: str) -> OperationPreviewView:
        """Submit an `OperationRequest` JSON string to Rust and parse the preview."""
        if not isinstance(request_json, str):
            raise TypeError(
                f"request_json must be a str, got {type(request_json).__name__}"
            )
        preview_json = self._engine.preview_operation(request_json)
        return OperationPreviewView.from_json(preview_json)

    def execute_with_decision(
        self, decision: PermissionDecisionPayload
    ) -> ExecutionResultView:
        """Submit a typed `PermissionDecisionPayload` to Rust and parse the result."""
        if not isinstance(decision, PermissionDecisionPayload):
            raise TypeError(
                "decision must be a PermissionDecisionPayload, "
                f"got {type(decision).__name__}"
            )
        return self.execute_raw_decision_json(decision.to_json())

    def execute_raw_decision_json(self, decision_json: str) -> ExecutionResultView:
        """Submit a raw `PermissionDecision` JSON string to Rust and parse the result."""
        if not isinstance(decision_json, str):
            raise TypeError(
                f"decision_json must be a str, got {type(decision_json).__name__}"
            )
        result_json = self._engine.execute_with_decision(decision_json)
        return ExecutionResultView.from_json(result_json)

    def cancel_operation(self, operation_id: str) -> bool:
        """Signal cooperative cancellation for an active operation (`preview_id` or `execution_id`)."""
        if not isinstance(operation_id, str):
            raise TypeError(
                f"operation_id must be a str, got {type(operation_id).__name__}"
            )
        return bool(self._engine.cancel_operation(operation_id))
