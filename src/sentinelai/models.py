"""Typed data-transfer objects (DTOs) for the SentinelAI approval pipeline.

These models mirror the Rust core's JSON schemas for Python orchestration,
CLI/UI rendering, and permission-decision serialization. Policy evaluation,
path validation, and approval revalidation remain owned exclusively by Rust.
"""

import json
from dataclasses import asdict, dataclass
from typing import Any, Literal, cast

RiskLevel = Literal["Low", "Medium", "High", "Critical"]
DecisionKind = Literal["Approved", "Rejected", "Cancelled"]
ExecutionStatus = Literal[
    "Succeeded",
    "Failed",
    "Denied",
    "RejectedOrCancelled",
    "TimedOut",
    "OutputTruncated",
]

_VALID_RISK_LEVELS: frozenset[str] = frozenset({"Low", "Medium", "High", "Critical"})
_VALID_DECISIONS: frozenset[str] = frozenset({"Approved", "Rejected", "Cancelled"})
_VALID_EXECUTION_STATUSES: frozenset[str] = frozenset(
    {
        "Succeeded",
        "Failed",
        "Denied",
        "RejectedOrCancelled",
        "TimedOut",
        "OutputTruncated",
    }
)


def _parse_json_object(raw: str, model_name: str) -> dict[str, Any]:
    """Parse a JSON string and require a top-level JSON object."""
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid JSON for {model_name}: {exc}") from exc
    if not isinstance(parsed, dict):
        raise TypeError(
            f"{model_name} JSON must be an object, got {type(parsed).__name__}"
        )
    return parsed


def _require_field(data: dict[str, Any], key: str, model_name: str) -> Any:
    """Return a required field or raise ValueError if missing."""
    if key not in data:
        raise ValueError(f"Missing required field {key!r} in {model_name}")
    return data[key]


def _require_str(data: dict[str, Any], key: str, model_name: str) -> str:
    """Validate that a required field is a string."""
    value = _require_field(data, key, model_name)
    if not isinstance(value, str):
        raise TypeError(f"{model_name}.{key} must be a str, got {type(value).__name__}")
    return value


def _require_optional_str(
    data: dict[str, Any], key: str, model_name: str
) -> str | None:
    """Validate that an optional field is either None or a string."""
    value = data.get(key)
    if value is not None and not isinstance(value, str):
        raise TypeError(
            f"{model_name}.{key} must be str | None, got {type(value).__name__}"
        )
    return value


def _require_bool(data: dict[str, Any], key: str, model_name: str) -> bool:
    """Validate that a required field is a boolean."""
    value = _require_field(data, key, model_name)
    if not isinstance(value, bool):
        raise TypeError(
            f"{model_name}.{key} must be a bool, got {type(value).__name__}"
        )
    return value


def _require_int(data: dict[str, Any], key: str, model_name: str) -> int:
    """Validate that a required field is an int (excluding bool)."""
    value = _require_field(data, key, model_name)
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(
            f"{model_name}.{key} must be an int, got {type(value).__name__}"
        )
    return value


def _require_optional_int(
    data: dict[str, Any], key: str, model_name: str
) -> int | None:
    """Validate that an optional field is None or an int (excluding bool)."""
    value = data.get(key)
    if value is not None and (isinstance(value, bool) or not isinstance(value, int)):
        raise TypeError(
            f"{model_name}.{key} must be int | None, got {type(value).__name__}"
        )
    return value


def _require_str_list(data: dict[str, Any], key: str, model_name: str) -> list[str]:
    """Validate that a required field is a list of strings."""
    value = _require_field(data, key, model_name)
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise TypeError(f"{model_name}.{key} must be a list of strings")
    return list(value)


def _require_str_dict(
    data: dict[str, Any], key: str, model_name: str
) -> dict[str, str]:
    """Validate that a required field is a dict mapping strings to strings."""
    value = _require_field(data, key, model_name)
    if not isinstance(value, dict) or not all(
        isinstance(k, str) and isinstance(v, str) for k, v in value.items()
    ):
        raise TypeError(f"{model_name}.{key} must be a dict[str, str]")
    return dict(value)


def _require_optional_dict(
    data: dict[str, Any], key: str, model_name: str
) -> dict[str, Any] | None:
    """Validate that an optional field is None or a JSON object dict."""
    value = data.get(key)
    if value is not None and not isinstance(value, dict):
        raise TypeError(
            f"{model_name}.{key} must be dict | None, got {type(value).__name__}"
        )
    return dict(value) if value is not None else None


def _require_choice(value: str, allowed: frozenset[str], field_path: str) -> str:
    """Validate that a string belongs to an allowed set of enum variants."""
    if value not in allowed:
        options = ", ".join(sorted(allowed))
        raise ValueError(f"{field_path} must be one of {{{options}}}, got {value!r}")
    return value


@dataclass(frozen=True)
class FsMutationDiffView:
    """Planned filesystem mutation entry inside an `OperationPreviewView`."""

    op: str
    src_canonical: str | None = None
    dst_canonical: str | None = None
    bytes: int | None = None
    conflict_detected: bool = False
    reversible_via_undo: bool = False

    def to_dict(self) -> dict[str, Any]:
        """Convert this diff entry into a JSON-serializable dictionary."""
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "FsMutationDiffView":
        """Construct and validate an `FsMutationDiffView` from a dictionary."""
        name = cls.__name__
        byte_count = _require_optional_int(data, "bytes", name)
        if byte_count is not None and byte_count < 0:
            raise ValueError(f"{name}.bytes must be non-negative, got {byte_count}")
        return cls(
            op=_require_str(data, "op", name),
            src_canonical=_require_optional_str(data, "src_canonical", name),
            dst_canonical=_require_optional_str(data, "dst_canonical", name),
            bytes=byte_count,
            conflict_detected=_require_bool(data, "conflict_detected", name),
            reversible_via_undo=_require_bool(data, "reversible_via_undo", name),
        )


@dataclass(frozen=True)
class UndoRecordView:
    """Reversibility metadata emitted after an undoable filesystem operation."""

    undo_id: str
    inverse_action: str | dict[str, Any]
    created_at_utc: str
    state: str
    description: str
    details: dict[str, Any] | list[Any] | str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Convert this undo record into a JSON-serializable dictionary."""
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "UndoRecordView":
        """Construct and validate an `UndoRecordView` from a dictionary."""
        name = cls.__name__
        inverse_action = _require_field(data, "inverse_action", name)
        if not isinstance(inverse_action, (str, dict)):
            raise TypeError(
                f"{name}.inverse_action must be str | dict, "
                f"got {type(inverse_action).__name__}"
            )
        details = data.get("details")
        if details is not None and not isinstance(details, (dict, list, str)):
            raise TypeError(
                f"{name}.details must be dict | list | str | None, "
                f"got {type(details).__name__}"
            )
        return cls(
            undo_id=_require_str(data, "undo_id", name),
            inverse_action=(
                dict(inverse_action)
                if isinstance(inverse_action, dict)
                else inverse_action
            ),
            created_at_utc=_require_str(data, "created_at_utc", name),
            state=_require_str(data, "state", name),
            description=_require_str(data, "description", name),
            details=details,
        )


@dataclass(frozen=True)
class OperationPreviewView:
    """Read-only Python view of a Rust-generated `OperationPreview`."""

    preview_id: str
    request_id: str
    request_digest: str
    policy_allowed: bool
    denial_reason: str | None
    operation_label: str
    resolved_arguments: dict[str, str]
    expected_effects: list[str]
    risks: list[str]
    risk_level: RiskLevel
    approval_nonce: str | None
    expires_at_utc: str
    canonical_targets: tuple[str, ...] = ()
    planned_diffs: tuple[FsMutationDiffView, ...] = ()

    def __post_init__(self) -> None:
        object.__setattr__(self, "canonical_targets", tuple(self.canonical_targets))
        object.__setattr__(self, "planned_diffs", tuple(self.planned_diffs))

    def to_dict(self) -> dict[str, Any]:
        """Convert this preview view into a JSON-serializable dictionary."""
        data = asdict(self)
        data["canonical_targets"] = list(self.canonical_targets)
        data["planned_diffs"] = [diff.to_dict() for diff in self.planned_diffs]
        return data

    def to_json(self) -> str:
        """Serialize this preview view to a JSON string."""
        return json.dumps(self.to_dict(), sort_keys=True)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "OperationPreviewView":
        """Construct and validate an `OperationPreviewView` from a dictionary."""
        name = cls.__name__
        risk_level = _require_choice(
            _require_str(data, "risk_level", name),
            _VALID_RISK_LEVELS,
            f"{name}.risk_level",
        )

        raw_targets = data.get("canonical_targets")
        if raw_targets is None:
            canonical_targets: tuple[str, ...] = ()
        else:
            canonical_targets = tuple(
                _require_str_list(data, "canonical_targets", name)
            )

        raw_diffs = data.get("planned_diffs")
        if raw_diffs is None:
            planned_diffs: tuple[FsMutationDiffView, ...] = ()
        else:
            if not isinstance(raw_diffs, list):
                raise TypeError(
                    f"{name}.planned_diffs must be a list, "
                    f"got {type(raw_diffs).__name__}"
                )
            parsed_diffs: list[FsMutationDiffView] = []
            for idx, item in enumerate(raw_diffs):
                if not isinstance(item, dict):
                    raise TypeError(
                        f"{name}.planned_diffs[{idx}] must be a dict, "
                        f"got {type(item).__name__}"
                    )
                parsed_diffs.append(FsMutationDiffView.from_dict(item))
            planned_diffs = tuple(parsed_diffs)

        return cls(
            preview_id=_require_str(data, "preview_id", name),
            request_id=_require_str(data, "request_id", name),
            request_digest=_require_str(data, "request_digest", name),
            policy_allowed=_require_bool(data, "policy_allowed", name),
            denial_reason=_require_optional_str(data, "denial_reason", name),
            operation_label=_require_str(data, "operation_label", name),
            resolved_arguments=_require_str_dict(data, "resolved_arguments", name),
            expected_effects=_require_str_list(data, "expected_effects", name),
            risks=_require_str_list(data, "risks", name),
            risk_level=cast(RiskLevel, risk_level),
            approval_nonce=_require_optional_str(data, "approval_nonce", name),
            expires_at_utc=_require_str(data, "expires_at_utc", name),
            canonical_targets=canonical_targets,
            planned_diffs=planned_diffs,
        )

    @classmethod
    def from_json(cls, raw: str) -> "OperationPreviewView":
        """Deserialize an `OperationPreviewView` from a JSON string."""
        return cls.from_dict(_parse_json_object(raw, cls.__name__))


@dataclass(frozen=True)
class PermissionDecisionPayload:
    """One-time user authorization payload passed back to the Rust core."""

    preview_id: str
    request_digest: str
    approval_nonce: str
    decision: DecisionKind
    reason: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Convert this decision payload into a JSON-serializable dictionary."""
        return asdict(self)

    def to_json(self) -> str:
        """Serialize this decision payload to a JSON string."""
        return json.dumps(self.to_dict(), sort_keys=True)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "PermissionDecisionPayload":
        """Construct and validate a `PermissionDecisionPayload` from a dictionary."""
        name = cls.__name__
        decision = _require_choice(
            _require_str(data, "decision", name),
            _VALID_DECISIONS,
            f"{name}.decision",
        )
        return cls(
            preview_id=_require_str(data, "preview_id", name),
            request_digest=_require_str(data, "request_digest", name),
            approval_nonce=_require_str(data, "approval_nonce", name),
            decision=cast(DecisionKind, decision),
            reason=_require_optional_str(data, "reason", name),
        )

    @classmethod
    def from_json(cls, raw: str) -> "PermissionDecisionPayload":
        """Deserialize a `PermissionDecisionPayload` from a JSON string."""
        return cls.from_dict(_parse_json_object(raw, cls.__name__))


@dataclass(frozen=True)
class ExecutionResultView:
    """Read-only Python view of a Rust-produced `ExecutionResult`."""

    execution_id: str
    request_id: str
    preview_id: str
    status: ExecutionStatus
    started_at_utc: str
    finished_at_utc: str
    duration_ms: int
    exit_code: int | None
    payload: dict[str, Any] | None
    output_truncated: bool
    error_code: str | None
    error_message: str | None
    undo_record: UndoRecordView | None = None

    def to_dict(self) -> dict[str, Any]:
        """Convert this execution result into a JSON-serializable dictionary."""
        return asdict(self)

    def to_json(self) -> str:
        """Serialize this execution result to a JSON string."""
        return json.dumps(self.to_dict(), sort_keys=True)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ExecutionResultView":
        """Construct and validate an `ExecutionResultView` from a dictionary."""
        name = cls.__name__
        status = _require_choice(
            _require_str(data, "status", name),
            _VALID_EXECUTION_STATUSES,
            f"{name}.status",
        )
        duration_ms = _require_int(data, "duration_ms", name)
        if duration_ms < 0:
            raise ValueError(
                f"{name}.duration_ms must be non-negative, got {duration_ms}"
            )
        raw_undo = data.get("undo_record")
        if raw_undo is None:
            undo_record = None
        elif isinstance(raw_undo, dict):
            undo_record = UndoRecordView.from_dict(raw_undo)
        else:
            raise TypeError(
                f"{name}.undo_record must be dict | None, got {type(raw_undo).__name__}"
            )
        return cls(
            execution_id=_require_str(data, "execution_id", name),
            request_id=_require_str(data, "request_id", name),
            preview_id=_require_str(data, "preview_id", name),
            status=cast(ExecutionStatus, status),
            started_at_utc=_require_str(data, "started_at_utc", name),
            finished_at_utc=_require_str(data, "finished_at_utc", name),
            duration_ms=duration_ms,
            exit_code=_require_optional_int(data, "exit_code", name),
            payload=_require_optional_dict(data, "payload", name),
            output_truncated=_require_bool(data, "output_truncated", name),
            error_code=_require_optional_str(data, "error_code", name),
            error_message=_require_optional_str(data, "error_message", name),
            undo_record=undo_record,
        )

    @classmethod
    def from_json(cls, raw: str) -> "ExecutionResultView":
        """Deserialize an `ExecutionResultView` from a JSON string."""
        return cls.from_dict(_parse_json_object(raw, cls.__name__))
