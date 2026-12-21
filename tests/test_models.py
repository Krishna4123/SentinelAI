"""Tests for SentinelAI Milestone 2 DTO models and CLI display formatting."""

import json

import pytest

from sentinelai.display import (
    format_execution_result,
    format_preview,
    format_system_summary,
)
from sentinelai.models import (
    ExecutionResultView,
    FsMutationDiffView,
    OperationPreviewView,
    PermissionDecisionPayload,
    UndoRecordView,
)


def _sample_allowed_preview() -> OperationPreviewView:
    return OperationPreviewView(
        preview_id="prev-001",
        request_id="req-001",
        request_digest="a" * 64,
        policy_allowed=True,
        denial_reason=None,
        operation_label="Read system memory status",
        resolved_arguments={"include_swap": "true"},
        expected_effects=["Reads physical and swap memory counters via native OS API."],
        risks=["Exposes current host memory capacity and utilization."],
        risk_level="Low",
        approval_nonce="nonce-1234",
        expires_at_utc="2026-12-15T15:30:00Z",
    )


def _sample_denied_preview() -> OperationPreviewView:
    return OperationPreviewView(
        preview_id="prev-002",
        request_id="req-002",
        request_digest="b" * 64,
        policy_allowed=False,
        denial_reason="Target path escapes allowed workspace root.",
        operation_label="Read text file",
        resolved_arguments={"path": "C:\\Windows\\System32\\config\\SAM"},
        expected_effects=[],
        risks=["Blocked sensitive system path access."],
        risk_level="Critical",
        approval_nonce=None,
        expires_at_utc="2026-12-15T15:30:00Z",
    )


def test_operation_preview_json_round_trip() -> None:
    """Allowed and denied OperationPreviewView instances round-trip via JSON."""
    for preview in (_sample_allowed_preview(), _sample_denied_preview()):
        encoded = preview.to_json()
        decoded = OperationPreviewView.from_json(encoded)
        assert decoded == preview


def test_permission_decision_payload_json_round_trip() -> None:
    """PermissionDecisionPayload instances round-trip cleanly via JSON."""
    approved = PermissionDecisionPayload(
        preview_id="prev-001",
        request_digest="a" * 64,
        approval_nonce="nonce-1234",
        decision="Approved",
        reason=None,
    )
    rejected = PermissionDecisionPayload(
        preview_id="prev-001",
        request_digest="a" * 64,
        approval_nonce="nonce-1234",
        decision="Rejected",
        reason="User declined operation.",
    )

    assert PermissionDecisionPayload.from_json(approved.to_json()) == approved
    assert PermissionDecisionPayload.from_json(rejected.to_json()) == rejected


def test_execution_result_json_round_trip() -> None:
    """ExecutionResultView round-trips for succeeded, failed, and rejected results."""
    succeeded = ExecutionResultView(
        execution_id="exec-001",
        request_id="req-001",
        preview_id="prev-001",
        status="Succeeded",
        started_at_utc="2026-12-15T15:28:00Z",
        finished_at_utc="2026-12-15T15:28:00Z",
        duration_ms=12,
        exit_code=0,
        payload={
            "memory": {"total_bytes": 17_179_869_184, "available_bytes": 8_589_934_592}
        },
        output_truncated=False,
        error_code=None,
        error_message=None,
    )
    failed = ExecutionResultView(
        execution_id="exec-002",
        request_id="req-002",
        preview_id="prev-002",
        status="Failed",
        started_at_utc="2026-12-15T15:28:01Z",
        finished_at_utc="2026-12-15T15:28:02Z",
        duration_ms=1004,
        exit_code=1,
        payload=None,
        output_truncated=True,
        error_code="CommandFailed",
        error_message="Non-zero exit status.",
    )

    assert ExecutionResultView.from_json(succeeded.to_json()) == succeeded
    assert ExecutionResultView.from_json(failed.to_json()) == failed


def test_dto_deserialization_validation_errors() -> None:
    """Invalid JSON, missing fields, wrong types, and unknown enums raise ValueError."""
    with pytest.raises(ValueError, match="Invalid JSON"):
        OperationPreviewView.from_json("{not valid json")

    with pytest.raises(ValueError, match="Missing required field"):
        PermissionDecisionPayload.from_json(json.dumps({"preview_id": "p1"}))

    bad_decision = json.dumps(
        {
            "preview_id": "p1",
            "request_digest": "d1",
            "approval_nonce": "n1",
            "decision": "AutoApprove",
        }
    )
    with pytest.raises(ValueError, match="decision"):
        PermissionDecisionPayload.from_json(bad_decision)

    bad_duration = _sample_allowed_preview().to_dict()
    bad_duration["risk_level"] = "Unknown"
    with pytest.raises(ValueError, match="risk_level"):
        OperationPreviewView.from_dict(bad_duration)

    bad_exec = {
        "execution_id": "e1",
        "request_id": "r1",
        "preview_id": "p1",
        "status": "Succeeded",
        "started_at_utc": "2026-12-15T15:28:00Z",
        "finished_at_utc": "2026-12-15T15:28:00Z",
        "duration_ms": True,
        "exit_code": None,
        "payload": None,
        "output_truncated": False,
        "error_code": None,
        "error_message": None,
    }
    with pytest.raises(TypeError, match="duration_ms"):
        ExecutionResultView.from_dict(bad_exec)


def test_format_preview_allowed_and_denied() -> None:
    """format_preview displays required approval details and clearly marks denials."""
    allowed_text = format_preview(_sample_allowed_preview())
    assert "[APPROVAL REQUIRED]" in allowed_text
    assert "Read system memory status" in allowed_text
    assert "include_swap: true" in allowed_text
    assert "Reads physical and swap memory counters" in allowed_text
    assert "Risk Level: Low" in allowed_text
    assert "Expires At (UTC): 2026-12-15T15:30:00Z" in allowed_text
    assert "nonce-1234" in allowed_text

    denied_text = format_preview(_sample_denied_preview())
    assert "[POLICY DENIED]" in denied_text
    assert "Target path escapes allowed workspace root." in denied_text
    assert "Risk Level: Critical" in denied_text
    assert "Execution blocked by Rust policy." in denied_text


@pytest.mark.parametrize(
    "status",
    [
        "Succeeded",
        "Failed",
        "Denied",
        "RejectedOrCancelled",
        "TimedOut",
        "OutputTruncated",
    ],
)
def test_format_execution_result_all_statuses(status: str) -> None:
    """format_execution_result renders every status and duration cleanly."""
    is_error = status != "Succeeded"
    result = ExecutionResultView(
        execution_id="exec-100",
        request_id="req-100",
        preview_id="prev-100",
        status=status,  # type: ignore[arg-type]
        started_at_utc="2026-12-15T15:28:00Z",
        finished_at_utc="2026-12-15T15:28:01Z",
        duration_ms=250,
        exit_code=0 if status == "Succeeded" else None,
        payload={"ok": True} if status == "Succeeded" else None,
        output_truncated=(status == "OutputTruncated"),
        error_code="ExecutionNote" if is_error else None,
        error_message=f"Outcome was {status}." if is_error else None,
    )

    rendered = format_execution_result(result)
    assert f"Status: {status}" in rendered
    assert "Duration: 250 ms" in rendered
    if status == "OutputTruncated":
        assert "Output Truncated: yes" in rendered
    if is_error:
        assert f"Outcome was {status}." in rendered
    else:
        assert '"ok": true' in rendered


def test_format_system_summary() -> None:
    """format_system_summary formats OS, memory, CPU, disk, and network sections."""
    summary = {
        "os_uptime": {
            "os_name": "Windows",
            "os_version": "11 Pro",
            "kernel_version": "26100",
            "host_name": "SENTINEL-DEV",
            "uptime_seconds": 3665,
        },
        "memory": {
            "total_bytes": 16 * 1024**3,
            "available_bytes": 6 * 1024**3,
            "used_bytes": 10 * 1024**3,
            "used_percent": 62,
            "swap_total_bytes": 4 * 1024**3,
            "swap_used_bytes": 512 * 1024**2,
        },
        "cpu": {
            "brand": "Intel(R) Core(TM) i7-8850H",
            "physical_core_count": 6,
            "logical_core_count": 12,
            "global_usage_percent": 18.5,
        },
        "disks": [
            {
                "name": "NVMe0",
                "mount_point": "C:\\",
                "file_system": "NTFS",
                "kind": "SSD",
                "total_bytes": 512 * 1024**3,
                "available_bytes": 200 * 1024**3,
                "is_removable": False,
            }
        ],
        "network": [
            {
                "interface_name": "Wi-Fi",
                "received_bytes": 2048,
                "transmitted_bytes": 1024,
                "total_received_bytes": 10 * 1024**2,
                "total_transmitted_bytes": 5 * 1024**2,
            }
        ],
    }

    text = format_system_summary(summary)
    assert "SENTINEL-DEV" in text
    assert "Windows 11 Pro" in text
    assert "1h 1m 5s" in text
    assert "10.00 GiB used / 16.00 GiB total" in text
    assert "62% used" in text
    assert "Intel(R) Core(TM) i7-8850H" in text
    assert "6 physical / 12 logical" in text
    assert "18.5%" in text
    assert "C:\\ (SSD, NTFS)" in text
    assert "Wi-Fi:" in text
    assert format_system_summary({}) == "No system telemetry available."


def test_milestone3_preview_diffs_and_undo_record_round_trip_and_display() -> None:
    """canonical_targets, planned_diffs, and undo_record round-trip and format cleanly."""
    diff_ok = FsMutationDiffView(
        op="MoveItem",
        src_canonical="C:\\Users\\Dell\\Downloads\\report.txt",
        dst_canonical="C:\\Users\\Dell\\Documents\\report.txt",
        bytes=2048,
        conflict_detected=False,
        reversible_via_undo=True,
    )
    diff_conflict = FsMutationDiffView(
        op="MoveToRecycleBin",
        src_canonical="C:\\Users\\Dell\\Downloads\\old.tmp",
        dst_canonical=None,
        bytes=512,
        conflict_detected=True,
        reversible_via_undo=False,
    )
    preview = OperationPreviewView(
        preview_id="prev-m3-001",
        request_id="req-m3-001",
        request_digest="c" * 64,
        policy_allowed=True,
        denial_reason=None,
        operation_label="Move file",
        resolved_arguments={
            "source_path": "C:\\Users\\Dell\\Downloads\\report.txt",
            "dest_path": "C:\\Users\\Dell\\Documents\\report.txt",
        },
        expected_effects=["Moves file within approved user directories."],
        risks=["Target file location will change."],
        risk_level="Medium",
        approval_nonce="nonce-m3-001",
        expires_at_utc="2026-12-15T16:10:00Z",
        canonical_targets=(
            "C:\\Users\\Dell\\Downloads\\report.txt",
            "C:\\Users\\Dell\\Documents\\report.txt",
        ),
        planned_diffs=(diff_ok, diff_conflict),
    )

    assert OperationPreviewView.from_json(preview.to_json()) == preview

    preview_text = format_preview(preview)
    assert "Canonical Targets:" in preview_text
    assert "C:\\Users\\Dell\\Documents\\report.txt" in preview_text
    assert "Planned Filesystem Changes:" in preview_text
    assert "2.00 KiB" in preview_text
    assert "no conflict" in preview_text
    assert "reversible via undo" in preview_text
    assert "CONFLICT DETECTED" in preview_text
    assert "NOT reversible via undo" in preview_text

    undo = UndoRecordView(
        undo_id="undo-1234",
        inverse_action="MoveBack",
        created_at_utc="2026-12-15T16:08:00Z",
        state="Available",
        description="Move report.txt back to Downloads.",
        details={"src": "C:\\Users\\Dell\\Documents\\report.txt"},
    )
    result = ExecutionResultView(
        execution_id="exec-m3-001",
        request_id="req-m3-001",
        preview_id="prev-m3-001",
        status="Succeeded",
        started_at_utc="2026-12-15T16:08:00Z",
        finished_at_utc="2026-12-15T16:08:00Z",
        duration_ms=7,
        exit_code=0,
        payload={"moved": 1},
        output_truncated=False,
        error_code=None,
        error_message=None,
        undo_record=undo,
    )

    assert ExecutionResultView.from_json(result.to_json()) == result

    result_text = format_execution_result(result)
    assert "Undo State: Available (MoveBack)" in result_text
    assert (
        "Undo ID: undo-1234 — run 'sentinelai undo undo-1234' "
        "to revert with fresh approval"
    ) in result_text


def test_milestone3_backward_compatibility_and_validation() -> None:
    """Milestone 2 JSON without new fields still parses, and invalid new fields fail."""
    legacy_preview = _sample_allowed_preview().to_dict()
    del legacy_preview["canonical_targets"]
    del legacy_preview["planned_diffs"]
    parsed_preview = OperationPreviewView.from_dict(legacy_preview)
    assert parsed_preview.canonical_targets == ()
    assert parsed_preview.planned_diffs == ()

    bad_diffs = _sample_allowed_preview().to_dict()
    bad_diffs["planned_diffs"] = ["not-a-dict"]
    with pytest.raises(TypeError, match="planned_diffs"):
        OperationPreviewView.from_dict(bad_diffs)

    bad_undo = {
        "execution_id": "e1",
        "request_id": "r1",
        "preview_id": "p1",
        "status": "Succeeded",
        "started_at_utc": "2026-12-15T15:28:00Z",
        "finished_at_utc": "2026-12-15T15:28:00Z",
        "duration_ms": 1,
        "exit_code": 0,
        "payload": None,
        "output_truncated": False,
        "error_code": None,
        "error_message": None,
        "undo_record": "invalid",
    }
    with pytest.raises(TypeError, match="undo_record"):
        ExecutionResultView.from_dict(bad_undo)
