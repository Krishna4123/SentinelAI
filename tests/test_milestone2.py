"""Milestone 2 integration tests for the Python -> Rust approval & telemetry pipeline."""

import json
import time
from pathlib import Path

import pytest

import sentinelai
from sentinelai.bridge import SentinelClient
from sentinelai.models import PermissionDecisionPayload


def _approve_preview(
    client: SentinelClient,
    operation: str,
    parameters: dict[str, object] | None = None,
):
    request_json = client.build_request_json(
        operation,
        parameters,
        source="UserCli",
        user_intent_summary=f"Test {operation}",
    )
    preview = client.preview_operation(request_json)
    assert preview.policy_allowed is True
    assert preview.approval_nonce is not None
    decision = PermissionDecisionPayload(
        preview_id=preview.preview_id,
        request_digest=preview.request_digest,
        approval_nonce=preview.approval_nonce,
        decision="Approved",
        reason=None,
    )
    return preview, client.execute_with_decision(decision)


def _read_audit_events(audit_path: Path) -> list[dict[str, object]]:
    assert audit_path.exists()
    lines = audit_path.read_text(encoding="utf-8").splitlines()
    assert lines
    return [json.loads(line) for line in lines]


def test_full_pipeline_real_windows_telemetry_and_audit(tmp_path: Path) -> None:
    """Every telemetry operation succeeds after approval and writes JSONL audit events."""
    audit_path = tmp_path / "audit.jsonl"
    client = SentinelClient(audit_path=audit_path)

    _, ram_res = _approve_preview(client, "get_memory_info")
    assert ram_res.status == "Succeeded"
    assert ram_res.payload is not None
    assert ram_res.payload["memory"]["total_bytes"] > 0

    _, cpu_res = _approve_preview(client, "get_cpu_info")
    assert cpu_res.status == "Succeeded"
    assert cpu_res.payload is not None
    assert cpu_res.payload["cpu"]["logical_core_count"] > 0

    _, disk_res = _approve_preview(client, "get_disk_info")
    assert disk_res.status == "Succeeded"
    assert disk_res.payload is not None
    assert isinstance(disk_res.payload["disks"], list)
    assert len(disk_res.payload["disks"]) > 0

    _, net_res = _approve_preview(client, "get_network_info")
    assert net_res.status == "Succeeded"
    assert net_res.payload is not None
    assert isinstance(net_res.payload["network"], list)

    _, os_res = _approve_preview(client, "get_os_uptime")
    assert os_res.status == "Succeeded"
    assert os_res.payload is not None
    assert os_res.payload["os_uptime"]["uptime_seconds"] > 0

    _, proc_res = _approve_preview(
        client, "list_processes", {"name_filter": None, "max_results": 5}
    )
    assert proc_res.status == "Succeeded"
    assert proc_res.payload is not None
    assert len(proc_res.payload["processes"]) <= 5
    assert proc_res.payload["count"] == len(proc_res.payload["processes"])

    events = _read_audit_events(audit_path)
    stages = {event["stage"] for event in events}
    assert {
        "PreviewRequested",
        "ApprovalGranted",
        "ExecutionStarted",
        "ExecutionFinished",
    }.issubset(stages)


@pytest.mark.parametrize("decision_kind", ["Rejected", "Cancelled"])
def test_explicit_rejection_or_cancellation_blocks_execution(
    tmp_path: Path, decision_kind: str
) -> None:
    """Explicit rejection or cancellation prevents execution and records an audit event."""
    audit_path = tmp_path / "audit.jsonl"
    client = SentinelClient(audit_path=audit_path)

    req_json = client.build_request_json("get_memory_info")
    preview = client.preview_operation(req_json)
    assert preview.policy_allowed is True
    assert preview.approval_nonce is not None

    decision = PermissionDecisionPayload(
        preview_id=preview.preview_id,
        request_digest=preview.request_digest,
        approval_nonce=preview.approval_nonce,
        decision=decision_kind,  # type: ignore[arg-type]
        reason="Test decline",
    )
    result = client.execute_with_decision(decision)

    assert result.status == "RejectedOrCancelled"
    assert result.payload is None

    events = _read_audit_events(audit_path)
    stages = [event["stage"] for event in events]
    assert "ExecutionStarted" not in stages
    expected_stage = (
        "ApprovalRejected" if decision_kind == "Rejected" else "ApprovalCancelled"
    )
    assert expected_stage in stages


def test_tampered_digest_wrong_nonce_and_replay_fail_closed(tmp_path: Path) -> None:
    """Tampered digest, wrong nonce, and replayed approvals return ApprovalInvalidated."""
    audit_path = tmp_path / "audit.jsonl"
    client = SentinelClient(audit_path=audit_path)

    # 1. Tampered digest
    p1 = client.preview_operation(client.build_request_json("get_memory_info"))
    assert p1.approval_nonce is not None
    tampered = PermissionDecisionPayload(
        preview_id=p1.preview_id,
        request_digest="0" * 64,
        approval_nonce=p1.approval_nonce,
        decision="Approved",
    )
    r1 = client.execute_with_decision(tampered)
    assert r1.status == "Denied"
    assert r1.error_code == "ApprovalInvalidated"
    assert r1.payload is None

    # 2. Wrong nonce
    p2 = client.preview_operation(client.build_request_json("get_memory_info"))
    wrong_nonce = PermissionDecisionPayload(
        preview_id=p2.preview_id,
        request_digest=p2.request_digest,
        approval_nonce="wrong-nonce",
        decision="Approved",
    )
    r2 = client.execute_with_decision(wrong_nonce)
    assert r2.status == "Denied"
    assert r2.error_code == "ApprovalInvalidated"
    assert r2.payload is None

    # 3. Replay of an already-consumed approval
    _, first_exec = _approve_preview(client, "get_memory_info")
    assert first_exec.status == "Succeeded"
    # Build a fresh decision referencing the first preview cannot succeed twice:
    p3 = client.preview_operation(client.build_request_json("get_os_uptime"))
    assert p3.approval_nonce is not None
    valid_decision = PermissionDecisionPayload(
        preview_id=p3.preview_id,
        request_digest=p3.request_digest,
        approval_nonce=p3.approval_nonce,
        decision="Approved",
    )
    assert client.execute_with_decision(valid_decision).status == "Succeeded"
    replay = client.execute_with_decision(valid_decision)
    assert replay.status == "Denied"
    assert replay.error_code == "ApprovalInvalidated"
    assert replay.payload is None


def test_expired_ttl_blocks_execution(tmp_path: Path) -> None:
    """Expired approval TTL fails closed with ApprovalInvalidated."""
    audit_path = tmp_path / "audit.jsonl"
    client = SentinelClient(audit_path=audit_path, approval_ttl_secs=1)

    preview = client.preview_operation(client.build_request_json("get_memory_info"))
    assert preview.approval_nonce is not None
    time.sleep(1.15)

    decision = PermissionDecisionPayload(
        preview_id=preview.preview_id,
        request_digest=preview.request_digest,
        approval_nonce=preview.approval_nonce,
        decision="Approved",
    )
    result = client.execute_with_decision(decision)
    assert result.status == "Denied"
    assert result.error_code == "ApprovalInvalidated"
    assert result.payload is None


def test_disallowed_operations_and_invalid_process_params_blocked(
    tmp_path: Path,
) -> None:
    """Unknown operations and out-of-policy list_processes parameters are rejected."""
    audit_path = tmp_path / "audit.jsonl"
    client = SentinelClient(audit_path=audit_path)

    unknown_req = client.build_request_json("run_shell", {"command": "whoami"})
    with pytest.raises(ValueError):
        client.preview_operation(unknown_req)

    for bad_params in (
        {"name_filter": None, "max_results": 0},
        {"name_filter": None, "max_results": 999},
        {"name_filter": "python\x00evil", "max_results": 10},
    ):
        req_json = client.build_request_json("list_processes", bad_params)
        preview = client.preview_operation(req_json)
        assert preview.policy_allowed is False
        assert preview.approval_nonce is None
        assert preview.denial_reason


def test_cli_ram_approval_and_rejection(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Interactive CLI approves on 'y' and blocks execution on 'n', Enter, or EOF."""
    audit_path = tmp_path / "audit.jsonl"
    client = SentinelClient(audit_path=audit_path)

    # Approved via monkeypatched builtins.input
    monkeypatch.setattr("builtins.input", lambda _prompt: "y")
    code_ok = sentinelai.main(["ram"], client=client)
    out_ok = capsys.readouterr()
    assert code_ok == 0
    assert "[APPROVAL REQUIRED]" in out_ok.out
    assert "Status: Succeeded" in out_ok.out
    assert "RAM:" in out_ok.out

    # Rejected via 'n'
    code_no = sentinelai.main(["ram"], client=client, input_fn=lambda _p: "n")
    out_no = capsys.readouterr()
    assert code_no == 1
    assert "Status: RejectedOrCancelled" in out_no.out

    # Rejected via empty Enter
    code_empty = sentinelai.main(["ram"], client=client, input_fn=lambda _p: "")
    out_empty = capsys.readouterr()
    assert code_empty == 1
    assert "Status: RejectedOrCancelled" in out_empty.out

    # Cancelled via EOF
    def _raise_eof(_prompt: str) -> str:
        raise EOFError

    code_eof = sentinelai.main(["ram"], client=client, input_fn=_raise_eof)
    out_eof = capsys.readouterr()
    assert code_eof == 1
    assert "Status: RejectedOrCancelled" in out_eof.out


def test_cli_policy_denied_never_prompts_and_package_exports(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Policy-denied operations exit non-zero without prompting for approval."""
    assert sentinelai.__version__ == "0.1.0"
    assert sentinelai.core_version() == "0.1.0"
    assert sentinelai.SentinelClient is SentinelClient

    client = SentinelClient(audit_path=tmp_path / "audit.jsonl")

    def _should_not_prompt(_prompt: str) -> str:
        raise AssertionError("Denied operation must not prompt user for approval")

    code = sentinelai.main(
        ["processes", "--limit", "999"],
        client=client,
        input_fn=_should_not_prompt,
    )
    captured = capsys.readouterr()
    assert code == 1
    assert "[POLICY DENIED]" in captured.out
    assert "Denied:" in captured.err
