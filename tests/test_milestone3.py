"""Milestone 3 integration tests for filesystem, undo, app launch, and CLI."""

from pathlib import Path

import pytest

import sentinelai
from sentinelai.bridge import SentinelClient
from sentinelai.models import (
    ExecutionResultView,
    OperationPreviewView,
    PermissionDecisionPayload,
)


def _approve(
    client: SentinelClient,
    operation: str,
    parameters: dict[str, object] | None = None,
) -> tuple[OperationPreviewView, ExecutionResultView]:
    req_json = client.build_request_json(
        operation,
        parameters,
        source="UserCli",
        user_intent_summary=f"Milestone 3 test: {operation}",
    )
    preview = client.preview_operation(req_json)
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


def _reject(
    client: SentinelClient,
    operation: str,
    parameters: dict[str, object] | None = None,
) -> tuple[OperationPreviewView, ExecutionResultView]:
    req_json = client.build_request_json(
        operation,
        parameters,
        source="UserCli",
        user_intent_summary=f"Milestone 3 reject test: {operation}",
    )
    preview = client.preview_operation(req_json)
    assert preview.policy_allowed is True
    assert preview.approval_nonce is not None
    decision = PermissionDecisionPayload(
        preview_id=preview.preview_id,
        request_digest=preview.request_digest,
        approval_nonce=preview.approval_nonce,
        decision="Rejected",
        reason="Test rejection",
    )
    return preview, client.execute_with_decision(decision)


def test_read_only_filesystem_ops_with_unicode_paths(tmp_path: Path) -> None:
    """list_directory, find_files, get_file_metadata, and read_text_file handle Unicode."""
    work_dir = tmp_path / "notes_δ"
    work_dir.mkdir()
    sample_file = work_dir / "café_日本語.txt"
    sample_file.write_text("Hello SentinelAI café 世界!\nLine 2", encoding="utf-8")
    (work_dir / "other.log").write_text("ignored", encoding="utf-8")

    client = SentinelClient(
        audit_path=tmp_path / "audit.jsonl",
        allowed_roots=[tmp_path],
    )

    ls_preview, ls_res = _approve(
        client,
        "list_directory",
        {"path": str(work_dir), "max_entries": 50, "include_hidden": False},
    )
    assert ls_res.status == "Succeeded"
    assert ls_res.payload is not None
    assert str(work_dir) in ls_preview.canonical_targets
    names = {entry["name"] for entry in ls_res.payload["entries"]}
    assert {"café_日本語.txt", "other.log"}.issubset(names)

    _, find_res = _approve(
        client,
        "find_files",
        {
            "root_path": str(tmp_path),
            "name_pattern": "café",
            "extension": "txt",
            "max_results": 20,
        },
    )
    assert find_res.status == "Succeeded"
    assert find_res.payload is not None
    assert len(find_res.payload["matches"]) == 1
    assert find_res.payload["matches"][0]["name"] == "café_日本語.txt"

    _, stat_res = _approve(client, "get_file_metadata", {"path": str(sample_file)})
    assert stat_res.status == "Succeeded"
    assert stat_res.payload is not None
    assert stat_res.payload["is_file"] is True
    assert stat_res.payload["size_bytes"] > 0

    _, read_res = _approve(
        client,
        "read_text_file",
        {"path": str(sample_file), "max_bytes": 1024, "offset": 6},
    )
    assert read_res.status == "Succeeded"
    assert read_res.payload is not None
    assert "SentinelAI café 世界!" in read_res.payload["content"]


def test_mutating_ops_conflicts_rejection_and_undo(tmp_path: Path) -> None:
    """create_directory, rename, copy, move, and organize enforce diffs, conflicts, and undo."""
    client = SentinelClient(
        audit_path=tmp_path / "audit.jsonl",
        allowed_roots=[tmp_path],
    )

    # 1. create_directory + rejection + approval + undo
    target_dir = tmp_path / "created_folder"
    _, rej_mkdir = _reject(client, "create_directory", {"path": str(target_dir)})
    assert rej_mkdir.status == "RejectedOrCancelled"
    assert not target_dir.exists()

    mk_prev, mk_res = _approve(client, "create_directory", {"path": str(target_dir)})
    assert mk_res.status == "Succeeded"
    assert target_dir.is_dir()
    assert len(mk_prev.planned_diffs) == 1
    assert mk_prev.planned_diffs[0].reversible_via_undo is True
    assert mk_res.undo_record is not None

    _, undo_mk = _approve(
        client, "undo_operation", {"undo_id": mk_res.undo_record.undo_id}
    )
    assert undo_mk.status == "Succeeded"
    assert not target_dir.exists()
    rec = client.get_undo_record(mk_res.undo_record.undo_id)
    assert rec is not None
    assert rec.state == "Applied"

    # 2. rename_item: FailIfExists conflict + approval + undo
    src_file = tmp_path / "alpha.txt"
    src_file.write_text("alpha content", encoding="utf-8")
    existing_conflict = tmp_path / "taken.txt"
    existing_conflict.write_text("do not overwrite", encoding="utf-8")

    conflict_prev = client.preview_operation(
        client.build_request_json(
            "rename_item",
            {
                "source_path": str(src_file),
                "new_name": "taken.txt",
                "conflict_policy": "FailIfExists",
            },
        )
    )
    assert conflict_prev.policy_allowed is False
    assert conflict_prev.planned_diffs[0].conflict_detected is True

    _, ren_res = _approve(
        client,
        "rename_item",
        {
            "source_path": str(src_file),
            "new_name": "beta.txt",
            "conflict_policy": "FailIfExists",
        },
    )
    assert ren_res.status == "Succeeded"
    renamed_file = tmp_path / "beta.txt"
    assert renamed_file.exists() and not src_file.exists()
    assert ren_res.undo_record is not None

    _, undo_ren = _approve(
        client, "undo_operation", {"undo_id": ren_res.undo_record.undo_id}
    )
    assert undo_ren.status == "Succeeded"
    assert src_file.exists() and not renamed_file.exists()

    # 3. copy_item + FailIfExists + undo (RemoveExactHashCopy)
    copied_file = tmp_path / "alpha_copy.txt"
    copy_prev, copy_res = _approve(
        client,
        "copy_item",
        {
            "source_path": str(src_file),
            "dest_path": str(copied_file),
            "conflict_policy": "FailIfExists",
        },
    )
    assert copy_res.status == "Succeeded"
    assert copy_prev.planned_diffs[0].reversible_via_undo is True
    assert copied_file.read_text(encoding="utf-8") == "alpha content"
    assert copy_res.undo_record is not None

    dup_copy_prev = client.preview_operation(
        client.build_request_json(
            "copy_item",
            {
                "source_path": str(src_file),
                "dest_path": str(copied_file),
                "conflict_policy": "FailIfExists",
            },
        )
    )
    assert dup_copy_prev.policy_allowed is False
    assert dup_copy_prev.planned_diffs[0].conflict_detected is True

    _, undo_copy = _approve(
        client, "undo_operation", {"undo_id": copy_res.undo_record.undo_id}
    )
    assert undo_copy.status == "Succeeded"
    assert not copied_file.exists()
    assert src_file.exists()

    # 4. move_item + undo
    dest_dir = tmp_path / "dest_dir"
    dest_dir.mkdir()
    moved_file = dest_dir / "alpha.txt"
    _, move_res = _approve(
        client,
        "move_item",
        {
            "source_path": str(src_file),
            "dest_path": str(moved_file),
            "conflict_policy": "FailIfExists",
        },
    )
    assert move_res.status == "Succeeded"
    assert moved_file.exists() and not src_file.exists()
    assert move_res.undo_record is not None

    _, undo_move = _approve(
        client, "undo_operation", {"undo_id": move_res.undo_record.undo_id}
    )
    assert undo_move.status == "Succeeded"
    assert src_file.exists() and not moved_file.exists()

    # 5. organize_by_category + undo (BatchMoveBack)
    inbox = tmp_path / "inbox"
    inbox.mkdir()
    doc = inbox / "notes.txt"
    img = inbox / "photo.png"
    doc.write_text("doc", encoding="utf-8")
    img.write_bytes(b"PNGDATA")

    org_prev, org_res = _approve(
        client,
        "organize_by_category",
        {"root_path": str(inbox), "conflict_policy": "FailIfExists"},
    )
    assert org_res.status == "Succeeded"
    assert len(org_prev.planned_diffs) == 2
    assert (inbox / "Documents" / "notes.txt").exists()
    assert (inbox / "Images" / "photo.png").exists()
    assert org_res.undo_record is not None

    _, undo_org = _approve(
        client, "undo_operation", {"undo_id": org_res.undo_record.undo_id}
    )
    assert undo_org.status == "Succeeded"
    assert doc.exists() and img.exists()


def test_security_boundaries_paths_and_app_launch(tmp_path: Path) -> None:
    """Path traversal, outside-root, sensitive names, ADS, UNC, and bad app targets fail closed."""
    sample_file = tmp_path / "readme.txt"
    sample_file.write_text("ok", encoding="utf-8")
    env_file = tmp_path / ".env"
    env_file.write_text("SECRET=1", encoding="utf-8")
    ssh_dir = tmp_path / ".ssh"
    ssh_dir.mkdir()

    client = SentinelClient(
        audit_path=tmp_path / "audit.jsonl",
        allowed_roots=[tmp_path],
    )

    blocked_requests = [
        (
            "list_directory",
            {
                "path": str(tmp_path / ".." / "escape"),
                "max_entries": 10,
                "include_hidden": False,
            },
        ),
        (
            "list_directory",
            {"path": str(tmp_path.parent), "max_entries": 10, "include_hidden": False},
        ),
        ("read_text_file", {"path": str(env_file), "max_bytes": 1024, "offset": 0}),
        (
            "list_directory",
            {"path": str(ssh_dir), "max_entries": 10, "include_hidden": True},
        ),
        (
            "read_text_file",
            {"path": f"{sample_file}:hidden_stream", "max_bytes": 1024, "offset": 0},
        ),
        (
            "list_directory",
            {
                "path": r"\\server\share\folder",
                "max_entries": 10,
                "include_hidden": False,
            },
        ),
        ("launch_application", {"app": "calculator", "target_path": str(sample_file)}),
        ("launch_application", {"app": "explorer", "target_path": str(sample_file)}),
        (
            "launch_application",
            {"app": "explorer", "target_path": str(tmp_path.parent)},
        ),
        (
            "launch_application",
            {"app": "notepad", "target_path": str(tmp_path.parent / "outside.txt")},
        ),
    ]

    for op, params in blocked_requests:
        preview = client.preview_operation(client.build_request_json(op, params))
        assert preview.policy_allowed is False, f"Expected denial for {op} {params}"
        assert preview.approval_nonce is None
        assert preview.denial_reason


def test_cli_milestone3_commands_and_interactive_session_undo(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """CLI ls, mkdir, copy, launch denial, and interactive session undo work safely."""
    client = SentinelClient(
        audit_path=tmp_path / "audit.jsonl",
        allowed_roots=[tmp_path],
    )
    src = tmp_path / "hello.txt"
    src.write_text("hi", encoding="utf-8")
    dst = tmp_path / "hello_copy.txt"
    mk_dir = tmp_path / "cli_dir"

    # ls approved
    assert (
        sentinelai.main(["ls", str(tmp_path)], client=client, input_fn=lambda _p: "y")
        == 0
    )
    ls_out = capsys.readouterr().out
    assert "hello.txt" in ls_out

    # mkdir rejected -> directory must not exist
    assert (
        sentinelai.main(["mkdir", str(mk_dir)], client=client, input_fn=lambda _p: "n")
        == 1
    )
    assert not mk_dir.exists()
    capsys.readouterr()

    # copy approved
    assert (
        sentinelai.main(
            ["copy", str(src), str(dst)],
            client=client,
            input_fn=lambda _p: "yes",
        )
        == 0
    )
    copy_out = capsys.readouterr().out
    assert dst.read_text(encoding="utf-8") == "hi"
    assert "Undo ID:" in copy_out

    # launch calculator with invalid target -> policy denied without prompting
    def _no_prompt(_prompt: str) -> str:
        raise AssertionError("Policy-denied launch must not prompt")

    assert (
        sentinelai.main(
            ["launch", "calculator", "--target", str(src)],
            client=client,
            input_fn=_no_prompt,
        )
        == 1
    )
    launch_captured = capsys.readouterr()
    assert "[POLICY DENIED]" in launch_captured.out
    assert "Denied:" in launch_captured.err

    # session mode: mkdir -> approve -> undo-list -> undo <id> -> approve -> exit
    session_dir = tmp_path / "session_dir"
    # We drive session via a generator so we can pass the dynamically created undo_id
    step_answers: list[str] = [f'mkdir "{session_dir}"', "y"]

    def _feed_session(prompt: str) -> str:
        if step_answers:
            return step_answers.pop(0)
        if prompt == "sentinelai> ":
            records = client.list_undo_records()
            available = [
                r
                for r in records
                if r.state == "Available" and "session_dir" in r.description
            ]
            if available:
                step_answers.append("y")
                return f"undo {available[-1].undo_id}"
            return "exit"
        return "n"

    assert sentinelai.main(["session"], client=client, input_fn=_feed_session) == 0
    session_out = capsys.readouterr().out
    assert not session_dir.exists()
    assert "Undo State:" in session_out
