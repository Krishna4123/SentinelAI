"""Interactive approval-gated CLI for SentinelAI."""

import argparse
import shlex
import sys
from collections.abc import Callable
from importlib.metadata import PackageNotFoundError, version
from typing import Any

from sentinelai.bridge import SentinelClient, core_version, used_memory_percent
from sentinelai.display import format_execution_result, format_preview
from sentinelai.models import (
    DecisionKind,
    ExecutionResultView,
    PermissionDecisionPayload,
)

__all__ = ["main"]


def _package_version() -> str:
    """Return the installed SentinelAI Python package version."""
    try:
        return version("sentinelai")
    except PackageNotFoundError:
        return "0.1.0"


def _build_parser() -> argparse.ArgumentParser:
    """Build the CLI argument parser for SentinelAI."""
    parser = argparse.ArgumentParser(
        prog="sentinelai",
        description="SentinelAI local-first Windows assistant CLI.",
    )
    parser.add_argument(
        "--allowed-root",
        dest="allowed_roots",
        action="append",
        default=None,
        help="Optional safe root directory for filesystem policy (repeatable).",
    )
    subparsers = parser.add_subparsers(dest="command")

    # Milestone 1
    memory_percent_parser = subparsers.add_parser(
        "memory-percent",
        help="Calculate whole-number used memory percentage via the Rust core.",
    )
    memory_percent_parser.add_argument(
        "--total",
        type=int,
        required=True,
        help="Total memory in bytes (non-negative integer up to u64::MAX).",
    )
    memory_percent_parser.add_argument(
        "--available",
        type=int,
        required=True,
        help="Available memory in bytes (non-negative integer up to u64::MAX).",
    )

    # Milestone 2 telemetry
    subparsers.add_parser(
        "ram",
        help="Inspect Windows physical and swap memory (approval required).",
    )
    subparsers.add_parser(
        "cpu",
        help="Inspect CPU topology and live utilization (approval required).",
    )
    subparsers.add_parser(
        "disk",
        help="Inspect mounted disk volumes and capacity (approval required).",
    )
    subparsers.add_parser(
        "network",
        help="Inspect network interface rx/tx counters (approval required).",
    )
    subparsers.add_parser(
        "uptime",
        help="Inspect Windows OS metadata, host name, and uptime (approval required).",
    )
    subparsers.add_parser(
        "summary",
        help="Inspect aggregated Windows system telemetry (approval required).",
    )

    processes_parser = subparsers.add_parser(
        "processes",
        help="List running processes with optional filter and cap (approval required).",
    )
    processes_parser.add_argument(
        "--filter",
        dest="name_filter",
        default=None,
        help="Optional case-insensitive process name substring filter.",
    )
    processes_parser.add_argument(
        "--limit",
        type=int,
        default=20,
        help="Maximum number of processes to return (Rust policy allows 1..=200).",
    )

    # Milestone 3 filesystem & allowlisted application launch
    ls_parser = subparsers.add_parser(
        "ls",
        help="List directory entries within allowed roots (approval required).",
    )
    ls_parser.add_argument("path", help="Directory path to list.")
    ls_parser.add_argument(
        "--limit",
        type=int,
        default=200,
        help="Maximum entries to return (Rust policy allows 1..=500).",
    )
    ls_parser.add_argument(
        "--hidden",
        action="store_true",
        help="Include hidden entries.",
    )

    find_parser = subparsers.add_parser(
        "find",
        help="Find files inside an allowed directory tree (approval required).",
    )
    find_parser.add_argument("root_path", help="Root directory to search.")
    find_parser.add_argument(
        "--name",
        dest="name_pattern",
        default=None,
        help="Optional case-insensitive filename substring filter.",
    )
    find_parser.add_argument(
        "--ext",
        dest="extension",
        default=None,
        help="Optional file extension filter (with or without leading dot).",
    )
    find_parser.add_argument(
        "--limit",
        type=int,
        default=100,
        help="Maximum matching files to return (Rust policy allows 1..=500).",
    )

    stat_parser = subparsers.add_parser(
        "stat",
        help="Inspect metadata for a file or directory (approval required).",
    )
    stat_parser.add_argument("path", help="Target file or directory path.")

    read_parser = subparsers.add_parser(
        "read",
        help="Read bounded UTF-8 text from an allowed file (approval required).",
    )
    read_parser.add_argument("path", help="Text file path to read.")
    read_parser.add_argument(
        "--max-bytes",
        type=int,
        default=65_536,
        help="Maximum bytes to read (Rust policy allows 1..=262144).",
    )
    read_parser.add_argument(
        "--offset",
        type=int,
        default=0,
        help="Byte offset to start reading from.",
    )

    mkdir_parser = subparsers.add_parser(
        "mkdir",
        help="Create a new directory inside allowed roots (approval required).",
    )
    mkdir_parser.add_argument("path", help="New directory path to create.")

    rename_parser = subparsers.add_parser(
        "rename",
        help="Rename a file or directory without overwriting (approval required).",
    )
    rename_parser.add_argument("source_path", help="Existing file or directory path.")
    rename_parser.add_argument("new_name", help="New single filename (no separators).")

    copy_parser = subparsers.add_parser(
        "copy",
        help="Copy a file without overwriting existing targets (approval required).",
    )
    copy_parser.add_argument("source_path", help="Existing source file path.")
    copy_parser.add_argument("dest_path", help="Non-existent destination file path.")

    move_parser = subparsers.add_parser(
        "move",
        help="Move a file or directory without overwriting (approval required).",
    )
    move_parser.add_argument("source_path", help="Existing source path.")
    move_parser.add_argument("dest_path", help="Non-existent destination path.")

    organize_parser = subparsers.add_parser(
        "organize",
        help="Organize top-level files in a folder by category (approval required).",
    )
    organize_parser.add_argument("root_path", help="Directory whose files to organize.")

    trash_parser = subparsers.add_parser(
        "trash",
        help="Move files or directories to the Windows Recycle Bin (approval required).",
    )
    trash_parser.add_argument("paths", nargs="+", help="One or more paths to recycle.")

    undo_parser = subparsers.add_parser(
        "undo",
        help="Revert a reversible operation from the current session (approval required).",
    )
    undo_parser.add_argument("undo_id", help="Undo record ID from a prior operation.")

    launch_parser = subparsers.add_parser(
        "launch",
        help="Launch an allowlisted Windows application (approval required).",
    )
    launch_parser.add_argument(
        "app",
        choices=["notepad", "calculator", "explorer"],
        help="Allowlisted application identifier.",
    )
    launch_parser.add_argument(
        "--target",
        dest="target_path",
        default=None,
        help="Optional validated file (notepad) or required directory (explorer).",
    )

    subparsers.add_parser(
        "session",
        aliases=["interactive"],
        help="Run an interactive session preserving undo state across commands.",
    )

    return parser


def _print_default_status() -> int:
    """Print package/core versions and a sample verified Rust calculation."""
    sample_total = 8_000
    sample_available = 2_000
    sample_percent = used_memory_percent(sample_total, sample_available)

    print(f"SentinelAI {_package_version()}")
    print(f"Rust core: {core_version()}")
    print(
        f"Sample verified Rust call used_memory_percent({sample_total}, "
        f"{sample_available}) -> {sample_percent}%"
    )
    print(
        "System telemetry commands (approval required): "
        "ram, cpu, disk, network, uptime, summary, processes"
    )
    print(
        "Filesystem & app commands (approval required): "
        "ls, find, stat, read, mkdir, rename, copy, move, organize, trash, undo, launch, session"
    )
    print("Usage: sentinelai <command> [options] (run `sentinelai --help` for details)")
    return 0


def _run_memory_percent(total: int, available: int) -> int:
    """Execute the pure Milestone 1 `memory-percent` calculation."""
    try:
        percent = used_memory_percent(total, available)
    except (ValueError, TypeError, OverflowError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    if percent is None:
        print(
            "Error: invalid memory values (total must be > 0 and available must be <= total).",
            file=sys.stderr,
        )
        return 1

    print(f"Used memory: {percent}%")
    return 0


def _prompt_for_decision(
    input_fn: Callable[[str], str] | None,
) -> tuple[DecisionKind, str | None]:
    """Prompt the user for an explicit one-time approval decision."""
    prompt = "Approve execution? [y/N]: "
    reader = input_fn if input_fn is not None else input
    try:
        response = reader(prompt)
    except (EOFError, KeyboardInterrupt):
        print()
        return "Cancelled", "User cancelled at approval prompt."

    if response.strip().lower() in {"y", "yes"}:
        return "Approved", None
    return "Rejected", "User declined operation at approval prompt."


def _run_gated_operation(
    client: SentinelClient,
    operation: str,
    parameters: dict[str, Any] | None,
    intent_summary: str,
    input_fn: Callable[[str], str] | None,
) -> tuple[int, ExecutionResultView | None]:
    """Run the preview -> explicit approval -> Rust execution pipeline."""
    try:
        request_json = client.build_request_json(
            operation,
            parameters,
            source="UserCli",
            user_intent_summary=intent_summary,
        )
        preview = client.preview_operation(request_json)
    except (ValueError, TypeError, OverflowError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1, None

    print(format_preview(preview))
    if not preview.policy_allowed:
        print(
            f"Denied: {preview.denial_reason or 'Operation denied by Rust policy.'}",
            file=sys.stderr,
        )
        return 1, None

    if not preview.approval_nonce:
        print(
            "Error: Rust preview allowed operation without an approval nonce.",
            file=sys.stderr,
        )
        return 1, None

    decision, reason = _prompt_for_decision(input_fn)
    payload = PermissionDecisionPayload(
        preview_id=preview.preview_id,
        request_digest=preview.request_digest,
        approval_nonce=preview.approval_nonce,
        decision=decision,
        reason=reason,
    )
    result = client.execute_with_decision(payload)
    print(format_execution_result(result))
    return (0 if result.status == "Succeeded" else 1), result


_TELEMETRY_COMMANDS: dict[str, tuple[str, str]] = {
    "ram": ("get_memory_info", "Inspect system memory usage"),
    "cpu": ("get_cpu_info", "Inspect CPU topology and usage"),
    "disk": ("get_disk_info", "Inspect mounted disk volumes"),
    "network": ("get_network_info", "Inspect network interface counters"),
    "uptime": ("get_os_uptime", "Inspect OS info and uptime"),
    "summary": ("get_system_summary", "Inspect aggregated system summary"),
}


def _build_operation_spec(
    args: argparse.Namespace,
) -> tuple[str, dict[str, Any], str] | None:
    """Map parsed CLI args into `(operation, parameters, intent_summary)`."""
    cmd = args.command
    if cmd in _TELEMETRY_COMMANDS:
        operation, summary = _TELEMETRY_COMMANDS[cmd]
        return operation, {}, summary

    if cmd == "processes":
        return (
            "list_processes",
            {"name_filter": args.name_filter, "max_results": args.limit},
            "List running processes",
        )
    if cmd == "ls":
        return (
            "list_directory",
            {
                "path": args.path,
                "max_entries": args.limit,
                "include_hidden": args.hidden,
            },
            f"List directory {args.path}",
        )
    if cmd == "find":
        return (
            "find_files",
            {
                "root_path": args.root_path,
                "name_pattern": args.name_pattern,
                "extension": args.extension,
                "max_results": args.limit,
            },
            f"Find files under {args.root_path}",
        )
    if cmd == "stat":
        return (
            "get_file_metadata",
            {"path": args.path},
            f"Inspect metadata for {args.path}",
        )
    if cmd == "read":
        return (
            "read_text_file",
            {
                "path": args.path,
                "max_bytes": args.max_bytes,
                "offset": args.offset,
            },
            f"Read text file {args.path}",
        )
    if cmd == "mkdir":
        return (
            "create_directory",
            {"path": args.path},
            f"Create directory {args.path}",
        )
    if cmd == "rename":
        return (
            "rename_item",
            {
                "source_path": args.source_path,
                "new_name": args.new_name,
                "conflict_policy": "FailIfExists",
            },
            f"Rename {args.source_path} to {args.new_name}",
        )
    if cmd == "copy":
        return (
            "copy_item",
            {
                "source_path": args.source_path,
                "dest_path": args.dest_path,
                "conflict_policy": "FailIfExists",
            },
            f"Copy {args.source_path} to {args.dest_path}",
        )
    if cmd == "move":
        return (
            "move_item",
            {
                "source_path": args.source_path,
                "dest_path": args.dest_path,
                "conflict_policy": "FailIfExists",
            },
            f"Move {args.source_path} to {args.dest_path}",
        )
    if cmd == "organize":
        return (
            "organize_by_category",
            {
                "root_path": args.root_path,
                "conflict_policy": "FailIfExists",
            },
            f"Organize files by category in {args.root_path}",
        )
    if cmd == "trash":
        return (
            "move_to_recycle_bin",
            {"paths": list(args.paths)},
            f"Move {len(args.paths)} path(s) to Recycle Bin",
        )
    if cmd == "undo":
        return (
            "undo_operation",
            {"undo_id": args.undo_id},
            f"Revert operation {args.undo_id}",
        )
    if cmd == "launch":
        return (
            "launch_application",
            {"app": args.app, "target_path": args.target_path},
            f"Launch allowlisted app {args.app}",
        )
    return None


def _strip_matching_quotes(token: str) -> str:
    """Strip one pair of matching outer quotes from a `posix=False` token."""
    if len(token) >= 2 and token[0] == token[-1] and token[0] in {'"', "'"}:
        return token[1:-1]
    return token


def _run_session(
    parser: argparse.ArgumentParser,
    client: SentinelClient,
    input_fn: Callable[[str], str] | None,
) -> int:
    """Run an interactive multi-command session sharing one `SentinelClient`."""
    reader = input_fn if input_fn is not None else input
    print("SentinelAI interactive session (type `help` for commands, `exit` to quit).")
    while True:
        try:
            raw_line = reader("sentinelai> ")
        except (EOFError, KeyboardInterrupt):
            print()
            return 0

        stripped = raw_line.strip()
        if not stripped:
            continue
        if stripped.lower() in {"exit", "quit"}:
            return 0
        if stripped.lower() == "help":
            parser.print_help()
            continue
        if stripped.lower() == "undo-list":
            records = client.list_undo_records()
            if not records:
                print("No undo records in this session.")
            else:
                for rec in records:
                    print(f"- {rec.undo_id} [{rec.state}]: {rec.description}")
            continue

        try:
            tokens = [
                _strip_matching_quotes(t) for t in shlex.split(stripped, posix=False)
            ]
        except ValueError as exc:
            print(f"Error parsing command: {exc}", file=sys.stderr)
            continue

        try:
            sub_args = parser.parse_args(tokens)
        except SystemExit:
            continue

        if sub_args.command in {"session", "interactive"}:
            print("Already inside an interactive session.", file=sys.stderr)
            continue
        if sub_args.command is None:
            continue
        if sub_args.command == "memory-percent":
            _run_memory_percent(sub_args.total, sub_args.available)
            continue

        spec = _build_operation_spec(sub_args)
        if spec is None:
            parser.print_help(sys.stderr)
            continue
        operation, parameters, summary = spec
        _run_gated_operation(client, operation, parameters, summary, input_fn)


def main(
    argv: list[str] | None = None,
    *,
    client: SentinelClient | None = None,
    input_fn: Callable[[str], str] | None = None,
) -> int:
    """CLI entry point for SentinelAI."""
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.command is None:
        return _print_default_status()

    if args.command == "memory-percent":
        return _run_memory_percent(args.total, args.available)

    active_client = (
        client
        if client is not None
        else SentinelClient(allowed_roots=args.allowed_roots)
    )

    if args.command in {"session", "interactive"}:
        return _run_session(parser, active_client, input_fn)

    spec = _build_operation_spec(args)
    if spec is not None:
        operation, parameters, summary = spec
        exit_code, _ = _run_gated_operation(
            active_client, operation, parameters, summary, input_fn
        )
        return exit_code

    parser.print_help(sys.stderr)
    return 2
