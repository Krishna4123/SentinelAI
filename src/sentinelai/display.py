"""CLI rendering helpers for previews, execution results, and system telemetry."""

import json
from collections.abc import Mapping
from typing import Any

from sentinelai.models import (
    ExecutionResultView,
    FsMutationDiffView,
    OperationPreviewView,
)

__all__ = [
    "format_execution_result",
    "format_preview",
    "format_system_summary",
]


def _format_bytes(num_bytes: int) -> str:
    """Format a non-negative byte count into human-readable binary units."""
    value = float(num_bytes)
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if value < 1024.0 or unit == "TiB":
            if unit == "B":
                return f"{int(value)} B"
            return f"{value:.2f} {unit}"
        value /= 1024.0
    return f"{num_bytes} B"


def _format_uptime(seconds: int) -> str:
    """Format an uptime duration in seconds into days/hours/minutes/seconds."""
    days, rem = divmod(max(0, seconds), 86_400)
    hours, rem = divmod(rem, 3_600)
    minutes, secs = divmod(rem, 60)
    parts: list[str] = []
    if days:
        parts.append(f"{days}d")
    if hours or parts:
        parts.append(f"{hours}h")
    if minutes or parts:
        parts.append(f"{minutes}m")
    parts.append(f"{secs}s")
    return " ".join(parts)


def _format_bullets(title: str, items: list[str]) -> list[str]:
    """Render a labeled bullet list section."""
    if not items:
        return [f"{title}: (none)"]
    lines = [f"{title}:"]
    lines.extend(f"  - {item}" for item in items)
    return lines


def format_preview(preview: OperationPreviewView) -> str:
    """Format an `OperationPreviewView` clearly before user approval."""
    header = (
        f"[APPROVAL REQUIRED] {preview.operation_label}"
        if preview.policy_allowed
        else f"[POLICY DENIED] {preview.operation_label}"
    )
    lines = [
        header,
        f"Preview ID: {preview.preview_id}",
        f"Request ID: {preview.request_id}",
        f"Request Digest: {preview.request_digest}",
        f"Operation: {preview.operation_label}",
        f"Risk Level: {preview.risk_level}",
        f"Expires At (UTC): {preview.expires_at_utc}",
    ]

    if not preview.policy_allowed:
        lines.append(
            f"Denial Reason: {preview.denial_reason or 'Policy denied this request.'}"
        )

    if preview.resolved_arguments:
        lines.append("Resolved Arguments:")
        for key, value in preview.resolved_arguments.items():
            lines.append(f"  - {key}: {value}")
    else:
        lines.append("Resolved Arguments: (none)")

    if preview.canonical_targets:
        lines.extend(
            _format_bullets("Canonical Targets", list(preview.canonical_targets))
        )

    if preview.planned_diffs:
        lines.append("Planned Filesystem Changes:")
        for diff in preview.planned_diffs:
            lines.append(f"  - {_format_diff_line(diff)}")

    lines.extend(_format_bullets("Expected Effects", preview.expected_effects))
    lines.extend(_format_bullets("Risks", preview.risks))

    if preview.policy_allowed:
        nonce_display = preview.approval_nonce or "(missing)"
        lines.append(f"Approval Nonce: {nonce_display}")
        lines.append("Action: Explicit one-time approval is required before execution.")
    else:
        lines.append("Action: Execution blocked by Rust policy.")

    return "\n".join(lines)


def format_execution_result(result: ExecutionResultView) -> str:
    """Format an `ExecutionResultView` clearly after execution."""
    lines = [
        f"[EXECUTION RESULT] Status: {result.status}",
        f"Execution ID: {result.execution_id}",
        f"Request ID: {result.request_id}",
        f"Preview ID: {result.preview_id}",
        f"Duration: {result.duration_ms} ms",
        f"Started (UTC): {result.started_at_utc}",
        f"Finished (UTC): {result.finished_at_utc}",
    ]

    if result.exit_code is not None:
        lines.append(f"Exit Code: {result.exit_code}")

    if result.output_truncated:
        lines.append("Output Truncated: yes")

    if result.error_code is not None or result.error_message is not None:
        code = result.error_code or "UnknownError"
        message = result.error_message or "No details provided."
        lines.append(f"Error [{code}]: {message}")

    if result.payload is not None:
        lines.append("Payload:")
        if any(
            key in result.payload
            for key in ("memory", "cpu", "disks", "network", "os_uptime")
        ):
            summary_block = format_system_summary(result.payload)
            lines.extend(f"  {line}" for line in summary_block.splitlines())
        else:
            formatted_json = json.dumps(result.payload, indent=2, sort_keys=True)
            lines.extend(f"  {line}" for line in formatted_json.splitlines())

    if result.undo_record is not None:
        undo = result.undo_record
        action_str = (
            json.dumps(undo.inverse_action, sort_keys=True)
            if isinstance(undo.inverse_action, dict)
            else undo.inverse_action
        )
        lines.append(f"Undo State: {undo.state} ({action_str})")
        lines.append(f"Undo Description: {undo.description}")
        lines.append(
            f"Undo ID: {undo.undo_id} — run 'sentinelai undo {undo.undo_id}' "
            "to revert with fresh approval"
        )

    return "\n".join(lines)


def _format_diff_line(diff: FsMutationDiffView) -> str:
    """Format a single `FsMutationDiffView` highlighting conflicts & reversibility."""
    if diff.src_canonical and diff.dst_canonical:
        path_desc = f"{diff.src_canonical} -> {diff.dst_canonical}"
    elif diff.dst_canonical:
        path_desc = diff.dst_canonical
    elif diff.src_canonical:
        path_desc = diff.src_canonical
    else:
        path_desc = "(unspecified target)"

    size_note = f" ({_format_bytes(diff.bytes)})" if diff.bytes is not None else ""
    conflict_note = "CONFLICT DETECTED" if diff.conflict_detected else "no conflict"
    undo_note = (
        "reversible via undo" if diff.reversible_via_undo else "NOT reversible via undo"
    )
    return f"[{diff.op}] {path_desc}{size_note} | {conflict_note} | {undo_note}"


def format_system_summary(summary: Mapping[str, Any]) -> str:
    """Format a `SystemSummary`-shaped mapping for CLI output."""
    if not summary:
        return "No system telemetry available."

    sections: list[str] = []

    os_info = summary.get("os_uptime")
    if isinstance(os_info, Mapping):
        os_name = os_info.get("os_name") or "Unknown OS"
        os_version = os_info.get("os_version") or ""
        kernel = os_info.get("kernel_version") or "unknown"
        host = os_info.get("host_name") or "unknown"
        uptime_raw = os_info.get("uptime_seconds", 0)
        uptime = (
            _format_uptime(int(uptime_raw)) if isinstance(uptime_raw, int) else "n/a"
        )
        os_desc = f"{os_name} {os_version}".strip()
        sections.append(
            "\n".join(
                [
                    "System / OS:",
                    f"  Host: {host}",
                    f"  OS: {os_desc} (kernel {kernel})",
                    f"  Uptime: {uptime}",
                ]
            )
        )

    memory = summary.get("memory")
    if isinstance(memory, Mapping):
        total = memory.get("total_bytes", 0)
        available = memory.get("available_bytes", 0)
        used = memory.get("used_bytes", 0)
        used_pct = memory.get("used_percent")
        swap_total = memory.get("swap_total_bytes", 0)
        swap_used = memory.get("swap_used_bytes", 0)
        pct_str = f"{used_pct}%" if used_pct is not None else "n/a"
        ram_line = (
            f"  RAM: {_format_bytes(used)} used / {_format_bytes(total)} total "
            f"({_format_bytes(available)} available, {pct_str} used)"
        )
        swap_line = (
            f"  Swap: {_format_bytes(swap_used)} used / "
            f"{_format_bytes(swap_total)} total"
        )
        sections.append(f"Memory:\n{ram_line}\n{swap_line}")

    cpu = summary.get("cpu")
    if isinstance(cpu, Mapping):
        brand = cpu.get("brand") or "Unknown CPU"
        physical = cpu.get("physical_core_count")
        logical = cpu.get("logical_core_count", 0)
        usage = cpu.get("global_usage_percent", 0.0)
        physical_str = str(physical) if physical is not None else "unknown"
        sections.append(
            "\n".join(
                [
                    "CPU:",
                    f"  Model: {brand}",
                    f"  Cores: {physical_str} physical / {logical} logical",
                    f"  Global Usage: {float(usage):.1f}%",
                ]
            )
        )

    disks = summary.get("disks")
    if isinstance(disks, list):
        disk_lines = ["Disks:"]
        if not disks:
            disk_lines.append("  (none)")
        for disk in disks:
            if not isinstance(disk, Mapping):
                continue
            mount = disk.get("mount_point") or disk.get("name") or "?"
            fs = disk.get("file_system") or "unknown"
            kind = disk.get("kind") or "unknown"
            avail = disk.get("available_bytes", 0)
            total = disk.get("total_bytes", 0)
            removable = " [removable]" if disk.get("is_removable") else ""
            disk_lines.append(
                f"  - {mount} ({kind}, {fs}){removable}: "
                f"{_format_bytes(avail)} free / {_format_bytes(total)} total"
            )
        sections.append("\n".join(disk_lines))

    network = summary.get("network")
    if isinstance(network, list):
        net_lines = ["Network Interfaces:"]
        if not network:
            net_lines.append("  (none)")
        for iface in network:
            if not isinstance(iface, Mapping):
                continue
            name = iface.get("interface_name") or "unknown"
            rx = iface.get("received_bytes", 0)
            tx = iface.get("transmitted_bytes", 0)
            total_rx = iface.get("total_received_bytes", 0)
            total_tx = iface.get("total_transmitted_bytes", 0)
            net_lines.append(
                f"  - {name}: rx {_format_bytes(rx)} (total {_format_bytes(total_rx)}), "
                f"tx {_format_bytes(tx)} (total {_format_bytes(total_tx)})"
            )
        sections.append("\n".join(net_lines))

    return "\n\n".join(sections) if sections else "No system telemetry available."
