import type { AuditEntry } from "../types";
import { formatShortTime } from "../utils/format";

interface AuditViewProps {
  entries: AuditEntry[];
  loading: boolean;
  onRefresh: () => void;
}

export function AuditView({ entries, loading, onRefresh }: AuditViewProps) {
  return (
    <div className="stack">
      <div className="section-header">
        <div>
          <h1 className="section-title">Task Execution & Audit History</h1>
          <p className="section-subtitle">
            Append-only hash-chained records from Rust{" "}
            <span className="mono">audit.jsonl</span>.
          </p>
        </div>
        <button
          type="button"
          className="btn btn-primary"
          disabled={loading}
          onClick={onRefresh}
        >
          {loading ? "Refreshing…" : "Refresh Audit Log"}
        </button>
      </div>

      <div className="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Timestamp</th>
              <th>Stage</th>
              <th>Operation</th>
              <th>Canonical Targets</th>
              <th>Decision</th>
              <th>Status</th>
              <th>Duration</th>
              <th>Error Code</th>
            </tr>
          </thead>
          <tbody>
            {entries.length === 0 ? (
              <tr>
                <td colSpan={8} className="muted">
                  No audit records found yet.
                </td>
              </tr>
            ) : (
              entries.map((entry, idx) => (
                <tr key={entry.event_id ?? `${entry.timestamp_utc}-${idx}`}>
                  <td className="mono" title={entry.timestamp_utc}>
                    {formatShortTime(entry.timestamp_utc)}
                  </td>
                  <td>{entry.stage ?? "—"}</td>
                  <td className="mono">{entry.operation ?? "—"}</td>
                  <td className="mono" style={{ maxWidth: 220, wordBreak: "break-all" }}>
                    {entry.canonical_targets && entry.canonical_targets.length > 0
                      ? entry.canonical_targets.join(", ")
                      : entry.detail ?? "—"}
                  </td>
                  <td>{entry.decision ?? "—"}</td>
                  <td>{entry.status ?? "—"}</td>
                  <td className="mono">
                    {entry.duration_ms !== null && entry.duration_ms !== undefined
                      ? `${entry.duration_ms} ms`
                      : "—"}
                  </td>
                  <td className="mono" style={{ color: entry.error_code ? "var(--danger)" : undefined }}>
                    {entry.error_code ?? "—"}
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}

