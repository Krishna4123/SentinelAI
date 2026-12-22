import type { OperationPreview, PipelineState } from "../types";
import { formatBytes, formatShortTime, truncateDigest } from "../utils/format";

interface ApprovalPanelProps {
  preview: OperationPreview | null;
  pipelineState: PipelineState;
  executingOpId: string | null;
  onApprove: (preview: OperationPreview) => void;
  onReject: (preview: OperationPreview) => void;
  onCancelExecution: (operationId: string) => void;
}

function riskBadgeClass(risk: OperationPreview["risk_level"]): string {
  return `badge ${risk.toLowerCase()}`;
}

export function ApprovalPanel({
  preview,
  pipelineState,
  executingOpId,
  onApprove,
  onReject,
  onCancelExecution,
}: ApprovalPanelProps) {
  const isExecuting = pipelineState === "Executing";

  if (!preview && !isExecuting) {
    return null;
  }

  return (
    <aside className="approval-pane" aria-label="Operation Preview and Approval">
      <div className="section-header">
        <div>
          <h2 className="section-title">Operation Approval</h2>
          <p className="section-subtitle">
            Rust-validated preview — explicit one-time decision required
          </p>
        </div>
        {preview && (
          <span className={riskBadgeClass(preview.risk_level)}>
            {preview.risk_level} Risk
          </span>
        )}
      </div>

      {isExecuting && (
        <div className="card stack" style={{ marginBottom: 12, borderColor: "var(--border-accent)" }}>
          <div className="row" style={{ justifyContent: "space-between" }}>
            <span className="pill accent">
              <span className="dot" />
              Executing in Rust Core…
            </span>
            {executingOpId && (
              <button
                type="button"
                className="btn btn-danger btn-sm"
                onClick={() => onCancelExecution(executingOpId)}
              >
                Cancel Execution
              </button>
            )}
          </div>
        </div>
      )}

      {preview && (
        <div className="stack">
          <div className="card stack">
            <div className="row" style={{ justifyContent: "space-between" }}>
              <strong>{preview.operation_label}</strong>
              <span
                className={`pill ${preview.policy_allowed ? "ok" : "danger"}`}
              >
                {preview.policy_allowed ? "Policy Allowed" : "Policy Denied"}
              </span>
            </div>

            {preview.denial_reason && (
              <div className="pill danger" style={{ borderRadius: 6 }}>
                {preview.denial_reason}
              </div>
            )}

            <div className="row" style={{ justifyContent: "space-between", fontSize: 12 }}>
              <span className="muted">
                Digest:{" "}
                <span className="mono" title={preview.request_digest}>
                  {truncateDigest(preview.request_digest, 16)}
                </span>
              </span>
              <span className="muted" title={preview.expires_at_utc}>
                Expires: {formatShortTime(preview.expires_at_utc)}
              </span>
            </div>
          </div>

          <div className="card">
            <h3 className="card-title">Resolved Arguments</h3>
            {Object.keys(preview.resolved_arguments).length === 0 ? (
              <div className="muted">None</div>
            ) : (
              <div className="stack" style={{ gap: 6 }}>
                {Object.entries(preview.resolved_arguments).map(([k, v]) => (
                  <div key={k} className="row" style={{ justifyContent: "space-between" }}>
                    <span className="muted">{k}</span>
                    <span className="mono">{v}</span>
                  </div>
                ))}
              </div>
            )}
          </div>

          <div className="card">
            <h3 className="card-title">Canonical Targets</h3>
            {preview.canonical_targets.length === 0 ? (
              <div className="muted">No filesystem targets</div>
            ) : (
              <div className="stack" style={{ gap: 4 }}>
                {preview.canonical_targets.map((target) => (
                  <div key={target} className="mono" style={{ wordBreak: "break-all" }}>
                    {target}
                  </div>
                ))}
              </div>
            )}
          </div>

          {preview.planned_diffs.length > 0 && (
            <div className="card stack">
              <h3 className="card-title" style={{ marginBottom: 2 }}>
                Planned Diffs ({preview.planned_diffs.length})
              </h3>
              {preview.planned_diffs.map((diff, idx) => (
                <div key={`${diff.op}-${idx}`} className="diff-item stack" style={{ gap: 4 }}>
                  <div className="row" style={{ justifyContent: "space-between" }}>
                    <strong>{diff.op}</strong>
                    <div className="row">
                      {diff.conflict_detected && (
                        <span className="badge high">Conflict</span>
                      )}
                      <span
                        className={`badge ${diff.reversible_via_undo ? "low" : "medium"}`}
                      >
                        {diff.reversible_via_undo ? "Reversible" : "Non-reversible"}
                      </span>
                    </div>
                  </div>
                  <div className="mono" style={{ wordBreak: "break-all" }}>
                    src: {diff.src_canonical}
                  </div>
                  {diff.dst_canonical && (
                    <div className="mono" style={{ wordBreak: "break-all" }}>
                      dst: {diff.dst_canonical}
                    </div>
                  )}
                  {diff.bytes !== null && (
                    <div className="muted">Size: {formatBytes(diff.bytes)}</div>
                  )}
                </div>
              ))}
            </div>
          )}

          <div className="card">
            <h3 className="card-title">Expected Effects</h3>
            {preview.expected_effects.length === 0 ? (
              <div className="muted">—</div>
            ) : (
              <ul style={{ margin: 0, paddingLeft: 18 }}>
                {preview.expected_effects.map((eff, i) => (
                  <li key={i}>{eff}</li>
                ))}
              </ul>
            )}
          </div>

          <div className="card">
            <h3 className="card-title">Risks</h3>
            {preview.risks.length === 0 ? (
              <div className="muted">Minimal — read-only or bounded scope</div>
            ) : (
              <ul style={{ margin: 0, paddingLeft: 18, color: "var(--warn)" }}>
                {preview.risks.map((r, i) => (
                  <li key={i}>{r}</li>
                ))}
              </ul>
            )}
          </div>

          <div className="row" style={{ justifyContent: "stretch" }}>
            <button
              type="button"
              className="btn btn-approve"
              style={{ flex: 1 }}
              disabled={
                !preview.policy_allowed || !preview.approval_nonce || isExecuting
              }
              onClick={() => onApprove(preview)}
            >
              Approve
            </button>
            <button
              type="button"
              className="btn btn-danger"
              style={{ flex: 1 }}
              disabled={isExecuting}
              onClick={() => onReject(preview)}
            >
              Reject / Cancel
            </button>
          </div>
        </div>
      )}
    </aside>
  );
}

