import type { AppStatusDto, PipelineState, TabId } from "../types";

interface TopBarProps {
  activeTab: TabId;
  onSelectTab: (tab: TabId) => void;
  pipelineState: PipelineState;
  appStatus: AppStatusDto | null;
  tauriConnected: boolean;
}

const TABS: { id: TabId; label: string }[] = [
  { id: "assistant", label: "Assistant" },
  { id: "sysmon", label: "System Monitor" },
  { id: "files", label: "Files" },
  { id: "news", label: "News Briefing" },
  { id: "audit", label: "Audit History" },
  { id: "settings", label: "Settings" },
];

function pipelineClass(state: PipelineState): string {
  switch (state) {
    case "Succeeded":
      return "ok";
    case "Waiting for Approval":
    case "Processing":
    case "Understanding":
    case "Planning":
      return "warn";
    case "Listening":
    case "Executing":
      return "accent";
    case "Failed":
    case "Cancelled":
      return "danger";
    default:
      return "";
  }
}

export function TopBar({
  activeTab,
  onSelectTab,
  pipelineState,
  appStatus,
  tauriConnected,
}: TopBarProps) {
  const rustOk = tauriConnected && Boolean(appStatus?.rust_core_ready);
  const sidecarOk = tauriConnected && Boolean(appStatus?.sidecar_ready);

  return (
    <header className="topbar">
      <div className="brand">
        <span className="brand-dot" aria-hidden="true" />
        <div>
          <div className="brand-title">SentinelAI</div>
          <div className="brand-sub">Desktop Operations Core</div>
        </div>
      </div>

      <nav className="nav-tabs" aria-label="Primary sections">
        {TABS.map((tab) => (
          <button
            key={tab.id}
            type="button"
            className={`nav-tab ${activeTab === tab.id ? "active" : ""}`}
            onClick={() => onSelectTab(tab.id)}
          >
            {tab.label}
          </button>
        ))}
      </nav>

      <div className="status-cluster">
        <span className={`pill ${rustOk ? "ok" : "danger"}`} title="Tauri Rust core status">
          <span className="dot" />
          Rust: {rustOk ? "Ready" : "Offline"}
        </span>
        <span
          className={`pill ${sidecarOk ? "ok" : "warn"}`}
          title={appStatus?.sidecar_status || "Python sidecar status"}
        >
          <span className="dot" />
          Sidecar: {sidecarOk ? "Ready" : "Standby"}
        </span>
        <span className={`pill ${pipelineClass(pipelineState)}`}>
          <span className="dot" />
          {pipelineState}
        </span>
      </div>
    </header>
  );
}

