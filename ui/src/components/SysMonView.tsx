import { useState } from "react";
import { buildOperationRequest } from "../api";
import type {
  CpuStats,
  DiskVolume,
  MemoryStats,
  NetworkInterfaceStats,
  OperationRequest,
  OsUptimeInfo,
  ProcessSummary,
} from "../types";
import { formatBytes, formatUptime } from "../utils/format";

interface SysMonViewProps {
  memory: MemoryStats | null;
  cpu: CpuStats | null;
  disks: DiskVolume[] | null;
  network: NetworkInterfaceStats[] | null;
  osUptime: OsUptimeInfo | null;
  processes: ProcessSummary[] | null;
  onPreviewRequest: (request: OperationRequest) => void;
}

export function SysMonView({
  memory,
  cpu,
  disks,
  network,
  osUptime,
  processes,
  onPreviewRequest,
}: SysMonViewProps) {
  const [procFilter, setProcFilter] = useState("");
  const [procLimit, setProcLimit] = useState(25);

  const requestTelemetry = (operation: string, label: string) => {
    onPreviewRequest(buildOperationRequest(operation, {}, label));
  };

  const requestProcesses = () => {
    onPreviewRequest(
      buildOperationRequest(
        "list_processes",
        {
          name_filter: procFilter.trim() || null,
          max_results: procLimit,
        },
        `List top ${procLimit} processes${procFilter.trim() ? ` matching "${procFilter.trim()}"` : ""}`,
      ),
    );
  };

  const ramPct = memory?.used_percent ?? 0;

  return (
    <div className="stack">
      <div className="section-header">
        <div>
          <h1 className="section-title">System Monitoring</h1>
          <p className="section-subtitle">
            Native Windows telemetry via Rust — every refresh routes through
            preview + approval.
          </p>
        </div>
        <button
          type="button"
          className="btn btn-primary"
          onClick={() =>
            requestTelemetry("get_system_summary", "Refresh full system summary")
          }
        >
          Preview Full Summary
        </button>
      </div>

      <div className="grid-2">
        <div className="card stack">
          <div className="row" style={{ justifyContent: "space-between" }}>
            <h3 className="card-title" style={{ margin: 0 }}>
              Memory (RAM)
            </h3>
            <button
              type="button"
              className="btn btn-sm"
              onClick={() =>
                requestTelemetry("get_memory_info", "Query RAM usage")
              }
            >
              Preview Refresh
            </button>
          </div>
          {memory ? (
            <>
              <div className="row" style={{ justifyContent: "space-between" }}>
                <strong>{ramPct}% used</strong>
                <span className="muted">
                  {formatBytes(memory.used_bytes)} /{" "}
                  {formatBytes(memory.total_bytes)}
                </span>
              </div>
              <div className="bar-track">
                <div
                  className={`bar-fill ${ramPct > 85 ? "danger" : ramPct > 70 ? "warn" : ""}`}
                  style={{ width: `${Math.min(100, ramPct)}%` }}
                />
              </div>
              <div className="row" style={{ justifyContent: "space-between", fontSize: 12 }}>
                <span className="muted">
                  Available: {formatBytes(memory.available_bytes)}
                </span>
                <span className="muted">
                  Swap: {formatBytes(memory.swap_used_bytes)} /{" "}
                  {formatBytes(memory.swap_total_bytes)}
                </span>
              </div>
            </>
          ) : (
            <div className="muted">No memory snapshot yet.</div>
          )}
        </div>

        <div className="card stack">
          <div className="row" style={{ justifyContent: "space-between" }}>
            <h3 className="card-title" style={{ margin: 0 }}>
              CPU
            </h3>
            <button
              type="button"
              className="btn btn-sm"
              onClick={() => requestTelemetry("get_cpu_info", "Query CPU stats")}
            >
              Preview Refresh
            </button>
          </div>
          {cpu ? (
            <>
              <div className="row" style={{ justifyContent: "space-between" }}>
                <strong>{cpu.global_usage_percent.toFixed(1)}%</strong>
                <span className="muted">
                  {cpu.physical_core_count ?? "?"}P / {cpu.logical_core_count}L
                  cores
                </span>
              </div>
              <div className="bar-track">
                <div
                  className="bar-fill"
                  style={{
                    width: `${Math.min(100, cpu.global_usage_percent)}%`,
                  }}
                />
              </div>
              <div className="muted" style={{ fontSize: 12 }}>
                {cpu.brand}
              </div>
              <div
                style={{
                  display: "grid",
                  gridTemplateColumns: "repeat(auto-fill, minmax(70px, 1fr))",
                  gap: 6,
                }}
              >
                {cpu.per_core_usage_percent.map((pct, i) => (
                  <div key={i} className="diff-item" style={{ padding: "4px 6px" }}>
                    <div style={{ fontSize: 11 }} className="muted">
                      C{i}: {pct.toFixed(0)}%
                    </div>
                    <div className="bar-track" style={{ height: 4, marginTop: 3 }}>
                      <div
                        className="bar-fill"
                        style={{ width: `${Math.min(100, pct)}%` }}
                      />
                    </div>
                  </div>
                ))}
              </div>
            </>
          ) : (
            <div className="muted">No CPU snapshot yet.</div>
          )}
        </div>

        <div className="card stack">
          <div className="row" style={{ justifyContent: "space-between" }}>
            <h3 className="card-title" style={{ margin: 0 }}>
              Disk Volumes
            </h3>
            <button
              type="button"
              className="btn btn-sm"
              onClick={() =>
                requestTelemetry("get_disk_info", "Query disk volumes")
              }
            >
              Preview Refresh
            </button>
          </div>
          {disks && disks.length > 0 ? (
            <div className="stack" style={{ gap: 8 }}>
              {disks.map((d) => {
                const used = Math.max(0, d.total_bytes - d.available_bytes);
                const pct =
                  d.total_bytes > 0 ? Math.round((used / d.total_bytes) * 100) : 0;
                return (
                  <div key={d.mount_point} className="stack" style={{ gap: 4 }}>
                    <div className="row" style={{ justifyContent: "space-between" }}>
                      <span className="mono">
                        {d.mount_point} ({d.file_system || d.kind})
                      </span>
                      <span className="muted">
                        {formatBytes(d.available_bytes)} free /{" "}
                        {formatBytes(d.total_bytes)}
                      </span>
                    </div>
                    <div className="bar-track">
                      <div
                        className={`bar-fill ${pct > 90 ? "danger" : pct > 75 ? "warn" : ""}`}
                        style={{ width: `${pct}%` }}
                      />
                    </div>
                  </div>
                );
              })}
            </div>
          ) : (
            <div className="muted">No disk snapshot yet.</div>
          )}
        </div>

        <div className="card stack">
          <div className="row" style={{ justifyContent: "space-between" }}>
            <h3 className="card-title" style={{ margin: 0 }}>
              OS, Uptime & Network
            </h3>
            <div className="row">
              <button
                type="button"
                className="btn btn-sm"
                onClick={() =>
                  requestTelemetry("get_os_uptime", "Query OS and uptime")
                }
              >
                OS/Uptime
              </button>
              <button
                type="button"
                className="btn btn-sm"
                onClick={() =>
                  requestTelemetry("get_network_info", "Query network interfaces")
                }
              >
                Network
              </button>
            </div>
          </div>
          {osUptime ? (
            <div className="stack" style={{ gap: 4, fontSize: 12.5 }}>
              <div>
                <strong>{osUptime.host_name ?? "Windows Host"}</strong> —{" "}
                {osUptime.os_name} {osUptime.os_version}
              </div>
              <div className="muted">
                Uptime: {formatUptime(osUptime.uptime_seconds)} | Kernel:{" "}
                {osUptime.kernel_version ?? "—"}
              </div>
            </div>
          ) : (
            <div className="muted">No OS/uptime snapshot yet.</div>
          )}

          {network && network.length > 0 && (
            <div className="stack" style={{ gap: 4, marginTop: 4 }}>
              {network.slice(0, 5).map((nic) => (
                <div
                  key={nic.interface_name}
                  className="row"
                  style={{ justifyContent: "space-between", fontSize: 12 }}
                >
                  <span className="mono">{nic.interface_name}</span>
                  <span className="muted">
                    RX {formatBytes(nic.total_received_bytes)} / TX{" "}
                    {formatBytes(nic.total_transmitted_bytes)}
                  </span>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>

      <div className="card stack">
        <div className="row" style={{ justifyContent: "space-between" }}>
          <h3 className="card-title" style={{ margin: 0 }}>
            Processes
          </h3>
          <div className="row">
            <input
              type="text"
              className="input"
              placeholder="Filter name (e.g. python)"
              value={procFilter}
              onChange={(e) => setProcFilter(e.target.value)}
            />
            <input
              type="number"
              className="input"
              style={{ width: 80 }}
              min={1}
              max={100}
              value={procLimit}
              onChange={(e) => setProcLimit(Number(e.target.value) || 25)}
            />
            <button
              type="button"
              className="btn btn-primary btn-sm"
              onClick={requestProcesses}
            >
              Preview Processes
            </button>
          </div>
        </div>

        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>PID</th>
                <th>Name</th>
                <th>Memory</th>
                <th>CPU %</th>
              </tr>
            </thead>
            <tbody>
              {!processes || processes.length === 0 ? (
                <tr>
                  <td colSpan={4} className="muted">
                    No process snapshot loaded yet.
                  </td>
                </tr>
              ) : (
                processes.map((p) => (
                  <tr key={p.pid}>
                    <td className="mono">{p.pid}</td>
                    <td>{p.name}</td>
                    <td className="mono">{formatBytes(p.memory_bytes)}</td>
                    <td className="mono">{p.cpu_usage_percent.toFixed(1)}%</td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}

