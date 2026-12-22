import { useCallback, useEffect, useState } from "react";
import {
  buildOperationRequest,
  cancelOperation,
  executeWithDecision,
  fetchNewsBriefing,
  getAppStatus,
  getPolicyInfo,
  getPrivacySettings,
  interpretIntent,
  isTauriAvailable,
  listUndoRecords,
  listVoiceDevices,
  openExternalNewsUrl,
  previewOperation,
  readAuditHistory,
  speakText,
  stopSpeaking,
  updatePrivacySettings,
  voicePttCancel,
  voicePttStart,
  voicePttStop,
} from "./api";
import { ApprovalPanel } from "./components/ApprovalPanel";
import { AssistantView } from "./components/AssistantView";
import { AuditView } from "./components/AuditView";
import { FilesView } from "./components/FilesView";
import { NewsView } from "./components/NewsView";
import { SettingsView } from "./components/SettingsView";
import { SysMonView } from "./components/SysMonView";
import { TopBar } from "./components/TopBar";
import type {
  AppStatusDto,
  AuditEntry,
  ConversationMessage,
  CpuStats,
  DirectoryListing,
  DiskVolume,
  ExecutionResult,
  FileMetadataInfo,
  FindFilesResult,
  MemoryStats,
  MicDeviceInfo,
  NetworkInterfaceStats,
  NewsBriefing,
  NewsCategory,
  OperationPreview,
  OperationRequest,
  OsUptimeInfo,
  PipelineState,
  PolicyInfoDto,
  PrivacySettings,
  ProcessSummary,
  ReadTextFileResult,
  SystemSummary,
  TabId,
  UndoRecord,
  VoicePttPhase,
} from "./types";

const DEFAULT_PRIVACY: PrivacySettings = {
  mic_consent: false,
  external_ai_consent: false,
  ai_provider: "none",
  ai_model: "",
};

function makeId(prefix: string): string {
  return `${prefix}-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
}

export function App() {
  const tauriConnected = isTauriAvailable();

  const [activeTab, setActiveTab] = useState<TabId>("assistant");
  const [pipelineState, setPipelineState] = useState<PipelineState>("Idle");
  const [bannerError, setBannerError] = useState<string | null>(null);

  const [appStatus, setAppStatus] = useState<AppStatusDto | null>(null);
  const [policyInfo, setPolicyInfo] = useState<PolicyInfoDto | null>(null);
  const [privacy, setPrivacy] = useState<PrivacySettings>(DEFAULT_PRIVACY);
  const [savingPrivacy, setSavingPrivacy] = useState(false);

  // Assistant & Voice state
  const [messages, setMessages] = useState<ConversationMessage[]>([]);
  const [micDevices, setMicDevices] = useState<MicDeviceInfo[]>([]);
  const [selectedMicIndex, setSelectedMicIndex] = useState<number | null>(null);
  const [voicePhase, setVoicePhase] = useState<VoicePttPhase>("Idle");
  const [ttsEnabled, setTtsEnabled] = useState(false);
  const [isSpeaking, setIsSpeaking] = useState(false);

  // Approval state
  const [pendingPreview, setPendingPreview] = useState<OperationPreview | null>(
    null,
  );
  const [pendingOperationName, setPendingOperationName] = useState<string>("");
  const [executingOpId, setExecutingOpId] = useState<string | null>(null);

  // SysMon state
  const [memory, setMemory] = useState<MemoryStats | null>(null);
  const [cpu, setCpu] = useState<CpuStats | null>(null);
  const [disks, setDisks] = useState<DiskVolume[] | null>(null);
  const [network, setNetwork] = useState<NetworkInterfaceStats[] | null>(null);
  const [osUptime, setOsUptime] = useState<OsUptimeInfo | null>(null);
  const [processes, setProcesses] = useState<ProcessSummary[] | null>(null);

  // Files & Undo state
  const [listing, setListing] = useState<DirectoryListing | null>(null);
  const [searchResults, setSearchResults] = useState<FindFilesResult | null>(
    null,
  );
  const [metadataPreview, setMetadataPreview] =
    useState<FileMetadataInfo | null>(null);
  const [textPreview, setTextPreview] = useState<ReadTextFileResult | null>(
    null,
  );
  const [undoRecords, setUndoRecords] = useState<UndoRecord[]>([]);

  // News state
  const [briefing, setBriefing] = useState<NewsBriefing | null>(null);
  const [newsLoading, setNewsLoading] = useState(false);

  // Audit state
  const [auditEntries, setAuditEntries] = useState<AuditEntry[]>([]);
  const [auditLoading, setAuditLoading] = useState(false);

  const appendMessage = useCallback(
    (
      role: ConversationMessage["role"],
      text: string,
      extra?: Partial<ConversationMessage>,
    ) => {
      setMessages((prev) => [
        ...prev,
        {
          id: makeId("msg"),
          role,
          text,
          timestamp_utc: new Date().toISOString(),
          ...extra,
        },
      ]);
    },
    [],
  );

  const refreshAudit = useCallback(async () => {
    if (!tauriConnected) return;
    setAuditLoading(true);
    try {
      const entries = await readAuditHistory(100);
      setAuditEntries(entries);
    } catch (err) {
      setBannerError(err instanceof Error ? err.message : String(err));
    } finally {
      setAuditLoading(false);
    }
  }, [tauriConnected]);

  const refreshUndo = useCallback(async () => {
    if (!tauriConnected) return;
    try {
      const records = await listUndoRecords();
      setUndoRecords(records);
    } catch (err) {
      setBannerError(err instanceof Error ? err.message : String(err));
    }
  }, [tauriConnected]);

  useEffect(() => {
    if (!tauriConnected) return;

    void (async () => {
      try {
        const [status, policy, priv] = await Promise.all([
          getAppStatus(),
          getPolicyInfo(),
          getPrivacySettings(),
        ]);
        setAppStatus(status);
        setPolicyInfo(policy);
        setPrivacy(priv);
      } catch (err) {
        setBannerError(err instanceof Error ? err.message : String(err));
      }

      try {
        const devices = await listVoiceDevices();
        setMicDevices(devices);
        const def = devices.find((d) => d.is_default) ?? devices[0];
        if (def) setSelectedMicIndex(def.index);
      } catch {
        // Voice devices optional if sidecar is not running yet
      }

      void refreshUndo();
      void refreshAudit();
    })();
  }, [tauriConnected, refreshAudit, refreshUndo]);

  const applyExecutionPayload = useCallback(
    (operationName: string, result: ExecutionResult) => {
      if (result.status !== "Succeeded" || !result.payload) return;
      const payload = result.payload as Record<string, unknown>;

      switch (operationName) {
        case "get_memory_info":
          setMemory(payload as unknown as MemoryStats);
          break;
        case "get_cpu_info":
          setCpu(payload as unknown as CpuStats);
          break;
        case "get_disk_info":
          setDisks(result.payload as DiskVolume[]);
          break;
        case "get_network_info":
          setNetwork(result.payload as NetworkInterfaceStats[]);
          break;
        case "get_os_uptime":
          setOsUptime(payload as unknown as OsUptimeInfo);
          break;
        case "get_system_summary": {
          const sum = payload as unknown as SystemSummary;
          if (sum.memory) setMemory(sum.memory);
          if (sum.cpu) setCpu(sum.cpu);
          if (sum.disks) setDisks(sum.disks);
          if (sum.network) setNetwork(sum.network);
          if (sum.os_uptime) setOsUptime(sum.os_uptime);
          break;
        }
        case "list_processes": {
          const procs = Array.isArray(result.payload)
            ? (result.payload as ProcessSummary[])
            : ((payload.processes as ProcessSummary[]) ?? []);
          setProcesses(procs);
          break;
        }
        case "list_directory":
          setListing(payload as unknown as DirectoryListing);
          break;
        case "find_files":
          setSearchResults(payload as unknown as FindFilesResult);
          break;
        case "get_file_metadata":
          setMetadataPreview(payload as unknown as FileMetadataInfo);
          break;
        case "read_text_file":
          setTextPreview(payload as unknown as ReadTextFileResult);
          break;
        default:
          break;
      }
    },
    [],
  );

  const handlePreviewRequest = useCallback(
    async (request: OperationRequest) => {
      setBannerError(null);
      setPipelineState("Planning");
      try {
        const preview = await previewOperation(request);
        setPendingPreview(preview);
        setPendingOperationName(request.operation.operation);
        setPipelineState("Waiting for Approval");
      } catch (err) {
        setPipelineState("Failed");
        const msg = err instanceof Error ? err.message : String(err);
        setBannerError(msg);
        appendMessage("system", `Preview failed: ${msg}`);
      }
    },
    [appendMessage],
  );

  const handleApprove = useCallback(
    async (preview: OperationPreview) => {
      if (!preview.approval_nonce) return;
      setBannerError(null);
      setPipelineState("Executing");
      setExecutingOpId(preview.request_id);

      try {
        const result = await executeWithDecision({
          preview_id: preview.preview_id,
          request_digest: preview.request_digest,
          approval_nonce: preview.approval_nonce,
          decision: "Approved",
          reason: null,
        });

        setPendingPreview(null);
        setExecutingOpId(null);

        const ok = result.status === "Succeeded";
        setPipelineState(ok ? "Succeeded" : "Failed");

        if (ok) {
          applyExecutionPayload(pendingOperationName, result);
        }

        appendMessage(
          "assistant",
          `${preview.operation_label}: ${result.status} (${result.duration_ms} ms)`,
          { executionResult: result },
        );

        if (ttsEnabled && ok) {
          setIsSpeaking(true);
          void speakText(`${preview.operation_label} succeeded.`).finally(
            () => setIsSpeaking(false),
          );
        }

        void refreshAudit();
        void refreshUndo();
      } catch (err) {
        setExecutingOpId(null);
        setPipelineState("Failed");
        const msg = err instanceof Error ? err.message : String(err);
        setBannerError(msg);
        appendMessage("system", `Execution error: ${msg}`);
      }
    },
    [
      applyExecutionPayload,
      appendMessage,
      pendingOperationName,
      refreshAudit,
      refreshUndo,
      ttsEnabled,
    ],
  );

  const handleReject = useCallback(
    async (preview: OperationPreview) => {
      setBannerError(null);
      try {
        if (preview.approval_nonce) {
          await executeWithDecision({
            preview_id: preview.preview_id,
            request_digest: preview.request_digest,
            approval_nonce: preview.approval_nonce,
            decision: "Rejected",
            reason: "Rejected by user in desktop UI",
          });
        }
      } catch {
        // Best-effort audit recording
      } finally {
        setPendingPreview(null);
        setPipelineState("Cancelled");
        appendMessage(
          "system",
          `Rejected operation: ${preview.operation_label}`,
        );
        void refreshAudit();
      }
    },
    [appendMessage, refreshAudit],
  );

  const handleCancelExecution = useCallback(
    async (operationId: string) => {
      try {
        await cancelOperation(operationId);
        setPipelineState("Cancelled");
        setExecutingOpId(null);
        appendMessage("system", `Cancellation requested for ${operationId}.`);
        void refreshAudit();
      } catch (err) {
        setBannerError(err instanceof Error ? err.message : String(err));
      }
    },
    [appendMessage, refreshAudit],
  );

  const handleSubmitPrompt = useCallback(
    async (prompt: string) => {
      setBannerError(null);
      appendMessage("user", prompt);
      setPipelineState("Understanding");

      try {
        const res = await interpretIntent(prompt);
        if (res.requests && res.requests.length === 1) {
          await handlePreviewRequest(res.requests[0]);
          return;
        }
        if (res.requests && res.requests.length > 1) {
          setPipelineState("Planning");
          appendMessage(
            "assistant",
            res.notes ||
              `Generated a ${res.requests.length}-step plan (${res.provider_id ?? "sidecar"}). Review and preview each step below.`,
            {
              planSteps: res.requests.map((r, idx) => ({
                step_index: idx,
                description: r.user_intent_summary || r.operation.operation,
                operation: r.operation.operation,
                parameters: r.operation.parameters,
              })),
            },
          );
          return;
        }

        if (res.steps && res.steps.length > 0) {
          setPipelineState("Planning");
          appendMessage(
            "assistant",
            res.message ||
              `Generated a ${res.steps.length}-step plan. Review and preview each step below.`,
            { planSteps: res.steps },
          );
          return;
        }

        if (res.request) {
          await handlePreviewRequest(res.request);
          return;
        }

        if (res.operation) {
          const req = buildOperationRequest(
            res.operation,
            res.parameters ?? {},
            res.user_intent_summary ?? prompt,
          );
          await handlePreviewRequest(req);
          return;
        }

        setPipelineState("Idle");
        appendMessage(
          "assistant",
          res.notes ||
            res.message ||
            "Could not map request to an allowlisted operation.",
        );
      } catch (err) {
        setPipelineState("Failed");
        const msg = err instanceof Error ? err.message : String(err);
        setBannerError(msg);
        appendMessage("system", `Intent interpretation failed: ${msg}`);
      }
    },
    [appendMessage, handlePreviewRequest],
  );

  const handleUpdatePrivacy = useCallback(async (next: PrivacySettings) => {
    setPrivacy(next);
    setSavingPrivacy(true);
    setBannerError(null);
    try {
      const updated = await updatePrivacySettings(next);
      setPrivacy(updated);
    } catch (err) {
      setBannerError(err instanceof Error ? err.message : String(err));
    } finally {
      setSavingPrivacy(false);
    }
  }, []);

  const handleFetchBriefing = useCallback(
    async (categories: NewsCategory[], offlineOnly: boolean) => {
      setBannerError(null);
      setNewsLoading(true);
      try {
        const data = await fetchNewsBriefing(categories, 12, offlineOnly);
        setBriefing(data);
      } catch (err) {
        setBannerError(err instanceof Error ? err.message : String(err));
      } finally {
        setNewsLoading(false);
      }
    },
    [],
  );

  const handleOpenExternalUrl = useCallback(async (url: string) => {
    setBannerError(null);
    try {
      await openExternalNewsUrl(url);
    } catch (err) {
      setBannerError(err instanceof Error ? err.message : String(err));
    }
  }, []);

  const handleStopSpeaking = useCallback(async () => {
    setIsSpeaking(false);
    try {
      await stopSpeaking();
    } catch {
      // Ignore if already stopped
    }
  }, []);

  const handleStartPushToTalk = useCallback(async () => {
    if (!privacy.mic_consent) {
      setBannerError(
        "Microphone consent is disabled; enable Mic Consent in Settings before recording.",
      );
      return;
    }
    setBannerError(null);
    try {
      const res = await voicePttStart(selectedMicIndex);
      if (res.recording_active) {
        setVoicePhase("Listening");
        setPipelineState("Listening");
      } else {
        setVoicePhase("Idle");
        setPipelineState("Idle");
      }
    } catch (err) {
      setVoicePhase("Idle");
      setPipelineState("Failed");
      const msg = err instanceof Error ? err.message : String(err);
      setBannerError(msg);
      appendMessage("system", `Push-to-Talk start failed: ${msg}`);
    }
  }, [appendMessage, privacy.mic_consent, selectedMicIndex]);

  const handleStopPushToTalk = useCallback(async () => {
    setBannerError(null);
    setVoicePhase("Processing");
    setPipelineState("Processing");
    try {
      const res = await voicePttStop();
      setVoicePhase("Idle");

      const transcriptText = res.transcript?.text?.trim();
      if (res.transcript && transcriptText) {
        appendMessage("user", transcriptText, { transcript: res.transcript });
      } else if (res.transcript) {
        appendMessage("system", "No speech detected in voice recording.", {
          transcript: res.transcript,
        });
      } else if (res.notes) {
        appendMessage("system", res.notes);
      }

      if (res.requests && res.requests.length === 1) {
        await handlePreviewRequest(res.requests[0]);
        return;
      }

      if (res.requests && res.requests.length > 1) {
        setPipelineState("Planning");
        appendMessage(
          "assistant",
          res.notes ||
            `Generated a ${res.requests.length}-step plan from voice input. Review and preview each step below.`,
          {
            planSteps: res.requests.map((r, idx) => ({
              step_index: idx,
              description: r.user_intent_summary || r.operation.operation,
              operation: r.operation.operation,
              parameters: r.operation.parameters,
              request: r,
            })),
          },
        );
        return;
      }

      setPipelineState("Idle");
      if (transcriptText) {
        appendMessage(
          "assistant",
          res.notes ||
            "Voice transcript did not map to an allowlisted operation.",
        );
      }
    } catch (err) {
      setVoicePhase("Idle");
      setPipelineState("Failed");
      const msg = err instanceof Error ? err.message : String(err);
      setBannerError(msg);
      appendMessage("system", `Push-to-Talk stop failed: ${msg}`);
    }
  }, [appendMessage, handlePreviewRequest]);

  const handleCancelPushToTalk = useCallback(async () => {
    setBannerError(null);
    try {
      await voicePttCancel();
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      setBannerError(msg);
    } finally {
      setVoicePhase("Idle");
      setPipelineState("Cancelled");
      appendMessage("system", "Voice recording cancelled.");
    }
  }, [appendMessage]);

  const showApprovalPane =
    Boolean(pendingPreview) || pipelineState === "Executing";

  return (
    <div className="app-shell">
      <TopBar
        activeTab={activeTab}
        onSelectTab={setActiveTab}
        pipelineState={pipelineState}
        appStatus={appStatus}
        tauriConnected={tauriConnected}
      />

      {!tauriConnected && (
        <div className="disconnect-banner" role="alert">
          <span>
            Desktop backend disconnected — launch via Tauri. Native Rust
            execution, policy preview, and Python sidecar calls are disabled in
            standalone browser preview.
          </span>
        </div>
      )}

      {bannerError && (
        <div
          className="disconnect-banner"
          role="alert"
          style={{
            background: "var(--danger-dim)",
            borderColor: "rgba(248, 113, 113, 0.4)",
            color: "var(--danger)",
          }}
        >
          <span>{bannerError}</span>
          <button
            type="button"
            className="btn btn-sm"
            onClick={() => setBannerError(null)}
          >
            Dismiss
          </button>
        </div>
      )}

      <div className={`workspace ${showApprovalPane ? "with-approval" : ""}`}>
        <main className="main-pane">
          {activeTab === "assistant" && (
            <AssistantView
              messages={messages}
              privacy={privacy}
              micDevices={micDevices}
              selectedMicIndex={selectedMicIndex}
              onSelectMic={setSelectedMicIndex}
              onToggleMicConsent={(consent) =>
                void handleUpdatePrivacy({ ...privacy, mic_consent: consent })
              }
              voicePhase={voicePhase}
              pipelineState={pipelineState}
              onStartPushToTalk={() => void handleStartPushToTalk()}
              onStopPushToTalk={() => void handleStopPushToTalk()}
              onCancelPushToTalk={() => void handleCancelPushToTalk()}
              onOpenSettings={() => setActiveTab("settings")}
              ttsEnabled={ttsEnabled}
              isSpeaking={isSpeaking}
              onToggleTts={() => setTtsEnabled((v) => !v)}
              onStopSpeaking={() => void handleStopSpeaking()}
              onSubmitPrompt={(p) => void handleSubmitPrompt(p)}
              onPreviewRequest={(req) => void handlePreviewRequest(req)}
              busy={
                voicePhase === "Processing" ||
                pipelineState === "Processing" ||
                pipelineState === "Understanding" ||
                pipelineState === "Executing"
              }
            />
          )}

          {activeTab === "sysmon" && (
            <SysMonView
              memory={memory}
              cpu={cpu}
              disks={disks}
              network={network}
              osUptime={osUptime}
              processes={processes}
              onPreviewRequest={(req) => void handlePreviewRequest(req)}
            />
          )}

          {activeTab === "files" && (
            <FilesView
              policyInfo={policyInfo}
              listing={listing}
              searchResults={searchResults}
              metadataPreview={metadataPreview}
              textPreview={textPreview}
              undoRecords={undoRecords}
              onRefreshUndo={() => void refreshUndo()}
              onPreviewRequest={(req) => void handlePreviewRequest(req)}
            />
          )}

          {activeTab === "news" && (
            <NewsView
              briefing={briefing}
              loading={newsLoading}
              onFetchBriefing={(cats, offline) =>
                void handleFetchBriefing(cats, offline)
              }
              onOpenExternalUrl={(url) => void handleOpenExternalUrl(url)}
            />
          )}

          {activeTab === "audit" && (
            <AuditView
              entries={auditEntries}
              loading={auditLoading}
              onRefresh={() => void refreshAudit()}
            />
          )}

          {activeTab === "settings" && (
            <SettingsView
              privacy={privacy}
              policyInfo={policyInfo}
              saving={savingPrivacy}
              onUpdatePrivacy={(next) => void handleUpdatePrivacy(next)}
            />
          )}
        </main>

        <ApprovalPanel
          preview={pendingPreview}
          pipelineState={pipelineState}
          executingOpId={executingOpId}
          onApprove={(p) => void handleApprove(p)}
          onReject={(p) => void handleReject(p)}
          onCancelExecution={(id) => void handleCancelExecution(id)}
        />
      </div>
    </div>
  );
}

export default App;

