import { invoke } from "@tauri-apps/api/core";
import type {
  AppStatusDto,
  AuditEntry,
  ExecutionResult,
  InterpretIntentResponse,
  MicDeviceInfo,
  NewsBriefing,
  NewsCategory,
  OperationPreview,
  OperationRequest,
  PermissionDecision,
  PolicyInfoDto,
  PrivacySettings,
  UndoRecord,
  VoicePttCancelResponse,
  VoicePttStartResponse,
  VoicePttStopResponse,
} from "./types";

export class TauriDisconnectedError extends Error {
  constructor() {
    super("Desktop backend disconnected — launch via Tauri");
    this.name = "TauriDisconnectedError";
  }
}

export class MicConsentDisabledError extends Error {
  constructor() {
    super(
      "Microphone consent is disabled; enable Mic Consent in Settings before recording.",
    );
    this.name = "MicConsentDisabledError";
  }
}

export function isTauriAvailable(): boolean {
  if (typeof window === "undefined") {
    return false;
  }
  const win = window as unknown as { __TAURI_INTERNALS__?: unknown };
  return Boolean(win.__TAURI_INTERNALS__);
}

async function tauriInvoke<T>(
  command: string,
  args?: Record<string, unknown>,
): Promise<T> {
  if (!isTauriAvailable()) {
    throw new TauriDisconnectedError();
  }
  return invoke<T>(command, args);
}

export function buildOperationRequest(
  operation: string,
  parameters: Record<string, unknown>,
  userIntentSummary: string,
  source: OperationRequest["source"] = { kind: "desktop_ui" },
): OperationRequest {
  const id =
    typeof crypto !== "undefined" && typeof crypto.randomUUID === "function"
      ? crypto.randomUUID()
      : `req-${Date.now()}-${Math.random().toString(36).slice(2, 10)}`;

  return {
    request_id: id,
    created_at_utc: new Date().toISOString(),
    source,
    user_intent_summary: userIntentSummary,
    operation: {
      operation,
      parameters,
    },
    timeout_ms: 10_000,
    max_output_bytes: 65_536,
  };
}

export async function getAppStatus(): Promise<AppStatusDto> {
  return tauriInvoke<AppStatusDto>("get_app_status");
}

export async function previewOperation(
  request: OperationRequest,
): Promise<OperationPreview> {
  return tauriInvoke<OperationPreview>("preview_operation", {
    requestJson: JSON.stringify(request),
  });
}

export async function executeWithDecision(
  decision: PermissionDecision,
): Promise<ExecutionResult> {
  return tauriInvoke<ExecutionResult>("execute_with_decision", {
    decisionJson: JSON.stringify(decision),
  });
}

export async function cancelOperation(operationId: string): Promise<boolean> {
  return tauriInvoke<boolean>("cancel_operation", { operationId });
}

export async function listUndoRecords(): Promise<UndoRecord[]> {
  return tauriInvoke<UndoRecord[]>("list_undo_records");
}

export async function readAuditHistory(limit = 100): Promise<AuditEntry[]> {
  return tauriInvoke<AuditEntry[]>("read_audit_history", { limit });
}

export async function getPolicyInfo(): Promise<PolicyInfoDto> {
  return tauriInvoke<PolicyInfoDto>("get_policy_info");
}

export async function getPrivacySettings(): Promise<PrivacySettings> {
  return tauriInvoke<PrivacySettings>("get_privacy_settings");
}

export async function updatePrivacySettings(
  settings: PrivacySettings,
): Promise<PrivacySettings> {
  return tauriInvoke<PrivacySettings>("update_privacy_settings", {
    settings,
  });
}

export async function interpretIntent(
  prompt: string,
): Promise<InterpretIntentResponse> {
  return tauriInvoke<InterpretIntentResponse>("interpret_intent", { prompt });
}

export async function fetchNewsBriefing(
  categories: NewsCategory[],
  maxStories = 12,
  offlineOnly = false,
): Promise<NewsBriefing> {
  return tauriInvoke<NewsBriefing>("fetch_news_briefing", {
    categories,
    maxStories,
    offlineOnly,
  });
}

export async function listVoiceDevices(): Promise<MicDeviceInfo[]> {
  const raw = await tauriInvoke<MicDeviceInfo[] | { devices: MicDeviceInfo[] }>(
    "list_voice_devices",
  );
  return Array.isArray(raw) ? raw : (raw.devices ?? []);
}

export async function speakText(text: string): Promise<unknown> {
  return tauriInvoke<unknown>("speak_text", { text });
}

export async function stopSpeaking(): Promise<unknown> {
  return tauriInvoke<unknown>("stop_speaking");
}

export async function openExternalNewsUrl(url: string): Promise<void> {
  if (!url.startsWith("https://")) {
    throw new Error("Blocked non-HTTPS external URL");
  }
  return tauriInvoke<void>("open_external_news_url", { url });
}

export async function getVoicePttStatus(): Promise<{
  recording_active?: boolean;
  state?: string;
}> {
  return tauriInvoke<{ recording_active?: boolean; state?: string }>(
    "get_voice_ptt_status",
  );
}

export async function voicePttStart(
  deviceIndex?: number | null,
  wakeWordEnabled?: boolean | null,
): Promise<VoicePttStartResponse> {
  return tauriInvoke<VoicePttStartResponse>("voice_ptt_start", {
    deviceIndex: deviceIndex ?? null,
    wakeWordEnabled: wakeWordEnabled ?? null,
  });
}

export async function voicePttStop(): Promise<VoicePttStopResponse> {
  return tauriInvoke<VoicePttStopResponse>("voice_ptt_stop");
}

export async function voicePttCancel(): Promise<VoicePttCancelResponse> {
  return tauriInvoke<VoicePttCancelResponse>("voice_ptt_cancel");
}

