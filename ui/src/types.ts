export type PipelineState =
  | "Idle"
  | "Listening"
  | "Processing"
  | "Understanding"
  | "Planning"
  | "Waiting for Approval"
  | "Executing"
  | "Succeeded"
  | "Failed"
  | "Cancelled";

export type VoicePttPhase = "Idle" | "Listening" | "Processing";

export type TabId =
  | "assistant"
  | "sysmon"
  | "files"
  | "news"
  | "audit"
  | "settings";

export type RiskLevel = "Low" | "Medium" | "High" | "Critical";

export type DecisionKind = "Approved" | "Rejected" | "Cancelled" | "Expired";

export type ExecutionStatus =
  | "Succeeded"
  | "Failed"
  | "Denied"
  | "RejectedOrCancelled"
  | "TimedOut"
  | "OutputTruncated";

export type AiProviderKind = "none" | "ollama" | "openai_local";

export interface FsMutationDiff {
  op: string;
  src_canonical: string;
  dst_canonical: string | null;
  bytes: number | null;
  conflict_detected: boolean;
  reversible_via_undo: boolean;
}

export interface OperationPreview {
  preview_id: string;
  request_id: string;
  request_digest: string;
  policy_allowed: boolean;
  denial_reason: string | null;
  operation_label: string;
  resolved_arguments: Record<string, string>;
  expected_effects: string[];
  risks: string[];
  risk_level: RiskLevel;
  approval_nonce: string | null;
  expires_at_utc: string;
  canonical_targets: string[];
  planned_diffs: FsMutationDiff[];
}

export interface PermissionDecision {
  preview_id: string;
  request_digest: string;
  approval_nonce: string;
  decision: DecisionKind;
  reason?: string | null;
}

export type UndoState = "Available" | "Applied" | "Irreversible";

export interface UndoRecord {
  undo_id: string;
  inverse_action: Record<string, unknown>;
  created_at_utc: string;
  state: UndoState;
  description: string;
  details: Record<string, string>;
}

export interface ExecutionResult {
  execution_id: string;
  request_id: string;
  preview_id: string;
  status: ExecutionStatus;
  started_at_utc: string;
  finished_at_utc: string;
  duration_ms: number;
  exit_code: number | null;
  payload: unknown;
  output_truncated: boolean;
  error_code: string | null;
  error_message: string | null;
  undo_record: UndoRecord | null;
}

export interface AuditEntry {
  event_id?: string;
  timestamp_utc?: string;
  stage?: string;
  request_id?: string;
  preview_id?: string | null;
  execution_id?: string | null;
  request_digest?: string | null;
  operation?: string;
  status?: string;
  decision?: string;
  duration_ms?: number | null;
  error_code?: string | null;
  canonical_targets?: string[];
  detail?: string | null;
  prev_event_hash?: string;
}

export interface AppStatusDto {
  rust_core_ready: boolean;
  sidecar_ready: boolean;
  sidecar_status?: string;
  app_version?: string;
  audit_log_path?: string;
}

export interface PolicyInfoDto {
  allowed_roots: string[];
  policy_version?: string;
}

export interface PrivacySettings {
  mic_consent: boolean;
  external_ai_consent: boolean;
  ai_provider: AiProviderKind;
  ai_model: string;
  ai_base_url?: string | null;
}

export interface RequestSourceDesktop {
  kind: "desktop_ui";
}

export interface RequestSourceModel {
  kind: "model_proposal";
  model_id: string;
  prompt_hash: string;
}

export interface OperationRequest {
  request_id: string;
  created_at_utc: string;
  source: RequestSourceDesktop | RequestSourceModel;
  user_intent_summary: string;
  operation: {
    operation: string;
    parameters: Record<string, unknown>;
  };
  timeout_ms?: number;
  max_output_bytes?: number;
}

export interface PlanStepView {
  step_index: number;
  description: string;
  operation: string;
  parameters: Record<string, unknown>;
  request?: OperationRequest;
}

export interface InterpretIntentResponse {
  requests?: OperationRequest[];
  provider_id?: string;
  notes?: string;
  request?: OperationRequest;
  operation?: string;
  parameters?: Record<string, unknown>;
  user_intent_summary?: string;
  matched_by?: "deterministic" | "llm";
  steps?: PlanStepView[];
  message?: string;
}

// System Monitor payloads (from core/src/sysmon.rs)
export interface MemoryStats {
  total_bytes: number;
  available_bytes: number;
  used_bytes: number;
  used_percent: number | null;
  swap_total_bytes: number;
  swap_used_bytes: number;
}

export interface CpuStats {
  physical_core_count: number | null;
  logical_core_count: number;
  global_usage_percent: number;
  per_core_usage_percent: number[];
  brand: string;
}

export interface DiskVolume {
  name: string;
  mount_point: string;
  file_system: string;
  kind: string;
  total_bytes: number;
  available_bytes: number;
  is_removable: boolean;
}

export interface NetworkInterfaceStats {
  interface_name: string;
  received_bytes: number;
  transmitted_bytes: number;
  total_received_bytes: number;
  total_transmitted_bytes: number;
}

export interface OsUptimeInfo {
  os_name: string | null;
  os_version: string | null;
  kernel_version: string | null;
  host_name: string | null;
  uptime_seconds: number;
}

export interface ProcessSummary {
  pid: number;
  name: string;
  memory_bytes: number;
  cpu_usage_percent: number;
}

export interface SystemSummary {
  memory: MemoryStats;
  cpu: CpuStats;
  disks: DiskVolume[];
  network: NetworkInterfaceStats[];
  os_uptime: OsUptimeInfo;
}

// Filesystem payloads (from core/src/fs_ops.rs)
export interface DirectoryEntryInfo {
  name: string;
  canonical_path: string;
  kind: string;
  size_bytes: number | null;
  is_hidden: boolean;
  is_reparse_point: boolean;
  modified_utc: string | null;
}

export interface DirectoryListing {
  path: string;
  entries: DirectoryEntryInfo[];
  returned_count: number;
  total_entries_seen: number;
  truncated: boolean;
}

export interface FoundFileInfo {
  name: string;
  canonical_path: string;
  size_bytes: number;
  modified_utc: string | null;
}

export interface FindFilesResult {
  root_path: string;
  matches: FoundFileInfo[];
  returned_count: number;
  truncated: boolean;
  skipped_reparse_entries: number;
}

export interface FileMetadataInfo {
  path: string;
  exists: boolean;
  is_file: boolean;
  is_dir: boolean;
  is_reparse_point: boolean;
  is_hidden: boolean;
  is_readonly: boolean;
  size_bytes: number;
  created_utc: string | null;
  modified_utc: string | null;
  accessed_utc: string | null;
}

export interface ReadTextFileResult {
  path: string;
  offset: number;
  bytes_read: number;
  total_size_bytes: number;
  eof: boolean;
  truncated: boolean;
  content: string;
}

// News Briefing payloads (from src/sentinelai/info/briefing.py)
export type NewsCategory =
  | "technology"
  | "ai"
  | "business"
  | "india"
  | "world";

export interface NewsItem {
  title: string;
  url: string;
  source_name: string;
  category: NewsCategory | string;
  published_utc: string | null;
  summary_snippet?: string | null;
}

export interface BriefingSummary {
  text: string;
  highlights: string[];
  summary_source: string;
  is_ai_generated: boolean;
}

export interface NewsBriefing {
  retrieved_facts: NewsItem[];
  summary: BriefingSummary;
  from_cache: boolean;
  stale: boolean;
  offline: boolean;
  generated_utc: string;
  cached_at_utc: string | null;
  warnings?: string[];
  errors?: string[];
}

// Voice payloads (from src/sentinelai/voice/audio_capture.py)
export interface MicDeviceInfo {
  index: number;
  name: string;
  max_input_channels: number;
  default_samplerate: number;
  is_default: boolean;
}

export interface VoiceTranscript {
  text: string;
  language: string;
  confidence: number | null;
  backend_id: string;
  duration_s: number;
  untrusted_input: boolean;
}

export interface VoicePttStartResponse {
  state: string;
  recording_active: boolean;
}

export interface VoicePttStopResponse {
  state: string;
  transcript: VoiceTranscript | null;
  requests: OperationRequest[];
  notes: string;
}

export interface VoicePttCancelResponse {
  state: string;
  recording_active: boolean;
}

export interface ConversationMessage {
  id: string;
  role: "user" | "assistant" | "system";
  text: string;
  timestamp_utc: string;
  transcript?: VoiceTranscript;
  planSteps?: PlanStepView[];
  executionResult?: ExecutionResult;
}

