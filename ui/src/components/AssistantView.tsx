import { useState, type FormEvent } from "react";
import type {
  ConversationMessage,
  MicDeviceInfo,
  OperationRequest,
  PipelineState,
  PlanStepView,
  PrivacySettings,
  VoicePttPhase,
} from "../types";
import { buildOperationRequest } from "../api";
import { formatShortTime } from "../utils/format";

interface AssistantViewProps {
  messages: ConversationMessage[];
  privacy: PrivacySettings;
  micDevices: MicDeviceInfo[];
  selectedMicIndex: number | null;
  onSelectMic: (idx: number) => void;
  onToggleMicConsent: (consent: boolean) => void;
  voicePhase: VoicePttPhase;
  pipelineState: PipelineState;
  onStartPushToTalk: () => void;
  onStopPushToTalk: () => void;
  onCancelPushToTalk: () => void;
  onOpenSettings: () => void;
  ttsEnabled: boolean;
  isSpeaking: boolean;
  onToggleTts: () => void;
  onStopSpeaking: () => void;
  onSubmitPrompt: (prompt: string) => void;
  onPreviewRequest: (request: OperationRequest) => void;
  busy: boolean;
}

export function AssistantView({
  messages,
  privacy,
  micDevices,
  selectedMicIndex,
  onSelectMic,
  onToggleMicConsent,
  voicePhase,
  pipelineState,
  onStartPushToTalk,
  onStopPushToTalk,
  onCancelPushToTalk,
  onOpenSettings,
  ttsEnabled,
  isSpeaking,
  onToggleTts,
  onStopSpeaking,
  onSubmitPrompt,
  onPreviewRequest,
  busy,
}: AssistantViewProps) {
  const [prompt, setPrompt] = useState("");
  const [micConsentNotice, setMicConsentNotice] = useState(false);

  const handleSubmit = (e: FormEvent) => {
    e.preventDefault();
    const trimmed = prompt.trim();
    if (!trimmed || busy) return;
    setPrompt("");
    onSubmitPrompt(trimmed);
  };

  const handlePreviewStep = (step: PlanStepView) => {
    const req =
      step.request ??
      buildOperationRequest(step.operation, step.parameters, step.description);
    onPreviewRequest(req);
  };

  const handlePushToTalkClick = () => {
    if (!privacy.mic_consent) {
      setMicConsentNotice(true);
      return;
    }
    setMicConsentNotice(false);
    onStartPushToTalk();
  };

  const isListening = voicePhase === "Listening";
  const isProcessingVoice = voicePhase === "Processing";
  const voiceStatusLabel =
    isListening
      ? "Listening"
      : isProcessingVoice
        ? "Processing"
        : pipelineState === "Waiting for Approval"
          ? "Waiting for Approval"
          : null;

  return (
    <div className="assistant-layout">
      <div className="section-header" style={{ marginBottom: 0 }}>
        <div>
          <h1 className="section-title">Conversational Assistant</h1>
          <p className="section-subtitle">
            Natural-language requests are interpreted into untrusted proposals and
            gated by Rust preview + approval.
          </p>
        </div>
      </div>

      <div className="voice-bar" aria-label="Voice controls">
        <button
          type="button"
          className={`pill ${privacy.mic_consent ? "ok" : "warn"}`}
          style={{ cursor: "pointer" }}
          onClick={() => {
            setMicConsentNotice(false);
            onToggleMicConsent(!privacy.mic_consent);
          }}
          title="Toggle explicit microphone permission"
        >
          <span className="dot" />
          Mic Consent: {privacy.mic_consent ? "Granted" : "Denied"}
        </button>

        <select
          className="select"
          aria-label="Microphone device"
          value={selectedMicIndex ?? ""}
          onChange={(e) => onSelectMic(Number(e.target.value))}
          disabled={micDevices.length === 0 || isListening || isProcessingVoice}
        >
          {micDevices.length === 0 ? (
            <option value="">No mic devices loaded</option>
          ) : (
            micDevices.map((dev) => (
              <option key={dev.index} value={dev.index}>
                {dev.name} {dev.is_default ? "(Default)" : ""}
              </option>
            ))
          )}
        </select>

        {voicePhase === "Idle" && (
          <button
            type="button"
            className="btn btn-sm"
            disabled={busy}
            onClick={handlePushToTalkClick}
            title={
              privacy.mic_consent
                ? "Start push-to-talk recording"
                : "Microphone consent required — click for Settings guidance"
            }
          >
            Push to Talk
          </button>
        )}

        {isListening && (
          <>
            <button
              type="button"
              className="btn btn-primary btn-sm"
              onClick={onStopPushToTalk}
            >
              Stop &amp; Transcribe
            </button>
            <button
              type="button"
              className="btn btn-danger btn-sm"
              onClick={onCancelPushToTalk}
            >
              Cancel Voice
            </button>
          </>
        )}

        {isProcessingVoice && (
          <button type="button" className="btn btn-sm" disabled>
            Processing Voice…
          </button>
        )}

        {voiceStatusLabel && (
          <span
            className={`pill ${
              voiceStatusLabel === "Listening"
                ? "accent"
                : "warn"
            }`}
            aria-live="polite"
          >
            <span className="dot" />
            {voiceStatusLabel}
          </span>
        )}

        {!privacy.mic_consent && (
          <span className="muted" style={{ fontSize: 12 }}>
            Mic Consent is disabled — enable Mic Consent in{" "}
            <button
              type="button"
              className="link-btn"
              onClick={onOpenSettings}
            >
              Settings
            </button>{" "}
            before recording.
          </span>
        )}

        <div style={{ marginLeft: "auto" }} className="row">
          <button
            type="button"
            className={`btn btn-sm ${ttsEnabled ? "btn-primary" : ""}`}
            onClick={onToggleTts}
          >
            TTS: {ttsEnabled ? "On" : "Off"}
          </button>
          {isSpeaking && (
            <button
              type="button"
              className="btn btn-danger btn-sm"
              onClick={onStopSpeaking}
            >
              Stop Speaking
            </button>
          )}
        </div>
      </div>

      {!privacy.mic_consent && micConsentNotice && (
        <div
          className="card row"
          role="alert"
          style={{
            justifyContent: "space-between",
            borderColor: "rgba(251, 191, 36, 0.45)",
            background: "var(--warn-dim)",
          }}
        >
          <span>
            <strong>Microphone consent is disabled.</strong> Enable{" "}
            <strong>Mic Consent</strong> in Settings (or click the Mic Consent
            pill above) before using Push to Talk.
          </span>
          <div className="row">
            <button
              type="button"
              className="btn btn-primary btn-sm"
              onClick={onOpenSettings}
            >
              Open Settings
            </button>
            <button
              type="button"
              className="btn btn-sm"
              onClick={() => setMicConsentNotice(false)}
            >
              Dismiss
            </button>
          </div>
        </div>
      )}

      <div className="timeline" role="log" aria-live="polite">
        {messages.length === 0 ? (
          <div className="card muted">
            Try: <span className="mono">"check ram usage"</span>,{" "}
            <span className="mono">"show cpu stats"</span>,{" "}
            <span className="mono">"list processes matching python"</span>, or{" "}
            <span className="mono">"list files in D:\\Projects"</span>.
          </div>
        ) : (
          messages.map((msg) => (
            <div key={msg.id} className={`msg ${msg.role}`}>
              <div className="msg-meta">
                <span>{msg.role.toUpperCase()}</span>
                <span>{formatShortTime(msg.timestamp_utc)}</span>
              </div>

              {msg.transcript && (
                <div
                  className="diff-item row"
                  style={{
                    justifyContent: "space-between",
                    marginBottom: 8,
                    gap: 8,
                  }}
                >
                  <span className="pill warn">
                    Untrusted Voice Transcript
                    {msg.transcript.untrusted_input ? " (Untrusted Input)" : ""}
                  </span>
                  <span className="muted mono">
                    {msg.transcript.backend_id} · {msg.transcript.language} ·{" "}
                    {msg.transcript.duration_s.toFixed(1)}s
                    {msg.transcript.confidence !== null
                      ? ` · ${(msg.transcript.confidence * 100).toFixed(0)}%`
                      : ""}
                  </span>
                </div>
              )}

              <div style={{ whiteSpace: "pre-wrap" }}>{msg.text}</div>

              {msg.planSteps && msg.planSteps.length > 0 && (
                <div className="stack" style={{ marginTop: 10, gap: 6 }}>
                  <div className="card-title" style={{ marginBottom: 0 }}>
                    Structured Plan ({msg.planSteps.length} steps)
                  </div>
                  {msg.planSteps.map((step) => (
                    <div
                      key={step.step_index}
                      className="diff-item row"
                      style={{ justifyContent: "space-between" }}
                    >
                      <div>
                        <strong>
                          {step.step_index + 1}. {step.description}
                        </strong>{" "}
                        <span className="mono muted">({step.operation})</span>
                      </div>
                      <button
                        type="button"
                        className="btn btn-sm"
                        onClick={() => handlePreviewStep(step)}
                      >
                        Preview Step
                      </button>
                    </div>
                  ))}
                </div>
              )}

              {msg.executionResult && (
                <div className="diff-item" style={{ marginTop: 10 }}>
                  <div className="row" style={{ justifyContent: "space-between" }}>
                    <span
                      className={`pill ${
                        msg.executionResult.status === "Succeeded"
                          ? "ok"
                          : "danger"
                      }`}
                    >
                      {msg.executionResult.status}
                    </span>
                    <span className="muted">
                      {msg.executionResult.duration_ms} ms
                    </span>
                  </div>
                  {msg.executionResult.error_message && (
                    <div style={{ color: "var(--danger)", marginTop: 6 }}>
                      {msg.executionResult.error_code}:{" "}
                      {msg.executionResult.error_message}
                    </div>
                  )}
                  {msg.executionResult.payload !== null &&
                    msg.executionResult.payload !== undefined && (
                      <pre
                        className="mono"
                        style={{
                          margin: "8px 0 0",
                          maxHeight: 200,
                          overflow: "auto",
                          whiteSpace: "pre-wrap",
                        }}
                      >
                        {JSON.stringify(msg.executionResult.payload, null, 2)}
                      </pre>
                    )}
                </div>
              )}
            </div>
          ))
        )}
      </div>

      <form className="prompt-bar" onSubmit={handleSubmit}>
        <input
          type="text"
          className="input"
          placeholder="Ask SentinelAI to inspect system telemetry, browse safe files, or plan a task..."
          value={prompt}
          onChange={(e) => setPrompt(e.target.value)}
          disabled={busy || isListening || isProcessingVoice}
        />
        <button
          type="submit"
          className="btn btn-primary"
          disabled={busy || isListening || isProcessingVoice || !prompt.trim()}
        >
          {busy ? "Working…" : "Send"}
        </button>
      </form>
    </div>
  );
}

