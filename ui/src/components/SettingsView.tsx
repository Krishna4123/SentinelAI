import type { AiProviderKind, PolicyInfoDto, PrivacySettings } from "../types";

interface SettingsViewProps {
  privacy: PrivacySettings;
  policyInfo: PolicyInfoDto | null;
  saving: boolean;
  onUpdatePrivacy: (next: PrivacySettings) => void;
}

const PROVIDERS: {
  id: AiProviderKind;
  label: string;
  defaultModel: string;
  description: string;
}[] = [
  {
    id: "none",
    label: "none (Offline Deterministic)",
    defaultModel: "",
    description:
      "Rule-based offline intent parser and deterministic briefing formatter. Zero model inference.",
  },
  {
    id: "ollama",
    label: "ollama (qwen2.5:3b)",
    defaultModel: "qwen2.5:3b",
    description:
      "Local Ollama endpoint optimized for 4 GB Quadro P1000 / 16 GB RAM.",
  },
  {
    id: "openai_local",
    label: "openai_local",
    defaultModel: "local-model",
    description:
      "Local OpenAI-compatible inference server on localhost.",
  },
];

export function SettingsView({
  privacy,
  policyInfo,
  saving,
  onUpdatePrivacy,
}: SettingsViewProps) {
  const handleProviderChange = (provider: AiProviderKind) => {
    const meta = PROVIDERS.find((p) => p.id === provider);
    onUpdatePrivacy({
      ...privacy,
      ai_provider: provider,
      ai_model: meta?.defaultModel ?? privacy.ai_model,
    });
  };

  return (
    <div className="stack">
      <div className="section-header">
        <div>
          <h1 className="section-title">Settings & Privacy Controls</h1>
          <p className="section-subtitle">
            Configure local AI provider and explicit device/egress permissions.
          </p>
        </div>
        {saving && <span className="pill accent">Saving…</span>}
      </div>

      <div className="grid-2">
        <div className="card stack">
          <h2 className="card-title" style={{ margin: 0 }}>
            AI Provider
          </h2>
          {PROVIDERS.map((p) => (
            <label
              key={p.id}
              className="diff-item stack"
              style={{
                cursor: "pointer",
                borderColor:
                  privacy.ai_provider === p.id
                    ? "var(--border-accent)"
                    : undefined,
              }}
            >
              <div className="row">
                <input
                  type="radio"
                  name="ai_provider"
                  checked={privacy.ai_provider === p.id}
                  onChange={() => handleProviderChange(p.id)}
                />
                <strong>{p.label}</strong>
              </div>
              <span className="muted" style={{ fontSize: 12 }}>
                {p.description}
              </span>
            </label>
          ))}

          <div className="stack" style={{ gap: 4 }}>
            <label className="muted" htmlFor="ai-model-input">
              Model Identifier
            </label>
            <input
              id="ai-model-input"
              type="text"
              className="input mono"
              value={privacy.ai_model}
              onChange={(e) =>
                onUpdatePrivacy({ ...privacy, ai_model: e.target.value })
              }
              disabled={privacy.ai_provider === "none"}
              placeholder="qwen2.5:3b"
            />
          </div>
        </div>

        <div className="card stack">
          <h2 className="card-title" style={{ margin: 0 }}>
            Privacy & Permissions
          </h2>

          <label className="diff-item row" style={{ justifyContent: "space-between", cursor: "pointer" }}>
            <div>
              <strong>Microphone Consent</strong>
              <div className="muted" style={{ fontSize: 12 }}>
                Required before Push-to-Talk audio capture can start.
              </div>
            </div>
            <input
              type="checkbox"
              checked={privacy.mic_consent}
              onChange={(e) =>
                onUpdatePrivacy({ ...privacy, mic_consent: e.target.checked })
              }
            />
          </label>

          <label className="diff-item row" style={{ justifyContent: "space-between", cursor: "pointer" }}>
            <div>
              <strong>External-AI Egress Consent</strong>
              <div className="muted" style={{ fontSize: 12 }}>
                Explicitly allow sending redacted context to an external AI
                endpoint.
              </div>
            </div>
            <input
              type="checkbox"
              checked={privacy.external_ai_consent}
              onChange={(e) =>
                onUpdatePrivacy({
                  ...privacy,
                  external_ai_consent: e.target.checked,
                })
              }
            />
          </label>

          <div className="stack" style={{ gap: 6 }}>
            <h3 className="card-title" style={{ margin: 0 }}>
              Rust Policy Allowed Roots
            </h3>
            {policyInfo && policyInfo.allowed_roots.length > 0 ? (
              policyInfo.allowed_roots.map((root) => (
                <div key={root} className="diff-item mono">
                  {root}
                </div>
              ))
            ) : (
              <div className="muted">
                No allowed roots loaded from Rust policy.
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}

