import { useState } from "react";
import type { NewsBriefing, NewsCategory } from "../types";
import { formatShortTime } from "../utils/format";

interface NewsViewProps {
  briefing: NewsBriefing | null;
  loading: boolean;
  onFetchBriefing: (categories: NewsCategory[], offlineOnly: boolean) => void;
  onOpenExternalUrl: (url: string) => void;
}

const ALL_CATEGORIES: NewsCategory[] = [
  "technology",
  "ai",
  "business",
  "india",
  "world",
];

export function NewsView({
  briefing,
  loading,
  onFetchBriefing,
  onOpenExternalUrl,
}: NewsViewProps) {
  const [selectedCategories, setSelectedCategories] = useState<NewsCategory[]>([
    "technology",
    "ai",
    "india",
  ]);
  const [offlineOnly, setOfflineOnly] = useState(false);

  const toggleCategory = (cat: NewsCategory) => {
    setSelectedCategories((prev) =>
      prev.includes(cat) ? prev.filter((c) => c !== cat) : [...prev, cat],
    );
  };

  return (
    <div className="stack">
      <div className="section-header">
        <div>
          <h1 className="section-title">News & Daily Briefing</h1>
          <p className="section-subtitle">
            Retrieved RSS facts are strictly separated from untrusted AI
            summaries. Links open only validated https:// URLs.
          </p>
        </div>
        <button
          type="button"
          className="btn btn-primary"
          disabled={loading || selectedCategories.length === 0}
          onClick={() => onFetchBriefing(selectedCategories, offlineOnly)}
        >
          {loading ? "Fetching…" : "Fetch Briefing"}
        </button>
      </div>

      <div className="card row" style={{ justifyContent: "space-between" }}>
        <div className="row">
          {ALL_CATEGORIES.map((cat) => {
            const active = selectedCategories.includes(cat);
            return (
              <button
                key={cat}
                type="button"
                className={`btn btn-sm ${active ? "btn-primary" : ""}`}
                onClick={() => toggleCategory(cat)}
              >
                {cat}
              </button>
            );
          })}
        </div>

        <label className="row" style={{ cursor: "pointer" }}>
          <input
            type="checkbox"
            checked={offlineOnly}
            onChange={(e) => setOfflineOnly(e.target.checked)}
          />
          <span>Offline-only (cache)</span>
        </label>
      </div>

      {briefing ? (
        <div className="grid-2" style={{ alignItems: "start" }}>
          <section className="card stack" aria-label="Retrieved Facts">
            <div className="row" style={{ justifyContent: "space-between" }}>
              <h2 className="card-title" style={{ margin: 0 }}>
                Retrieved Facts ({briefing.retrieved_facts.length})
              </h2>
              <span className="pill">
                {briefing.from_cache ? "Cache" : "Live"}
                {briefing.stale ? " (Stale)" : ""}
              </span>
            </div>

            {briefing.retrieved_facts.length === 0 ? (
              <div className="muted">No stories retrieved.</div>
            ) : (
              <div className="stack" style={{ gap: 10 }}>
                {briefing.retrieved_facts.map((item, idx) => (
                  <div key={`${item.url}-${idx}`} className="diff-item stack" style={{ gap: 4 }}>
                    <button
                      type="button"
                      className="link-btn"
                      onClick={() => onOpenExternalUrl(item.url)}
                      title={item.url}
                    >
                      {item.title}
                    </button>
                    <div className="row" style={{ justifyContent: "space-between", fontSize: 11.5 }}>
                      <span className="muted">
                        [{item.category}] {item.source_name}
                      </span>
                      <span className="muted">
                        {formatShortTime(item.published_utc)}
                      </span>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </section>

          <section className="card stack" aria-label="AI-Generated Summary">
            <div className="row" style={{ justifyContent: "space-between" }}>
              <h2 className="card-title" style={{ margin: 0 }}>
                AI-Generated Summary
              </h2>
              <span
                className={`pill ${
                  briefing.summary.is_ai_generated ? "accent" : ""
                }`}
              >
                {briefing.summary.summary_source}
              </span>
            </div>

            <p style={{ margin: 0, whiteSpace: "pre-wrap" }}>
              {briefing.summary.text}
            </p>

            {briefing.summary.highlights.length > 0 && (
              <ul style={{ margin: 0, paddingLeft: 18 }}>
                {briefing.summary.highlights.map((h, i) => (
                  <li key={i}>{h}</li>
                ))}
              </ul>
            )}

            {(briefing.warnings ?? briefing.errors ?? []).length > 0 && (
              <div className="stack" style={{ gap: 4 }}>
                {(briefing.warnings ?? briefing.errors ?? []).map((w, i) => (
                  <div key={i} className="pill warn" style={{ borderRadius: 6 }}>
                    {w}
                  </div>
                ))}
              </div>
            )}
          </section>
        </div>
      ) : (
        <div className="card muted">
          Select categories and click "Fetch Briefing" to load news facts and a
          bounded summary.
        </div>
      )}
    </div>
  );
}

