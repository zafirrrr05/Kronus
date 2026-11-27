import { useCallback, useEffect, useState } from "react";
import { api, messageOf } from "../api/client";
import type { Catalog, DatasetInfo, Health } from "../contract";
import { CATEGORY_NAMES, HOST_NAMES, num } from "../lib/format";
import { useApp } from "../store/app";

const CATEGORY_COLORS: Record<string, string> = {
  normal: "var(--truth-benign)",
  dos: "var(--truth-attack)",
  probe: "var(--review)",
  r2l: "var(--logged)",
  u2r: "var(--ink-2)",
  other: "var(--ink-3)",
  unlabelled: "var(--line-strong)",
};

function DatasetCard({ dataset, selected, onSelect }: { dataset: DatasetInfo; selected: boolean; onSelect: () => void }) {
  const entries = Object.entries(dataset.categories).sort((a, b) => b[1] - a[1]);
  return (
    <button
      type="button"
      role="radio"
      aria-checked={selected}
      className="choice"
      data-testid={`dataset-card-${dataset.id}`}
      onClick={onSelect}
      style={{ textAlign: "left", background: selected ? undefined : "none" }}
    >
      <b>{dataset.name}</b>
      <span>
        {num(dataset.rows)} flows{dataset.truncated ? " (sample of a larger file)" : ""}. {HOST_NAMES[dataset.hosts]}.
      </span>
      <div className="cats" aria-hidden="true">
        {entries.map(([key, n]) => (
          <i key={key} style={{ flex: n, background: CATEGORY_COLORS[key] ?? "var(--ink-3)" }} />
        ))}
      </div>
      <div className="legend">
        {entries.map(([key, n]) => (
          <span key={key} style={{ ["--c" as string]: CATEGORY_COLORS[key] ?? "var(--ink-3)" }}>
            {CATEGORY_NAMES[key] ?? key} {num(n)}
          </span>
        ))}
      </div>
      {dataset.warnings.map((w) => (
        <span key={w} className="warn" style={{ display: "block", marginTop: 6 }}>
          {w}
        </span>
      ))}
    </button>
  );
}

export function Setup() {
  const selection = useApp((s) => s.selection);
  const select = useApp((s) => s.select);
  const [catalog, setCatalog] = useState<Catalog | null>(null);
  const [health, setHealth] = useState<Health | null>(null);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    try {
      const [c, h] = await Promise.all([api.catalog(), api.health()]);
      setCatalog(c);
      setHealth(h);
      const current = useApp.getState().selection.datasetId;
      if (!c.datasets.some((d) => d.id === current)) select({ datasetId: c.datasets[0]?.id ?? null });
    } catch (e) {
      setError(messageOf(e));
    }
  }, [select]);

  useEffect(() => {
    void load();
  }, [load]);

  return (
    <section className="screen on" id="setup">
      <section>
        <h2>1. Choose a capture</h2>
        {error && (
          <p className="errortext" data-testid="setup-error" role="alert">
            {error}
          </p>
        )}
        <div role="radiogroup" aria-label="Datasets" style={{ display: "flex", flexDirection: "column", gap: 8 }}>
          {catalog === null && !error && <p className="soft">Loading the datasets the server found…</p>}
          {catalog?.datasets.map((d) => (
            <DatasetCard key={d.id} dataset={d} selected={selection.datasetId === d.id} onSelect={() => select({ datasetId: d.id })} />
          ))}
        </div>
      </section>
      <section>
        <h2>2. Choose what to show</h2>
      </section>
      <section>
        <h2>Machine check</h2>
        {health === null && <p className="soft">Checking this machine…</p>}
      </section>
    </section>
  );
}
