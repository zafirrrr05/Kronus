import { useCallback, useEffect, useRef, useState, type DragEvent } from "react";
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
  const [busy, setBusy] = useState<string | null>(null);
  const [over, setOver] = useState(false);
  const input = useRef<HTMLInputElement>(null);

  const upload = useCallback(
    async (file: File) => {
      setBusy(`Reading ${file.name} on the server…`);
      setError(null);
      try {
        const info = await api.upload(file, file.name);
        const c = await api.catalog();
        setCatalog(c);
        select({ datasetId: info.id });
      } catch (e) {
        setError(messageOf(e));
      } finally {
        setBusy(null);
        if (input.current) input.current.value = "";
      }
    },
    [select],
  );

  const onDrop = (event: DragEvent) => {
    event.preventDefault();
    setOver(false);
    const file = event.dataTransfer.files[0];
    if (file) void upload(file);
  };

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
        <div
          className={`drop${over ? " over" : ""}`}
          onDragOver={(e) => {
            e.preventDefault();
            setOver(true);
          }}
          onDragLeave={() => setOver(false)}
          onDrop={onDrop}
        >
          <label>
            <b>Drop a file here or choose one</b>
            <span className="soft">NSL-KDD, CIC-IDS2017, UNSW-NB15, CSE-CIC-IDS2018, or a flow CSV</span>
            <input
              ref={input}
              className="sr-only"
              type="file"
              accept=".csv,.txt"
              data-testid="upload-input"
              onChange={(e) => {
                const file = e.target.files?.[0];
                if (file) void upload(file);
              }}
            />
          </label>
          {busy && (
            <p className="soft" role="status" style={{ marginTop: 8 }}>
              {busy}
            </p>
          )}
        </div>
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
