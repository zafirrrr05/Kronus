import { useEffect } from "react";
import type { Lane, Tally } from "../contract";
import { f3, num } from "../lib/format";
import { useCanvasSize } from "../hooks/useCanvasSize";
import { useApp } from "../store/app";
import type { BenchLane } from "../store/types";
import { drawHist, readHistTheme } from "./hist";

const LANES: Record<Lane, { title: string; model: string; color: string; unit: string }> = {
  bouncer: { title: "Fast lane", model: "XGBoost with temperature scaling", color: "var(--fast)", unit: "flows" },
  detective: { title: "Graph lane", model: "3-layer graph attention network", color: "var(--graph)", unit: "windows" },
};

const METRICS = ["precision", "recall", "f1", "accuracy"] as const;

function Cell({ testId, label, value, ok }: { testId: string; label: string; value: number; ok: boolean }) {
  return (
    <div className={value ? (ok ? "ok" : "bad") : ""}>
      <b data-testid={testId}>{value}</b>
      <small>{label}</small>
    </div>
  );
}

function Histogram({ lane, hist }: { lane: Lane; hist: BenchLane["hist"] }) {
  const { ref, size } = useCanvasSize();
  const projector = useApp((s) => s.projector);
  useEffect(() => {
    const g = ref.current?.getContext("2d");
    if (g) drawHist(g, size.width, size.height, hist, readHistTheme());
  }, [ref, size, hist, projector]);
  const attack = hist.attack.reduce((a, b) => a + b, 0);
  const benign = hist.benign.reduce((a, b) => a + b, 0);
  return (
    <div className="hist">
      <canvas
        ref={ref}
        role="img"
        aria-label={`${LANES[lane].title}: scores of ${attack} attack items and ${benign} normal items; left of 0.50 is called normal, right is called attack`}
      />
    </div>
  );
}

export function LaneCard({ lane, state }: { lane: Lane; state: BenchLane }) {
  const meta = LANES[lane];
  const done = state.done;
  const tally: Tally | null = done ? done.tally : state.tally;
  const z = tally ?? { tp: 0, fp: 0, tn: 0, fn: 0 };
  const shown: Partial<Record<(typeof METRICS)[number], number | null>> = done ? done.headline : (tally ?? {});
  const parity = done ? done.parity : "pending";
  return (
    <div className="lane">
      <div className="title" style={{ ["--c" as string]: meta.color }}>
        <div>
          <h2>{meta.title}</h2>
          <span className="soft">{meta.model}</span>
        </div>
        <div>
          <b data-testid={`bench-revealed-${lane}`} style={{ fontSize: "var(--t3)" }}>
            {state.revealed}
          </b>{" "}
          <span className="muted">
            of {num(state.total)} {meta.unit}
          </span>
        </div>
      </div>
      <Histogram lane={lane} hist={state.hist} />
      <div className="result">
        <div className="cm" title="Confusion matrix">
          <Cell testId={`cm-${lane}-tp`} label="attacks caught" value={z.tp} ok />
          <Cell testId={`cm-${lane}-fn`} label="attacks missed" value={z.fn} ok={false} />
          <Cell testId={`cm-${lane}-fp`} label="false alarms" value={z.fp} ok={false} />
          <Cell testId={`cm-${lane}-tn`} label="normal, quiet" value={z.tn} ok />
        </div>
        <div className="metrics">
          {METRICS.map((key) => (
            <div key={key}>
              <b>{f3(shown[key] ?? null)}</b>
              <small>
                {key === "f1" ? "F1" : key}
                {lane === "detective" && done && key !== "accuracy" ? " (macro)" : ""}
              </small>
            </div>
          ))}
        </div>
      </div>
      <div
        className="parity"
        data-testid={`bench-parity-${lane}`}
        data-parity={parity}
        style={{ ["--c" as string]: parity === "match" ? "var(--good)" : parity === "differs" ? "var(--review)" : "var(--line-strong)" }}
      >
        {parity === "pending" && <span>The comparison with results/experiments appears when every item has been scored.</span>}
        {parity === "match" && done && (
          <>
            <b>✓ Matches the committed result</b>
            <span>
              {done.parity_note} Committed F1 {f3(done.committed?.f1 ?? null)}.
            </span>
          </>
        )}
        {parity === "differs" && done && (
          <>
            <b>Differs from the committed result</b>
            <span>
              {done.parity_note} Committed F1 {f3(done.committed?.f1 ?? null)}.
            </span>
          </>
        )}
        {parity === "not_applicable" && done && (
          <>
            <b>No committed result to compare</b>
            <span>{done.parity_note}</span>
          </>
        )}
      </div>
    </div>
  );
}
