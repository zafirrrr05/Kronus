import { useEffect, useRef, useState } from "react";
import { api, messageOf } from "../api/client";
import type { VerdictDetail } from "../contract";
import { FEATURE_NAMES, pct, TECHNIQUE_NAMES, words } from "../lib/format";
import { OUTCOME_TOKENS, OUTCOME_WORDS, outcomeOf } from "../lib/outcome";
import { liveActionsAvailable, useApp } from "../store/app";
import type { RunViewState } from "../store/types";

const FETCH_GAP_MS = 1000;

/** The verdict to follow: in the port-scan chapter the newest port-scan window, otherwise the
    newest blocked flow, else the newest flagged flow, else the newest flow. */
export function followTarget(run: RunViewState): string | null {
  if (run.chapter?.id === "scan") {
    for (let k = run.windows.length - 1; k >= 0; k--) if (run.windows[k]!.label === "port_scan") return run.windows[k]!.verdict_id;
  }
  const flows = run.flows;
  for (let k = flows.length - 1; k >= 0; k--) if (flows[k]!.action === "block") return flows[k]!.verdict_id;
  for (let k = flows.length - 1; k >= 0; k--) if (flows[k]!.label !== "benign") return flows[k]!.verdict_id;
  return flows.length ? flows[flows.length - 1]!.verdict_id : null;
}

/** "Window 4f2e-...: the bouncer tier flagged ..." -> "The bouncer tier flagged ..." */
export function cleanNarrative(text: string): string {
  return text.replace(/^Window [\w-]+: /, "").replace(/^./, (m) => m.toUpperCase());
}

function Shap({ detail }: { detail: VerdictDetail }) {
  const contributions = detail.contributions ?? {};
  const entries = Object.entries(contributions).sort((a, b) => Math.abs(b[1]) - Math.abs(a[1]));
  const max = Math.max(1e-9, ...entries.map(([, v]) => Math.abs(v)));
  return (
    <>
      <h3>What pushed the score</h3>
      <div className="shap">
        {entries.map(([k, v]) => (
          <span key={k} style={{ display: "contents" }}>
            <span>
              {FEATURE_NAMES[k] ?? k} <span className="muted">{detail.features ? +(detail.features[k] ?? 0).toFixed(2) : ""}</span>
            </span>
            <span className="axis" aria-hidden="true">
              <i className={v >= 0 ? "pos" : "neg"} style={{ width: `${(Math.abs(v) / max) * 50}%` }} />
            </span>
            <span>
              {v >= 0 ? "+" : ""}
              {v.toFixed(2)}
            </span>
          </span>
        ))}
      </div>
      <p className="shapnote">Right of centre pushes toward flood, left toward normal (XGBoost SHAP values, log-odds).</p>
    </>
  );
}

export function Inspector() {
  const run = useApp((s) => s.run);
  const pinned = useApp((s) => s.pinned);
  const pin = useApp((s) => s.pin);
  const target = pinned ?? followTarget(run);
  const available = liveActionsAvailable(run);
  const runId = run.runId;
  const [detail, setDetail] = useState<VerdictDetail | null>(null);
  const [error, setError] = useState<string | null>(null);
  const lastFetch = useRef(0);

  useEffect(() => {
    if (!target || !runId || !available || detail?.verdict_id === target) return;
    let cancelled = false;
    const wait = Math.max(0, lastFetch.current + FETCH_GAP_MS - Date.now());
    const timer = window.setTimeout(() => {
      lastFetch.current = Date.now();
      api
        .verdict(runId, target)
        .then((d) => {
          if (!cancelled) {
            setDetail(d);
            setError(null);
          }
        })
        .catch((e: unknown) => {
          if (!cancelled) setError(messageOf(e));
        });
    }, wait);
    return () => {
      cancelled = true;
      window.clearTimeout(timer);
    };
  }, [target, runId, available, detail?.verdict_id]);

  if (!detail) {
    return (
      <aside className="inspector" data-testid="inspector">
        <h2>Verdict</h2>
        <p className="soft">{error ?? "The first verdict opens here. Click a block or the graph window to pin it."}</p>
      </aside>
    );
  }
  const lane =
    detail.tier === "bouncer"
      ? { name: "Fast lane verdict", color: "var(--fast)" }
      : detail.tier === "detective"
        ? { name: "Graph lane verdict", color: "var(--graph)" }
        : { name: "Honeypot verdict", color: "var(--decoy)" };
  const out = detail.decision ? outcomeOf(detail.decision.action, detail.decision.reason_codes[0]) : null;
  const color = out ? `var(${OUTCOME_TOKENS[out]})` : "var(--line-strong)";
  // The fast lane's meter shows its flood probability, the scale the policy bands apply to;
  // the other lanes show the verdict's own confidence.
  const meter = detail.tier === "bouncer" ? detail.p_flood : detail.confidence;
  return (
    <aside className="inspector" data-testid="inspector">
      <div className="who">
        <span className="lanetag" style={{ ["--c" as string]: lane.color }}>
          {lane.name}
        </span>
        {pinned ? (
          <button type="button" className="btn" onClick={() => pin(null)}>
            Follow latest
          </button>
        ) : (
          <span className="muted">following the latest</span>
        )}
      </div>
      <div className="mono">{detail.target_ip || "no target (window not sent to the policy)"}</div>
      <div className="verdictline">
        <span className="bignum" data-testid="inspector-confidence">
          {pct(detail.confidence)}
        </span>
        <h2>{words(detail.label)}</h2>
        <span className="chip" style={{ ["--c" as string]: color }}>
          {out ? OUTCOME_WORDS[out] : "Not sent to the policy"}
        </span>
      </div>
      <div className="meter" style={{ ["--c" as string]: color }} aria-label={detail.tier === "bouncer" ? `Flood probability ${pct(meter)}` : `Confidence ${pct(meter)}`}>
        <i style={{ width: `${(meter ?? 0) * 100}%` }} />
        <em style={{ left: "50%" }} data-label="review 0.50" />
        <em style={{ left: "85%" }} data-label="block 0.85" />
      </div>
      {detail.tier === "bouncer" && detail.contributions ? (
        <Shap detail={detail} />
      ) : detail.tier === "detective" ? (
        <p className="soft">The graph model judges the whole 2 second window at once, so there are no per-feature bars. The window is drawn below.</p>
      ) : (
        <p className="soft">A honeypot session skips both models. Its confidence is fixed at 100% by design, because no legitimate user has a reason to log in.</p>
      )}
      {detail.attck_id && (
        <div>
          <b>MITRE ATT&amp;CK {detail.attck_id}</b> <span className="soft">{TECHNIQUE_NAMES[detail.attck_id] ?? ""}</span>
        </div>
      )}
      <p className="narrative">
        {cleanNarrative(detail.narrative)} <span className="muted">(offline template, no LLM call)</span>
      </p>
    </aside>
  );
}
