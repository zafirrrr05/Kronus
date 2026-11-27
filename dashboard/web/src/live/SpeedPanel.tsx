import { LATENCY_NAMES, ms, num } from "../lib/format";
import { useApp } from "../store/app";

const ORDER = ["ingest_to_block", "decoy_to_block", "policy_decide", "bouncer_infer", "detective_infer"];

export function SpeedPanel() {
  const tick = useApp((s) => s.run.tick);
  const drift = useApp((s) => s.run.drift);
  const runState = useApp((s) => s.run.runState);
  return (
    <section className="panel" aria-label="Speed">
      <div className="panelhead">
        <h2>Speed</h2>
        <span className="muted">p95 against README targets</span>
      </div>
      {tick ? (
        <div className="speedlist">
          <div className="lat">
            <span>Flows per second now</span>
            <b>{runState === "running" && tick.events_per_s > 0 ? tick.events_per_s.toFixed(1) : runState === "paused" ? "paused" : "–"}</b>
          </div>
          {ORDER.map((name) => {
            const s = tick.latency.find((x) => x.name === name);
            if (!s) return null;
            const v = s.p95_ms;
            const target = s.target_ms;
            return (
              <div className="lat" key={name}>
                <span>
                  {LATENCY_NAMES[name]} <span className="muted">({num(s.n)})</span>
                </span>
                <b>
                  {ms(v)}
                  {target ? <span className="muted"> of {target}</span> : null}
                </b>
                {target ? (
                  <span className="bar">
                    <i className={v !== null && v > target ? "over" : ""} style={{ width: `${v === null ? 0 : Math.min(100, (v / (target * 1.25)) * 100)}%` }} />
                    <em style={{ left: "80%" }} />
                  </span>
                ) : null}
              </div>
            );
          })}
          <p className="muted" style={{ fontSize: "var(--t-1)" }}>
            Measured on this laptop. One OPA process per decision keeps this single-process demo far below the README throughput target.
          </p>
          {drift && (
            <div className="drift">
              <h3>Feature drift (PSI vs training data)</h3>
              {drift.available ? (
                <div className="lat">
                  {Object.entries(drift.scores).map(([k, v]) => (
                    <span key={k} style={{ display: "contents" }}>
                      <span>{k.replace(/_/g, " ")}</span>
                      <b className={v > drift.threshold ? "over" : ""}>
                        {v.toFixed(2)}
                        {v > drift.threshold ? " drifted" : ""}
                      </b>
                    </span>
                  ))}
                  <span className="muted" style={{ gridColumn: "1 / -1" }}>
                    Threshold {drift.threshold}, last {num(drift.n_live)} flows. The live replay order differs from how the training data was replayed, so some drift is expected.
                  </span>
                </div>
              ) : (
                <p className="muted">{drift.reason}</p>
              )}
            </div>
          )}
        </div>
      ) : (
        <p className="soft">Timings appear with the first flows.</p>
      )}
    </section>
  );
}
