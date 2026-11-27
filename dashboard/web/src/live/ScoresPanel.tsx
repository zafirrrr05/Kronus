import type { Tally } from "../contract";
import { num, pct } from "../lib/format";
import { useApp } from "../store/app";

function Score({ name, color, unit, tally, extra }: { name: string; color: string; unit: string; tally: Tally; extra: string }) {
  const cell = (label: string, v: number, ok: boolean) => (
    <div className={v ? (ok ? "ok" : "bad") : ""}>
      <b>{num(v)}</b>
      <small>{label}</small>
    </div>
  );
  return (
    <div className="score">
      <div className="scorename">
        <span className="lanetag" style={{ ["--c" as string]: color }}>
          {name}
        </span>
        <span className="muted">
          {unit}
          {extra}
        </span>
      </div>
      <div className="cm" title="Confusion matrix against the dataset labels">
        {cell("hit", tally.tp, true)}
        {cell("missed", tally.fn, false)}
        {cell("false alarm", tally.fp, false)}
        {cell("quiet", tally.tn, true)}
      </div>
      <div className="metrics">
        <div>
          <b>{pct(tally.precision)}</b>
          <small>precision</small>
        </div>
        <div>
          <b>{pct(tally.recall)}</b>
          <small>recall</small>
        </div>
        <div>
          <b>{pct(tally.f1)}</b>
          <small>F1</small>
        </div>
      </div>
    </div>
  );
}

export function ScoresPanel() {
  const tick = useApp((s) => s.run.tick);
  return (
    <section className="panel" aria-label="Live scores">
      <div className="panelhead">
        <h2>Live scores</h2>
        <span className="muted">against dataset labels</span>
      </div>
      {tick ? (
        <div className="scores">
          <Score name="Fast lane" color="var(--fast)" unit="flows" tally={tick.bouncer} extra={tick.bouncer.excluded ? `, ${num(tick.bouncer.excluded)} unlabelled` : ""} />
          <Score name="Graph lane" color="var(--graph)" unit="windows" tally={tick.detective} extra={`, ${num(tick.windows_mixed)} mixed or other not scored`} />
        </div>
      ) : (
        <p className="soft">Scores appear with the first flows.</p>
      )}
    </section>
  );
}
