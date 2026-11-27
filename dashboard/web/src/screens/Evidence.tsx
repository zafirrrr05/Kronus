import { useEffect, useState } from "react";
import { api, messageOf } from "../api/client";
import type { EvidenceReport, ExperimentRow, LaneResult } from "../contract";
import { f3, HOST_NAMES } from "../lib/format";

type LaneKey = "bouncer" | "detective";

/** The first clause of a long reason, for the cell; the full text is on hover and in the notes. */
export function firstClause(text: string): string {
  const cut = text.search(/ — |\. /);
  return cut > 0 ? text.slice(0, cut) : text;
}

/** The F1 axis starts at the lowest value shown, rounded down to 0.1; it ends at 1. */
export function axisLow(report: EvidenceReport): number {
  const values: number[] = [report.slo_f1];
  for (const row of report.rows)
    for (const lane of [row.bouncer, row.detective])
      if ((lane.status === "reported" || lane.status === "below_slo") && lane.f1 !== null) values.push(lane.f1);
  return Math.max(0, Math.floor(Math.min(...values) * 10) / 10);
}

function LaneCell({ row, lane, low, slo }: { row: ExperimentRow; lane: LaneKey; low: number; slo: number }) {
  const l: LaneResult = row[lane];
  const testId = `evidence-${row.id}-${lane}`;
  const at = (v: number) => `calc((100% - 64px) * ${(v - low) / (1 - low)})`;
  if (l.status === "skipped") {
    return (
      <div className="skip" data-testid={testId} data-status={l.status} title={l.note ?? ""} tabIndex={0} aria-label={`Not trained. ${l.note ?? ""}`}>
        Not trained: {firstClause(l.note ?? "")}
      </div>
    );
  }
  if (l.status === "not_reportable") {
    return (
      <div className="axis01" data-testid={testId} data-status={l.status} title={l.note ?? ""} tabIndex={0} aria-label={`Not a valid detection result. ${l.note ?? ""}`}>
        <span className="slo" style={{ left: at(slo) }} />
        <span className="flag" style={{ left: "35%" }}>
          not a valid detection result
        </span>
        <span className="val">n/a</span>
      </div>
    );
  }
  const below = l.status === "below_slo";
  return (
    <div className="axis01" data-testid={testId} data-status={l.status}>
      <span className="slo" style={{ left: at(slo) }} title={`Target F1 ${slo}`} />
      <span className={`dot${below ? " below" : ""}`} style={{ left: at(l.f1 ?? low), ["--c" as string]: lane === "bouncer" ? "var(--fast)" : "var(--graph)" }} />
      {below && (
        <span className="flag" style={{ left: at(l.f1 ?? low) }}>
          below target
        </span>
      )}
      <span className="val">{f3(l.f1)}</span>
    </div>
  );
}

export function Evidence() {
  const [report, setReport] = useState<EvidenceReport | null>(null);
  const [error, setError] = useState<string | null>(null);
  useEffect(() => {
    let cancelled = false;
    api
      .evidence()
      .then((r) => !cancelled && setReport(r))
      .catch((e: unknown) => !cancelled && setError(messageOf(e)));
    return () => {
      cancelled = true;
    };
  }, []);
  const low = report ? axisLow(report) : 0;
  return (
    <section className="screen on" id="evidence">
      <div className="intro">
        <div>
          <h2>Eight experiments, including the ones that fell short</h2>
          <p>
            F1 read directly from results/experiments when this page opened. The vertical line is the README target
            {report ? ` of ${report.slo_f1}` : ""} for external datasets; the axis runs from {low.toFixed(1)} to 1.
          </p>
        </div>
      </div>
      <div className="dotplot">
        {error && <p className="errortext">{error}</p>}
        {!report && !error && <p className="soft">Reading the committed results…</p>}
        {report && report.rows.length === 0 && <p className="soft">No results files were found in results/experiments.</p>}
        {report && report.rows.length > 0 && (
          <>
            <div className="row head">
              <span>Dataset</span>
              <span>Addresses</span>
              <span style={{ color: "var(--fast)" }}>Fast lane F1</span>
              <span style={{ color: "var(--graph)" }}>Graph lane F1</span>
            </div>
            {report.rows.map((row) => (
              <div className="row" key={row.id} data-testid={`evidence-row-${row.id}`}>
                <div className="name">
                  <b>
                    {row.id}. {row.name}
                  </b>
                  <details>
                    <summary className="muted">Notes and source</summary>
                    <div className="notes">
                      {row.dataset !== row.name && <p>{row.dataset}</p>}
                      {row.notes.map((n) => (
                        <p key={n}>{n}</p>
                      ))}
                      {(["bouncer", "detective"] as const).map((lane) =>
                        row[lane].note ? (
                          <p key={lane}>
                            {lane === "bouncer" ? "Fast lane" : "Graph lane"}: {row[lane].note}
                          </p>
                        ) : null,
                      )}
                      <p className="mono">{row.source_file}</p>
                    </div>
                  </details>
                </div>
                <div className={`host${row.hosts === "reconstructed_label_informed" ? " warnhost" : ""}`}>{HOST_NAMES[row.hosts]}</div>
                <LaneCell row={row} lane="bouncer" low={low} slo={report.slo_f1} />
                <LaneCell row={row} lane="detective" low={low} slo={report.slo_f1} />
              </div>
            ))}
          </>
        )}
      </div>
      <div className="foot">
        The two lanes answer different questions on different units (flows and 2 s windows), so compare a lane with itself across datasets,
        not one lane with the other. &quot;Hosts rebuilt using labels&quot; means the loader used the attack category when inventing IP addresses.
      </div>
    </section>
  );
}
