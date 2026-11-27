import { useEffect, useRef, useState, type MouseEvent } from "react";
import type { GraphWindow } from "../contract";
import { drawGraph, FAN_OUT_SHOWN, readGraphTheme } from "../graph/draw";
import { topFanOut } from "../graph/layout";
import { useCanvasSize } from "../hooks/useCanvasSize";
import { num, pct, TRUTH_NAMES, words } from "../lib/format";
import { useApp } from "../store/app";

const HOVER_PX = 9;

function newestWithGraph(windows: GraphWindow[]): GraphWindow | null {
  for (let k = windows.length - 1; k >= 0; k--) if (windows[k]!.nodes.length) return windows[k]!;
  return null;
}

export function GraphPanel() {
  const windows = useApp((s) => s.run.windows);
  const projector = useApp((s) => s.projector);
  const pin = useApp((s) => s.pin);
  const win = newestWithGraph(windows);
  const { ref, size } = useCanvasSize();
  const positions = useRef(new Map<string, [number, number]>());
  const [hover, setHover] = useState<string | null>(null);

  useEffect(() => {
    const g = ref.current?.getContext("2d");
    if (g) positions.current = drawGraph(g, size.width, size.height, win, readGraphTheme());
  }, [ref, size, win, projector]);

  const onMove = (event: MouseEvent<HTMLCanvasElement>) => {
    const rect = event.currentTarget.getBoundingClientRect();
    const x = event.clientX - rect.left;
    const y = event.clientY - rect.top;
    let best: string | null = null;
    let bestD = HOVER_PX;
    for (const [id, [px, py]] of positions.current) {
      const d = Math.hypot(px - x, py - y);
      if (d < bestD) {
        bestD = d;
        best = id;
      }
    }
    setHover(best);
  };

  const hub = win ? topFanOut(win.edges) : null;
  const hovered = win && hover ? win.nodes.find((n) => n.id === hover) : undefined;
  const ev = win?.evidence;
  return (
    <section className="panel" data-testid="graph">
      <div className="panelhead">
        <h2>Graph window</h2>
        <span className="muted">{win ? `#${win.index + 1}: ${num(win.nodes.length)} hosts, ${num(win.edges.length)} links` : ""}</span>
      </div>
      <div className="graphbox">
        <div className="cv">
          <canvas
            ref={ref}
            role="img"
            aria-label={win ? `Hosts and links of window ${win.index + 1}: ${win.nodes.length} hosts, ${win.edges.length} links` : "No graph window has closed yet"}
            onMouseMove={onMove}
            onMouseLeave={() => setHover(null)}
            onClick={() => win && pin(win.verdict_id)}
            style={{ cursor: win ? "pointer" : "default" }}
          />
        </div>
        <div className="graphside">
          {!win && <span className="soft">The first window closes after 2 s of traffic.</span>}
          {win && (
            <>
              <div className="probs">
                {Object.entries(win.probs).map(([k, v]) => (
                  <span key={k} style={{ display: "contents" }}>
                    <span>{words(k)}</span>
                    <span className="p">
                      <i style={{ width: `${v * 100}%` }} />
                    </span>
                    <b>{pct(v)}</b>
                  </span>
                ))}
              </div>
              <div>
                Labels in this window: <b>{TRUTH_NAMES[win.truth]}</b>
              </div>
              {hub && hub.count >= FAN_OUT_SHOWN ? (
                <div>
                  <span className="mono">{hub.id}</span> contacts <b>{hub.count}</b> hosts <span className="muted">(graph count, highlighted)</span>
                </div>
              ) : (
                <div className="soft">No host contacts {FAN_OUT_SHOWN} or more others.</div>
              )}
              {ev && !ev.discriminative && (
                <div className="warn">
                  Model attention is tied across {ev.tied_edges} of {win.edges.length} links, so it cannot say which ones mattered.
                </div>
              )}
              <div className="muted" aria-live="polite">
                {hovered
                  ? `${hovered.id}: sends to ${hovered.degree_out}, receives from ${hovered.degree_in}, ${hovered.ports} ports, ${num(hovered.bytes_total)} bytes`
                  : "Point at a host for its counts. Click to inspect this window."}
              </div>
            </>
          )}
        </div>
      </div>
    </section>
  );
}
