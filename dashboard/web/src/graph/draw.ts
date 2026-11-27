/* Draws one graph window (port of design/src/graph.js draw). Pipeline evidence edges are
   highlighted only when attention is discriminative; the busiest source is highlighted as a
   plain graph count when it contacts at least FAN_OUT_SHOWN hosts. */
import type { GraphWindow } from "../contract";
import { tokens } from "../lib/theme";
import { layout, topFanOut } from "./layout";

export const FAN_OUT_SHOWN = 5;

export interface GraphTheme {
  graph: string;
  line: string;
  ink: string;
  ink2: string;
}

export function readGraphTheme(): GraphTheme {
  const t = tokens(["graph", "line-strong", "ink", "ink-2"] as const);
  return { graph: t.graph, line: t["line-strong"], ink: t.ink, ink2: t["ink-2"] };
}

/** Draws the window and returns each host's position in CSS pixels (for hover). */
export function drawGraph(
  g: CanvasRenderingContext2D,
  width: number,
  height: number,
  win: GraphWindow | null,
  theme: GraphTheme,
): Map<string, [number, number]> {
  g.clearRect(0, 0, width, height);
  const screen = new Map<string, [number, number]>();
  if (!win || !width || !height || !win.nodes.length) return screen;
  const pos = layout(win.nodes, win.edges, width / height);
  let x0 = Infinity;
  let x1 = -Infinity;
  let y0 = Infinity;
  let y1 = -Infinity;
  for (const [x, y] of pos.values()) {
    x0 = Math.min(x0, x);
    x1 = Math.max(x1, x);
    y0 = Math.min(y0, y);
    y1 = Math.max(y1, y);
  }
  const k = Math.min((width - 12) / (x1 - x0 || 1), (height - 12) / (y1 - y0 || 1), 3.2);
  for (const [id, [x, y]] of pos) screen.set(id, [width / 2 + (x - (x0 + x1) / 2) * k, height / 2 + (y - (y0 + y1) / 2) * k]);
  const hub = topFanOut(win.edges);
  const showHub = hub !== null && hub.count >= FAN_OUT_SHOWN;
  for (const e of win.edges) {
    const strong = (showHub && e.src === hub.id) || (win.evidence.discriminative && e.in_pipeline_evidence);
    const a = screen.get(e.src);
    const b = screen.get(e.dst);
    if (!a || !b) continue;
    g.strokeStyle = strong ? theme.graph : theme.line;
    g.globalAlpha = strong ? 0.75 : 1;
    g.lineWidth = strong ? 1.4 : 1.2;
    g.beginPath();
    g.moveTo(a[0], a[1]);
    g.lineTo(b[0], b[1]);
    g.stroke();
  }
  g.globalAlpha = 1;
  for (const n of win.nodes) {
    const p = screen.get(n.id);
    if (!p) continue;
    const isHub = showHub && n.id === hub.id;
    g.fillStyle = isHub ? theme.graph : theme.ink2;
    g.beginPath();
    g.arc(p[0], p[1], isHub ? 7 : Math.max(1.6, Math.min(3, k * 1.6)), 0, Math.PI * 2);
    g.fill();
    if (isHub) {
      g.strokeStyle = theme.ink;
      g.lineWidth = 2;
      g.stroke();
    }
  }
  return screen;
}
