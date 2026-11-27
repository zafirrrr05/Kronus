/* Benchmark score histogram (port of design/src/hist.js). Every scored item lands in a bin;
   bars use a square-root count scale, which the axis says. */
import { BINS } from "../store/types";
import { tokens } from "../lib/theme";

export interface HistTheme {
  line: string;
  ink: string;
  ink2: string;
  attack: string;
  benign: string;
  font: string;
}

export function readHistTheme(): HistTheme {
  const t = tokens(["line-strong", "ink", "ink-2", "truth-attack", "truth-benign", "font"] as const);
  return { line: t["line-strong"], ink: t.ink, ink2: t["ink-2"], attack: t["truth-attack"], benign: t["truth-benign"], font: t.font };
}

export function drawHist(
  g: CanvasRenderingContext2D,
  width: number,
  height: number,
  hist: { attack: number[]; benign: number[] },
  theme: HistTheme,
): void {
  g.clearRect(0, 0, width, height);
  if (!width || !height) return;
  const left = 8;
  const bottom = height - 24;
  const top = 26;
  const w = (width - 2 * left) / BINS;
  const max = Math.max(1, ...hist.attack, ...hist.benign);
  g.strokeStyle = theme.line;
  g.lineWidth = 1;
  g.beginPath();
  g.moveTo(left, bottom + 0.5);
  g.lineTo(width - left, bottom + 0.5);
  g.stroke();
  const series: [number[], string, number][] = [
    [hist.benign, theme.benign, 0],
    [hist.attack, theme.attack, 1],
  ];
  for (let k = 0; k < BINS; k++) {
    for (const [counts, color, side] of series) {
      const n = counts[k] ?? 0;
      if (!n) continue;
      const bar = Math.max(2, Math.sqrt(n / max) * (bottom - top));
      const bw = (w - 3) / 2;
      const x = left + k * w + 1 + side * (bw + 1);
      const r = Math.min(3, bw / 2);
      g.fillStyle = color;
      g.beginPath();
      g.roundRect(x, bottom - bar, bw, bar, [r, r, 0, 0]);
      g.fill();
    }
  }
  const mid = left + (BINS / 2) * w;
  g.strokeStyle = theme.ink;
  g.setLineDash([6, 5]);
  g.beginPath();
  g.moveTo(mid, 4);
  g.lineTo(mid, bottom);
  g.stroke();
  g.setLineDash([]);
  g.font = `500 13px ${theme.font}`;
  g.fillStyle = theme.ink2;
  g.textBaseline = "alphabetic";
  // Legend: the two colours are the dataset's labels, not the model's calls.
  let lx = left;
  for (const [color, label] of [[theme.benign, "labelled normal"], [theme.attack, "labelled attack"]] as const) {
    g.fillStyle = color;
    g.fillRect(lx, 7, 10, 10);
    g.fillStyle = theme.ink2;
    g.textAlign = "left";
    g.fillText(label, lx + 14, 16);
    lx += 14 + g.measureText(label).width + 14;
  }
  g.textAlign = "right";
  g.fillText("called normal", mid - 10, 16);
  g.textAlign = "left";
  g.fillText("called attack", mid + 10, 16);
  g.fillText("score 0", left, height - 6);
  g.textAlign = "center";
  g.fillText("0.50", mid, height - 6);
  g.textAlign = "right";
  g.fillText("1  (square-root count scale)", width - left, height - 6);
}
