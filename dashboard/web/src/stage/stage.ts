/* The stage canvas (port of design/src/stage.js). Driven by real messages; time is the
   argument of draw(now) in seconds, so it can be tested. No randomness: jitter comes from
   the flow index. Outcome counts are DOM elements over the canvas, not drawn here. */
import type { Decoy, FlowMark, GraphWindow } from "../contract";
import { outcomeOf } from "../lib/outcome";
import { tokens } from "../lib/theme";
import type { Outcome } from "../store/types";
import { clamp01, DECOY_LIFE, ease, fyOf, geo, jitter, lerp, rowOf, ROWS, T_END, T_GATE, T_RULER, TOKEN_ARRIVE, WIN_LIFE, WINDOW_SLOTS, yFrac, yOf, type Geo } from "./geometry";

const THEME = ["ink", "ink-2", "ink-3", "line", "line-strong", "surface", "raised", "fast", "graph", "decoy",
  "block", "throttle", "review", "logged", "exempt", "font", "mono"] as const;
type Theme = Record<(typeof THEME)[number], string>;

export const MAX_PARTICLES = 400;
const RECENT = 240;
const BIN_COUNT = 28;

interface Particle {
  born: number;
  i: number;
  p: number;
  out: Outcome;
  attack: boolean;
}

interface Token {
  born: number;
  out: Outcome;
}

interface LastWindow {
  label: string;
  confidence: number;
}

export type InFlight = Record<Outcome, number>;

export class Stage {
  private readonly g: CanvasRenderingContext2D;
  W = 0;
  H = 0;
  c: Theme;
  reduceMotion = false;
  flows: Particle[] = [];
  windows: Token[] = [];
  decoys: Token[] = [];
  /** Newest fast-lane probabilities, for the score distribution beside the ruler. */
  recent: number[] = [];
  /** Flows not yet part of a closed graph window (flowCount minus the windows' flows). */
  pending = 0;
  lastWindow: LastWindow | null = null;
  flashAt = -9;
  private readonly bins = new Array<number>(BIN_COUNT).fill(0);

  constructor(canvas: HTMLCanvasElement) {
    const g = canvas.getContext("2d");
    if (!g) throw new Error("Canvas 2D is not available in this browser.");
    this.g = g;
    this.c = tokens(THEME);
  }

  readTheme(): void {
    this.c = tokens(THEME);
  }

  /** CSS size of the canvas; the caller has already set the backing store and transform. */
  resize(width: number, height: number): void {
    this.W = width;
    this.H = height;
  }

  reset(): void {
    this.flows = [];
    this.windows = [];
    this.decoys = [];
    this.recent = [];
    this.pending = 0;
    this.lastWindow = null;
    this.flashAt = -9;
  }

  addFlow(f: FlowMark, born: number): void {
    if (this.flows.length >= MAX_PARTICLES) this.flows.shift();
    this.flows.push({ born, i: f.i, p: f.p_flood, out: outcomeOf(f.action, f.reason), attack: f.category !== "normal" });
  }

  setRecent(probabilities: number[]): void {
    this.recent = probabilities.length > RECENT ? probabilities.slice(-RECENT) : probabilities;
  }

  addWindow(w: GraphWindow, born: number): void {
    this.flashAt = born;
    this.lastWindow = { label: w.label, confidence: w.confidence };
    // The final flushed window is judged but never sent to the policy: no token travels.
    if (w.decision) this.windows.push({ born, out: outcomeOf(w.decision.action, w.decision.reason_codes[0]) });
  }

  addDecoy(d: Decoy, born: number): void {
    this.decoys.push({ born, out: outcomeOf(d.decision.action, d.decision.reason_codes[0]) });
  }

  /** Counted by the server but still travelling on screen, per outcome. */
  inFlight(now: number, into: InFlight): InFlight {
    into.block = into.throttled = into.review = into.logged = into.exempt = 0;
    for (const q of this.flows) if (now - q.born < T_END) into[q.out] += 1;
    for (const q of this.windows) if (now - q.born < TOKEN_ARRIVE) into[q.out] += 1;
    for (const q of this.decoys) if (now - q.born < TOKEN_ARRIVE) into[q.out] += 1;
    return into;
  }

  geo(): Geo {
    return geo(this.W, this.H);
  }

  // --- drawing helpers ---------------------------------------------------------------

  fontSize(): number {
    return Math.max(12, Math.min(17, this.W / 82));
  }

  text(s: string, x: number, y: number, o: { size?: number; weight?: number; color?: string; align?: CanvasTextAlign; base?: CanvasTextBaseline; mono?: boolean } = {}): void {
    const g = this.g;
    g.font = `${o.weight ?? 500} ${o.size ?? 14}px ${o.mono ? this.c.mono : this.c.font}`;
    g.fillStyle = o.color ?? this.c["ink-2"];
    g.textAlign = o.align ?? "left";
    g.textBaseline = o.base ?? "alphabetic";
    g.fillText(s, x, y);
  }

  line(x1: number, y1: number, x2: number, y2: number, color: string, width = 1, dash: number[] = []): void {
    const g = this.g;
    g.strokeStyle = color;
    g.lineWidth = width;
    g.setLineDash(dash);
    g.beginPath();
    g.moveTo(x1, y1);
    g.lineTo(x2, y2);
    g.stroke();
    g.setLineDash([]);
  }

  /** Squares are attack-labelled flows, circles benign, so truth never depends on colour. */
  shape(x: number, y: number, r: number, color: string, attack: boolean, alpha = 1): void {
    const g = this.g;
    g.globalAlpha = alpha;
    g.fillStyle = color;
    g.beginPath();
    if (attack) g.rect(x - r, y - r, 2 * r, 2 * r);
    else g.arc(x, y, r * 1.1, 0, Math.PI * 2);
    g.fill();
    g.globalAlpha = 1;
  }

  colorOf(out: Outcome): string {
    return { block: this.c.block, throttled: this.c.throttle, review: this.c.review, logged: this.c.logged, exempt: this.c.exempt }[out];
  }

  /** Fast lane: ruler, threshold bands and tick labels. */
  private drawFastLane(G: Geo, fs: number): void {
    const g = this.g;
    const c = this.c;
    this.text("Fast lane", G.x0, 22, { size: fs + 4, weight: 700, color: c.fast });
    this.text("XGBoost scores every flow. Height is its flood probability.", G.x0, 22 + fs + 5, { size: fs - 1 });
    g.globalAlpha = 0.07;
    g.fillStyle = c.block;
    g.fillRect(G.xR, yOf(G, 1), G.xG - G.xR, yOf(G, 0.85) - yOf(G, 1));
    g.fillStyle = c.review;
    g.fillRect(G.xR, yOf(G, 0.85), G.xG - G.xR, yOf(G, 0.5) - yOf(G, 0.85));
    g.globalAlpha = 1;
    for (const t of [0.85, 0.5]) this.line(G.xR, yOf(G, t), G.xG, yOf(G, t), c["ink-3"], 1, [5, 5]);
    this.line(G.xR, G.top, G.xR, G.bottom, c.fast, 3);
    for (const t of [0, 0.5, 0.85, 1]) {
      this.line(G.xR - 5, yOf(G, t), G.xR + 5, yOf(G, t), c.fast, 2);
      this.text(t.toFixed(2), G.xR + 9, yOf(G, t) + (t === 1 ? 4 : -5), { size: fs - 2, color: c.ink });
    }
  }

  /** Distribution of the newest scores, growing leftwards from the ruler. */
  private drawRecent(G: Geo): void {
    const g = this.g;
    const bins = this.bins;
    bins.fill(0);
    for (const p of this.recent) bins[Math.min(BIN_COUNT - 1, Math.floor(yFrac(p) * BIN_COUNT))]! += 1;
    let max = 1;
    for (const n of bins) if (n > max) max = n;
    const bh = (G.bottom - G.top) / BIN_COUNT;
    g.fillStyle = this.c.fast;
    g.globalAlpha = 0.28;
    for (let k = 0; k < BIN_COUNT; k++) {
      const n = bins[k]!;
      if (!n) continue;
      const w = Math.sqrt(n / max) * this.W * 0.07;
      g.fillRect(G.xR - w, G.bottom - (k + 1) * bh + 1, w, bh - 2);
    }
    g.globalAlpha = 1;
  }

  /** Policy gate and the four outcome rows, level with the bands that cause them. */
  private drawGate(G: Geo, fs: number): void {
    const g = this.g;
    const c = this.c;
    this.line(G.xG, G.top - 8, G.xG, this.H * 0.97, c.ink, 4);
    this.text("Policy gate", G.xG, 22, { size: fs + 4, weight: 700, color: c.ink, align: "center" });
    this.text("OPA rules decide", G.xG, 22 + fs + 5, { size: fs - 1, align: "center" });
    for (const r of ROWS) {
      const y = fyOf(G, r.at);
      const col = this.colorOf(r.key);
      g.fillStyle = col;
      g.globalAlpha = 0.13;
      g.fillRect(G.xO, y - G.rowH / 2, G.xEnd - G.xO, G.rowH);
      g.globalAlpha = 1;
      g.fillRect(G.xO, y - G.rowH / 2, 5, G.rowH);
      this.text(r.name, G.xO + 16, y - 2, { size: fs + 2, weight: 680, color: c.ink });
      this.text(r.rule, G.xO + 16, y + fs + 1, { size: fs - 2 });
    }
  }

  /** Flows: born at the left, cross the ruler at the height of their probability, pass
      the gate and settle in their outcome row. Each is also copied into the graph window. */
  private drawFlows(G: Geo, now: number): void {
    const c = this.c;
    let keep = 0;
    for (const q of this.flows) if (now - q.born < T_END) this.flows[keep++] = q;
    this.flows.length = keep;
    const trail = this.reduceMotion ? 0 : 3;
    for (const q of this.flows) {
      const age = now - q.born;
      if (age < 0) continue;
      const spawn = fyOf(G, 0.42 + jitter(q.i, 3) * 0.3);
      const yr = yOf(G, q.p) + jitter(q.i, 7) * 7;
      const yo = fyOf(G, rowOf(q.out).at) + jitter(q.i, 11) * G.rowH * 0.5;
      const col = age < T_GATE ? c.fast : this.colorOf(q.out);
      for (let k = trail; k >= 0; k--) {
        const t = age - k * 0.045;
        if (t < 0) continue;
        let x: number;
        let y: number;
        if (t < T_RULER) {
          const u = t / T_RULER;
          x = lerp(G.x0, G.xR, u);
          y = lerp(spawn, yr, ease(u));
        } else if (t < T_GATE) {
          x = lerp(G.xR, G.xG, (t - T_RULER) / (T_GATE - T_RULER));
          y = yr;
        } else {
          const u = clamp01((t - T_GATE) / (T_END - T_GATE));
          x = lerp(G.xG, G.xO + 10, u);
          y = lerp(yr, yo, ease(u));
        }
        this.shape(x, y, 4.6 - k * 0.7, col, q.attack, k ? 0.35 - k * 0.08 : 1);
      }
      if (age < 0.7) {
        const u = ease(age / 0.7);
        const b = G.box;
        const tx = b.x + b.w * (0.5 + jitter(q.i, 5) * 0.9);
        this.shape(lerp(G.x0, tx, u), lerp(spawn, b.y, u * u), 2.4, c.graph, q.attack, 0.65);
      }
    }
  }

  /** Graph lane: the open window's slots fill with flows until the window closes. */
  private drawWindowBox(G: Geo, fs: number, now: number): void {
    const g = this.g;
    const c = this.c;
    const b = G.box;
    this.text("Graph lane", G.x0, b.y - 8, { size: fs + 4, weight: 700, color: c.graph });
    const flash = this.reduceMotion ? 0 : clamp01(1 - (now - this.flashAt) / 0.6);
    g.strokeStyle = c.graph;
    g.lineWidth = 2 + flash * 4;
    g.strokeRect(b.x, b.y, b.w, b.h);
    const cols = 25;
    const rows = WINDOW_SLOTS / cols;
    const cw = (b.w - 10) / cols;
    const ch = (b.h - 10) / rows;
    for (let k = 0; k < WINDOW_SLOTS; k++) {
      g.fillStyle = k < this.pending ? c.graph : c.raised;
      g.fillRect(b.x + 5 + (k % cols) * cw + 1, b.y + 5 + Math.floor(k / cols) * ch + 1, cw - 2, ch - 2);
    }
    this.text("2 s window", G.x0, b.y + b.h / 2 - 2, { size: fs - 1 });
    this.text(`${this.pending} flows`, G.x0, b.y + b.h / 2 + fs + 2, { size: fs + 1, weight: 680, color: c.ink });
    if (this.lastWindow) {
      const w = this.lastWindow;
      this.text(`Last window: ${w.label.replace(/_/g, " ")} ${(w.confidence * 100).toFixed(0)}%`, b.x + b.w, b.y - 8,
        { size: fs, weight: 640, color: c.ink, align: "right" });
    }
  }

  /** A verdict token travels from its lane to the gate, then settles in its outcome row. */
  private drawToken(G: Geo, age: number, x: number, y: number, out: Outcome, color: string, diamond: boolean): void {
    if (age < 0) return;
    const g = this.g;
    const yo = fyOf(G, rowOf(out).at);
    let px: number;
    let py: number;
    if (age < 1.1) {
      px = lerp(x, G.xG, ease(age / 1.1));
      py = y;
    } else {
      const u = ease(clamp01((age - 1.1) / 0.8));
      px = lerp(G.xG, G.xO + 8, u);
      py = lerp(y, yo, u);
    }
    const col = age < 1.1 ? color : this.colorOf(out);
    const r = diamond ? 12 : 10;
    g.save();
    g.translate(px, py);
    if (diamond) g.rotate(Math.PI / 4);
    g.shadowColor = col;
    g.shadowBlur = 18;
    g.fillStyle = col;
    g.fillRect(-r, -r, 2 * r, 2 * r);
    g.restore();
  }

  private drawWindowTokens(G: Geo, now: number): void {
    let keep = 0;
    for (const q of this.windows) if (now - q.born < WIN_LIFE) this.windows[keep++] = q;
    this.windows.length = keep;
    const b = G.box;
    for (const q of this.windows) this.drawToken(G, now - q.born, b.x + b.w, b.y + b.h / 2, q.out, this.c.graph, false);
  }

  /** Honeypot lane: sessions skip both models but not the policy. */
  private drawDecoys(G: Geo, fs: number, now: number): void {
    const c = this.c;
    this.line(G.x0 + 150, G.yD, G.xG, G.yD, c.decoy, 2, [2, 7]);
    this.text("Honeypot", G.x0, G.yD + 5, { size: fs + 2, weight: 700, color: c.decoy });
    this.text("skips both models, not the policy", G.xG - 12, G.yD - 7, { size: fs - 2, align: "right" });
    let keep = 0;
    for (const q of this.decoys) if (now - q.born < DECOY_LIFE) this.decoys[keep++] = q;
    this.decoys.length = keep;
    for (const q of this.decoys) this.drawToken(G, now - q.born, G.x0 + 150, G.yD, q.out, c.decoy, true);
  }

  // --- frame ---------------------------------------------------------------------------

  draw(now: number): void {
    this.g.clearRect(0, 0, this.W, this.H);
    if (!this.W || !this.H) return;
    const G = this.geo();
    const fs = this.fontSize();
    this.drawFastLane(G, fs);
    this.drawRecent(G);
    this.drawGate(G, fs);
    this.drawFlows(G, now);
    this.drawWindowBox(G, fs, now);
    this.drawWindowTokens(G, now);
    this.drawDecoys(G, fs, now);
    void now;
  }

  get context(): CanvasRenderingContext2D {
    return this.g;
  }
}
