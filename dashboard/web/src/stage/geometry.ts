/* Geometry and timing of the stage (port of design/src/stage.js). Pure functions only;
   the drawing code reads them. "The policy is the layout": a flow's height at the fast-lane
   ruler is its calibrated flood probability, and the policy thresholds are lines in space. */
import type { Outcome } from "../store/types";

export { outcomeOf } from "../lib/outcome";

/** Seconds after a particle is born: reaches the ruler, passes the gate, settles. */
export const T_RULER = 0.9;
export const T_GATE = 1.35;
export const T_END = 1.85;
/** Lifetimes of the window verdict token and the honeypot token. */
export const WIN_LIFE = 2.4;
export const DECOY_LIFE = 2.6;
/** A verdict token reaches its outcome row at this age. */
export const TOKEN_ARRIVE = 1.9;
export const WINDOW_SLOTS = 100;

export const ease = (u: number) => (u < 0.5 ? 2 * u * u : 1 - Math.pow(-2 * u + 2, 2) / 2);
export const lerp = (a: number, b: number, u: number) => a + (b - a) * u;
export const clamp01 = (u: number) => Math.max(0, Math.min(1, u));

/** Deterministic jitter in [-0.5, 0.5) from the flow index (no random numbers). */
export const jitter = (i: number, k: number) => ((Math.imul(i + 1, 2654435761) >>> 0) * k % 1000) / 1000 - 0.5;

/** Piecewise vertical scale: the decision bands (0.50 to 0.85, 0.85 to 1) get more room.
    The ruler's tick labels make the stretch visible. */
export function yFrac(p: number): number {
  if (p < 0.5) return p * 0.8;
  if (p < 0.85) return 0.4 + ((p - 0.5) / 0.35) * 0.28;
  return 0.68 + ((p - 0.85) / 0.15) * 0.32;
}

export interface Row {
  key: Exclude<Outcome, "exempt">;
  name: string;
  rule: string;
  /** Height of the row as a fraction of the ruler, level with the band that causes it. */
  at: number;
  token: string;
}

export const ROWS: Row[] = [
  { key: "block", name: "Blocked", rule: "p ≥ 0.85", at: 0.93, token: "block" },
  { key: "throttled", name: "Throttled", rule: "block limit reached", at: 0.745, token: "throttle" },
  { key: "review", name: "Held for review", rule: "0.50 to 0.85", at: 0.54, token: "review" },
  { key: "logged", name: "Logged only", rule: "below 0.50, or no action", at: 0.2, token: "logged" },
];

/** Where an outcome settles. An allowlist exemption (never produced with the empty
    allowlist this demo runs) would settle on the logged row. */
export function rowOf(out: Outcome): Row {
  return ROWS.find((r) => r.key === out) ?? ROWS[3]!;
}

export interface Geo {
  W: number;
  H: number;
  top: number;
  bottom: number;
  x0: number;
  xR: number;
  xG: number;
  xO: number;
  xEnd: number;
  box: { x: number; y: number; w: number; h: number };
  yD: number;
  rowH: number;
}

/** Layout of the stage in CSS pixels for a canvas of W x H. */
export function geo(W: number, H: number): Geo {
  const top = 52;
  const bottom = H * 0.68;
  return {
    W, H, top, bottom,
    x0: 18, xR: W * 0.33, xG: W * 0.6, xO: W * 0.665, xEnd: W - 18,
    box: { x: W * 0.17, y: H * 0.735, w: W * 0.3, h: H * 0.155 },
    yD: H * 0.945,
    rowH: Math.min(58, (bottom - top) * 0.17),
  };
}

/** Height on the ruler for probability p. */
export const yOf = (G: Geo, p: number) => G.bottom - yFrac(p) * (G.bottom - G.top);
/** Height for a fraction of the ruler. */
export const fyOf = (G: Geo, f: number) => G.bottom - f * (G.bottom - G.top);
