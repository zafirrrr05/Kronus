/* FROZEN acceptance test for stage/geometry.ts (port of design/src/stage.js) */
import { describe, expect, it } from "vitest";
import { outcomeOf, ROWS, T_END, T_GATE, T_RULER, yFrac } from "../stage/geometry";

describe("stage geometry", () => {
  it("maps probability to height with the documented stretched bands", () => {
    expect(yFrac(0)).toBe(0);
    expect(yFrac(0.5)).toBeCloseTo(0.4, 9);
    expect(yFrac(0.85)).toBeCloseTo(0.68, 9);
    expect(yFrac(1)).toBeCloseTo(1, 9);
    let last = -1;
    for (let p = 0; p <= 1.00001; p += 0.001) { const y = yFrac(Math.min(p, 1)); expect(y).toBeGreaterThanOrEqual(last); last = y; }
  });
  it("names outcomes from the policy decision", () => {
    expect(outcomeOf("block", "confidence_above_threshold")).toBe("block");
    expect(outcomeOf("throttled", "circuit_breaker_exceeded")).toBe("throttled");
    expect(outcomeOf("dry_run", "gray_zone")).toBe("review");
    expect(outcomeOf("dry_run", "below_gray_zone")).toBe("logged");
    expect(outcomeOf("dry_run", "window_already_resolved")).toBe("logged");
    expect(outcomeOf("allowlist_exempt", "on_allowlist")).toBe("exempt");
  });
  it("places outcome rows level with their bands", () => {
    const at = Object.fromEntries(ROWS.map((r) => [r.key, r.at]));
    expect(at.block).toBeGreaterThan(0.68);
    expect(at.throttled).toBeGreaterThan(0.68);
    expect(at.block!).toBeGreaterThan(at.throttled!);
    expect(at.review).toBeGreaterThan(0.4);
    expect(at.review).toBeLessThan(0.68);
    expect(at.logged).toBeLessThan(0.4);
  });
  it("keeps the particle timeline in order", () => {
    expect(0).toBeLessThan(T_RULER);
    expect(T_RULER).toBeLessThan(T_GATE);
    expect(T_GATE).toBeLessThan(T_END);
  });
});
