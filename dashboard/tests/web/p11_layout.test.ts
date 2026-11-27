/* FROZEN acceptance test for graph/layout.ts (port of design/src/graph.js) */
import { describe, expect, it } from "vitest";
import { components, layout, topFanOut } from "../graph/layout";
import { live, ofType } from "./helpers";

const windows = ofType(live, "window").map((m) => m.data);

describe("window graph layout", () => {
  it.each(windows.map((w) => [w.index, w] as const))("places every host of window %i apart from the others", (_i, w) => {
    const pos = layout(w.nodes, w.edges, 1.6);
    expect(pos.size).toBe(w.nodes.length);
    const points = [...pos.values()];
    for (let a = 0; a < points.length; a++)
      for (let b = a + 1; b < points.length; b++)
        expect(Math.hypot(points[a]![0] - points[b]![0], points[a]![1] - points[b]![1])).toBeGreaterThan(4);
  });
  it("is deterministic", () => {
    const w = windows[3]!;
    expect([...layout(w.nodes, w.edges, 1.6)]).toEqual([...layout(w.nodes, w.edges, 1.6)]);
  });
  it("splits a window into connected components, largest first", () => {
    const w = windows[0]!;
    const parts = components(w.nodes, w.edges);
    expect(parts.flat().sort()).toEqual(w.nodes.map((n) => n.id).sort());
    for (let k = 1; k < parts.length; k++) expect(parts[k - 1]!.length).toBeGreaterThanOrEqual(parts[k]!.length);
  });
  it("finds the host that contacts the most others", () => {
    for (const w of windows) {
      const counts = new Map<string, number>();
      for (const e of w.edges) counts.set(e.src, (counts.get(e.src) ?? 0) + 1);
      expect(topFanOut(w.edges)!.count).toBe(Math.max(...counts.values()));
    }
    expect(topFanOut([])).toBeNull();
  });
});
