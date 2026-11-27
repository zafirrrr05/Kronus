/* FROZEN acceptance test for store/reduce.ts and lib/format.ts */
import { describe, expect, it } from "vitest";
import type { StreamMessage } from "../contract";
import { clock, pct } from "../lib/format";
import { initialState, reduce } from "../store/reduce";
import { BINS, FLOW_LIMIT, WINDOW_GRAPH_LIMIT, type RunViewState } from "../store/types";
import { bench, deepFreeze, live, ofType } from "./helpers";

const run = (list: StreamMessage[], from: RunViewState = initialState()) => list.reduce(reduce, from);
const final = run(live);
const ticks = ofType(live, "tick");
const total = ofType(live, "run_started")[0]!.data.total_events;

describe("live stream", () => {
  it("tracks identity and position", () => {
    expect(final.runId).toBe(live[0]!.run_id);
    expect(final.lastSeq).toBe(live.at(-1)!.seq);
    expect(final.started?.mode).toBe("live");
    expect(final.runState).toBe(ofType(live, "run_state").at(-1)!.data.state);
    expect(final.chapters).toHaveLength(ofType(live, "chapter").length);
    expect(final.chapter?.id).toBe("lull");
  });
  it("keeps a bounded flow list and an exact count", () => {
    expect(final.flowCount).toBe(total);
    expect(final.flows).toHaveLength(FLOW_LIMIT);
    expect(final.flows.at(-1)!.i).toBe(total - 1);
    expect(final.flows[0]!.i).toBe(total - FLOW_LIMIT);
    expect(final.tick?.flows).toEqual([]);
    expect(final.tick?.processed).toBe(ticks.at(-1)!.data.processed);
  });
  it("derives outcome counts from the policy's action counts", () => {
    const want = { block: 0, throttled: 0, review: 0, logged: 0, exempt: 0 };
    for (const [key, n] of Object.entries(ticks.at(-1)!.data.actions)) {
      const [action, reason] = key.split(":");
      if (action === "block") want.block += n;
      else if (action === "throttled") want.throttled += n;
      else if (action === "allowlist_exempt") want.exempt += n;
      else if (reason === "gray_zone") want.review += n;
      else want.logged += n;
    }
    expect(final.outcomes).toEqual(want);
    expect(want.block).toBeGreaterThan(0);
  });
  it("keeps every window but only the newest graphs", () => {
    const windows = ofType(live, "window");
    expect(final.windows.map((w) => w.index)).toEqual(windows.map((w) => w.data.index));
    const withGraph = final.windows.filter((w) => w.edges.length > 0);
    expect(withGraph).toHaveLength(WINDOW_GRAPH_LIMIT);
    expect(withGraph.at(-1)!.edges).toEqual(windows.at(-1)!.data.edges);
  });
  it("records the honeypot, corrections and drift", () => {
    expect(final.decoys).toHaveLength(ofType(live, "decoy").length);
    expect(final.corrections).toHaveLength(ofType(live, "correction").length);
    expect(final.drift?.available).toBe(true);
    expect(final.finished?.state).toBeDefined();
    expect(final.error).toBeNull();
  });
  it("is pure and ignores replayed messages", () => {
    let state = initialState();
    for (const m of live.slice(0, 120)) state = reduce(deepFreeze(state), m);
    const again = run(live.slice(40, 120), deepFreeze(state));
    expect(again).toBe(state);
    expect(run([...live, ...live.slice(-30)])).toEqual(final);
  });
  it("resets when a different run starts", () => {
    const next = { ...bench[0]!, run_id: "another" } as StreamMessage;
    const state = reduce(final, next);
    expect(state.runId).toBe("another");
    expect(state.flowCount).toBe(0);
    expect(state.windows).toEqual([]);
    expect(state.lastSeq).toBe(next.seq);
  });
  it("stores run errors", () => {
    const message: StreamMessage = { seq: final.lastSeq + 1, run_id: final.runId!, type: "run_error", data: { message: "boom", hint: null } };
    expect(reduce(final, message).error?.message).toBe("boom");
  });
});

describe("benchmark stream", () => {
  const state = run(bench);
  it.each(["bouncer", "detective"] as const)("fills the %s lane", (lane) => {
    const items = ofType(bench, "bench_tick").filter((m) => m.data.lane === lane).flatMap((m) => m.data.items);
    const l = state.bench[lane];
    expect(l.total).toBe(items.length);
    expect(l.revealed).toBe(items.length);
    expect(l.hist.attack).toHaveLength(BINS);
    const sum = (a: number[]) => a.reduce((x, y) => x + y, 0);
    expect(sum(l.hist.attack)).toBe(items.filter((i) => i.truth === 1).length);
    expect(sum(l.hist.benign)).toBe(items.filter((i) => i.truth === 0).length);
    expect(l.done).toEqual(ofType(bench, "bench_done").find((m) => m.data.lane === lane)!.data);
  });
});

describe("formatting", () => {
  it("never turns a missing value into a number", () => {
    expect(pct(null)).toBe("–");
    expect(pct(undefined)).toBe("–");
    expect(pct(0)).toBe("0.0%");
    expect(pct(0.8536, 1)).toBe("85.4%");
    expect(pct(1, 0)).toBe("100%");
  });
  it("shows time to live as minutes and seconds", () => {
    expect(clock(896.96)).toBe("14:56");
    expect(clock(5)).toBe("0:05");
    expect(clock(-3)).toBe("0:00");
  });
});
