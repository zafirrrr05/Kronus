import { describe, expect, it } from "vitest";
import type { StreamMessage } from "../contract";
import { RECONNECT_MS, RunStream, type ConnectionStatus, type EventSourceLike, type StreamDeps } from "./stream";

class FakeSource implements EventSourceLike {
  readyState = 0;
  closed = false;
  onopen: EventSourceLike["onopen"] = null;
  onmessage: EventSourceLike["onmessage"] = null;
  onerror: EventSourceLike["onerror"] = null;
  constructor(readonly url: string) {}
  close() {
    this.closed = true;
    this.readyState = 2;
  }
  send(message: StreamMessage) {
    this.onmessage?.call(this, new MessageEvent("message", { data: JSON.stringify(message) }));
  }
  drop() {
    this.readyState = 2;
    this.onerror?.call(this, new Event("error"));
  }
}

function harness() {
  const sources: FakeSource[] = [];
  const frames: (() => void)[] = [];
  const timers: { callback: () => void; ms: number }[] = [];
  const deps: StreamDeps = {
    open: (url) => {
      const source = new FakeSource(url);
      sources.push(source);
      return source;
    },
    frame: (callback) => frames.push(callback),
    cancelFrame: () => undefined,
    later: (callback, ms) => timers.push({ callback, ms }),
    cancelLater: () => undefined,
  };
  const batches: StreamMessage[][] = [];
  const statuses: ConnectionStatus[] = [];
  const stream = new RunStream("r1", (b) => batches.push(b), (s) => statuses.push(s), deps);
  const runFrames = () => frames.splice(0).forEach((f) => f());
  return { sources, timers, batches, statuses, stream, runFrames };
}

const state = (seq: number, value: "running" | "stopped"): StreamMessage =>
  ({ seq, run_id: "r1", type: "run_state", data: { state: value, speed: 20 } }) as StreamMessage;

describe("run stream", () => {
  it("hands messages over in one batch per frame", () => {
    const h = harness();
    h.stream.start(0);
    h.sources[0]!.send(state(1, "running"));
    h.sources[0]!.send(state(2, "running"));
    expect(h.batches).toEqual([]);
    h.runFrames();
    expect(h.batches.map((b) => b.map((m) => m.seq))).toEqual([[1, 2]]);
  });

  it("closes on a terminal state so the browser does not reconnect", () => {
    const h = harness();
    h.stream.start(0);
    h.sources[0]!.send(state(1, "stopped"));
    expect(h.sources[0]!.closed).toBe(true);
    h.runFrames();
    expect(h.statuses.at(-1)).toBe("closed");
    expect(h.timers).toEqual([]);
  });

  it("reconnects after an unexpected loss from the last message it saw", () => {
    const h = harness();
    h.stream.start(0);
    h.sources[0]!.send(state(1, "running"));
    h.sources[0]!.send(state(2, "running"));
    h.sources[0]!.drop();
    expect(h.statuses.at(-1)).toBe("reconnecting");
    expect(h.timers[0]!.ms).toBe(RECONNECT_MS);
    h.timers[0]!.callback();
    expect(h.sources[1]!.url).toBe("/api/runs/r1/stream?after=2");
    h.sources[1]!.send(state(2, "running"));
    h.sources[1]!.send(state(3, "running"));
    h.runFrames();
    expect(h.batches.flat().map((m) => m.seq)).toEqual([1, 2, 3]);
  });

  it("stops for good when closed", () => {
    const h = harness();
    h.stream.start(0);
    h.stream.close();
    h.sources[0]!.drop();
    expect(h.timers).toEqual([]);
    expect(h.sources).toHaveLength(1);
  });
});
