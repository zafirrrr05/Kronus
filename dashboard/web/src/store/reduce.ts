/* The pure reducer from stream messages to what the screens show.
   Never mutates its input; a message already applied returns the same object. */
import type { Lane, StreamMessage } from "../contract";
import { outcomeOf } from "../lib/outcome";
import { BINS, FLOW_LIMIT, WINDOW_GRAPH_LIMIT, type BenchLane, type Outcome, type RunViewState } from "./types";

const emptyLane = (): BenchLane => ({
  revealed: 0,
  total: 0,
  tally: null,
  hist: { attack: new Array<number>(BINS).fill(0), benign: new Array<number>(BINS).fill(0) },
  done: null,
});

const noOutcomes = (): Record<Outcome, number> => ({ block: 0, throttled: 0, review: 0, logged: 0, exempt: 0 });

export function initialState(): RunViewState {
  return {
    runId: null,
    lastSeq: 0,
    started: null,
    runState: null,
    speed: 0,
    chapters: [],
    chapter: null,
    tick: null,
    flows: [],
    flowCount: 0,
    windows: [],
    outcomes: noOutcomes(),
    decoys: [],
    corrections: [],
    drift: null,
    bench: { bouncer: emptyLane(), detective: emptyLane() } as Record<Lane, BenchLane>,
    finished: null,
    error: null,
  };
}

export function reduce(state: RunViewState, message: StreamMessage): RunViewState {
  let base = state;
  if (message.type === "run_started" && message.run_id !== state.runId) {
    base = { ...initialState(), runId: message.run_id };
  } else if (message.run_id !== state.runId) {
    return state; // another run's message, or nothing has started yet
  } else if (message.seq <= state.lastSeq) {
    return state; // already applied
  }
  const next = apply(base, message);
  return { ...next, lastSeq: message.seq };
}

function apply(state: RunViewState, message: StreamMessage): RunViewState {
  switch (message.type) {
    case "run_started":
      return { ...state, started: message.data };
    case "run_state":
      return { ...state, runState: message.data.state, speed: message.data.speed };
    case "chapter":
      return { ...state, chapters: [...state.chapters, message.data], chapter: message.data };
    case "tick": {
      const tick = message.data;
      const flows = tick.flows.length ? [...state.flows, ...tick.flows].slice(-FLOW_LIMIT) : state.flows;
      return {
        ...state,
        tick: { ...tick, flows: [] },
        flows,
        flowCount: state.flowCount + tick.flows.length,
        outcomes: outcomesOf(tick.actions),
      };
    }
    case "window": {
      const windows = [...state.windows, message.data];
      // Only the newest windows keep their graph; older ones are listed without it.
      const old = windows.length - 1 - WINDOW_GRAPH_LIMIT;
      const stale = old >= 0 ? windows[old] : undefined;
      if (stale && (stale.nodes.length || stale.edges.length)) {
        windows[old] = { ...stale, nodes: [], edges: [] };
      }
      return { ...state, windows };
    }
    case "decoy":
      return { ...state, decoys: [...state.decoys, message.data] };
    case "correction":
      return { ...state, corrections: [...state.corrections, message.data] };
    case "drift":
      return { ...state, drift: message.data };
    case "run_finished":
      return { ...state, finished: message.data };
    case "run_error":
      return { ...state, error: message.data };
    case "bench_tick": {
      const tick = message.data;
      const lane = state.bench[tick.lane];
      const attack = [...lane.hist.attack];
      const benign = [...lane.hist.benign];
      for (const item of tick.items) {
        const bin = Math.min(BINS - 1, Math.floor(item.score * BINS));
        if (item.truth === 1) attack[bin] = (attack[bin] ?? 0) + 1;
        else benign[bin] = (benign[bin] ?? 0) + 1;
      }
      const next: BenchLane = { ...lane, revealed: tick.revealed, total: tick.total, tally: tick.tally, hist: { attack, benign } };
      return { ...state, bench: { ...state.bench, [tick.lane]: next } };
    }
    case "bench_done": {
      const done = message.data;
      return { ...state, bench: { ...state.bench, [done.lane]: { ...state.bench[done.lane], done } } };
    }
    default:
      return state;
  }
}

/** Outcome counts from the policy's cumulative "action:reason" counts. */
export function outcomesOf(actions: Record<string, number>): Record<Outcome, number> {
  const counts = noOutcomes();
  for (const [key, n] of Object.entries(actions)) {
    const [action = "", reason] = key.split(":");
    counts[outcomeOf(action, reason)] += n;
  }
  return counts;
}
