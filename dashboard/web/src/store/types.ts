/* FROZEN: part of the spec. The reducer in store/reduce.ts must produce exactly
   this shape; dashboard/tests/web/p07_reduce.test.ts checks it. */
import type {
  BenchDone, Chapter, CorrectionEvent, Decoy, Drift, FlowMark, GraphWindow, Lane,
  RunError, RunFinished, RunStarted, RunState, StreamMessage, Tally, Tick,
} from "../contract";

export type Outcome = "block" | "throttled" | "review" | "logged" | "exempt";

/** Newest flows kept in memory. */
export const FLOW_LIMIT = 400;
/** Only the newest windows keep their nodes and edges (older ones hold empty arrays). */
export const WINDOW_GRAPH_LIMIT = 3;
/** Score histogram bins over 0..1; a score of 1 goes in the last bin. */
export const BINS = 40;

export interface BenchLane {
  revealed: number;
  total: number;
  tally: Tally | null;
  hist: { attack: number[]; benign: number[] };
  done: BenchDone | null;
}

export interface RunViewState {
  runId: string | null;
  lastSeq: number;
  started: RunStarted | null;
  runState: RunState | null;
  speed: number;
  chapters: Chapter[];               // in arrival order
  chapter: Chapter | null;           // newest
  tick: Tick | null;                 // newest tick, with `flows` emptied
  flows: FlowMark[];                 // newest FLOW_LIMIT, oldest first
  flowCount: number;                 // every flow ever received
  windows: GraphWindow[];            // every window, oldest first
  outcomes: Record<Outcome, number>; // derived from tick.actions
  decoys: Decoy[];
  corrections: CorrectionEvent[];
  drift: Drift | null;
  bench: Record<Lane, BenchLane>;
  finished: RunFinished | null;
  error: RunError | null;
}

export interface ReducerModule {
  initialState(): RunViewState;
  /** Pure. Ignores messages with seq <= lastSeq of the same run. A `run_started`
      with a different run_id resets everything. */
  reduce(state: RunViewState, message: StreamMessage): RunViewState;
}
