import { useEffect, useRef, useState } from "react";
import { useCanvasSize } from "../hooks/useCanvasSize";
import { fyOf, geo, ROWS } from "../stage/geometry";
import { Stage, type InFlight } from "../stage/stage";
import { useApp } from "../store/app";
import type { Outcome, RunViewState } from "../store/types";

/** Flows of one tick are spread over this many seconds. */
const SPREAD = 0.1;
/** More flows than this at once (a reload, a large batch): only the newest CATCH_UP spawn. */
const LARGE_BATCH = 120;
const CATCH_UP = 40;

type Counts = Record<Exclude<Outcome, "exempt">, number>;
const ZERO: Counts = { block: 0, throttled: 0, review: 0, logged: 0 };

/** Feeds new flows, windows and honeypot sessions from the store into the stage. */
class Feeder {
  runId: string | null = null;
  lastFlow = -1;
  windows = 0;
  decoys = 0;

  constructor(private readonly stage: Stage) {}

  sync(run: RunViewState, now: number, initial: boolean): void {
    const stage = this.stage;
    if (run.runId !== this.runId) {
      stage.reset();
      this.runId = run.runId;
      this.lastFlow = -1;
      this.windows = 0;
      this.decoys = 0;
    }
    const fresh = run.flows.filter((f) => f.i > this.lastFlow);
    if (fresh.length) {
      this.lastFlow = fresh[fresh.length - 1]!.i;
      const spawn = initial || fresh.length > LARGE_BATCH ? fresh.slice(-CATCH_UP) : fresh;
      spawn.forEach((f, k) => stage.addFlow(f, now + (k / spawn.length) * SPREAD));
    }
    stage.setRecent(run.flows.map((f) => f.p_flood));
    let windowed = 0;
    for (const w of run.windows) windowed += w.flows;
    stage.pending = Math.max(0, run.flowCount - windowed);
    for (let k = this.windows; k < run.windows.length; k++) {
      const w = run.windows[k]!;
      if (initial) stage.lastWindow = { label: w.label, confidence: w.confidence };
      else stage.addWindow(w, now);
    }
    this.windows = run.windows.length;
    if (!initial) for (let k = this.decoys; k < run.decoys.length; k++) stage.addDecoy(run.decoys[k]!, now);
    this.decoys = run.decoys.length;
  }
}

export function StageView() {
  const { ref, size } = useCanvasSize();
  const stageRef = useRef<Stage | null>(null);
  const projector = useApp((s) => s.projector);
  const [counts, setCounts] = useState<Counts>(ZERO);

  useEffect(() => {
    const canvas = ref.current;
    if (!canvas) return;
    const stage = new Stage(canvas);
    stageRef.current = stage;
    const motion = window.matchMedia("(prefers-reduced-motion: reduce)");
    stage.reduceMotion = motion.matches;
    const onMotion = () => (stage.reduceMotion = motion.matches);
    motion.addEventListener("change", onMotion);

    const feeder = new Feeder(stage);
    feeder.sync(useApp.getState().run, performance.now() / 1000, true);
    const unsubscribe = useApp.subscribe((state, previous) => {
      if (state.run !== previous.run) feeder.sync(state.run, performance.now() / 1000, false);
    });

    const inflight: InFlight = { block: 0, throttled: 0, review: 0, logged: 0, exempt: 0 };
    let shown: Counts = ZERO;
    let frame = 0;
    const loop = (ms: number) => {
      const now = ms / 1000;
      stage.draw(now);
      // Only update React when a number changes, never once per frame.
      const outcomes = useApp.getState().run.outcomes;
      stage.inFlight(now, inflight);
      const next: Counts = {
        block: Math.max(0, outcomes.block - inflight.block),
        throttled: Math.max(0, outcomes.throttled - inflight.throttled),
        review: Math.max(0, outcomes.review - inflight.review),
        logged: Math.max(0, outcomes.logged - inflight.logged),
      };
      if (next.block !== shown.block || next.throttled !== shown.throttled || next.review !== shown.review || next.logged !== shown.logged) {
        shown = next;
        setCounts(next);
      }
      frame = requestAnimationFrame(loop);
    };
    frame = requestAnimationFrame(loop);
    return () => {
      cancelAnimationFrame(frame);
      unsubscribe();
      motion.removeEventListener("change", onMotion);
      stageRef.current = null;
    };
  }, [ref]);

  useEffect(() => {
    stageRef.current?.resize(size.width, size.height);
  }, [size]);

  useEffect(() => {
    stageRef.current?.readTheme();
  }, [projector]);

  const G = geo(size.width, size.height);
  return (
    <div className="stage" data-testid="stage">
      <canvas
        ref={ref}
        role="img"
        aria-label="Flows crossing the fast lane ruler at the height of their flood probability, passing the policy gate and settling in their outcome row; graph windows and honeypot sessions travel their own lanes"
      />
      {size.height > 0 &&
        ROWS.map((r) => (
          <span
            key={r.key}
            className="rowcount"
            data-testid={`count-${r.key}`}
            aria-label={`${r.name}: ${counts[r.key]}`}
            style={{ top: fyOf(G, r.at), right: 32, fontSize: Math.min(40, G.rowH * 0.68) }}
          >
            {counts[r.key]}
          </span>
        ))}
    </div>
  );
}
