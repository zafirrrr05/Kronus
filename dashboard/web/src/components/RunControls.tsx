import { api, messageOf } from "../api/client";
import type { Control } from "../contract";
import { STATE_NAMES } from "../lib/format";
import { useApp } from "../store/app";

const LIVE_SPEEDS = [5, 10, 20, 50, 100, 200];
const BENCH_SPEEDS = [0.5, 1, 2, 5, 10, 20];

/** Sends one control command. The buttons show the server's state (from run_state
    messages), never an assumed success; a refusal is shown in the toast. */
export async function sendControl(body: Control): Promise<void> {
  const { run, showToast } = useApp.getState();
  if (!run.runId) return;
  try {
    await api.control(run.runId, body);
  } catch (e) {
    showToast(messageOf(e));
  }
}

export function RunControls() {
  const runId = useApp((s) => s.run.runId);
  const started = useApp((s) => s.run.started);
  const runState = useApp((s) => s.run.runState);
  const speed = useApp((s) => s.run.speed);
  const projector = useApp((s) => s.projector);
  const toggleProjector = useApp((s) => s.toggleProjector);
  const drawerOpen = useApp((s) => s.drawerOpen);
  const setDrawer = useApp((s) => s.setDrawer);
  const live = started?.mode === "live";
  // A new run that has not reported its state yet is running: allow Pause straight away.
  const canPause = runState === "running" || runState === "paused" || runState === null;
  const speeds = live ? LIVE_SPEEDS : BENCH_SPEEDS;
  const options = speeds.includes(speed) || !speed ? speeds : [...speeds, speed].sort((a, b) => a - b);
  return (
    <div className="controls">
      {runId && started && (
        <>
          <span className="runstate" data-testid="run-state" data-state={runState ?? "running"} role="status">
            {STATE_NAMES[runState ?? "running"] ?? runState}
          </span>
          <button
            type="button"
            className="btn"
            data-testid="pause"
            disabled={!canPause}
            onClick={() => void sendControl({ action: runState === "paused" ? "resume" : "pause", value: null })}
          >
            {runState === "paused" ? "Resume" : "Pause"}
          </button>
          <button
            type="button"
            className="btn"
            data-testid="step"
            disabled={runState !== "paused"}
            title="One more flow (or one more item per lane) while paused"
            onClick={() => void sendControl({ action: "step", value: null })}
          >
            Step
          </button>
          <select
            className="btn"
            data-testid="speed"
            aria-label={live ? "Replay speed in flows per second" : "Reveal speed"}
            value={String(speed)}
            disabled={runState === "stopped" || runState === "finished" || runState === "error"}
            onChange={(e) => void sendControl({ action: "speed", value: Number(e.target.value) })}
          >
            {options.map((v) => (
              <option key={v} value={String(v)}>
                {live ? `${v} flows/s` : `${v}× reveal`}
              </option>
            ))}
          </select>
          {live && (
            <button type="button" className="btn" data-testid="honeypot-open" aria-expanded={drawerOpen} onClick={() => setDrawer(!drawerOpen)}>
              Honeypot
            </button>
          )}
        </>
      )}
      <button type="button" className="btn" title="Projector theme (P)" aria-pressed={projector} onClick={toggleProjector}>
        Projector
      </button>
    </div>
  );
}
