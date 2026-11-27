/* The presenter's actions on a live run. Every result is what the server answered. */
import { api, messageOf } from "../api/client";
import { num } from "../lib/format";
import { liveActionsAvailable, useApp } from "../store/app";

function liveRunId(): string | null {
  const { run } = useApp.getState();
  return run.runId && liveActionsAvailable(run) ? run.runId : null;
}

/** Marks a block a false positive. The server releases it and logs the correction. */
export async function release(ip: string): Promise<void> {
  const runId = liveRunId();
  const { showToast } = useApp.getState();
  if (!runId) return;
  try {
    const event = await api.correction(runId, { target_ip: ip, is_false_positive: true, operator: "presenter" });
    showToast(
      event.still_blocked
        ? `Correction logged for ${ip}, but it is still blocked.`
        : `Released ${ip}: marked a false positive and logged as a correction.`,
    );
  } catch (e) {
    showToast(messageOf(e));
  }
}

export async function verifyChain(): Promise<void> {
  const runId = liveRunId();
  const { showToast, markBroken } = useApp.getState();
  if (!runId) return;
  try {
    const r = await api.verify(runId);
    markBroken(null);
    showToast(
      r.intact
        ? `Chain intact: ${num(r.entries)} entries checked in ${r.took_ms.toFixed(0)} ms`
        : `Chain broken at entry ${r.broken_at_index ?? "?"} of ${num(r.entries)}.`,
    );
  } catch (e) {
    showToast(messageOf(e));
  }
}

export async function tamperCopy(): Promise<void> {
  const runId = liveRunId();
  const { showToast, markBroken } = useApp.getState();
  if (!runId) return;
  try {
    const r = await api.tamper(runId);
    const tail = useApp.getState().run.tick?.log_tail ?? [];
    const shown = tail.find((row) => row.index === r.broken_at_index);
    markBroken(shown ? shown.entry_hash : null);
    showToast(
      `Edited ${r.field} of entry ${r.entry_index} in a copy (${r.before} → ${r.after}). ` +
        `Verification fails at entry ${r.broken_at_index ?? "?"}. The real log is untouched.`,
    );
  } catch (e) {
    showToast(messageOf(e));
  }
}
