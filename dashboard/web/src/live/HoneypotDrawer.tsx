import { useEffect, useState } from "react";
import { api, messageOf } from "../api/client";
import type { HoneypotStatus } from "../contract";
import { OUTCOME_WORDS, outcomeOf } from "../lib/outcome";
import { liveActionsAvailable, useApp } from "../store/app";

const DEFAULT_PORT = 2222;

export function HoneypotDrawer() {
  const open = useApp((s) => s.drawerOpen);
  const setDrawer = useApp((s) => s.setDrawer);
  const runId = useApp((s) => s.run.runId);
  const decoys = useApp((s) => s.run.decoys);
  const available = useApp((s) => liveActionsAvailable(s.run));
  const [status, setStatus] = useState<HoneypotStatus | null>(null);
  const [port, setPort] = useState(String(DEFAULT_PORT));
  const [lan, setLan] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  // Ask for the server's status only for a live run that can still answer.
  useEffect(() => {
    if (!open || !runId || !available) return;
    let cancelled = false;
    api
      .honeypot(runId)
      .then((s) => {
        if (!cancelled) setStatus(s);
      })
      .catch((e: unknown) => {
        if (!cancelled) setError(messageOf(e));
      });
    return () => {
      cancelled = true;
    };
  }, [open, runId, available]);

  const simulate = async () => {
    if (!runId) return;
    setError(null);
    try {
      await api.decoy(runId, { source_ip: "203.0.113.66", credentials: ["root:toor"], commands: ["uname -a", "cat /etc/passwd"] });
    } catch (e) {
      setError(messageOf(e));
    }
  };

  const toggle = async () => {
    if (!runId) return;
    const number = Number(port);
    if (!Number.isInteger(number) || number < 1024 || number > 65535) {
      setError("Use a port between 1024 and 65535.");
      return;
    }
    setBusy(true);
    setError(null);
    try {
      setStatus(await api.setHoneypot(runId, { enabled: !status?.enabled, port: number, expose_on_lan: lan }));
    } catch (e) {
      setError(messageOf(e));
    } finally {
      setBusy(false);
    }
  };

  const enabled = Boolean(status?.enabled);
  return (
    <aside className={`drawer${open ? " open" : ""}`} data-testid="honeypot-drawer" aria-label="Honeypot" aria-hidden={!open} hidden={!open}>
      <div className="panelhead" style={{ display: "flex", justifyContent: "space-between" }}>
        <h2>Honeypot</h2>
        <button type="button" className="btn" onClick={() => setDrawer(false)}>
          Close
        </button>
      </div>
      <p className="soft">
        A fake SSH server. Nobody has a reason to log in, so any session is treated as hostile, with its confidence fixed at 100% by
        design. It skips both models and goes straight to the policy.
      </p>
      <button type="button" className="btn primary" data-testid="decoy-sim" disabled={!available} onClick={() => void simulate()}>
        Send a simulated attacker
      </button>
      <h3>Or attack it for real</h3>
      <div className="honeyrow">
        <label>
          Port{" "}
          <input
            className="btn"
            data-testid="honeypot-port"
            inputMode="numeric"
            value={port}
            disabled={enabled}
            onChange={(e) => setPort(e.target.value.replace(/\D/g, ""))}
            style={{ width: "10ch" }}
          />
        </label>
        <label className="soft">
          <input type="checkbox" checked={lan} disabled={enabled} onChange={(e) => setLan(e.target.checked)} /> Also listen on the local network
        </label>
        <button type="button" className="btn" data-testid="honeypot-real-toggle" disabled={!available || busy} onClick={() => void toggle()}>
          {enabled ? "Stop the SSH server" : "Start the SSH server"}
        </button>
      </div>
      {lan && !enabled && <p className="warn">Anyone on this network will be able to reach the decoy while it runs.</p>}
      {enabled && status && (
        <div className="cmdline" data-testid="honeypot-command">
          ssh -p {status.port} demo@127.0.0.1 <span className="muted">(any password works; listening on {status.host})</span>
        </div>
      )}
      {error && <p className="errortext">{error}</p>}
      <div className="term" data-testid="honeypot-terminal" aria-live="polite">
        {decoys.length === 0 && <span className="out">No sessions yet.</span>}
        {decoys.map((d) => {
          const out = outcomeOf(d.decision.action, d.decision.reason_codes[0]);
          return (
            <div key={d.verdict_id} className="session">
              <span className="out">
                {d.origin === "ssh" ? "real SSH session" : "simulated session"} from {d.source_ip}
              </span>
              {"\n"}
              <span className="out">login</span> {d.credentials.join(", ") || "(none)"}
              {"\n"}
              {d.commands.map((c) => `$ ${c}`).join("\n")}
              {"\n"}
              <span className="out">
                verdict: honeypot interaction, confidence {Math.round(d.confidence * 100)}%{"\n"}policy: {OUTCOME_WORDS[out].toLowerCase()} in{" "}
                {d.latency_ms.toFixed(0)} ms
              </span>
              {"\n\n"}
            </div>
          );
        })}
      </div>
    </aside>
  );
}
