import { num, words } from "../lib/format";
import { useApp } from "../store/app";

export function ChainRibbon({ onVerify, onTamper, busy }: { onVerify?: () => void; onTamper?: () => void; busy?: boolean }) {
  const tick = useApp((s) => s.run.tick);
  const broken = useApp((s) => s.brokenEntry);
  const rows = tick ? tick.log_tail.slice(-8) : [];
  return (
    <div className="chain">
      <span className="label">
        <b>Logbook</b>{" "}
        <span className="muted">
          <span data-testid="log-count">{num(tick?.log_entries ?? 0)}</span> entries
        </span>
      </span>
      <div className="blocks" aria-label="Newest log entries, each locked to the one before by its hash">
        {rows.map((r) => (
          <div key={r.entry_id} className={`block${broken === r.entry_hash ? " broken" : ""}`} title={`${r.entry_hash}\n${r.summary}`}>
            {r.entry_hash.slice(0, 8)}
            <small>{words(r.entry_type)}</small>
          </div>
        ))}
      </div>
      <button type="button" className="btn" data-testid="verify" disabled={!onVerify || busy} onClick={onVerify}>
        Verify chain
      </button>
      <button type="button" className="btn" data-testid="tamper" disabled={!onTamper || busy} onClick={onTamper}>
        Tamper with a copy
      </button>
    </div>
  );
}
