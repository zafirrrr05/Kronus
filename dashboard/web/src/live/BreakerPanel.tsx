import { clock } from "../lib/format";
import { useApp } from "../store/app";

export function BreakerPanel({ onRelease }: { onRelease?: (ip: string) => void }) {
  const tick = useApp((s) => s.run.tick);
  const breaker = tick?.breaker;
  const blocks = tick ? [...tick.blocks].reverse() : [];
  return (
    <section className="panel" aria-label="Circuit breaker">
      <div className="panelhead">
        <h2>Circuit breaker</h2>
        <span className="soft">
          {breaker ? (
            <>
              <b data-testid="breaker-used">{breaker.used}</b> of {breaker.limit} blocks in 60 s{breaker.tripped ? ", limit reached" : ""}
            </>
          ) : (
            <b data-testid="breaker-used">0</b>
          )}
        </span>
      </div>
      {breaker && (
        <div className="breaker" style={{ gridTemplateColumns: `repeat(${breaker.limit}, 1fr)` }} aria-hidden="true">
          {Array.from({ length: breaker.limit }, (_, k) => (
            <i key={k} className={k < breaker.used ? "on" : ""} />
          ))}
        </div>
      )}
      <div className="panelhead">
        <h3>Active blocks</h3>
        <span className="muted">records only, no firewall change</span>
      </div>
      <ul className="blocklist">
        {blocks.length === 0 && <li className="muted">Nothing blocked right now</li>}
        {blocks.map((b) => (
          <li key={b.target_ip} className={b.reversed ? "released" : ""}>
            <span className="mono">{b.target_ip}</span>
            <span />
            <span title="Time left on the replay clock">{clock(b.ttl_remaining_s)}</span>
            <button
              type="button"
              className="btn"
              data-testid={`release-${b.target_ip}`}
              disabled={b.reversed || !onRelease}
              onClick={() => onRelease?.(b.target_ip)}
            >
              {b.reversed ? "Released" : "Release"}
            </button>
          </li>
        ))}
      </ul>
    </section>
  );
}
