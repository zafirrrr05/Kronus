import { EmptyState } from "../components/EmptyState";
import { BreakerPanel } from "../live/BreakerPanel";
import { ChainRibbon } from "../live/ChainRibbon";
import { ChapterStrip } from "../live/ChapterStrip";
import { GraphPanel } from "../live/GraphPanel";
import { Inspector } from "../live/Inspector";
import { ScoresPanel } from "../live/ScoresPanel";
import { SpeedPanel } from "../live/SpeedPanel";
import { StageView } from "../live/StageView";
import { release, tamperCopy, verifyChain } from "../live/actions";
import { liveActionsAvailable, useApp } from "../store/app";

export function Live() {
  const started = useApp((s) => s.run.started);
  const available = useApp((s) => liveActionsAvailable(s.run));
  if (started?.mode !== "live") {
    return (
      <section className="screen on" id="live" style={{ gridTemplateRows: "1fr" }}>
        <EmptyState title="No live run" text="Start a run from Set up and choose Live defense." />
      </section>
    );
  }
  return (
    <section className="screen on" id="live">
      <ChapterStrip />
      <div className="middle">
        <div className="stagewrap">
          <StageView />
          <ChainRibbon onVerify={available ? () => void verifyChain() : undefined} onTamper={available ? () => void tamperCopy() : undefined} />
        </div>
        <Inspector />
      </div>
      <div className="bottom">
        <GraphPanel />
        <ScoresPanel />
        <BreakerPanel onRelease={available ? (ip) => void release(ip) : undefined} />
        <SpeedPanel />
      </div>
    </section>
  );
}
