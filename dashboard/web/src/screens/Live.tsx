import { EmptyState } from "../components/EmptyState";
import { ChapterStrip } from "../live/ChapterStrip";
import { StageView } from "../live/StageView";
import { useApp } from "../store/app";

export function Live() {
  const started = useApp((s) => s.run.started);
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
          <div className="chain" />
        </div>
        <aside className="inspector" data-testid="inspector" />
      </div>
      <div className="bottom">
        <section className="panel" />
        <section className="panel" />
        <section className="panel" />
        <section className="panel" />
      </div>
    </section>
  );
}
