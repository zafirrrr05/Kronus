import { EmptyState } from "../components/EmptyState";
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
  return <section className="screen on" id="live" />;
}
