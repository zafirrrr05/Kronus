import { EmptyState } from "../components/EmptyState";
import { useApp } from "../store/app";

export function Benchmark() {
  const started = useApp((s) => s.run.started);
  if (started?.mode !== "benchmark") {
    return (
      <section className="screen on" id="bench" style={{ gridTemplateRows: "1fr" }}>
        <EmptyState title="No benchmark run" text="Start a run from Set up and choose Reproduce the benchmark." />
      </section>
    );
  }
  return <section className="screen on" id="bench" />;
}
