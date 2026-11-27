import { LaneCard } from "../bench/LaneCard";
import { EmptyState } from "../components/EmptyState";
import type { Lane } from "../contract";
import { useApp } from "../store/app";
import { benchmarkLanes, laneProblem } from "./setupLogic";

const ORDER: Lane[] = ["bouncer", "detective"];

export function Benchmark() {
  const started = useApp((s) => s.run.started);
  const bench = useApp((s) => s.run.bench);
  if (started?.mode !== "benchmark") {
    return (
      <section className="screen on" id="bench" style={{ gridTemplateRows: "1fr" }}>
        <EmptyState title="No benchmark run" text="Start a run from Set up and choose Reproduce the benchmark." />
      </section>
    );
  }
  const lanes = benchmarkLanes(started.dataset, started.profile);
  return (
    <section className="screen on" id="bench">
      <div className="intro">
        <div>
          <h2>Reproducing the published result, item by item</h2>
          <p>
            The same models and the same evaluation steps the repository used. Each score lands on its histogram as it is
            revealed. When every item is scored, the confusion matrix is compared with the committed file if one exists for this dataset and these models.
          </p>
          <p className="caveatline" data-testid="run-caveats">
            {started.caveats.join(" ")}
          </p>
        </div>
      </div>
      <div className="lanes">
        {ORDER.map((lane) =>
          lanes.includes(lane) ? (
            <LaneCard key={lane} lane={lane} state={bench[lane]} />
          ) : (
            <div key={lane} className="lane">
              <div className="title" style={{ ["--c" as string]: lane === "bouncer" ? "var(--fast)" : "var(--graph)" }}>
                <h2>{lane === "bouncer" ? "Fast lane" : "Graph lane"}</h2>
              </div>
              <p className="soft">This lane does not run on this file. {laneProblem(lane, started.dataset, started.profile)}</p>
            </div>
          ),
        )}
      </div>
    </section>
  );
}
