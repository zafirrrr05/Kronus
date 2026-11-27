import { useApp, type Screen } from "../store/app";
import { RunControls } from "./RunControls";

const NAV: { screen: Screen; label: string }[] = [
  { screen: "setup", label: "Set up" },
  { screen: "bench", label: "Benchmark" },
  { screen: "live", label: "Live defense" },
  { screen: "evidence", label: "Evidence" },
];

export function Header() {
  const screen = useApp((s) => s.screen);
  const setScreen = useApp((s) => s.setScreen);
  const started = useApp((s) => s.run.started);
  return (
    <header>
      <span className="brand">KRONUS</span>
      <nav aria-label="Screens">
        {NAV.map((item) => (
          <button
            key={item.screen}
            type="button"
            data-testid={`nav-${item.screen}`}
            aria-current={screen === item.screen ? "page" : "false"}
            onClick={() => setScreen(item.screen)}
          >
            {item.label}
          </button>
        ))}
      </nav>
      <div className="runinfo">
        {started ? (
          <>
            <span>{started.dataset.name}</span>
            <span className="muted">{started.profile.label}, {started.mode === "live" ? "live defense" : "benchmark"}</span>
          </>
        ) : (
          <span className="muted">No run yet</span>
        )}
      </div>
      <RunControls />
    </header>
  );
}
