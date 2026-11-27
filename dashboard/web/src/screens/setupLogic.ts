/* What Set up can tell before a run starts: which lanes can run and why not. */
import type { CheckItem, DatasetInfo, Mode, ProfileInfo } from "../contract";

const FAMILY: Record<DatasetInfo["format"], string> = {
  nsl_kdd: "NSL-KDD",
  cic_ids2017: "CIC-IDS2017",
  unsw_nb15: "UNSW-NB15",
  cicids2018: "CSE-CIC-IDS2018",
  kronus_csv: "your own CSV",
};

const has = (d: DatasetInfo, category: string) => (d.categories[category] ?? 0) > 0;

/** Lanes the benchmark can evaluate (the same rule as the server's BenchmarkRun.lanes). */
export function benchmarkLanes(d: DatasetInfo, p: ProfileInfo): ("bouncer" | "detective")[] {
  const labelled = Object.keys(d.categories).filter((c) => c !== "unlabelled");
  const lanes: ("bouncer" | "detective")[] = [];
  if (p.has_bouncer && has(d, "dos") && labelled.some((c) => c !== "dos")) lanes.push("bouncer");
  if (p.has_detective && has(d, "normal") && has(d, "probe")) lanes.push("detective");
  return lanes;
}

/** Why a lane cannot run in benchmark mode, or null. */
export function laneProblem(lane: "bouncer" | "detective", d: DatasetInfo, p: ProfileInfo): string | null {
  if (benchmarkLanes(d, p).includes(lane)) return null;
  if (lane === "bouncer") return p.has_bouncer ? "The fast lane needs both flood (dos) rows and other rows." : "This model profile has no fast-lane model.";
  return p.has_detective ? "The graph lane needs both benign (normal) rows and port-scan (probe) rows." : "This model profile has no graph-lane model.";
}

/** Why the Start button is disabled, or null when the run can start. */
export function startProblem(
  d: DatasetInfo | undefined,
  p: ProfileInfo | undefined,
  mode: Mode,
  checks: CheckItem[] | null,
): string | null {
  if (!d) return "Choose a capture first.";
  if (!p) return "Choose a model profile.";
  if (mode === "benchmark") {
    if (!d.labelled) return "This file has no labels, so it cannot be benchmarked. Use live defense.";
    if (!benchmarkLanes(d, p).length) return `Neither lane can be scored on this file. ${laneProblem("bouncer", d, p)} ${laneProblem("detective", d, p)}`;
    return null;
  }
  if (!p.has_bouncer || !p.has_detective) return "Live defense needs both the fast-lane and the graph-lane model.";
  const opa = checks?.find((c) => c.id === "opa");
  if (opa && !opa.ok) return "OPA is missing, and every live decision goes through it. See the machine check.";
  return null;
}

/** The selected dataset's provenance and warnings, and a cross-dataset warning. */
export function setupCaveats(d: DatasetInfo, p: ProfileInfo): string[] {
  const caveats: string[] = [];
  if (d.hosts !== "real") caveats.push(d.provenance);
  caveats.push(...d.warnings);
  const family = FAMILY[d.format];
  if (p.trained_on !== family) {
    caveats.push(`Cross-dataset run: the models were trained on ${p.trained_on}, this data is ${family}. Do not expect the published scores.`);
  }
  return caveats;
}
