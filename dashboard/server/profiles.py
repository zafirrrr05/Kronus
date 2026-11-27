"""Model profiles: the default models and any experiment models found on disk."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from dashboard.server import contract as C
from services.bouncer.model import BouncerModel
from services.detective.model import DetectiveModel

REGISTRY = "registry"
EXPERIMENTS = "experiments"
TRAINED_ON = {
    "repo_data": "NSL-KDD", "cic_ids2017": "CIC-IDS2017", "unsw_nb15": "UNSW-NB15",
    "cicids2018": "CSE-CIC-IDS2018", "cicddos2019": "CIC-DDoS2019",
    "dohbrw2020": "CIRA-CIC-DoHBrw-2020", "dnsexf2021": "CIC-Bell-DNS-EXF-2021",
    "ciciot2023": "CIC IoT 2023",
}


@dataclass
class LoadedProfile:
    info: C.ProfileInfo
    bouncer: BouncerModel | None
    detective: DetectiveModel | None


def _has_bouncer(folder: Path) -> bool:
    return (folder / "bouncer" / "bouncer.json").is_file() and \
        (folder / "bouncer" / "calibration.json").is_file()


def _has_detective(folder: Path) -> bool:
    return (folder / "detective" / "detective.npz").is_file()


def _info(profile_id: str, folder: Path, label: str, trained_on: str) -> C.ProfileInfo | None:
    bouncer, detective = _has_bouncer(folder), _has_detective(folder)
    if not (bouncer or detective):
        return None
    return C.ProfileInfo(id=profile_id, label=label, has_bouncer=bouncer,
                         has_detective=detective, trained_on=trained_on)


def _folders(root: Path) -> list[tuple[str, Path, str, str]]:
    root = Path(root)
    found = [(REGISTRY, root / "models" / REGISTRY, "Default models", "NSL-KDD")]
    experiments = root / "models" / EXPERIMENTS
    if experiments.is_dir():
        for folder in sorted(p for p in experiments.iterdir() if p.is_dir()):
            trained_on = TRAINED_ON.get(folder.name, folder.name)
            found.append((f"{EXPERIMENTS}/{folder.name}", folder, f"Experiment: {trained_on}",
                          trained_on))
    return found


def discover_profiles(root: Path) -> list[C.ProfileInfo]:
    """Every model folder with at least one trained lane."""
    infos = (_info(*entry) for entry in _folders(root))
    return [info for info in infos if info is not None]


def load_profile(profile_id: str, root: Path) -> LoadedProfile:
    """Loads the lanes that exist. An unknown id raises KeyError."""
    for entry in _folders(root):
        if entry[0] != profile_id:
            continue
        info = _info(*entry)
        if info is None:
            break
        folder = entry[1]
        bouncer = BouncerModel.load(folder / "bouncer") if info.has_bouncer else None
        detective = DetectiveModel.load(folder / "detective") if info.has_detective else None
        return LoadedProfile(info=info, bouncer=bouncer, detective=detective)
    raise KeyError(profile_id)


FAMILY = {"nsl_kdd": "NSL-KDD", "cic_ids2017": "CIC-IDS2017", "unsw_nb15": "UNSW-NB15",
          "cicids2018": "CSE-CIC-IDS2018", "kronus_csv": "your own CSV"}
BENCHMARK_NOTE = ("Benchmark replay follows the repo's own evaluation procedure. Only the reveal "
                  "order on screen is shuffled.")
SCENARIO_NOTE = ("Scenario order replays selected segments, so live scores differ from the "
                 "benchmark scores.")
FILE_NOTE = "File order mixes traffic types, so live scores differ from the benchmark scores."
FIREWALL_NOTE = "Blocks are in-memory records. No firewall rule is changed."
SPEED_NOTE = ("Speed is limited by one OPA process per decision and is not the README "
              "throughput target.")


def run_caveats(ds_info: C.DatasetInfo, profile_info: C.ProfileInfo, mode: str,
                stream_order: str | None) -> list[str]:
    """The sentences a run must show, in order: where the hosts came from, the dataset's own
    warnings, whether the models were trained on this data family, and what the mode means."""
    caveats: list[str] = []
    if ds_info.hosts != "real":
        caveats.append(ds_info.provenance)
    caveats.extend(ds_info.warnings)
    family = FAMILY[ds_info.format]
    if profile_info.trained_on != family:
        caveats.append(f"Cross-dataset run: the models were trained on "
                       f"{profile_info.trained_on}, this data is {family}. Do not expect the "
                       f"published scores.")
    elif profile_info.id.startswith(f"{EXPERIMENTS}/") and \
            profile_info.id != f"{EXPERIMENTS}/repo_data":
        caveats.append("These models were trained on part of this dataset family, so some rows "
                       "may overlap their training data.")
    if mode == "benchmark":
        caveats.append(BENCHMARK_NOTE)
    else:
        caveats.append(FILE_NOTE if stream_order == "file" else SCENARIO_NOTE)
        caveats.append(FIREWALL_NOTE)
        caveats.append(SPEED_NOTE)
    return caveats
