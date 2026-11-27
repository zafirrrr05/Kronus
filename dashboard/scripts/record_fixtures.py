"""Records real server output into dashboard/web/src/fixtures/.

Start the server first (python -m dashboard.server), then:
    python dashboard/scripts/record_fixtures.py
Everything written here is genuine pipeline output. The front end uses these
files in tests only, never in a real run. Humans only: the fixtures are frozen.
"""

from __future__ import annotations

import argparse
import json
import time
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "dashboard/web/src/fixtures"


def save(name: str, data) -> None:
    text = json.dumps(data, separators=(",", ":")).replace(str(ROOT), "<repo>")
    (OUT / name).write_text(text + "\n", encoding="utf-8")
    print(f"{name}: {len(text) / 1024:.0f} KB")


def save_lines(name: str, events) -> None:
    text = "".join(json.dumps(e, separators=(",", ":")) + "\n" for e in events)
    (OUT / name).write_text(text.replace(str(ROOT), "<repo>"), encoding="utf-8")
    print(f"{name}: {len(events)} events, {len(text) / 1024:.0f} KB")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--base", default="http://127.0.0.1:8800")
    args = parser.parse_args()
    OUT.mkdir(parents=True, exist_ok=True)
    api = httpx.Client(base_url=args.base, timeout=120)

    def get(path, **kw):
        r = api.get(path, **kw)
        r.raise_for_status()
        return r.json()

    def post(path, body=None):
        r = api.post(path, json=body)
        r.raise_for_status()
        return r.json()

    def events(run):
        return get(f"/api/runs/{run}/events")

    def until(run, state):
        while (page := events(run))["state"] != state:
            if page["state"] == "error":
                raise SystemExit("run failed: " + json.dumps(page["events"][-3:]))
            time.sleep(1)
        return page["events"]

    save("health.json", get("/api/health"))
    save("catalog.json", get("/api/catalog"))
    save("evidence.json", get("/api/evidence"))
    base = {"dataset_id": "nsl-kdd-test", "profile_id": "registry"}

    run = post("/api/runs", {**base, "mode": "benchmark", "speed": 1})["run_id"]
    save_lines("benchmark.ndjson", until(run, "finished"))
    save("report_benchmark.json", get(f"/api/runs/{run}/report"))

    run = post("/api/runs", {**base, "mode": "live", "speed": 20})["run_id"]
    stream = until(run, "idle")
    flows = [f for e in stream if e["type"] == "tick" for f in e["data"]["flows"]]
    windows = [e["data"] for e in stream if e["type"] == "window"]
    wanted = {
        "blocked_flood": next(f["verdict_id"] for f in flows if f["action"] == "block"),
        "gray_zone": next(f["verdict_id"] for f in flows if f["reason"] == "gray_zone"),
        "benign": next(f["verdict_id"] for f in flows if f["label"] == "benign"),
        "port_scan_window": next(w["verdict_id"] for w in windows if w["label"] == "port_scan"),
    }
    save("verdicts.json", {k: get(f"/api/runs/{run}/verdicts/{v}") for k, v in wanted.items()})
    post(f"/api/runs/{run}/decoy", {"credentials": ["root:toor"],
                                    "commands": ["uname -a", "cat /etc/passwd"]})
    blocked = next(f["src"] for f in reversed(flows) if f["action"] == "block")
    post(f"/api/runs/{run}/correction",
         {"target_ip": blocked, "is_false_positive": True, "operator": "demo"})
    save("verify.json", post(f"/api/runs/{run}/verify"))
    save("tamper.json", post(f"/api/runs/{run}/tamper"))
    save("report_live.json", get(f"/api/runs/{run}/report"))
    post(f"/api/runs/{run}/control", {"action": "stop"})
    save_lines("live.ndjson", events(run)["events"])


if __name__ == "__main__":
    main()
