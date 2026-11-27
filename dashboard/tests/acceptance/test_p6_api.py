import json
import time

import pytest
from fastapi.testclient import TestClient

from dashboard.server import contract as C
from dashboard.server.app import create_app

from .conftest import ROOT, pick, write_kronus_csv


@pytest.fixture(scope="module")
def client(tmp_path_factory, opa, profile):
    with TestClient(create_app(ROOT, data_dir=tmp_path_factory.mktemp("data"))) as c:
        yield c


@pytest.fixture(scope="module")
def uploaded(client, nsl, tmp_path_factory):
    rows = pick(nsl.rows, "normal", 150) + pick(nsl.rows, "dos", 150) + pick(nsl.rows, "probe", 300)
    path = write_kronus_csv(tmp_path_factory.mktemp("up") / "demo.csv", rows)
    r = client.post("/api/datasets", params={"filename": "demo.csv"}, content=path.read_bytes())
    assert r.status_code == 200, r.text
    return C.DatasetInfo.model_validate(r.json())


def start(client, dataset_id, mode, **kw):
    r = client.post("/api/runs", json={"dataset_id": dataset_id, "profile_id": "registry",
                                       "mode": mode, **kw})
    assert r.status_code == 200, r.text
    return C.RunCreated.model_validate(r.json()).run_id


def page(client, run_id, after=0):
    r = client.get(f"/api/runs/{run_id}/events", params={"after": after})
    assert r.status_code == 200, r.text
    return C.EventsPage.model_validate(r.json())


def wait(client, run_id, predicate, timeout=60):
    end = time.time() + timeout
    while time.time() < end:
        p = page(client, run_id)
        if predicate(p):
            return p
        time.sleep(0.1)
    raise AssertionError(f"timed out; state={p.state}, last types="
                         f"{[e.type for e in p.events[-5:]]}")


def processed(p):
    ticks = [e.data["processed"] for e in p.events if e.type == "tick"]
    return ticks[-1] if ticks else 0


def post(client, run_id, path, body=None):
    return client.post(f"/api/runs/{run_id}/{path}", json=body)


def test_health_and_catalog(client):
    assert C.Health.model_validate(client.get("/api/health").json()).status == "ok"
    cat = C.Catalog.model_validate(client.get("/api/catalog").json())
    assert "nsl-kdd-test" in {d.id for d in cat.datasets}
    assert "registry" in {p.id for p in cat.profiles}


def test_upload_is_listed_and_sanitised(client, uploaded):
    cat = C.Catalog.model_validate(client.get("/api/catalog").json())
    assert uploaded.id in {d.id for d in cat.datasets}
    body = b"source_ip,dest_ip,dest_port,protocol,bytes,duration_ms\n1.1.1.1,2.2.2.2,1,tcp,1,1\n"
    r = client.post("/api/datasets", params={"filename": "../../../etc/evil name.csv"},
                    content=body)
    assert r.status_code == 200
    assert "/" not in r.json()["name"] and ".." not in r.json()["name"]


def test_bad_upload_is_refused_with_a_reason(client):
    r = client.post("/api/datasets", params={"filename": "x.csv"}, content=b"a,b,c\n1,2,3\n")
    assert r.status_code == 400 and len(r.json()["detail"]) > 20


def test_start_errors(client):
    base = {"dataset_id": "nsl-kdd-test", "profile_id": "registry", "mode": "live"}
    assert client.post("/api/runs", json={**base, "dataset_id": "x"}).status_code == 404
    assert client.post("/api/runs", json={**base, "profile_id": "x"}).status_code == 404
    assert client.post("/api/runs", json={**base, "mode": "other"}).status_code == 422
    assert client.post("/api/runs", json={**base, "speed": -1}).status_code == 422
    assert client.get("/api/runs/nope/events").status_code == 404


def test_live_run_controls_and_actions(client, uploaded):
    run = start(client, uploaded.id, "live", stream_order="file", speed=100)
    wait(client, run, lambda p: processed(p) >= 50)
    assert post(client, run, "control", {"action": "pause"}).status_code == 200
    time.sleep(0.5)
    held = processed(page(client, run))
    time.sleep(0.6)
    assert processed(page(client, run)) == held
    assert post(client, run, "control", {"action": "step"}).status_code == 200
    wait(client, run, lambda p: processed(p) == held + 1, 10)
    assert post(client, run, "control", {"action": "speed", "value": 5000}).status_code == 422
    assert post(client, run, "control", {"action": "speed", "value": 200}).status_code == 200
    assert post(client, run, "control", {"action": "resume"}).status_code == 200

    p = wait(client, run, lambda p: p.state == "idle")
    assert [e.seq for e in p.events] == list(range(1, len(p.events) + 1))
    assert p.events[0].type == "run_started"
    for e in p.events:
        C.PAYLOADS[e.type].model_validate(e.data)
    assert processed(p) == 600

    assert post(client, run, "control", {"action": "pause"}).status_code == 409
    flow = next(f for e in p.events if e.type == "tick" for f in e.data["flows"])
    d = client.get(f"/api/runs/{run}/verdicts/{flow['verdict_id']}")
    assert d.status_code == 200
    C.VerdictDetail.model_validate(d.json())
    assert client.get(f"/api/runs/{run}/verdicts/nope").status_code == 404
    assert post(client, run, "correction", {"target_ip": "192.0.2.9", "is_false_positive": True,
                                            "operator": "t"}).status_code == 404
    assert post(client, run, "decoy", {"credentials": ["a:b"],
                                       "commands": ["id"]}).status_code == 200
    wait(client, run, lambda p: any(e.type == "decoy" for e in p.events), 10)
    assert C.VerifyResult.model_validate(post(client, run, "verify").json()).intact
    assert not C.TamperResult.model_validate(post(client, run, "tamper").json()).intact_after
    assert client.get(f"/api/runs/{run}/honeypot").json()["enabled"] is False
    report = C.RunReport.model_validate(client.get(f"/api/runs/{run}/report").json())
    assert report.processed == 600 and report.chain.intact and report.caveats

    assert post(client, run, "control", {"action": "stop"}).status_code == 200
    assert page(client, run).state == "stopped"
    assert post(client, run, "decoy", {"credentials": [], "commands": []}).status_code == 409
    assert client.get(f"/api/runs/{run}/report").json()["processed"] == 600

    with client.stream("GET", f"/api/runs/{run}/stream") as s:
        assert s.headers["content-type"].startswith("text/event-stream")
        lines = [ln for ln in s.iter_lines() if ln.startswith("data: ")]
    total = page(client, run).last_seq
    assert [json.loads(ln[6:])["seq"] for ln in lines] == list(range(1, total + 1))
    with client.stream("GET", f"/api/runs/{run}/stream",
                       headers={"Last-Event-ID": str(total - 3)}) as s:
        assert len([ln for ln in s.iter_lines() if ln.startswith("data: ")]) == 3


def test_benchmark_run(client, uploaded):
    run = start(client, uploaded.id, "benchmark", speed=20)
    p = wait(client, run, lambda p: p.state == "finished")
    done = {e.data["lane"]: C.BenchDone.model_validate(e.data)
            for e in p.events if e.type == "bench_done"}
    assert set(done) == {"bouncer", "detective"}
    for lane, result in done.items():
        ticks = [e.data for e in p.events if e.type == "bench_tick" and e.data["lane"] == lane]
        assert sum(len(t["items"]) for t in ticks) == ticks[-1]["total"]
        assert ticks[-1]["tally"] == result.tally.model_dump()
    assert post(client, run, "decoy", {"credentials": [], "commands": []}).status_code == 409
    report = C.RunReport.model_validate(client.get(f"/api/runs/{run}/report").json())
    assert len(report.bench) == 2 and report.chain is None


def test_starting_a_run_stops_the_previous_one(client, uploaded):
    first = start(client, uploaded.id, "live", speed=5)
    second = start(client, uploaded.id, "live", speed=5)
    assert page(client, first).state == "stopped"
    assert page(client, second).state in ("running", "idle")
    post(client, second, "control", {"action": "stop"})


def test_evidence_endpoint(client):
    body = C.EvidenceReport.model_validate(client.get("/api/evidence").json())
    assert len(body.rows) == 8


def test_root_page_always_answers(client):
    assert client.get("/").status_code == 200
