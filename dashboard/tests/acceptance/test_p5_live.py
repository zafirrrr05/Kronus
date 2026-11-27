"""Runs the whole scenario once through the real pipeline (about a minute)."""

import asyncio
import json
from collections import Counter

import pytest

from dashboard.server import contract as C
from dashboard.server.live import LiveSession
from dashboard.server.scenario import build_stream
from services.bouncer.features import FEATURE_NAMES, FlowFeaturizer
from services.bouncer.model import BouncerModel
from services.telemetry_exporter.converters import flow_row_to_event


@pytest.fixture(scope="module")
def full(nsl, profile, opa, root, tmp_path_factory):
    messages = []

    def emit(kind, payload):
        C.PAYLOADS[kind].model_validate(payload.model_dump())
        json.dumps(payload.model_dump(mode="json"), allow_nan=False)
        messages.append((kind, payload))

    async def run():
        db = tmp_path_factory.mktemp("live") / "run.db"
        s = LiveSession(nsl, profile, "full", "scenario", db, emit, opa_binary=opa, root=root)
        await s.start()
        n = 0
        while (kind := await s.step_one()) is not None:
            if kind == "event":
                n += 1
                if n % 25 == 0:
                    emit("tick", s.tick())
        await s.finish()
        end = len(messages)
        last = s.tick()
        await s.decoy(C.DecoyRequest(credentials=["root:toor"], commands=["id"]))
        decoy = [p for k, p in messages[end:] if k == "decoy"][0]
        s.advance_clock(1000)
        expired = s.tick()
        await s.close()
        return {"end": end, "last": last, "decoy": decoy, "expired": expired, "total": s.total}

    out = asyncio.run(run())
    out["messages"] = messages
    return out


def of(full, kind, upto="end"):
    stop = full[upto] if upto else None
    return [p for k, p in full["messages"][:stop] if k == kind]


def flows(full):
    return [f for t in of(full, "tick") for f in t.flows]


def test_every_event_is_reported_exactly_once(full):
    assert full["total"] == 1700
    assert [f.i for f in flows(full)] == list(range(1700))
    assert full["last"].processed == full["last"].total == 1700


def test_flow_probabilities_come_from_the_real_model(full, nsl, profile):
    featurizer, i = FlowFeaturizer(), 0
    seen = flows(full)
    for step in build_stream(nsl.rows, "scenario"):
        if step.kind != "event":
            continue
        feats = featurizer.features_for(flow_row_to_event(step.row, ts=step.ts))
        if i % 53 == 0:
            vector = [[feats[n] for n in FEATURE_NAMES]]
            import numpy as np

            expected = float(profile.bouncer.predict_proba(np.array(vector))[0])
            assert seen[i].p_flood == pytest.approx(expected, abs=1e-6)
            assert (seen[i].src, seen[i].dst) == (step.row.source_ip, step.row.dest_ip)
            assert seen[i].category == step.row.category
        i += 1


def test_bouncer_tally_matches_the_flows(full):
    c = Counter((f.category == "dos", f.p_flood >= 0.5) for f in flows(full))
    t = of(full, "tick")[-1].bouncer
    assert (t.tp, t.fn, t.fp, t.tn) == (c[True, True], c[True, False], c[False, True],
                                        c[False, False])


def test_blocks_obey_the_policy(full):
    for f in flows(full):
        if f.action == "block":
            assert f.reason == "confidence_above_threshold" and f.p_flood >= 0.85
        if f.action == "throttled":
            assert f.reason == "circuit_breaker_exceeded"
    assert any(f.action == "block" for f in flows(full))
    assert any(f.action == "throttled" for f in flows(full))
    assert all(t.breaker.used <= t.breaker.limit == 20 for t in of(full, "tick"))


def test_action_counts_cover_flows_and_windows(full):
    expected = Counter(f"{f.action}:{f.reason}" for f in flows(full))
    for w in of(full, "window"):
        if w.decision:
            expected[f"{w.decision.action}:{w.decision.reason_codes[0]}"] += 1
    assert of(full, "tick")[-1].actions == dict(expected)


def test_windows_account_for_every_flow(full):
    windows = of(full, "window")
    assert [w.index for w in windows] == list(range(len(windows)))
    assert sum(w.flows for w in windows) == 1700
    assert all(w.flows == sum(w.composition.values()) for w in windows)
    assert windows[0].chapter_id == "calm"
    assert [w.decision is None for w in windows] == [False] * (len(windows) - 1) + [True]
    for w in windows:
        if set(w.composition) == {"normal"}:
            assert w.truth == "benign"
        elif set(w.composition) == {"probe"}:
            assert w.truth == "port_scan"
        elif len(w.composition) > 1:
            assert w.truth == "mixed"
        else:
            assert w.truth == "other"


def test_detective_tally_scores_pure_windows_only(full):
    windows = of(full, "window")
    scored = [w for w in windows if w.truth in ("benign", "port_scan")]
    t = of(full, "tick")[-1]
    assert t.detective.tp + t.detective.fp + t.detective.tn + t.detective.fn == len(scored)
    assert t.windows_mixed == t.detective.excluded == len(windows) - len(scored)


def test_latency_and_log_are_measured(full):
    t = full["last"]
    stats = {s.name: s for s in t.latency}
    assert stats["bouncer_infer"].n > 0 and stats["policy_decide"].p95_ms > 0
    assert stats["ingest_to_block"].target_ms == 400
    assert stats["decoy_to_block"].target_ms == 200
    assert t.log_entries > 3400
    tail = t.log_tail
    assert len(tail) == 12
    assert all(b.prev_hash == a.entry_hash for a, b in zip(tail, tail[1:], strict=False))


def test_stream_ends_cleanly(full):
    kinds = [k for k, _ in full["messages"][:full["end"]]]
    assert kinds[-3:] == ["tick", "drift", "run_finished"]
    assert of(full, "run_finished")[0].state == "idle"
    assert [c.id for c in of(full, "chapter")][-1] == "lull"
    drift = of(full, "drift")[0]
    assert drift.available and set(drift.scores) == set(FEATURE_NAMES)
    assert drift.n_live == 500 and drift.threshold == 0.2
    assert drift.breached == any(v > 0.2 for v in drift.scores.values())


def test_throughput_is_a_current_rate_and_the_run_clock_stops(full):
    during = of(full, "tick")[:-1]
    assert any(t.events_per_s > 0 for t in during)
    assert full["last"].events_per_s == 0 and full["expired"].events_per_s == 0
    assert full["expired"].wall_ms == full["last"].wall_ms > 0


def test_decoy_is_blocked_once_the_limit_has_reset(full):
    d = full["decoy"]
    assert d.origin == "simulated" and d.confidence == 1.0
    assert d.decision.action == "block"
    assert full["expired"].blocks == []


def test_shared_models_are_not_modified(full, profile):
    assert type(profile.bouncer) is BouncerModel
    assert "predict_verdict" not in vars(profile.bouncer)
    assert "predict_verdict" not in vars(profile.detective)
