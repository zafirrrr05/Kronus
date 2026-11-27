import asyncio
import socket

import pytest

from dashboard.server import contract as C
from dashboard.server.datasets import LoadedDataset
from dashboard.server.live import LiveSession

from .conftest import pick


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture()
def small(nsl):
    rows = pick(nsl.rows, "dos", 120) + pick(nsl.rows, "probe", 160)
    return LoadedDataset(nsl.info, rows)


async def drive(small, profile, opa, root, tmp_path):
    messages = []
    s = LiveSession(small, profile, "int", "file", tmp_path / "r.db",
                    lambda k, p: messages.append((k, p)), opa_binary=opa, root=root)
    await s.start()
    while await s.step_one() is not None:
        pass
    return s, messages


async def test_verdict_details(small, profile, opa, root, tmp_path):
    s, messages = await drive(small, profile, opa, root, tmp_path)
    flows = s.tick().flows
    flow = next(f for f in flows if f.label == "flood")
    d = s.verdict_detail(flow.verdict_id)
    assert d.tier == "bouncer" and d.target_ip == flow.src and d.attck_id == "T1498"
    assert len(d.features) == 6
    assert sum(d.contributions.values()) + d.bias == pytest.approx(d.margin, abs=1e-3)
    assert d.decision.action == flow.action
    window = next(p for k, p in messages if k == "window" and p.label == "port_scan")
    w = s.verdict_detail(window.verdict_id)
    assert w.tier == "detective" and w.attck_id == "T1046" and w.features is None
    assert "host(s)" in w.narrative, "the detective narrative must keep its graph evidence"
    benign = next((f for f in flows if f.label == "benign"), None)
    if benign:
        assert s.verdict_detail(benign.verdict_id).attck_id is None
    with pytest.raises(KeyError):
        s.verdict_detail("nope")
    await s.close()


async def test_correction_releases_a_block(small, profile, opa, root, tmp_path):
    s, messages = await drive(small, profile, opa, root, tmp_path)
    ip = s.tick().blocks[0].target_ip
    event = await s.correct(C.CorrectionRequest(target_ip=ip, is_false_positive=True,
                                                operator="mj"))
    assert event.still_blocked is False
    assert ("correction", event) in messages
    assert all(b.reversed for b in s.tick().blocks if b.target_ip == ip)
    assert any(r.entry_type == "correction" and r.actor == "operator:mj"
               for r in s.tick().log_tail)
    with pytest.raises(KeyError):
        await s.correct(C.CorrectionRequest(target_ip="192.0.2.1", is_false_positive=True,
                                            operator="mj"))
    await s.close()


async def test_simulated_honeypot_session(small, profile, opa, root, tmp_path):
    s, messages = await drive(small, profile, opa, root, tmp_path)
    s.advance_clock(120)
    await s.decoy(C.DecoyRequest(credentials=["admin:admin"], commands=["ls"]))
    decoy = [p for k, p in messages if k == "decoy"][-1]
    assert decoy.decision.action == "block"
    assert decoy.decision.target_ip == "203.0.113.66"
    detail = s.verdict_detail(decoy.verdict_id)
    assert detail.tier == "decoy" and detail.confidence == 1.0
    assert any(b.target_ip == "203.0.113.66" for b in s.tick().blocks)
    await s.close()


async def test_real_ssh_honeypot(small, profile, opa, root, tmp_path):
    import asyncssh

    s, messages = await drive(small, profile, opa, root, tmp_path)
    s.advance_clock(120)
    port = free_port()
    status = await s.start_honeypot(port, False)
    assert status.enabled and status.host == "127.0.0.1" and status.port == port
    async with asyncssh.connect("127.0.0.1", port=port, username="admin", password="letmein",
                                known_hosts=None) as conn:
        async with conn.create_process() as proc:
            proc.stdin.write("cat /etc/passwd\nexit\n")
            await asyncio.wait_for(proc.stdout.read(), 10)
    for _ in range(100):
        found = [p for k, p in messages if k == "decoy"]
        if found:
            break
        await asyncio.sleep(0.05)
    assert found[-1].origin == "ssh"
    assert found[-1].source_ip == "127.0.0.1"
    assert "admin:letmein" in found[-1].credentials
    assert "cat /etc/passwd" in found[-1].commands
    assert s.honey_status().sessions == 1
    assert (await s.stop_honeypot()).enabled is False
    with pytest.raises(OSError):
        await asyncssh.connect("127.0.0.1", port=port, username="a", password="b",
                               known_hosts=None)
    await s.close()


async def test_tampering_is_detected_on_a_copy_only(small, profile, opa, root, tmp_path):
    s, _ = await drive(small, profile, opa, root, tmp_path)
    before = await s.verify()
    assert before.intact and before.entries > 280 and before.broken_at_index is None
    result = await s.tamper()
    assert result.intact_before and not result.intact_after
    assert result.broken_at_index == result.entry_index
    assert result.before != result.after and result.operated_on_copy is True
    after = await s.verify()
    assert after.intact and after.entries == before.entries
    await s.close()
