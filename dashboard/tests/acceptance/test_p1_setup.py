import subprocess
import sys

from dashboard.server import contract as C
from dashboard.server.preflight import run_preflight

REQUIRED = {"python_packages", "opa", "bouncer_model", "detective_model",
            "nsl_kdd_test", "nsl_kdd_train", "web_build"}


def test_preflight_reports_every_prerequisite(root):
    checks = {c.id: c for c in run_preflight(root)}
    assert REQUIRED <= set(checks)
    for cid in REQUIRED - {"web_build"}:
        assert checks[cid].ok, f"{cid}: {checks[cid].detail} -> {checks[cid].fix}"


def test_preflight_explains_how_to_fix_a_missing_item(tmp_path):
    checks = {c.id: c for c in run_preflight(tmp_path)}
    assert not checks["nsl_kdd_test"].ok
    assert checks["nsl_kdd_test"].fix


def test_command_line_check_exits_zero(root):
    done = subprocess.run([sys.executable, "-m", "dashboard.server", "--check"], cwd=root,
                          capture_output=True, text=True, timeout=120)
    assert done.returncode == 0, done.stdout + done.stderr


def test_every_stream_type_has_a_payload_model():
    assert set(C.PAYLOADS) == {"run_started", "run_state", "chapter", "tick", "window", "decoy",
                               "correction", "drift", "bench_tick", "bench_done",
                               "run_finished", "run_error"}
