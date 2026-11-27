#!/usr/bin/env python3
"""The phase gate. A phase is finished only when this prints GATE PASSED. FROZEN.

    python dashboard/scripts/gate.py P5      (run from the activated virtualenv)

Runs every check for phases 1..N, so a later phase can never break an earlier one.
"""

from __future__ import annotations

import os
import re
import shutil
import socket
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DASH = ROOT / "dashboard"
WEB = DASH / "web"
LOG = DASH / "progress/gates.log"
sys.path.insert(0, str(DASH / "scripts"))
from activate import E2E, activate  # noqa: E402

PY = sys.executable
ENV = dict(os.environ, PATH=str(Path(PY).parent) + os.pathsep + os.environ.get("PATH", ""))
SUPPRESSIONS = {
    "web": re.compile(r"eslint-disable|@ts-ignore|@ts-nocheck|@ts-expect-error"),
    "server": re.compile(r"#\s*(noqa|type:\s*ignore)"),
}
EXTERNAL = re.compile(r"https?://(?!127\.0\.0\.1|localhost|www\.w3\.org)[\w.-]+")


class Failed(Exception):
    pass


def step(title: str, command: list[str], cwd: Path = ROOT, timeout: int = 1800) -> None:
    print(f"--- {title}: {' '.join(command)}", flush=True)
    started = time.time()
    done = subprocess.run(command, cwd=cwd, env=ENV, capture_output=True, text=True,
                          timeout=timeout)
    if done.returncode:
        lines = (done.stdout + done.stderr).splitlines()
        print("\n".join(lines[-150:]))
        raise Failed(title)
    print(f"    ok ({time.time() - started:.0f}s)", flush=True)


def source_rules() -> None:
    print("--- source rules: no suppressions, no external addresses", flush=True)
    problems = []
    for area, base, suffixes in (("web", WEB / "src", {".ts", ".tsx", ".css"}),
                                 ("server", DASH / "server", {".py"})):
        for f in base.rglob("*"):
            skip = {"fixtures", "acceptance", "__pycache__"} & set(f.parts)
            if f.suffix not in suffixes or skip or f.name in ("contract.ts", "contract.py"):
                continue
            for n, line in enumerate(f.read_text(encoding="utf-8").splitlines(), 1):
                where = f"{f.relative_to(ROOT)}:{n}"
                if SUPPRESSIONS[area].search(line):
                    problems.append(f"{where}: suppression comment")
                if area == "web" and EXTERNAL.search(line):
                    problems.append(f"{where}: external address (the demo must work offline)")
    if problems:
        print("\n".join(problems))
        raise Failed("source rules")
    print("    ok")


def port_free(port: int) -> bool:
    with socket.socket() as s:
        s.settimeout(0.5)
        return s.connect_ex(("127.0.0.1", port)) != 0


def run(phase: int) -> None:
    step("frozen files", [PY, str(DASH / "scripts/guard.py")])
    activate(phase)
    source_rules()
    step("python lint", [PY, "-m", "ruff", "check", "dashboard"])
    found = sorted((DASH / "tests/acceptance").glob("test_p*.py"))
    tests = [str(f.relative_to(ROOT)) for f in found
             if int(re.match(r"test_p(\d+)", f.name).group(1)) <= phase]
    step("python acceptance tests", [PY, "-m", "pytest", "-q", "-p", "no:cacheprovider", *tests])
    if phase >= 7:
        npm = shutil.which("npm") or "npm"
        if not (WEB / "node_modules").is_dir():
            step("install web packages", [npm, "ci"], WEB)
        generator = str(DASH / "scripts/gen_contract_ts.py")
        step("contract types are generated", [PY, generator, "--check"])
        step("web typecheck, lint, tests, build", [npm, "run", "check"], WEB)
    specs = [f"e2e/{name}" for name, first in E2E.items()
             if name.endswith(".spec.ts") and phase >= first]
    if specs:
        if not port_free(8800):
            print("Port 8800 is busy. Stop the running dashboard server, then run the gate again.")
            raise Failed("port 8800 busy")
        try:
            step("browser tests", [shutil.which("npx") or "npx", "playwright", "test", *specs], WEB)
        finally:
            for f in (ROOT / "data/dashboard/datasets").glob("*e2e-capture*"):
                f.unlink()
    step("frozen files again", [PY, str(DASH / "scripts/guard.py")])


def git(*args: str) -> str:
    return subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=True).stdout.strip()


def main() -> None:
    if len(sys.argv) != 2 or not re.fullmatch(r"P?([1-9]|1[0-5])", sys.argv[1]):
        sys.exit("usage: gate.py P<1-15>")
    phase = int(sys.argv[1].lstrip("P"))
    activate(phase)
    clean = not git("status", "--porcelain")
    head = git("rev-parse", "--short", "HEAD")
    try:
        run(phase)
        result = "PASSED"
    except Failed as why:
        result = f"FAILED at {why}"
    except subprocess.TimeoutExpired as why:
        result = f"FAILED: timeout in {why.cmd}"
    LOG.parent.mkdir(parents=True, exist_ok=True)
    with open(LOG, "a", encoding="utf-8") as f:
        state = "clean" if clean else "uncommitted changes"
        f.write(f"{datetime.now():%Y-%m-%d %H:%M} P{phase} {result} at {head} ({state})\n")
    print(f"\nGATE {result}")
    if result != "PASSED":
        sys.exit(1)
    if clean:
        name, n = f"dash-p{phase}", 2
        while git("tag", "--list", name):
            name, n = f"dash-p{phase}-{n}", n + 1
        git("tag", name)
        print(f"Tagged {head} as {name}. Now commit the log: P{phase}.gate: record gate pass")
    else:
        print("Not tagged: commit your changes first, then run the gate again.")
        sys.exit(2)


if __name__ == "__main__":
    main()
