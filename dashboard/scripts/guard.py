#!/usr/bin/env python3
"""Keeps the spec, the tests and the wire contract unchanged. Standard library only. FROZEN.

    python3 dashboard/scripts/guard.py             check frozen files and test copies
    python3 dashboard/scripts/guard.py --staged    the same, plus the staged files (pre-commit)
    python3 dashboard/scripts/guard.py --message F check a commit message (commit-msg hook)
    python3 dashboard/scripts/guard.py --reseal    human only: accept changed frozen files
"""

from __future__ import annotations

import argparse
import hashlib
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
MANIFEST = ROOT / "dashboard/scripts/frozen.sha256"

# Directories where every file is frozen and no new file may appear.
FROZEN_DIRS = ["dashboard/spec", "dashboard/design", "dashboard/tests",
               "dashboard/web/src/fixtures"]
# Individually frozen files.
FROZEN_FILES = [
    "dashboard/server/contract.py",
    "dashboard/web/src/contract.ts",
    "dashboard/web/src/store/types.ts",
    "dashboard/web/package.json",
    "dashboard/web/package-lock.json",
    "dashboard/web/vite.config.ts",
    "dashboard/web/tsconfig.json",
    "dashboard/web/eslint.config.js",
    "dashboard/web/playwright.config.ts",
    "dashboard/web/scripts/shots.mjs",
    "dashboard/scripts/guard.py",
    "dashboard/scripts/gate.py",
    "dashboard/scripts/activate.py",
    "dashboard/scripts/gen_contract_ts.py",
    "dashboard/scripts/record_fixtures.py",
    "dashboard/scripts/hooks/pre-commit",
    "dashboard/scripts/hooks/commit-msg",
    ".opencode/opencode.json",
]
FROZEN_GLOBS = [".opencode/agents/*.md", ".opencode/commands/*.md", ".opencode/skills/*/SKILL.md"]
# Copies made by activate.py must stay identical to their frozen source.
MIRRORS = [("dashboard/tests/web", "dashboard/web/src/acceptance"),
           ("dashboard/tests/e2e", "dashboard/web/e2e")]

ALLOWED_PREFIXES = ("dashboard/", ".opencode/")
ALLOWED_FILES = {".gitignore", "README.md"}
BANNED_PARTS = {"node_modules", "dist", "__pycache__", "test-results", "playwright-report",
                ".env"}
MAX_BYTES = 5 * 1024 * 1024
MESSAGE = re.compile(r"^(P([1-9]|1[0-5])\.(\d+|gate|review)|kit|fix|docs|chore)"
                     r"(\([\w./-]+\))?: \S.{3,}")


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes().replace(b"\r\n", b"\n")).hexdigest()


def walk(directory: str) -> list[str]:
    base = ROOT / directory
    return sorted(p.relative_to(ROOT).as_posix() for p in base.rglob("*")
                  if p.is_file() and "__pycache__" not in p.parts and p.name != ".DS_Store")


def current_frozen() -> list[str]:
    files = [f for d in FROZEN_DIRS for f in walk(d)]
    files += [f for f in FROZEN_FILES if (ROOT / f).is_file()]
    files += [p.relative_to(ROOT).as_posix() for g in FROZEN_GLOBS for p in ROOT.glob(g)]
    return sorted(set(files))


def read_manifest() -> dict[str, str]:
    if not MANIFEST.is_file():
        sys.exit("guard: dashboard/scripts/frozen.sha256 is missing")
    pairs = (line.split("  ", 1) for line in MANIFEST.read_text().splitlines() if line)
    return {path: sha for sha, path in pairs}


def check_frozen() -> list[str]:
    want = read_manifest()
    problems = []
    for path, sha in want.items():
        f = ROOT / path
        if not f.is_file():
            problems.append(f"frozen file deleted: {path}")
        elif digest(f) != sha:
            problems.append(f"frozen file changed: {path}")
    for path in current_frozen():
        if path not in want:
            problems.append(f"new file inside a frozen area: {path}")
    for source, copy in MIRRORS:
        if not (ROOT / copy).is_dir():
            continue
        for f in walk(copy):
            original = ROOT / source / Path(f).relative_to(copy)
            if not original.is_file():
                problems.append(f"unexpected file in {copy}: {f}")
            elif digest(original) != digest(ROOT / f):
                problems.append(f"activated test differs from its frozen source: {f}")
    return problems


def check_staged() -> list[str]:
    out = subprocess.run(["git", "diff", "--cached", "--name-only", "--diff-filter=ACMR", "-z"],
                         cwd=ROOT, capture_output=True, text=True, check=True).stdout
    problems = []
    for path in filter(None, out.split("\0")):
        if not (path.startswith(ALLOWED_PREFIXES) or path in ALLOWED_FILES):
            problems.append(f"outside the allowed area: {path}")
        parts = set(Path(path).parts)
        if parts & BANNED_PARTS or path.endswith((".db", ".db-wal", ".db-shm", ".pyc")):
            problems.append(f"generated or private file must not be committed: {path}")
        f = ROOT / path
        if f.is_file() and f.stat().st_size > MAX_BYTES:
            problems.append(f"file larger than 5 MB: {path}")
    return problems


def report(problems: list[str]) -> None:
    if problems:
        print("guard FAILED:\n  " + "\n  ".join(problems))
        print("Restore frozen files with: git checkout -- <path>  (never edit them)")
        sys.exit(1)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--staged", action="store_true")
    parser.add_argument("--message")
    parser.add_argument("--reseal", action="store_true")
    args = parser.parse_args()
    if args.message:
        first = Path(args.message).read_text(encoding="utf-8").splitlines()[0]
        if not (MESSAGE.match(first) or first.startswith(("Merge ", "Revert "))):
            report([f"bad commit message: {first!r}. Use 'P3.2: add running tally' "
                    "(or fix:/docs:/chore:)."])
        return
    if args.reseal:
        if not sys.stdin.isatty() or input("Type RESEAL to accept changed files: ") != "RESEAL":
            sys.exit("guard: reseal needs a person at a terminal")
        MANIFEST.write_text("".join(f"{digest(ROOT / p)}  {p}\n" for p in current_frozen()))
        print("resealed")
    report(check_frozen() + (check_staged() if args.staged else []))
    seal = hashlib.sha256(MANIFEST.read_bytes()).hexdigest()[:16]
    print(f"guard ok ({len(read_manifest())} frozen files, seal {seal})")


if __name__ == "__main__":
    main()
