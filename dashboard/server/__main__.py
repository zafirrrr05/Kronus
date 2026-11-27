"""Start the dashboard: `python -m dashboard.server [--host] [--port] [--check]`."""

from __future__ import annotations

import argparse
import sys

from dashboard.server.paths import REPO_ROOT
from dashboard.server.preflight import run_preflight

# The web build is not needed for --check to pass: the server answers without it.
OPTIONAL_FOR_CHECK = {"web_build"}


def print_checks() -> bool:
    """Prints one line per check. Returns True when every required check passed."""
    ready = True
    for item in run_preflight(REPO_ROOT):
        mark = "[ok]" if item.ok else "[!!]"
        line = f"{mark} {item.id}: {item.detail}"
        if item.fix:
            line += f"\n      fix: {item.fix}"
        print(line)
        if not item.ok and item.id not in OPTIONAL_FOR_CHECK:
            ready = False
    return ready


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m dashboard.server",
                                     description="KRONUS demonstration dashboard")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8800)
    parser.add_argument("--check", action="store_true",
                        help="only check that this machine is ready, then exit")
    args = parser.parse_args(argv)

    ready = print_checks()
    if args.check:
        return 0 if ready else 1
    if not ready:
        print("Some checks failed (see the fix lines above). The Set up screen lists them too.")

    # Imported here so that --check works on a machine where the app cannot load yet.
    import uvicorn

    from dashboard.server.app import create_app

    print(f"KRONUS dashboard: http://{args.host}:{args.port}")
    uvicorn.run(create_app(REPO_ROOT), host=args.host, port=args.port, log_level="info",
                timeout_graceful_shutdown=3)
    return 0


if __name__ == "__main__":
    sys.exit(main())
