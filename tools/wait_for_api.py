"""Wait until the XPRisk API answers ``GET /health`` (used by demo.cmd).

    python tools/wait_for_api.py [--url http://127.0.0.1:8000] [--timeout 30] [--once]

Exit 0 when /health returns 200, 1 when the timeout passes first. ``--once``
checks a single time, to decide whether an API is already running.
"""

from __future__ import annotations

import argparse
import sys
import time

import httpx


def healthy(url: str) -> bool:
    try:
        return httpx.get(f"{url.rstrip('/')}/health", timeout=2.0).status_code == 200
    except httpx.HTTPError:
        return False


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--url", default="http://127.0.0.1:8000")
    parser.add_argument("--timeout", type=float, default=30.0)
    parser.add_argument("--once", action="store_true")
    args = parser.parse_args(argv)

    deadline = time.monotonic() + (0 if args.once else args.timeout)
    while True:
        if healthy(args.url):
            return 0
        if time.monotonic() >= deadline:
            return 1
        time.sleep(1.0)


if __name__ == "__main__":
    sys.exit(main())
