#!/usr/bin/env python3
"""Simple backend health monitor for the XDPShieldLB controller."""

from __future__ import annotations

import argparse
import subprocess
import sys
import time
import urllib.error
import urllib.request
from dataclasses import dataclass


@dataclass(frozen=True)
class Backend:
    url: str
    ifindex: int


def parse_backend(value: str) -> Backend:
    if "," not in value:
        raise argparse.ArgumentTypeError("backend must look like url,ifindex")
    url, ifindex = value.rsplit(",", 1)
    return Backend(url=url, ifindex=int(ifindex))


def healthy(url: str, timeout: float) -> bool:
    try:
        with urllib.request.urlopen(url, timeout=timeout) as response:
            return 200 <= response.status < 300
    except (urllib.error.URLError, TimeoutError, ValueError):
        return False


def rebuild(controller: str, backends: list[Backend], table_size: int, rate_limit: int) -> int:
    cmd = [controller, "--table-size", str(table_size), "--rate-limit", str(rate_limit)]
    for backend in backends:
        host = backend.url.split("//", 1)[-1].split("/", 1)[0].split(":", 1)[0]
        cmd.extend(["--backend", f"{host},{backend.ifindex}"])
    print("Rebuilding Maglev table for", [b.url for b in backends], flush=True)
    return subprocess.call(cmd)


def main() -> int:
    parser = argparse.ArgumentParser(description="Monitor backend health and refresh Maglev membership.")
    parser.add_argument("--controller", required=True, help="Path to the user-space controller binary")
    parser.add_argument("--backend", required=True, action="append", type=parse_backend,
                        help="Backend health endpoint and egress ifindex, e.g. http://10.0.0.11:8080/health,3")
    parser.add_argument("--interval", type=float, default=5.0)
    parser.add_argument("--timeout", type=float, default=1.5)
    parser.add_argument("--table-size", type=int, default=257)
    parser.add_argument("--rate-limit", type=int, default=1000)
    args = parser.parse_args()

    previous: tuple[Backend, ...] | None = None

    while True:
        active = tuple(backend for backend in args.backend if healthy(backend.url, args.timeout))
        if active != previous and active:
            rc = rebuild(args.controller, list(active), args.table_size, args.rate_limit)
            if rc != 0:
                print(f"controller exited with status {rc}", file=sys.stderr, flush=True)
            previous = active
        elif not active:
            print("No healthy backends detected; keeping the previous table.", flush=True)
        time.sleep(args.interval)


if __name__ == "__main__":
    raise SystemExit(main())
