"""Runs a set of simulated devices until stdin closes or the process is stopped."""

import argparse
import asyncio
import contextlib
import logging
import sys
import threading
from pathlib import Path

from . import fleet


async def run(args) -> None:
    syslog = None
    if args.syslog:
        h, _, p = args.syslog.rpartition(":")
        syslog = (h, int(p))
    f = await fleet.start(args.count, args.state, args.control, syslog, ports=args.ports, time_scale=args.time_scale)
    print(f"Simulator: {len(f.devices)} devices ready, control port {f.control_port}", flush=True)
    stop = asyncio.Event()
    if args.parent:
        # The parent holds our stdin open. When it exits for any reason, stdin closes and so do we.
        loop = asyncio.get_running_loop()
        threading.Thread(target=lambda: (sys.stdin.buffer.read(), loop.call_soon_threadsafe(stop.set)), daemon=True).start()
    try:
        await stop.wait()
    finally:
        await f.stop()


def main() -> None:
    p = argparse.ArgumentParser(prog="patina_sim", description="Simulated network devices")
    p.add_argument("--count", type=int, default=22)
    p.add_argument("--ports", type=int, default=12, help="ports per switch, which sets the config length")
    p.add_argument("--state", type=Path)
    p.add_argument("--control", type=int, default=22990)
    p.add_argument("--syslog", help="host:port to send change messages to")
    p.add_argument("--time-scale", type=float, default=1.0, help="speed of rollback timers, for tests")
    p.add_argument("--parent", type=int)
    args = p.parse_args()
    logging.basicConfig(level=logging.ERROR)
    with contextlib.suppress(KeyboardInterrupt):
        asyncio.run(run(args))


if __name__ == "__main__":
    main()
