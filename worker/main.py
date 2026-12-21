"""Background worker.

In Phase 0 the worker only proves it can start with a valid config, then idles
until stopped. Push and rollback jobs (and the write credential) arrive in
Phase 3; until then this process has no way to change a device.
"""

from __future__ import annotations

import logging
import signal
import threading
from types import FrameType

from app.settings import AppConfig

log = logging.getLogger(__name__)


def run(config: AppConfig, stop: threading.Event | None = None) -> int:
    stop = stop or threading.Event()

    def _handle(_signum: int, _frame: FrameType | None) -> None:
        stop.set()

    if threading.current_thread() is threading.main_thread():
        signal.signal(signal.SIGTERM, _handle)
        signal.signal(signal.SIGINT, _handle)

    log.info(
        "worker started: no job types are implemented yet; push_enabled=%s",
        str(config.push_enabled).lower(),
    )
    while not stop.wait(timeout=60):
        pass
    log.info("worker stopped")
    return 0
