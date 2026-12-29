"""Secrets that exist in clear text only while they are being used."""

from __future__ import annotations

import contextlib
import sys
from collections.abc import Callable, Iterator


def wipe(buf: bytearray) -> None:
    """Overwrite the buffer where it is. The length stays the same, so Python does not move it first."""
    buf[:] = bytes(len(buf))


class Secret:
    """Holds the encrypted form, and decrypts it for the length of a `with` block. It never shows its value when printed."""

    __slots__ = ("_reveal",)

    def __init__(self, reveal: Callable[[], bytearray]):
        self._reveal = reveal

    @classmethod
    def of(cls, text: str) -> Secret:
        """For values that are not in the vault, such as those in tests."""
        return cls(lambda: bytearray(text, "utf-8"))

    def reveal(self) -> bytearray:
        """The caller must wipe the result. Prefer `with secret.use()`."""
        return self._reveal()

    @contextlib.contextmanager
    def use(self) -> Iterator[bytearray]:
        buf = self._reveal()
        try:
            yield buf
        finally:
            wipe(buf)

    def __repr__(self) -> str:
        return "Secret(hidden)"

    def __reduce__(self):
        raise TypeError("a Secret cannot be copied out of the process")


def harden_process() -> None:
    """Keep memory out of crash dumps. On Linux this also stops other programs of the same user from reading it."""
    import ctypes

    with contextlib.suppress(Exception):
        if sys.platform == "win32":
            ctypes.WinDLL("kernel32").WerSetFlags(1)  # WER_FAULT_REPORTING_FLAG_NOHEAP
        else:
            import resource

            resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
            if sys.platform == "linux":
                ctypes.CDLL(None).prctl(4, 0, 0, 0, 0)  # PR_SET_DUMPABLE
