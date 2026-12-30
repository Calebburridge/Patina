"""A demo leaves nothing behind. Its data is deleted before it starts and after it ends.

People try the demo with their own devices and logins, so a leftover folder is a real leak. Three things delete it: the demo
itself when it stops, a small helper process when the demo was killed or its window was closed, and the next start.
"""

from __future__ import annotations

import contextlib
import json
import os
import sqlite3
import subprocess
import sys
import time
from pathlib import Path

from .keystore import forget_id, shred

PID = "patina.pid"
KEY = "patina.keyid"  # Which key to delete. Only its name, never the key.


def wipe(home: Path) -> str:
    """Delete everything in the demo's folder, and the key that opens it. Returns the reason if something is left."""
    if not home.exists():
        return ""
    problem = ""
    try:
        if key_id := _key_id(home):
            forget_id(key_id)
    except Exception as exc:  # Whatever went wrong with the key, the data itself still has to go.
        problem = f"The demo's key is still in the keystore ({exc})."
    last: OSError | None = None
    for _ in range(50):  # Windows can hold a file for a moment after its program has ended.
        try:
            # The marker goes last, so that a run cut short is still seen as unfinished.
            for p in sorted(home.rglob("*"), key=lambda p: (p.name == PID, -len(p.parts))):
                if p.is_dir() and not p.is_symlink():
                    p.rmdir()
                elif p.name.startswith("patina.db"):
                    shred(p)
                else:
                    p.unlink(missing_ok=True)
            home.rmdir()
        except OSError as exc:
            last = exc
        if not home.exists():
            return problem
        time.sleep(0.1)
    return f"{home} could not be deleted ({last}). Is something still using it?"


def _key_id(home: Path) -> str:
    """From a file of its own. Right after a kill, Windows can refuse to open the database for a moment."""
    with contextlib.suppress(FileNotFoundError):
        return (home / KEY).read_text(encoding="ascii")
    db = home / "patina.db"
    if not db.exists():
        return ""
    # Patina 1.0 had no such file, and a demo can be killed before it is written.
    for wait in (0.1, 0.3, 1, 2, 0):
        try:
            with contextlib.closing(sqlite3.connect(db)) as c:
                row = c.execute("SELECT value FROM settings WHERE key='_key_id'").fetchone()
                return str(json.loads(row[0])) if row else ""
        except sqlite3.Error as exc:
            if "no such table" in str(exc):  # Killed before there was a key.
                return ""
            error = exc
            time.sleep(wait)
    raise error


def remember_key(home: Path, key_id: str) -> None:
    (home / KEY).write_text(key_id, encoding="ascii")


def begin(home: Path) -> str:
    """An empty folder, marked as ours. Returns the reason if that is not possible."""
    if problem := wipe(home):
        return problem
    home.mkdir(parents=True)
    (home / PID).write_text(str(os.getpid()), encoding="ascii")
    return ""


def start_cleaner(home: Path) -> subprocess.Popen:
    """A helper that outlives this process. Its input closes when this process ends, however that happens."""
    flags = subprocess.DETACHED_PROCESS | subprocess.CREATE_NEW_PROCESS_GROUP if sys.platform == "win32" else 0
    return subprocess.Popen(  # noqa: S603
        [sys.executable, "-m", "patina.demo", str(home), str(os.getpid())], stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL, creationflags=flags, start_new_session=sys.platform != "win32", cwd=Path(__file__).parent.parent)  # fmt: skip


def clean_after(home: Path, pid: str) -> None:
    sys.stdin.buffer.read()  # Returns when the demo is gone.
    with contextlib.suppress(OSError):
        if (home / PID).read_text(encoding="ascii") == pid:  # Otherwise the demo cleaned up, or a new one has started.
            wipe(home)


if __name__ == "__main__":
    clean_after(Path(sys.argv[1]), sys.argv[2])
