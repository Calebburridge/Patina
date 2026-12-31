"""Sets Patina up the first time, then runs it, and swaps in updates while it is stopped. Uses only the standard library.

The virtual environment and all data live outside this folder, so the clone stays clean, a synced folder such as
OneDrive does not have to copy them, and Windows and WSL can share one clone.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import shutil
import signal
import sqlite3
import subprocess
import sys
import time
import venv
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MIN = (3, 12)
RESTART = 75  # Patina's exit code when it wants to be started again, for an update.
PATIENCE = 600  # Seconds a new version may take to start. It may have a large database to convert.


def home() -> Path:
    if os.environ.get("PATINA_HOME"):
        return Path(os.environ["PATINA_HOME"]).resolve()
    if sys.platform == "win32":
        return Path(os.environ.get("LOCALAPPDATA", Path.home() / "AppData" / "Local")) / "Patina"
    return Path(os.environ.get("XDG_DATA_HOME", Path.home() / ".local" / "share")) / "patina"


def python_in(env: Path) -> Path:
    return env / ("Scripts/python.exe" if sys.platform == "win32" else "bin/python")


def ready(env: Path, want: str) -> bool:
    stamp = env / "patina.stamp"
    return python_in(env).exists() and stamp.exists() and stamp.read_text() == want


def ensure(runtime: Path, req: Path = ROOT / "requirements.txt") -> Path:
    """The Python of an environment that matches the requirements. Creates it if there is none.

    Each set of requirements has its own folder, so the old one is still there if an update has to be undone."""
    text = req.read_bytes()
    old = runtime / "venv"  # Patina 1.0 had one folder.
    if ready(old, hashlib.sha256(text + sys.version.encode()).hexdigest()):
        return python_in(old)
    want = hashlib.sha256(text.replace(b"\r\n", b"\n").strip() + sys.version.encode()).hexdigest()
    env = runtime / f"venv-{want[:12]}"
    stamp, py = env / "patina.stamp", python_in(env)
    if ready(env, want):
        return py
    print(f"Setting up Patina in {env}. This happens once and takes about a minute.", flush=True)
    try:
        import ensurepip  # noqa: F401
    except ImportError:
        v = f"{sys.version_info[0]}.{sys.version_info[1]}"
        sys.exit(f"Python's venv module is missing. On Ubuntu or Debian, install it and run this again:\n\n"
                 f"  sudo apt install -y python3-venv\n\n(or python{v}-venv if you use a second Python)")  # fmt: skip
    if env.exists():
        shutil.rmtree(env)
    env.parent.mkdir(parents=True, exist_ok=True)
    venv.create(env, with_pip=True)
    r = subprocess.run([py, "-m", "pip", "install", "--quiet", "--disable-pip-version-check", "--require-hashes", "-r", req], check=False)
    if r.returncode:
        sys.exit("\nThe Python packages could not be installed. See the message above. Behind a proxy, set HTTPS_PROXY and run this again.")
    stamp.write_text(want)
    return py


def uninstall(base: Path) -> int:
    for name in ("data", "demo"):
        if (base / name / "patina.pid").exists():
            print("Stop Patina first, with the stop command.")
            return 1
    py = next((p for p in map(python_in, (base / "runtime").glob("venv*")) if p.exists()), None)
    if (base / "demo").exists() and py:  # Also takes the demo's key out of the system's keystore.
        subprocess.run([py, "-m", "patina", "--home", str(base), "reset"], check=False, env={**os.environ, "PYTHONPATH": str(ROOT)})
    for name in ("runtime", "demo"):
        if (base / name).exists():
            shutil.rmtree(base / name)
            print(f"Removed {base / name}")
    if (base / "data").exists():
        print(f"\nKept your real data in {base / 'data'}.\nDelete that folder yourself if you no longer need the backups in it.")
    elif base.exists() and not any(base.iterdir()):
        base.rmdir()
    print("You can now delete this folder too.")
    return 0


# -- updates ---------------------------------------------------------------------------------------


def git(*args: str) -> str:
    r = subprocess.run(["git", "-c", f"core.hooksPath={os.devnull}", *args], cwd=ROOT, capture_output=True, check=False)
    if r.returncode:
        raise RuntimeError(r.stderr.decode("utf-8", "replace").strip()[-400:] or f"git {args[0]} failed")
    return r.stdout.decode("utf-8", "replace").strip()


def copy_database(src: Path, dest: Path) -> None:
    part = dest.with_suffix(".part")
    part.unlink(missing_ok=True)
    with contextlib.closing(sqlite3.connect(src)) as a, contextlib.closing(sqlite3.connect(part)) as b:
        a.backup(b)
    if sys.platform != "win32":
        part.chmod(0o600)
    os.replace(part, dest)


def put_back(copy: Path, db: Path) -> None:
    """Keeps the copy, so that this can be done again if the power fails halfway."""
    for wait in (0.2, 1, 3, 0):  # Windows can hold a file for a moment after its program has ended.
        try:
            for end in ("-wal", "-shm"):
                Path(f"{db}{end}").unlink(missing_ok=True)
            part = db.with_suffix(".part")
            shutil.copy(copy, part)
            os.replace(part, db)
            return
        except PermissionError:
            if not wait:
                raise
            time.sleep(wait)


def watch(cmd: list, env: dict, note: Path) -> tuple[int, bool]:
    """Runs Patina, and tells whether it came up. Patina removes the note once its server answers."""
    p = subprocess.Popen(cmd, env=env)
    before = signal.signal(signal.SIGINT, signal.SIG_IGN)  # Ctrl+C reaches Patina too, and Patina decides.
    asked = []
    signal.signal(signal.SIGTERM, lambda *_: (asked.append(1), p.terminate()))
    end = time.time() + PATIENCE
    try:
        while note.exists():  # Only looked at until it is gone. A later update writes a new one.
            if p.poll() is not None:
                return p.returncode, p.returncode == 0 or bool(asked)
            if time.time() > end:
                p.kill()
                p.wait()
                return 1, False
            time.sleep(0.1)
        return p.wait(), True
    finally:  # An ignored signal would stay ignored in whatever this process starts next.
        signal.signal(signal.SIGINT, before)
        signal.signal(signal.SIGTERM, signal.SIG_DFL)


def update(base: Path, args: list[str], env: dict) -> int | None:
    """Installs the update that Patina has downloaded, and goes back if the new version does not start.

    Returns None when there is nothing to do, or when the old version is back and should be started as usual."""
    note = base / "runtime" / "update.json"
    try:
        d = json.loads(note.read_text(encoding="utf-8"))
        old, new, db = d["from"], d["to"], Path(d["db"])
        head = git("rev-parse", "HEAD")
    except FileNotFoundError:
        return None
    except (OSError, ValueError, KeyError, RuntimeError):
        note.unlink(missing_ok=True)
        return None
    copy = db.with_name("before-update.db")
    if head not in (old, new):  # Somebody else changed the program in the meantime.
        note.unlink(missing_ok=True)
        copy.unlink(missing_ok=True)
        return None
    print(f"Updating Patina from {d['old']} to {d['version']}.", flush=True)
    copied = head == new and copy.exists()
    try:
        if head == old:
            copy_database(db, copy)
            copied = True
            git("merge", "--quiet", "--ff-only", new)
        py = ensure(base / "runtime")
        code, came_up = watch([py, "-m", "patina", *args], env, note)
        if came_up:
            return code
        error = f"Version {d['version']} did not start. Its messages are in the window or log Patina runs in."
    except (Exception, SystemExit) as exc:
        error = str(exc) or type(exc).__name__
    print(f"\nThe update failed. {error}\nGoing back to {d['old']}.", file=sys.stderr, flush=True)
    if copied:
        put_back(copy, db)
    if git("rev-parse", "HEAD") != old:
        git("reset", "--quiet", "--keep", old)
    note.with_name("update-failed.json").write_text(json.dumps({**d, "error": error}), encoding="utf-8")
    note.unlink(missing_ok=True)
    copy.unlink(missing_ok=True)
    return None


def main() -> int:
    if sys.version_info < MIN:
        sys.exit(f"Patina needs Python {MIN[0]}.{MIN[1]} or later. This is Python {sys.version.split()[0]}.")
    args = sys.argv[1:] or ["--help"]
    base = home()
    if args == ["uninstall"]:
        return uninstall(base)
    if args[0] == "prepare" and len(args) == 2:  # Patina asks for this before it stops for an update.
        ensure(base / "runtime", Path(args[1]))
        return 0
    env = {**os.environ, "PATINA_HOME": str(base), "PYTHONPYCACHEPREFIX": str(base / "runtime" / "pycache"), "PYTHONUTF8": "1",
           "PYTHONPATH": str(ROOT), "PYTHONSAFEPATH": "1", "PATINA_LAUNCHER": sys.executable, "PATINA_CHILD": "1"}  # fmt: skip
    code = update(base, args, env) if "start" in args else None
    if code is None:
        py = ensure(base / "runtime")
        if sys.platform != "win32":
            del env["PATINA_CHILD"]
            os.execve(py, [str(py), "-m", "patina", *args], env)
        # Ctrl+C reaches both processes. Patina shuts down cleanly, and this one only waits for it.
        p = subprocess.Popen([py, "-m", "patina", *args], env=env)
        signal.signal(signal.SIGINT, signal.SIG_IGN)
        code = p.wait()
    return again(env) if code == RESTART else code


def again(env: dict) -> int:
    """Start over with the launcher that is on disk now."""
    env = {k: v for k, v in env.items() if k not in ("PYTHONPATH", "PYTHONSAFEPATH", "PATINA_CHILD")} | {"PATINA_RESTARTED": "1"}
    cmd = [sys.executable, str(ROOT / "scripts" / "launch.py"), *sys.argv[1:]]
    if sys.platform != "win32":
        os.execve(sys.executable, cmd, env)
    p = subprocess.Popen(cmd, env=env)
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    return p.wait()


if __name__ == "__main__":
    sys.exit(main())
