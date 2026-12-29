"""Sets Patina up the first time, then runs it. Uses only the standard library.

The virtual environment and all data live outside this folder, so the clone stays clean, a synced folder such as
OneDrive does not have to copy them, and Windows and WSL can share one clone.
"""

from __future__ import annotations

import hashlib
import os
import shutil
import signal
import subprocess
import sys
import venv
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MIN = (3, 12)


def home() -> Path:
    if os.environ.get("PATINA_HOME"):
        return Path(os.environ["PATINA_HOME"]).resolve()
    if sys.platform == "win32":
        return Path(os.environ.get("LOCALAPPDATA", Path.home() / "AppData" / "Local")) / "Patina"
    return Path(os.environ.get("XDG_DATA_HOME", Path.home() / ".local" / "share")) / "patina"


def python_in(env: Path) -> Path:
    return env / ("Scripts/python.exe" if sys.platform == "win32" else "bin/python")


def ensure(env: Path) -> Path:
    """Create or refresh the environment. Does nothing when it already matches requirements.txt."""
    req = ROOT / "requirements.txt"
    want = hashlib.sha256(req.read_bytes() + sys.version.encode()).hexdigest()
    stamp, py = env / "patina.stamp", python_in(env)
    if py.exists() and stamp.exists() and stamp.read_text() == want:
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
    py = python_in(base / "runtime" / "venv")
    if (base / "demo").exists() and py.exists():  # Also takes the demo's key out of the system's keystore.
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


def main() -> int:
    if sys.version_info < MIN:
        sys.exit(f"Patina needs Python {MIN[0]}.{MIN[1]} or later. This is Python {sys.version.split()[0]}.")
    args = sys.argv[1:] or ["--help"]
    base = home()
    if args == ["uninstall"]:
        return uninstall(base)
    py = ensure(base / "runtime" / "venv")
    env = {**os.environ, "PATINA_HOME": str(base), "PYTHONPYCACHEPREFIX": str(base / "runtime" / "pycache"), "PYTHONUTF8": "1",
           "PYTHONPATH": str(ROOT)}  # fmt: skip
    if sys.platform != "win32":
        os.execve(py, [str(py), "-m", "patina", *args], env)
    # Ctrl+C reaches both processes. Patina shuts down cleanly, and this one only waits for it.
    p = subprocess.Popen([py, "-m", "patina", *args], env=env)
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    return p.wait()


if __name__ == "__main__":
    sys.exit(main())
