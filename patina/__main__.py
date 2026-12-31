"""Command line: start, stop, demo, reset and a few maintenance commands."""

from __future__ import annotations

import argparse
import asyncio
import getpass
import ipaddress
import json
import logging
import os
import platform
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import time
import webbrowser
from pathlib import Path

from . import __version__
from .secret import harden_process


def default_home() -> Path:
    if os.environ.get("PATINA_HOME"):
        return Path(os.environ["PATINA_HOME"])
    if sys.platform == "win32":
        return Path(os.environ.get("LOCALAPPDATA", Path.home() / "AppData" / "Local")) / "Patina"
    return Path(os.environ.get("XDG_DATA_HOME", Path.home() / ".local" / "share")) / "patina"


def fail(msg: str) -> int:
    print(f"Patina: {msg}", file=sys.stderr)
    return 1


def is_loopback(host: str) -> bool:
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return host == "localhost"


def port_free(host: str, port: int) -> bool:
    with socket.socket(socket.AF_INET6 if ":" in host else socket.AF_INET) as s:
        if sys.platform != "win32":
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            s.bind((host, port))
            return True
        except OSError:
            return False


def run_demo(args) -> int:
    """A demo always starts empty and is deleted when it ends."""
    from . import demo

    home = args.home / "demo"
    if not is_loopback(args.host):
        return fail("demo mode only listens on this computer. Leave out --host.")
    if not port_free(args.host, args.port):
        return fail(in_use(args.port))
    for _ in range(50):  # A demo that was killed needs a moment to let go of its simulated devices.
        if port_free("127.0.0.1", CONTROL):
            break
        time.sleep(0.1)
    else:
        return fail(f"port {CONTROL} is in use. Another demo may be running.")
    if problem := demo.begin(home):
        return fail(f"the last demo could not be cleared, so this one was not started. {problem}")
    cleaner = demo.start_cleaner(home)
    try:
        return serve(args, True)
    finally:
        problem = demo.wipe(home)
        print(f"Patina: {problem}" if problem else "The demo's data has been deleted.", flush=True)
        if cleaner.stdin:
            cleaner.stdin.close()


def in_use(port: int) -> str:
    return f"port {port} is already in use. Is Patina running already? Stop it, or choose another with --port."


def serve(args, demo: bool = False) -> int:
    import uvicorn

    from .app import create_app
    from .core import Core
    from .demo import remember_key
    from .updates import RESTART
    from .vault import VaultError

    home: Path = args.home / ("demo" if demo else "data")
    tls = bool(args.tls_cert and args.tls_key)
    if bool(args.tls_cert) != bool(args.tls_key):
        return fail("give both --tls-cert and --tls-key.")
    if not is_loopback(args.host) and not tls and not args.insecure_http:
        return fail("listening beyond this computer needs HTTPS. Add --tls-cert and --tls-key (see docs/USER_GUIDE.md), "
                    "or --insecure-http if a proxy in front of Patina provides HTTPS.")  # fmt: skip
    if not port_free(args.host, args.port):
        return fail(in_use(args.port))
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    for noisy in ("asyncssh", "httpx", "httpcore"):
        logging.getLogger(noisy).setLevel(logging.ERROR)
    harden_process()
    try:
        core = Core(home, demo)
    except (VaultError, RuntimeError) as exc:
        return fail(str(exc))
    if demo:
        remember_key(home, core.key.key_id)

    code = ""
    if (not is_loopback(args.host) or args.allow_host) and core.db.val("SELECT COUNT(*) FROM users") == 0:
        code = secrets.token_hex(4)
    allowed = {"localhost", "127.0.0.1", "::1", *args.allow_host}
    if not is_loopback(args.host):
        allowed |= {args.host, socket.gethostname().lower(), socket.getfqdn().lower()}
        if args.host in ("0.0.0.0", "::"):
            allowed |= {i[4][0] for i in socket.getaddrinfo(socket.gethostname(), None)}
    stop_file = home / "stop"
    stop_file.unlink(missing_ok=True)
    sim: subprocess.Popen | None = None
    if demo:
        sim = start_sim(args, home)
        if sim is None:
            core.db.close()
            return fail("the simulated devices did not start. See the messages above.")
        seed_demo(core, args, home)

    shown = "localhost" if is_loopback(args.host) or args.host in ("0.0.0.0", "::") else args.host
    url = f"{'https' if tls else 'http'}://{shown}:{args.port}"

    again = False

    async def on_start(app) -> None:
        print(f"\n  Patina {__version__} is running at {url}")
        if demo:
            print(f"  Demo mode: {args.devices} simulated devices. Every demo starts fresh, and all of its data is deleted when it stops.")
        if not core.key.strong:
            print(f"  Note: this system offers no keystore, so the master key is in {core.key.label}.")
        if not demo and not core.db.setting("_recovery_saved_at"):
            print("  Note: no recovery file yet. Without one, a lost computer means lost backups. Run: export-key FILE")
        if code:
            print(f"  Setup code for the first admin account: {code}")
        print("  Press Ctrl+C to stop.\n", flush=True)
        if demo and core.db.val("SELECT COUNT(*) FROM devices WHERE status='never'"):
            app.state.jobs.backup(core.select({"all": True}), "system", "First backup of the demo network", "scheduled")
        if not args.no_browser and not os.environ.get("PATINA_RESTARTED") and (os.environ.get("BROWSER") or "microsoft" not in platform.release().lower()):  # WSL has none.
            asyncio.get_running_loop().run_in_executor(None, webbrowser.open, url)

        async def watch() -> None:
            while not stop_file.exists():
                await asyncio.sleep(0.5)
            stop_file.unlink(missing_ok=True)
            server.should_exit = True

        app.state.watch = asyncio.ensure_future(watch())
        app.state.updates.restart = restart
        app.state.up = asyncio.ensure_future(up(app))

    async def up(app) -> None:
        while not server.started:
            await asyncio.sleep(0.05)
        app.state.updates.started()
        app.state.updates.start()

    def restart() -> None:
        nonlocal again
        again = server.should_exit = True

    app = create_app(core, setup_code=code, allowed_hosts=allowed, on_start=on_start)
    config = uvicorn.Config(app, host=args.host, port=args.port, log_level="warning", access_log=False, ssl_certfile=args.tls_cert,
                            ssl_keyfile=args.tls_key, ws_ping_interval=20, timeout_graceful_shutdown=5, server_header=False,
                            ws_max_size=2**20)  # fmt: skip
    server = uvicorn.Server(config)
    pid = home / "patina.pid"
    pid.write_text(str(os.getpid()), encoding="ascii")
    try:
        server.run()
    except KeyboardInterrupt:
        pass
    finally:
        core.db.close()
        if sim:
            stop_sim(sim)
        if not demo:  # The demo's cleanup removes it last.
            pid.unlink(missing_ok=True)
        print("Patina is restarting for an update." if again else "Patina has stopped.", flush=True)
    if again:
        return RESTART
    return 0 if server.started else 1


def relaunch() -> int:
    """On Linux the launcher became this process, so this process becomes the launcher again."""
    launcher = Path(__file__).resolve().parent.parent / "scripts" / "launch.py"
    env = {k: v for k, v in os.environ.items() if k not in ("PYTHONPATH", "PYTHONSAFEPATH")} | {"PATINA_RESTARTED": "1"}
    os.execve(os.environ["PATINA_LAUNCHER"], [os.environ["PATINA_LAUNCHER"], str(launcher), *sys.argv[1:]], env)  # noqa: S606


# -- demo ------------------------------------------------------------------------------------------

CONTROL = 22990


def start_sim(args, home: Path) -> subprocess.Popen | None:
    if not port_free("127.0.0.1", CONTROL):
        print(f"Port {CONTROL} is in use. Another demo may be running.", file=sys.stderr)
        return None
    cmd = [sys.executable, "-m", "patina_sim", "--count", str(args.devices), "--state", str(home / "simulator.json"), "--control", str(CONTROL),
           "--syslog", "127.0.0.1:5514", "--parent", str(os.getpid())]  # fmt: skip
    flags = subprocess.CREATE_NEW_PROCESS_GROUP if sys.platform == "win32" else 0
    p = subprocess.Popen(cmd, stdin=subprocess.PIPE, creationflags=flags, start_new_session=sys.platform != "win32",  # noqa: S603
                         cwd=Path(__file__).parent.parent)  # fmt: skip
    for _ in range(300):
        if p.poll() is not None:
            return None
        if not port_free("127.0.0.1", CONTROL):
            return p
        time.sleep(0.1)
    p.kill()
    return None


def stop_sim(p: subprocess.Popen) -> None:
    try:
        if p.stdin:
            p.stdin.close()
        p.wait(8)
    except (subprocess.TimeoutExpired, OSError):
        p.kill()


def seed_demo(core, args, home: Path) -> None:
    """Fill the inventory with the simulated devices the first time, through the same tables as real ones."""
    from patina_sim import fleet

    db = core.db
    rows = fleet.inventory(fleet.build(args.devices))
    with db.tx():
        have = {r["name"] for r in db.all("SELECT name FROM devices")}
        first = not db.setting("_demo")
        if first:
            cid = db.insert("credentials", name="Simulator login", username="netops", password=core.vault.seal(b"sim-pass", "cred:password"),
                            enable=core.vault.seal(b"sim-enable", "cred:enable"), updated_at=time.time())  # fmt: skip
            db.set_setting("default_credential_id", cid)
            db.set_setting("syslog_enabled", True)
            db.set_setting("syslog_delay", 3)
            db.insert("templates", name="Add an NTP server (Cisco)", description="Uses a variable you fill in for this push.", platform="cisco_ios",
                      mode="config", body="ntp server {{ ntp_server }}\n", updated_at=time.time())  # fmt: skip
            db.insert("templates", name="Set the SNMP location (Cisco)", description="Uses each device's own site.", platform="cisco_ios",
                      mode="config", body="snmp-server location {{ site }}\n", updated_at=time.time())  # fmt: skip
            db.insert("templates", name="Show version", description="Read-only. Works on most platforms.", platform="", mode="exec",
                      body="show version\n", updated_at=time.time())  # fmt: skip
            db.set_setting("_demo", True)
        for r in rows:
            if r["name"] in have or not (first or args.devices > len(have)):
                continue
            gid = db.val("SELECT id FROM groups WHERE name=?", r["group"]) or db.insert("groups", name=r["group"])
            did = db.insert("devices", name=r["name"], host=r["host"], port=r["port"], protocol=r["protocol"], platform=r["platform"], group_id=gid,
                            site=r["site"], allow_legacy=int(r["allow_legacy"]), allow_telnet=int(r["allow_telnet"]), created_at=time.time())  # fmt: skip
            if r["tags"]:
                db.insert("device_tags", device_id=did, tag=r["tags"])


def sim_command(args) -> int:
    req = {"cmd": args.action, "name": args.name, "fault": args.value, "text": args.value or ""}
    try:
        with socket.create_connection(("127.0.0.1", CONTROL), 5) as s:
            s.sendall(json.dumps(req).encode() + b"\n")
            data = b""
            while not data.endswith(b"\n"):
                part = s.recv(65536)
                if not part:
                    break
                data += part
        answer = json.loads(data)
    except (OSError, ValueError):
        return fail("the demo is not running. Start it with the demo command first.")
    if not answer["ok"]:
        return fail(answer["error"])
    if args.action == "list":
        for d in answer["devices"]:
            print(f"{d['name']:<18}{d['platform']:<16}{d['host']}:{d['ssh']:<8}{d['fault'] or 'healthy'}")
        print("\nFaults you can switch on:")
        for k, v in answer["faults"].items():
            print(f"  {k:<16}{v}")
    else:
        print(answer["message"])
    return 0


# -- maintenance -----------------------------------------------------------------------------------


def stop(args) -> int:
    found = False
    for name in ("data", "demo"):
        home = args.home / name
        pid = home / "patina.pid"
        if not pid.exists():
            continue
        found = True
        (home / "stop").touch()
        for _ in range(300):
            if not pid.exists():
                print(f"Stopped ({name}).")
                break
            time.sleep(0.1)
        else:
            (home / "stop").unlink(missing_ok=True)
            pid.unlink(missing_ok=True)
            print(f"No running Patina answered for {name}. Removed its leftover pid file.")
    if not found:
        print("Patina is not running.")
    return 0


def reset(args) -> int:
    home = args.home / ("data" if args.real else "demo")
    if (home / "patina.pid").exists():
        return fail("stop Patina first.")
    if not home.exists():
        print(f"Nothing to reset. {home} does not exist.")
        return 0
    if args.real and not args.yes:
        print(f"This permanently deletes every device, credential, config version and audit entry in {home}.")
        if input("Type DELETE to continue: ").strip() != "DELETE":
            print("Nothing was deleted.")
            return 1
    forget_key(home)
    shutil.rmtree(home)
    print(f"Deleted {home}.")
    return 0


def forget_key(home: Path) -> None:
    from .db import Database
    from .keystore import forget
    from .vault import VaultError

    if (home / "patina.db").exists():
        db = Database(home / "patina.db")
        try:
            forget(db)
        except VaultError as exc:
            print(f"The master key was not removed: {exc}")
        finally:
            db.close()


def ask_passphrase(again: bool) -> str:
    p = getpass.getpass("Passphrase for the recovery file (12 characters or more): " if again else "Passphrase of the recovery file: ")
    if again and p != getpass.getpass("Again: "):
        raise ValueError("the two passphrases differ.")
    return p


def export_key(args) -> int:
    """Write a recovery file, or hand the bare key to another program such as systemd-creds."""
    import base64

    from .db import Database
    from .keystore import current_key, export_recovery, mark_exported
    from .secret import wipe
    from .vault import VaultError, restrict

    home = args.home / "data"
    if not (home / "patina.db").exists():
        return fail(f"no database in {home}.")
    if args.raw and sys.stdout.isatty():
        return fail("--raw prints the bare key, so it only writes into a pipe.")
    if not args.raw and (not args.file or args.file.exists()):
        return fail(f"{args.file} already exists." if args.file else "name a file to write.")
    db = Database(home / "patina.db")
    try:
        if args.raw:
            key = current_key(home, db)
            print(base64.b64encode(key).decode())
            wipe(key)
            db.audit("command line", "key.export", "raw")
            return 0
        text = export_recovery(home, db, ask_passphrase(True))
        args.file.write_text(text, encoding="ascii")
        restrict(args.file)
        mark_exported(db)
        db.audit("command line", "key.export", "recovery file")
    except (VaultError, ValueError, OSError) as exc:
        return fail(str(exc))
    finally:
        db.close()
    print(f"Saved {args.file}. Keep it and its passphrase away from this computer, and not next to a copy of the database.")
    return 0


def import_key(args) -> int:
    from .db import Database
    from .keystore import import_recovery
    from .vault import VaultError

    home = args.home / "data"
    if not (home / "patina.db").exists():
        return fail(f"no database in {home}. Copy your data folder there first.")
    db = Database(home / "patina.db")
    try:
        where = import_recovery(db, args.file.read_text(encoding="ascii"), ask_passphrase(False))
        db.audit("command line", "key.import", where)
    except (VaultError, ValueError, OSError) as exc:
        return fail(str(exc))
    finally:
        db.close()
    print(f"The master key is now in {where}.")
    return 0


def reset_password(args) -> int:
    from .core import Core
    from .vault import hash_password

    if not (args.home / "data" / "patina.db").exists():
        return fail(f"no database in {args.home / 'data'}.")
    core = Core(args.home / "data")
    row = core.db.one("SELECT id FROM users WHERE username=?", args.username)
    if not row:
        return fail(f"no user named {args.username}.")
    pw = getpass.getpass("New password (12 characters or more): ")
    if len(pw) < 12:
        return fail("the password is too short.")
    if pw != getpass.getpass("Again: "):
        return fail("the two passwords differ.")
    core.db.update("users", row["id"], pw_hash=hash_password(pw), disabled=0)
    core.db.run("DELETE FROM sessions WHERE user_id=?", row["id"])
    core.db.audit("command line", "user.password", args.username)
    print("Password changed.")
    return 0


def gen_cert(args) -> int:
    """A self-signed certificate for trying HTTPS. Use one from your own CA for real use."""
    import datetime as dt

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    from .vault import restrict

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, args.names[0])])
    alt: list[x509.GeneralName] = []
    for n in args.names:
        try:
            alt.append(x509.IPAddress(ipaddress.ip_address(n)))
        except ValueError:
            alt.append(x509.DNSName(n))
    now = dt.datetime.now(dt.UTC)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(days=1)).not_valid_after(now + dt.timedelta(days=397))
            .add_extension(x509.SubjectAlternativeName(alt), False).sign(key, hashes.SHA256()))  # fmt: skip
    args.home.mkdir(parents=True, exist_ok=True)
    c, k = args.home / "tls-cert.pem", args.home / "tls-key.pem"
    c.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    k.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    restrict(k)
    print(f"Certificate: {c}\nPrivate key: {k}\n\nStart Patina with:\n  start --host 0.0.0.0 --tls-cert \"{c}\" --tls-key \"{k}\"")
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="patina", description="Patina: a multi-vendor network configuration manager")
    p.add_argument("--home", type=Path, default=default_home(), help="folder for Patina's data (default: %(default)s)")
    p.add_argument("--version", action="version", version=__version__)
    sub = p.add_subparsers(dest="cmd", required=True, metavar="command")

    def server_args(s):
        s.add_argument("--host", default="127.0.0.1", help="address to listen on (default: this computer only)")
        s.add_argument("--port", type=int, default=8420)
        s.add_argument("--no-browser", action="store_true", help="do not open a browser")
        s.add_argument("--tls-cert")
        s.add_argument("--tls-key")
        s.add_argument("--insecure-http", action="store_true", help="allow plain HTTP beyond this computer, behind your own HTTPS proxy")
        s.add_argument("--allow-host", action="append", default=[], help="another host name Patina may be reached by")

    server_args(sub.add_parser("start", help="start Patina"))
    s = sub.add_parser("demo", help="start Patina with simulated devices")
    server_args(s)
    s.add_argument("--devices", type=int, default=22, help="how many simulated devices (default: 22)")
    sub.add_parser("stop", help="stop a running Patina")
    s = sub.add_parser("reset", help="delete the demo's data")
    s.add_argument("--real", action="store_true", help="delete the real data instead of the demo's")
    s.add_argument("--yes", action="store_true", help="do not ask")
    s = sub.add_parser("reset-password", help="set a new password for a user")
    s.add_argument("username")
    s = sub.add_parser("export-key", help="save the master key in a recovery file, protected by a passphrase")
    s.add_argument("file", nargs="?", type=Path)
    s.add_argument("--raw", action="store_true", help="write the bare key into a pipe, for systemd-creds")
    s = sub.add_parser("import-key", help="bring the master key back from a recovery file")
    s.add_argument("file", type=Path)
    s = sub.add_parser("gen-cert", help="make a self-signed HTTPS certificate")
    s.add_argument("names", nargs="+", help="host names and addresses it should cover")
    s = sub.add_parser("sim", help="control the demo's simulated devices")
    s.add_argument("action", choices=["list", "fault", "clear", "change"])
    s.add_argument("name", nargs="?", default="", help="device name, or 'all'")
    s.add_argument("value", nargs="?", default="", help="fault name, or the new description")
    args = p.parse_args(argv)
    if args.cmd == "demo" and not 1 <= args.devices <= 2000:
        return fail("choose from 1 to 2000 devices.")
    run = {"start": serve, "demo": run_demo, "stop": stop, "reset": reset, "reset-password": reset_password, "gen-cert": gen_cert,
           "export-key": export_key, "import-key": import_key,
           "sim": sim_command}  # fmt: skip
    code = run[args.cmd](args)
    from .updates import RESTART

    return relaunch() if code == RESTART and not os.environ.get("PATINA_CHILD") else code


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, lambda *_: (_ for _ in ()).throw(KeyboardInterrupt()))
    sys.exit(main())
