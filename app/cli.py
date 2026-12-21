"""The ``patina`` command.

Subcommands:
  check-config   validate deployment config and exit
  migrate        apply database migrations
  serve          run the web app (always bound to 127.0.0.1, behind nginx)
  worker         run the background worker

``create-admin`` arrives in Phase 1.
"""

from __future__ import annotations

import argparse
import logging
import sys
from collections.abc import Sequence

from app.settings import AppConfig, SettingsError, load_config

# Safety requirement 14: the app listens only on localhost. Not configurable.
BIND_HOST = "127.0.0.1"
DEFAULT_PORT = 8000


def _load_or_exit() -> AppConfig:
    try:
        return load_config()
    except SettingsError as exc:
        print(f"patina: refusing to start: {exc}", file=sys.stderr)
        raise SystemExit(2) from None


def _cmd_check_config(_args: argparse.Namespace) -> int:
    config = _load_or_exit()
    print(
        f"config OK ({config.config_dir}); push_enabled={str(config.push_enabled).lower()}, "
        f"allowlisted={len(config.push_allowlist)}, protected={len(config.protected_devices)}"
    )
    return 0


def _cmd_migrate(_args: argparse.Namespace) -> int:
    from app.migrate import upgrade

    config = _load_or_exit()
    upgrade(config.db_path)
    print(f"database at {config.db_path} is up to date")
    return 0


def _cmd_serve(args: argparse.Namespace) -> int:
    import uvicorn

    from app.main import create_app

    app = create_app(_load_or_exit())
    uvicorn.run(
        app,
        host=BIND_HOST,
        port=args.port,
        proxy_headers=True,
        forwarded_allow_ips="127.0.0.1",
        server_header=False,
    )
    return 0


def _cmd_worker(_args: argparse.Namespace) -> int:
    from worker.main import run

    return run(_load_or_exit())


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="patina")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("check-config", help="validate deployment config").set_defaults(
        func=_cmd_check_config
    )
    sub.add_parser("migrate", help="apply database migrations").set_defaults(func=_cmd_migrate)
    serve = sub.add_parser("serve", help="run the web app on 127.0.0.1")
    serve.add_argument("--port", type=int, default=DEFAULT_PORT)
    serve.set_defaults(func=_cmd_serve)
    sub.add_parser("worker", help="run the background worker").set_defaults(func=_cmd_worker)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    args = build_parser().parse_args(argv)
    result: int = args.func(args)
    return result


if __name__ == "__main__":
    raise SystemExit(main())
