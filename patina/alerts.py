"""Email and webhook alerts. Text is masked before it gets here."""

from __future__ import annotations

import asyncio
import json
import logging
import smtplib
import ssl
import time
from email.message import EmailMessage
from typing import TYPE_CHECKING

import httpx

if TYPE_CHECKING:
    from .core import Core

log = logging.getLogger("patina.alerts")
RETRY = [0, 5, 30]


class Alerts:
    def __init__(self, core: Core):
        self.core = core
        self.tasks: set[asyncio.Task] = set()

    def send(self, event: str, title: str, lines: list[str], path: str = "", devices: list[str] | None = None) -> None:
        """Queue one alert on every channel that wants this event."""
        for ch in self.core.db.all("SELECT * FROM channels WHERE enabled=1"):
            if event in json.loads(ch["events"]):
                t = asyncio.ensure_future(self._deliver(ch, event, title, lines, path, devices or []))
                self.tasks.add(t)
                t.add_done_callback(self.tasks.discard)

    async def _deliver(self, ch: dict, event: str, title: str, lines: list[str], path: str, devices: list[str]) -> str:
        error = ""
        for delay in RETRY:
            await asyncio.sleep(delay)
            error = await self.attempt(ch, event, title, lines, path, devices)
            if not error:
                break
        self.core.db.insert("deliveries", ts=time.time(), channel=ch["name"], event=event, title=title,
                            status="failed" if error else "sent", error=error)  # fmt: skip
        if error:
            log.warning("alert channel %s failed: %s", ch["name"], error)
        return error

    async def attempt(self, ch: dict, event: str, title: str, lines: list[str], path: str = "",
                      devices: list[str] | None = None) -> str:  # fmt: skip
        """One try. Returns an error message, or an empty string if it worked."""
        cfg = json.loads(ch["config"])
        secret = self.core.vault.unseal(ch["secret"], "channel").decode() if ch["secret"] else ""
        base = (self.core.db.setting("base_url") or "").rstrip("/")
        link = f"{base}{path}" if base and path else ""
        try:
            if ch["type"] == "webhook":
                text = "\n".join([title, *lines[:40], *([link] if link else [])])
                body = {"text": text, "event": event, "title": title, "lines": lines, "devices": devices or [],
                        "url": link, "time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}  # fmt: skip
                headers = {"User-Agent": "Patina"}
                if secret:
                    headers["Authorization"] = f"Bearer {secret}"
                async with httpx.AsyncClient(timeout=15, follow_redirects=False) as c:
                    r = await c.post(cfg["url"], json=body, headers=headers)
                if r.status_code >= 300:
                    return f"The webhook answered HTTP {r.status_code}."
            else:
                await asyncio.to_thread(self._mail, cfg, secret, title, [*lines, *(["", link] if link else [])])
        except (httpx.HTTPError, httpx.InvalidURL) as exc:
            return f"Webhook failed: {type(exc).__name__}: {exc}".rstrip(": ")
        except smtplib.SMTPAuthenticationError:
            return f"{cfg['host']} rejected the SMTP username or password."
        except (smtplib.SMTPException, OSError, ValueError) as exc:
            return f"Email through {cfg.get('host')}:{cfg.get('port')} failed: {exc}"
        return ""

    @staticmethod
    def _mail(cfg: dict, password: str, title: str, lines: list[str]) -> None:
        msg = EmailMessage()
        msg["Subject"] = "[Patina] " + title.replace("\n", " ")[:180]
        msg["From"], msg["To"] = cfg["sender"], ", ".join(cfg["recipients"])
        msg.set_content("\n".join([title, "", *lines]) + "\n")
        ctx = ssl.create_default_context()
        security = cfg.get("security", "starttls")
        if security == "tls":
            smtp: smtplib.SMTP = smtplib.SMTP_SSL(cfg["host"], cfg["port"], timeout=20, context=ctx)
        else:
            smtp = smtplib.SMTP(cfg["host"], cfg["port"], timeout=20)
        with smtp:
            if security == "starttls":
                smtp.starttls(context=ctx)
            if cfg.get("username"):
                smtp.login(cfg["username"], password)
            smtp.send_message(msg)
