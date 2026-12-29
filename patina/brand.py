"""The company's own name, logo and sign-in message."""

from __future__ import annotations

import base64
import binascii
import hashlib
import re

MAX = 1_000_000


def _kind(data: bytes) -> str:
    """The type by content. The file name is the user's word for it, and is not used."""
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png"
    if data.startswith(b"\xff\xd8\xff"):
        return "image/jpeg"
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "image/webp"
    if re.match(rb"\s*(?:\xef\xbb\xbf)?\s*(?:<\?xml[^>]*>\s*)?(?:<!--.*?-->\s*)*(?:<!DOCTYPE svg[^>]*>\s*)?<svg[\s>]", data[:4000], re.S | re.I):
        return "image/svg+xml"
    raise ValueError("Use a PNG, JPEG, WebP or SVG image.")


def save_logo(db, text: str) -> None:
    if not text:
        db.run("DELETE FROM settings WHERE key='_logo'")
        return
    try:
        data = base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError):
        raise ValueError("The image did not arrive whole. Try again.") from None
    if len(data) > MAX:
        raise ValueError("The logo can be up to 1 MB.")
    db.set_setting("_logo", {"type": _kind(data), "data": text, "id": hashlib.sha256(data).hexdigest()[:12]})


def logo(db) -> tuple[str, bytes]:
    x = db.setting("_logo")
    return (x["type"], base64.b64decode(x["data"])) if x else ("", b"")


def public(db) -> dict:
    x = db.setting("_logo")
    return {"name": db.setting("brand_name"), "message": db.setting("brand_message"), "plate": db.setting("brand_plate"),
            "logo": f"api/brand/logo?v={x['id']}" if x else ""}  # fmt: skip
