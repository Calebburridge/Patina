"""Encryption at rest and password hashing.

The master key is kept by keystore.py, outside the database, so a copy of the database alone is useless.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import secrets
import subprocess
import sys
import zlib
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


class VaultError(RuntimeError):
    pass


class Vault:
    def __init__(self, master: bytes | bytearray):
        if len(master) != 32:
            raise VaultError("The master key must be 32 bytes")
        self._aead = AESGCM(self._derive(master, b"patina/encrypt/v1"))
        self.mask_key = self._derive(master, b"patina/mask/v1")

    @staticmethod
    def _derive(master: bytes | bytearray, info: bytes) -> bytes:
        return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=info).derive(master)

    def seal(self, data: bytes | bytearray, purpose: str) -> bytes:
        nonce = os.urandom(12)
        return b"\x01" + nonce + self._aead.encrypt(nonce, data, purpose.encode())

    def unseal(self, blob: bytes, purpose: str) -> bytes:
        try:
            if blob[:1] != b"\x01":
                raise VaultError("Unknown encryption format")
            return self._aead.decrypt(blob[1:13], blob[13:], purpose.encode())
        except InvalidTag:
            raise VaultError("Stored data cannot be decrypted. The master key does not match this database.") from None

    def unseal_secret(self, blob: bytes, purpose: str) -> bytearray:
        """Decrypt straight into a buffer that the caller wipes, so no other copy is made."""
        if blob[:1] != b"\x01" or len(blob) < 29:
            raise VaultError("Unknown encryption format")
        buf = bytearray(len(blob) - 29)
        try:
            self._aead.decrypt_into(blob[1:13], blob[13:], purpose.encode(), buf)
        except InvalidTag:
            raise VaultError("Stored data cannot be decrypted. The master key does not match this database.") from None
        return buf

    def seal_text(self, text: str, purpose: str) -> bytes:
        return self.seal(zlib.compress(text.encode(), 6), purpose)

    def unseal_text(self, blob: bytes | None, purpose: str) -> str:
        return zlib.decompress(self.unseal(blob, purpose)).decode() if blob else ""


def restrict(path: Path) -> None:
    """Leave the file readable by this account only."""
    if sys.platform == "win32":
        user = os.environ.get("USERNAME")
        if user:
            subprocess.run(  # noqa: S603
                [os.path.join(os.environ.get("SYSTEMROOT", r"C:\Windows"), "System32", "icacls.exe"), str(path),
                 "/inheritance:r", "/grant:r", f"{user}:F"],
                capture_output=True, check=False)  # fmt: skip
    else:
        path.chmod(0o600)


_N, _R, _P = 2**15, 8, 1


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    dk = hashlib.scrypt(password.encode(), salt=salt, n=_N, r=_R, p=_P, maxmem=2**26, dklen=32)
    return f"scrypt${_N}${_R}${_P}${base64.b64encode(salt).decode()}${base64.b64encode(dk).decode()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        _, n, r, p, salt, dk = stored.split("$")
        got = hashlib.scrypt(password.encode(), salt=base64.b64decode(salt), n=int(n), r=int(r), p=int(p),
                             maxmem=2**26, dklen=32)  # fmt: skip
        return hmac.compare_digest(got, base64.b64decode(dk))
    except (ValueError, TypeError):
        return False


DUMMY_HASH = hash_password("timing-equaliser")


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()
