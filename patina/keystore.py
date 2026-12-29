"""Where the master key lives. Never in the database, and never beside it.

In order: a key handed in by the service manager, the operating system's keystore, and only then a private file.
"""

from __future__ import annotations

import base64
import binascii
import contextlib
import ctypes
import hashlib
import json
import os
import secrets
import shutil
import subprocess
import sys
import time
import uuid
from dataclasses import dataclass
from pathlib import Path

from .secret import wipe
from .vault import Vault, VaultError, restrict

CREDENTIAL = "patina-master-key"


def _decode(text: bytes | str) -> bytearray:
    try:
        key = bytearray(base64.b64decode(text.strip(), validate=True))
    except (binascii.Error, ValueError):
        raise VaultError("The stored master key is damaged.") from None
    if len(key) != 32:
        raise VaultError("The stored master key is damaged.")
    return key


class WindowsStore:
    """Windows Credential Manager. Windows encrypts the entry with this account's own keys (DPAPI)."""

    label, strong = "Windows Credential Manager", True

    class _Cred(ctypes.Structure):
        _fields_ = [("Flags", ctypes.c_uint32), ("Type", ctypes.c_uint32), ("TargetName", ctypes.c_wchar_p), ("Comment", ctypes.c_wchar_p),
                    ("LastWritten", ctypes.c_uint64), ("BlobSize", ctypes.c_uint32), ("Blob", ctypes.c_void_p), ("Persist", ctypes.c_uint32),
                    ("AttributeCount", ctypes.c_uint32), ("Attributes", ctypes.c_void_p), ("TargetAlias", ctypes.c_wchar_p),
                    ("UserName", ctypes.c_wchar_p)]  # fmt: skip

    def __init__(self) -> None:
        self.api = ctypes.WinDLL("advapi32", use_last_error=True)
        self.api.CredReadW.argtypes = [ctypes.c_wchar_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p]
        self.api.CredWriteW.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
        self.api.CredDeleteW.argtypes = [ctypes.c_wchar_p, ctypes.c_uint32, ctypes.c_uint32]
        self.api.CredFree.argtypes = [ctypes.c_void_p]
        self.api.CredFree.restype = None

    def _problem(self, doing: str) -> VaultError:
        code = ctypes.get_last_error()
        return VaultError(f"Windows Credential Manager could not {doing} the master key ({ctypes.FormatError(code).strip()} [{code}]). "
                          "Start Patina from a normal sign-in of the account that owns it.")  # fmt: skip

    def get(self, key_id: str) -> bytearray | None:
        p = ctypes.POINTER(self._Cred)()
        if not self.api.CredReadW(f"Patina/{key_id}", 1, 0, ctypes.byref(p)):
            if ctypes.get_last_error() == 1168:  # ERROR_NOT_FOUND
                return None
            raise self._problem("read")
        try:
            c = p.contents
            key = bytearray(c.BlobSize)
            if c.BlobSize:
                ctypes.memmove((ctypes.c_char * c.BlobSize).from_buffer(key), c.Blob, c.BlobSize)
                ctypes.memset(c.Blob, 0, c.BlobSize)
            return key
        finally:
            self.api.CredFree(p)

    def put(self, key_id: str, key: bytearray) -> None:
        blob = (ctypes.c_char * len(key)).from_buffer(key)
        # Type 1 is a generic credential. Persist 2 keeps it on this computer, so it does not roam.
        c = self._Cred(Type=1, TargetName=f"Patina/{key_id}", Comment="Decrypts Patina's saved passwords and configs. Do not delete.",
                       BlobSize=len(key), Blob=ctypes.addressof(blob), Persist=2, UserName="patina")  # fmt: skip
        if not self.api.CredWriteW(ctypes.byref(c), 0):
            raise self._problem("save")

    def delete(self, key_id: str) -> None:
        self.api.CredDeleteW(f"Patina/{key_id}", 1, 0)


class SecretServiceStore:
    """The desktop keyring on Linux (GNOME Keyring, KWallet), through libsecret's own tool."""

    label, strong = "the desktop keyring (Secret Service)", True

    def _run(self, *args: str, data: bytes | None = None) -> subprocess.CompletedProcess:
        try:
            return subprocess.run(  # noqa: S603
                [shutil.which("secret-tool") or "secret-tool", *args], input=data, capture_output=True, timeout=90, check=False)
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise VaultError(f"The desktop keyring did not answer ({type(exc).__name__}). Unlock it and start Patina again.") from None

    def works(self) -> bool:
        """The tool can be installed on a server where no keyring is running."""
        if not shutil.which("secret-tool"):
            return False
        with contextlib.suppress(VaultError):
            r = self._run("lookup", "application", "patina", "key-id", "probe")
            return not r.stderr.strip()
        return False

    def get(self, key_id: str) -> bytearray | None:
        r = self._run("lookup", "application", "patina", "key-id", key_id)
        if r.stderr.strip():
            raise VaultError(f"The desktop keyring refused: {r.stderr.decode(errors='replace').strip()[:200]}")
        return _decode(r.stdout) if r.stdout.strip() else None

    def put(self, key_id: str, key: bytearray) -> None:
        r = self._run("store", "--label", "Patina master key", "application", "patina", "key-id", key_id, data=base64.b64encode(key))
        if r.returncode:
            raise VaultError(f"The desktop keyring did not save the key: {r.stderr.decode(errors='replace').strip()[:200]}")

    def delete(self, key_id: str) -> None:
        self._run("clear", "application", "patina", "key-id", key_id)


class FileStore:
    """A file only this account can read, away from the database. Used where the system has no keystore."""

    strong = False

    def __init__(self, folder: Path):
        self.folder = folder
        self.label = f"a private file in {folder}"

    def _path(self, key_id: str) -> Path:
        return self.folder / f"{key_id}.key"

    def get(self, key_id: str) -> bytearray | None:
        p = self._path(key_id)
        return _decode(p.read_bytes()) if p.exists() else None

    def put(self, key_id: str, key: bytearray) -> None:
        self.folder.mkdir(parents=True, exist_ok=True, mode=0o700)
        p = self._path(key_id)
        new = p.with_suffix(".new")
        new.unlink(missing_ok=True)
        fd = os.open(new, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(base64.b64encode(key) + b"\n")
            f.flush()
            os.fsync(f.fileno())
        restrict(new)
        new.replace(p)

    def delete(self, key_id: str) -> None:
        shred(self._path(key_id))


Store = WindowsStore | SecretServiceStore | FileStore


def shred(path: Path) -> None:
    """Overwrite, then delete. On an SSD or a synced folder an older copy can survive, which no program can prevent."""
    if path.exists():
        with open(path, "r+b") as f:
            f.write(b"\0" * path.stat().st_size)
            f.flush()
            os.fsync(f.fileno())
        path.unlink()


def key_folder() -> Path:
    if sys.platform == "win32":
        return Path(os.environ.get("LOCALAPPDATA", Path.home() / "AppData" / "Local")) / "Patina" / "keys"
    return Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config") / "patina" / "keys"


def best_store() -> Store:
    choice = os.environ.get("PATINA_KEYSTORE", "")
    if choice == "file" or choice.startswith("file:"):
        return FileStore(Path(choice[5:]) if choice[5:] else key_folder())
    if choice:
        raise VaultError('PATINA_KEYSTORE can only be "file" or "file:FOLDER".')
    if sys.platform == "win32":
        return WindowsStore()
    ss = SecretServiceStore()
    return ss if ss.works() else FileStore(key_folder())


@dataclass
class KeyInfo:
    key_id: str
    label: str
    strong: bool


def _handed_in() -> tuple[bytearray, str, bool] | None:
    folder = os.environ.get("CREDENTIALS_DIRECTORY")
    if folder and (Path(folder) / CREDENTIAL).exists():
        return _decode((Path(folder) / CREDENTIAL).read_bytes()), "a systemd credential", True
    env = os.environ.pop("PATINA_MASTER_KEY", None)  # Removed, so programs Patina starts do not inherit it.
    if env:
        return _decode(env), "the PATINA_MASTER_KEY environment variable", False
    return None


def fits(key: bytearray, canary: str) -> bool:
    try:
        return Vault(key).unseal(bytes.fromhex(canary), "canary") == b"patina"
    except VaultError:
        return False


def unlock(home: Path, db) -> tuple[Vault, KeyInfo]:
    """Open the vault. A new database gets a new key. A key file from Patina 1.0 is moved into the keystore."""
    canary = db.setting("_canary")
    key_id = db.setting("_key_id") or ""
    legacy = home / "patina.key"
    given = _handed_in()
    if given:
        key, label, strong = given
        info = KeyInfo(key_id, label, strong)
        if canary and not fits(key, canary):
            wipe(key)
            raise VaultError(f"The master key from {label} does not match this database.")
    else:
        store = best_store()
        info = KeyInfo(key_id or uuid.uuid4().hex, store.label, store.strong)
        key = store.get(key_id) if key_id else None
        stale: Path | None = None
        if key is None and key_id and not isinstance(store, FileStore):
            # It was in a file, because no keystore was available at the time. Now there is one.
            key = FileStore(key_folder()).get(key_id)
            stale = key_folder() / f"{key_id}.key" if key else None
        if key is None and legacy.exists():
            key, stale = _decode(legacy.read_bytes()), legacy
        if key is None and canary:
            raise VaultError(
                f"The master key for this database is not in {store.label}. That happens when the data was copied from another "
                "computer or account. Bring it back with the import-key command and your recovery file. Without the key, saved "
                "passwords and configs cannot be read.")  # fmt: skip
        new = key is None
        if key is None:
            key = bytearray(secrets.token_bytes(32))
        if canary and not fits(key, canary):
            wipe(key)
            raise VaultError(f"The master key in {stale or store.label} does not match this database.")
        if new or stale:
            _save(store, info.key_id, key)
            db.set_setting("_key_id", info.key_id)
            if stale:
                shred(stale)
    vault = Vault(key)
    wipe(key)
    if not canary:
        db.set_setting("_canary", vault.seal(b"patina", "canary").hex())
    return vault, info


def _save(store: Store, key_id: str, key: bytearray) -> None:
    store.put(key_id, key)
    back = store.get(key_id)
    if back != key:
        raise VaultError(f"{store.label} did not return the key it was given. Nothing was changed.")
    wipe(back)


def forget(db) -> None:
    """Delete the key. Everything encrypted with it is then unreadable for good."""
    if key_id := db.setting("_key_id"):
        forget_id(key_id)


def forget_id(key_id: str) -> None:
    best_store().delete(key_id)
    shred(key_folder() / f"{key_id}.key")


# -- recovery ------------------------------------------------------------------------------


def _from_passphrase(passphrase: str, salt: bytes) -> bytearray:
    return bytearray(hashlib.scrypt(passphrase.encode(), salt=salt, n=2**17, r=8, p=1, maxmem=2**28, dklen=32))


def current_key(home: Path, db) -> bytearray:
    unlock(home, db)  # Moves a key file from Patina 1.0 first, and checks that the key fits.
    key = best_store().get(db.setting("_key_id") or "")
    if key is None:
        raise VaultError("The key comes from outside Patina (systemd or an environment variable), so back it up where it is kept.")
    return key


def export_recovery(home: Path, db, passphrase: str) -> str:
    """The master key, encrypted with a passphrase. It opens the database on any computer."""
    if len(passphrase) < 12:
        raise VaultError("The passphrase needs 12 characters or more.")
    key, salt = current_key(home, db), secrets.token_bytes(16)
    wrap = _from_passphrase(passphrase, salt)
    try:
        blob = Vault(wrap).seal(bytes(key), "recovery")
    finally:
        wipe(key)
        wipe(wrap)
    return json.dumps({"patina_recovery": 1, "key_id": db.setting("_key_id"), "salt": salt.hex(), "key": blob.hex()}, indent=2) + "\n"


def import_recovery(db, text: str, passphrase: str) -> str:
    try:
        d = json.loads(text)
        salt, blob = bytes.fromhex(d["salt"]), bytes.fromhex(d["key"])
        assert d["patina_recovery"] == 1
    except (ValueError, KeyError, TypeError, AssertionError):
        raise VaultError("That is not a Patina recovery file.") from None
    wrap = _from_passphrase(passphrase, salt)
    try:
        key = Vault(wrap).unseal_secret(blob, "recovery")
    except VaultError:
        raise VaultError("The passphrase is wrong, or the file is damaged.") from None
    finally:
        wipe(wrap)
    try:
        canary = db.setting("_canary")
        if not canary or not fits(key, canary):
            raise VaultError("This recovery file belongs to another database.")
        key_id = db.setting("_key_id") or uuid.uuid4().hex
        store = best_store()
        _save(store, key_id, key)
        db.set_setting("_key_id", key_id)
        return store.label
    finally:
        wipe(key)


def mark_exported(db) -> None:
    db.set_setting("_recovery_saved_at", time.time())
