"""SSH and Telnet byte streams behind one small interface."""

from __future__ import annotations

import asyncio
import contextlib
import socket
from collections.abc import Callable
from dataclasses import dataclass

import asyncssh

from .errors import AlgorithmError, AuthError, ConnectError, DeviceTimeout, HostKeyError, SessionLost
from .secret import Secret, wipe
from .vault import VaultError

# Offered only when the user has allowed legacy algorithms for the device or its group.
LEGACY_KEX = ["diffie-hellman-group-exchange-sha1", "diffie-hellman-group14-sha1", "diffie-hellman-group1-sha1"]
LEGACY_CIPHERS = ["aes256-cbc", "aes192-cbc", "aes128-cbc", "3des-cbc"]
LEGACY_MACS = ["hmac-sha1", "hmac-sha1-96", "hmac-md5"]
LEGACY_KEYS = ["ssh-rsa"]
MODERN_KEX = [
    "mlkem768x25519-sha256", "curve25519-sha256", "curve25519-sha256@libssh.org", "ecdh-sha2-nistp256",
    "ecdh-sha2-nistp384", "ecdh-sha2-nistp521", "diffie-hellman-group-exchange-sha256",
    "diffie-hellman-group16-sha512", "diffie-hellman-group18-sha512", "diffie-hellman-group14-sha256",
]  # fmt: skip
MODERN_CIPHERS = [
    "chacha20-poly1305@openssh.com", "aes256-gcm@openssh.com", "aes128-gcm@openssh.com",
    "aes256-ctr", "aes192-ctr", "aes128-ctr",
]  # fmt: skip
# hmac-sha1 stays in the normal set: it is still sound as a MAC and much gear offers nothing newer.
MODERN_MACS = [
    "hmac-sha2-256-etm@openssh.com", "hmac-sha2-512-etm@openssh.com", "hmac-sha2-256", "hmac-sha2-512", "hmac-sha1",
]  # fmt: skip
MODERN_KEYS = [
    "ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521",
    "rsa-sha2-512", "rsa-sha2-256",
]  # fmt: skip


def _supported(wanted: list[str], available: Callable[[], list[bytes]]) -> list[str]:
    have = {a.decode() for a in available()}
    return [w for w in wanted if w in have]


def _algs() -> dict[str, dict[str, list[str]]]:
    from asyncssh.encryption import get_encryption_algs
    from asyncssh.kex import get_kex_algs
    from asyncssh.mac import get_mac_algs

    return {
        "modern": {"kex": _supported(MODERN_KEX, get_kex_algs), "enc": _supported(MODERN_CIPHERS, get_encryption_algs),
                   "mac": _supported(MODERN_MACS, get_mac_algs), "key": MODERN_KEYS},
        "legacy": {"kex": _supported(LEGACY_KEX, get_kex_algs), "enc": _supported(LEGACY_CIPHERS, get_encryption_algs),
                   "mac": _supported(LEGACY_MACS, get_mac_algs), "key": LEGACY_KEYS},
    }  # fmt: skip


@dataclass
class Target:
    host: str
    port: int
    protocol: str  # "ssh" or "telnet"
    username: str = ""
    password: Secret | None = None
    enable_password: Secret | None = None
    private_key: Secret | None = None
    allow_legacy: bool = False
    connect_timeout: float = 15.0

    @property
    def addr(self) -> str:
        return f"{self.host}:{self.port}"

    def scrub(self, text: str) -> str:
        """Hide the passwords in text a device sent, in case it echoed one."""
        for s in (self.password, self.enable_password):
            if s and text:
                with s.use() as buf:
                    if len(buf) >= 4:
                        text = text.replace(buf.decode("utf-8", "replace"), "(hidden)")
        return text


# Called with (host, port, algorithm, fingerprint, public key text). Returns None if trusted,
# or the fingerprint that was expected.
HostKeyCheck = Callable[[str, int, str, str, str], str | None]


class Transport:
    used_legacy: list[str]

    async def read(self) -> str: ...
    def write(self, data: str) -> None: ...
    async def write_secret(self, data: bytearray) -> None: ...
    def resize(self, cols: int, rows: int) -> None: ...
    async def close(self) -> None: ...


class _Client(asyncssh.SSHClient):
    def __init__(self, target: Target, check: HostKeyCheck):
        self.target, self.check = target, check
        self.mismatch: tuple[str, str] | None = None
        self.problem: AuthError | None = None
        self.used: list[bytearray] = []
        self.key_tried = self.password_sent = False

    # AsyncSSH calls these only after the host key has been accepted. Nothing is decrypted before that.

    def _open(self, secret: Secret) -> bytearray:
        buf = secret.reveal()
        self.used.append(buf)
        return buf

    def wipe(self) -> None:
        for buf in self.used:
            wipe(buf)
        self.used.clear()

    async def public_key_auth_requested(self):
        if self.key_tried or not self.target.private_key:
            return None
        self.key_tried = True
        try:
            return await asyncio.to_thread(self._load_key)
        except (asyncssh.KeyImportError, asyncssh.KeyEncryptionError, VaultError) as exc:
            self.problem = AuthError(f"The saved private key for {self.target.username} cannot be read: {exc}.",
                                     "Edit the credential and set the key again.")  # fmt: skip
            return None
        finally:
            self.wipe()

    def _load_key(self) -> asyncssh.SSHKey:
        assert self.target.private_key
        return asyncssh.import_private_key(self._open(self.target.private_key))

    def password_auth_requested(self):
        self.wipe()
        if self.password_sent or self.problem or not self.target.password:
            return None
        self.password_sent = True
        try:
            return self._open(self.target.password)
        except VaultError as exc:
            self.problem = AuthError(f"The saved password for {self.target.username} cannot be read: {exc}", "Enter it again in the credential.")
            return None

    def kbdint_auth_requested(self) -> str | None:
        return "" if self.target.password and not self.password_sent and not self.problem else None

    def kbdint_challenge_received(self, name, instructions, lang, prompts):
        if not prompts:
            return []
        asked = prompts[0][0].lower()
        if len(prompts) == 1 and ("password" in asked or "passcode" in asked):
            buf = self.password_auth_requested()
            return None if buf is None else [buf]
        return None

    def auth_completed(self) -> None:
        self.wipe()

    def validate_host_public_key(self, host, addr, port, key) -> bool:
        fp = key.get_fingerprint()
        alg = key.get_algorithm()
        expected = self.check(self.target.host, self.target.port, alg, fp, key.export_public_key().decode().strip())
        if expected:
            self.mismatch = (expected, fp)
            return False
        return True


class SSHTransport(Transport):
    def __init__(self, conn: asyncssh.SSHClientConnection, proc: asyncssh.SSHClientProcess, used_legacy: list[str]):
        self.conn, self.proc, self.used_legacy = conn, proc, used_legacy

    @classmethod
    async def open(cls, t: Target, check: HostKeyCheck, known_alg: str | None = None,
                   term: tuple[int, int] = (511, 1000)) -> SSHTransport:  # fmt: skip
        algs = _algs()
        pick = {k: list(v) + (algs["legacy"][k] if t.allow_legacy else []) for k, v in algs["modern"].items()}
        if known_alg:
            # Ask for the key type already on record, so a device with several keys is not a false alarm.
            same = [a for a in pick["key"] if a == known_alg or ("rsa" in known_alg and "rsa" in a)]
            pick["key"] = same + [a for a in pick["key"] if a not in same]
        # Sign with SHA-1 (ssh-rsa) only when the user has allowed legacy algorithms.
        signing = MODERN_KEYS + (LEGACY_KEYS if t.allow_legacy else [])
        client = _Client(t, check)
        who = f"user {t.username} on {t.addr}"
        try:
            conn = await asyncio.wait_for(
                asyncssh.connect(
                    t.host, t.port, client_factory=lambda: client, username=t.username,
                    client_keys=None, signature_algs=signing, known_hosts=((), (), ()), config=None,
                    agent_path=None, x509_trusted_certs=None, gss_host=None, kex_algs=pick["kex"],
                    encryption_algs=pick["enc"], mac_algs=pick["mac"], server_host_key_algs=pick["key"],
                    compression_algs=["none"], keepalive_interval=20, keepalive_count_max=3,
                    connect_timeout=t.connect_timeout, login_timeout=t.connect_timeout,
                ), t.connect_timeout + 3)  # fmt: skip
        except asyncssh.HostKeyNotVerifiable:
            if client.mismatch:
                old, new = client.mismatch
                raise HostKeyError(
                    f"HOST KEY CHANGED for {t.addr}. Expected {old}, got {new}. Patina did not log in.",
                    "If the device was replaced or its keys were regenerated, accept the new key under Settings > "
                    "Host keys. If not, someone may be intercepting the connection.") from None  # fmt: skip
            raise HostKeyError(f"The host key of {t.addr} could not be verified.") from None
        except asyncssh.PermissionDenied:
            if client.problem:
                raise client.problem from None
            # Only what was really sent. A password the device never asked for was not rejected.
            sent = [w for w, yes in (("private key", client.key_tried), ("password", client.password_sent)) if yes]
            result = " and ".join(sent) + " rejected" if sent else "it did not accept a key or a password from Patina"
            hint = "Check the credential assigned to this device or its group."
            if t.private_key:
                hint += " For a key, check that its public half is installed on the device for this user."
                if not t.allow_legacy:
                    hint += ' Older devices accept RSA keys only with "Allow legacy SSH" turned on.'
            raise AuthError(f"Authentication failed for {who} ({result}).", hint) from None
        except asyncssh.KeyExchangeFailed as exc:
            hint = ("The device offers no algorithm Patina supports, even with legacy algorithms allowed."
                    if t.allow_legacy else
                    "It probably supports only legacy algorithms. If you accept the risk, turn on "
                    '"Allow legacy SSH" for this device or its group.')  # fmt: skip
            raise AlgorithmError(f"No common SSH algorithm with {t.addr}: {exc.reason}.", hint) from None
        except (TimeoutError, asyncio.TimeoutError):
            raise DeviceTimeout(f"{t.addr} did not finish the SSH handshake within {t.connect_timeout:g} s.",
                                "Check that the device is up and that nothing in between is dropping traffic."
                                ) from None  # fmt: skip
        except asyncssh.ConnectionLost as exc:
            raise ConnectError(f"{t.addr} closed the connection during the SSH handshake ({exc.reason}).",
                               "The device may be out of VTY lines, or an access list may be rejecting Patina."
                               ) from None  # fmt: skip
        except asyncssh.Error as exc:
            if "timeout" in str(exc.reason).lower():
                raise DeviceTimeout(f"{t.addr} did not finish logging in within {t.connect_timeout:g} s.") from None
            raise ConnectError(f"SSH to {t.addr} failed: {exc.reason}.") from None
        except OSError as exc:
            raise _os_error(t, exc, "SSH") from None
        finally:
            client.wipe()
        used = [str(v) for v in (conn.get_extra_info("send_cipher"), conn.get_extra_info("send_mac"))
                if v in LEGACY_CIPHERS or v in ("hmac-md5", "hmac-sha1-96")]  # fmt: skip
        try:
            proc = await asyncio.wait_for(
                conn.create_process(term_type="vt100", term_size=term, encoding=None), t.connect_timeout)
        except (asyncssh.Error, TimeoutError, OSError) as exc:
            conn.abort()
            raise ConnectError(f"{t.addr} accepted the login but refused a terminal session ({exc}).") from None
        return cls(conn, proc, used)

    async def read(self) -> str:
        try:
            data = await self.proc.stdout.read(65536)
        except (asyncssh.Error, OSError) as exc:
            raise SessionLost(str(exc)) from None
        if not data:
            raise SessionLost("closed")
        return data.decode("utf-8", "replace")

    def write(self, data: str) -> None:
        try:
            self.proc.stdin.write(data.encode())
        except (BrokenPipeError, OSError, asyncssh.Error) as exc:
            raise SessionLost(str(exc)) from None

    async def write_secret(self, data: bytearray) -> None:
        """AsyncSSH encrypts its own copy before this returns, so the caller can wipe the buffer straight away."""
        try:
            self.proc.stdin.write(data)
        except (BrokenPipeError, OSError, asyncssh.Error) as exc:
            raise SessionLost(str(exc)) from None

    def resize(self, cols: int, rows: int) -> None:
        with contextlib.suppress(Exception):
            self.proc.change_terminal_size(cols, rows)

    async def close(self) -> None:
        with contextlib.suppress(Exception):
            self.conn.close()
            await asyncio.wait_for(self.conn.wait_closed(), 2)
        with contextlib.suppress(Exception):
            self.conn.abort()


IAC, DONT, DO, WONT, WILL, SB, SE = 255, 254, 253, 252, 251, 250, 240
OPT_ECHO, OPT_SGA, OPT_TTYPE, OPT_NAWS = 1, 3, 24, 31


class TelnetTransport(Transport):
    """Minimal Telnet client: enough option negotiation for network gear."""

    def __init__(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter, term: tuple[int, int]):
        self.reader, self.writer, self.term = reader, writer, term
        self.used_legacy = ["telnet"]
        self._pending = b""
        self._naws = False

    @classmethod
    async def open(cls, t: Target, term: tuple[int, int] = (511, 1000)) -> TelnetTransport:
        try:
            reader, writer = await asyncio.wait_for(asyncio.open_connection(t.host, t.port), t.connect_timeout)
        except (TimeoutError, asyncio.TimeoutError):
            raise DeviceTimeout(f"{t.addr} did not answer on Telnet within {t.connect_timeout:g} s.",
                                "Check that the device is up and reachable from this computer.") from None  # fmt: skip
        except OSError as exc:
            raise _os_error(t, exc, "Telnet") from None
        return cls(reader, writer, term)

    def _negotiate(self, data: bytes) -> bytes:
        data = self._pending + data
        self._pending = b""
        out = bytearray()
        i = 0
        while i < len(data):
            b = data[i]
            if b != IAC:
                out.append(b)
                i += 1
                continue
            if i + 1 >= len(data):
                self._pending = data[i:]
                break
            cmd = data[i + 1]
            if cmd == IAC:
                out.append(IAC)
                i += 2
            elif cmd in (DO, DONT, WILL, WONT):
                if i + 2 >= len(data):
                    self._pending = data[i:]
                    break
                self._reply(cmd, data[i + 2])
                i += 3
            elif cmd == SB:
                end = data.find(bytes([IAC, SE]), i)
                if end < 0:
                    self._pending = data[i:]
                    break
                if data[i + 2 : i + 4] == bytes([OPT_TTYPE, 1]):
                    self.writer.write(bytes([IAC, SB, OPT_TTYPE, 0]) + b"vt100" + bytes([IAC, SE]))
                i = end + 2
            else:
                i += 2
        return bytes(out)

    def _reply(self, cmd: int, opt: int) -> None:
        if cmd == DO:
            ok = opt in (OPT_SGA, OPT_TTYPE, OPT_NAWS)
            self.writer.write(bytes([IAC, WILL if ok else WONT, opt]))
            if opt == OPT_NAWS:
                self._naws = True
                self.resize(*self.term)
        elif cmd == WILL:
            self.writer.write(bytes([IAC, DO if opt in (OPT_ECHO, OPT_SGA) else DONT, opt]))

    async def read(self) -> str:
        while True:
            try:
                data = await self.reader.read(65536)
            except OSError as exc:
                raise SessionLost(str(exc)) from None
            if not data:
                raise SessionLost("closed")
            text = self._negotiate(data)
            if text:
                return text.decode("utf-8", "replace")

    def write(self, data: str) -> None:
        if self.writer.is_closing():
            raise SessionLost("closed")
        self.writer.write(data.replace("\n", "\r\n").encode().replace(b"\xff", b"\xff\xff"))

    async def write_secret(self, data: bytearray) -> None:
        """Returns once the bytes have left the buffer, because the caller wipes them next."""
        if self.writer.is_closing():
            raise SessionLost("closed")
        self.writer.write(data)
        for _ in range(500):
            if not self.writer.transport.get_write_buffer_size():
                return
            await asyncio.sleep(0.01)
        self.writer.transport.abort()
        raise SessionLost("the device stopped accepting input")

    def resize(self, cols: int, rows: int) -> None:
        self.term = (cols, rows)
        if self._naws:
            size = cols.to_bytes(2, "big") + rows.to_bytes(2, "big")
            with contextlib.suppress(Exception):
                self.writer.write(bytes([IAC, SB, OPT_NAWS]) + size.replace(b"\xff", b"\xff\xff") + bytes([IAC, SE]))

    async def close(self) -> None:
        with contextlib.suppress(Exception):
            self.writer.close()
            await asyncio.wait_for(self.writer.wait_closed(), 2)


def _os_error(t: Target, exc: OSError, proto: str) -> ConnectError:
    if isinstance(exc, socket.gaierror):
        return ConnectError(f'The name "{t.host}" does not resolve.', "Check the address, or use an IP address.")
    if isinstance(exc, ConnectionRefusedError) or "refused" in str(exc).lower() or getattr(exc, "winerror", 0) == 1225:
        other = "Telnet" if proto == "SSH" else "SSH"
        return ConnectError(f"{t.addr} refused the connection.",
                            f"The device is reachable, but {proto} is not listening there. Check the port, or whether "
                            f"it uses {other}.")  # fmt: skip
    if isinstance(exc, ConnectionResetError):
        return ConnectError(f"{t.addr} reset the connection during {proto} setup.",
                            "An access list, or a limit on sessions, may be rejecting Patina.")  # fmt: skip
    return ConnectError(f"Cannot reach {t.addr}: {exc.strerror or exc}.", "Check routing and that the device is up.")
