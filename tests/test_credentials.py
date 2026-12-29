"""How saved logins are kept, used and forgotten."""

import json
import logging
import shutil
import sqlite3
import subprocess
import sys

import asyncssh
import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from patina import keystore
from patina.core import Core
from patina.errors import AuthError, HostKeyError
from patina.secret import Secret
from patina.vault import Vault, VaultError


def key_pair(alg="ssh-ed25519", phrase=None, **kw):
    k = asyncssh.generate_private_key(alg, **kw)
    return k.export_private_key(passphrase=phrase).decode(), k.export_public_key().decode()


@pytest.fixture
def opened(monkeypatch):
    """Every clear-text buffer the vault hands out, with what it held at first."""
    seen = []
    real = Vault.unseal_secret

    def spy(self, blob, purpose):
        buf = real(self, blob, purpose)
        seen.append((purpose, bytes(buf), buf))
        return buf

    monkeypatch.setattr(Vault, "unseal_secret", spy)
    return seen


def all_wiped(opened):
    return all(b and not any(b) for _, _, b in opened)


async def with_login(make_app, *kinds, **cred):
    a = await make_app(*kinds)
    r = await a.admin.put("/credentials/1", json={"name": "Lab", "username": "netops", **cred})
    assert r.status_code == 200, r.text
    return a, r.json()


# -- encryption and the master key -----------------------------------------------------------------


async def test_saved_logins_are_aes_256_gcm(make_app, key_folder):
    a = await make_app()
    row = a.core.db.one("SELECT * FROM credentials")
    master = keystore.best_store().get(a.core.db.setting("_key_id"))
    key = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"patina/encrypt/v1").derive(bytes(master))
    assert len(master) == len(key) == 32
    for col, text in (("password", b"sim-pass"), ("enable", b"sim-enable")):
        blob = row[col]
        assert AESGCM(key).decrypt(blob[1:13], blob[13:], f"cred:{col}".encode()) == text
        bad = bytearray(blob)
        bad[20] ^= 1
        with pytest.raises(VaultError):
            a.core.vault.unseal_secret(bytes(bad), f"cred:{col}")
    with pytest.raises(VaultError):
        a.core.vault.unseal_secret(row["password"], "cred:enable")


def test_the_key_is_never_with_the_database(tmp_path, key_folder):
    c = Core(tmp_path / "home")
    c.db.close()
    (f,) = key_folder.glob("*.key")
    text = f.read_bytes().strip()
    raw = bytes(keystore._decode(text))
    for p in (tmp_path / "home").rglob("*"):
        if p.is_file():
            data = p.read_bytes()
            assert raw not in data and text not in data and raw.hex().encode() not in data, p
    if sys.platform != "win32":
        assert f.stat().st_mode & 0o777 == 0o600


def test_a_key_file_from_1_0_is_moved_out(tmp_path, key_folder):
    home = tmp_path / "home"
    c = Core(home)
    c.db.insert("credentials", name="x", username="u", password=c.vault.seal(b"old-secret", "cred:password"), updated_at=0)
    c.db.run("DELETE FROM settings WHERE key='_key_id'")
    c.db.close()
    (f,) = key_folder.glob("*.key")
    f.replace(home / "patina.key")
    for _ in range(2):
        c = Core(home)
        assert not (home / "patina.key").exists() and len(list(key_folder.glob("*.key"))) == 1
        with c.secrets(c.db.one("SELECT * FROM credentials"))[0].use() as buf:
            assert buf == b"old-secret"
        c.db.close()


def test_a_key_file_that_does_not_fit_is_left_alone(tmp_path, key_folder):
    home = tmp_path / "home"
    c = Core(home)
    c.db.run("DELETE FROM settings WHERE key='_key_id'")
    c.db.close()
    shutil.rmtree(key_folder)
    wrong = "QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUE="
    (home / "patina.key").write_text(wrong)
    with pytest.raises(VaultError, match="does not match"):
        Core(home)
    assert (home / "patina.key").read_text() == wrong and not key_folder.exists()


def test_recovery_file_on_another_computer(tmp_path, monkeypatch):
    c = Core(tmp_path / "home")
    text = keystore.export_recovery(tmp_path / "home", c.db, "correct horse battery")
    with pytest.raises(VaultError, match="12 characters"):
        keystore.export_recovery(tmp_path / "home", c.db, "short")
    c.db.close()
    monkeypatch.setenv("PATINA_KEYSTORE", f"file:{tmp_path / 'other-pc'}")
    with pytest.raises(VaultError, match="import-key"):
        Core(tmp_path / "home")
    from patina.db import Database

    db = Database(tmp_path / "home" / "patina.db")
    with pytest.raises(VaultError, match="passphrase is wrong"):
        keystore.import_recovery(db, text, "wrong horse battery")
    with pytest.raises(VaultError, match="not a Patina recovery file"):
        keystore.import_recovery(db, "{}", "correct horse battery")
    keystore.import_recovery(db, text, "correct horse battery")
    db.close()
    Core(tmp_path / "home").db.close()
    other = Core(tmp_path / "home2")
    with pytest.raises(VaultError, match="another database"):
        keystore.import_recovery(other.db, text, "correct horse battery")
    other.db.close()


def test_key_from_systemd(tmp_path, monkeypatch, key_folder):
    c = Core(tmp_path / "home")
    c.db.close()
    (f,) = key_folder.glob("*.key")
    (tmp_path / "creds").mkdir()
    f.replace(tmp_path / "creds" / keystore.CREDENTIAL)
    monkeypatch.setenv("CREDENTIALS_DIRECTORY", str(tmp_path / "creds"))
    c = Core(tmp_path / "home")
    assert c.key.strong and "systemd" in c.key.label
    c.db.close()
    assert not list(key_folder.glob("*"))


def real_store():
    if sys.platform == "win32":
        return keystore.WindowsStore()
    s = keystore.SecretServiceStore()
    return s if s.works() else None


@pytest.mark.skipif(real_store() is None, reason="this system has no keystore")
def test_the_real_keystore(tmp_path, monkeypatch, key_folder):
    """Uses Windows Credential Manager or the Linux keyring for real, and removes its entry again."""
    monkeypatch.delenv("PATINA_KEYSTORE")
    monkeypatch.setattr(keystore, "key_folder", lambda: key_folder)
    c = Core(tmp_path / "home")
    try:
        key_id = c.db.setting("_key_id")
        assert c.key.strong and len(real_store().get(key_id)) == 32
        assert not key_folder.exists() and not list((tmp_path / "home").glob("*.key"))
        c.db.close()
        again = Core(tmp_path / "home")
        again.db.close()
    finally:
        c = keystore_db(tmp_path / "home")
        keystore.forget(c)
        c.close()
    assert real_store().get(key_id) is None


def keystore_db(home):
    from patina.db import Database

    return Database(home / "patina.db")


def test_database_from_1_0_is_upgraded(tmp_path):
    c = Core(tmp_path / "home")
    private, public = key_pair(phrase="open sesame")
    c.db.insert("credentials", name="k", username="u", private_key=c.vault.seal(private.encode(), "cred:private_key"),
                key_passphrase=c.vault.seal(b"open sesame", "cred:key_passphrase"), updated_at=0)  # fmt: skip
    c.db.close()
    con = sqlite3.connect(tmp_path / "home" / "patina.db")
    con.execute("ALTER TABLE credentials DROP COLUMN public_key")
    con.execute("ALTER TABLE rules DROP COLUMN controls")
    con.execute("DELETE FROM settings WHERE key='_controls_linked'")
    con.execute("PRAGMA user_version=1")
    con.commit()
    con.close()
    c = Core(tmp_path / "home")
    assert c.db.val("SELECT public_key FROM credentials").split()[:2] == public.split()[:2]
    assert c.db.val("PRAGMA user_version") == 3 and c.db.val("SELECT key_passphrase FROM credentials") is None
    c.db.close()


# -- using a login ---------------------------------------------------------------------------------


@pytest.mark.parametrize("kind", ["ios", "asa", "os9"])
async def test_passwords_are_wiped_once_logged_in(make_app, opened, kind):
    """OS9 logs in over Telnet, ASA needs the enable password, and IOS uses SSH."""
    a = await make_app(kind, **({"priv15": False} if kind == "ios" else {}))
    d = a.core.device(next(iter(a.ids.values())))
    assert not opened, "nothing is decrypted before a login"
    s = a.core.session(d)
    assert not opened, "preparing a session decrypts nothing"
    async with s:
        assert {v for _, v, _ in opened} == {b"sim-pass", b"sim-enable"}
        assert all_wiped(opened), "wiped while the session is still open"
        await s.run("show version")
    assert "sim-pass" not in repr(s.target) and "hidden" in repr(s.target)


async def test_wiped_when_the_login_fails(make_app, opened):
    a = await make_app("ios")
    (name,) = a.ids
    a.lab[name].fault = "auth_fail"
    with pytest.raises(AuthError):
        await a.core.session(a.core.device(1)).connect()
    assert opened and all_wiped(opened)


async def test_nothing_is_decrypted_for_an_unproven_device(make_app, opened):
    a = await make_app("ios")
    (name,) = a.ids
    await a.backup()
    await a.lab.fleet.set_fault(name, "hostkey")
    opened.clear()
    with pytest.raises(HostKeyError):
        await a.core.session(a.core.device(1)).connect()
    assert not opened


async def test_debug_traces_hold_no_password(make_app, caplog):
    a = await make_app("ios", priv15=False)
    private, public = key_pair()
    asyncssh.set_debug_level(3)
    caplog.set_level(logging.DEBUG)
    for n in ("asyncssh", "patina"):
        caplog.set_level(logging.DEBUG, logger=n)
    try:
        assert (await a.backup())["status"] == "ok"
        await a.admin.put("/credentials/1", json={"name": "Lab", "username": "netops", "private_key": private})
        a.lab.one.authorized_key = public
        assert (await a.backup())["status"] == "ok"
    finally:
        asyncssh.set_debug_level(1)
    assert "auth" in caplog.text
    ours = "\n".join(r.getMessage() for r in caplog.records)
    for s in ("sim-pass", "sim-enable", b"sim-pass".hex(), b"sim-enable".hex(), private.splitlines()[2]):
        assert s not in ours


async def test_an_echoed_password_is_hidden(lab_factory):
    lab = await lab_factory("ios")
    t = lab.target(lab.one)
    assert t.scrub("Password: sim-pass and sim-enable") == "Password: (hidden) and (hidden)"
    with pytest.raises(TypeError):
        import pickle

        pickle.dumps(Secret.of("x"))


# -- SSH keys --------------------------------------------------------------------------------------


@pytest.mark.parametrize("alg", ["rsa", "ed25519"])
async def test_a_generated_key_logs_in_without_a_password(make_app, opened, alg):
    a, r = await with_login(make_app, "ios", generate_key=alg, password="")
    assert r["public_key"].startswith("ssh-" + alg)
    listed = await a.admin.get("/credentials")
    assert listed.json()[0]["public_key"] == r["public_key"] and "PRIVATE" not in listed.text
    d = a.lab.one
    j = await a.backup()
    assert "public half is installed" in j["devices"][0]["message"]
    d.authorized_key = r["public_key"]
    d.auth_log.clear()
    j = await a.backup()
    assert j["status"] == "ok", j
    assert "key" in d.auth_log and "password" not in d.auth_log
    assert all_wiped(opened)


async def test_key_with_passphrase_then_password_as_fallback(make_app, opened):
    private, public = key_pair(phrase="open sesame")
    a, _ = await with_login(make_app, "ios", private_key=private, key_passphrase="open sesame")
    d = a.lab.one
    d.authorized_key = public
    assert (await a.backup())["status"] == "ok"
    assert "password" not in d.auth_log
    assert a.core.db.val("SELECT key_passphrase FROM credentials") is None, "the passphrase is not kept"
    r = await a.admin.put("/credentials/1", json={"name": "Lab", "username": "netops", "private_key": private, "key_passphrase": "wrong"})
    assert r.status_code == 422
    d.authorized_key = key_pair()[1]
    assert (await a.backup())["status"] == "ok"
    assert d.auth_log[-1] == "password" and all_wiped(opened)
    r = await a.admin.put("/credentials/1", json={"name": "Lab", "username": "netops", "private_key": ""})
    row = a.core.db.one("SELECT * FROM credentials")
    assert r.json()["public_key"] == "" and row["private_key"] is None and row["key_passphrase"] is None


async def test_old_devices_need_legacy_for_rsa_keys(make_app):
    a, r = await with_login(make_app, "ios", generate_key="rsa", password="", legacy=False)
    d = a.lab.one
    d.spec["legacy"] = True
    d.authorized_key = r["public_key"]
    await a.lab.fleet.set_fault(d.name, "refuse")
    await a.lab.fleet.set_fault(d.name, "")
    a.core.db.update("devices", 1, allow_legacy=1)
    assert (await a.backup())["status"] == "ok"
    assert "password" not in d.auth_log


async def test_telnet_with_only_a_key_says_so(make_app):
    a, _ = await with_login(make_app, "os9", generate_key="rsa", password="", enable="")
    j = await a.backup()
    assert "Telnet cannot use SSH keys" in j["devices"][0]["message"]


# -- the commands ----------------------------------------------------------------------------------


def test_recovery_commands(tmp_path, monkeypatch, capsys):
    from patina import __main__ as cli

    Core(tmp_path / "data").db.close()
    answers = iter(["correct horse battery"] * 3)
    monkeypatch.setattr(cli.getpass, "getpass", lambda *_: next(answers))
    f = tmp_path / "recovery.json"
    assert cli.main(["--home", str(tmp_path), "export-key", str(f)]) == 0
    assert set(json.loads(f.read_text())) == {"patina_recovery", "key_id", "salt", "key"}
    assert cli.main(["--home", str(tmp_path), "export-key", str(f)]) == 1, "never overwrites a file"
    monkeypatch.setenv("PATINA_KEYSTORE", f"file:{tmp_path / 'new-pc'}")
    assert cli.main(["--home", str(tmp_path), "import-key", str(f)]) == 0
    Core(tmp_path / "data").db.close()
    raw = subprocess.run([sys.executable, "-m", "patina", "--home", str(tmp_path), "export-key", "--raw"], capture_output=True, check=True).stdout
    assert len(keystore._decode(raw)) == 32
    assert cli.main(["--home", str(tmp_path), "reset", "--real", "--yes"]) == 0
    assert not list((tmp_path / "new-pc").glob("*.key"))
