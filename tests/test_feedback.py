"""Branding, the charts on the overview, and compliance frameworks."""

import base64
import json
import sqlite3
import time

import pytest
from conftest import ALL_KINDS

from patina import demo
from patina.compliance import STARTER_RULES, evaluate
from patina.core import Core
from patina.frameworks import FRAMEWORKS, LIBRARY, STARTER_CONTROLS

PNG = b"\x89PNG\r\n\x1a\n" + b"0" * 40
SVG = b'<?xml version="1.0"?><svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>'


def b64(data):
    return {"data": base64.b64encode(data).decode()}


async def test_branding(make_app):
    a = await make_app("ios")
    nobody, op = a.client(), await a.user("operator")
    assert (await nobody.get("/state")).json()["brand"] == {"name": "", "message": "", "plate": False, "logo": ""}
    assert (await nobody.get("/brand/logo")).status_code == 404
    for bad in (b"<html><svg></svg></html>", b"GIF89a....", b"", b"MZ\x90"):
        r = await a.admin.put("/brand/logo", json=b64(bad))
        assert r.status_code == (422 if bad else 200), bad
    assert (await a.admin.put("/brand/logo", json={"data": "not base64!"})).status_code == 422
    assert (await a.admin.put("/brand/logo", json=b64(PNG + b"0" * 1_000_000))).status_code == 422
    assert (await op.put("/brand/logo", json=b64(PNG))).status_code == 403
    first = None
    for data, kind in ((PNG, "image/png"), (SVG, "image/svg+xml")):
        assert (await a.admin.put("/brand/logo", json=b64(data))).status_code == 200
        url = (await nobody.get("/state")).json()["brand"]["logo"]
        assert url != first, "a new logo has a new address, so browsers do not show the old one"
        first = url
        r = await nobody.get("/brand/logo")
        assert r.content == data and r.headers["content-type"] == kind and r.headers["x-content-type-options"] == "nosniff"
        assert "default-src 'none'" in r.headers["content-security-policy"] and "sandbox" in r.headers["content-security-policy"]
    assert (await a.admin.put("/settings", json={"brand_name": "Example Health", "brand_message": "Staff only"})).status_code == 200
    assert (await nobody.get("/state")).json()["brand"]["name"] == "Example Health"
    assert (await a.admin.put("/brand/logo", json={"data": ""})).status_code == 200
    assert (await nobody.get("/brand/logo")).status_code == 404
    assert "_logo" not in (await a.admin.get("/settings")).text


async def test_backup_ages_follow_the_limits(make_app):
    a = await make_app("ios", "junos", "asa", "nxos")
    await a.backup()
    ids, now = list(a.ids.values()), time.time()
    for i, age in zip(ids, (1, 48, 24 * 9, None), strict=True):
        a.core.db.run("UPDATE devices SET last_success=?, status=? WHERE id=?", now - age * 3600 if age else None, "ok" if age else "failed", i)

    async def ages():
        o = (await a.admin.get("/overview")).json()["ages"]
        for k, n in o.items():
            assert (await a.admin.get(f"/devices?status={k}")).json()["total"] == n, k
        return o

    assert await ages() == {"fresh": 1, "aging": 1, "old": 1, "none": 1}
    assert (await a.admin.put("/settings", json={"stale_hours": 72, "old_days": 14})).status_code == 200
    assert await ages() == {"fresh": 2, "aging": 1, "old": 0, "none": 1}
    # Red cannot come before yellow, whichever of the two is changed.
    assert (await a.admin.put("/settings", json={"old_days": 3})).status_code == 422
    assert (await a.admin.put("/settings", json={"stale_hours": 24 * 14})).status_code == 422


async def test_changes_and_trouble(make_app):
    a = await make_app("ios", "junos")
    n1, n2 = a.ids
    await a.backup()
    o = (await a.admin.get("/overview")).json()
    assert o["today"] == {"changes": 0, "devices": 0, "outside": 0}, "a first backup is not a change"
    a.lab[n1].outside_change("one")
    await a.backup()
    a.lab[n1].outside_change("two")
    await a.backup()
    viewer = await a.user("viewer")
    o = (await viewer.get("/overview")).json()
    assert o["today"] == {"changes": 2, "devices": 1, "outside": 1}
    c = (await viewer.get("/changes?hours=24")).json()
    assert c["total"] == 2 and [x["name"] for x in c["items"]] == [n1, n1]
    assert c["items"][0]["previous_id"] == c["items"][1]["id"]
    for x in c["items"]:
        assert (await viewer.get(f"/diff?left={x['previous_id']}&right={x['id']}")).json()["changes"] == 1
    a.core.db.run("UPDATE configs SET created_at=created_at-90000")
    assert (await viewer.get("/changes?hours=24")).json()["total"] == 0

    # A device that both fails its backup and breaks a rule counts once.
    a.core.db.run("DELETE FROM findings")
    a.core.db.run("UPDATE devices SET status='failed' WHERE id=?", a.ids[n1])
    rule = a.core.db.val("SELECT MIN(id) FROM rules")
    for i, status in ((a.ids[n1], "fail"), (a.ids[n2], "pass")):
        a.core.db.insert("findings", rule_id=rule, device_id=i, config_id=a.core.db.val("SELECT running_id FROM devices WHERE id=?", i), status=status, detail="[]", since=0, checked_at=0)
    o = (await viewer.get("/overview")).json()
    assert o["trouble"] == 1 and o["checks"] == {"checked": 2, "failing": 1}
    assert (await viewer.get("/devices?status=trouble")).json()["total"] == 1


async def test_frameworks(make_app):
    a = await make_app(*ALL_KINDS)
    await a.backup()
    viewer = await a.user("viewer")
    before = len((await viewer.get("/rules")).json())
    f = (await viewer.get("/frameworks")).json()
    assert [x["name"] for x in f] == ["NIST SP 800-53", "PCI DSS", "HIPAA Security Rule", "ISO/IEC 27001", "CIS Controls"]
    assert not any(x["enabled"] for x in f), "nobody is told they fail a framework they did not choose"
    assert (await viewer.put("/frameworks", json={"enabled": ["pci"]})).status_code == 403
    assert (await a.admin.put("/frameworks", json={"enabled": ["soc2"]})).status_code == 422
    r = (await a.admin.put("/frameworks", json={"enabled": list(FRAMEWORKS)})).json()
    assert r["added"] == len(LIBRARY)
    rules = (await viewer.get("/rules")).json()
    assert len(rules) == before + len(LIBRARY)
    for fw in (await viewer.get("/frameworks")).json():
        assert {c["status"] for c in fw["controls"]} >= {"pass", "fail"}, fw["name"]
        assert all(c["rules"] for c in fw["controls"]), "a control without a rule should not be listed"
        for c in fw["controls"]:
            failing = (await viewer.get("/findings", params={"framework": fw["id"], "control": c["id"]})).json()
            assert len({x["device_id"] for x in failing}) == c["failing"], c
    assert not (await viewer.get("/findings?status=error")).json()

    # A rule the user deleted stays deleted, and switching off keeps rules.
    gone = next(x for x in rules if x["name"] == "SSH version 2 only")
    assert (await a.admin.delete(f"/rules/{gone['id']}")).status_code == 200
    assert (await a.admin.put("/frameworks", json={"enabled": list(FRAMEWORKS)})).json()["added"] == 0
    assert (await a.admin.put("/frameworks", json={"enabled": ["cis"]})).json()["added"] == 0
    assert len((await viewer.get("/rules")).json()) == before + len(LIBRARY) - 1

    # Own rules can be mapped, and a save that does not mention controls keeps them.
    body = {"name": "Mine", "severity": "low", "kind": "must", "pattern": "not in any config", "controls": {"cis": [" 99.1 ", "", "99.1"]}}
    assert (await a.admin.post("/rules", json={**body, "controls": {"nope": ["1"]}})).status_code == 422
    assert (await a.admin.post("/rules", json=body)).status_code == 200
    mine = next(x for x in (await viewer.get("/rules")).json() if x["name"] == "Mine")
    assert mine["controls"] == {"cis": ["99.1"]}
    body.pop("controls")
    assert (await a.admin.put(f"/rules/{mine['id']}", json=body)).status_code == 200
    cis = next(x for x in (await viewer.get("/frameworks")).json() if x["id"] == "cis")
    assert cis["controls"][-1]["id"] == "99.1" and cis["controls"][-1]["status"] == "fail"

    text = (await viewer.get("/export/compliance.csv?framework=cis")).text
    assert "CIS Controls v8.1" in text.splitlines()[0] and "12.6" in text
    assert (await viewer.get("/export/compliance.csv?framework=x")).status_code == 422


def test_every_mapping_points_to_a_listed_control():
    assert set(STARTER_CONTROLS) == {r["name"] for r in STARTER_RULES}
    for controls in [*STARTER_CONTROLS.values(), *(r["controls"] for r in LIBRARY)]:
        for fw, ids in controls.items():
            assert ids and set(ids) <= set(FRAMEWORKS[fw]["controls"]), (fw, ids)


@pytest.mark.parametrize("name, good, bad", [
    ("SSH version 2 only", ["ip ssh version 2"], ["ip ssh version 1", "no ip ssh version 2"]),
    ("Idle sessions close within 15 minutes", ["line vty 0 4\n exec-timeout 15 0", " exec-timeout 5", " exec-timeout 0 30", " exec-timeout 9 59"],
     [" exec-timeout 0 0", " exec-timeout 0", " exec-timeout 16 0", " exec-timeout 60", " exec-timeout 35791 0"]),
    ("A login banner is set", ["banner motd ^C", "header legal %", "    message \"Authorized\";"], ["no banner motd", "hostname banner"]),
    ("Logins are checked by a central server",
     ["aaa authentication login default group tacacs+ local", "aaa authentication ssh console TAC LOCAL", "authentication-order [ radius password ];"],
     ["aaa authentication login default local", "aaa authentication login default group local", "aaa authentication ssh console LOCAL",
      "authentication-order password;"]),
    ("No enable password in weak form", ["enable secret 9 x"], ["enable password 7 0822455D0A16"]),
    ("SNMP uses version 3 only", ["snmp-server group G v3 priv"], ["snmp-server community x RO", "    community x {", "snmp-agent community read cipher x"]),
    ("SNMP cannot change settings", ["snmp-server community rw1 RO", "snmp-server community \"x\" operator", "    authorization read-only;"],
     ["snmp-server community x RW 10", "snmp-server community x view V RW", "snmp-server community \"x\" operator unrestricted",
      "snmp-server community x unrestricted", "snmp-server community x group network-admin", "snmp-agent community write x", "    authorization read-write;"]),
    ("VTY lines are limited to approved addresses", ["line vty 0 4\n access-class MGMT in vrf-also", "line vty 0 4\n access-class 10 in"],
     ["line vty 0 4\n transport input ssh", "line vty 0 4\n access-class 10 out", "line vty 0 4\n access-class 10 in\nline vty 5 15\n login"]),
    ("Failed logins are limited", ["login block-for 120 attempts 3 within 60", "aaa local authentication attempts max-fail 5"], ["login local"]),
    ("Config changes are logged", ["archive\n log config\n  logging enable"], ["no logging enable", "logging enable"]),
    ("Log entries have a date and time", ["service timestamps log datetime msec"], ["service timestamps log uptime", "no service timestamps log datetime"]),
    ("Old services are off", ["no service pad", "no ip bootp server"], ["service pad", "ip finger", "service tcp-small-servers"]),
    ("IP source routing is off", ["no ip source-route"], ["ip source-route"]),
])  # fmt: skip
def test_library_rules(name, good, bad):
    rule = {"is_regex": 1, "section": "", **next(r for r in LIBRARY if r["name"] == name)}
    for text in good:
        assert evaluate(rule, text)[0] == "pass", text
    for text in bad:
        assert evaluate(rule, text)[0] == "fail", text


def test_older_database_learns_the_controls_without_losing_edits(tmp_path):
    c = Core(tmp_path / "home")
    c.db.run("DELETE FROM rules WHERE name='No Telnet server'")
    c.db.close()
    con = sqlite3.connect(tmp_path / "home" / "patina.db")
    con.execute("ALTER TABLE rules DROP COLUMN controls")
    con.execute("DELETE FROM settings WHERE key='_controls_linked'")
    con.execute("PRAGMA user_version=2")
    con.commit()
    con.close()
    c = Core(tmp_path / "home")
    rows = {r["name"]: json.loads(r["controls"]) for r in c.db.all("SELECT name, controls FROM rules")}
    assert rows["NTP is configured"] == STARTER_CONTROLS["NTP is configured"] and "No Telnet server" not in rows
    c.db.run("UPDATE rules SET controls='{}' WHERE name='NTP is configured'")
    c.db.close()
    c = Core(tmp_path / "home")
    assert c.db.val("SELECT controls FROM rules WHERE name='NTP is configured'") == "{}", "a mapping the user cleared stays cleared"
    c.db.close()


async def test_safety_net_is_explained_and_can_be_set_up(make_app):
    a = await make_app("ios", "junos", "nxos", "asa")
    ios, junos, nxos, asa = a.ids
    ask = {"device_ids": list(a.ids.values())}
    levels = {x["name"]: x["level"] for x in (await a.admin.post("/safety", json=ask)).json()}
    assert levels == {ios: "unknown", junos: "timed", nxos: "partial", asa: "none"}
    await a.backup()
    row = next(x for x in (await a.admin.post("/safety", json=ask)).json() if x["name"] == ios)
    assert row["level"] == "setup" and row["setup"][0] == "archive"
    assert (await (await a.user("viewer")).post("/safety", json=ask)).status_code == 403

    # The lines it suggests are enough for the next change to have a timer.
    before = await a.plan([ios], "ntp server 10.9.9.9")
    assert not before["devices"][0]["safety"]["active"]
    done = await a.push([ios], "\n".join(row["setup"]), options={"save": True})
    assert done["status"] == "ok", done
    after = await a.plan([ios], "ntp server 10.9.9.9")
    assert after["devices"][0]["safety"]["level"] == "timed"
    assert "configure terminal revert timer 5" in after["devices"][0]["frame"]["before"]

    # The waiting time comes from the settings, unless the push gives its own.
    assert (await a.admin.put("/settings", json={"revert_minutes": 1})).status_code == 422
    assert (await a.admin.put("/settings", json={"revert_minutes": 12})).status_code == 200
    assert (await a.admin.get("/state")).json()["revert_minutes"] == 12
    assert "configure terminal revert timer 12" in (await a.plan([ios], "ntp server 10.9.9.9"))["devices"][0]["frame"]["before"]
    own = await a.plan([ios], "ntp server 10.9.9.9", options={"revert_minutes": 3})
    assert "configure terminal revert timer 3" in own["devices"][0]["frame"]["before"]
    assert (await a.run(own))["status"] == "ok"


def test_a_demo_key_goes_even_if_the_database_cannot_be_read(tmp_path, monkeypatch):
    monkeypatch.setenv("PATINA_KEYSTORE", f"file:{tmp_path / 'keys'}")
    home = tmp_path / "demo"
    home.mkdir()
    core = Core(home)
    demo.remember_key(home, core.key.key_id)
    core.db.close()
    assert any((tmp_path / "keys").glob("*"))
    (home / "patina.db").write_bytes(b"damaged" * 1000)
    assert demo.wipe(home) == ""
    assert not home.exists() and not any((tmp_path / "keys").glob("*"))
