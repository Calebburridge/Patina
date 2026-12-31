"""The application as its users and its attackers meet it: over HTTP, with simulated devices behind it."""

import asyncio
import json
import re
import time

import pytest
from conftest import ADMIN, ALL_KINDS
from test_devices import GOOD

from patina import vault
from patina_sim.tree import Node

SIM_SECRETS = ["sim-pass", "sim-enable"]


# -- backups, versions, diffs, search ----------------------------------------------------------


async def test_backup_history_diff_and_cause(make_app):
    a = await make_app("ios", "junos")
    n1, n2 = a.ids
    job = await a.backup()
    assert job["status"] == "ok" and job["counts"] == {"ok": 2}
    assert (await a.backup())["devices"][0]["message"].startswith("No change")
    a.lab[n1].outside_change("hello")
    job = await a.backup(n1)
    assert "Changed: +1" in job["devices"][0]["message"]
    versions = (await a.admin.get(f"/devices/{a.ids[n1]}/configs")).json()
    assert [v["cause"] for v in versions] == ["external", "first"]
    d = (await a.admin.get(f"/diff?left={versions[1]['id']}&right={versions[0]['id']}")).json()
    assert d["changes"] >= 1 and any(r[0] != "eq" and "hello" in (r[4] or "") for r in d["rows"])
    d = (await a.admin.get(f"/diff?left=running:{a.ids[n1]}&right=running:{a.ids[n2]}")).json()
    assert d["added"] > 50 and d["removed"] > 50
    o = (await a.admin.get("/overview")).json()
    assert o["counts"]["current"] == 2 and o["counts"]["unsaved"] == 1 and o["changes"][0]["cause"] == "external"
    assert [f[2] for f in o["fleet"]] == ["ok", "ok"]


async def test_baseline_pin_and_retention(make_app):
    a = await make_app("ios")
    (n,) = a.ids
    await a.backup()
    for i in range(6):
        a.lab[n].outside_change(f"change {i}")
        await a.backup()
    url = f"/devices/{a.ids[n]}/configs"
    v = (await a.admin.get(url)).json()
    assert len(v) == 7
    await a.admin.patch(f"/configs/{v[6]['id']}", json={"baseline": True})
    await a.admin.patch(f"/configs/{v[5]['id']}", json={"pinned": True})
    assert (await a.admin.put("/settings", json={"keep_versions": 2})).status_code == 200
    a.core.prune()
    assert [x["id"] for x in (await a.admin.get(url)).json()] == [v[i]["id"] for i in (0, 1, 5, 6)]
    assert (await a.admin.get(f"/diff?left=baseline:{a.ids[n]}&right=running:{a.ids[n]}")).json()["changes"] >= 1


async def test_search(make_app):
    a = await make_app("ios", "nxos", "junos")
    await a.backup()

    async def find(**q):
        r = await a.admin.post("/search", json=q)
        return r.json() if r.status_code == 200 else r

    r = await find(text="ntp server")
    assert r["devices"] == 2 and r["searched"] == 3
    r = await find(text=r"^\s*(switchport trunk|ip address|address) ?", regex=True)
    assert r["devices"] == 3 and any(ln["parent"].startswith("interface") for h in r["hits"] for ln in h["lines"])
    assert (await find(text="ntp server", invert=True))["devices"] == 1
    assert (await find(text="(", regex=True)).status_code == 422
    # Neither a saved login nor a secret in a config can be confirmed by searching for it.
    text = a.core.raw(a.core.device(1)["running_id"])
    secret = re.search(r"enable secret 9 (\S+)", text)[1]
    assert (await find(text=secret))["devices"] == 0


async def test_a_slow_regex_is_stopped(make_app):
    a = await make_app("ios")
    await a.backup()
    t = time.time()
    r = await a.admin.post("/search", json={"text": r"(.+)+\1(a|b|ab)*z$|^(\s*\S+\s*)+#$", "regex": True})
    assert time.time() - t < 20 and r.status_code in (200, 422)
    assert (await a.admin.get("/state")).status_code == 200


# -- push ----------------------------------------------------------------------------------------


@pytest.mark.parametrize("kind", ALL_KINDS)
async def test_push_then_restore_through_the_api(make_app, kind):
    a = await make_app(kind)
    (n,) = a.ids
    await a.backup()
    first = a.core.device(a.ids[n])["running_id"]
    body, proof = GOOD[kind]
    plan = await a.plan([n], body)
    assert "\n".join(plan["devices"][0]["units"]) == body, "the preview must be exactly what is sent"
    job = await a.run(plan)
    d = job["devices"][0]
    assert d["status"] == "ok", d
    assert d["pre_id"] == first and d["post_id"] != first
    assert proof in a.core.raw(d["post_id"])
    detail = (await a.admin.get(f"/jobs/{job['id']}/devices/{d['id']}")).json()
    sent = [s[0].strip() for s in detail["result"]["steps"]]
    assert all(line.strip() in "\n".join(sent) for line in body.split("\n"))
    audit = (await a.admin.get(f"/audit?action=push.device&device_id={a.ids[n]}")).json()["items"]
    assert body.split("\n")[0] in json.dumps(json.loads(audit[0]["detail"])["commands"]).replace('\\"', '"')
    versions = (await a.admin.get(f"/devices/{a.ids[n]}/configs")).json()
    assert versions[0]["cause"] == "patina"

    r = await a.admin.post("/plans/restore", json={"config_id": first})
    assert r.status_code == 200, r.text
    job = await a.run(r.json())
    assert job["devices"][0]["status"] == "ok", job["devices"][0]
    now = a.core.device(a.ids[n])["running_id"]
    plat = a.core.device(a.ids[n])["platform"]
    assert a.core.normalized(plat, a.core.raw(now)) == a.core.normalized(plat, a.core.raw(first)) or kind != "junos"
    r = await a.admin.post("/plans/restore", json={"config_id": first})
    assert r.status_code == 409


async def test_variables_per_device_and_missing_ones(make_app):
    a = await make_app("ios", "ios", "ios")
    await a.backup()
    n = list(a.ids)
    g = (await a.admin.post("/groups", json={"name": "G", "vars": {"ntp": "10.0.0.2"}})).json()["id"]
    await a.admin.post("/devices/bulk", json={"ids": [a.ids[n[1]]], "action": "group", "value": g})
    p = await a.plan(n, "ntp server {{ ntp }}\nsnmp-server location {{ site }}", device_vars={a.ids[n[0]]: {"ntp": "10.0.0.1"}})
    by = {d["name"]: d for d in p["devices"]}
    assert by[n[0]]["units"][0] == "ntp server 10.0.0.1" and by[n[0]]["units"][1] == "snmp-server location Lab"
    assert by[n[1]]["units"][0] == "ntp server 10.0.0.2"
    assert "ntp" in by[n[2]]["error"] and p["device_count"] == 2 and p["errors"] == 1
    job = await a.run(p)
    assert {d["device_name"] for d in job["devices"]} == {n[0], n[1]}


async def test_run_needs_the_exact_count_and_runs_once(make_app):
    a = await make_app("ios", "ios")
    await a.backup()
    p = await a.plan(a.ids, "ntp server 10.9.9.9")
    url = f"/plans/{p['id']}/run"
    r = await a.admin.post(url, json={"confirm_count": 1})
    assert r.status_code == 409 and "Nothing was sent" in r.json()["detail"]
    assert (await a.admin.post(url, json={})).status_code == 422
    op = await a.user("operator")
    assert (await op.post(url, json={"confirm_count": 2})).status_code == 404, "a preview belongs to whoever made it"
    both = await asyncio.gather(*(a.admin.post(url, json={"confirm_count": 2}) for _ in range(4)))
    assert sorted(r.status_code for r in both) == [200, 409, 409, 409]
    await a.done(next(r for r in both if r.status_code == 200).json()["job_id"])
    a.core.db.run("UPDATE plans SET created_at=0, used=0")
    assert "an hour old" in (await a.admin.post(url, json={"confirm_count": 2})).json()["detail"]


async def test_bad_line_is_reported_and_threshold_stops_the_rest(make_app):
    a = await make_app(*["ios"] * 5)
    await a.backup()
    job = await a.push(a.ids, "ntp server 10.9.9.9\nbogus nonsense here", options={"batch_size": 2, "stop_after": 1})
    assert job["status"] == "stopped" and job["counts"]["cancelled"] == 3 and "reached the limit" in job["message"]
    bad = [d for d in job["devices"] if d["status"] != "cancelled"]
    assert all("bogus" in d["message"] or "Invalid" in d["message"] for d in bad), bad


async def test_canary_pauses_then_continues(make_app):
    a = await make_app("ios", "ios", "ios")
    await a.backup()
    n = list(a.ids)
    p = await a.plan(n, "ntp server 10.9.9.9", options={"canary_ids": [a.ids[n[2]]]})
    jid = await a.run(p, wait=False)
    for _ in range(200):
        j = (await a.admin.get(f"/jobs/{jid}")).json()
        if j["status"] == "paused":
            break
        await asyncio.sleep(0.05)
    assert j["status"] == "paused" and j["counts"] == {"ok": 1, "pending": 2} and j["devices"][0]["device_name"] == n[2]
    assert (await a.admin.post(f"/jobs/{jid}/resume")).status_code == 200
    assert (await a.done(jid))["counts"] == {"ok": 3}


async def test_failed_canary_protects_everyone_else(make_app):
    a = await make_app("ios", "ios", "ios")
    await a.backup()
    n = list(a.ids)
    a.lab[n[0]].fault = "drop_on_config"
    job = await a.push(n, "ntp server 10.1.1.1\nntp server 10.1.1.2\nntp server 10.1.1.3\nntp server 10.1.1.4",
                       options={"canary_ids": [a.ids[n[0]]], "stop_after": 50, "pause_after_canary": False})  # fmt: skip
    assert job["status"] == "stopped" and "canary" in job["message"] and job["counts"]["cancelled"] == 2
    assert job["devices"][0]["status"] in ("failed", "unknown", "reverted")


async def test_no_backup_means_no_push(make_app):
    a = await make_app("ios")
    (n,) = a.ids
    await a.backup()
    a.lab[n].fault = "truncate"
    job = await a.push([n], "ntp server 10.9.9.9")
    d = job["devices"][0]
    assert d["status"] == "skipped" and "nothing was sent" in d["message"]
    a.lab[n].fault = ""
    assert "10.9.9.9" not in a.core.raw((await a.backup())["devices"][0]["post_id"])


async def test_show_commands_and_their_output(make_app):
    a = await make_app("ios")
    job = await a.push(a.ids, "show version", mode="exec")
    d = job["devices"][0]
    assert d["status"] == "ok" and d["pre_id"] is None
    out = (await a.admin.get(f"/jobs/{job['id']}/devices/{d['id']}")).json()["result"]["steps"]
    assert "Cisco IOS" in out[0][1]


async def test_config_mode_command_is_refused_in_preview(make_app):
    a = await make_app("ios", "junos")
    p = await a.plan(a.ids, "configure terminal\nntp server 1.1.1.1")
    assert "enters and leaves config mode" in p["devices"][0]["error"]
    p = await a.plan(a.ids, "ntp server 1.1.1.1\x03")
    assert p["device_count"] == 0 and "control characters" in p["devices"][0]["error"]


async def test_restore_is_skipped_if_the_device_changed_after_the_preview(make_app):
    a = await make_app("ios")
    (n,) = a.ids
    await a.backup()
    first = a.core.device(a.ids[n])["running_id"]
    a.lab[n].outside_change("one")
    p = (await a.admin.post("/plans/restore", json={"config_id": first})).json()
    dev = a.lab[n]
    dev.config.root.kids.insert(0, Node("ntp server 10.7.7.7"))
    dev.on_config_change()
    job = await a.run(p)
    assert job["devices"][0]["status"] == "skipped" and "changed after the preview" in job["devices"][0]["message"]


# -- jobs ------------------------------------------------------------------------------------------


async def test_a_hung_device_does_not_hold_up_the_job(make_app):
    a = await make_app(*["ios"] * 6)
    n = list(a.ids)
    await a.lab.fleet.set_fault(n[0], "hang")
    await a.lab.fleet.set_fault(n[1], "hang_connect")
    jid = (await a.admin.post("/backup", json={"all": True})).json()["job_id"]
    await asyncio.sleep(2)
    j = (await a.admin.get(f"/jobs/{jid}")).json()
    assert j["counts"].get("ok") == 4, j["counts"]
    j = await a.done(jid)
    assert j["status"] == "partial" and j["counts"] == {"ok": 4, "failed": 2}
    r = await a.admin.post(f"/jobs/{jid}/retry")
    for x in n[:2]:
        await a.lab.fleet.set_fault(x, "")
    assert (await a.done(r.json()["job_id"]))["total"] == 2


async def test_cancel_a_backup(make_app):
    a = await make_app("ios", "ios")
    for d in a.lab.fleet.devices.values():
        d.fault = "hang"
    jid = (await a.admin.post("/backup", json={"all": True})).json()["job_id"]
    await asyncio.sleep(0.5)
    t = time.time()
    await a.admin.post(f"/jobs/{jid}/cancel")
    j = await a.done(jid)
    assert j["status"] == "cancelled" and time.time() - t < 3
    assert (await a.admin.post(f"/jobs/{jid}/cancel")).status_code == 409


async def test_two_jobs_on_one_device_take_turns(make_app):
    a = await make_app("ios")
    await a.backup()
    plans = [await a.plan(a.ids, f"ntp server 10.9.9.{i}") for i in range(4)]
    jobs = await asyncio.gather(*(a.run(p) for p in plans), a.backup())
    assert all(j["status"] == "ok" for j in jobs), [j["devices"][0]["message"] for j in jobs]
    text = a.core.raw(a.core.device(1)["running_id"])
    assert all(f"10.9.9.{i}" in text for i in range(4))


async def test_recovery_after_a_crash(make_app, tmp_path):
    from patina.app import create_app

    a = await make_app("ios", "ios", "ios")
    db, n = a.core.db, list(a.ids)
    push = db.insert("jobs", type="push", title="P", status="running", created_by="x", created_at=1, options="{}")
    for name, st, sent in ((n[0], "running", 2), (n[1], "running", 0), (n[2], "pending", 0)):
        db.insert("job_devices", job_id=push, device_id=a.ids[name], device_name=name, status=st, sent=sent, total=3)
    assert create_app(a.core).state.jobs.recover() == 1
    j = (await a.admin.get(f"/jobs/{push}")).json()
    by = {d["device_name"]: d for d in j["devices"]}
    assert j["status"] == "interrupted"
    assert by[n[0]]["status"] == "unknown" and "line 2 of 3" in by[n[0]]["message"]
    assert by[n[1]]["status"] == "interrupted" and by[n[2]]["status"] == "cancelled"


# -- schedules, syslog, alerts ----------------------------------------------------------------------


async def test_a_due_schedule_runs_once(make_app):
    a = await make_app("ios")
    r = await a.admin.post("/schedules", json={"name": "S", "cron": "*/5 * * * *", "target": {"all": True}})
    sid = r.json()["id"]
    a.core.db.update("schedules", sid, next_run=time.time() - 90000)
    s = a.app.state.scheduler
    s.tick()
    s.tick()
    row = a.core.db.one("SELECT * FROM schedules WHERE id=?", sid)
    assert row["next_run"] > time.time()
    j = await a.done(row["last_job_id"])
    assert j["status"] == "ok" and j["created_by"] == "system"
    assert a.core.db.val("SELECT COUNT(*) FROM jobs") == 1
    assert (await a.admin.post("/schedules", json={"name": "T", "cron": "99 * * * *", "target": {}})).status_code == 422


async def test_syslog_message_triggers_a_backup(make_app):
    a = await make_app("ios")
    (n,) = a.ids
    await a.admin.put("/settings", json={"syslog_enabled": True, "syslog_port": 45514 + (a.server.config.port or 0), "syslog_delay": 0})
    trig = a.app.state.scheduler.syslog
    assert not trig.error
    trig._handle("<189>123: %SYS-5-CONFIG_I: Configured from console by bob on vty0", a.lab[n].host)
    trig._handle("<189>123: %LINK-3-UPDOWN: Interface Gi0/1, changed state to up", a.lab[n].host)
    trig._handle("<189>123: %SYS-5-CONFIG_I: Configured from console", "127.99.99.99")
    await asyncio.sleep(0.2)
    jobs = (await a.admin.get("/jobs")).json()["items"]
    assert len(jobs) == 1 and "Syslog" in jobs[0]["title"]
    await a.done(jobs[0]["id"])


class Smtp:
    """Just enough of a mail server to receive one message."""

    def __init__(self):
        self.mail = ""

    async def handle(self, r, w):
        w.write(b"220 test\r\n")
        data = False
        while line := (await r.readline()).decode():
            if data:
                if line == ".\r\n":
                    data = False
                    w.write(b"250 ok\r\n")
                else:
                    self.mail += line
                continue
            verb = line[:4].upper()
            data = verb == "DATA"
            w.write({"EHLO": b"250 test\r\n", "DATA": b"354 go\r\n", "QUIT": b"221 bye\r\n"}.get(verb, b"250 ok\r\n"))
            if verb == "QUIT":
                break
        w.close()


async def test_alerts_by_webhook_and_email_hide_secrets(make_app):
    a = await make_app("ios")
    (n,) = a.ids
    hooks = []

    async def hook(r, w):
        head = await r.readuntil(b"\r\n\r\n")
        size = int(re.search(rb"(?i)content-length: (\d+)", head)[1])
        hooks.append((head.decode(), json.loads(await r.readexactly(size))))
        w.write(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        w.close()

    smtp = Smtp()
    async with await asyncio.start_server(hook, "127.0.0.1", 0) as s1, await asyncio.start_server(smtp.handle, "127.0.0.1", 0) as s2:
        p1, p2 = (s.sockets[0].getsockname()[1] for s in (s1, s2))
        ev = ["config_changed", "backup_failed"]
        r = await a.admin.post("/channels", json={"name": "hook", "type": "webhook", "config": {"url": f"http://127.0.0.1:{p1}/x"},
                                                  "secret": "hook-token-77", "events": ev})  # fmt: skip
        assert r.status_code == 200, r.text
        r = await a.admin.post("/channels", json={"name": "mail", "type": "email", "events": ev, "config": {
            "host": "127.0.0.1", "port": p2, "security": "none", "sender": "patina@example.com", "recipients": ["noc@example.com"]}})  # fmt: skip
        assert r.status_code == 200, r.text
        assert "hook-token-77" not in (await a.admin.get("/channels")).text
        await a.backup()
        assert not hooks, "a first backup is not a change"
        a.lab[n].outside_change("someone was here")
        await a.backup()
        await asyncio.gather(*list(a.app.state.alerts.tasks))
        head, body = hooks[0]
        assert "Bearer hook-token-77" in head and body["event"] == "config_changed" and n in body["title"]
        assert "someone was here" in body["text"] and "someone was here" in smtp.mail and "Subject: [Patina]" in smtp.mail
        a.lab[n].fault = "auth_fail"
        await a.backup()
        await asyncio.gather(*list(a.app.state.alerts.tasks))
        assert hooks[1][1]["event"] == "backup_failed" and "Authentication failed for user netops" in hooks[1][1]["text"]
        assert not any(s in json.dumps(hooks) + smtp.mail for s in SIM_SECRETS)
    d = (await a.admin.get("/channels")).json()["deliveries"]
    assert len(d) == 4 and all(x["status"] == "sent" for x in d)


# -- inventory ---------------------------------------------------------------------------------------


async def test_csv_import_is_all_or_nothing_and_round_trips(make_app):
    a = await make_app()
    text = ("name,host,platform,site,tags,group,var:vlan\ncore1,10.0.0.1,cisco_iosxe,HQ,core;campus,Core,10\n"
            "core2,10.0.0.2,Juniper Junos,HQ,core;edge;x,Core,\nbad one,10.0.0.1,nope,HQ,,,\n")  # fmt: skip
    r = (await a.admin.post("/devices/import", json={"text": text, "commit": True})).json()
    assert r["bad"] == 1 and not r["imported"] and len(r["rows"][2]["errors"]) == 2
    assert (await a.admin.get("/devices")).json()["total"] == 0
    good = "\n".join(text.split("\n")[:3])
    r = (await a.admin.post("/devices/import", json={"text": good, "commit": True})).json()
    assert r["imported"] and r["new_groups"] == ["Core"]
    items = (await a.admin.get("/devices")).json()["items"]
    assert items[0]["tags"] == ["campus", "core"] and items[1]["platform"] == "juniper_junos" and items[1]["group_name"] == "Core"
    out = (await a.admin.get("/export/devices.csv")).text
    r = (await a.admin.post("/devices/import", json={"text": out, "commit": True})).json()
    assert r["imported"] and {x["action"] for x in r["rows"]} == {"update"}
    assert (await a.admin.get("/devices")).json()["items"][0]["tags"] == ["campus", "core"]


async def test_exported_cells_cannot_become_formulas(make_app):
    a = await make_app()
    await a.admin.post("/devices", json={"name": "=cmd|x", "host": "10.0.0.1", "platform": "cisco_ios"})
    out = (await a.admin.get("/export/devices.csv")).text
    assert "'=cmd|x" in out
    r = (await a.admin.post("/devices/import", json={"text": out})).json()
    assert r["rows"][0]["action"] == "update"


async def test_filters_bulk_edit_and_conflicts(make_app):
    a = await make_app()
    ids = []
    for i in range(5):
        r = await a.admin.post("/devices", json={"name": f"sw{i}", "host": f"10.0.0.{i + 1}", "platform": "cisco_ios", "site": "A" if i < 2 else "B"})
        ids.append(r.json()["id"])
    r = await a.admin.post("/devices", json={"name": "other", "host": "10.0.0.1", "platform": "cisco_ios"})
    assert r.status_code == 409 and "address" in r.json()["detail"]
    assert (await a.admin.post("/devices", json={"name": "SW1", "host": "10.0.0.99", "platform": "cisco_ios"})).status_code == 409
    assert (await a.admin.get("/devices?site=A")).json()["total"] == 2
    assert (await a.admin.get("/devices?q=10.0.0.3")).json()["items"][0]["name"] == "sw2"
    assert (await a.admin.get("/devices?q=%25")).json()["total"] == 0
    bulk = lambda **b: a.admin.post("/devices/bulk", json={"ids": ids[:3], **b})  # noqa: E731
    assert (await bulk(action="add_tag", value="edge")).json()["changed"] == 3
    assert (await a.admin.get("/devices?tag=edge")).json()["total"] == 3
    assert (await bulk(action="disable")).json()["changed"] == 3
    assert (await a.admin.post("/target/count", json={"all": True})).json()["count"] == 2
    for bad in ("abc", 999):
        assert (await bulk(action="group", value=bad)).status_code == 422
    assert (await bulk(action="delete")).json()["changed"] == 3
    assert (await a.admin.get("/devices")).json()["total"] == 2


async def test_discovery_only_finds_what_is_in_the_range(make_app):
    a = await make_app("ios", "junos", "nxos")
    devs = list(a.lab.fleet.devices.values())
    await a.admin.post("/devices/bulk", json={"ids": [a.ids[devs[1].name], a.ids[devs[2].name]], "action": "delete"})
    base = devs[0].host.rsplit(".", 1)[0]
    r = await a.admin.post("/discovery", json={"ranges": f"{base}.1-2", "ports": [2222], "credential_id": 1})
    sid = r.json()["id"]
    await a.app.state.discovery.scans[sid]["task"]
    s = (await a.admin.get(f"/discovery/{sid}")).json()
    found = {f["host"]: f for f in s["found"]}
    assert set(found) == {devs[0].host, devs[1].host}
    assert found[devs[0].host]["known"] == devs[0].name and found[devs[1].host]["platform"] == "juniper_junos"
    assert (await a.admin.post("/discovery", json={"ranges": "10.0.0.0/8"})).status_code == 422
    assert (await a.admin.post("/discovery", json={"ranges": "not-an-ip"})).status_code == 422


# -- compliance ----------------------------------------------------------------------------------------


async def test_compliance_rules_scope_and_recheck(make_app):
    a = await make_app("ios", "nxos")
    n = list(a.ids)
    await a.backup()
    rule = {"name": "NTP 9", "kind": "must", "pattern": "ntp server 10.9.9.9", "is_regex": False, "platforms": ["cisco_ios"], "fix": "ntp server 10.9.9.9"}
    rid = (await a.admin.post("/rules", json=rule)).json()["id"]
    f = (await a.admin.get(f"/findings?rule_id={rid}")).json()
    assert [x["device"] for x in f] == [n[0]]
    await a.push([n[0]], "ntp server 10.9.9.9")
    assert (await a.admin.get(f"/findings?rule_id={rid}")).json() == []
    await a.admin.put(f"/rules/{rid}", json={**rule, "kind": "must_not"})
    assert len((await a.admin.get(f"/findings?rule_id={rid}")).json()) == 1
    assert "NTP 9" in (await a.admin.get("/export/compliance.csv")).text
    assert (await a.admin.post("/rules/test", json={**rule, "pattern": "(", "is_regex": True})).status_code == 422


# -- terminal --------------------------------------------------------------------------------------------


class Term:
    def __init__(self, ws):
        self.ws, self.text = ws, ""

    async def until(self, want: str, timeout: float = 8):
        async def go():
            while want not in self.text:
                m = json.loads(await self.ws.recv())
                self.text += m.get("d", "") or f"[{m['t']}:{m.get('message', '')}]"

        await asyncio.wait_for(go(), timeout)

    async def type(self, s: str):
        await self.ws.send(json.dumps({"t": "in", "d": s}))


def ws_connect(a, client, did, origin=None):
    import websockets

    cookie = "; ".join(f"{k}={v}" for k, v in client.cookies.items())
    return websockets.connect(a.base.replace("http", "ws") + f"/api/terminal/{did}", origin=origin or a.base, additional_headers={"Cookie": cookie})


@pytest.mark.parametrize("kind", ["ios", "os9"])
async def test_terminal_session_audit_and_log(make_app, kind):
    a = await make_app(kind, **({"telnet": True} if kind == "os9" else {}))
    (n,) = a.ids
    await a.admin.put("/settings", json={"log_terminals": True})
    async with ws_connect(a, a.admin, a.ids[n]) as ws:
        t = Term(ws)
        await t.until(n + ">")
        await t.type("enable\r")
        await t.until("assword:")
        await ws.send(json.dumps({"t": "enable"}))
        await t.until(n + "#")
        t.text = ""
        await t.type("show ver")
        await t.type("sion\r")
        await t.until(n + "#")
        for ch in "show ip interface brief\r":  # Faster than any echo.
            await t.type(ch)
        await t.until("GigabitEthernet") if kind == "ios" else await asyncio.sleep(0.5)
        await t.type("terminal length 0\nshow clock\n")
        await asyncio.sleep(0.5)
    await asyncio.sleep(0.5)
    rows = (await a.admin.get("/audit?action=terminal")).json()["items"]
    cmds = [json.loads(r["detail"]) if r["detail"].startswith('"') else r["detail"] for r in rows if r["action"] == "terminal.command"]
    assert cmds[::-1][:2] == ["enable", "show version"] and {"terminal length 0", "show clock", "show ip interface brief"} <= set(cmds), cmds
    log = (await a.admin.get(f"/terminals/{(await a.admin.get('/terminals')).json()[0]['id']}/log")).json()["text"]
    assert "show version" in log
    assert not any(s in log + json.dumps(rows) for s in SIM_SECRETS)


async def test_a_terminal_that_cannot_connect_says_why(make_app, caplog):
    a = await make_app("ios", "junos", "nxos", legacy=True)
    ios, junos, nxos = a.ids
    a.core.db.update("devices", a.ids[ios], allow_legacy=0)
    a.lab[junos].fault = "auth_fail"
    await a.lab.fleet.set_fault(nxos, "refuse")
    want = {ios: ("algorithm", "Allow legacy SSH"), junos: ("auth", "password rejected"), nxos: ("connect", "refused")}
    for n, (kind, text) in want.items():
        async with ws_connect(a, a.admin, a.ids[n]) as ws:
            m = json.loads(await asyncio.wait_for(ws.recv(), 20))
        assert m["t"] == "error" and text in m["message"], m
        assert m["kind"] == kind, m
    assert "Exception in ASGI" not in caplog.text
    # With legacy allowed, the same device opens.
    a.core.db.update("devices", a.ids[ios], allow_legacy=1)
    async with ws_connect(a, a.admin, a.ids[ios]) as ws:
        await Term(ws).until(ios + ">")


async def test_a_password_the_device_never_asked_for_was_not_rejected():
    import asyncssh

    from patina.errors import AuthError
    from patina.secret import Secret
    from patina.transport import SSHTransport, Target

    class KeysOnly(asyncssh.SSHServer):
        def begin_auth(self, username):
            return True

        def public_key_auth_supported(self):
            return True

        def password_auth_supported(self):
            return False

        def kbdint_auth_supported(self):
            return False

    srv = await asyncssh.create_server(KeysOnly, "127.0.0.1", 0, server_host_keys=[asyncssh.generate_private_key("ssh-ed25519")], gss_host=None)
    try:
        t = Target("127.0.0.1", srv.sockets[0].getsockname()[1], "ssh", "me", Secret(b"unused-password"))
        with pytest.raises(AuthError, match="did not accept a key or a password"):
            await SSHTransport.open(t, lambda *_: None)
    finally:
        srv.close()


async def test_terminal_is_closed_to_others(make_app):
    import websockets

    a = await make_app("ios")
    viewer = await a.user("viewer")
    async with ws_connect(a, viewer, 1) as ws:
        assert "operator role" in json.loads(await ws.recv())["message"]
    with pytest.raises((websockets.InvalidStatus, websockets.ConnectionClosed)):
        async with ws_connect(a, a.admin, 1, origin="http://evil.example") as ws:
            await ws.recv()


# -- access and secrets ------------------------------------------------------------------------------------


async def test_first_admin_setup_code_and_no_default_password(make_app):
    a = await make_app(setup=False, setup_code="abcd1234")
    c = a.client()
    s = (await c.get("/state")).json()
    assert s["setup"] and s["needs_code"] and s["user"] is None
    assert (await c.post("/login", json={"username": "admin", "password": "admin"})).status_code == 401
    body = {"username": "admin", "password": ADMIN[1]}
    assert (await c.post("/setup", json=body)).status_code == 403
    assert (await c.post("/setup", json={**body, "password": "short", "setup_code": "abcd1234"})).status_code == 422
    assert (await c.post("/setup", json={**body, "setup_code": "abcd1234"})).status_code == 200
    assert (await c.post("/setup", json={**body, "setup_code": "abcd1234"})).status_code == 409


async def test_every_route_needs_a_login_and_viewers_cannot_write(make_app):
    a = await make_app("ios")
    await a.backup()
    viewer, op, nobody = await a.user("viewer"), await a.user("operator"), a.client()
    open_routes = {"/state", "/setup", "/login", "/logout"}
    viewer_writes = {"/password", "/search", "/target/count"}
    admin_paths = ("/users", "/devices", "/credentials", "/groups", "/channels", "/settings", "/hostkeys", "/discovery", "/drivers/reload")
    from patina.api import router

    n = 0
    for r in router.routes:
        if not hasattr(r, "methods"):
            continue
        path = r.path.removeprefix("/api")
        url = re.sub(r"\{\w+\}", "999999", path)
        for m in r.methods - {"HEAD"}:
            if path in open_routes or (m, path) == ("GET", "/brand/logo"):
                continue
            n += 1
            assert (await nobody.request(m, url, json={})).status_code == 401, (m, path)
            if m != "GET" and path not in viewer_writes:
                assert (await viewer.request(m, url, json={})).status_code == 403, (m, path)
            if m != "GET" and path.startswith(admin_paths):
                assert (await op.request(m, url, json={})).status_code == 403, (m, path)
    assert n > 70
    for path in ("/credentials", "/users", "/channels", "/settings", "/export/audit.csv"):
        assert (await op.get(path)).status_code == 403, path
    for path in ("/audit", "/hostkeys", "/groups", "/export/devices.csv", "/terminals"):
        assert (await viewer.get(path)).status_code == 403, path
    cid = a.core.device(1)["running_id"]
    for path in (f"/configs/{cid}?reveal=true", f"/configs/{cid}/download?reveal=1", f"/diff?left={cid}&right={cid}&reveal=true"):
        assert (await viewer.get(path)).status_code == 403
        assert (await op.get(path)).status_code == 200
    assert len((await op.get("/audit?action=secrets")).json()["items"]) == 3


async def test_other_sites_and_other_host_names_are_refused(make_app):
    import httpx

    a = await make_app()
    cookies = dict(a.admin.cookies)
    async with httpx.AsyncClient(base_url=a.base, cookies=cookies) as c:
        assert (await c.post("/api/backup", json={"all": True})).status_code == 403
        h = {"X-Patina": "1", "Origin": "http://evil.example"}
        assert (await c.post("/api/backup", json={"all": True}, headers=h)).status_code == 403
        assert (await c.get("/api/state", headers={"Host": "evil.example"})).status_code == 403
        r = await c.get("/")
        assert r.status_code == 200 and "script-src 'self'" in r.headers["content-security-policy"]
        assert (await c.get("/../patina/vault.py")).status_code == 404
        assert (await c.get("/%2e%2e/vault.py")).status_code == 404


async def test_password_guessing_is_slowed_and_roles_end_sessions(make_app):
    a = await make_app()
    op = await a.user("operator")
    uid = next(u["id"] for u in (await a.admin.get("/users")).json() if u["username"] == "operator")
    await a.admin.put(f"/users/{uid}", json={"username": "operator", "role": "viewer"})
    assert (await op.get("/overview")).status_code == 401
    assert (await a.admin.put("/users/1", json={"username": "admin", "role": "viewer"})).status_code == 409
    c = a.client()
    codes = [(await c.post("/login", json={"username": "admin", "password": "wrong"})).status_code for _ in range(12)]
    assert codes[:10] == [401] * 10 and codes[10:] == [429] * 2


async def test_no_secret_leaves_the_vault(make_app, tmp_path, caplog):
    """Exercise everything, then look for every secret in all API output, the logs and the files on disk."""
    a = await make_app("ios", "junos", "aoss", "comware", "asa")
    seen = []

    async def keep(r):
        await r.aread()
        seen.append((str(r.request.url), r.text))

    a.admin.event_hooks["response"].append(keep)
    await a.backup()
    names = list(a.ids)
    planted = "Pl4ntedS3cret"
    await a.push([names[0]], f"username bob privilege 1 secret {planted}\nsnmp-server community {planted}Snmp RO\nbogus")
    await a.push([names[0]], f"tacacs server T1\n address ipv4 10.1.1.1\n key {planted}Key")
    a.lab[names[1]].fault = "auth_fail"
    a.lab[names[0]].outside_change("x")
    await a.backup()
    r = await a.admin.post("/plans/restore", json={"config_id": 1})
    assert r.status_code in (200, 409)
    for path in ("/overview", "/devices", "/devices/1", "/jobs", "/jobs/2", "/audit?limit=500", "/export/audit.csv", "/findings?status=pass", "/findings",
                 "/credentials", "/settings", "/groups", "/channels", "/hostkeys", "/templates"):  # fmt: skip
        await a.admin.get(path)
    for j in a.core.db.all("SELECT job_id, id FROM job_devices"):
        await a.admin.get(f"/jobs/{j['job_id']}/devices/{j['id']}")
    raw = ""
    for c in a.core.db.all("SELECT id FROM configs"):
        raw += a.core.raw(c["id"])
        await a.admin.get(f"/configs/{c['id']}")
        await a.admin.get(f"/configs/{c['id']}/download")
    in_configs = set(re.findall(r"(?:secret 9|password 7|snmp-server community|pre-shared-key|encrypted-password) \"?([^\s\";]{6,})", raw))
    assert len(in_configs) >= 3
    secrets = {*SIM_SECRETS, planted, *in_configs, ADMIN[1]}
    for url, text in seen:
        for s in secrets:
            assert s not in text, f"{s!r} leaked in {url}"
    assert not any(s in caplog.text for s in secrets)
    disk = b"".join(p.read_bytes() for p in (tmp_path / "home").rglob("*") if p.is_file())
    for s in secrets:
        assert s.encode() not in disk, f"{s!r} is readable on disk"
    assert b"GigabitEthernet" not in disk, "configs are stored encrypted"


async def test_host_key_change_blocks_logins_until_accepted(make_app):
    a = await make_app("ios")
    (n,) = a.ids
    await a.backup()
    await a.lab.fleet.set_fault(n, "hostkey")
    d = (await a.backup())["devices"][0]
    assert d["status"] == "failed" and d["error_kind"] == "host_key"
    assert (await a.push([n], "ntp server 10.9.9.9"))["devices"][0]["status"] == "skipped"
    assert (await a.admin.get("/overview")).json()["host_key_alerts"] == 1
    k = (await a.admin.get("/hostkeys")).json()[0]
    assert (await a.admin.post(f"/hostkeys/{k['id']}/accept", json={"fingerprint": "SHA256:other"})).status_code == 409
    assert (await a.admin.post(f"/hostkeys/{k['id']}/accept", json={"fingerprint": k["new_fingerprint"]})).status_code == 200
    assert (await a.backup())["status"] == "ok"


async def test_wrong_or_missing_key_file(tmp_path):
    from patina.core import Core

    c = Core(tmp_path / "home")
    c.db.close()
    (key,) = (tmp_path / "keys").glob("*.key")
    good = key.read_bytes()
    key.unlink()
    with pytest.raises(vault.VaultError):
        Core(tmp_path / "home")
    assert not key.exists(), "a new key must not silently replace a lost one"
    key.write_bytes(good)
    Core(tmp_path / "home").db.close()


async def test_noise_filters_can_be_switched(make_app):
    a = await make_app("ios")
    await a.backup()
    f = (await a.admin.get("/filters")).json()
    pat = next(x["pattern"] for x in f["builtin"] if x["platform"] == "cisco_ios" and "ntp clock" in x["pattern"])
    assert (await a.admin.post("/filters", json={"platform": "cisco_ios", "pattern": pat, "enabled": False})).status_code == 200
    f = (await a.admin.get("/filters")).json()
    assert not next(x["enabled"] for x in f["builtin"] if x["pattern"] == pat and x["platform"] == "cisco_ios")
    r = await a.admin.post("/filters", json={"pattern": ".*"})
    assert r.status_code == 422 and "ordinary config" in r.json()["detail"]


@pytest.mark.parametrize("save", [False, True])
@pytest.mark.parametrize("kind", ALL_KINDS)
async def test_the_preview_shows_every_command_that_is_sent(make_app, kind, save):
    """Not only the user's lines: also the safety timer, the commit, the confirmation and the save."""
    from test_devices import GOOD

    a = await make_app(kind)
    (n,) = a.ids
    await a.backup()
    plan = await a.plan([n], GOOD[kind][0], options={"save": save})
    d = plan["devices"][0]
    f = d["frame"]
    r = await a.run(plan)
    jd = r["devices"][0]
    assert jd["status"] == "ok", jd
    detail = (await a.admin.get(f"/jobs/{r['id']}/devices/{jd['id']}")).json()
    sent = [s[0] for s in detail["result"]["steps"]]
    assert sent == [*f["before"], *d["units"], *f["after"], *f["confirm"], *(f["save"] if save else [])]


async def test_a_push_is_skipped_when_the_safety_net_changed_after_the_preview(make_app):
    a = await make_app("iosxe")
    (n,) = a.ids
    await a.backup()
    plan = await a.plan([n], "ntp server 10.9.9.9")
    assert any("revert timer" in c for c in plan["devices"][0]["frame"]["before"])
    before = await a.push([n], "no archive")
    assert before["devices"][0]["status"] == "ok", before
    r = await a.run(plan)
    assert r["devices"][0]["status"] == "skipped" and "safety net" in r["devices"][0]["message"]


async def test_a_push_needs_a_backup_to_show_what_would_be_sent(make_app):
    a = await make_app("ios")
    plan = await a.plan(list(a.ids), "ntp server 10.9.9.9")
    assert plan["device_count"] == 0 and "Back it up first" in plan["devices"][0]["error"]


async def test_a_rejected_line_does_not_leak_its_secret(make_app):
    a = await make_app("ios", "junos")
    await a.backup()
    ios, junos = a.ids
    secret = "Sup3rSecretValue"
    for n, body in ((ios, f"snmp-server community {secret} RO bogus-word extra"), (ios, f"username bob password 0 {secret} bogus bogus"),
                    (junos, f'set system root-authentication encrypted-password "{secret}" nonsense')):  # fmt: skip
        r = await a.push([n], body)
        jd = r["devices"][0]
        assert n == junos or "rejected" in jd["message"] and "<secret:" in jd["message"], jd
        everything = json.dumps([r, (await a.admin.get(f"/jobs/{r['id']}/devices/{jd['id']}")).json(), (await a.admin.get("/audit")).json(),
                                 (await a.admin.get("/overview")).json()])  # fmt: skip
        assert secret not in everything and secret[:8] not in everything, everything[max(0, everything.find(secret[:8]) - 200):][:400]


async def test_an_internal_error_during_a_push_is_never_called_harmless(make_app, monkeypatch):
    from patina import ops

    a = await make_app("ios")
    await a.backup()

    async def boom(open_session, spec, drv, running, progress):
        progress(1, "x")
        raise RuntimeError("bug")

    monkeypatch.setattr(ops, "apply_change", boom)
    jd = (await a.push(list(a.ids), "ntp server 10.9.9.9"))["devices"][0]
    assert jd["status"] == "unknown" and "Check this device" in jd["message"]


async def test_every_config_can_be_taken_out_at_once(make_app):
    import io
    import zipfile

    a = await make_app("ios", "junos")
    await a.backup()
    viewer = await a.user("viewer")
    assert (await viewer.get("/export/configs.zip?reveal=true")).status_code == 403
    masked = zipfile.ZipFile(io.BytesIO((await viewer.get("/export/configs.zip")).content))
    full = zipfile.ZipFile(io.BytesIO((await a.admin.get("/export/configs.zip?reveal=true")).content))
    assert len(masked.namelist()) == len(full.namelist()) == 2
    for f in full.namelist():
        assert "<secret:" in masked.read(f).decode() and "<secret:" not in full.read(f).decode()
    log = (await a.admin.get("/audit?action=secrets")).json()["items"]
    assert "all 2 current configs" in log[0]["target"]


async def test_scripts_work_when_windows_calls_them_plain_text(make_app, monkeypatch):
    import mimetypes

    import httpx

    for ext in (".js", ".mjs", ".css"):
        monkeypatch.setitem(mimetypes.types_map, ext, "text/plain")
        mimetypes.add_type("text/plain", ext)
    try:
        a = await make_app()
        base = str(a.admin.base_url).split("/api")[0]
        async with httpx.AsyncClient() as c:
            for path, kind in {"/js/app.js": "text/javascript", "/vendor/htm.mjs": "text/javascript", "/style.css": "text/css"}.items():
                assert (await c.get(base + path)).headers["content-type"].startswith(kind), path
    finally:
        mimetypes.init()
