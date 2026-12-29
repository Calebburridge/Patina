"""Every platform, end to end against the simulator: log in, back up, change, reject, roll back, restore."""

import asyncio

import pytest
from conftest import ALL_KINDS

from patina import ops, restore, textproc
from patina.errors import (
    AlgorithmError,
    AuthError,
    CaptureError,
    ConnectError,
    DeviceTimeout,
    HostKeyError,
    SessionLost,
)
from patina.ops import ChangeSpec

# A good change, a line that must appear afterwards, and a change with a bad line in the middle.
GOOD = {
    "ios": ("interface GigabitEthernet0/2\n description Changed by test\nntp server 10.9.9.9", "ntp server 10.9.9.9"),
    "iosxe": ("interface GigabitEthernet1/0/2\n description Changed by test\nntp server 10.9.9.9", "ntp server 10.9.9.9"),
    "wlc": ("wlan CORP 1 CORP\n session-timeout 1800\nntp server 10.9.9.9", "ntp server 10.9.9.9"),
    "nxos": ("interface Ethernet1/2\n  description Changed by test\nvlan 130\n  name NEW", "vlan 130"),
    "asa": ("object network NEWHOST\n host 10.9.9.9\nlogging trap warnings", "object network NEWHOST"),
    "junos": ('set interfaces ge-0/0/2 description "Changed by test"\nset system ntp server 10.9.9.9', "server 10.9.9.9;"),
    "aoscx": ("interface 1/1/2\n    description Changed by test\nvlan 130\n    name NEW", "vlan 130"),
    "aoss": ('interface 2\n   name "Changed by test"\nvlan 130\n   name "NEW"', "vlan 130"),
    "comware": ("interface GigabitEthernet1/0/2\n description Changed by test\nvlan 130\n name NEW", "vlan 130"),
    "os10": ("interface ethernet1/1/2\n description Changed by test\nntp server 10.9.9.9", "ntp server 10.9.9.9"),
    "os9": ("interface TenGigabitEthernet 0/2\n description Changed by test\nntp server 10.9.9.9", "ntp server 10.9.9.9"),
}
BAD_LINE = {"junos": "set system bogus-statement 1"}
TIMED = {"iosxe", "wlc", "junos", "aoscx", "comware"}
UNDOES_AT_ONCE = {"iosxe", "wlc", "junos", "nxos", "os10"}


async def backup(lab, d, **kw):
    async with lab.session(d, **kw) as s:
        return await ops.capture(s)


async def change(lab, d, text, **kw):
    drv = lab.driver(d)
    before = await backup(lab, d)
    spec = ChangeSpec(textproc.split_units(drv, text), **kw)
    res = await ops.apply_change(lab.opener(d), spec, drv, before.running)
    return before, res


@pytest.mark.parametrize("kind", ALL_KINDS)
async def test_backup_is_complete_and_matches_device(lab_factory, kind):
    lab = await lab_factory(kind)
    d = lab.one
    cap = await backup(lab, d)
    assert cap.facts["hostname"] == d.name
    assert cap.facts["version"]
    drv = lab.driver(d)
    assert "--More--" not in cap.running
    again = await backup(lab, d)
    assert textproc.normalize(drv, cap.running) == textproc.normalize(drv, again.running), "noise must be filtered"
    if cap.startup is not None:
        assert not ops.startup_differs(drv, cap.running, cap.startup)
    masked = textproc.Masker(b"k").mask(drv, cap.running)
    assert "Sim" not in "".join(ln for ln in masked.split("\n") if "Simulat" not in ln), "a secret survived masking"


@pytest.mark.parametrize("kind", ALL_KINDS)
async def test_push_is_applied_confirmed_and_saved(lab_factory, kind):
    lab = await lab_factory(kind)
    d = lab.one
    text, expect = GOOD[kind]
    before, res = await change(lab, d, text, save=True)
    assert res.status == "ok", res.message
    after = await backup(lab, d)
    assert expect in after.running and expect not in before.running
    assert "Changed by test" in after.running or kind in ("wlc", "asa")
    if after.startup is not None:
        assert res.saved
        assert not ops.startup_differs(lab.driver(d), after.running, after.startup)
    if kind in TIMED:
        assert d.pending is None, "the timed revert must have been cancelled"
        await asyncio.sleep(5 * 60 * 0.01 + 0.3)
        assert expect in (await backup(lab, d)).running, "the change must survive the revert timer"


@pytest.mark.parametrize("kind", [k for k in ALL_KINDS if k != "junos"])
async def test_unsaved_change_is_flagged(lab_factory, kind):
    lab = await lab_factory(kind)
    d = lab.one
    _, res = await change(lab, d, GOOD[kind][0], save=False)
    assert res.status == "ok" and res.saved is None
    cap = await backup(lab, d)
    assert ops.startup_differs(lab.driver(d), cap.running, cap.startup)


@pytest.mark.parametrize("kind", ALL_KINDS)
async def test_cli_error_is_never_success(lab_factory, kind):
    lab = await lab_factory(kind)
    d = lab.one
    lines = GOOD[kind][0].split("\n")
    bad = BAD_LINE.get(kind, "bogus-command 1")
    drv = lab.driver(d)
    before, res = await change(lab, d, "\n".join([*lines, bad, *lines]))
    assert res.status in ("failed", "reverted")
    assert "bogus" in res.message
    assert res.sent == len(lines) + 1, "must stop at the bad line"
    if kind in UNDOES_AT_ONCE:
        assert res.status == "reverted"
        after = await backup(lab, d)
        assert textproc.normalize(drv, after.running) == textproc.normalize(drv, before.running)
    elif kind in TIMED:
        assert res.pending_revert
        await asyncio.sleep(5 * 60 * 0.01 + 0.3)
        after = await backup(lab, d)
        assert textproc.normalize(drv, after.running) == textproc.normalize(drv, before.running)
    else:
        assert "still active" in res.message and "no rollback" in res.message


@pytest.mark.parametrize("kind", ALL_KINDS)
async def test_restore_returns_to_earlier_config(lab_factory, kind):
    lab = await lab_factory(kind)
    d, drv = lab.one, lab.driver(lab.one)
    original, res = await change(lab, d, GOOD[kind][0])
    assert res.status == "ok", res.message
    now = await backup(lab, d)
    if drv.restore["method"] == "load_override":
        spec = ChangeSpec(original.running.rstrip("\n").split("\n"), mode="load")
    else:
        plan = restore.delta(drv, now.running, original.running)
        assert plan.lines
        spec = ChangeSpec(plan.lines)
    res = await ops.apply_change(lab.opener(d), spec, drv, now.running)
    assert res.status == "ok", (res.message, spec.units)
    after = await backup(lab, d)
    assert textproc.normalize(drv, after.running) == textproc.normalize(drv, original.running)


@pytest.mark.parametrize("kind", ALL_KINDS)
async def test_hostname_change_mid_session(lab_factory, kind):
    lab = await lab_factory(kind)
    d = lab.one
    cmd = {"junos": "set system host-name NEW-NAME-1", "comware": "sysname NEW-NAME-1"}.get(kind, "hostname NEW-NAME-1")
    _, res = await change(lab, d, cmd + "\n" + GOOD[kind][0])
    assert res.status == "ok", res.message
    assert (await backup(lab, d)).facts["hostname"] == "NEW-NAME-1"


@pytest.mark.parametrize("kind", ALL_KINDS)
async def test_pager_that_stays_on_is_handled(lab_factory, kind):
    lab = await lab_factory(kind)
    d, drv = lab.one, lab.driver(lab.one)
    clean = await backup(lab, d)
    d.fault = "pager_stuck"
    paged = await backup(lab, d)
    assert textproc.normalize(drv, paged.running) == textproc.normalize(drv, clean.running)


@pytest.mark.parametrize("kind", ALL_KINDS)
@pytest.mark.parametrize("fault,error", [
    ("truncate", CaptureError), ("disconnect", SessionLost), ("stall", DeviceTimeout), ("denied", CaptureError),
    ("empty", CaptureError),
])  # fmt: skip
async def test_bad_capture_is_always_an_error(lab_factory, kind, fault, error):
    lab = await lab_factory(kind)
    lab.one.fault = fault
    with pytest.raises(error) as exc:
        await backup(lab, lab.one, silence=1.0)
    assert exc.value.hint


@pytest.mark.parametrize("kind", ALL_KINDS)
async def test_lost_management_access_is_undone_by_timer(lab_factory, kind):
    lab = await lab_factory(kind)
    d, drv = lab.one, lab.driver(lab.one)
    before = await backup(lab, d)
    d.fault = "cutoff"
    spec = ChangeSpec(textproc.split_units(drv, GOOD[kind][0]))
    res = await ops.apply_change(lab.opener(d), spec, drv, before.running)
    assert res.status == "unknown" and "can no longer log in" in res.message
    if kind in TIMED:
        assert res.pending_revert
        await asyncio.sleep(3.2)
        d.fault = ""
        after = await backup(lab, d)
        assert textproc.normalize(drv, after.running) == textproc.normalize(drv, before.running)
    else:
        assert "does not undo changes by itself" in res.message


async def test_login_failures_name_user_and_address(lab_factory):
    lab = await lab_factory("ios", "os9", "nxos")
    for d in lab.fleet.devices.values():
        with pytest.raises(AuthError, match=f"Authentication failed for user netops on {d.host}:2222"):
            await backup(lab, d, password="wrong")
    os9 = lab["T-os9-2"]
    with pytest.raises(AuthError, match=f"user netops on {os9.host}:2323"):
        await backup(lab, os9, password="wrong", protocol="telnet", port=2323)
    with pytest.raises(AuthError, match="enable password was rejected"):
        await backup(lab, lab["T-ios-1"], enable_password="wrong")


async def test_connection_failures(lab_factory):
    lab = await lab_factory("ios")
    d = lab.one
    await lab.fleet.set_fault(d.name, "refuse")
    with pytest.raises(ConnectError, match="refused the connection"):
        await backup(lab, d)
    await lab.fleet.set_fault(d.name, "hang_connect")
    with pytest.raises(DeviceTimeout, match="SSH handshake"):
        await backup(lab, d, connect_timeout=1)
    await lab.fleet.set_fault(d.name, "hang")
    with pytest.raises(DeviceTimeout):
        await backup(lab, d, login=2)


async def test_legacy_ssh_needs_opt_in(lab_factory):
    lab = await lab_factory("ios", legacy=True)
    with pytest.raises(AlgorithmError, match="Allow legacy SSH"):
        await backup(lab, lab.one)
    async with lab.session(lab.one, allow_legacy=True) as s:
        assert s.io.used_legacy
        await ops.capture(s)


async def test_changed_host_key_is_refused(lab_factory):
    lab = await lab_factory("ios")
    seen = {}

    def check(host, port, alg, fp, text):
        old = seen.setdefault((host, port), fp)
        return None if old == fp else old

    await backup(lab, lab.one, check=check)
    logins = lab.one.logins
    await lab.fleet.set_fault(lab.one.name, "hostkey")
    with pytest.raises(HostKeyError, match="HOST KEY CHANGED"):
        await backup(lab, lab.one, check=check)
    assert lab.one.logins == logins, "must not log in, so the password is never sent"


async def test_slow_device_still_completes(lab_factory):
    lab = await lab_factory("ios")
    lab.one.fault = "slow"
    assert "end" in (await backup(lab, lab.one, silence=1.0)).running


async def test_session_dropped_mid_push_is_unknown(lab_factory):
    lab = await lab_factory("ios", "iosxe", "junos")
    for d, note in zip(lab.fleet.devices.values(), ("may be active", "undo the change by itself", "Nothing had been committed")):
        text = GOOD[d.kind][0]
        text += "\n" + text.replace("10.9.9.9", "10.9.9.8")
        before = await backup(lab, d)
        d.fault = "drop_on_config"
        spec = ChangeSpec(textproc.split_units(lab.driver(d), text))
        res = await ops.apply_change(lab.opener(d), spec, lab.driver(d), before.running)
        assert res.status == "unknown" and note in res.message, res.message


async def test_junos_commit_check_catches_semantic_error(lab_factory):
    lab = await lab_factory("junos")
    before, res = await change(lab, lab.one, "set interfaces ge-0/0/1 unit 0 family inet filter input MISSING")
    assert res.status == "reverted" and "commit check" in res.message and "MISSING" in res.message
    drv = lab.driver(lab.one)
    assert textproc.normalize(drv, (await backup(lab, lab.one)).running) == textproc.normalize(drv, before.running)


async def test_confirmation_prompt_is_not_answered_unless_allowed(lab_factory):
    lab = await lab_factory("ios")
    res = await ops.apply_change(lab.opener(lab.one), ChangeSpec(["reload"], mode="exec"), lab.driver(lab.one), "")
    assert res.status == "unknown" and "asked for confirmation" in res.message


async def test_save_failure_is_reported(lab_factory):
    for kind in [k for k in ALL_KINDS if k != "junos"]:
        lab = await lab_factory(kind)
        lab.one.fault = "save_fail"
        _, res = await change(lab, lab.one, GOOD[kind][0], save=True)
        assert res.status == "failed" and "saving it to the startup config failed" in res.message, (kind, res)


async def test_multiline_banner_push(lab_factory):
    lab = await lab_factory("ios")
    text = "banner motd ^C\nNew banner with a # and a > in it\nhost#\n^C\nntp server 10.9.9.9"
    _, res = await change(lab, lab.one, text)
    assert res.status == "ok", res.message
    out = (await backup(lab, lab.one)).running
    assert "New banner with a # and a > in it\nhost#\n^C" in out and "ntp server 10.9.9.9" in out


async def test_keep_going_past_errors_is_still_a_failure(lab_factory):
    for kind in ("ios", "iosxe", "nxos", "aoscx"):
        lab = await lab_factory(kind)
        _, res = await change(lab, lab.one, "bogus-command 1\n" + GOOD[kind][0], stop_on_error=False)
        assert res.status == "failed" and "other lines were sent" in res.message
        assert GOOD[kind][1] in (await backup(lab, lab.one)).running
        assert lab.one.pending is None


async def test_expired_timer_is_not_reported_as_success(lab_factory, monkeypatch):
    """The device undid the change before Patina came back to confirm it."""
    for kind in ("iosxe", "aoscx", "comware"):  # Junos: covered by the timer check and the after-backup
        lab = await lab_factory(kind, time_scale=0.004)
        monkeypatch.setattr(ops, "RETRY_DELAYS", [1.6, 0.1])
        lab.one.fault = "cutoff"
        _, res = await change(lab, lab.one, GOOD[kind][0])
        assert res.status in ("unknown", "reverted"), (kind, res.status, res.message)


@pytest.mark.parametrize("kind", ["junos", "os10"])
async def test_a_failed_commit_leaves_the_device_as_it_was(lab_factory, kind):
    lab = await lab_factory(kind)
    lab.one.fault = "commit_fail"
    before, res = await change(lab, lab.one, GOOD[kind][0])
    assert res.status in ("failed", "reverted") and "ommit" in res.message, res
    lab.one.fault = None
    after = await backup(lab, lab.one)
    drv = lab.driver(lab.one)
    assert textproc.normalize(drv, after.running) == textproc.normalize(drv, before.running)


@pytest.mark.parametrize("kind", ["ios", "nxos", "asa", "aoscx", "aoss", "os9"])
async def test_a_rejected_enable_password_is_named(lab_factory, kind):
    lab = await lab_factory(kind, **({"priv15": False} if kind == "ios" else {}))
    lab.one.fault = "enable_fail"
    if kind in ("nxos", "aoscx"):  # These log straight in to privileged mode, so enable is never asked for.
        await backup(lab, lab.one)
        return
    with pytest.raises(AuthError, match="enable password was rejected"):
        await backup(lab, lab.one)


def test_every_simulated_fault_is_used_by_a_test():
    from pathlib import Path

    from patina_sim.device import FAULTS

    text = "".join(p.read_text(encoding="utf-8") for p in Path(__file__).parent.glob("test_*.py"))
    assert [f for f in FAULTS if f'"{f}"' not in text] == []
