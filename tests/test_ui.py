"""Uses the running application in a real browser. Set PATINA_BROWSER=msedge to use an installed Edge."""

import asyncio
import json
import os
import re
from pathlib import Path

import pytest
from conftest import ALL_KINDS

pytestmark = pytest.mark.ui
SHOTS = os.environ.get("PATINA_SHOTS")


@pytest.fixture
async def browser():
    pw = pytest.importorskip("playwright.async_api")
    async with pw.async_playwright() as p:
        b = await p.chromium.launch(channel=os.environ.get("PATINA_BROWSER") or None)
        yield b
        await b.close()


class Page:
    def __init__(self, page, base):
        self.p, self.base, self.problems = page, base, []
        page.on("console", lambda m: self.problems.append(m.text) if m.type in ("error", "warning") else None)
        page.on("pageerror", lambda e: self.problems.append(f"page error: {e}"))
        page.set_default_timeout(15000)

    async def go(self, path):
        await self.p.goto(f"{self.base}/#{path}")

    async def click(self, name, role="button", scope=None, exact=True):
        await (scope or self.p).get_by_role(role, name=name, exact=exact).first.click()

    async def fill(self, label, value, scope=None):
        await (scope or self.p).get_by_label(label, exact=False).first.fill(value)

    async def see(self, text, scope=None):
        from playwright.async_api import expect

        await expect((scope or self.p.locator("#app")).get_by_text(text).first).to_be_visible(timeout=20000)

    async def until(self, js, arg=None, timeout=60):
        """Poll from outside, because the page's content security policy rightly forbids eval inside it."""
        for _ in range(timeout * 10):
            if await self.p.evaluate(js, arg):
                return
            await asyncio.sleep(0.1)
        await self.shot("stuck")
        raise AssertionError(f"never became true: {js}")

    async def shot(self, name):
        if SHOTS:
            Path(SHOTS).mkdir(parents=True, exist_ok=True)
            await self.p.wait_for_timeout(250)
            await self.p.screenshot(path=f"{SHOTS}/{name}.png")

    @property
    def dialog(self):
        return self.p.get_by_role("dialog")


async def open_page(browser, a, theme="light", **kw):
    ctx = await browser.new_context(viewport={"width": 1440, "height": 900}, color_scheme=theme, **kw)
    return Page(await ctx.new_page(), a.base)


async def sign_in(p, name="admin", password="admin-password-1"):  # noqa: S107
    await p.go("/")
    await p.fill("Username", name)
    await p.p.locator("input[type=password]").first.fill(password)
    await p.click("Sign in")
    await p.p.locator(".rail").wait_for()


async def test_from_first_start_to_first_backup(make_app, browser):
    """What a new user does: create the admin, add a credential, add a device, back it up, read the config."""
    a = await make_app(setup=False)
    from conftest import Lab

    from patina_sim import fleet

    devs = fleet.build(1, base="127.77", time_scale=0.01, ssh_port=2222)
    f = fleet.Fleet(devs)
    await f.start()
    try:
        p = await open_page(browser, a)
        await p.go("/")
        await p.fill("Username", "alex")
        pw = p.p.locator("input[type=password]")
        await pw.nth(0).fill("a long password")
        await pw.nth(1).fill("different password")
        await p.click("Create account")
        await p.see("The two passwords differ")
        await pw.nth(1).fill("a long password")
        await p.click("Create account")
        await p.see("No devices yet")
        await p.click("Add a credential", role="link")
        await p.click("Add credential")
        await p.fill("Name", "Lab", p.dialog)
        await p.fill("Username", "netops", p.dialog)
        await p.click("Password", scope=p.dialog)
        await p.p.locator(".modal input[type=password]").nth(0).fill("sim-pass")
        await p.p.locator(".modal input[type=password]").nth(1).fill("sim-enable")
        await p.click("Save", scope=p.dialog)
        await p.see("default")
        await p.go("/devices")
        await p.click("Add device")
        await p.fill("Name", "core", p.dialog)
        await p.fill("Address", devs[0].host, p.dialog)
        await p.fill("Port", "2222", p.dialog)
        await p.click("Add device", scope=p.dialog)
        await p.see("No backup yet")
        await p.click("Back up now")
        await p.see("First backup")
        await p.click("core", role="link")
        await p.see("hostname " + devs[0].name)
        text = await p.p.locator(".code").inner_text()
        assert "<secret:" in text
        box = await p.p.locator(".code pre").nth(1).bounding_box()
        assert box["width"] > 500, "the config must be readable, not squeezed out of view"
        assert not p.problems, p.problems
        assert Lab
    finally:
        await f.stop()


async def test_every_feature_on_every_platform(make_app, browser):
    a = await make_app(*ALL_KINDS)
    names = list(a.ids)
    by_kind = dict(zip(ALL_KINDS, names, strict=True))
    ios, xe, junos = by_kind["ios"], by_kind["iosxe"], by_kind["junos"]
    p = await open_page(browser, a)
    await sign_in(p)

    # Back up everything from the overview.
    await p.click("Back up everything now")
    await p.see(re.compile(r"All 11"))
    await p.until("() => document.querySelector('.page-head .st')?.textContent === 'OK'")
    await p.shot("job")
    await p.go("/")
    await p.p.get_by_role("link", name="Current 11").wait_for()

    # A change made outside Patina shows up, and its diff can be read.
    for n in (ios, junos):
        a.lab[n].outside_change("Printer room")
    await p.click("Back up everything now")
    await p.until("() => document.querySelector('.page-head .st')?.textContent === 'OK'")
    await p.go("/")
    await p.see("2 changes")
    await p.see("2 devices changed outside Patina")
    await p.shot("overview")

    # The changes open in place.
    await p.click("See the changes")
    await p.click(re.compile(ios), scope=p.dialog)
    await p.dialog.locator(".diff").wait_for()
    await p.shot("changes")
    await p.click("Close", scope=p.dialog)
    await p.click(ios, role="link", scope=p.p.locator(".list"))
    await p.p.locator(".diff").wait_for()
    await p.see("Printer room")
    folds = await p.p.locator(".fold").count()
    assert folds >= 1
    await p.p.keyboard.press("n")
    await p.see("1 of 1")
    await p.p.locator(".fold").first.click()
    assert await p.p.locator(".fold").count() == folds - 1
    await p.click("Inline")
    await p.see("Printer room")
    await p.click("Side by side")
    await p.shot("diff")

    # Compare any two devices.
    await p.go("/compare")
    left, right = p.p.locator(".cols .panel").nth(0), p.p.locator(".cols .panel").nth(1)
    await p.fill("Left", ios)
    await p.click(ios, scope=left, exact=False)
    await p.fill("Right", xe)
    await p.click(xe, scope=right, exact=False)
    await p.see(re.compile(r"\d+ changes"))
    assert await p.p.locator(".diff mark").count() >= 5, "changed words are highlighted"
    await p.shot("compare")

    # Push one change to several platforms' worth of devices, with a variable and a canary.
    await p.go("/push")
    for n in (ios, xe, by_kind["wlc"]):
        await p.p.get_by_label(n, exact=True).check()
    await p.fill("Commands", "ntp server {{ ntp }}")
    await p.fill("ntp", "10.9.9.9", p.p.locator(".form").first)
    await p.p.get_by_label("Add a canary device").select_option(label=ios)
    await p.shot("push")
    await p.click(re.compile("Preview for 3 devices"))
    await p.see("Preview. Nothing has been sent.")
    assert "ntp server 10.9.9.9" in await p.p.locator("pre.send").inner_text()
    await p.shot("preview")
    send = p.p.get_by_role("button", name=re.compile("Send to 3"))
    assert await send.is_disabled()
    await p.p.locator("#cc").fill("2")
    assert await send.is_disabled()
    await p.p.locator("#cc").fill("3")
    await send.click()
    await p.see("Waiting for you")
    await p.shot("canary")
    await p.click(re.compile("Continue to the other 2"))
    await p.until("() => document.querySelector('.page-head .st')?.textContent === 'OK'")
    await p.p.get_by_role("button", name="Details").first.click()
    await p.see("What changed")
    await p.see("ntp server 10.9.9.9")
    await p.p.get_by_role("button", name="Session", exact=True).click()
    await p.p.locator(".step").first.wait_for()
    assert "10.9.9.9" in a.core.raw(a.core.device(a.ids[xe])["running_id"])

    # Restore the first version, on a delta platform and on Junos.
    for n in (ios, junos):
        await p.go(f"/devices/{a.ids[n]}/config")
        await p.p.locator(".pick").last.click()
        await p.click("Restore this version…")
        await p.see("Preview. Nothing has been sent.")
        if n == junos:
            await p.shot("restore")
        await p.p.locator("#cc").fill("1")
        await p.click("Restore to 1 device")
        await p.see("A new backup matches the chosen version")
    assert "Printer room" not in a.core.raw(a.core.device(a.ids[ios])["running_id"])

    # Search with a regular expression, then open the line it found.
    await p.go("/search")
    await p.fill("Search text", r"^ntp server 10\.")
    await p.p.get_by_label("Regular expression").check()
    await p.click("Search")
    await p.see(re.compile(r"lines on \d+ devices of 11"))
    await p.shot("search")
    await p.p.locator(".hits a").first.click()
    await p.p.locator(".code .mark").wait_for()
    await p.shot("config")

    # A rule that fails, fixed by a push.
    await p.go("/compliance")
    await p.see("No default SNMP communities")
    await p.click("New rule")
    await p.fill("Name", "Lab banner", p.dialog)
    await p.fill("Text or pattern", "snmp-server location Lab", p.dialog)
    await p.dialog.get_by_label("Cisco IOS", exact=True).check()
    await p.fill("Config that fixes it", "snmp-server location Lab", p.dialog)
    await p.click("Try it now", scope=p.dialog)
    await p.see("0 pass, 1 fail")
    await p.click("Save", scope=p.dialog)
    await p.click(re.compile("Lab banner"))
    await p.shot("compliance")
    await p.click("Push the fix…")
    await p.see("Push commands or config")
    await p.click(re.compile("Preview for 1 device"))
    await p.p.locator("#cc").fill("1")
    await p.click("Send to 1 device")
    await p.see("+1 -1 lines")
    assert not await p.p.get_by_role("cell", name="Canary", exact=True).count(), "nothing carries over from the last push"
    await p.go("/compliance")
    await p.click(re.compile("Lab banner"))
    await p.see("Nothing fails")

    # Schedules, settings and audit.
    await p.go("/schedules")
    await p.click("New schedule")
    await p.fill("Name", "Hourly core", p.dialog)
    await p.dialog.get_by_label("When").select_option(label="Every hour")
    await p.dialog.get_by_text("Next runs:").wait_for()
    await p.click("Save", scope=p.dialog)
    await p.see("Hourly core")
    await p.go("/audit")
    await p.see("restore.device")
    await p.p.get_by_text(re.compile("commands? sent")).first.click()
    await p.shot("audit")
    for tab in ("branding", "credentials", "groups", "users", "alerts", "general", "filters", "hostkeys", "platforms"):
        await p.go("/settings/" + tab)
        await p.p.locator(".tabs a.on").wait_for()
        await p.until("() => !document.querySelector('.loading')")
        assert not await p.p.locator(".note.bad").count(), tab

    assert not p.problems, p.problems


async def test_terminal_tabs(make_app, browser):
    a = await make_app("ios", "junos", "os9")
    ios, junos, os9 = a.ids
    p = await open_page(browser, a)
    await sign_in(p)

    async def wait(text):
        await p.until("t => [...document.querySelectorAll('.tbox')].some(b => b.offsetParent && b.querySelector('.xterm-rows')?.textContent.includes(t))", text, 15)

    await p.go(f"/terminal/{a.ids[ios]}")
    await wait(ios + ">")
    await p.p.keyboard.type("enable\n")
    await wait("assword")
    await p.click("Send enable password")
    await wait(ios + "#")
    await p.p.keyboard.type("show ip interface brief\n")
    await p.p.wait_for_timeout(500)
    await p.shot("terminal")
    for n, prompt in ((junos, junos + ">"), (os9, os9 + ">")):
        await p.click("New session")
        await p.fill("Find a device", n, p.dialog)
        await p.click(re.compile(n), scope=p.dialog)
        await wait(prompt)
    await p.see("Telnet: not encrypted")
    # Sessions survive a visit to another page.
    await p.go("/devices")
    await p.see("3 devices")
    await p.click("Terminal", role="link")
    await p.p.get_by_role("tab", name=ios).click()
    await p.p.keyboard.type("show clock\n")
    await wait("show clock")
    await p.p.get_by_role("button", name="Close " + ios).click()
    assert await p.p.get_by_role("tab").count() == 2
    await asyncio.sleep(0.5)
    rows = (await a.admin.get("/audit?action=terminal.command")).json()["items"]
    assert any("show ip interface brief" in r["detail"] for r in rows)
    assert "sim-enable" not in json.dumps(rows)
    assert not p.problems, p.problems


async def test_import_users_alerts_and_roles(make_app, browser):
    a = await make_app("ios")
    p = await open_page(browser, a, "dark")
    await sign_in(p)
    await p.go("/devices")
    await p.click("Import CSV")
    await p.fill("CSV text", "name,host,platform,site\nbr1,10.255.0.1,cisco_ios,West\nbr2,nope nope,cisco_ios,West")
    await p.click("Check the file")
    await p.see("1 row with errors")
    await p.fill("CSV text", "name,host,platform,site\nbr1,10.255.0.1,cisco_ios,West\nbr2,10.255.0.2,cisco_ios,West")
    await p.click("Check the file")
    await p.click("Import 2")
    await p.see("3 devices")
    await p.p.get_by_label("Select br1").check()
    await p.p.get_by_label("Select br2").check()
    await p.click("Edit")
    await p.dialog.get_by_label("What to change").select_option(label="Add a tag")
    await p.dialog.locator("input").fill("branch")
    await p.click("Apply")
    await p.p.locator("td .tag", has_text="branch").first.wait_for()
    await p.shot("devices")
    await p.click("Download configs")
    async with p.p.expect_download() as dl:
        await p.p.get_by_role("link", name="Download", exact=True).click()
    assert (await dl.value).suggested_filename.endswith("-masked.zip")
    await p.p.get_by_label("Select br1").check()
    await p.click("Delete")
    await p.click("Delete", scope=p.dialog)
    await p.see("1 device")

    await p.click("Discover")
    await p.fill("Addresses", a.lab.one.host)
    await p.fill("Ports", "2222")
    await p.click("Start scan")
    await p.see(re.compile("Already in Patina as"))
    await p.click("Close")

    await p.go("/settings/users")
    await p.click("Add user")
    await p.fill("Username", "reader", p.dialog)
    await p.dialog.get_by_label("Role").select_option(label="Read-only")
    await p.p.locator(".modal input[type=password]").fill("reader-password")
    await p.click("Save", scope=p.dialog)
    await p.see("read-only")

    async def hook(r, w):
        await r.readuntil(b"\r\n\r\n")
        w.write(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        w.close()

    async with await asyncio.start_server(hook, "127.0.0.1", 0) as s:
        await p.go("/settings/alerts")
        await p.click("Add channel")
        await p.fill("Name", "NOC", p.dialog)
        await p.dialog.get_by_label("Type").select_option(label="Webhook")
        await p.fill("URL", f"http://127.0.0.1:{s.sockets[0].getsockname()[1]}/", p.dialog)
        await p.click("Save", scope=p.dialog)
        await p.click("Send a test")
        await p.see("Test alert sent")
    await p.click("Light theme")
    assert await p.p.evaluate("document.documentElement.dataset.theme") == "light"
    await p.p.keyboard.press("?")
    await p.see("Keyboard shortcuts")
    await p.p.keyboard.press("Escape")
    await p.p.keyboard.press("/")
    await p.fill("Go to", a.lab.one.name, p.dialog)
    await p.see(re.compile(re.escape(a.lab.one.host)), p.dialog)
    await p.p.keyboard.press("Enter")
    await p.p.locator("h1", has_text=a.lab.one.name).wait_for()
    assert not p.problems, p.problems

    v = await open_page(browser, a)
    await sign_in(v, "reader", "reader-password")
    nav = await v.p.locator(".rail nav").inner_text()
    assert "Push" not in nav and "Terminal" not in nav and "Audit" not in nav
    await v.go("/push")
    await v.see("Your role does not allow this page")
    await v.go("/devices")
    assert not await v.p.get_by_role("button", name="Add device").count()
    assert not v.problems, v.problems


@pytest.mark.parametrize("theme", ["dark", "light"])
async def test_failures_are_explained_and_narrow_screens_work(make_app, browser, theme):
    a = await make_app("ios", "iosxe", "nxos")
    n = list(a.ids)
    await a.backup()
    await a.lab.fleet.set_fault(n[0], "auth_fail")
    await a.lab.fleet.set_fault(n[1], "hostkey")
    await a.backup()
    p = await open_page(browser, a, theme)
    await sign_in(p)
    await p.see("Authentication failed for user netops on")
    await p.see("SSH host key")
    await p.shot(f"failing-{theme}")
    await p.click("Review the keys", role="link")
    await p.click("Accept new key")
    await p.click("Accept new key", scope=p.dialog)
    await p.see("New key accepted")
    await p.p.set_viewport_size({"width": 400, "height": 800})
    for path in ("/", "/devices", f"/devices/{a.ids[n[2]]}", "/push", "/jobs/1", "/settings/general"):
        await p.go(path)
        await p.until("() => !document.querySelector('.loading')")
        assert await p.p.evaluate("document.documentElement.scrollWidth <= innerWidth"), path
    assert not p.problems, p.problems


@pytest.mark.parametrize("kind", ALL_KINDS)
async def test_whole_cycle_in_the_browser(make_app, browser, kind):
    """Back up, push, look at the change, restore, and open a terminal, on each platform."""
    from test_devices import GOOD

    a = await make_app(kind)
    (n,) = a.ids
    body, _ = GOOD[kind]
    p = await open_page(browser, a)
    await sign_in(p)
    await p.go(f"/devices/{a.ids[n]}")
    await p.click("Back up now")
    await p.see("First backup")
    await p.go(f"/push?ids={a.ids[n]}")
    await p.fill("Commands", body)
    await p.click(re.compile("Preview for 1 device"))
    await p.see("Preview. Nothing has been sent.")
    assert (await p.p.locator("pre.send div").all_inner_texts()) == body.split("\n")
    await p.shot(f"{kind}-1-preview")
    await p.p.locator("#cc").fill("1")
    await p.click("Send to 1 device")
    await p.until("() => document.querySelector('td .st')?.textContent === 'OK'")
    await p.p.locator(".diff .a").first.wait_for()
    await p.shot(f"{kind}-2-result")
    await p.go(f"/devices/{a.ids[n]}/config")
    await p.p.locator(".pick").last.click()
    await p.click("Restore this version…")
    await p.see("Preview. Nothing has been sent.")
    await p.p.locator(".diff").wait_for()
    await p.shot(f"{kind}-3-restore")
    await p.p.locator("#cc").fill("1")
    await p.click("Restore to 1 device")
    await p.see("A new backup matches the chosen version")
    await p.go(f"/terminal/{a.ids[n]}")
    if kind == "aoss":
        await p.until("() => document.querySelector('.xterm-rows')?.textContent.includes('any key')")
        await p.p.keyboard.press("Enter")
    await p.until("n => document.querySelector('.xterm-rows')?.textContent.includes(n)", n)
    await p.until("() => document.querySelector('.ttabs .st.ok')")
    await p.p.keyboard.type("display version\n" if kind == "comware" else "show version\n")
    await p.until("v => document.querySelector('.xterm-rows').textContent.toLowerCase().includes(v)", "version", 15)
    await p.p.wait_for_timeout(500)
    await p.shot(f"{kind}-4-terminal")
    assert not p.problems, p.problems


async def test_generate_an_ssh_key_and_log_in_with_it(make_app, browser):
    a = await make_app("ios")
    p = await open_page(browser, a)
    await sign_in(p)
    await p.go("/settings/credentials")
    await p.click("Edit")
    await p.click("SSH key (recommended)", scope=p.dialog)
    await p.shot("credential_key")
    await p.click("Save", scope=p.dialog)
    await p.see("Install this key on your devices")
    a.lab.one.authorized_key = await p.p.get_by_label("Public key").last.input_value()
    await p.shot("public_key")
    await p.click("Close", scope=p.dialog.locator(".body"))
    await p.see("SSH key, password, enable password")
    assert (await a.backup())["status"] == "ok"
    assert a.lab.one.auth_log == ["key"] * len(a.lab.one.auth_log)
    await p.go("/settings/general")
    await p.see("No recovery file yet")
    await p.shot("encryption_key")


async def test_branding_new_job_and_frameworks(make_app, browser):
    a = await make_app("ios", "junos")
    p = await open_page(browser, a)
    await sign_in(p)

    # A job started from the Jobs page.
    await p.go("/jobs")
    await p.click("New job")
    await p.dialog.get_by_label(next(iter(a.ids))).check()
    await p.shot("new_job")
    await p.click("Back up 1 device", scope=p.dialog)
    await p.until("() => document.querySelector('.page-head .st')?.textContent === 'OK'")
    # A push keeps the devices, and still goes through the preview.
    await p.go("/jobs")
    await p.click("New job")
    await p.click("Push commands or config", scope=p.dialog)
    await p.click("Every device", scope=p.dialog)
    await p.dialog.get_by_text("2 devices").wait_for()
    await p.click("Continue to Push", scope=p.dialog)
    await p.p.get_by_role("button", name="Preview for 2 devices").wait_for()
    # A schedule.
    await p.go("/jobs")
    await p.click("New job")
    await p.click("Back up on a schedule", scope=p.dialog)
    await p.fill("Name", "Nightly", p.dialog)
    await p.click("Every device", scope=p.dialog)
    await p.dialog.get_by_text("2 devices").wait_for()
    await p.click("Save schedule", scope=p.dialog)
    await p.see("Nightly")

    await p.go("/compliance")
    await p.click("Frameworks…")
    await p.dialog.get_by_label(re.compile("PCI DSS")).check()
    await p.click("Save", scope=p.dialog)
    await p.click("PCI DSS")
    await p.click(re.compile("^2.2.7"))
    await p.see("Rules for 2.2.7")
    await p.shot("framework")

    await p.go("/settings/branding")
    svg = b'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 120 40"><rect width="120" height="40" fill="#fff"/></svg>'
    await p.p.get_by_label("Choose a logo").set_input_files({"name": "logo.svg", "mimeType": "image/svg+xml", "buffer": svg})
    await p.p.locator(".rail .brand img").last.wait_for()
    await p.fill("Company name", "Example Health")
    await p.fill("Message on the sign-in page", "Authorized staff only.")
    await p.click("Save branding")
    await p.until("() => document.title.endsWith('Example Health')")
    assert await p.p.evaluate("document.querySelector('.rail .brand img').getBoundingClientRect().width") > 100
    await p.shot("branding")
    await p.click("Sign out")
    await p.see("Authorized staff only.")
    assert await p.p.evaluate("document.querySelector('.gate .brand img').getBoundingClientRect().width") > 200
    await p.shot("signin")
    assert not p.problems, p.problems


async def test_add_device_with_new_group_and_credential(make_app, browser):
    a = await make_app("ios")
    p = await open_page(browser, a)
    await sign_in(p)
    await p.go("/devices?add=1")
    device = p.p.get_by_role("dialog", name="Add a device")
    await p.fill("Name", "closet-9", device)
    await p.fill("Address", "127.0.0.99", device)
    await p.click("Add a group", scope=device)
    group = p.p.get_by_role("dialog", name="Add a group")
    await p.p.keyboard.press("Escape")
    await group.wait_for(state="hidden")
    assert await device.is_visible(), "Escape closes only the dialog on top"
    await p.click("Add a group", scope=device)
    await p.fill("Name", "Closets", group)
    await p.click("Save", scope=group)
    await group.wait_for(state="hidden")
    await p.click("Add a credential", scope=device)
    cred = p.p.get_by_role("dialog", name="Add a credential")
    await p.fill("Name", "Closet login", cred)
    await p.fill("Username", "closet", cred)
    await p.click("Password", scope=cred)
    await cred.get_by_label("Password", exact=True).fill("Pa55-for-the-closet")
    await p.shot("add_device_credential")
    await p.click("Save", scope=cred)
    await cred.wait_for(state="hidden")
    await p.shot("add_device")
    await p.click("Add device", scope=device)
    await device.wait_for(state="hidden")
    d = a.core.db.one("""SELECT d.name, g.name grp, c.name cred, c.password FROM devices d JOIN groups g ON g.id=d.group_id
                         JOIN credentials c ON c.id=d.credential_id WHERE d.name='closet-9'""")
    assert (d["grp"], d["cred"]) == ("Closets", "Closet login")
    for f in a.core.home.glob("patina.db*"):
        assert b"Pa55-for-the-closet" not in f.read_bytes(), "a password is only ever stored encrypted"
    assert not p.problems, p.problems


async def test_safety_net_setup_and_undo(make_app, browser):
    a = await make_app("ios")
    (ios,) = a.ids
    await a.backup()
    p = await open_page(browser, a)
    await sign_in(p)
    await p.go(f"/push?ids={a.ids[ios]}")
    await p.p.get_by_label("Commands", exact=True).fill("ntp server 10.8.8.8")
    await p.see("is not set up for it")
    await p.shot("safety_net")
    await p.click("Set up…")
    await p.see("One-time setup.")
    await p.until("() => document.querySelector('textarea').value.startsWith('archive')")
    await p.click(re.compile("Preview for 1 device"))
    await p.p.locator("#cc").fill("1")
    await p.click("Send to 1 device")
    await p.until("() => document.querySelector('.page-head .st')?.textContent === 'OK'")

    # The change that was being written is still there, and now has a timer.
    await p.go("/push")
    await p.see("undoes the change by itself")
    assert await p.p.get_by_label("Commands", exact=True).input_value() == "ntp server 10.8.8.8"
    await p.click(re.compile("Preview for 1 device"))
    await p.see("configure terminal revert timer 5")
    await p.p.locator("#cc").fill("1")
    await p.click("Send to 1 device")
    await p.until("() => document.querySelector('.page-head .st')?.textContent === 'OK'")
    await p.click("Undo this change…")
    await p.see("no ntp server 10.8.8.8")
    await p.shot("undo")
    assert not p.problems, p.problems


async def test_reconnect_with_ctrl_r(make_app, browser):
    a = await make_app("ios")
    (ios,) = a.ids
    p = await open_page(browser, a)
    await sign_in(p)

    async def wait(text, n=1):
        await p.until("([t, n]) => [...document.querySelectorAll('.tbox')].some(b => b.offsetParent && (b.querySelector('.xterm-rows')?.textContent.split(t).length || 0) > n)",
                      [text, n], 15)  # fmt: skip

    def sessions():
        return a.core.db.val("SELECT COUNT(*) FROM terminals")

    await p.go(f"/terminal/{a.ids[ios]}")
    await wait(ios + ">")
    await p.p.keyboard.press("Control+r")
    await p.p.wait_for_timeout(500)
    assert sessions() == 1, "in an open session the key belongs to the device"
    await p.p.keyboard.type("exit\n")
    await wait("Press Ctrl+R to reconnect")
    await p.shot("terminal_closed")
    await p.p.keyboard.press("Control+r")
    await p.until("() => document.querySelector('.ttabs .st.ok')")
    assert sessions() == 2
    await wait("Press Ctrl+R to reconnect")  # What was on screen is still there.

    # A closed tab comes back too, even if the key is pressed the moment the tab is gone.
    await p.p.evaluate("""() => new Promise((done) => {
        new MutationObserver((_, o) => {
            if (document.querySelector('.ttabs [role=tab]')) return;
            o.disconnect();
            document.body.dispatchEvent(new KeyboardEvent('keydown', { code: 'KeyR', key: 'r', ctrlKey: true, bubbles: true, cancelable: true }));
            done();
        }).observe(document.querySelector('.term'), { childList: true, subtree: true });
        document.querySelector('.ttabs [aria-label^=Close]').click();
    })""")
    await p.until("() => document.querySelector('.ttabs .st.ok')")
    assert sessions() == 3
    assert not p.problems, p.problems


async def test_navigation_works_the_moment_the_menu_appears(make_app, browser):
    a = await make_app("ios")
    p = await open_page(browser, a)
    await p.go("/")
    await p.fill("Username", "admin")
    await p.p.locator("input[type=password]").first.fill("admin-password-1")
    await p.p.evaluate("""() => new MutationObserver((_, o) => {
        if (!document.querySelector('.rail')) return;
        o.disconnect();
        location.hash = '#/devices';
    }).observe(document.body, { childList: true, subtree: true })""")
    await p.click("Sign in")
    await p.p.get_by_role("button", name="Import CSV", exact=True).wait_for()
    assert not p.problems, p.problems


async def test_a_terminal_shows_why_it_could_not_connect(make_app, browser):
    a = await make_app("ios", legacy=True)
    (ios,) = a.ids
    a.core.db.update("devices", a.ids[ios], allow_legacy=0)
    p = await open_page(browser, a)
    await sign_in(p)
    await p.go(f"/terminal/{a.ids[ios]}")
    await p.until("() => document.querySelector('.xterm-rows')?.textContent.includes('No common SSH algorithm')", None, 20)
    await p.shot("terminal_failed")
    a.core.db.update("devices", a.ids[ios], allow_legacy=1)
    await p.p.keyboard.press("Control+r")
    await p.until("() => document.querySelector('.ttabs .st.ok')", None, 20)
    assert not p.problems, p.problems
