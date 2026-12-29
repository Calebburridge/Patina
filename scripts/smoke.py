"""Checks a running demo from the outside: waits for it, creates the admin, and reads the first backup's result."""

import http.cookiejar
import json
import sys
import time
import urllib.error
import urllib.request

BASE = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8420"
web = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))


def call(path: str, body: dict | None = None) -> dict:
    data = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request(BASE + "/api" + path, data, {"Content-Type": "application/json", "X-Patina": "1"})
    with web.open(req, timeout=30) as r:
        return json.load(r)


for _ in range(300):
    try:
        call("/state")
        break
    except (urllib.error.URLError, OSError):
        time.sleep(1)
else:
    sys.exit("The demo did not start within 5 minutes.")
assert b"<title>Patina" in web.open(BASE + "/").read()
call("/setup", {"username": "admin", "password": "smoke-test-password"})
for _ in range(120):
    jobs = call("/jobs")["items"]
    if jobs and jobs[-1]["status"] not in ("queued", "running"):
        break
    time.sleep(1)
job = call(f"/jobs/{jobs[-1]['id']}")
print("First backup:", job["status"], job["counts"])
assert job["status"] == "ok" and job["counts"]["ok"] == 22
