# Verification

Three passes were made before version 1.0, in December 2026. Each lists what ran, what broke, what was fixed and what is
still open.

**What this does not prove:** every result here is against `patina_sim`, which was written from public documentation. Expect real
devices to show prompts, messages and timing it does not know. The one exception is listed under
[Tried on real hardware](#tried-on-real-hardware).

| | Result |
|---|---|
| Device, application and documentation tests | 295 passed |
| Browser tests, in Edge on Windows | 26 passed |
| 500 devices, and killing the program | 5 passed |
| Known vulnerabilities in the locked dependencies (`pip-audit`) | None |
| CI on Windows and Linux, with Python 3.12 and 3.14 | See the checks on the pull request |

## Pass 1: does it work?

**Ran.** The full test set, then the running application in a real browser. One test goes from the first start to the first
backup. Another uses every must-have feature with all 11 simulated device types loaded. A third repeats the cycle on each type
by itself: back up, preview, push, look at the change, restore, and open a terminal. Roles, CSV import, alerts, narrow windows
and both themes have their own tests. Screenshots of every page were taken and looked at.

**Found and fixed.**

| Problem | Fix |
|---|---|
| The preview left out commands that Patina adds itself: entering config mode, the safety timer, commit, confirmation, save | They are all listed now, and a test on every platform compares the list with what was sent |
| Leaving config mode was missing from the audit log | Recorded |
| On a slow link, the audit log could cut short a command typed quickly in the terminal | Patina waits for the echo before it reads the line |
| The config view drew a stray column, and changed words were not highlighted in some diffs | Fixed |
| A dialog opened from the keyboard ignored an immediate Escape | Fixed |
| After a push, the form still held the old canary choice | The form is cleared once a push is sent |
| The Overview said failing devices had been "backed up in the last 26 h" | Reworded |
| The preview said a Junos change would be lost on reload | It says that Junos keeps a commit |
| CSV import guessed the separator from the data | The header row decides |

## Pass 2: can I break it?

**Ran.** All 17 simulator faults, among them rejected logins, hung devices, sessions dropped half way, truncated and empty
output, a pager that will not turn off, a changed host key, failed saves and commits, and a change that locks out management.
A test fails if a fault is ever left without a test. The real program was killed during a backup and during a push. Bad input,
every route without a login and with too low a role, requests from other sites, secrets in logs, responses and files, and jobs
running at the same time were tested too. The code was then read through as if someone else had written it.

**500 devices**, on a Windows 11 workstation with the devices simulated on the same machine:

| Measure | Result |
|---|---|
| First backup of all 500 | 14.6 s |
| Second backup with 10 devices hung: the 490 healthy ones were done after | 15.8 s |
| Slowest page while that ran | 0.51 s |
| Search in all 500 configs, plain text | 0.88 s |
| Search with a regular expression, once configs are in memory | 0.08 s |
| Push to 138 devices in batches of 50 | 18.5 s |

Simulated devices answer much faster than real ones, so these numbers show that Patina itself is not the bottleneck. They do
not predict how long a real network takes.

**Found and fixed.**

| Problem | Fix |
|---|---|
| **A device error that quoted a rejected line could show the secret in it**, in the result and the audit log | Messages are checked against the secrets in the lines that were sent |
| **An internal error during a push was reported as Failed**, although lines may have been active | It is Unknown, and says to check the device |
| The run request accepted different options from the ones previewed | Only "save to startup" can still be chosen |
| The safety net could change between preview and push without notice | The device is skipped |
| Behind an HTTPS proxy, the first visitor could create the admin account | The setup code is required there too |
| Steady syslog messages could put off a triggered backup forever | The timer starts at the first message |
| A bulk edit with a bad group number caused a server error | It is refused with a message |
| Two simulator faults had no test | Added |
| Closing a tab with a terminal in it wrote a traceback to the log | Fixed |

## Pass 3: would a stranger succeed?

**Ran.** On every push, GitHub Actions clones this repository from GitHub on a clean Windows machine and a clean Ubuntu machine,
and follows the README: start the demo, create the admin, wait for the first backup of 22 devices, stop, reset, uninstall, and
check that nothing is left behind.

The demo was also run inside WSL2 with Ubuntu 26.04: first backup of 22 devices, a change noticed through syslog, stop, reset and
uninstall. The Python environment was built with `uv` there. Without `python3-venv`, the start script says what to install.

**Compared with the [research table](RESEARCH.md)** as someone used to SolarWinds NCM would.

| Gap | Outcome |
|---|---|
| No way to take all configs out at once, which matters with an encrypted database | Added: **Download configs** on the Devices page |
| Changes cannot be scheduled for a maintenance window | Not in 1.0 |
| No approval by a second person, SSO or MFA | Not in 1.0 |
| No ready-made CIS, PCI or STIG packs | Not in 1.0. Eight starter rules are included |
| No firmware upgrades, SNMP inventory or end-of-life data | Not in 1.0 |

**Found and fixed.**

| Problem | Fix |
|---|---|
| **On some Windows machines the page stayed blank.** Windows can list `.js` files as plain text, and browsers then refuse to run them. The CI machine had this, the development machine did not | Patina sets the file types itself, and the README check verifies them |

## Still open

- No push, restore or safety net has run on real hardware, for any platform. Backups and the terminal have, for three vendors:
  see [Tried on real hardware](#tried-on-real-hardware).
- In WSL, the `sudo apt install python3-venv` step was not run, because it needs the owner's password. That step was proven
  on the Ubuntu runner.
- Restores that undo differences can put dependent lines in the wrong order on complex configs. Patina shows them first, and
  reports a restore that did not match.
- The timed revert on IOS varies between releases, according to user reports.
- Email was tested against a local test server, not a real mail provider.
- One Patina uses one database. There is no high availability.
- The interface was tested in Edge and Chromium only.

## Credential check, after 1.0

**Asked:** are device logins encrypted with AES-256-GCM, is the key kept apart from the database, and are passwords in memory only
while logging in?

**Found in 1.0.** Encryption was AES-256-GCM. The rest fell short:

| Problem | Fix |
|---|---|
| The master key was readable text in `patina.key`, beside the database | It is in the system's keystore. The old file is moved and deleted |
| Passwords were decrypted before connecting, and stayed in memory for the whole session | Decrypted when the device asks, then overwritten |
| SSH keys with a passphrase in OpenSSH format could not be read, because a package was missing | `bcrypt` added |
| The passphrase of an SSH key was stored next to it | No longer stored |
| Losing the key file meant losing everything | Recovery file with a passphrase |

**Memory scan** (Windows, simulator). A separate process logged in over SSH and Telnet, entered enable mode and kept both sessions
open while its memory was searched for the two passwords:

| Version | Copies of the login password | Copies of the enable password |
|---|---|---|
| 1.0 | 2 | 2 |
| Now, three runs | 0 | 0 |
| Control: one copy kept on purpose | 1, so the scan does find them | not kept |

This is a measurement, not a guarantee. [ARCHITECTURE.md](ARCHITECTURE.md#data-and-secrets) lists what cannot be guaranteed.

**Automated:** `tests/test_credentials.py` checks the encryption, the key's location, recovery, the move from 1.0, wiping after
success and failure, that nothing is decrypted when a host key changes, SSH key logins, and debug traces at the highest level.

`systemd-creds` was tried in WSL (systemd 259): the encrypted credential reached a user service intact.

**Not proven:** a TPM was not used, and Patina itself was not run as that service. The key-install commands in the user guide were
not tried on real devices.

## After the first feedback (theme, branding, overview, jobs, frameworks)

**Automated:** `tests/test_feedback.py` checks the logo upload and what it refuses, the ages behind the pie and that each slice lists
the same devices, the change list, the health counts, the move from an older database, and every framework rule against configs
that should pass and fail. A browser test uses New job, the frameworks and the branding page.

**By hand:** the new pages were looked at in both themes, and text colors were measured against WCAG AA.

**Found and fixed:** an SVG logo without a fixed size was invisible on the sign-in page. The first framework mapping matched type 7
"password encryption" to PCI DSS 8.3.2, which asks for strong cryptography.

## After trying real hardware

**Automated:** a test adds a login and a device to a demo, then stops it, kills it, and leaves data from an older run, and checks each
time that the folder and the key are gone and that real data is untouched. Browser tests add a group and a credential from the Add
device dialog, reconnect a terminal, set up the IOS safety net, and undo a change.

**By hand:** a demo was run with the real Windows Credential Manager. It held one key during the demo and none after.

**Still unproven:** the safety timers have only run against the simulator. Try them on a device you can reach another way.

## 1.0.1

**Found on real switches:** a terminal that could not connect crashed on the server and showed only "Session closed", because no test
opened one to a device that refuses. Tests now cover an old device, a rejected login and a refused connection.

## 1.1

**Automated:** a copy made with `git clone` is started with the start script and updated through the page. It gets a good release, then
one that converts the database and fails to start, then a good one again. The groups and the sign-in have to survive all three, and
files changed by hand have to block an update. A folder and a small web server on the test computer stand in for GitHub.

**Found and fixed:** the second update in one session was taken for a failed start. Patina also ran a different copy when it was started
from a folder that had one, because Python looks in the current folder first.

**By hand:** the packages for an update were downloaded from PyPI into a new folder beside the old one.

**Not proven:** an update from the real release page. The first release after 1.1 will be the first one.

## Tried on real hardware

After 1.0.1, the project's owner used backups and the terminal on real Cisco, Dell EMC and Juniper devices. This was use by
hand, not an automated test, and models and software versions were not recorded.

**Not tried there:** pushes, restores and safety nets.
