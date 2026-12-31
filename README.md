# Patina

Patina backs up, compares and changes the configs of network devices from many vendors, in one place. It runs on
Windows and on Linux, including WSL, and you use it in a browser. It listens only on your own computer unless you
decide otherwise.

It comes with a demo network of simulated devices, so you can try all of it without touching real equipment.

![The first screen: are my backups current, what changed, what is failing](docs/images/overview.png)

> **Changes are not yet proven on real hardware.** Backups and the terminal have been used on real Cisco, Dell EMC and Juniper
> devices. Pushes, restores and safety nets have only run against Patina's own simulator. Before you push to production, try
> each platform on a lab device. See [Platforms](#platforms).

## What it does

- **Backups**, on demand or on a schedule, for one device, a group or everything. A backup is complete or it is a
  failure. Truncated or garbled output is never stored.
- **Diffs** side by side or inline, between any two versions, any two devices, or a device and its baseline. Timestamps
  and other noise are left out, and you can edit those filters. The original text is always kept.
- **Push** config lines or commands to one device, a group or the whole organization, with variables per device. You see
  every line each device will get before anything is sent, including the ones Patina adds itself.
- **Restore** an older version with the method that suits the platform.
- **Terminal** tabs over SSH and Telnet with saved logins and optional recording.
- **Search** every current config, with regular expressions if you like.
- **Compliance** rules with a report, a set of starter rules, and results per control for NIST SP 800-53, PCI DSS, HIPAA,
  ISO/IEC 27001 and CIS Controls.
- **Your company's name and logo** in the menu and on the sign-in page.
- **Alerts** by email and webhook when a config changes outside Patina, a backup fails, or an SSH host key changes.
- **Users and audit**: admin, operator and read-only roles, and a log of who sent which commands to which device.

| Comparing two versions | Previewing a push |
|---|---|
| ![Side-by-side diff](docs/images/diff.png) | ![Push preview showing every line to be sent](docs/images/push.png) |
| **Terminal** | **Searching every config** |
| ![Terminal session](docs/images/terminal.png) | ![Config search](docs/images/search.png) |

## Requirements

- Windows 10 or 11, or Linux with Python 3.12 or later. In WSL, use Ubuntu 24.04 or later.
- Python 3.12 or later, Git 2.42 or later, and a current browser.
- Internet access the first time you start it, to download Python packages. After that Patina asks GitHub once a day whether there
  is a new release. You can turn that off.

This repository uses Git's SHA-256 object format, which is why it needs a fairly recent Git.

## Try the demo on Windows

In PowerShell. Skip the first command if you have Python and Git already, and open a new window after running it.

```powershell
winget install -e --id Python.Python.3.13; winget install -e --id Git.Git
```

```powershell
git clone https://github.com/Calebburridge/Patina.git; cd Patina
```

```powershell
.\patina.cmd demo
```

Your browser opens http://localhost:8420. Choose a name and password for the first admin account. There is no default
password. The first start takes about a minute, and later ones a few seconds.

## Try the demo on Linux or WSL

```sh
sudo apt update && sudo apt install -y git python3 python3-venv
git clone https://github.com/Calebburridge/Patina.git && cd Patina
./patina.sh demo
```

Then open http://localhost:8420. From WSL, a browser on Windows reaches the same address. Clone into your Linux home
folder rather than under `/mnt/c`, which is slow.

To run the demo on Windows and in WSL at the same time, give one of them another port with `--port 8421`.

## A demo leaves nothing behind

Every demo starts empty, and its data is deleted when it stops: devices, logins, backups, audit log, and the key that encrypted
them. That also happens if the window is closed or the program crashes. After a power cut, the next demo deletes it as it starts.
You can add a real device to try Patina on it. Files you download from Patina are yours to delete. To keep data, use `start`.

## Try breaking it

While the demo runs, open a second window in the same folder. These commands control the simulated devices.

| Command | What happens |
|---|---|
| `.\patina.cmd sim list` | Lists the devices and the 17 faults you can switch on |
| `.\patina.cmd sim change SIM-ACC-01 "Moved to closet 4"` | Someone edits a switch behind Patina's back. It shows up within seconds |
| `.\patina.cmd sim fault SIM-FW-01 auth_fail` | A firewall starts rejecting its login |
| `.\patina.cmd sim fault SIM-EDGE-01 cutoff` | The next push to this router locks everyone out, and its safety timer undoes the change |
| `.\patina.cmd sim clear all` | Everything works again |
| `.\patina.cmd demo --devices 500` | Starts the demo with 500 devices |

On Linux, use `./patina.sh` in place of `.\patina.cmd`.

## Use it on your network

| To | Windows | Linux and WSL |
|---|---|---|
| Start | `.\patina.cmd start` | `./patina.sh start` |
| Stop | `Ctrl+C`, or `.\patina.cmd stop` | `Ctrl+C`, or `./patina.sh stop` |
| Update | **Settings > Updates**, or `git pull` and start again | the same |
| Delete a demo left by a power cut | `.\patina.cmd reset` | `./patina.sh reset` |
| Delete all real data | `.\patina.cmd reset --real` | `./patina.sh reset --real` |
| Forgotten password | `.\patina.cmd reset-password NAME` | `./patina.sh reset-password NAME` |
| Uninstall | `.\patina.cmd uninstall`, then delete the folder | `./patina.sh uninstall`, then delete the folder |

Real data and demo data are separate. `uninstall` removes the program and the demo, and keeps your real data until you
delete it yourself.

Patina keeps everything outside this folder, in `%LOCALAPPDATA%\Patina` on Windows and `~/.local/share/patina` on Linux.
Saved passwords, SSH keys and configs are encrypted. The key to them is in Windows Credential Manager or the Linux keyring,
not in that folder, so **a copy of the folder cannot be read on another computer until you save a recovery file**:
`.\patina.cmd export-key FILE`. Keep the file and its passphrase somewhere else.

Patina has to be running for schedules and alerts to work. If it was stopped when a schedule was due, that schedule runs
once at the next start. The [user guide](docs/USER_GUIDE.md) covers running it at logon, HTTPS for a team, and the rest.

## Platforms

"Safety net" is what undoes a bad change. The preview shows the same information for each device before you confirm.

| Platform | Status | Startup compare | Safety net for changes | Restore |
|---|---|---|---|---|
| Cisco IOS | Tested against simulator | Yes | Timed revert, where the device has `archive` with a `path` | Undoes the differences |
| Cisco IOS-XE, Catalyst 9800 | Tested against simulator | Yes | Timed revert, where the device has `archive` with a `path` | Undoes the differences |
| Cisco NX-OS | Tested against simulator | Yes | Checkpoint, rolled back if a line is rejected. No timer | Undoes the differences |
| Cisco ASA | Tested against simulator | Yes | None | Undoes the differences |
| Juniper Junos | Tested against simulator. Backups and terminal used on real hardware | Not needed | `commit check`, then `commit confirmed` | Replaces the whole config |
| Aruba AOS-CX | Tested against simulator | Yes | `checkpoint auto` timer | Undoes the differences |
| Aruba AOS-S (ProCurve) | Tested against simulator | Yes | None | Undoes the differences |
| HPE Comware 7 | Tested against simulator | Yes | `configuration commit delay` timer | Undoes the differences |
| Dell OS10 | Tested against simulator | Yes | Transaction, committed only if every line is accepted. No timer | Undoes the differences |
| Dell OS9 | Tested against simulator | Yes | None | Undoes the differences |
| Generic CLI | Not tested as a platform of its own | No | None | No |

Backups and the terminal have also been used on real Cisco and Dell EMC devices. Those rows stay as they are until the exact
platforms are confirmed. No push, restore or safety net has run on a real device yet.

The simulator was written from public documentation and from how these CLIs are known to behave. Real devices differ by
model and release, so expect to adjust a driver now and then. Drivers are short text files:
see [Adding a platform](docs/ADDING_A_PLATFORM.md).

## Documentation

- [User guide](docs/USER_GUIDE.md)
- [Adding a platform](docs/ADDING_A_PLATFORM.md)
- [Architecture](docs/ARCHITECTURE.md)
- [Decisions](DECISIONS.md) and the [research](docs/RESEARCH.md) behind them
- [Verification](docs/VERIFICATION.md): what was tested, what broke, and what is still unproven

## License

[GNU Affero General Public License, version 3](LICENSE). If you change Patina and let others use it over a network, you must offer
them your source code. Third-party parts are listed in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
