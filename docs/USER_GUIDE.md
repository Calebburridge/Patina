# User guide

## First steps on your own network

1. Start Patina with `.\patina.cmd start` or `./patina.sh start`, and create the admin account.
2. **Settings > Credentials:** add the login Patina should use, preferably [an SSH key](#logging-in-with-ssh-keys). If most devices share one, make it the default.
3. **Settings > Groups:** add groups such as "Access switches". A group can carry a credential, variables, and permission to
   use old SSH algorithms or Telnet.
4. **Devices:** add devices one at a time, import a CSV file, or use **Discover** with address ranges you enter. Discovery only
   contacts those addresses. If you give it a credential, it logs in to work out each platform.
5. **Back up everything now** on the Overview. Fix what fails. Each message says what to check.
6. **Schedules:** a nightly backup already exists. Change it, or add others per group.

Start with a read-only account on the devices. Give Patina one with change rights when you are ready to push.

### CSV files

The first row names the columns. Only `name`, `host` and `platform` are needed. Export your devices to see all of them. Columns
that start with `var:` become variables, for example `var:ntp_server`. Comma, semicolon and tab all work. Nothing is imported
until every row is valid.

## Reading the Overview

The three panels at the top:

- **Are my backups current?** The age of each device's last good backup. Green is recent, yellow is older than 26 hours, and red is
  older than 7 days. Change both limits under **Settings > Backups and access**. Select a color to list its devices. A device whose
  latest attempt failed keeps the color of its last good backup, and also counts as failing.
- **Changes in your organization:** config changes of the last 24 hours, made through Patina or outside it. **See the changes** lists
  them, and selecting one shows its diff. You can look back 7 or 30 days.
- **What is failing?** One bar for backups and one for compliance rules. Green devices are fine and red ones are not.

The words used for each device:

- **Current:** the last backup worked and is recent. "Recent" is 26 hours, which you can change in Settings.
- **Overdue:** the last backup worked, but it is too old. Look at the schedule.
- **Failing:** the last attempt failed. The older backup is still there.
- **Outside Patina** marks a change that Patina did not make.
- **Not saved** means the running and startup configs differ, so a reload would lose something.

## Pushing a change

1. Choose the devices, by hand or by group, site, tag or platform.
2. Write config lines, or switch to **Commands** for things such as `show` commands. Leave out `configure terminal`. Patina
   enters and leaves config mode itself. `{{ site }}` and other variables are filled in for each device.
3. Choose batch size, how many failures stop the job, and optionally a canary group that goes first and then waits for you.
4. **Preview.** You see each device's own lines, the commands Patina adds around them, the safety net, and warnings about lines
   that can interrupt service.
5. Type the number of devices, and send.

Each device is backed up first, and skipped if that fails. Afterwards Patina logs in again to prove the device is reachable,
takes another backup, and shows the difference.

| Result | What to do |
|---|---|
| OK | Nothing |
| Failed | Read the message. It says whether earlier lines are still active |
| Reverted | Nothing was kept. Fix the cause and preview again |
| **Unknown** | **Check the device.** Patina lost contact, or was stopped, before it could prove the result |
| Skipped | Nothing was sent |

## The safety net for changes

It is on by default. Patina makes the change, logs in again, and only then confirms it. If it cannot log in, the device goes back
to its old config by itself. **Push > Rollout and safety** shows what each chosen device can do:

| Platform | If the change cuts off access | If a line is rejected |
|---|---|---|
| Cisco IOS and IOS-XE, once set up | Undone by a timer | Undone |
| Junos, Aruba AOS-CX, HPE Comware 7 | Undone by a timer | Undone |
| Cisco NX-OS, Dell OS10 | **Stays** | Undone |
| Cisco ASA, Aruba AOS-S, Dell OS9 | **Stays** until a reload, if it was not saved | Earlier lines stay |

**Setting up IOS and IOS-XE:** they need an `archive` section with a `path`. Select **Set up…** on the Push page, or **Set it up** on
the device's Details tab. Patina fills in the lines, you preview them, and send. This is needed once per device. If the model has no
`flash:`, change the path first. Releases differ, so try it on one device that you can reach another way.

**How long it waits** is 5 minutes. Change it for one push on the Push page, or for all under **Settings > Backups and access**.

**Afterwards,** open the job, select **Details** on a device and then **Undo this change…**. Patina previews the lines that bring back
the config from before the job. Later changes to that device are undone with it, so read the preview.

For devices without a timer, leave **Save to startup config** off until you know the change is good, and send it to a canary first.

## Restoring

Open a device, choose a version, and select **Restore this version**. Patina reads the device again, shows the commands that
undo the differences, and works like a push from there. On Junos it loads the whole config and commits the differences.

Check the order of the lines on complex changes, such as access lists or routing. The restore counts as done only when a new
backup matches the version you chose.

## Terminal

**New session** opens a tab with the device's saved login. Patina writes each command to the audit log as the device echoed it.
**Record session** also keeps the output, encrypted. Passwords typed at a password prompt are never recorded. Copy with
`Ctrl+Shift+C`, and paste with `Ctrl+Shift+V`.

When a session has ended, `Ctrl+R` connects again in the same tab. If you closed the tab and no other is open, it reopens the last one.
In an open session, `Ctrl+R` goes to the device.

## Jobs

**New job** on the Jobs page starts a backup, saves a backup schedule, or takes the devices you chose to Push. A push still shows its
preview first. To restore, open the device and choose a version.

## Compliance

A rule says that a config must, or must not, contain a line or pattern. It can apply to certain platforms or groups, or be
checked inside each matching section, such as every `line vty`. If you give a rule a fix, **Push the fix** opens a push for the
devices that fail, and still asks you to preview and confirm.

### Frameworks

**Frameworks…** on the Compliance page turns on NIST SP 800-53 Rev. 5, PCI DSS v4.0.1, the HIPAA Security Rule, ISO/IEC 27001:2022 or
CIS Controls v8.1. Patina adds the rules they need and shows pass or fail for each control. Select a control to see its rules and the
devices that fail. Each framework has its own CSV report. Your own rules can name controls too.

Know the limits:

- Only what a device config shows is checked. Each framework also covers policies, people and buildings. A pass is evidence for an
  audit, not a certification.
- Which rule belongs to which control is Patina's reading. Agree it with your auditor.
- **CIS Benchmarks are not included.** CIS licenses their text. If you have one, add its checks as rules with their numbers.
- Most added rules are for Cisco IOS and IOS-XE. The Compliance page shows "No device in scope" where a rule does not apply.
- The added rules are strict. "SNMP uses version 3 only", for example, fails every device that has a community. Edit, limit or
  delete what does not fit. A deleted rule comes back only when you turn on a framework that needs it.

## Your company's name and logo

An admin sets them under **Settings > Branding**, with a message for the sign-in page. The logo can be PNG, JPEG, WebP or SVG up to
1 MB, and it sits on navy. For a dark logo, tick **Put the logo on a white background**. The sign-in page is visible to anyone who can
reach Patina, so keep the message free of secrets.

## Alerts

Add email or webhook channels under **Settings > Alerts**, choose the events, and send a test. Webhooks receive JSON with `text`,
`title`, `lines`, `event`, `devices` and `url`. Slack and similar tools read `text`. Secrets in alerts are masked.

Changes are noticed at the next backup. To notice them within seconds, turn on the syslog trigger in Settings and point the
devices' syslog at this computer. Patina uses UDP port 5514, since lower ports need admin rights. The message only starts a
backup, and only for a device you have added.

## Old devices

Old SSH algorithms and Telnet are off. Turn them on per device or group if you must. Patina marks every device and session that
uses them. Telnet sends the password in clear text.

## Host keys

Patina remembers each device's SSH key the first time. If it changes, Patina stops logging in and shows a red banner. If the
device was replaced or its keys were regenerated, an admin can accept the new key under **Settings > Host keys**. If not, find out
what is answering at that address.

## Keyboard

Press `?` in Patina for the full list. `/` or `Ctrl+K` jumps to a device or page, `g` then a letter opens a page, and `n` and `p`
move between changes in a diff.

## Sharing Patina with a team

By default only your computer can reach Patina. To open it to others, use HTTPS with a certificate from your own CA:

```powershell
.\patina.cmd start --host 0.0.0.0 --allow-host patina.example.com --tls-cert C:\certs\patina.pem --tls-key C:\certs\patina.key
```

`--allow-host` is the name people type in the browser. To try it with a self-signed certificate, first run
`.\patina.cmd gen-cert patina.example.com 10.0.0.5`. Browsers will warn about it.

If a proxy on the same computer provides HTTPS, leave out `--host` and add only `--allow-host`. Patina then stays on localhost.
The proxy has to pass on the original `Host` header and WebSockets.
Allow the port in the firewall only for the people who need it.

If no admin exists yet, Patina prints a setup code in its window. The first admin needs it.

## Running it all the time

**Windows:** in Task Scheduler, create a task that runs `patina.cmd` with `start --no-browser` at logon, under your account.
Clear "Stop the task if it runs longer than". The data folder belongs to the account that runs it.

**Linux:** a systemd user service works. Save this as `~/.config/systemd/user/patina.service`, with your own path:

```ini
[Unit]
Description=Patina

[Service]
ExecStart=%h/Patina/patina.sh start --no-browser
Restart=on-failure

[Install]
WantedBy=default.target
```

Then run `systemctl --user enable --now patina` and `loginctl enable-linger`. In WSL, turn on systemd in `/etc/wsl.conf` first.
WSL also stops when Windows does, so use Windows or a real Linux machine for unattended backups.

## Updating

Patina asks GitHub once a day which release is the newest, and an administrator sees a **1** beside Settings when there is a new one.
Nothing about your network, your devices or this installation is sent. Turn it off under **Settings > Updates**.

Patina never updates itself unasked. Press **Update to …** on that page, and it:

1. Downloads the release and its packages while Patina keeps working.
2. Stops, copies the database, and switches to the new version. Open terminals are closed. Everyone stays signed in.
3. Starts again. If the new version does not start, Patina goes back to the old one and puts the copy of the database back.

It does not start while a job runs. If the button is gray, the page says why. The usual reasons:

| Reason | What to do |
|---|---|
| This account may not change files in Patina's folder | Clone Patina into your own folder. Your data stays where it is |
| Files were changed by hand | Undo or commit the changes |
| The copy was not made with `git clone` | Clone it, and start that copy instead |
| Patina was not started with `patina.cmd` or `patina.sh` | Start it that way |

By hand: stop Patina, run `git pull` in its folder, and start it. Versions before 1.1 can only be updated this way.

## Logging in with SSH keys

Prefer a key to a password: it is never sent to the device. Under **Settings > Credentials**, choose **SSH key** and let Patina
generate one. The private half is encrypted straight away and cannot be shown again. Copy the public half and install it for the
same username on each device. You can push these lines with Patina while it still uses the password:

| Platform | Commands |
|---|---|
| Cisco IOS, IOS-XE | `ip ssh pubkey-chain`, `username NAME`, `key-string`, the key in lines of up to 250 characters, `exit` |
| Cisco NX-OS | `username NAME sshkey ssh-rsa AAAA…` |
| Juniper Junos | `set system login user NAME authentication ssh-rsa "ssh-rsa AAAA…"` |
| Aruba AOS-CX | `user NAME authorized-key ssh-rsa AAAA…` |

These come from vendor syntax and were not tried on real devices. Try one device first. With TACACS+ or RADIUS, the user
usually has to exist on the device as well. Then test a backup, and remove the password from the credential. Keep the enable
password if the account needs one. Telnet cannot use keys.

## Backing up Patina itself

You need two things, kept in different places:

1. **The data.** Stop Patina and copy the `data` folder.
2. **The recovery file.** Run `.\patina.cmd export-key FILE` once and choose a passphrase. It holds the key to the data. If you
   lose both the computer and this file, the backups cannot be read by anyone.

To restore on another computer or account, copy the `data` folder into place, run `.\patina.cmd import-key FILE`, and start.

**Settings > Backups and access** shows where the key is and when a recovery file was last saved.

### A Linux server without a keyring

The key is then in a private file, and Patina says so. systemd 256 or later can encrypt it with the machine's own key or its TPM:

```sh
mkdir -p ~/.config/patina
./patina.sh export-key --raw | systemd-creds encrypt --user --name=patina-master-key - ~/.config/patina/master.cred
```

Add `LoadCredentialEncrypted=patina-master-key:%h/.config/patina/master.cred` under `[Service]` and restart Patina. When Settings
shows "a systemd credential", save a recovery file, if you have not, and delete the `~/.config/patina/keys` folder.

## When something goes wrong

| Message | Usual cause |
|---|---|
| Authentication failed for user X on … | Wrong credential on the device or its group |
| … never showed a … prompt | Wrong platform setting, or an unusual prompt |
| The enable password was rejected | Add or correct the enable password in the credential |
| No common SSH algorithm with … | An old device. Turn on "Allow legacy SSH" for it or its group |
| HOST KEY CHANGED | See [Host keys](#host-keys) |
| … did not finish within … | A slow device. Raise the time limit in Settings |
| The master key … is not in … | The data came from another computer or account. Use `import-key` with your recovery file |
| … private key rejected | The public key is not on the device for that user, or an old device needs "Allow legacy SSH" for RSA keys |
