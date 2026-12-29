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

## Restoring

Open a device, choose a version, and select **Restore this version**. Patina reads the device again, shows the commands that
undo the differences, and works like a push from there. On Junos it loads the whole config and commits the differences.

Check the order of the lines on complex changes, such as access lists or routing. The restore counts as done only when a new
backup matches the version you chose.

## Terminal

**New session** opens a tab with the device's saved login. Patina writes each command to the audit log as the device echoed it.
**Record session** also keeps the output, encrypted. Passwords typed at a password prompt are never recorded. Copy with
`Ctrl+Shift+C`, and paste with `Ctrl+Shift+V`.

## Compliance

A rule says that a config must, or must not, contain a line or pattern. It can apply to certain platforms or groups, or be
checked inside each matching section, such as every `line vty`. If you give a rule a fix, **Push the fix** opens a push for the
devices that fail, and still asks you to preview and confirm.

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
