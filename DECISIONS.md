# Decisions

Calls the brief left open. Each entry gives the options, the choice and the reason. The first five are the ones most
likely to be worth changing.

## Most likely to be changed

**1. Who may do what.** Options: operators manage devices, or only admins do. *Choice:* only admins edit devices, groups,
credentials, users, alerts and settings, and only admins accept a changed host key. Operators run backups, pushes, restores
and terminals, and manage templates, schedules and rules. *Why:* someone who can point a device record at another address can
make Patina send that device's password there.

**2. Operators can reveal secrets in configs.** Options: admins only, operators too, nobody. *Choice:* operators too, and each
time is written to the audit log. *Why:* an operator can already log in and read the config. Read-only users never see secrets.

**3. Stop after the first failure.** A push goes in batches of 10 and stops at one failed device. Options ranged up to "never
stop". *Why:* a wrong template should hurt one batch at most. Both numbers can be changed for each push.

**4. Saving to startup is off by default.** *Why:* on a platform with no rollback, a reload is the last way back. The preview
says so, and the job result says "Not saved".

**5. One person can approve their own push.** Two-person approval is on the "later" list. *Why:* the user has to type the device
count, and a second approver blocks small teams in an incident.

## Shape of the product

**6. A local web server, not a desktop program.** Options: Electron, a native Windows app, a web server. *Why:* one program
covers Windows, Linux and WSL, and a team can share it later. It listens on localhost until told otherwise.

**7. Python and SQLite.** Options: Go, .NET, Node, or Python with PostgreSQL. *Why:* network engineers can read Python,
AsyncSSH covers old SSH algorithms, and one database file needs no server. The 500-device test shows it is fast enough.

**8. No build step for the interface.** Preact and htm ship as plain files. *Why:* clone and run, with no Node.js.

**9. Our own session engine on AsyncSSH.** Options: Netmiko, Scrapli, NAPALM. *Why:* platforms had to be data, not classes, and
"complete or failed" needs control of how output is read. The cost is that Netmiko's years of field fixes are not included.

**10. Data and the Python environment live outside the clone.** *Why:* the clone stays clean, configs cannot be committed by
accident, a synced folder such as OneDrive does not copy a live database, and Windows and WSL do not fight over one environment.

**11. One group per device, any number of tags, one site.** *Why:* credentials and variables come from the group, so there must
be exactly one answer.

**12. Port 8420.** *Why:* it is unregistered and not used by common tools.

## Backups and diffs

**13. How a capture is proven complete.** Platforms with a clear end marker must show it. Junos must have balanced braces. The
rest are read twice and must match. A config that shrinks sharply is read again. *Why:* a prompt alone does not prove the output
was whole.

**14. A new version only when the filtered text changes.** The raw text is stored each time that happens. Otherwise only "still
the same" moves forward. *Why:* identical versions hide the real ones.

**15. Secrets are masked with a keyed tag** such as `<secret:cf662d>`. *Why:* a diff can still show that a password changed.
Search runs on masked text, so it cannot be used to guess secrets.

**16. A missed schedule runs once at startup.** *Why:* catching up on every missed run would hammer the network.

**17. The syslog trigger is a fixed delay from the first message.** *Why:* if each message restarted the timer, a chatty device
would never be backed up.

## Changes

**18. The preview is the contract.** A preview is stored, works once, expires after an hour and belongs to its maker. Saving to
startup is the only choice left after it. If the device's safety net no longer matches what was shown, the device is skipped.

**19. A device needs a backup before it can be pushed to.** *Why:* without one, Patina cannot know which safety net applies, so
it could not show exactly what would be sent.

**20. IOS-style restore sends the lines that undo the differences.** Options: `configure replace` with a file copy, or a computed
change. *Why:* it needs no file server and can be shown in full first. A second backup then has to match the chosen version, or
the restore is reported as failed. It can order dependent lines wrongly on complex configs, so the preview asks you to check.

**21. Unknown confirmation prompts are not answered** unless you turn that on for the push. *Why:* "Are you sure?" may be about a
reload.

**22. A device's own variable values win over values typed for the push.** *Why:* the device's value is the more specific one.

**23. Cancel never cuts a device off half way through a change.** It stops the devices that have not started.

## Security

**24. Configs are encrypted at rest, not only passwords.** AES-256-GCM, with the key in the system's keystore (35). *Why:* configs
are full of hashes and community strings. It protects a copied database, not a computer someone else controls.

**25. Listening beyond this computer needs HTTPS**, and the first admin then needs a setup code that is printed in the window.
*Why:* otherwise whoever connects first would own it.

**26. SSH host keys are trusted on first use,** and a change blocks the login until an admin accepts it. *Why:* few sites publish
host keys in advance.

**27. `hmac-sha1` stays in the normal SSH set.** Old key exchange, ciphers and `ssh-rsa` need the legacy switch. *Why:* its use in
HMAC is not known to be broken, and much current equipment offers little else.

**28. Discovery never tries Telnet.** *Why:* it would send a password in clear text to whatever answers.

**29. Ten failed sign-ins lock that name and address for five minutes.** *Why:* it slows guessing. The cost is that someone can
lock another user out for five minutes.

**30. Dependencies are pinned by hash, to versions at least a week old.** *Why:* hijacked packages are usually found within days.

**31. AsyncSSH is used under GPL-2.0-or-later.** It is offered under that or EPL-2.0. *Why:* the GPL choice is compatible with the
AGPL v3 that Patina uses (see 46).

## Left out

**32. Dell OS9 rather than OS6.** The brief allowed either. *Why:* OS9 is close to IOS and still common in data centers.

**33. "Later" list:** two-person approval, Git export, SNMP, firmware upgrades, SSO and MFA, API tokens, vendor APIs, regulatory
policy packs. *Why:* the must-haves came first. Nothing in the interface hints at them.

## Credentials (added after 1.0)

**34. SSH keys are the suggested login, and Patina can make them.** RSA 3072 is offered first. *Why:* a key is never sent to the
device. Older Cisco software does not accept Ed25519.

**35. The master key is in Windows Credential Manager or the Linux keyring, not in the TPM.** *Why:* Patina has to run unattended,
and a TPM key is lost with the mainboard or when the TPM is cleared. On a Linux server, `systemd-creds` can use the TPM.

**36. Without a keystore, the key goes into a private file, and Patina says so.** *Why:* WSL and most Linux servers have no
keyring, and refusing to start would push people to weaker workarounds.

**37. The passphrase of a pasted SSH key is not stored.** The key is unlocked once and then encrypted by the vault. *Why:* a
passphrase kept next to its key adds nothing.

**38. A lost key cannot be reset.** Only the recovery file brings it back. *Why:* any other way in would work for a thief too.

## Feedback on the demo (added after 1.0)

**39. Navy and copper are the theme, but status stays green, yellow and red.** Lighter and darker steps of #172749 and #B85D27 are
used where the exact color would be hard to read, mostly in dark mode. *Why:* text has to pass WCAG AA in both themes.

**40. The backup pie goes by the age of the last good backup.** Devices without one get their own gray slice. *Why:* a failed attempt
last night does not make yesterday's backup old. Failures are in the bar chart.

**41. "What is failing?" has two bars, one for backups and one for compliance.** *Why:* one combined bar would not say which of the
two to fix. The number of devices with either problem is below them.

**42. Frameworks are off until chosen.** *Why:* nobody should be told they fail PCI DSS when it does not apply to them.

**43. Control titles are in our own words, and CIS Benchmarks are left out.** *Why:* the ISO, PCI and CIS texts are copyrighted, and the
Benchmarks are licensed. The PCI numbers were checked against v4.0.1. HIPAA uses the rule in force. The change proposed in January
2025 was not final in December 2026.

**44. "Password encryption is on" is not matched to PCI DSS 8.3.2.** *Why:* that requirement asks for strong cryptography, and type 7
can be reversed.

**45. A logo is stored in the database and recognized by its content.** An SVG is served with a policy that blocks scripts. *Why:* the
logo is public on the sign-in page, and it moves with the backup of the data folder.

**46. Patina is under the GNU AGPL v3, not MIT.** The owner's choice, made in December 2026. The package metadata says
`AGPL-3.0-only`, because nothing states that later versions apply. *Effect:* anyone who changes Patina and offers it over a network
has to offer its users the source. Copies taken while it was under MIT keep those terms.

## Feedback after trying real hardware (added after 1.0)

**47. A demo deletes its data at both ends, and there is no option to keep it.** *Why:* people try it with real devices and logins. A
helper process covers a closed window or a crash, and the next start covers a power cut. If the old data cannot be deleted, the
demo does not start.

**48. Real devices are allowed in a demo.** The banner then says how many there are. *Why:* it is the quickest honest trial, and
nothing is kept. Before, the banner claimed that no real device was contacted.

**49. Patina offers to set up the IOS archive, but never does it unasked.** *Why:* it writes to the device's flash and startup config.
It goes through the normal preview.

**50. No "reload in 5 minutes" as a safety net for ASA, AOS-S and OS9.** *Why:* it reboots a working device if Patina itself loses its
network. Leaving the change unsaved gives the same way back, on purpose instead of by surprise.

**51. `Ctrl+R` in an open terminal session goes to the device.** *Why:* IOS and Linux shells use it.

**52. A demo writes down which key is its own, in a small file beside the database.** *Why:* for a moment after a kill, Windows can
refuse to open the database, so the cleanup deleted the data but left the key. The file holds the key's name, never the key.

## Updating from the web page (added in 1.1)

**53. Patina looks for updates once a day, on by default, and never installs one unasked.** *Why:* a tool that holds network logins
should not fall behind on fixes, and the request says nothing about the installation. Updating restarts Patina, so a person picks the
moment. It can be turned off, and a demo never looks.

**54. Only published releases from one fixed address are installed, and only forward.** The address is in the code, not in a setting.
*Why:* whoever could change it could run their own code on the machine that knows every device's login. *Limit:* releases are not
signed, so this trusts GitHub and the owner's account there.

**55. The start script swaps the version, not Patina itself.** *Why:* Windows cannot replace packages that are in use, and something
has to be left running to go back if the new version does not start.

**56. The database is copied before an update and put back if it fails.** *Why:* a new version may convert the database, and the old
one then refuses to open it. The copy is deleted once the new version runs.

**57. Local changes block the update instead of being overwritten.** *Why:* people adjust drivers for their devices.
