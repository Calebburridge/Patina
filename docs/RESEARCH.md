# Research: what the best NCM tools do, and what Patina does about it

Compiled December 2026. **How to read the evidence:** cells marked **(?)** could not be
confirmed from a page we were able to open. A **(?)** means "not confirmed", not "absent".

Limits of this research:

- Reddit refuses automated access, so r/networking could not be read. Nothing here is attributed to it.
- G2, Capterra and TrustRadius returned HTTP 403 when opened. Points citing them rest on search-result
  extracts, and are marked *(extract)*.
- The SolarWinds and ManageEngine manuals moved or returned an index only, so those columns use product
  and datasheet pages. No commercial product was installed and tried.

## 1. Feature comparison

| Capability | ManageEngine NCM | SolarWinds NCM | rConfig v8 | Unimus | Oxidized | RANCID | BackBox (Kilter) | Catalyst Center |
|---|---|---|---|---|---|---|---|---|
| Scheduled and on-demand backup | Yes [1] | Yes [4] | Yes, all editions [7] | Yes [9] | Yes [10] | Scheduled [11] | Yes [12] | Cisco archive [13] |
| Running vs startup compare | (?) | (?) | (?) | (?) | (?) | (?) | (?) | Yes [13] |
| Side-by-side diff | Comparison [1] | Yes [5] | Side by side and inline [8] | Graphical [9] | Via Git/API [10] | Emailed diffs [11] | (?) | (?) |
| Editable noise filters | (?) | Yes, ignore lines [6] | Regex exclusions [8] | Change filters [9] | In model code (?) | In parser code (?) | (?) | (?) |
| Config push | Configlets [1] | Change templates [4] | Paid tiers [7] | Mass push [9] | No [10] | No [11] | Automations [12] | Templates (?) |
| Restore | Rollback [1] | (?) | Paid tiers [7] | (?) | No (?) | No (?) | Yes [12] | (?) |
| Config search | (?) | (?) | Yes, all editions [7] | Yes, saved searches [9] | (?) | External viewer [11] | (?) | (?) |
| Compliance | CIS, PCI, HIPAA, SOX [1] | DISA STIG, PCI, SOX, HIPAA [4] | Paid tiers [7] | Rules engine [9] | No (?) | No (?) | Higher tier [12] | Intent deviation [13] |
| Real-time change trigger | Syslog listener [1] | Syslog and SNMP [4] | SNMP trap, paid [7] | Method (?) | Syslog hook [10] | No [11] | (?) | Yes [13] |
| In-app terminal | (?) | (?) | (?) | Yes [9] | No (?) | No (?) | Device access, higher tier [12] | (?) |
| Change approval | Yes (?) | Yes [4] | Announced, not shipped [7] | (?) | No | No | (?) | (?) |
| Add a platform without coding | Templates [2] | Device templates [4] | (?) | (?) | Ruby model | Perl | (?) | No (?) |
| Free or open source | No | No | Core tier [7] | No (?) | Apache-2.0 [10] | Free [11] | No | No |

**Patina v1** covers every row except change approval (see "Later").

## 2. What users praise

1. **One central place** for every config, easy to retrieve in an outage. SolarWinds [14].
2. **Bulk push and scheduled backup** that remove repetitive logins. SolarWinds [14].
3. **Change monitoring** tied to backups. SolarWinds [14].
4. **Compliance across sites** with ready-made reports. SolarWinds [14].
5. **Easy setup** relative to larger suites. Unimus, via a comparison site [15] *(extract)*.
6. **Simple change history** from Git output. Oxidized [10].

## 3. What users complain about, and Patina's answer

| Complaint | Where | What Patina does |
|---|---|---|
| Configs stored **partially** when a prompt regex matches too early or output stalls | Oxidized issues [16][17][18] and troubleshooting guide [19] | The prompt is learned per session and matched exactly. Each driver declares a completeness check (end marker, balanced braces, or two matching reads). A capture that fails is a failed backup and is never stored. A sharp shrink triggers a second read. |
| **False "changed" alerts** because a date line moves every day | THWACK [6] | Noise filters per platform, editable in the UI. The raw text is still stored. |
| "Only save changed configs" saves identical copies | THWACK [20] | A new version is stored only when the filtered text differs. Otherwise "last verified" moves forward. |
| **Jobs hang** or never finish; one setting took a job from 30 minutes to 8 hours | PeerSpot [21], THWACK [22] | Bounded parallel workers, a silence timeout and a hard limit for each device. One dead device costs one slot. |
| Scheduled jobs silently not running | THWACK [22] | The first screen shows stale backups by age, not just failed jobs. Missed schedules run once at startup. |
| **Vague errors** ("connection refused", "timeout"), stale error logs | PeerSpot [21] | Every error names the user, address, stage and next step. A device's error clears on the next success. |
| Change detection misses devices whose syslog was never set up | THWACK [23] | Detection works from scheduled backups with no device setup. The syslog trigger is an optional extra. |
| Dated UI, clumsy node search, weak compliance views | PeerSpot [21] | One search box over name, address, site, tag, model and version. Compliance shows the failing device and lines. |
| **Windows only**, plus Windows Server and SQL Server licences | PeerSpot [14][21] | Runs on Windows and Linux/WSL with Python only. Storage is an embedded SQLite file. |
| Bulk change needs regex and scripting skill | PeerSpot [21] | Plain commands with `{{ variables }}` and a per-device preview. |
| Narrow vendor support, slow to extend | PeerSpot [14], G2 *(extract)* | A platform is one YAML file dropped into a folder. |
| Core functions behind paid tiers | rConfig comparison page [7] | AGPL v3 licence, no tiers. |
| Hard to deploy | PeerSpot *(extract)*, G2 *(extract)* | One command from clone to a running demo. |
| Maintainer shortage | Oxidized README [10] | A real risk for Patina too. Drivers are data, and the simulator lets anyone test a change without hardware. |

## 4. Platform safety nets

| Platform | Mechanism | Confidence |
|---|---|---|
| Junos | `commit check`, `commit confirmed N` | Well-known vendor workflow |
| IOS / IOS-XE | `configure terminal revert timer N`, then `configure confirm`. Needs `archive` with a `path`. Users report the timer not firing on some releases [24] | Partly confirmed. Patina warns that it varies by release |
| AOS-CX | `checkpoint auto N`, then `checkpoint auto confirm` [25]. An older release failed to revert after the admin session dropped [26] | Confirmed from community copies of the manual |
| Comware 7 | `configuration commit delay N`, then `configuration commit` [27][28] | Confirmed |
| NX-OS | `checkpoint` and `rollback running-config`. No timed revert was confirmed | Partly confirmed |
| Dell OS10 | `start transaction`, `commit`, `discard` [29]. No confirmed-commit was found | Confirmed |
| ASA, AOS-S, Dell OS9 | None that Patina relies on | The UI says so |

## 5. Building blocks

| Library | Licence | Decision |
|---|---|---|
| AsyncSSH | EPL-2.0 or GPL-2.0+ | **Used**, unmodified. One asyncio library gives both the client and the simulator's server, with legacy algorithms available as opt-in |
| Netmiko | MIT, on Paramiko (LGPL) | Studied, not used. Platform behaviour is Python classes, so users could not add a platform as data. One thread per session |
| Scrapli | MIT | Studied, not used. Core platforms match NAPALM's smaller set [30] |
| NAPALM | Apache-2.0 | Studied, not used. Config replace often relies on file transfer, and covers a subset of the platforms needed |
| ntc-templates | Apache-2.0 | Not needed. Patina reads four facts per device, with one regex each |
| xterm.js | MIT | **Used** for the terminal |
| Preact + htm | MIT / Apache-2.0 | **Used**. Shipped as files, so no Node.js or build step |
| FastAPI, Uvicorn, SQLite | MIT / BSD / public domain | **Used** |

## 6. v1 feature list

**Must (all in v1).** Inventory with groups, tags, sites, CSV and range-limited discovery. Backups on
demand and on schedule with validation, retention and running/startup comparison. Diffs between any two
configs. Push, templates and variables with preview, canary, batches and thresholds. Restore. SSH and
Telnet terminal. Config search. Compliance. Email and webhook alerts. Users, roles and audit.

**Should (in v1).** Syslog-triggered backup. Baselines. Pinned versions. A re-login check after each
change, before it is confirmed. Dangerous-command warnings. Pause after canary. Secret-change tags in
masked diffs. Compliance rule to push handoff.

**Later (not in v1).** Two-person approval. Git export. SNMP polling and traps. Firmware upgrades. SSO,
LDAP and MFA. API tokens. NETCONF, RESTCONF and vendor APIs. Vulnerability matching. Distributed pollers.
Prebuilt regulatory policy packs.

## Sources

1. https://info.manageengine.com/network-configuration-manager/NCM-datasheet-2024.pdf *(extract)*
2. https://www.manageengine.com/network-configuration-manager/ncm.html *(extract)*
3. https://www.manageengine.com/network-configuration-manager/help.html (index only)
4. https://www.solarwinds.com/topics/network-change-management and https://www.solarwinds.com/network-configuration-manager/use-cases/network-device-manager *(extract)*
5. https://controlmonkey.io/resource/network-configuration-backup-solutions/ (a vendor's blog, *extract*)
6. https://thwack.solarwinds.com/discussion/104258/nightly-config-ncm-backup-issue *(extract)*
7. https://www.rconfig.com/pricing/comparison
8. https://v8coredocs.rconfig.com/getting-started/features-roadmap/
9. https://unimus.net/features.html
10. https://github.com/ytti/oxidized
11. https://shrubbery.net/rancid/
12. https://backbox.com/platform/
13. https://www.cisco.com/c/en/us/customer-success/video/webinar/stay-secure-ensuring-network-compliance-with-catalyst-center.html and https://community.cisco.com/t5/cisco-catalyst-center/dnac-compliance-question/td-p/4445464 *(extract)*
14. https://peerspot.com/products/solarwinds-network-configuration-manager-pros-and-cons
15. https://alternativeto.net/software/unimus *(extract)*
16. https://github.com/ytti/oxidized/issues/2941
17. https://github.com/ytti/oxidized/issues/2957
18. https://github.com/ytti/oxidized/issues/1100
19. https://github.com/ytti/oxidized/blob/master/docs/Troubleshooting.md
20. https://thwack.solarwinds.com/products/network-configuration-manager-ncm/f/forum/26621/saving-changed-configs-only *(extract)*
21. https://www.peerspot.com/questions/what-needs-improvement-with-solarwinds-network-configuration-manager
22. https://thwack.solarwinds.com/products/network-configuration-manager-ncm/f/forum/52899/configurations-not-being-backed-up/91069 and related NCM 7.5 threads *(extract)*
23. https://thwack.solarwinds.com/products/network-configuration-manager-ncm/f/forum/54955/when-config-change-will-do-auto-backup *(extract)*
24. https://community.cisco.com/t5/network-management/configure-replace-timer-conf-t-revert-timer/m-p/1826438 *(extract)*
25. https://airheads.hpe.com/discussion/arubaos-cx-configuration-checkpoints-and-auto-rollback *(extract)*
26. https://community.arubanetworks.com/discussion/aos-cx-8320-checkpoint-auto-minutes-failure-after-admin-disconnect *(extract)*
27. https://community.hpe.com/t5/comware-based/force-rollback-after-quot-config-commit-delay-quot-command/m-p/7097164 *(extract)*
28. https://abouthpnetworking.com/2016/11/23/comware7-configuration-commit-delay/ *(extract)*
29. https://www.dell.com/support/kbdoc/en-ca/000120163/dell-emc-networking-os10-how-to-use-based-configuration-mode *(extract)*
30. https://packetcoders.io/netmiko-vs-scrapli/ *(extract)*
