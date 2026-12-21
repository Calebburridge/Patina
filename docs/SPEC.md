# Patina build spec

Dec 21, 2026 · @Caleb

## Purpose and scope

Patina is a small web app that runs beside an unmodified Oxidized install. It adds four things Oxidized lacks: login with roles, compliance checks, approved config pushes, and rollback to an earlier saved version. Oxidized stays stock and remains the only component that pulls configs from devices.

Patina is a general-purpose tool, not built for one site. JCHC is its first deployment and serves as the reference environment throughout this spec.

Version 1 pushes to Cisco IOS-XE access switches only. Every other device is read-only: browse, diff and compliance.

## Instructions for Claude Code

- The code lives on GitHub at calebburridge/Patina. Save this spec there as docs/SPEC.md and reference it from CLAUDE.md.
- Nothing site-specific goes in code. Hostnames, IPs, protected devices, email settings, the identity provider and maintenance windows all belong in deployment config or in the Admin UI.
- Treat the Safety requirements section as hard constraints. If one blocks a design choice, stop and ask rather than work around it.
- Build in the order given in Build phases. Meet each phase's acceptance criteria, with passing tests, before starting the next.
- Never connect to a real network device from development, tests or CI. Use mocks or a fake SSH server.
- Don't add vendors, features or dependencies beyond the current phase without asking.
- Keep dependencies few and mainstream, and pin their versions.
- Where this spec is ambiguous, ask. Unresolved items are listed under Open decisions.

## Reference deployment: JCHC

JCHC, a HIPAA-regulated critical access hospital with clinical systems running 24/7, is Patina's first deployment and test site. Its needs set Patina's safety bar. Everything below goes into JCHC's deployment config and its Admin UI settings, never into code.

### People

- Caleb Burridge, Lead IT Administrator: project owner.
- Paige Butler, Scaled Health EO network engineer: code reviewer for the push and change code.
- Kaleb Parsons, IT Support.
- Role assignments at JCHC are made after install. Patina starts with a single local admin account (see Login and roles).

### Platform facts

- Identity: Entra ID, hybrid with on-prem AD jchc.local. Licensing is Microsoft 365 Business Premium plus E3, which includes Entra ID P1, so Conditional Access and assigning groups to apps are available. Entra ID P2 is not available, so the design must not need it.
- Logging: there is no SIEM or SOC. The syslog target is JCHC-NETOPS at 10.150.1.250 on VLAN 150.
- Management network: VLAN 150 (10.150.0.0/23). The app VM lives there.
- Device login: Cisco switches authenticate admins with local accounts (`aaa authentication login default local`). There is no TACACS+ or RADIUS for device admin.
- Backups: Rubrik backs up the VMware VMs.

### Devices

| Device | Platform | Oxidized model | Version 1 access |
|---|---|---|---|
| Access switches (C9200L stacks, 2960s) | Cisco IOS-XE / IOS | ios | Read; push and rollback in Phase 3 |
| SW_Dawg (3650): gateway for VLANs 1, 3, 150, 260 | Cisco IOS-XE | ios | Read only, on JCHC's protected list |
| 4500XMain: old core, being retired | IOS-XE 03.11 | ios | Read only, on JCHC's protected list |
| JC-ISPSW-01/02: ISP switch pair | Cisco | ios | Read only, on JCHC's protected list |
| CS-MDF-33/34: new EX4650 cores | Junos, managed by Juniper Mist | junos | Read only. Mist overwrites CLI changes |
| SW35/36: Dell aggregation pair | Dell, OS unknown (OS10 or OS9) | os10 | Read only; push in a later phase |
| Aruba Instant virtual controller | Aruba Instant | arubainstant | Read only. Being replaced by Mist |
| WatchGuard M390 cluster | Fireware OS | firewareos | Read only |
| Kaycee Clinic FortiGate | FortiOS | fortios | Read only; push in a later phase |
| Ubiquiti NanoBeam bridges | airOS | airos | Read only |
| Monument PA-440s (Epic) | PAN-OS | none | Excluded: owned by Monument |

## Architecture

Patina is a web process and a worker process alongside stock Oxidized. Only the worker holds the write credential, and it talks only to allowlisted switches.

```
 Browser ──TLS 443──> nginx ──localhost──> Patina web ──read──> Oxidized REST API + git repo (read-only)
                                               │
                                            SQLite (shared volume)
                                               │
                                          Patina worker ──SSH (write account)──> allowlisted IOS-XE switches
                                               └──/node/next──> Oxidized
 Oxidized ──SSH (read-only account)──> all devices; commits configs to its git repo
```

(The original spec showed this as a diagram; the sketch above is drawn from the text.)

The worker also asks Oxidized to pull a device again after every push (the line from the worker to Oxidized), so the new config lands in git.

### Components

- **Oxidized (stock):** pulls configs from every device over SSH with a read-only account and commits them to its git repo.
- **oxidized-web extension:** kept only because it provides Oxidized's REST API (`/nodes.json`, `/node/next`), which Patina needs. It isn't published outside the Docker network, so people can't reach its UI.
- **Patina web:** signs users in (local accounts, or single sign-on through OIDC), shows configs and diffs, runs compliance checks, and handles change requests, approvals and Admin settings. It reads Oxidized's repo and API but never writes to them.
- **Patina worker:** runs approved push and rollback jobs one device at a time, using the write account and a revert timer. It's the only process that gets the write secret.
- **nginx:** terminates TLS on 443 and proxies to the web process on localhost. Hostname and certificate are the deployer's choice.
- **SQLite:** stores users, settings, change requests, approvals, compliance results and the audit table. It's shared by web and worker on one Docker volume.
- **External, all configured per deployment:** an OIDC identity provider (optional; Entra ID is the documented one), a syslog server, and email by SMTP or Microsoft Graph.

## Tech stack and repository layout

The app is a server-rendered Python app in Docker, small enough that one network engineer can review it.

| Concern | Choice | Why |
|---|---|---|
| Language | Python 3.12 | Readable for reviewers; the network automation libraries are Python |
| Web framework | FastAPI with Jinja2 templates and HTMX | Server-rendered pages with no JavaScript build step |
| Single sign-on | Authlib, OIDC authorization code flow with PKCE | Works with Entra ID or any standard OIDC provider; no custom auth protocol code |
| Local accounts | argon2id password hashes (argon2-cffi), TOTP (pyotp) | First setup and break-glass access when SSO is down |
| Email | SMTP (relay, password, or OAuth2 XOAUTH2) or Microsoft Graph sendMail; MSAL to get Microsoft tokens | Works where the tenant has turned off basic auth for SMTP |
| Database | SQLite through SQLAlchemy, with Alembic migrations | One file, backed up with the VM; nothing extra to run |
| Reading configs | Oxidized REST API plus a read-only clone of Oxidized's git repo | No changes to Oxidized |
| Merge pushes | Netmiko | Mature, well-tested SSH library for IOS |
| Replace and rollback | NAPALM ios driver (`load_replace_candidate`, `compare_config`, `commit_config`) | Gives a diff before commit |
| IOS compliance parsing | ciscoconfparse2 | Understands parent and child config lines |
| Background jobs | One worker process with a SQLite-backed job table | Pushes run one at a time anyway; no queue service needed |
| Reverse proxy | nginx with TLS | The app listens only on localhost |
| Tests and quality | pytest, ruff, mypy | Standard tooling |

### Repository layout

```
patina/
  CLAUDE.md
  docs/SPEC.md
  docker-compose.yml          # oxidized (+ oxidized-web, internal only), patina, worker, nginx
  config/
    settings.example.yaml
    push_allowlist.example.yaml
    protected_devices.example.yaml
  rules/                      # compliance rules, one YAML file per topic
  app/
    main.py
    cli.py                    # first-run setup: create the local admin
    auth/                     # OIDC and local login, TOTP, roles, sessions
    admin/                    # Admin UI: users, role mapping, maintenance windows
    configs/                  # Oxidized API and git reader, diff, secret masking
    compliance/               # rule loader, engine, scheduler
    changes/                  # change requests, approvals, state machine
    push/                     # safety checks, Netmiko and NAPALM runners
    notify/                   # email via SMTP or Microsoft Graph
    audit/                    # audit table and syslog sender
    templates/
  worker/
  migrations/
  tests/
    fixtures/                 # sample configs with fake secrets, fake Oxidized git repo
```

## Feature requirements

Version 1 has seven features, delivered across three phases. Push and rollback are built last and stay off until the lab tests pass.

### Login and roles (Phase 1)

- There are two ways to sign in: local accounts, and single sign-on through OIDC. Both can be enabled at once.
- First run: the `patina create-admin` command creates the first local Admin. It prompts for a password and enrolls TOTP. Patina has no default username or password.
- Local accounts:
  - Passwords are hashed with argon2id and must be at least 14 characters.
  - TOTP is required on every local account.
  - After 5 failed attempts, the account locks for 15 minutes.
  - The local Admin stays as break-glass access for when SSO is down.
- Single sign-on:
  - Configured per deployment: issuer URL, client ID, and a client secret kept as a Docker secret.
  - Roles come from a configurable claim: `roles` for Entra app roles, `groups` for other providers. Claim values are mapped to Patina roles in the Admin UI.
  - A user with no mapped role can't sign in.
  - MFA for SSO users is the identity provider's job. For Entra, that's a Conditional Access policy.
- Roles:
  - **Viewer:** browse configs, diffs and compliance results.
  - **Operator:** everything a Viewer can do, plus draft change and rollback requests.
  - **Approver:** approve or reject other people's requests, and override the maintenance window.
  - **Admin:** manage users, role mapping, maintenance windows and compliance rules, and use the change-window override.
- Roles are checked on the server for every request. A hidden button is not access control.
- Sessions are stored on the server. They end after 15 minutes idle or 8 hours total, and the cookies are Secure, HttpOnly and SameSite=Lax.
- Every form that changes state has CSRF protection.

### Browse and diff (Phase 1)

- The device list comes from Oxidized's `/nodes.json`: name, model, group, last pull time, and status.
- Each device page shows the current config, version history from git log, and a side-by-side diff of any two versions.
- Secrets are masked whenever a config is shown: enable secrets, user passwords, SNMP communities, keys and pre-shared keys. Masking happens only on display. The stored copy is unchanged, because rollback needs it whole.
- Unmasking takes the Admin role, and every unmask is recorded in the audit log.
- Flag devices whose last successful pull is more than 24 hours old.

### Compliance (Phase 2)

- Rules are YAML files in `rules/`, kept in the app's own git repo so every rule change is reviewed and versioned.
- Rule types:
  - `must_contain` / `must_not_contain`: a regex matched against the config.
  - `ios_parent_child`: for IOS, a parent line that must or must not have a given child line, using ciscoconfparse2.
- A rule can be limited by Oxidized model, group, or a hostname regex.
- Checks run nightly at 02:00 and within 5 minutes of a new commit in the Oxidized repo.
- Results are stored per run. The dashboard shows pass and fail per device and per rule, with history.
- An email goes out only for new failures and for failures that have been fixed, never the full list every night.
- Compliance never changes a device. Automatic fixing is out of scope.

### Change requests and push (Phase 3)

- An Operator creates a request with:
  - the target devices (from the push allowlist only)
  - the config lines to merge
  - the reason and a ticket number
  - the planned start and end, which must fall inside an Admin-defined maintenance window unless an Admin or Approver overrides it
  - the revert timer: 5 minutes by default, adjustable per request within the limits in settings (3 to 15 minutes by default). The approver sees the value.
- Before the request can be submitted, these checks run for each device:
  1. The device is on the allowlist and isn't protected.
  2. The latest Oxidized backup is less than 24 hours old.
  3. The running config matches that backup (drift check).
  4. `archive` is configured, which `configure terminal revert` needs.
- The request records a SHA-256 hash of exactly what will be sent to each device. Execution refuses anything that doesn't match the approved hash.
- An Approver who isn't the requester approves or rejects it, with a comment.
- After approval, the Operator clicks Execute. The maintenance window is checked again at that moment, unless the request has an override. An Admin or Approver can add an override when approving or before execution. The override needs a written reason, and it's saved on the request. For each device, one at a time:
  1. Open SSH with the write account.
  2. Run `configure terminal revert timer <N>`, using the request's timer, and apply the lines.
  3. Open a fresh SSH session and run the post-checks: the device answers, and any interfaces named in the request are up.
  4. If the checks pass, run `configure confirm` and then `write memory`.
  5. If a check fails or the session drops, send nothing more. The revert timer restores the previous config by itself.
  6. Ask Oxidized to pull the device again (`/node/next/<name>`) and record the old and new version IDs.
- The run stops at the first device that fails. The remaining devices are marked skipped.

### Rollback (Phase 3)

- An Operator picks one device and an earlier version from its git history.
- The app prepares a replacement candidate from that version by removing Oxidized's comment headers and any lines Oxidized adds.
- It refuses if that version has secrets removed or masked, because restoring it would wipe credentials.
- NAPALM's `load_replace_candidate` and `compare_config` produce the diff, which is shown in the request.
- The request then follows the same approval and execution rules as a push, using NAPALM `commit_config`. Pre-flight requires the archive to be configured.
- How IOS-XE behaves here must be checked on the lab switch before Phase 3 sign-off (see Testing strategy).

### Audit (all phases)

- These events are written to an append-only `audit_event` table and sent as RFC 5424 syslog to the configured syslog server (at JCHC, 10.150.1.250):
  - sign-in, sign-out and failed sign-in
  - viewing an unmasked config
  - changes to users, role mapping, maintenance windows and rules
  - every change-request state change, including window overrides with their reason
  - each device's push or rollback result, with its output
- Each record holds the time in UTC, the user, the source IP, the event, the device, the change ID, and the result.
- No secret ever appears in the audit log, the app log, or the UI.

### Admin settings (Phases 1 and 3)

- Admins manage these in the UI. They're stored in the database, and every change is audited.
  - Local users: create, disable, reset a password, reset TOTP. The last active Admin can't be disabled.
  - SSO role mapping: claim values to Patina roles.
  - Maintenance windows (Phase 3): named recurring windows (days of the week, start, end, time zone) and one-off windows, each covering all devices or a device group.
- Some settings are deliberately kept out of the UI, so a stolen browser session can't change them: the push allowlist, the protected device list, secrets, and the revert timer limits. They live in files read at startup.

## Safety requirements (non-negotiable)

Every rule below must be enforced on the server and have at least one test that shows it blocking the unsafe case. None of them can be turned off from the UI.

1. **Oxidized stays unmodified.** It uses a read-only device account. Patina never writes to Oxidized's git repo.
2. **The write credential is separate.** One write account, used only by the push worker. It's loaded from a Docker secret at runtime. It never goes in the database, a log, the UI, an error message or git.
3. **Pushes are off by default.** `PUSH_ENABLED=false` is the default and blocks every write path. While it's off, the UI shows a banner saying so.
4. **Devices are denied unless allowlisted.** Only hostnames listed in `config/push_allowlist.yaml` can be pushed to. The allowlist file is only read when the app starts.
5. **Only supported platforms get pushes, enforced in code.** The code allows pushes only to Oxidized models with a tested push driver; in version 1 that's `ios` alone. Every other model is refused, whatever the allowlist says. Adding a model means changing code, which goes through code review.
6. **Each deployment can protect devices.** Hostnames in `config/protected_devices.yaml` are refused even if they're allowlisted, and the file is read only at startup. JCHC's list: SW_Dawg, 4500XMain, CS-MDF-33, CS-MDF-34, JC-ISPSW-01, JC-ISPSW-02.
7. **Two people sign off.** The approver can't be the requester. This is checked against Patina's internal user ID, which is linked to the OIDC `sub` claim or the local account, never against display names.
8. **What's approved is what's sent.** Each device's payload is hashed when the request is submitted, and any mismatch at execution is refused.
9. **One device at a time.** The run stops at the first failure. There's no "all devices" option, and a request can target at most 10 devices.
10. **Every push has a revert timer.** The timer must be within the configured limits. `configure confirm` runs only after post-checks pass from a fresh SSH session. A write that doesn't use a revert timer is refused.
11. **Drift blocks a push.** If the running config differs from the latest Oxidized backup, the push is refused until someone looks at the difference.
12. **Pushes only run in a maintenance window.** The window is checked both when the request is submitted and when it's executed. An Admin or Approver can override the window with a written reason. The override is saved on the request, written to the audit log and sent to syslog. It doesn't send an email alert.
13. **Secrets stay hidden.** They're masked in the UI, and never written to logs or the audit trail.
14. **Network exposure is minimal.** The app listens only on localhost behind nginx, with TLS and HSTS. oxidized-web isn't published outside the Docker network. Patina's only outbound connections are to the configured identity provider, email service and syslog server, to Oxidized, and over SSH to allowlisted devices.
15. **Local accounts are hardened.** There are no default credentials, TOTP is required, and failed sign-ins lock the account. The last active Admin can't be disabled.
16. **No real devices in development or CI.** Tests use mocks or a fake SSH server.

## Configuration files and data model

Settings that must not change from a browser live in YAML files, read once at startup. Admin-managed settings (users, role mapping, maintenance windows) and all request state live in SQLite. Secrets live only in Docker secrets. Each repo file is an `.example` template, and every deployment keeps its own copy outside git.

### config/settings.example.yaml

```yaml
oxidized:
  api_url: http://oxidized:8888          # oxidized-web REST API, internal network only
  repo_path: /data/oxidized/configs.git  # read-only mount
auth:
  local:
    enabled: true
  oidc:
    enabled: false
    issuer: https://login.microsoftonline.com/<tenant-id>/v2.0
    client_id: <app-id>
    client_secret_file: /run/secrets/oidc_client_secret
    redirect_uri: https://<patina-hostname>/auth/callback
    role_claim: roles                    # Entra app roles; "groups" for other providers
syslog:
  host: <syslog-host>
  port: 514
  protocol: udp                          # udp | tcp
email:
  method: graph                          # smtp | graph
  from: patina@<domain>
  to: [<team-address>]
  smtp:
    host: <smtp-host>
    port: 587
    auth: oauth2                         # none | password | oauth2
  oauth2:                                # used by graph, and by smtp when auth is oauth2
    tenant_id: <tenant-id>
    client_id: <app-id>
    client_secret_file: /run/secrets/email_client_secret
compliance:
  nightly_cron: "0 2 * * *"
  poll_minutes: 5
push:                                    # writes stay off until PUSH_ENABLED=true
  revert_timer_default_minutes: 5
  revert_timer_min_minutes: 3
  revert_timer_max_minutes: 15
  max_devices_per_request: 10
  max_backup_age_hours: 24
```

### config/push_allowlist.example.yaml and config/protected_devices.example.yaml

```yaml
# push_allowlist.yaml: hostnames as they appear in Oxidized. Empty until the push pilot.
devices: []

# protected_devices.yaml: never pushed to, even if allowlisted. JCHC example:
devices: [SW_Dawg, 4500XMain, CS-MDF-33, CS-MDF-34, JC-ISPSW-01, JC-ISPSW-02]
```

### Sample rule: rules/logging.yaml

```yaml
- id: log-001
  description: Syslog to JCHC-NETOPS
  severity: high
  applies_to: { models: [ios] }
  type: must_contain
  pattern: '^logging host 10\.150\.1\.250'
- id: vty-001
  description: VTY lines restricted by access-class
  severity: high
  applies_to: { models: [ios] }
  type: ios_parent_child
  parent: '^line vty'
  child: '^ access-class \S+ in'
  expect: present
```

### Database tables

| Table | Key columns |
|---|---|
| user | id, kind (local or oidc), username, oidc_sub, display_name, password_hash, totp_secret (encrypted with a key from a Docker secret), failed_attempts, locked_until, disabled |
| user_role | user_id, role (local users) |
| role_mapping | claim_value, role (SSO users) |
| maintenance_window | id, name, kind (recurring or one_off), days_of_week, start_time, end_time, time_zone, start_at, end_at, device_group, created_by |
| change_request | id, type (merge or rollback), requester_id, reason, ticket, window_start, window_end, maintenance_window_id, window_override_by, window_override_reason, revert_minutes, status, created_at |
| change_target | id, change_id, device, payload, payload_sha256, source_version (rollback only), pre_version, post_version, status, output |
| approval | id, change_id, approver_id, decision, comment, decided_at |
| compliance_run | id, started_at, finished_at, oxidized_commit, rules_commit |
| compliance_result | id, run_id, device, rule_id, passed, detail |
| audit_event | id, ts_utc, actor_id, actor_name, source_ip, event, device, change_id, result, detail. Inserts only; no updates or deletes. |

### Change request states

draft → pending_approval → approved or rejected → executing → completed or failed. An approved request whose window ends without being run becomes expired. Each target device has its own status: pending, succeeded, failed, reverted or skipped.

## Testing strategy

Automated tests prove the logic and the safety rules. A spare Catalyst 9200 in a lab proves real device behaviour before any production push.

### Automated (every commit)

- Unit tests run under pytest. Network calls are always mocked: Netmiko and NAPALM are patched, and Oxidized is replaced by a fake REST server and a temporary git repo.
- Test configs are generated, with fake secrets and hostnames. Never commit a real JCHC config.
- Each of the 16 safety requirements has a test showing it blocks the unsafe case.
- Auth tests use a fake OIDC provider and signed fake tokens: a missing or unmapped role, the wrong issuer, an expired token, and a requester trying to approve their own request. Local-account tests cover a wrong TOTP code, lockout after 5 failures, no default credentials, and refusing to disable the last Admin.
- State-machine tests cover every allowed transition, and confirm that disallowed ones are refused.
- The secret-masking tests run a corpus of IOS, Junos, FortiOS and Fireware lines, and assert that no secret shows up in the rendered HTML or the logs.
- Coverage must be at least 90% on `push/`, `changes/` and `auth/`, and at least 75% overall.
- ruff and `mypy --strict` run on `app/` and must pass.

### Lab validation (before Phase 3 sign-off, on JCHC's spare C9200L, running the production IOS-XE version, 17.15)

- [ ] With archive missing, pre-flight refuses the push.
- [ ] A merge push with the post-check passing gets confirmed and saved.
- [ ] A push that breaks SSH reachability (for example, a bad VTY ACL) reverts on its own once the timer expires.
- [ ] When the session is killed mid-push, the timer still reverts the switch.
- [ ] A manual change on the switch triggers the drift check, which refuses the next push.
- [ ] Rolling back to the previous version gives a running config that matches that version, apart from known volatile lines.
- [ ] After a rollback, Oxidized pulls the device again and the new version shows up.
- [ ] Syslog entries for every step arrive at JCHC-NETOPS.

## Deployment, pilot and rollback

Patina runs on one new Linux VM on VLAN 150, next to Oxidized. Phases 1 and 2 are read-only and can go live during business hours. Phase 3 pushes happen only in maintenance windows.

### Host

- A Linux VM, Ubuntu Server 24.04 LTS at JCHC, with 2 vCPU, 4 GB RAM and 40 GB of disk, on the management network and included in backups.
- Docker Compose runs four services: oxidized (with oxidized-web on the internal network only), patina, patina-worker, nginx.
- The deployer chooses the hostname and the TLS certificate source. Patina has no hardcoded hostname.

### Identity setup

- Run `patina create-admin` to create the first local Admin and enroll TOTP.
- Optional SSO, Entra example: create an app registration with the redirect URI and four app roles, and turn on "Assignment required". Assign groups to the roles, then map the role values in Patina's Admin UI. Add a Conditional Access policy requiring MFA and a compliant device.
- Email, Microsoft 365 example: an app registration with Graph Mail.Send scoped to the Patina mailbox, or SMTP with OAuth2.

### Network prep (needs EO)

- Let the VM reach every device's management IP over SSH (TCP 22), including the Kaycee FortiGate across the IPsec tunnel.
- Add the VM's IP to each device's VTY access-class. Get this wrong and you lose SSH, so have console access ready.
- Allow syslog to 10.150.1.250 and SMTP to the relay.

### Device prep (Phase 3 only, allowlisted switches)

- Configure the archive: `archive` / `path flash:archive` / `write-memory`.
- Create the local write account for Patina, separate from Oxidized's read-only account.
- Turn on command logging (`archive` / `log config` / `logging enable` / `notify syslog`) so every command reaches JCHC-NETOPS.

### Pilot

1. Phase 1 and 2: read-only, for Caleb, Kaleb and Paige, for two weeks. Compare the compliance results with a manual review of three switches.
2. Phase 3: the lab 9200 only, until every lab check passes.
3. Phase 3: one access switch in a non-clinical area, in a maintenance window, with a planned change.
4. Phase 3: the rest of the access layer, added to the allowlist a few switches at a time. Switches serving clinical areas get pushes only in maintenance windows, with downtime procedures ready.

### Rollback of Patina itself

- Set `PUSH_ENABLED=false` and restart: no more writes are possible.
- Stop the patina containers. Oxidized keeps backing up on its own.
- Remove the write account from the devices and disable the SSO app registration.
- Nothing in Patina changes device behaviour on its own. Removing it leaves the network exactly as it was.

## Build phases

There are five phases, built in order. Each one ends with its tests passing and a review by Caleb, plus Paige from Phase 3 on. Push code isn't written until Phase 3.

### Phase 0: Scaffolding

- [ ] Repo, CLAUDE.md, docs/SPEC.md, Docker Compose, CI running ruff, mypy and pytest.
- [ ] Settings loader with validation. The app refuses to start if a setting is missing or invalid.
- [ ] Audit table and syslog sender, with tests.
- [ ] Done when: `docker compose up` serves a health page and CI is green.

### Phase 1: Login and browse

- [ ] `patina create-admin`, local login with TOTP, lockout, and the local user admin pages.
- [ ] Optional OIDC login, the role-claim mapping UI, server-side sessions, CSRF protection.
- [ ] Device list, config view, version history and diff, all from Oxidized's API and git repo.
- [ ] Secret masking, and Admin-only unmask with an audit record.
- [ ] Done when: the auth, masking and audit tests pass, Patina works with local login alone and with SSO turned on, and a Viewer can't reach any page that changes state.

### Phase 2: Compliance

- [ ] Rule loader, both rule types, scoping by model, group and hostname.
- [ ] Nightly and on-commit runs, and the dashboard.
- [ ] Email for new and fixed failures, through SMTP (no auth, password, or OAuth2) or Microsoft Graph, with tokens mocked in tests.
- [ ] Starter rule set: logging host, NTP servers, VTY access-class, no public or private SNMP communities, service password-encryption, login banner, SSH version 2 only. Site-specific values (like the syslog IP) are rule parameters, not hardcoded.
- [ ] Done when: results on the sample configs match the expected fixtures, a rule change shows up in the next run, and both email methods pass their tests.

### Phase 3: Push and rollback (Cisco IOS-XE)

- [ ] Allowlist, the code-level platform check, the protected device list and the kill switch, each with its tests.
- [ ] The maintenance window Admin UI (recurring and one-off), checked when a request is submitted and again when it runs.
- [ ] Change requests, approval, payload hashing, and a per-request revert timer within the configured limits.
- [ ] Netmiko merge runner with revert timer, post-checks, confirm and save.
- [ ] NAPALM rollback runner with candidate cleanup and diff.
- [ ] Telling Oxidized to pull again, and recording the old and new versions.
- [ ] Done when: every safety test passes, the lab validation checklist is complete on the spare C9200L, and Paige has reviewed the `push/` and `changes/` code.

### Phase 4: More vendors (later, separate approval)

- [ ] Dell OS10 merge push.
- [ ] FortiOS push through the FortiOS API or Ansible collection.
- [ ] Each new vendor gets its own lab checklist before it's allowlisted.

## Open decisions and out of scope

One open decision affects version 1: the Dell OS. Hostnames, certificates, role assignments, email details and maintenance windows are left to each deployer and aren't decisions for the spec.

### Open decisions

- [ ] Confirm whether JCHC's SW35/36 run Dell OS10 or OS9, and pick the matching Oxidized model (os10 or ftos). This affects the JCHC deployment and Phase 4.
- [ ] License, and whether calebburridge/Patina will be public or private.

### Decided

- Code repository: GitHub, calebburridge/Patina.
- Lab hardware: JCHC's spare C9200L.
- Revert timer: 5 minutes by default, set per request between 3 and 15 minutes. The limits can be changed in settings.
- oxidized-web: kept only as the REST API backend, never published. People use Patina's UI.
- First account: a local Admin created at install. SSO is optional.
- Email: SMTP (no auth, password or OAuth2) or Microsoft Graph.
- Maintenance windows: managed by Admins in the UI. An Admin or Approver can override one with a written reason, logged to audit and syslog only.
- Hostname and TLS: chosen by each deployer.
- Scaled Health EO has no existing config-management tool to reuse.

### Out of scope for version 1

- Pushes to the EX4650 cores. They're Mist-managed, so any future integration should use the Mist API.
- Pushes to WatchGuard, Aruba Instant (being replaced by Mist) and the Monument PA-440s.
- Golden-config templating and automatic fixing of compliance failures.
- Changing Oxidized itself.
