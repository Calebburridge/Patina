# Progress against the brief

Re-read this and CLAUDE.md after any break.

## Foundations
- [x] Push access to GitHub, SHA-256 checkout in Actions
- [x] Research (docs/RESEARCH.md)
- [x] Simulator: 11 platforms, SSH + Telnet, state, 17 faults
- [x] Drivers: IOS, IOS-XE/9800, NX-OS, ASA, Junos, AOS-CX, AOS-S, Comware, OS10, OS9, generic
- [x] Session engine, capture validation, push with safety nets, restore

## Must-haves
- [x] Inventory, CSV, discovery
- [x] Backups on demand and scheduled, startup compare, retention
- [x] Diffs
- [x] Push: preview, confirm, canary, batches, threshold, after-backup
- [x] Restore
- [x] Terminal
- [x] Config search
- [x] Compliance
- [x] Change alerts: email, webhook
- [x] Users, roles, audit
- [x] Security: encryption, masking, host keys, localhost, first-run admin
- [x] UI: light/dark, shortcuts, empty/loading/error states

## Delivery
- [x] Tests and CI on Windows and Linux
- [x] README, DECISIONS, docs/
- [x] Pass 1, Pass 2, Pass 3 in docs/VERIFICATION.md
- [x] PR open

## After 1.0

- [x] 1.0 merged into `main` (pull request 1)
- [x] Credential hardening: key in the system's keystore, passwords decrypted only for the login and wiped, SSH keys preferred,
      recovery file (merged, pull request 2)
- [x] Feedback on the demo (merged, pull request 3): navy and copper theme, company logo and name, backup pie, changes list, health
      bars, New job, compliance frameworks
- [x] Feedback after real hardware (branch `build/feedback-2`): demos leave nothing behind, add a group or credential while adding a
      device, reconnect with Ctrl+R, safety net setup and undo
- [x] 1.0.0 and 1.0.1 released. 1.0.1: a terminal that cannot connect says why
- [x] Backups and the terminal used on real Cisco, Dell EMC and Juniper devices
- [ ] Pushes, restores and safety nets on real devices
- [x] 1.1.0 (branch `build/updates`): daily check for a new release, and updating from Settings
