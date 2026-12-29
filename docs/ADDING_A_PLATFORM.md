# Adding a platform

A platform is one YAML file. You do not need to write Python.

Put the file in the `drivers` folder inside Patina's data folder. **Settings > Platforms** shows the exact path. Then select
**Reload driver files** there. Problems with the file are listed on the same page. A file with the same `name` as a built-in
platform replaces it, so you can also use this to adjust one.

**Work on a lab device.** Start with backups only, and leave `restore` out until backups are right.

## An example

This is a complete driver for an invented switch.

```yaml
name: acme_switch            # a-z, 0-9 and _
label: Acme AcmeOS
vendor: Acme
extends: _base               # or cisco_ios, if the CLI is close to IOS

prompts:                     # {host} stands for the device's name, which Patina learns at login
  user: '{host}>'
  privileged: '{host}#'
  config: '{host}\([^)\n]{1,60}\)#'

enable: {command: enable, password: '(?i)password:\s*$', failure: '(?i)access denied'}

paging:
  disable: [terminal length 0]
  more: '--More--[^\n]*$'    # a fallback, in case the device ignores the command above

commands:
  running: [show running-config]
  startup: [show startup-config]    # use [] if there is no such thing

complete:                    # how Patina knows it has the whole config
  method: end_marker
  end: '^end\s*$'
  must_contain: ['(?m)^hostname \S']
  min_lines: 10

config_mode: {enter: configure terminal, exit: end}
save: {command: write memory, expect: '(?i)saved'}

errors:                      # any match means the line was rejected
  - '(?i)^\s*% ?(?:invalid|incomplete|ambiguous|unknown)'
warnings:
  - '^\s*%'

noise:                       # lines that change by themselves
  - '^! Last change at '
secrets:                     # the secret itself must be in (?P<secret>...)
  - '^\s*username \S+ password \d+ (?P<secret>\S+)'
  - '^\s*snmp-server community (?P<secret>\S+)'

facts:
  command: show version
  version: 'AcmeOS Version (\S+)'
  model: '(?m)^Model: (\S+)'
detect: ['AcmeOS']           # text in the login banner or "show version" that identifies it

safety:
  kind: none
  label: No built-in rollback on AcmeOS
  detail: Each line takes effect at once. An unsaved change is lost if the switch reloads.
```

## The parts that matter most

**`complete`** decides whether a backup counts. Choose the strictest method that works:

| Method | Use it when |
|---|---|
| `end_marker` | The config always ends with a fixed line, given in `end` |
| `balanced_braces` | The config is nested in braces, like Junos |
| `double_read` | There is no marker. Patina reads the config twice, and both must match |

`must_contain` lists patterns that are always present. `min_lines` catches near-empty output.

**`errors`** decides whether a push succeeded. Collect real error messages by typing wrong commands in the lab: a wrong keyword,
an unfinished command, a wrong interface, a value out of range. A message you miss is a failure Patina calls a success.

**`secrets`** decides what is masked. Read through a full config and check that nothing sensitive is left, using
**Show secrets** on and off.

**`dangerous`** lists commands that get a warning in the preview.

## Rules for the file

- Patterns are Python regular expressions in single quotes, matched line by line. `(?m)` makes `^` match at each line start
  where a pattern is tested against the whole text, as in `must_contain` and `facts`.
- A key replaces the inherited one. Add `+` to extend a list instead: `errors+:`.
- `_base.yaml` in `patina/drivers` lists every key with its default. The files beside it are the best examples.
- `multiline` describes blocks such as banners that must be sent in one piece.

## Safety nets

| `kind` | Keys | Example |
|---|---|---|
| `timed_revert` | `enter`, `before` or `after_enter` to start the timer, `confirm` or `confirm_config` to keep the change, `abort` to undo at once. Set `abort_waits: true` if only the timer can undo | `cisco_ios`, `aruba_aoscx`, `hpe_comware`, `juniper_junos` |
| `checkpoint` | `before`, `abort`, `confirm` | `cisco_nxos` |
| `transaction` | `staged: true`, `before`, `commit_exec`, `abort` | `dell_os10` |
| `none` | `label`, `detail` | `cisco_asa` |

`{minutes}` and `{name}` are filled in. `requires` is a pattern the config must contain for the safety net to work, and
`requires_hint` is what the user reads if it does not.

## Restore

With `method: delta`, Patina works out the commands that undo the differences. It needs `negate` (such as `'no '`),
`section_exit`, and `overwrite`: patterns for settings where the new line replaces the old one, so no `no` is sent first.
`no_remove` protects lines that must never be removed, such as physical interfaces. Test it in the lab with a config that
exercises every section you use.

## Adding it to Patina itself

Put the file in `patina/drivers`. To test it without hardware, add the device type to `patina_sim`, written from the vendor's
documentation and not from your driver. Then add the type to `ALL_KINDS` in `tests/conftest.py` and an example change to `GOOD`
in `tests/test_devices.py`. The existing tests will then run every fault, push and restore against it.
