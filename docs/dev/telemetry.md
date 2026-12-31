# Telemetry coverage

What sigmacatch captures on each platform, from which source, and what the
state of each event type is at 0.13.0. The per-source pages give the machinery
([Windows](windows/index.md), [Linux](linux/index.md), [macOS](macos/index.md),
[Collectors](collectors/index.md)); this page is the inventory.

Two facts qualify every row below:

- **The Windows Event Log channels are read at startup only.** Whatever is
  written to a channel after that reading is not collected until the next
  start ([#276](https://github.com/frack113/sigmacatch/issues/276)).
- **A rule of the diagnostics measurement round** (`diags/` in the repository)
  fires one marked event on a test VM and its regression data is written when
  the event was captured with the fields the rule expects. An event type marked
  *not exercised* has no such run yet; it does not mean it is missing.

## Sources and modes

| Platform | Source | Cargo feature | Needs | Regression format |
|---|---|---|---|---|
| Windows | Event Log channels | `winevt` (default) | nothing | `.evtx` |
| Windows | native ETW | `etw` | an elevated token | `.evtx` |
| Windows | kernel driver | `driver` (implies `etw`) | the driver service loaded, test-signing | `.evtx` |
| Linux | auditd | `auditd` (default) | read access to `/var/log/audit/audit.log` | `.log` |
| Linux | builtin syslog | `builtin` (default) | read access to the tailed files | `.log` |
| Linux | Sysmon-for-Linux tail | `sysmon` (default) | Sysmon for Linux writing to syslog | `.log` |
| Linux | eBPF probes | `ebpf` | root or `CAP_BPF`+`CAP_PERFMON`, a kernel with BTF | `.json` |
| macOS | Endpoint Security | `macos` | root; the `eslogger` backend works without the Apple entitlement | `.json` |

Windows runs exactly one process source: the kernel driver when its service is
loaded, otherwise the ETW process session. Linux makes the eBPF probe and the
Sysmon tail alternatives in the same way (`--inputs` refuses both together).
The eBPF probe and the Sysmon tail both produce the Sysmon event schema on
Linux, so the same rule matches either.

## Windows

Every event id below is the Sysmon one, with the Sysmon field names. The
event-by-event comparison with Sysmon and the fields that stay absent are in
[Sysmon coverage](windows/coverage.md).

| Event id | Meaning | Source | Exercised by a round at 0.13.0 |
|---|---|---|---|
| 1 | process create | driver, or the ETW process session without the driver | yes: written without the driver; with the driver the sample is refused for an empty `SystemTime` ([#277](https://github.com/frack113/sigmacatch/issues/277)) |
| 5 | process terminate | driver only | no |
| 3, 500 | network connect, listen | ETW main session | 3 only (a loopback TCP connection) |
| 11 | file create | driver only | yes |
| 2, 15, 23, 26, 503 to 506, 509, 510 | file change time, stream hash, delete, rename, ACL, owner, truncate, open for write, write | driver | no |
| 6, 7 | driver load, image load | driver | no |
| 8, 9, 10 | remote thread, raw access read, process access | driver | no |
| 12, 13, 14 | registry create, set, rename | 12 and 13 from the ETW main session, 14 from the driver | 13 only (a value set under `HKCU`) |
| 17, 18 | pipe created, pipe connected | driver | no |
| 19, 20, 21 | WMI filter, consumer, binding | ETW main session | no |
| 22 | DNS query | ETW main session | yes |
| 25, 507, 511 | process tampering, module unload, driver unload | ETW main session | no |
| 29 | executable detected | user mode | no |
| 4, 16, 24, 27, 28, 255 | Sysmon's own status, blocking and error events | none: nothing to report on a host without Sysmon | not applicable |

The Event Log channels add every event a rule names (PowerShell script blocks,
Security logons, System service installs, …) through `winevt`. The diagnostics
round exercises one: event 400 of the `Windows PowerShell` channel. It is
written to the channel when the payload starts, after the startup reading, so
it is not received live (#276).

Two correlations are part of the round's definition; its Windows
`event_count` correlation did not fire on live events at 0.13.0
([#278](https://github.com/frack113/sigmacatch/issues/278)).

Paths and users differ by source:

- the driver reports NT paths (`\??\C:\…` for `Image`,
  `\Device\HarddiskVolume…\…` for `TargetFilename`); the ETW sessions report
  DOS paths (`C:\Windows\…`);
- `User` is `DOMAIN\user` on process and network events, and absent on the
  DNS and file create events;
- registry events name the key under `HKU\<SID>`, not `HKCU`;
- `ProcessGuid`, `LogonGuid` and `IntegrityLevel` outside EID 1 are absent by
  design, and catalog-signed images carry no `Signature`.

## Linux

| Event id | Meaning | Source | Exercised by a round at 0.13.0 |
|---|---|---|---|
| 1, 5 | process create, terminate | eBPF probe, or Sysmon for Linux | 1 only |
| 2 | file change time | eBPF probe | no |
| 3, 500 | network connect, listen | eBPF probe | 3 only |
| 6 | driver or module load | eBPF probe | no |
| 9, 10 | raw access read, process access | eBPF probe | no |
| 11, 23 | file create, file delete | eBPF probe | 11 only; not reported by the Sysmon configuration of the VM |
| 17 | pipe created | eBPF probe | no |
| 22, 508 | DNS query and response | eBPF probe | no |
| 25 | process tampering | eBPF probe | no |
| 501 to 507 | credential and capability change, rename, chmod, chown, truncate, module unload | eBPF probe | no |

The Sysmon schema events carry the Sysmon field names (`Image`,
`CommandLine`, `ParentImage`, `TargetFilename`, `DestinationIp`, …) plus the
namespaces and the cgroup of the process. `Image` is the path as typed by the
caller (`/bin/echo`), where Sysmon for Linux and auditd report the resolved
path (`/usr/bin/echo`).

| Source | Event shape | Fields a rule reads | Exercised |
|---|---|---|---|
| auditd | records grouped by event id | `type` and the record fields (`a0`, `a1`, `argc` for `EXECVE`, `acct`, `res`, `uid`, `auid`, `exe`) | `EXECVE` records and an `event_count` correlation over three of them |
| builtin syslog | one RFC 3164 line per event | `message`, `program`, optional `host`; the Sigma `service` comes from the program tag or the tailed file | a line written with `logger` |

The auditd rules need auditd to log the executions of the payload's user; the
VM's rules do (`-a always,exit -S execve -F key=exec`).

## macOS

The events are flat JSON with the Sigma field names, under `product: macos`.

| Event type | Sigma category | Fields present | Exercised by a round at 0.13.0 |
|---|---|---|---|
| `exec` | `process_creation` | `Image`, `CommandLine`, `ParentImage`, `User`, `ProcessId`, `ParentProcessId`, `UserId` | yes |
| `create`, `unlink` | `file_event` | `Image`, `TargetFilename`, `User`, `ProcessId`; no `CommandLine`, no `ParentImage` | yes, both |
| `rename` | `file_rename` | `Image`, `SourceFilename`, `TargetFilename` | yes |
| `setuid`, `sudo` | none | the event is category-less, the engine fails open | no |
| `kextload` | `driver_load` | `DriverName` | no |
| `login_login` | none | `User`, `UserId` | no |
| `open`, `write` | `file_event` | not subscribed by default: they fire thousands of times per second | no |

The round also exercises a `temporal_ordered` correlation and an `event_count`
correlation on `exec` events; both fire live.

Two facts of the macOS capture:

- paths are canonical (`/private/tmp/…` for `/tmp/…`);
- on every `exec` event `ParentProcessId` equals `ProcessId`; only
  `ParentImage` carries the parent. On file events the field is correct.

## State of the measurement round at 0.13.0

The round, its rule sets and its payloads are in `diags/`; `diags/README.md`
gives the rules of each platform. The count below is the number of rules whose
regression data a live round wrote on the test VMs.

| Platform | Mode | Written | Stays active | Defect that explains a missing entry |
|---|---|---|---|---|
| macOS 26 x86_64, macOS 27 arm64 | `eslogger` backend, root | 8 of 8 | the control rule | none |
| AlmaLinux 10 | eBPF probe, root | 6 of 6 | the control rule | none |
| AlmaLinux 10 | Sysmon tail, regular user | 5 of 5 | the control rule and the file create | none: the Sysmon configuration of the VM does not report the file create |
| Windows 11 | driver and ETW main session, elevated | 4 of 7 | the control rule and the three rules whose entries are missing | process create ([#277](https://github.com/frack113/sigmacatch/issues/277)), correlation ([#278](https://github.com/frack113/sigmacatch/issues/278)), PowerShell channel event ([#276](https://github.com/frack113/sigmacatch/issues/276)) |
| Windows 11 | ETW process and main sessions, elevated | 4 of 6 at least, live | the control rule, the file create and the PowerShell start | the PowerShell channel event is never received live (#276); the file create is reported by the driver only |

A Windows round is clean only on a VM started since the previous payload: at
its next start sigmacatch reads the Event Log channels again and evaluates the
previous payload's events. The driver service cannot be stopped once loaded;
the VM has to be restarted to leave driver mode.

Two more findings of these runs are tracked:
`regression.files_written` omits the files of the correlation entry
([#279](https://github.com/frack113/sigmacatch/issues/279)), and the `session`
line of the diagnostics file names the eBPF probe `sysmon`, like the Sysmon
tail, so the mode of a Linux run is not read from `sources`.

## Not exercised by any round

- Windows: process terminate, file change, delete, rename, ACL, owner,
  truncate, open for write and write; driver and image load; remote thread,
  raw access read and process access; pipes; WMI; network listen; module and
  driver unload; executable detected.
- Linux: process terminate, file change, network listen, module load, raw
  access read, process access, file delete, pipes, DNS, process tampering and
  the 501 to 507 extensions.
- macOS: privilege changes (`setuid`, `sudo`), kernel extension load, console
  login.
- Everywhere: any correlation type other than `event_count` and
  `temporal_ordered`. `tests/sigma-rules/` exercises the other types with
  committed samples.
