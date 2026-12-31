# Diagnostics measurement round

The fixed measurement round behind the figures published in
[diagnostics synthesis](../docs/dev/diagnostics-synthesis.md). The same round is
run on every test VM at every version, so the figures of one version can be
compared with the figures of the previous one.

It is not the SigmaHQ clone and it is not the correlation test lot
(`tests/sigma-rules/`): the rules here are written for this round and match what
the payload does.

## Layout

| Path | Role |
|---|---|
| `config.yaml` | Run sigmacatch from this directory; it loads `./rules` and writes `./regression_data`. |
| `rules/<os>/` | The fixed rule set: `windows`, `linux`, `macos`. It includes correlation rules. |
| `regression_data/` | Empty at the start of every run. It is ignored by git; what a round writes stays on the VM. |
| `payload/` | What fires the rules on each VM. sigmacatch does not read it. |

## Rules of the round

- The rule set and the payload are frozen. They change together, and only when
  new telemetry is added.
- A rule has succeeded when the regression data it generated is on disk at the
  end of the run.
- The run is offline, with an empty `regression_data`, so every rule loads.
- The payload ends with a 30 second sleep and then writes the stop file, which
  stops sigmacatch.
- A round is launched only when its preconditions are met: macOS capture
  started, release builds everywhere, the driver loaded on Windows, a non-idle
  Linux VM, a conforming VM configuration.
- Windows and Linux are each measured in two modes: with and without the kernel
  driver on Windows, with and without the eBPF probe on Linux.
- Two or three runs are taken per version and mode. An intruder run is discarded
  and the median of the kept runs is published.

## Running a round

1. Copy this directory to the VM, or clone the repository at the version's tag.
2. Check that `regression_data/` is empty.
3. Start sigmacatch from this directory with `--diagnostics`.
4. Run the payload for the VM's platform.
5. Keep `logs/diagnostics.jsonl` and the list of the files written under
   `regression_data/`.

## macOS

Rules under `rules/macos/`, payload `payload/macos.sh`. A round is complete
when `regression_data/rules/macos/` holds one directory per rule of the first
column below (8 entries) and none for the control rule.

| Rule | Log source | Payload action |
|---|---|---|
| `dg_macos_marker_command` | `process_creation` | `/bin/echo sigmacatch-diag-echo` |
| `dg_macos_exact_image` | `process_creation` | `/usr/bin/true` |
| `dg_macos_tool_from_shell` | `process_creation` | `mkdir` of the work directory, started by the shell |
| `dg_macos_stages_temporal_ordered` | `process_creation` (correlation, `temporal_ordered`) | stage 1 marker, then stage 2 marker |
| `dg_macos_burst_event_count` | `process_creation` (correlation, `event_count`) | three runs of the burst marker |
| `dg_macos_file_created` | `file_event` | creation of `payload.created` (`create` event) |
| `dg_macos_file_deleted` | `file_event` | deletion of `payload.deleted` (`unlink` event) |
| `dg_macos_file_renamed` | `file_rename` | rename of `payload.rename.source` |
| `dg_macos_control_never_fires` | `process_creation` | nothing; must stay active |

The rule files load (`sigmacatch --dry-run` with `filter.product: macos`) and
`regressiondata-check` replays samples of each payload event, including a
negative test for the control rule. On the macOS test VMs (macOS 26 x86_64 and
macOS 27 arm64, 0.13.0, `eslogger` backend, run as root) the round wrote the
8 expected entries and nothing for the control rule, and sigmacatch stopped by
itself on the payload's stop file.

Two facts of the macOS capture matter when a rule is added to this set:

- `file_event` receives both `create` and `unlink` events. A rule that reads
  only the file name matches the creation of a file it wants to see deleted,
  so it must also select the `EventType`.
- Paths are canonical (`/private/tmp/...` for `/tmp/...`), and a file event
  carries neither `CommandLine` nor `ParentImage`.

Not covered yet on macOS: `setuid`, `sudo`, kernel extension load and console
login events, which carry no Sigma category of their own.

## Linux

Rules under `rules/linux/`, payload `payload/linux.sh`. The Linux VM is
measured in two modes. The eBPF probe and the Sysmon-for-Linux tail are
alternative process sources: sigmacatch refuses to run both
(`--inputs` cannot combine `ebpf` and `sysmon`).

| Mode | Build and run | Sources | Entries expected in `regression_data/rules/linux/` |
|---|---|---|---|
| with the eBPF probe | `--features auditd,builtin,ebpf` (nightly), `--inputs auditd,syslog,ebpf`, as root | `auditd`, `syslog`, the eBPF probe | 6 |
| without it | default features, as a regular user | `auditd`, `syslog`, the Sysmon-for-Linux tail (Sysmon is installed on the VM) | 5 |

The rule set counts one control rule, which must stay active in both modes and
write nothing.

| Rule | Source | Payload action |
|---|---|---|
| `dg_linux_auditd_marker_exec` | auditd (`EXECVE` record) | `/bin/echo sigmacatch-diag-echo` |
| `dg_linux_auditd_burst_event_count` | auditd (correlation, `event_count`) | three runs of the burst marker |
| `dg_linux_syslog_marker` | builtin syslog | a `logger` line tagged `sigmacatch-diag` |
| `dg_linux_sysmon_marker_command` | Sysmon schema (`process_creation`) | `/bin/echo sigmacatch-diag-echo` |
| `dg_linux_sysmon_file_created` | Sysmon schema (`file_event`) | creation of `payload.created` |
| `dg_linux_sysmon_loopback_connection` | Sysmon schema (`network_connection`) | a TCP connection to `127.0.0.1:59999` opened by bash |
| `dg_linux_auditd_control_never_fires` | auditd | nothing; must stay active |

The three Sysmon schema rules read the events of the eBPF probe and of
Sysmon-for-Linux alike. Without the probe, only `dg_linux_sysmon_file_created`
stays active: the Sysmon configuration of the VM does not report the creation
of the file. That lower score is expected and must be the same at every
version.

The `session` line of the diagnostics file names the eBPF probe `sysmon`, like
the Sysmon tail, so the mode of a Linux run is not read from `sources`; the
binary records it.

Validated on the AlmaLinux 10 VM with sigmacatch 0.13.0 release: 6/6 entries
with the probe, 5/5 without it, the control rule active in both, sigmacatch
stopped by itself on the payload's stop file. `regressiondata-check` replays
the samples captured on the VM (5/5 and 6/6).

Facts of the Linux capture that matter when a rule is added to this set:

- `Image` differs by source: the probe reports the path as typed (`/bin/echo`),
  Sysmon-for-Linux the resolved path (`/usr/bin/echo`), auditd `exe=` the
  resolved path.
- The syslog line of the payload is written to `/var/log/messages` with its
  tag unchanged.

## Windows

Rules under `rules/windows/`, payload `payload/windows.ps1` (PowerShell 5.1).
Windows is measured in two modes with the same rule set, since the kernel
driver and the ETW process session are alternative process sources. Both modes
need the `etw` feature and an elevated token for the ETW session; the
`driver` feature adds the driver mode.

| Mode | Sources of sigmacatch |
|---|---|
| with the driver | `winevt`, `driver`, `etw` (main session only) |
| without it | `winevt`, `etw` (both sessions) |

The rule set counts one control rule, which must stay active in both modes and
write nothing. It did on every run of the Windows VM.

| Rule | Source | Payload action |
|---|---|---|
| `dg_windows_powershell_start` | Event Log channel `Windows PowerShell` (event 400) | the payload is started with the marker on its command line |
| `dg_windows_marker_command` | Sysmon schema (`process_creation`) | `cmd.exe /c echo sigmacatch-diag-echo` |
| `dg_windows_burst_event_count` | Sysmon schema (correlation, `event_count`) | three runs of the burst marker |
| `dg_windows_file_created` | Sysmon schema (`file_event`) | creation of `payload.created` |
| `dg_windows_loopback_connection` | Sysmon schema (`network_connection`) | a TCP connection to `127.0.0.1:59999` opened by PowerShell |
| `dg_windows_dns_query` | Sysmon schema (`dns_query`) | a query for `sigmacatch-diag.invalid` |
| `dg_windows_registry_value_set` | Sysmon schema (`registry_set`) | a value written under `HKCU\sigmacatch-probe` |
| `dg_windows_control_never_fires` | Sysmon schema (`process_creation`) | nothing; must stay active |

The file creation is reported by the driver only, so `dg_windows_file_created`
stays active without it.

### State on the Windows VM (sigmacatch 0.13.0)

The rules load (`sigmacatch --dry-run` with `filter.product: windows`) and
`regressiondata-check` replays hand-written samples of each payload event
(7/7). A live round on the VM does not yet write every entry, so Windows has
no expected entry count until these three defects of sigmacatch are settled:

- `dg_windows_dns_query`, `dg_windows_registry_value_set` and
  `dg_windows_loopback_connection` (ETW sessions) and `dg_windows_file_created`
  (driver) are written in a live run.
- `dg_windows_marker_command` matches in both modes. With the driver its
  entry is not written: the process creation carries an empty `SystemTime`
  and the EVTX writer refuses it (`malformed SystemTime`).
- `dg_windows_burst_event_count` has not fired on live events yet.
- `dg_windows_powershell_start` is never received live. The Event Log channels
  are read at startup only; event 400 is written when the payload starts,
  after that reading.

A run is clean only on a VM started since the previous payload: at its next
start sigmacatch drains the Event Log channels again and replays the events of
the previous payload (about 44 900 Sysmon and 4 400 `Windows PowerShell`
events were drained), which retires rules on stale events.

Two facts of the Windows capture matter when a rule is added to this set:

- correlation fields read the raw event paths (`Event.EventData.User`), because
  the Windows field-name pipeline maps the names of detection rules only;
- classic PowerShell events are read on the channel named `Windows PowerShell`,
  and their unnamed data elements are joined into the `Data` field;
- paths differ by source: the driver reports NT paths (`\??\C:\...` and
  `\Device\HarddiskVolume...`), the ETW sessions DOS paths, and the registry
  rule reads `TargetObject` under `HKU\<SID>`, not `HKCU`.
