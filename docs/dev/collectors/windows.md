# Windows collector: channels + one process source

Windows always collects the **Event Log channels** resolved from the loaded
rules (`sigmacatch-input-winevt`, feature `winevt`). Everything richer comes from
exactly one *process source*, so an activity is never reported twice:

- **Kernel driver (`driver`, implies `etw`)** — preferred when the
  `sigmacatch` service is loaded and answers the current wire-protocol version
  on `\\.\sigmacatch`. It owns process, file, registry-rename, image, pipe and
  thread events (`PsSetCreateProcessNotifyRoutineEx`,
  `PsSetLoadImageNotifyRoutine`, `PsSetCreateThreadNotifyRoutine`,
  `ObRegisterCallbacks`, a minifilter and `CmRegisterCallbackEx`), with exact
  creation-time command lines and race-free file paths.
- **Native ETW (`etw`)** — the fallback with no driver: two realtime sessions
  (`Kernel-Process` with small buffers for process latency, the burst-tolerant
  main session for network, registry, file and DNS). `ProcessStart` is delivered
  and is the creation trigger, but `Kernel-Process` never carries the command
  line or the user, so both are read from the live process (8 KiB
  `NtQueryInformationProcess`, token) and a 50 ms Toolhelp poller covers the
  processes whose records never arrived. EID 5 is not produced on this path.
- **Channels only (`winevt` alone)** — the default build: no Sysmon-schema
  process telemetry, only what the Event Log already contains.

When the driver is loaded, the ETW main session still runs
(`EventCollector::main_only`) because network connections, DNS, WMI, registry
create/set and image/driver unload are only observable in user mode; it no
longer starts the process session.

The rendered events are Sysmon-**schema** — Sysmon EventIDs and field names,
plus the sigmacatch extension ids Sysmon does not define (503-506 for
rename/ACL/owner/truncate, 507 module unload, 509-511 for the kernel sensor and
driver unload) — but
published under the `sigmacatch` provider and the `sigmacatch/Operational`
channel, which `CHANNEL_TO_SERVICE` in
`crates/common/core/src/exchange/logsource_tables.rs` maps to `service: sysmon`, so
the stock Sysmon rules match unchanged. They carry no `EventRecordID`, which is
what makes the EVTX format take the pure-Rust writer instead of `EvtExportLog`
(the channel does not exist in the Event Log). Each input crate owns its gates;
`crates/sigmacatch/src/orchestrators/mod.rs` only aliases them, and the orchestrator is
`crates/sigmacatch/src/orchestrators/windows.rs`: its `CollectorKind::mode()`
names `windows winevt` without the `etw` feature, `windows winevt+etw` with ETW
and no loaded driver, and `windows winevt+driver+etw` when the sensor is loaded.
The selection table is the pure `select_sources()` in
`windows_selection.rs`.

The ETW path needs an **elevated token** (`SeSystemProfilePrivilege`); without
it the source fails with a warning and the channels keep running. The driver
path only needs the device to be openable — when it is not, the collector
quietly falls back to ETW.

Internals: [Windows telemetry](../windows/index.md) (driver, ETW, coverage).

## Windows logsource and PowerShell categories

Windows rules are constrained by the `1_win_logsource.yml` pipeline (`add_condition` on
EventIDs + `change_logsource` to the service): the PowerShell categories are bounded to
their EventIDs — `ps_module` (4103), `ps_script` (4104) → `service: powershell`;
`ps_classic_start` (400), `ps_classic_provider_start` (600) and `ps_classic_script` (800) →
`service: powershell-classic`. Without a `category` field injected on the event, rsigma's
`LogSourceExtractor` evaluates every event fail-open against all rules.

Classic PowerShell events (400/600/800 …) emit `<Data>` elements **without** a `Name`
attribute: the parser exposes them under positional keys (`Data0`, `Data1`, …).
`inject_logsource_fields_for` joins them into `Event.EventData.Data` of the detection view,
the path the `2_win_field_name.yml` pipeline maps the generic Sigma `Data` field to, for the
three classic categories — `ps_classic_start` (400), `ps_classic_provider_start` (600) and
`ps_classic_script` (800) — so `Data|contains` matches.
