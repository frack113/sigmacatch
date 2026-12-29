# Sysmon vs sigmacatch

What sigmacatch reports, compared with Sysmon, on a host where **Sysmon is not
installed**. The two produce the same EventIDs and the same field names, so the
stock SigmaHQ Sysmon rules match unchanged; only the provenance differs:

| | Sysmon | sigmacatch |
|---|---|---|
| Provider | `Microsoft-Windows-Sysmon` | `sigmacatch` |
| Channel | `Microsoft-Windows-Sysmon/Operational` | `sigmacatch/Operational` |
| Service (Sigma `service:`) | `sysmon` | `sysmon` (same resolution) |
| Kernel driver | `SysmonDrv` | `sigmacatch` (minifilter + notify routines + registry callback) |
| User-mode sources | — | ETW (`Kernel-Network`, `Kernel-Registry`, `Kernel-Process`, `DNS-Client`, `WMI-Activity`) |
| Event Log channels | — | all Windows channels (PowerShell, Security, System, …) |

Every "✅" below was produced and read back on the Windows 11 test VM during
0.12.0 development; the method is the same for all of them — a Rust ETW probe
for the user-mode path and a kernel-sensor probe for the kernel path, plus one
end-to-end run through the detector for the field predicates (`match_count:
1`). The corpus counts are from the SigmaHQ checkout
`e1471b4cc` (2026-12-13): 3806 rule YAML files, 3803 of them parsed
(`rules-compliance` is excluded).

## Sysmon Event IDs

| EID | Sysmon event | Sigma category | sigmacatch source | State | Missing vs Sysmon |
|---|---|---|---|---|---|
| 1 | ProcessCreate | `process_creation` | driver `PsSetCreateProcessNotifyRoutineEx` | ✅ | `ProcessGuid`, `ParentProcessGuid`, version/company fields, `LogonGuid`/`LogonId`, `TerminalSessionId`; `Hashes` is SHA1+SHA256+MD5+IMPHASH of the image |
| 2 | FileCreateTime | `file_change` | driver `IRP_MJ_SET_INFORMATION`/`FileBasicInformation` | ✅ | `ProcessGuid` |
| 3 | NetworkConnect | `network_connection` | ETW `Kernel-Network` 12 / 42 | ✅ | `ProcessGuid`; `DestinationHostname` is filled from the session's own DNS answers |
| 4 | SysmonServiceStateChanged | `sysmon_status` | — | ❌ | nothing to report: it describes Sysmon itself |
| 5 | ProcessTerminate | `process_termination` | driver process notify (exit path) | ✅ | `ProcessGuid` |
| 6 | DriverLoad | `driver_load` | driver `PsSetLoadImageNotifyRoutine` (`SystemModeImage`) | ✅ | `Signature` (name) is absent for catalog-signed binaries — see below |
| 7 | ImageLoad | `image_load` | driver `PsSetLoadImageNotifyRoutine` | ✅ | `ProcessGuid`; `Signature` absent for catalog-signed binaries |
| 8 | CreateRemoteThread | `create_remote_thread` | driver `PsSetCreateThreadNotifyRoutine` | ✅ | `SourceProcessGuid`/`TargetProcessGuid`, `StartAddress`, `StartModule`, `StartFunction` (not reachable from the callback) |
| 9 | RawAccessRead | `raw_access_thread` | driver `IRP_MJ_READ` on an unnamed file object | ✅ | `ProcessGuid` |
| 10 | ProcessAccess | `process_access` | driver `ObRegisterCallbacks` | ✅ | `SourceProcessGuid`/`TargetProcessGuid`, `SourceThreadId`, `CallTrace` |
| 11 | FileCreate | `file_event` | driver minifilter `IRP_MJ_CREATE` | ✅ | `ProcessGuid` |
| 12 | CreateKey / DeleteKey | `registry_event` (`registry_add`) | ETW `Kernel-Registry` 1/2/3 | ✅ | `ProcessGuid` |
| 13 | SetValue / DeleteValue | `registry_event` (`registry_set`) | ETW `Kernel-Registry` 5/6 | ✅ | `ProcessGuid`; `Details` is the value data (needs the undocumented `CapturedData` request) |
| 14 | RenameKey | `registry_event` (`registry_rename`) | driver `CmRegisterCallbackEx`/`RegNtPreRenameKey` | ✅ | `ProcessGuid` |
| 15 | FileCreateStreamHash | `create_stream_hash` | driver minifilter (name carries `:stream`) | ✅ | `ProcessGuid`; `Hash` is SHA1 of the first 16 MiB |
| 16 | ServiceConfigurationChange | `sysmon_status` | — | ❌ | nothing to report: it is Sysmon's own config change |
| 17 | PipeCreated | `pipe_created` | driver `IRP_MJ_CREATE_NAMED_PIPE` | ✅ | `ProcessGuid` |
| 18 | PipeConnected | `pipe_created` | driver minifilter create on the NPFS volume | ✅ | `ProcessGuid` |
| 19 | WmiEventFilter | `wmi_event` | ETW `WMI-Activity` 5858 | ⚠️ | `Query`, `ProcessGuid` — `Name`, `EventNamespace`, `Operation`, `User` are present |
| 20 | WmiEventConsumer | `wmi_event` | ETW `WMI-Activity` 5858 | ⚠️ | `Type`, `Destination`, `ProcessGuid` — `Name`, `EventNamespace`, `Operation`, `User` are present |
| 21 | WmiEventConsumerToFilter | `wmi_event` | ETW `WMI-Activity` 5858 | ✅ | `ProcessGuid`; `Consumer` and `Filter` are present |
| 22 | DnsQuery | `dns_query` | ETW `DNS-Client` 3008 | ✅ | `ProcessGuid`, `User` |
| 23 | FileDelete | `file_delete` | driver minifilter disposition (13/64) | ✅ | `ProcessGuid`, `IsExecutable`, `Archived`; `Hashes` is best effort — see below |
| 24 | ClipboardCapture | `clipboard_capture` | — | ❌ | no public ETW provider nor documented kernel hook |
| 25 | ProcessTampering | `process_tampering` | ETW `Kernel-Process` 6, when the unloaded image is the process's own and it is still running | ✅ | `ProcessGuid`; only `Type=ImageUnloaded` (no herpaderping) |
| 26 | FileDeleteDetected | `file_delete_detected` | driver, the same disposition that reports 23 | ✅ | `IsExecutable`, `Archived`, `ProcessGuid`; `Hashes` is best effort, same as 23 — no archive is kept, so 23 and 26 carry the same shape |
| 27 | FileBlockExecutable | `file_block_executable` | — | ❌ | Sysmon's own blocking feature |
| 28 | FileBlockShredding | `file_block_shredding` | — | ❌ | Sysmon's own blocking feature |
| 29 | FileExecutableDetected | `file_executable_detected` | user mode, ~300 ms after a created file, when it starts with `MZ` | ✅ | `ProcessGuid`; `Hashes` over the first 16 MiB, `TargetFilename`/`Image` present |
| 255 | SysmonError | `sysmon_error` | — | ❌ | nothing to report: Sysmon's own error stream |

## sigmacatch extensions (Sysmon has no such IDs)

| EID | Meaning | Source | State |
|---|---|---|---|
| 500 | network listen | ETW `Kernel-Network` 15 (accept) | ✅ emitted on **accept**, not on `listen()` (the provider has no listen event) |
| 501 | credential change | — | Linux only (`setuid`); no Windows equivalent |
| 502 | capability change | — | Linux only (capabilities); no Windows equivalent |
| 503 | file rename | driver minifilter rename pre-op | ✅ `SourceFilename` + `TargetFilename` |
| 504 | file chmod (ACL) | driver `IRP_MJ_SET_SECURITY` (`DACL`) | ✅ |
| 505 | file chown (owner) | driver `IRP_MJ_SET_SECURITY` (`OWNER`) | ✅ |
| 506 | file truncate | driver `FileEndOfFileInformation` | ✅ includes `Size` |
| 507 | module unload | ETW `Kernel-Process` 6 (`ImageUnload`) | ✅ `ModuleName` |
| 508 | DNS response | — | ❌ 3008 is already EID 22; its `QueryStatus` is a Win32 error where this extension carries the DNS RCODE |
| 509 | file open for write | driver minifilter create post-op, `FILE_OPENED` + `DesiredAccess` | ✅ best effort: write/append opens only, 64 events/s |
| 510 | file write | driver minifilter `IRP_MJ_WRITE`, uncached only | ⚠️ best effort: one report per file per second, 32 events/s; cached writes are invisible |
| 511 | driver unload | ETW `Kernel-Process` 6, record with `ProcessID=0` | ✅ `ModuleName` (measured on `bindflt.sys`) |

## Fields that are absent everywhere

These are structural, not per-event, and rules that depend on them will not
match on a sigmacatch host:

- **`ProcessGuid`** — every event carries `ProcessId` and `Image`, never a
  per-process GUID. Pivoting on `ProcessGuid` is impossible; `ProcessId` +
  `Image` + `UtcTime` is the equivalent. No rule of the 3806 YAML files in
  the SigmaHQ tree (`e1471b4cc`) reads the field, so nothing in the corpus
  depends on it.
- **`Hashes`** — present on 1, 6, 7 (computed once per image path and cached)
  and on 23/26 when the content is still readable, which it usually is because
  the disposition is reported in the pre-operation; an unreadable file leaves the
  field out. The value is `SHA1/SHA256/MD5/IMPHASH` computed in user mode from the
  file on disk, first 16 MiB. EID 15 (`Hash`) and 29 (`Hashes`) are narrower: one
  SHA1 pass, no PE parse.
- **Authenticode** — `Signed` and `SignatureStatus` on 6/7 come from
  `WinVerifyTrust`, with a second pass through the security catalogs (most
  Windows binaries are catalog-signed, and reporting them as unsigned would be
  exactly what the "unsigned binary" rules look for). `Signature` (the signer
  display name) is read from the *embedded* signature, so it is present for
  embedded-signed images and absent for catalog-signed ones.
- **`User` / `LogonId` / `IntegrityLevel`** — `User` is present on 1, 3, 5, 7
  and 500; `LogonId`/`LogonGuid` and `IntegrityLevel` outside EID 1 are absent.
- **Version fields** (`FileVersion`, `Description`, `Product`, `Company`,
  `OriginalFileName`) come from the PE version resource and are present on
  EID 7.

## EDR-Telemetry categories

The [EDR Telemetry](https://www.edr-telemetry.com/telemetry-categories) project
compares EDR agents on 57 Windows telemetry categories. What sigmacatch covers
of that list, including the categories Sysmon itself does **not** produce:

| Category (sub-category) | Sysmon | sigmacatch |
|---|---|---|
| Process creation / termination / access | ✅ | EID 1 / 5 / 10 |
| Image/library loaded | ✅ | EID 7 |
| Remote thread creation | ✅ | EID 8 |
| Process tampering | ✅ | EID 25 (`Type=ImageUnloaded`) |
| Win32 API telemetry | ❌ | ❌ — ETW-TI requires a PPL/ELAM producer |
| Process call stacks | ✅ | ❌ — no kernel stack walking |
| File creation / deletion | ✅ | EID 11 / 23 + 26 |
| File renaming | ❌ | EID 503 |
| File opened | ❌ | ⚠️ EID 509, write/append opens only |
| File modification | ❌ | ⚠️ EID 510 (uncached writes) + 2 / 506 |
| Registry key/value create, modify, delete | ✅ | EID 12 / 13 |
| Registry key rename | ❌ | EID 14 |
| TCP / UDP connection | ✅ | EID 3 |
| DNS query | ✅ | EID 22 |
| URL, file downloaded | ❌ | ❌ — browser/proxy telemetry, out of scope |
| MD5, SHA | ✅ | EID 1 / 6 / 7 (and 23 / 26 when readable) — `Hashes`, first 16 MiB. EID 15 (`Hash`) and 29 (`Hashes`) carry `SHA1=` only |
| IMPHASH | ✅ | ✅ — `pe_format::imphash` (FireEye/pefile algorithm) parsed in user mode, appended to the same `Hashes` string |
| JA3 / JA3s | ❌ | ❌ — TLS interception, out of scope |
| Scheduled task create/modify/delete | ❌ | ✅ via the Event Log channels (Security 4698/4699/4702, TaskScheduler 106/140-142) |
| Service create/modify/delete | ❌ | ✅ via the Event Log channels (System 7045/7046/7040) |
| Driver loaded | ✅ | EID 6 |
| Driver unloaded | ❌ | EID 511 |
| Driver modification | ❌ | ❌ — no source |
| Virtual disk mount, USB mount/unmount | ❌ | ❌ — PnP/System events exist but no rule needs them yet |
| Group Policy modification | ❌ | ✅ via the Event Log channels (Security 5136) |
| Volume shadow copy deletion | ❌ | ✅ indirectly, through the `process_creation` rules that invoke `vssadmin`/`wmic` |
| Named pipe creation / connection | ✅ | EID 17 / 18 |
| WMI filter / consumer / binding | ✅ | EID 19 / 20 / 21 (`Query`, `Type`, `Destination` absent: the provider never publishes them) |
| BITS jobs | ❌ | ✅ via the Event Log channels (BITS-Client/Operational) when a rule asks for it |
| PowerShell script block | ❌ | ✅ via the Event Log channel (4104) |
| User account creation/modification/deletion, logon, logoff | ❌ | ✅ via the Event Log channels (Security 4720/4722/4724/4726, 4624/4634) |
| Agent start/stop/install/uninstall/keep-alive/errors | — | without object: this is the agent describing itself (Sysmon 4/255) |

"Via the Event Log channels" means the Winevt collector already feeds those
events to the same rule engine: sigmacatch does not re-encode them under a
Sysmon id, it reads the channel the rule names.

## Reproducing the table

Exercise these sources with the collector itself: build with
`--features winevt,etw,driver` and let it capture from the Event Log channels
plus the kernel sensor, falling back to native ETW when the driver is not
loaded.

[Measurements](evidence.md) holds the provider quirks and the measurements
behind each row.

## Known gaps

Remaining gaps, all deliberate: EID 24 (clipboard) has no public provider;
EID 27/28 are Sysmon's own blocking features; EID 508 has no distinct Windows
source (3008 is already EID 22, and its `QueryStatus` is a Win32 error where the
Linux extension carries the DNS RCODE); EID 4/16/255 describe Sysmon itself. EID
25 only ever reports `Type=ImageUnloaded` (protected-process light — even Sysmon
fakes the rest), and 509/510 are best effort by design (per-second budgets,
[509](driver-events.md#file-open-for-write-eid-509) and
[510](driver-events.md#file-write-eid-510)). The field-level
omissions (`ProcessGuid`, `Hashes` on 23, catalog `Signature`) are listed in
[Fields that are absent everywhere](#fields-that-are-absent-everywhere).
