# Data Files

The data file stores the captured event. Its format depends on the collector
that produced it: `.evtx` for Windows, `.log` for the Linux line collectors,
`.json`/NDJSON for eBPF and macOS Endpoint Security. The format is selected
**per alert**, not globally — when eBPF and auditd run in the same binary,
auditd alerts still produce `.log`. `.raw` exists in committed SigmaHQ data
for a few network rules; sigmacatch never generates one, and
`regressiondata-check` skips entries that declare `type: raw`.

## Naming conventions

### Directories

- The last directory (slug) is derived from the SigmaHQ rule YAML source file name
- Intermediate directories reflect the category hierarchy (`windows/process_creation/`, `cisco/aaa/`, etc.)
- Slugs are lowercase with underscores (`proc_creation_win_bitsadmin_download`)
- **The slug is never compared to the rule_id UUID**

### Data files

| File | Format | Name | Content |
|------|--------|------|---------|
| `info.yml` | YAML | Always `info.yml` | Metadata + test cases |
| `<rule_id>.evtx` | Binary | UUID v4 | Valid EVTX (EvtExportLog or pure Rust writer; validated ≥ 1 record at write time) |
| `<rule_id>.log` | Text | UUID v4 | Complete event (multi-record auditd lines, syslog lines, or Sysmon-for-Linux XML) |
| `<rule_id>.json` | JSON/NDJSON | UUID v4 | Linux eBPF or macOS primary data (single pretty JSON document, or NDJSON for several records), or optional `regression.add_json_output` raw event (nested Winevt JSON or flat Linux JSON) |
| `<path name>.<ext>` | as Path | derive from the Path | Correlation entries: one file per Path — `Security.evtx`, `Microsoft-Windows-Sysmon%4Operational.evtx`, `audit.log`, `<provider>.json` — listed in `test_cases[].path` (see [info.yml](info-yml.md)) |

sigmacatch names a single-event data file it generates `<rule_id>.<ext>`,
from `rules[0].id` of the set's `info.yml` (see [info.yml](info-yml.md)); a
committed entry may name its sample anything, as long as `test_cases[].path`
points at it. A correlation entry uses one Path-named file per Path and lists
them all in `path`.

## What the pipeline writes

### EVTX (Windows)

`<rule_id>.evtx` is produced by `EvtExportLog` (re-queries the event by
RecordID from the live log, short-backoff retries) or, for record-id-less
events, by the pure-Rust writer in `sigmacatch-output-evtx` (used through
`sigmacatch-output-regression`, deterministic, no retry). The exported file is
**validated** (re-parse ≥ 1 record); an empty/corrupt export of a record
still in the channel is an error: the pipeline skips the rule for that cycle
(no commit) and re-captures it later.

A channel that reached its maximum size without retention (`wevtutil gl
<channel>`: `retention: false`) is circular: new events overwrite the oldest
records, so an event read during the initial drain of a full log — the
Security log of a busy host — can be gone before its sample is written. The
writer compares the record ids with the channel's oldest record
(`EvtLogOldestRecordNumber`) before exporting, and again after an export that
misses records. When a record is gone the sample — single event or
correlation — is written from the captured XML by the pure-Rust writer, with
an `info` line naming the overwritten records, and no export is retried: the
record never comes back, and the activity may never happen again.

The ETW and kernel-driver events (Sysmon-schema, provider `sigmacatch`) always
take the pure-Rust writer: they are produced in-process under the
`sigmacatch/Operational` channel, which `EvtExportLog` cannot re-query because
it does not exist in the Event Log. Their `info.yml` therefore carries
`provider: sigmacatch`.

### eBPF JSON / NDJSON (Linux)

The eBPF collector writes `<rule_id>.json` as its **primary data file**:

- one event → a pretty-printed JSON document, `type: json`;
- several records → NDJSON, one compact JSON object per line, `type: ndjson`.

The `.json` carries the nested `Event.System`/`Event.EventData` view used for
matching.

### Auxiliary JSON

When the primary data file is `.evtx` or `.log`,
`regression.add_json_output: true` adds an auxiliary `.json` with the raw
event. Its shape depends on the producer: nested and a verbatim mirror of the
Winevt XML for Windows events, flat (`{message, program, host?}`, `host`
optional) for syslog and structured (`{stamp, type, node?, fields}`) for
auditd on Linux. A single record is a pretty-printed document; several
records are NDJSON. The validator (`regressiondata-check`) stream-parses both
layouts.

## Platforms

### Windows

The majority of rules (process_creation, file_event, registry, etc.) target
Windows. The `.json` event files contain Windows-specific keys (`Image`,
`CommandLine`, `ParentImage`, etc.).

### Cisco

Some network rules use native formats (`.raw` instead of `.json` + `.evtx`)
when the EVTX format is not applicable. The `provider` field in
`test_cases` may be absent on read.

### Linux (auditd / syslog / sysmon / eBPF)

The auditd, syslog and Sysmon-tail collectors run in parallel, each guarded
by its source — the full specification (tailed files, guards, parsing) lives
in [Linux collectors](../dev/collectors/linux.md). Their regression data uses
`.log` (complete original lines: auditd records grouped by
`timestamp:sequence`, RFC3164 syslog lines, or Sysmon-for-Linux XML).

The eBPF collector uses `.json`: a single pretty-printed Sysmon-shaped event
(`type: json`) or NDJSON (`type: ndjson`) when several records are grouped.

On hosts forwarding audit records into syslog (audisp/rsyslog), both
pipelines capture the same activity: an auditd-based rule and a
syslog-based rule can both produce regression data from it. The provider
written to `info.yml` comes from the event XML when present
(`Linux-Sysmon` for Sysmon-for-Linux events). A syslog line records its Sigma
`service` instead (`sshd`, `auth`, …); `auditd` is only the fallback for
plain-text auditd events with no provider or service, and
`sigmacatch-ebpf` for eBPF events without a provider.

### macOS (Endpoint Security)

The macOS collector writes `.json` as its **primary data file**: one
pretty-printed document for a single event (`type: json`), NDJSON for several
records (`type: ndjson`), with provider `sigmacatch-endpoint-security`. The
events keep the Sigma `product: macos` field names (`Image`, `CommandLine`,
`ParentImage`, `TargetFilename`). Both replay tools recognise that provider
and rebuild the collector's detection view: `product: macos`, plus the Sigma
`category` of the sample's `EventType` (`exec` → `process_creation`, `create`
/ `open` / `write` / `unlink` → `file_event`, `rename` → `file_rename`,
`kextload` → `driver_load`; the other kinds carry none). SigmaHQ itself has no
`regression_data/rules/macos/` yet; the replayed batch lives in
`tests/sigma-rules/regression_data/rules/macos/`.

### Emerging Threats

Rules specific to emerging threats, organized by year and type (Exploits,
Malware). Same naming conventions as main rules.

### Threat Hunting

Threat hunting rules. Same naming conventions.
