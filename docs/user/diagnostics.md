# Diagnostic subcommands

`check-filter` and `list-rules` are subcommands of `sigmacatch`, **always
compiled** — no feature is required. The `--check-filter` and `--list-rules`
spellings are accepted as aliases. An absent subcommand starts the normal
collection loop (or, with `--evtx`, the one-shot EVTX pass); an unknown first
argument is not a subcommand and is rejected by the main parser
(`unknown flag`, exit 1).

> **Prerequisite:** every subcommand reads `config.yaml` with the same
> **full** validation as a run (including
> `git.author`/`email`/SSH key) — not just the `filter` section. On a fresh
> machine with the default `config.yaml`, a diagnostic subcommand can
> therefore fail on a git error before reaching its own work.

`list-rules` honours `config.filter`: an explicit `filter.product` wins and,
unlike the collection loop, the collector's product default is never applied —
with the key absent it filters nothing and reports every product's rules.
`check-filter` ignores `config.filter` entirely and runs its fixed test matrix
(windows/linux/macos and all status/level/author values) against the corpus.

## check-filter

**Usage:** `sigmacatch check-filter [--json]`

**Purpose:** checks that the four filter dimensions (product, status, level,
author) behave as documented on a real Sigma rule tree. No option besides
`--json`: it runs a fixed matrix of filter combinations on its own and ignores
the `filter:` section of your `config.yaml`.

**What it checks:**

1. Loads the rules once from `git.sigma_repo_path` (a custom path is honoured).
2. Applies every filter of the matrix and records the counts the filter reports
   per dimension.
3. Counts the same dimensions again, directly from the raw rule set.
4. Compares every bucket — `loaded`, `product`, `status`, `level`, `author`,
   `total` — and prints pass/fail per test plus a summary (exit 1 on any
   mismatch).

The counts compared are independent: the filter reports the first set and the
raw rules are counted for the second, so a filter that returns a self-consistent
but wrong number still fails.

## list-rules

**Usage:** `sigmacatch list-rules [--json] [--coverage]`

**Purpose:** lists the loaded rules with their path. With `--coverage`, also
shows the ratio of rules that have local regression data (`with_data /
total`, not a percentage). Committed local entries count in every format
(`.evtx`, `.log`, `.raw`, `.json`/NDJSON), resolved through their
`test_cases[].path`, as do the ids on pending remote `sigmacatch/*` branches
(they join the skip set without being listed separately).

An entry counts when every sample it declares is present and non-empty,
and then for every rule it names. The runner asks the same question to skip
the rules that already have data, in the format of its host: a rule whose only
sample is in another format is covered for the report and still captured by
the runner.
`list-rules --json --coverage` exposes the rules without data as
`coverage.rules_without_data` (rule titles) — the missing-entry audit of the
corpus, which `regressiondata-check` does not do, and the working view of what
still needs captured data.

**Pipeline:**

1. Reads the `filter:` section of `config.yaml`
2. Loads the Sigma rules from `git.sigma_repo_path`, filtered
3. For each rule prints: id, title, status, level, techniques (`attack.t*`
   technique IDs and bare `attack.<tactic>` tags; non-technique ATT&CK
   identifiers `attack.g*`/`s*`/`ds*`/`m*`/`a*` and other tag namespaces are
   ignored), path, and an `attack.mitre.org` link built from **every** extracted
   tag joined with `/` — not just the first sub-technique

```bash
sigmacatch list-rules
sigmacatch list-rules --json --coverage
```

## `--diagnostics` — run diagnostics file

```bash
sigmacatch --diagnostics [OPTIONS]
```

A live or one-shot run with `--diagnostics` writes **one file** for the
session — the artifact retrieved afterwards — to `logs/diagnostics.jsonl`
(relative to the working directory, the `logs/` directory the logger already
creates). The file is truncated at start: one file per run. At start the
binary prints one notice line on stderr with the path; no per-cycle stderr
line, nothing on stdout. It is not a subcommand, so `check-filter` and
`list-rules` never write it, and `--dry-run` (before logger init, no monitor or
collection loop) creates neither the file nor the notice.

JSON Lines, not one JSON document: a crash mid-run keeps every cycle written
so far; each record is flushed as it is written.

### Records

`schema` is the format version, bumped on breaking changes. Timestamps are
inside the objects (the file is not stamped by a terminal).

**Session header** — written once the rules are loaded and the sources are
resolved:

```json
{"schema":1,"kind":"session","ts":"2026-12-27T12:00:00Z","version":"0.12.0","collector":"sigmacatch","sources":["winevt","driver","etw-main"],
 "rules":{"loaded":412,"candidates":3700,"existing_skipped":3210,"filtered":78,"parse_failed":0,"engine_skipped":1,"correlations_loaded":14}}
```

- `collector` is the collector's own name (`sigmacatch`, `macos-es`); the
  platform and the inputs are in `sources`.
- `rules.loaded` is the set actually loaded into the engine; `candidates` is the
  total before any filter, the existing-data skip included
  (`candidates == loaded + filtered + existing_skipped`, except an internal
  base rule dropped as an orphan, which no bucket counts); `existing_skipped` is
  what already had regression data; `filtered` collapses the
  product/status/level/author filters; `parse_failed` and `engine_skipped` are
  the silent coverage losses (a rule file that did not parse, a rule the engine
  rejected at build time).

**Cycle object** — one per 30-second generation cycle:

```json
{
  "schema":1,"kind":"cycle","cycle":1,"ts":"2026-12-27T12:00:30Z","interval_ms":30000,
  "generation_ms":412,
  "events":{"received":1234,"processed":1200,"dropped":0,"alerts_generated":3},
  "rules":{"matched":3,"retired":2,"active":410},
  "regression":{"files_written":5},
  "process":{"rss_peak_bytes":52428800,"cpu_user_ms":1200,"cpu_sys_ms":300},
  "sources":[
    {"name":"winevt","measurable":false},
    {"name":"driver","measurable":true,"events_read":900,"mapped":898,"map_failed":2,"ring_overwritten":0,"ring_occupancy":12},
    {"name":"etw-main","measurable":true,"events_lost":0,"realtime_buffers_lost":0,"buffers_written":128}
  ]
}
```

- `events.*` and `process.cpu_*` are cumulative since start; `rss_peak_bytes`
  and `ring_occupancy` are peaks/current values; `rules.matched`,
  `rules.retired` and `regression.files_written` are per cycle, and
  `files_written` counts every file written during the cycle, the
  correlation entries included; `rules.active`
  is the rule set still evaluated after retirement. `events.received` counts
  every event taken from the fan-in channel, the dropped ones included;
  `events.dropped` counts those that arrived while a generation was running
  (the loop awaits generation inline today, so it stays 0). `process.cpu_*` is read
  from `getrusage` on Unix and `GetProcessTimes` on Windows (milliseconds);
  `rss_peak_bytes` from `ru_maxrss` (KiB on Linux, bytes on macOS, normalised)
  and `GetProcessMemoryInfo` on Windows.
- There is no "rules processed" counter: every active rule is evaluated against
  every event. `active` (how many are in the engine), `matched` (how many
  produced an alert this cycle) and `retired` (how many left the engine this
  cycle) are the honest numbers.
- There is no rate key: throughput is the delta of two `events.*` counts over
  the delta of two `ts` values.

**Final object** — `kind: "final"`, written after the final flush, repeating the
cycle object shape so a consumer knows the totals are final (its `cycle` number
continues the sequence). When a generation task failed, the final object also
carries a `failure` string saying why, and the run exits with a non-zero
status: what the run held is incomplete, and nothing was flushed. A consumer
reads `failure` before trusting the totals.

### Sources

`sources` lists every source the run feeds, in the orchestrator's order. A
source that cannot measure its losses reports `"measurable": false` and no
counter key — never a fake 0.

On Linux the eBPF probe is named `ebpf` and the Sysmon-for-Linux tail `sysmon`:
the two are alternative process sources and the name tells which one ran.

Two shapes exist, kept apart on purpose (no common `lost` key that would hide
which stage lost the events):

| Shape | Keys | Source |
|---|---|---|
| Driver | `events_read`, `mapped`, `map_failed`, `ring_overwritten`, `ring_occupancy` | kernel sensor (`driver`): records read from the ring, mapped (or not) into events, overwritten when the 1024-record ring was full, and currently held |
| ETW | `events_lost`, `realtime_buffers_lost`, `buffers_written` | one ETW session (`etw-process`, `etw-main`): the kernel's own loss counters, sampled once a second |

Driver counts (`events_read`, `mapped`, `map_failed`) are cumulative over the
run and `ring_overwritten` is the kernel's counter since the driver loaded
(`IOCTL_GET_STATS`); `ring_occupancy` is the ring's current fill. ETW counters
are the kernel's cumulative session counters.

### Loss warnings

A source reporting a loss — `map_failed > 0` or `ring_overwritten > 0` for the
driver, `events_lost > 0` or `realtime_buffers_lost > 0` for ETW — is logged
once per source per run as a warning (`source '<name>' lost events: …`), with
or without `--diagnostics`: the generated regression data may be incomplete.
It is a `warn!`, so it lands in the log file at the default level and on stderr
with `-v/--verbose`.

```bash
sigmacatch --diagnostics
jq -c 'select(.kind == "final") | .sources' logs/diagnostics.jsonl
```

A worked snapshot across the test VMs (Windows, AlmaLinux, macOS x86_64 and
arm64) at the current version is in
[Diagnostics synthesis](../dev/diagnostics-synthesis.md).
