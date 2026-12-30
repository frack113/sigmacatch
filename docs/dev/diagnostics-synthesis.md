# Diagnostics synthesis

What `check-filter`, `list-rules --coverage` and a short `--diagnostics` run
report on the test VMs at the current version. It is a snapshot, regenerated
at each version cycle — see [Regenerating](#regenerating-the-snapshot).

**Snapshot:** sigmacatch 0.12.0, code commit `70b6edfe`, 2026-12-29 (UTC),
SigmaHQ clone `7e5653f` (3804 candidate rules on every VM).

## At a glance

| VM | OS | Build | Sources in the run | `check-filter` | `list-rules --coverage` |
|---|---|---|---|---|---|
| Windows 11 x86_64 | 10.0.26200 | release, default features | `winevt` | 7/7 passed | 537/3804 with data |
| AlmaLinux 10.2 x86_64 | 6.12.0-211.55.1.el10_2 | release, default features | `auditd`, `syslog`, `sysmon` | 7/7 passed | 686/3804 with data |
| macOS 26.7.3 x86_64 | build 25G342, Darwin 25.6.0 | release, `macos` only | `macos-es` (eslogger fallback) | 7/7 passed | 474/3804 with data |
| macOS 27.2.1 arm64 | build 26B131, Darwin 27.2.0 | debug, `macos` only | `macos-es` (eslogger fallback) | 7/7 passed | 474/3804 with data |

Every `check-filter` run loads 3804 rules and exits 0, with the same seven
test groups passing on each platform. The coverage counts differ by clone state,
not by platform: the Windows and Linux clones carry pending `sigmacatch/*`
branches, so their skip set also counts remotely captured data; the fresh
macOS clones count committed entries only (474). At 0.12.0 the local count read
`.evtx` entries only ([issue #261](https://github.com/frack113/sigmacatch/issues/261),
fixed in 0.13.0), so a committed `.log`/`.json` entry was not counted here.

## Session records

Each run's `session` line (rules loaded after the product filter and the
existing-data skip):

```json
{"schema":1,"kind":"session","ts":"2026-12-29T08:55:11Z","version":"0.12.0","collector":"sigmacatch","sources":["winevt"],"rules":{"loaded":2210,"candidates":3804,"existing_skipped":686,"filtered":908,"parse_failed":0,"engine_skipped":18,"correlations_loaded":0}}
```

| VM | `loaded` | `candidates` | `existing_skipped` | `filtered` | `engine_skipped` |
|---|---|---|---|---|---|
| Windows 11 | 2210 | 3804 | 686 | 908 | 18 |
| AlmaLinux 10.2 | 249 | 3804 | 686 | 2869 | 0 |
| macOS x86_64 | 75 | 3804 | 0 | 3729 | 0 |
| macOS arm64 | 75 | 3804 | 0 | 3729 | 0 |

`parse_failed` and `correlations_loaded` are 0 everywhere. The Windows engine
skips 18 rules at build time — the same counter the runner logs at startup.

## A short run

`sigmacatch -r 2 --diagnostics`, 60 to 90 seconds per VM. Windows is the only
VM where real telemetry flowed in the window; AlmaLinux is idle; the macOS
runs stop at startup (see the notes below).

| VM | `events.received` | `alerts_generated` | `rules.matched` / `retired` / `active` | `generation_ms` (cycle 1) | `rss_peak_bytes` |
|---|---|---|---|---|---|
| Windows 11 | 146356 | 7414 | 50 / 50 / 2142 | 8206 | 3132715008 |
| AlmaLinux 10.2 | 1 | 0 | 0 / 0 / 249 | 0 | 109559808 |
| macOS x86_64 | 0 | 0 | 0 / 0 / 75 | 0 | 42360832 |
| macOS arm64 | 0 | 0 | 0 / 0 / 75 | 4 | 62193664 |

The Windows `cycle` line (one 30-second cycle, the 50 matched rules retired
after writing 100 regression files):

```json
{"schema":1,"kind":"cycle","cycle":1,"ts":"2026-12-29T08:55:49Z","interval_ms":30000,"generation_ms":8206,"events":{"received":146356,"processed":146356,"dropped":0,"alerts_generated":7414},"rules":{"matched":50,"retired":50,"active":2142},"regression":{"files_written":100},"process":{"rss_peak_bytes":3132715008,"cpu_user_ms":13375,"cpu_sys_ms":9109},"sources":[{"name":"winevt","measurable":false}]}
```

The other VMs' `final` line repeats the cumulative counts; the field
definitions and the per-source shapes are in
[Diagnostic subcommands](../user/diagnostics.md#records).

## What the numbers do not say

- **Windows ran `winevt` only.** The kernel driver is installed
  (`sigmacatch_driver_v7.sys`) but its service was stopped, and the binary was
  the default-feature build: no `etw`/`driver` source, so `sources` is
  `["winevt"]`. The ETW and driver paths are measured in
  [Measurements](windows/evidence.md).
- **The macOS runs never started the collector.** Endpoint Security needs root
  and a TCC approval; both VMs ran as the normal user, `eslogger` answered
  `ES_NEW_CLIENT_RESULT_ERR_NOT_PRIVILEGED`, and the run exited 1 after writing
  `session` and `final` — there is no `cycle` line. They validate rule loading
  and the diagnostics envelope, not ES capture; the `macos-latest` CI runner is
  the runtime gate for that source.
- **The arm64 numbers come from a debug binary.** The TCG guest was still
  compiling the release build (grit-lib at `opt-level = 3`), so the snapshot
  used the existing debug build of the same commit; its RSS and CPU are debug
  figures, not comparable with the release VMs.
- **`list-rules` on Windows needed a config fix.** The VM's `config.yaml`
  carried `filter.author: ""`; the subcommand does not normalize the filter
  (the runner does), so `list-rules` loaded 0 rules and exited 1. The run was
  repeated with the line removed.
- **A single idle Linux box.** One event reached the channel in 60 s — enough
  to check the envelope, not a load test.

## Regenerating the snapshot

1. Build `sigmacatch` at the tagged commit for each platform: default features
   on Windows and Linux (release), `--no-default-features --features macos` on
   macOS.
2. On each VM, a `config.yaml` with `offline: true`, `contrib: false` and a
   SigmaHQ clone at the recorded commit (never push from a snapshot run).
3. Run `sigmacatch check-filter`, `sigmacatch list-rules --coverage`, then
   `sigmacatch -r 2 --diagnostics` and stop it after 60 to 90 seconds; keep
   `logs/diagnostics.jsonl` (`session`, first `cycle`, `final`).
4. Record the OS build, the binary `sha256` and the UTC date with the outputs.
   Raw files live in `state/vm-diagnostics/<date>/<os>-<arch>/` (gitignored,
   never published).
