# Architecture

Each build produces one collector binary, `sigmacatch`, which captures real OS
events, matches them against [SigmaHQ](https://github.com/SigmaHQ/sigma) rules
and writes regression data. Cargo features select which inputs are compiled in,
`main.rs` picks the runtime input, and `--inputs` narrows the Linux set. A
second binary, `regressiondata-check` (its own package in
`crates/tools/regressiondata-check`), validates regression data without a collector,
and a third, `overlapdata-check` (`crates/tools/overlapdata-check`), reports
which corpus rules also match a proposed rule or its regression data.

The cargo workspace has 23 members: the binary, the validator, the overlap checker, the common
library, the detection engine, the runner, one crate per collector and per
persist backend, the git and regression crates, the shared Sysmon field formats
and the shared driver-protocol crate. The
nightly-only eBPF probes (`sensor/ebpf`) and the Windows kernel driver
(`sensor/windows`) are built outside it. The exact tree and crate graph are
in [Layout](layout.md).

Every workspace member except the shared driver-protocol crate
(`sensor/windows/protocol`) lives under `crates/`, whose layout mirrors the
product's building blocks: `collector/` (adapters in), `detection/` (domain),
`runner/` (orchestration), `persist/` (adapters out), `common/` (the shared
data models and services), `tools/` (the standalone validator and overlap checker) and
`sigmacatch/` (the binary). Outside it sit `sensor/` (the eBPF probe and the
Windows kernel driver, with their own toolchains; the driver crate is excluded
from the workspace), `regression-check/` and `overlap-check/` (the published
GitHub Actions), `tests/sigma-rules/` (the replayed test corpus) and `docs/`.

## System overview

<!-- markdownlint-disable MD033 -->
<iframe src="../media/interactive/system-overview.html?embed=1" loading="lazy"
        title="System overview, interactive (Flow + Live)"
        style="display:block;width:100%;aspect-ratio:1420/768;border:0;margin:0 auto"></iframe>
<!-- markdownlint-enable MD033 -->

*One binary dispatches four inputs through a runner, the engine and the
regression writer into the sigma clone; the fork receives the branch only when
push is enabled.*

## An event's life

<!-- markdownlint-disable MD033 -->
<iframe src="../media/interactive/event-life.html?embed=1" loading="lazy" title="An event's life, interactive (Flow + Live)"
        style="display:block;width:100%;aspect-ratio:1180/512;border:0;margin:0 auto"></iframe>
<!-- markdownlint-enable MD033 -->

*From any collector to a committed regression set; the per-stage detail is in
[Pipeline](pipeline.md).*

The collectors, the logsource injection and the regression formats are in
[Collectors](collectors/index.md); the run loop is in
[Pipeline](pipeline.md) and the git operation deadlines and retries in
[SigmaHQ Workflow](git.md).

## The parts

| Part | Crate / path | Role |
|---|---|---|
| Dispatch | `crates/sigmacatch/src/main.rs`, `src/orchestrators/mod.rs` | Runtime input selection; crate aliases and the Windows/Linux orchestrators |
| Collectors | `sigmacatch-input-*` (`crates/collector/`) | One adapter per source; each crate owns its feature × platform gates |
| Runner | `sigmacatch-runner` (`crates/runner/`) | `run_with_cli<C: CollectorKind>`: spawn producer, drain events, generate every 30 s, final flush; `FanIn` for the multi-source orchestrators; `diagnostics.rs` for `--diagnostics` and source-loss warnings |
| Output factory | `crates/sigmacatch/src/output_factory/` | Builds the compiled-in output sink (`RegressionSinkFactory`) and injects it into the runner |
| Config + CLI | `sigmacatch-core` (`crates/common/core/src/config.rs`, `cli.rs`) | `config.yaml`, `CliArgs`, `parse_args`, diagnostics, custom channel map |
| Rules | `sigmacatch-core` (`crates/common/core/src/rule/`) | Load / filter / dedupe / remove ids, thresholds, ATT&CK discovery |
| Detection | `sigmacatch-detection` (`crates/detection/`) | rsigma engine, per-platform pipelines, channel resolution |
| Regression | `crates/common/core/src/regression/`, `sigma-regression`, `sigmacatch-output-regression` (`crates/persist/regression`) | Shared vocabulary, `info.yml`, data formats, sink and `SigmahqRegression` |
| Git | `sigmacatch-repo` (`crates/common/repo/`) | grit-lib wrapper: branch, signing, transport, per-rule commits |
| Types | `sigmacatch-core` (`crates/common/core/src/exchange.rs`, `exchange/`, `types.rs`) | `Event`, `Alert`, XML parsing, logsource tables, `ChannelResolver`, the `EventProducer` and `CollectorKind` contracts, `SourceCounters` |
| Sysmon formats | `sigmacatch-sysmon-format` (`crates/common/sysmon-format`) | Sysmon field renderings shared by the collectors and the engine: RFC 3339 times, hex, community ID, DNS type names |
| EVTX | `sigmacatch-core` (`evtx_reader`), `sigmacatch-output-evtx` (`crates/persist/evtx`) | EVTX file parsing → `Event` (reader) and the pure-Rust static-event writer |

Which collector runs:

| Input | Crate / path | Feature |
|---|---|---|
| Event Log + one process source | `crates/sigmacatch/src/orchestrators/windows.rs` | `winevt` (+ `etw`, `driver`) |
| Event Log channels | `sigmacatch-input-winevt` (`crates/collector/winevt`) | `winevt` |
| Native ETW + shared helpers | `sigmacatch-input-etw`, `sigmacatch-input-etw-common` (`crates/collector/`) | `etw` |
| Kernel sensor client | `sigmacatch-input-etw-driver` (`crates/collector/etw-driver`) | `driver` |
| Linux orchestrator | `crates/sigmacatch/src/orchestrators/linux.rs` | `auditd`, `builtin`, `sysmon`, `ebpf` |
| auditd / syslog / Sysmon tail / eBPF + tail driver | `sigmacatch-input-{auditd,syslog,sysmon,ebpf,tail}` (`crates/collector/`) | same |
| Endpoint Security (macOS) | `sigmacatch-input-macos` (alias `orchestrators::macos_es`) | `macos` |
| One-shot EVTX | `sigmacatch-input-evtx` (`crates/collector/evtx`) | `evtx` |

The Windows side has its own pages: [Windows telemetry](windows/index.md)
(driver and ETW internals) and [Sysmon coverage](windows/coverage.md).

## The standalone tools

`regressiondata-check` (`sigmacatch-regressiondata-check`, in
`crates/tools/regressiondata-check`) reuses `sigmacatch-detection`
plus `sigmacatch-core`'s `rule`, `regression` and `evtx_reader` modules, and
`audit_reader` + `syslog_reader` for `.log` entries. `overlapdata-check`
(`crates/tools/overlapdata-check`) loads the same samples and replays them
through the same engine to report which corpus rules overlap a proposed rule.
The diagnostic subcommands (`crates/common/core/src/cli.rs`) parse their flags
by hand and use `serde` for JSON output; they are always compiled.
