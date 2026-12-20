# Architecture

Each build produces one collector binary, `sigmacatch`, which captures real OS
events, matches them against [SigmaHQ](https://github.com/SigmaHQ/sigma) rules
and writes regression data. Cargo features select which inputs are compiled in,
`main.rs` picks the runtime input, and `--inputs` narrows the Linux set. A
second binary, `regressiondata-check` (its own package in
`tools/regressiondata-check`), validates regression data without a collector.

The cargo workspace has 22 members: the binary, the validator, the common
library, the detection engine, the runner, one crate per collector and per
persist backend, the git and regression crates, the shared Sysmon field formats
and the shared driver-protocol crate. The
nightly-only eBPF probes (`sensor/ebpf`) and the Windows kernel driver
(`sensor/windows`) are built outside it. The exact tree and crate graph are
in [Layout](layout.md).

The top-level layout mirrors the product's building blocks: `collector/`
(adapters in), `detection/` (domain), `runner/` (orchestration), `persist/`
(adapters out), `common/` (the shared data models and services) and `tools/`
(the standalone validator).

## An event's life

<!-- markdownlint-disable MD033 -->
<iframe src="../media/interactive/event-life.html?embed=1" loading="lazy" title="An event's life, interactive (Flow + Live)"
        style="display:block;width:100%;aspect-ratio:1068/512;border:0;margin:0 auto"></iframe>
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
| Dispatch | `sigmacatch/src/main.rs`, `src/orchestrators/mod.rs` | Runtime input selection; crate aliases and the Windows/Linux orchestrators |
| Collectors | `sigmacatch-input-*` (`collector/`) | One adapter per source; each crate owns its feature × platform gates |
| Runner | `sigmacatch-runner` (`runner/`) | `run_with_cli<C: CollectorKind>`: spawn producer, drain events, generate every 30 s, final flush; `FanIn` for the multi-source orchestrators |
| Config + CLI | `sigmacatch-core` (`common/core/src/config.rs`, `cli.rs`) | `config.yaml`, `CliArgs`, `parse_args`, diagnostics, custom channel map |
| Rules | `sigmacatch-core` (`common/core/src/rule/`) | Load / filter / dedupe / remove ids, thresholds, ATT&CK discovery |
| Detection | `sigmacatch-detection` (`detection/`) | rsigma engine, per-platform pipelines, channel resolution |
| Regression | `common/core/src/regression/`, `sigma-regression`, `sigmacatch-output-regression` (`persist/regression`) | Shared vocabulary, `info.yml`, data formats, sink and `SigmahqRegression` |
| Git | `sigmacatch-repo` (`common/repo/`) | grit-lib wrapper: branch, signing, transport, per-rule commits |
| Types | `sigmacatch-core` (`common/core/src/exchange.rs`, `exchange/`, `types.rs`) | `Event`, `Alert`, XML parsing, logsource tables, `ChannelResolver`, the `EventProducer` and `CollectorKind` contracts |
| Sysmon formats | `sigmacatch-sysmon-format` (`common/sysmon-format`) | Sysmon field renderings shared by the collectors and the engine: RFC 3339 times, hex, community ID, DNS type names |
| EVTX | `sigmacatch-core` (`evtx_reader`), `sigmacatch-output-evtx` (`persist/evtx`) | EVTX file parsing → `Event` (reader) and the pure-Rust static-event writer |

Which collector runs:

| Input | Crate / path | Feature |
|---|---|---|
| Event Log + one process source | `sigmacatch/src/orchestrators/windows.rs` | `winevt` (+ `etw`, `driver`) |
| Event Log channels | `sigmacatch-input-winevt` (`collector/winevt`) | `winevt` |
| Native ETW + shared helpers | `sigmacatch-input-etw`, `sigmacatch-input-etw-common` (`collector/`) | `etw` |
| Kernel sensor client | `sigmacatch-input-etw-driver` (`collector/etw-driver`) | `driver` |
| Linux orchestrator | `sigmacatch/src/orchestrators/linux.rs` | `auditd`, `builtin`, `sysmon`, `ebpf` |
| auditd / syslog / Sysmon tail / eBPF + tail driver | `sigmacatch-input-{auditd,syslog,sysmon,ebpf,tail}` (`collector/`) | same |
| Endpoint Security (macOS) | `sigmacatch-input-macos` (alias `orchestrators::macos_es`) | `macos` |
| One-shot EVTX | `sigmacatch-input-evtx` (`collector/evtx`) | `evtx` |

The Windows side has its own pages: [Windows telemetry](windows/index.md)
(driver and ETW internals) and [Sysmon coverage](windows/coverage.md).

## The other binary

`regressiondata-check` (`sigmacatch-regressiondata-check`, in
`tools/regressiondata-check`) reuses `sigmacatch-detection`
plus `sigmacatch-core`'s `rule`, `regression` and `evtx_reader` modules, and
`audit_reader` for `.log` entries. The diagnostic subcommands
(`common/core/src/cli.rs`) parse their flags by hand and use `serde` for JSON
output; both are always compiled.
