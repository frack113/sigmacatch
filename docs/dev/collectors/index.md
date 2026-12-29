# Collectors

A leaf input (`sigmacatch-input-*`) implements `EventProducer`: one struct that
runs its source and pushes events. A `CollectorKind` is the top-level entry the
runner drives — it names the input, exposes the channels it can read, builds
its producer(s), and declares the regression format it writes. Only four types
implement it: `LinuxCollector` and `WindowsCollector` (the two orchestrators in
the binary), `EvtxCollector` (`crates/collector/evtx`) and `MacosEsCollector`
(`crates/collector/macos`). Each input crate owns its feature × platform gates;
`crates/sigmacatch/src/orchestrators/mod.rs` aliases the crates and hosts the two
orchestrators, and `main.rs` picks the runtime input.

| Input | Page | Feature | Regression format |
|---|---|---|---|
| Windows Event Log + driver/ETW | [Windows](windows.md) | `winevt`, then `etw` / `driver` | `.evtx` |
| One-shot EVTX files | [EVTX](evtx.md) | `evtx` | `.evtx` |
| auditd, syslog, Sysmon-for-Linux, eBPF | [Linux](linux.md) — overview in [Linux telemetry](../linux/index.md) | `auditd`, `builtin`, `sysmon`, `ebpf` | `.log` / `.json` |
| Endpoint Security | [macOS](macos.md) | `macos` | `.json` |

## Dispatch and the producer contract

<!-- markdownlint-disable MD033 -->
<iframe src="../../media/interactive/collector-contract.html?embed=1" loading="lazy"
        title="Collector contract and dispatch, interactive (Flow + Live)"
        style="display:block;width:100%;aspect-ratio:1175/1704;border:0;margin:0 auto"></iframe>
<!-- markdownlint-enable MD033 -->

*`main.rs` chooses one `CollectorKind`; `run_with_cli` asks it for channels and a
producer, and `FanIn` merges the multi-source inputs.*

## The `CollectorKind` contract

The four implementors answer
`name()`/`mode()`/`channels()`/`build()`/`regression_format()`/`rule_product()`/
`live_capture()`/`propagate_final_flush_error()`. The Linux inputs share a
single `LinuxCollector` (`crates/sigmacatch/src/orchestrators/linux.rs`), the
Windows inputs a single `WindowsCollector`
(`crates/sigmacatch/src/orchestrators/windows.rs`), and the macOS input is a
single `MacosEsCollector` in `sigmacatch-input-macos`, aliased as
`sigmacatch::orchestrators::macos_es`.

The leaf producers report observability through the `EventProducer` contract:
`counters()` returns a `SourceCounters` handle (events read/mapped/lost, ring
occupancy, ETW buffer counters) and `sources()` lists the source names it
feeds; the runner samples them once a second for `--diagnostics` and the loss
warnings (see [Diagnostics](../../user/diagnostics.md)).

- **Regression format** comes from `regression_format()`: `DataFormat::Evtx`
  for winevt, EVTX, ETW and driver events; `DataFormat::Log` for
  auditd/syslog/Sysmon-tail data; `DataFormat::Json` for eBPF and macOS
  Endpoint Security. The runner
  refines it per alert, so auditd events keep `.log` even when eBPF is active
  in the same binary. JSON is one pretty document (`type: json`) or NDJSON
  (`type: ndjson`).
- **`live_capture()`** is intrinsic, not a CLI flag: `true` by default,
  overridden only by `evtx` (`false`). A continuous collector loops until the
  stop file; a one-shot collector lets `EventProducer::run()` return, the mpsc
  sender drops, and the shared `run_with_cli` exits.
- **`name()`** identifies the collector in the runner logs: `sigmacatch`
  for the Windows, Linux and EVTX inputs, `macos-es` for the macOS input.
  **`mode()`** names the live sources (`windows winevt+driver+etw`,
  `linux auditd+syslog+sysmon(ebpf)`, `macOS Endpoint Security (…)`).

The pipeline that consumes these producers is the same for every input; see
[Pipeline](../pipeline.md). The module map is in [Layout](../layout.md).
