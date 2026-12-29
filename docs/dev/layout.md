# Layout

Reference page: the directory tree and the module dependency graph. How the
graph is checked against the code is in [Code analysis](code-analysis.md). Read
[Architecture](architecture.md) first — this page is for looking things up.

## Repository tree

<!-- markdownlint-disable MD033 -->
<iframe src="../media/interactive/repository-layout.html?embed=1" loading="lazy" title="Repository layout, interactive (Flow + Live)"
        style="display:block;width:100%;aspect-ratio:2220/1256;border:0;margin:0 auto"></iframe>
<!-- markdownlint-enable MD033 -->

*Twenty-three workspace crates; the eBPF probe and the Windows KMDF driver are
built outside it. The root also carries the two published actions,
`regression-check/` and `overlap-check/` (see [Architecture](architecture.md)).*

## Crate dependency graph

<!-- markdownlint-disable MD033 -->
<iframe src="../media/interactive/module-dependency-graph.html?embed=1"
        title="Crate dependency graph, interactive (Flow + Live)"
        style="display:block;width:100%;aspect-ratio:1650/860;border:0;margin:0 auto"></iframe>
<!-- markdownlint-enable MD033 -->

*Which crate depends on which. Drag to pan, scroll to zoom — the Flow animation
starts on its own.*

`sigmacatch-core` (`crates/common/core`) owns the `exchange` data models, `evtx_reader`
and the shared regression vocabulary; `sigmacatch-detection` (`crates/detection/`)
owns the engine; `sigmacatch-runner` (`crates/runner/`) owns the loop.
`CollectorKind` — the contract the runner drives, defined in
`sigmacatch-core` next to `EventProducer` — is implemented by the two
orchestrators (`WindowsCollector`, `LinuxCollector`, in the binary) and by the
two self-contained inputs (`evtx`, `macos`), so no input crate depends on the
runner; the other collector crates implement `EventProducer` and are spawned
by their orchestrator, whose sources merge through the runner's `FanIn`.
(`sigmacatch-input-tail` is the shared tail driver those collectors use, not a
producer itself.)
`sigmacatch-sysmon-format` (`crates/common/sysmon-format`) holds the Sysmon field
renderings the collectors and the engine share. `sigma-regression` handles
`info.yml`, and `sigmacatch-output-regression` (`crates/persist/regression`) writes
the sets. `regressiondata-check` (`crates/tools/regressiondata-check`) reuses the
detection engine plus the common modules according to each entry's `LogType`;
`overlapdata-check` (`crates/tools/overlapdata-check`) reuses the same sample
loading and detection engine to report which rules overlap a proposed rule.

Tests sit with the crate they exercise: unit tests in each module's inline
`#[cfg(test)] mod tests` or its `tests.rs`, integration tests under the crate's
`tests/` (the runner loop in
`crates/runner/tests/`, with one shared fake input in `crates/runner/tests/common/`; the
field-mapping cases in `crates/detection/tests/`; the validator CLI and its minimal
Sigma root in `crates/tools/regressiondata-check/tests/`; the overlap checker CLI in
`crates/tools/overlapdata-check/tests/`). `crates/sigmacatch/tests/` keeps
the end-to-end cases that need the binary's inputs.
