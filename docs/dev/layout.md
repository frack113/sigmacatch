# Layout

Reference page: the directory tree and the module dependency graph. Read
[Architecture](architecture.md) first — this page is for looking things up.

## Repository tree

<!-- markdownlint-disable MD033 -->
<iframe src="../media/interactive/repository-layout.html?embed=1" loading="lazy" title="Repository layout, interactive (Flow + Live)"
        style="display:block;width:100%;aspect-ratio:1780/1123;border:0;margin:0 auto"></iframe>
<!-- markdownlint-enable MD033 -->

*Twenty workspace crates; the eBPF probe and the Windows KMDF driver are
built outside it.*

## Crate dependency graph

<!-- markdownlint-disable MD033 -->
<iframe src="../media/interactive/module-dependency-graph.html?embed=1"
        title="Crate dependency graph, interactive (Flow + Live)"
        style="display:block;width:100%;aspect-ratio:1162/1096;border:0;margin:0 auto"></iframe>
<!-- markdownlint-enable MD033 -->

*Which crate depends on which. Drag to pan, scroll to zoom — the Flow animation
starts on its own.*

`sigmacatch-core` (`common/core`) owns the `exchange` data models, `evtx_reader`
and the shared regression vocabulary; `sigmacatch-detection` (`detection/`)
owns the engine; `sigmacatch-runner` (`runner/`) owns the loop.
`CollectorKind` — the contract the runner drives — is implemented by the two
orchestrators (`WindowsCollector`, `LinuxCollector`, in the binary) and by the
two self-contained inputs (`evtx`, `macos`); the other collector crates implement
`EventProducer` and are spawned by their orchestrator.
`sigma-regression` handles `info.yml`, and `sigmacatch-output-regression`
(`persist/regression`) writes the sets. `regressiondata-check` reuses the
detection engine plus the common modules according to each entry's `LogType`.
