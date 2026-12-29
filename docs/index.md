# Sigmacatch

Headless tool that captures real OS events: on Windows the **Windows Event Log
API** (`winevt`), **native ETW** (`etw`) and the **`sigmacatch` kernel driver**
(`driver`, lab only) — no Sysmon required; **EVTX files** one-shot (cross-platform); on
Linux **auditd**, **builtin syslog** (central, authpriv and cron files),
**Sysmon-for-Linux** (XML tail) and **native eBPF probes**; and on macOS the
**Endpoint Security framework** (`macos`). It matches them against
[SigmaHQ](https://github.com/SigmaHQ/sigma) rules and outputs structured
regression data ready for SigmaHQ PRs.

One collector binary named `sigmacatch` (plus the `regressiondata-check`
validator and the `overlapdata-check` overlap checker): the inputs are selected at compile time by cargo features and at
runtime by `--evtx` (one-shot EVTX) or `--inputs` (a Linux source subset). Otherwise the Windows
collector runs the Event Log channels next to exactly one process source (the
kernel driver when it is loaded, native ETW otherwise), and on Linux every
compiled, available input runs in parallel.

The cargo workspace has 23 members: the binary, the validator, the overlap checker, the common
library, the detection engine, the runner, one crate per collector and per
persist backend, the git and regression crates, the shared Sysmon field formats
and the shared driver-protocol crate. The
nightly-only eBPF probes (`sensor/ebpf`) and the Windows kernel driver
(`sensor/windows`) are built outside it. The tree and each crate's role are
in [Layout](dev/layout.md) and [Architecture](dev/architecture.md).

## Quick start

```bash
# Windows (default features — Event Log channels + one-shot EVTX):
cargo build --release -p sigmacatch
./target/release/sigmacatch            # winevt

# Windows with native ETW (or + kernel driver):
cargo build --release -p sigmacatch --features etw
cargo build --release -p sigmacatch --features etw,driver

# Linux (default features — auditd + syslog + Sysmon + EVTX, no root):
cargo build --release -p sigmacatch
./target/release/sigmacatch            # every available Linux source

# One-shot EVTX only (cross-platform, minimal build):
cargo build --release -p sigmacatch --no-default-features --features evtx
./target/release/sigmacatch --evtx /path/to/evtx/dir
```

The eBPF variant and the kernel-driver build, the `regressiondata-check`
validation binary, the `overlapdata-check` overlap checker and the full
build/test commands are in [build.md](dev/build.md). The first run generates a `config.yaml` that must be
edited before the next run — the end-to-end setup is in
[Getting started](getting-started.md).

## Documentation

<!-- markdownlint-disable MD033 -->
<iframe src="media/interactive/docs-map-user.html?embed=1" loading="lazy" title="User documentation map, interactive (Flow + Live)"
        style="display:block;width:100%;aspect-ratio:1464/609;border:0;margin:0 auto"></iframe>
<!-- markdownlint-enable MD033 -->

*Use, configure and fix: the everyday pages.*

<!-- markdownlint-disable MD033 -->
<iframe src="media/interactive/docs-map-dev.html?embed=1" loading="lazy" title="Developer documentation map, interactive (Flow + Live)"
        style="display:block;width:100%;aspect-ratio:1428/678;border:0;margin:0 auto"></iframe>
<!-- markdownlint-enable MD033 -->

*Architecture, collectors, the three telemetry stacks (Windows, macOS, Linux),
the test VMs and the code analysis, with the reference pages kept apart.*

One question per page: 42 pages — two landing pages, then four groups
(User, Regression Data, Dev, Project). The
[complete map](media/interactive/docs-map.html) puts both halves in one
diagram; drag to pan, scroll to zoom, and the Flow animation starts on its own.

A built version of this documentation is published to GitHub Pages:
**https://frack113.github.io/sigmacatch/**

## License

MIT
