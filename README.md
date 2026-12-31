<!-- SPDX-License-Identifier: MIT -->
<!-- SPDX-FileCopyrightText: 2026 sigmacatch contributors -->
<!-- markdownlint-disable MD033 MD041 -->
<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/media/logo-dark.svg">
    <img src="docs/media/logo-light.svg" alt="sigmacatch logo" width="240" height="118">
  </picture>
</p>

<h1 align="center">sigmacatch</h1>

<p align="center">
  <a href=".github/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/frack113/sigmacatch/ci.yml?label=CI" alt="CI"></a>
  <a href=".github/workflows/release.yml"><img src="https://img.shields.io/github/actions/workflow/status/frack113/sigmacatch/release.yml?label=release" alt="release"></a>
  <a href="https://frack113.github.io/sigmacatch/"><img src="https://img.shields.io/github/actions/workflow/status/frack113/sigmacatch/documentation.yml?label=docs" alt="docs"></a>
  <a href="https://github.com/frack113/sigmacatch/releases"><img src="https://img.shields.io/github/v/release/frack113/sigmacatch?label=latest" alt="latest release"></a>
  <img src="https://img.shields.io/badge/rust-1.97.1%2B-6551af?logo=rust&logoColor=white" alt="Rust 1.97.1+">
  <a href="LICENSE"><img src="https://img.shields.io/github/license/frack113/sigmacatch" alt="License"></a>
</p>
<!-- markdownlint-enable MD033 MD041 -->

> ⚠️ **WIP** — under active development. APIs, config and output formats may
> change without notice. Not production-ready.

Real-time Sigma matcher: it captures Windows (Event Log, native ETW, lab-only
kernel driver), Linux (auditd, syslog, Sysmon-for-Linux, eBPF) and macOS
(Endpoint Security) events, evaluates SigmaHQ rules, and writes regression data
ready for SigmaHQ pull requests.

<!-- markdownlint-disable MD033 -->
<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/media/story-event-life-dark.svg">
    <img src="docs/media/story-event-life-light.svg" alt="An event's life: a collector parses an event, the runner hands it to the detection engine with the compiled SigmaHQ rules, and each match becomes a regression set committed once per rule" width="880">
  </picture>
</p>
<!-- markdownlint-enable MD033 -->

The diagram follows one event from capture to commit; the interactive version,
with the source behind each step, is in [Architecture](docs/dev/architecture.md).

## Quick start

```bash
git clone https://github.com/frack113/sigmacatch.git
cd sigmacatch
cargo build --release -p sigmacatch   # default features (foreign-OS inputs compile as stubs)
./target/release/sigmacatch           # first run writes config.yaml, then stops
```

The first run writes a `config.yaml` with placeholder values and exits; fill
it in and run again. The full path — every input feature, offline mode, fork
setup — is in [Getting started](docs/getting-started.md). No Rust toolchain?
Take a [release binary](https://github.com/frack113/sigmacatch/releases/latest)
and follow
[Discover](docs/getting-started.md#discover-run-a-release-binary).

## Documentation

**https://frack113.github.io/sigmacatch/** — source in [`docs/`](docs/).

- [Getting started](docs/getting-started.md) — build and first run
- [CLI](docs/user/cli.md) and [configuration](docs/user/config.md)
- [`regressiondata-check`](docs/user/regressiondata-check.md) and [`overlapdata-check`](docs/user/overlapdata-check.md)
- [Diagnostic subcommands](docs/user/diagnostics.md)
- [Troubleshooting](docs/user/troubleshooting.md)
- [Regression data](docs/regression_data/index.md)
- [Architecture](docs/dev/architecture.md)
- [Windows telemetry](docs/dev/windows/index.md) and [Sysmon coverage](docs/dev/windows/coverage.md)
- [macOS telemetry](docs/dev/macos/index.md)
- [Build](docs/dev/build.md)
- [Roadmap](docs/roadmap.md) — what is planned, with its tracking issues

## Code signing

The Windows executables (`sigmacatch-windows-sysmon.exe`,
`sigmacatch-windows-etw.exe`) ship unsigned: [SignPath
Foundation](https://signpath.org) declined the project's application
([#212](https://github.com/frack113/sigmacatch/issues/212)) for lack of public
visibility, and no paid certificate is used. On Windows, SmartScreen and
application control policies therefore see an unknown publisher on a first
run: check the download against its `.sha256`, Sigstore bundle and build
provenance like every other release file
([Build](docs/dev/build.md#code-signing)), or build it from source.

The macOS executables (`sigmacatch-macos-arm`, `sigmacatch-macos-x86`) are
not signed for distribution either: no Apple Developer ID is bought, so
Gatekeeper rejects them. Fetched with `curl` or copied with `scp`, a file
runs after `chmod +x`; downloaded with a browser, it is blocked at its first
launch until its quarantine attribute is removed
([Build](docs/dev/build.md#code-signing)).

They are built from this repository by the
[release workflow](.github/workflows/release.yml) on GitHub-hosted runners.
The kernel driver image is unsigned too and lab-only
([Distribution](docs/dev/windows/driver.md#distribution)).

## Maintainers

Team roles — committer, reviewer and approver:
[frack113](https://github.com/frack113). Pull requests from other contributors
are reviewed by a committer. Every team member uses multi-factor
authentication on GitHub.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Questions and bug reports go to the
[issue tracker](https://github.com/frack113/sigmacatch/issues).

## Security

Report vulnerabilities privately — see [SECURITY.md](SECURITY.md).

## Privacy

This program will not transfer any information to other networked systems
unless specifically requested by the user or the person installing or
operating it. The git features (clone, fetch and push over SSH, as configured
in `config.yaml`; off with `offline: true`) talk to the configured remotes,
GitHub by default — see the
[GitHub privacy statement](https://docs.github.com/site-policy/privacy-policies/github-general-privacy-statement).

## Credits

- [SigmaHQ](https://github.com/SigmaHQ/sigma) — the rule corpus.
- [EDR Telemetry](https://www.edr-telemetry.com/) — the telemetry categories
  behind the Windows coverage comparison.
- [Archify](https://github.com/tt-a1i/archify) — the interactive diagrams.

Thanks to [elhoim](https://github.com/elhoim) for his support.

## License

[MIT](LICENSE).

## Version history

See [docs/changelog.md](docs/changelog.md).
