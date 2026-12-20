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
kernel driver), Linux (auditd, syslog, Sysmon, eBPF) and macOS (Endpoint Security)
events, evaluates SigmaHQ rules, and writes regression data ready for
SigmaHQ pull requests.

## Quick start

```bash
git clone https://github.com/frack113/sigmacatch.git
cd sigmacatch
cargo build --release -p sigmacatch   # default features: the host's stable inputs
./target/release/sigmacatch           # first run writes config.yaml, then stops
```

The first run writes a `config.yaml` with placeholder values and exits; fill
it in and run again. The full path — every input feature, offline mode, fork
setup — is in [Getting started](docs/getting-started.md).

## Documentation

**https://frack113.github.io/sigmacatch/** — source in [`docs/`](docs/).

- [Getting started](docs/getting-started.md) — build and first run
- [CLI](docs/user/cli.md), [configuration](docs/user/config.md),
- [`regressiondata-check`](docs/user/regressiondata-check.md),
- [troubleshooting](docs/user/troubleshooting.md)
- [Regression data](docs/regression_data/index.md)
- [Architecture](docs/dev/architecture.md),
- [Windows telemetry without Sysmon](docs/dev/windows/index.md),
- [Sysmon coverage](docs/dev/windows/coverage.md),
- [macOS support](docs/dev/macos/index.md),
- [Build](docs/dev/build.md)

## Credits

- [SigmaHQ](https://github.com/SigmaHQ/sigma) — the rule corpus.
- [EDR Telemetry](https://www.edr-telemetry.com/) — the telemetry categories
  behind the Windows coverage comparison.
- [Archify](https://github.com/tt-a1i/archify) — the interactive diagrams.

Thanks to [elhoim](https://github.com/elhoim) for his support.

## Code signing policy

The Windows executables (`sigmacatch-windows-sysmon.exe`,
`sigmacatch-windows-etw.exe`) are to be signed with free code signing provided
by [SignPath.io](https://about.signpath.io), certificate by
[SignPath Foundation](https://signpath.org). The application is pending
([#212](https://github.com/frack113/sigmacatch/issues/212)): until it is
accepted, they ship unsigned, with a `.sha256`, a Sigstore bundle and build
provenance like every release file ([Build](docs/dev/build.md#code-signing)).

They are built from this repository by the
[release workflow](.github/workflows/release.yml) on GitHub-hosted runners and
signed only after a maintainer approves the signing request. The kernel driver
image is never signed by SignPath Foundation: it is lab-only
([Distribution](docs/dev/windows/driver.md#distribution)).

Team roles — committer, reviewer and approver:
[frack113](https://github.com/frack113). Pull requests from other contributors
are reviewed by a committer. Every team member uses multi-factor
authentication on GitHub and SignPath.

Privacy: this program will not transfer any information to other networked
systems unless specifically requested by the user or the person installing or
operating it. The git features (clone, fetch and push over SSH, as configured
in `config.yaml`; off with `offline: true`) talk to the configured remotes,
GitHub by default — see the
[GitHub privacy statement](https://docs.github.com/site-policy/privacy-policies/github-general-privacy-statement).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md).

## Security

Report vulnerabilities privately — see [SECURITY.md](SECURITY.md).

## License

MIT.

## Version history

See [docs/changelog.md](docs/changelog.md).
