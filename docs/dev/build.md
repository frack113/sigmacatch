# Build

## Prerequisites

- Rust 2024 edition — 1.97.1+ required by rsigma 0.31; the workspace declares
  `rust-version = "1.97.1"` in `[workspace.package]`, inherited by every member,
  and uses `resolver = "3"`, so `cargo` refuses an older toolchain and will not
  resolve a dependency needing one
- For Windows cross-compilation from Linux: `cargo install cargo-xwin`
  (auto-downloads Windows SDK)
- For the macOS executable: a **macOS host** — the Linux cross-linker has no
  macOS SDK, so only `cargo check`/`cargo clippy` can cross-compile that target
- For the kernel driver only: a **Windows host** with WDK 10.0.22621, LLVM
  17.0.6 and the Visual Studio C++ workload (never `cargo xwin`)
- Platform inputs: see [What you need](../getting-started.md#what-you-need)

## Cargo features

The `sigmacatch` package builds one `sigmacatch` binary; the **cargo features**
select which inputs are compiled in, and `--inputs` narrows the Linux set at
runtime. The standalone `regressiondata-check` validator is its own package,
`sigmacatch-regressiondata-check` (`crates/tools/regressiondata-check`), with no
input and no feature:

| Feature | Input | Platform | Default? |
|---|---|---|---|
| `winevt` | Windows Event Log live (`EvtQueryW` → `EvtNext` → `EvtRender`) | Windows | yes |
| `etw` | native ETW sessions + TDH decode (Sysmon-schema events, no Sysmon) | Windows | no |
| `driver` | client of the `sigmacatch` kernel sensor (implies `etw`) | Windows | no |
| `evtx` | EVTX files one-shot, pure Rust | any | yes |
| `auditd` | auditd `/var/log/audit/audit.log` | Linux | yes |
| `builtin` | builtin syslog (central, authpriv, cron) | Linux | yes |
| `sysmon` | Sysmon-for-Linux XML tail (depends on `builtin`) | Linux | yes |
| `ebpf` | native eBPF probes (process/network/file/DNS) | Linux | no |
| `macos` | Endpoint Security (native client + `eslogger` fallback) | macOS | yes |

At runtime `--evtx <PATH>` selects the one-shot EVTX input; on Windows the
collector runs the Event Log channels next to exactly one process source (the
kernel driver when loaded, native ETW otherwise); on Linux every compiled **and
available** input runs in parallel unless `--inputs` selects a subset. Bail at
startup if no source is found or if an explicit `--inputs` source is not
available. The collectors' full specification (tailed files, guards, parsing)
lives in [Collectors](collectors/index.md); the runtime selection is documented
in [cli.md](../user/cli.md#linux-which-sources-run) and
[cli.md](../user/cli.md#windows-which-sources-run).

## Linux

```bash
# Standard Linux build: auditd + builtin syslog + Sysmon tail + one-shot EVTX.
# No root requirement; `--inputs` selects a subset at runtime.
cargo build --release -p sigmacatch --no-default-features --features auditd,builtin,sysmon,evtx

# Native eBPF probes (root/CAP_BPF+CAP_PERFMON required at runtime, kernel 5.14+/BTF,
#   nightly toolchain + bpf-linker to build the probes). Without that toolchain a local
#   build embeds an empty placeholder that the loader rejects; the build then runs
#   auditd/syslog with no eBPF source. On CI an empty placeholder is a hard build error,
#   never a fallback. eBPF stays a separate artefact: its runtime contract (privileges,
#   JSON output) is different from the standard build.
cargo build --release -p sigmacatch --no-default-features --features auditd,builtin,ebpf

# Lint (the eBPF toolchain and runtime contract keep the variants separate)
cargo clippy -p sigmacatch --no-default-features --features auditd,builtin,sysmon,evtx -- -W warnings
cargo clippy -p sigmacatch --no-default-features --features auditd,builtin,ebpf -- -W warnings
```

A minimal build without the Sysmon tail or EVTX writer remains possible by
dropping those features; the release ships the standard superset.

The Linux release binaries follow the `ubuntu-latest` runner image, so their
glibc requirement moves with that image (Ubuntu 26.04 currently means glibc
2.42). Build locally on an older LTS if you need broader compatibility. The
release ships `sigmacatch-linux-sysmon` (standard), `sigmacatch-linux-ebpf`
and `regressiondata-check`. The last one is a static musl build with no glibc
requirement: it runs in other projects' CI, on any runner image.

Every release file is a bare binary with a `<file>.sha256` (`sha256sum -c`
format) and a Sigstore `<file>.bundle` next to it:

```bash
sha256sum -c sigmacatch-linux-sysmon.sha256
cosign verify-blob --bundle sigmacatch-linux-sysmon.bundle \
  --certificate-identity-regexp '^https://github.com/frack113/sigmacatch/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  sigmacatch-linux-sysmon
chmod +x sigmacatch-linux-sysmon
```

## Code signing

The Windows executables are meant to be Authenticode-signed by
[SignPath Foundation](https://signpath.org), so SmartScreen and application
control policies see a known publisher
([#212](https://github.com/frack113/sigmacatch/issues/212)). Until the project
is accepted they ship unsigned, verifiable with their `.sha256`, Sigstore
bundle and build provenance like every other release file. The kernel driver
is out of scope: a SignPath signature would not make it loadable (see
[Distribution](windows/driver.md#distribution)).

What is in place:

- **Version resource.** `crates/sigmacatch/build.rs` embeds a `VERSIONINFO` resource
  in `sigmacatch.exe` (`ProductName` `sigmacatch`, `ProductVersion` the
  workspace version), the metadata SignPath checks before it signs. It needs a
  resource compiler: `rc.exe` from the Windows SDK on a native build,
  `llvm-rc` under `cargo xwin`; a build without one fails rather than ship an
  executable without its version.
- **Release workflow.** `build-windows` uploads the executables as
  `unsigned-x86_64-pc-windows-msvc`; the `sign-windows` job submits them with
  `signpath/github-action-submit-signing-request` and publishes the signed
  files as `sigmacatch-x86_64-pc-windows-msvc`, before the release job
  hashes, Sigstore-signs and attests them — Authenticode changes the bytes.
  While the repository variable `SIGNPATH_ORGANIZATION_ID` is unset, the job
  passes the unsigned files through, so a release works without SignPath.

To switch signing on once the project is accepted:

1. In SignPath, create the project `sigmacatch` with the trusted build system
   "GitHub.com" and the artifact configuration `windows-exe`:

    ```xml
    <artifact-configuration xmlns="http://signpath.io/artifact-configuration/v1">
      <parameters><parameter name="version" required="true" /></parameters>
      <zip-file>
        <pe-file-set product-name="sigmacatch" product-version="${version}">
          <include path="sigmacatch-windows-sysmon.exe" />
          <include path="sigmacatch-windows-etw.exe" />
          <for-each><authenticode-sign /></for-each>
        </pe-file-set>
      </zip-file>
    </artifact-configuration>
    ```

2. Create a CI user, a `test-signing` and a `release-signing` policy, each
   requiring a manual approval.
3. In GitHub, create the environment `signpath`, restricted to `v*` tags, with
   the secret `SIGNPATH_API_TOKEN` (the CI user's token).
4. Set the repository variable `SIGNPATH_ORGANIZATION_ID`. The policy defaults
   to `test-signing`; set `SIGNPATH_SIGNING_POLICY_SLUG` to `release-signing`
   after a test release checked the version match.

The [code signing policy](https://github.com/frack113/sigmacatch#code-signing-policy)
in the README states who approves a release and what the program sends over
the network.

`SIGMACATCH_EBPF_OBJECT` may point at a prebuilt probe object. It must be
built from the current wire format and expose the `EVENTS_ABI_V2` map; an
older object is rejected at load time instead of decoding records with stale
layouts.

The `winevt` feature compiles as no-op stubs on Linux. The default feature set
also includes the Linux inputs, so a plain `cargo build` produces a working
Linux collector; `--no-default-features` is only needed for a minimal build.

## Windows

```bash
cargo build --release -p sigmacatch                        # default: winevt + evtx here
cargo build --release -p sigmacatch --features etw         # + native ETW (no Sysmon)
cargo build --release -p sigmacatch --features etw,driver  # + kernel sensor client
cargo build --release -p sigmacatch --no-default-features --features winevt  # winevt only
```

On Windows the default feature set compiles `winevt` and `evtx`; its Linux and
macOS inputs build as inert stubs there.

The release ships two Windows collector binaries:
`sigmacatch-windows-sysmon.exe` (`winevt,evtx`, Event Log route) and
`sigmacatch-windows-etw.exe` (`winevt,evtx,etw,driver`, native ETW/driver
route). Both include the one-shot EVTX writer.

The **winevt** collector uses the native Winevt API on the resolved channels
and requires admin rights for the `Security` and `System` channels. The
**etw** collector adds the Sysmon-schema telemetry natively (elevated token
required); **driver** prefers the `sigmacatch` kernel sensor when its service is
loaded and falls back to ETW otherwise — the runtime split is in
[cli.md](../user/cli.md#windows-which-sources-run) and the coverage in
[Sysmon coverage](windows/coverage.md). The **evtx** input
(`live_capture() = false`) needs no Windows API, so it also
builds and runs on Linux (`--no-default-features --features evtx`); its
semantics are documented in [cli.md](../user/cli.md#-evtx-one-shot-evtx-input-single-run).

> The diagnostic subcommands (`check-filter`, `list-rules`) are always
> compiled into the binary — no extra feature is required.

### Kernel driver

`sensor/windows/` is a separate KMDF crate outside the workspace (like
`sensor/ebpf`), built with the WDK + LLVM **on Windows**:

```pwsh
cargo build --locked --release --target x86_64-pc-windows-msvc   # inside sensor/windows/
```

The artifact is `sigmacatch_driver.dll`; rename it to `.sys` for the service
(test-signing required, see [Driver distribution](windows/driver.md#distribution)).
Releases attach the same image, unsigned.
`.github/workflows/driver.yml` is the gate: it pins WDK 10.0.22621 and LLVM
17.0.6, and the local [Windows dev VM](windows/vm.md) builds with the same
settings. Driver and collector both depend on `sensor/windows/protocol/`
(`sigmacatch-driver-protocol`: wire record + IOCTLs, protocol version 6): a
mismatched pair logs a warning and the collector runs on ETW alone.

> The Windows CI job clippies, tests and builds both Windows flavours,
> including `winevt,evtx,etw,driver`; it is the only CI run of the
> `#[cfg(windows)]` tests. Cross-build the ETW route locally when touching it:
> `cargo xwin build --release --target x86_64-pc-windows-msvc -p sigmacatch
> --no-default-features --features winevt,evtx,etw,driver`.

## macOS

```bash
cargo build --release -p sigmacatch --no-default-features --features macos,evtx
cargo test -p sigmacatch --no-default-features --features macos
```

The release binary also includes the cross-platform `evtx` one-shot input, so
`--evtx` works on every platform.

`Backend::Auto` tries the native `endpoint-sec` client and falls back to
Apple's `eslogger` when the binary is not entitled. On a stock machine with SIP
enabled only the `eslogger` path works; see [macOS support](macos/index.md) for
the AMFI findings and the live-VM results.

The event model and the `eslogger` NDJSON parser are platform-independent and
also run on Linux with the same feature. The ES client and the process-spawning
code are compiled and tested only on macOS.

The macOS executable cannot be linked from Linux: the `aarch64-apple-darwin`
and `x86_64-apple-darwin` linkers need the macOS SDK and its frameworks. The C
dependencies (tree-sitter) do not cross-compile without that SDK either, so the
macOS CI jobs are the build and test gate; use a Mac for a local build. Releases
ship two binaries, built natively on `macos-latest` (arm64,
`aarch64-apple-darwin`) and `macos-15-intel` (x86_64, `x86_64-apple-darwin`):
`sigmacatch-macos-arm` and `sigmacatch-macos-x86`.

## Windows cross-compilation (from Linux)

```bash
# default features (winevt + evtx on Windows)
cargo xwin build --release --target x86_64-pc-windows-msvc -p sigmacatch
# winevt + evtx only (lean)
cargo xwin build --release --target x86_64-pc-windows-msvc -p sigmacatch \
  --no-default-features --features winevt,evtx
# winevt + etw (no driver: the driver crate needs the WDK on Windows)
cargo xwin build --release --target x86_64-pc-windows-msvc -p sigmacatch \
  --no-default-features --features winevt,etw
# the standalone validator
cargo xwin build --release --target x86_64-pc-windows-msvc -p sigmacatch-regressiondata-check
```

The resulting binaries are under `target/x86_64-pc-windows-msvc/release/`.
GitHub Actions CI builds natively on `windows-latest`.

## Binary size

Optimized release build: ~10 MB (observed on the x86_64-pc-windows-msvc
cross: `sigmacatch.exe` ~10.4 MB, ~11.7 MB with `evtx`).

Applied profile:

- `strip = true`
- `lto = true`
- `codegen-units = 1`
- tokio features: `rt`, `rt-multi-thread`, `macros`, `sync`, `time`, `signal`, `fs`, `io-util`, `process`
