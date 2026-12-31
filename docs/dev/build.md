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
runtime. The standalone tools are their own packages with no input and no
feature: `regressiondata-check` (`sigmacatch-regressiondata-check` in
`crates/tools/regressiondata-check`) and `overlapdata-check`
(`crates/tools/overlapdata-check`):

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
dropping those features; the release ships the standard superset. `winevt`
compiles as an empty shell on Linux, and the macOS input compiles its
cross-platform event model and returns "only available in a macOS build" at
runtime. The default feature set includes the Linux inputs, so a plain
`cargo build` produces a working Linux collector; `--no-default-features` is
only needed for a minimal build.

`SIGMACATCH_EBPF_OBJECT` may point at a prebuilt probe object. It must be
built from the current wire format and expose the `EVENTS_ABI_V2` map; an
older object is rejected at load time instead of decoding records with stale
layouts.

The Linux release binaries follow the `ubuntu-latest` runner image, so their
glibc requirement moves with that image (Ubuntu 26.04 currently means glibc
2.42). Build locally on an older LTS if you need broader compatibility. The
release ships `sigmacatch-linux-sysmon` (standard), `sigmacatch-linux-ebpf`,
`regressiondata-check` and `overlapdata-check`. The last two are static musl
builds with no glibc requirement: they run in other projects' CI and on any
runner image.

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

## Windows

```bash
cargo build --release -p sigmacatch                        # default: winevt + evtx here
cargo build --release -p sigmacatch --features etw         # + native ETW (no Sysmon)
cargo build --release -p sigmacatch --features etw,driver  # + kernel sensor client
cargo build --release -p sigmacatch --no-default-features --features winevt  # winevt only
```

On Windows the default feature set compiles `winevt` and `evtx`; the Linux
input crates are empty shells there, and the macOS input compiles its
cross-platform event model and returns "only available in a macOS build" at
runtime.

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
(`sigmacatch-driver-protocol`: wire record + IOCTLs, protocol version 7): a
mismatched pair logs a warning and the collector runs on ETW alone.

> The Windows CI job clippies, tests and builds both Windows flavours,
> including `winevt,evtx,etw,driver`; it is the only CI run of the
> `#[cfg(windows)]` tests. Cross-build the ETW route locally when touching it:
> `cargo xwin build --release --target x86_64-pc-windows-msvc -p sigmacatch
> --no-default-features --features winevt,evtx,etw,driver`.

## Code signing

The Windows executables ship unsigned: the [SignPath
Foundation](https://signpath.org) application was declined for lack of public
visibility ([#212](https://github.com/frack113/sigmacatch/issues/212)) and the
project does not buy a signing certificate. SmartScreen and application
control policies therefore see an unknown publisher; a download is verified
with its `.sha256`, Sigstore bundle and build provenance like every other
release file. The kernel driver is unsigned too and lab-only (see
[Distribution](windows/driver.md#distribution)).

The macOS executables (`sigmacatch-macos-arm`, `sigmacatch-macos-x86`) follow
the same decision: the project does not buy an Apple Developer ID, so they
are neither signed for distribution nor notarized. Gatekeeper rejects them
(`spctl --assess` answers `rejected`): the x86_64 build is not signed, the
arm64 build carries only the ad hoc signature the linker adds.

What Gatekeeper does depends on how the file arrived, not on the signature:

- **Fetched with `curl` or copied with `scp`**, the file carries no
  quarantine attribute and arrives in mode `644`: after `chmod +x`, it runs
  with no Gatekeeper prompt.
- **Downloaded with a browser**, the file carries the quarantine attribute
  and macOS 26 blocks its first launch from Terminal: a "Not Opened" dialog
  ("Apple could not verify … is free of malware that may harm your Mac or
  compromise your privacy") and no output. An ad hoc signature, with or
  without the hardened runtime, changes nothing, and `spctl --add` is no
  longer supported.

To run a file that carries the attribute:

```sh
xattr -d com.apple.quarantine sigmacatch-macos-x86
chmod +x sigmacatch-macos-x86
```

Measured on the test VMs (macOS 26.7.3 x86_64, macOS 27.2.1 arm64). Not
measured: the "Open Anyway" path of System Settings, a right-click Open,
and the first launch from Terminal on arm64.

- **Version resource.** `crates/sigmacatch/build.rs` embeds a `VERSIONINFO`
  resource in `sigmacatch.exe` (`ProductName` `sigmacatch`, `ProductVersion`
  the workspace version), shown in file properties and read by process and
  event tools. It needs a resource compiler: `rc.exe` from the Windows SDK on
  a native build, `llvm-rc` under `cargo xwin`; a build without one fails
  rather than ship an executable without its version.
- **Release workflow.** `build-windows-sysmon` and `build-windows-etw` build
  one executable each in parallel and upload them as
  `sigmacatch-windows-sysmon` and `sigmacatch-windows-etw`; the release job
  hashes, Sigstore-signs and attests both.

## macOS

```bash
cargo build --release -p sigmacatch --no-default-features --features macos,evtx
cargo test -p sigmacatch --no-default-features --features macos
```

The release binary also includes the cross-platform `evtx` one-shot input, so
`--evtx` works on every platform.

`Backend::Auto` tries the native `endpoint-sec` client and falls back to
Apple's `eslogger` when the binary is not entitled. On a stock machine with SIP
enabled only the `eslogger` path works; see [macOS telemetry](macos/index.md) for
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
# the standalone overlap checker
cargo xwin build --release --target x86_64-pc-windows-msvc -p overlapdata-check
```

The resulting binaries are under `target/x86_64-pc-windows-msvc/release/`.
GitHub Actions CI builds natively on `windows-latest`.

## Release pipeline

<!-- markdownlint-disable MD033 -->
<iframe src="../media/interactive/release-pipeline.html?embed=1" loading="lazy"
        title="Release pipeline, interactive (Flow + Live)"
        style="display:block;width:100%;aspect-ratio:1098/1200;border:0;margin:0 auto"></iframe>
<!-- markdownlint-enable MD033 -->

*A tag passes the changelog preflight, builds each artefact in its own job, then
the release job hashes, Sigstore-signs, attests and publishes it.*

## Binary size

Optimized release build: ~10 MB (a local observation on the
x86_64-pc-windows-msvc cross: `sigmacatch.exe` ~10.4 MB, ~11.7 MB with `evtx`;
not tracked per release).

Applied profile:

- `strip = true`
- `lto = true`
- `codegen-units = 1`
- tokio features: `rt`, `rt-multi-thread`, `macros`, `sync`, `time`, `signal`, `fs`, `io-util`, `process`
