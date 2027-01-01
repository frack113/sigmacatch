# Getting Started

The end-to-end first run: build the binary, fill in `config.yaml`, start a
capture, and check what was produced.

## Which path is yours?

| Path | For | What you need |
|---|---|---|
| **Discover** | A first look: run the release binary against the SigmaHQ rules on your machine and see what matches | A release binary and a copy of the rules; no account, no build — see [Discover](#discover-run-a-release-binary) |
| **Contribute** | Capture regression data and push it to your SigmaHQ fork | A GitHub fork, an SSH key, a source build or a release binary — the rest of this page, from [What you need](#what-you-need) |
| **Kernel lab** | Windows telemetry from the sigmacatch kernel driver, on a throwaway lab machine | Test-signing, a VM you can restore — [Kernel driver](dev/windows/driver.md), **lab only, never in production** |

## Discover: run a release binary

1. Download the binary for your system from the
   [latest release](https://github.com/frack113/sigmacatch/releases/latest),
   with its `.sha256`, and check it:
    - Linux: `sigmacatch-linux-sysmon` (`sha256sum -c sigmacatch-linux-sysmon.sha256`,
      then `chmod +x sigmacatch-linux-sysmon`);
    - Windows: `sigmacatch-windows-sysmon.exe` reads the Event Log channels
      (and Sysmon's, when installed); `sigmacatch-windows-etw.exe` adds native
      ETW, so Sysmon is not needed. Check with
      `Get-FileHash sigmacatch-windows-etw.exe` against the `.sha256`. The
      executables are not Authenticode-signed
      ([code signing](dev/build.md#code-signing)), so SmartScreen may warn on
      a first run;
    - macOS: `sigmacatch-macos-arm` (Apple silicon) or `sigmacatch-macos-x86`.
2. Get the rules, read-only:
   `git clone --depth 1 https://github.com/SigmaHQ/sigma.git`, in the folder
   that will hold your work.
3. Run the binary once: it writes `config.yaml` and stops. Set
   `offline: true` in its `git:` section — no account, no fork, no key, and
   sigmacatch never touches the clone's history.
4. Run it again (elevated on Windows for the `Security` and `System`
   channels). Matches are written under `./sigma/regression_data/`; stop with
   `touch .sigmacatch.stop` or Ctrl+C.

The release binaries, their `.sha256` and the Sigstore bundles are described in
[Build](dev/build.md).

## What you need

- **Rust 1.97.1+** (2024 edition, required by rsigma 0.31; the workspace declares `rust-version`). Building Windows from Linux additionally
  needs `cargo install cargo-xwin`.
- **A GitHub account with an SSH key and a fork of
  [SigmaHQ/sigma](https://github.com/SigmaHQ/sigma)** — sigmacatch pushes
  the captured regression data to your fork. Transport is SSH only; there is
  no HTTPS and no GitHub token. The first run adds a block to your
  `~/.ssh/config` that turns host-key checking off for GitHub only — see
  [What the first run writes to the SSH config](user/config.md#what-the-first-run-writes-to-the-ssh-config).
  - To just try the tool, skip the git part:
    [offline mode](user/config.md#git) needs no account, no fork and no key.
- **A capture source**:
  - **Windows** — admin rights are required for the `Security` and `System`
    channels; the other channels work without. Sysmon is **not** required: the
    `etw` feature captures the same telemetry natively (see
    [Windows telemetry](dev/windows/index.md)). The kernel driver is the
    Kernel lab path, never a requirement.
  - **Linux** — an auditd log at `/var/log/audit/audit.log` and/or the
    standard syslog files, readable by the user running sigmacatch: root, or
    a group that may read them (see
    [Permission denied](user/troubleshooting/linux.md#permission-denied-on-the-log-files)).
    See [Linux telemetry](dev/linux/index.md).
  - **macOS** — a macOS host (the executable cannot be linked from Linux).
    The Endpoint Security collector runs as root and uses Apple's `eslogger`
    on a stock machine — no entitlement needed. See
    [macOS telemetry](dev/macos/index.md).

## 1. Build

```bash
# Windows (default features — live Winevt + one-shot EVTX)
cargo build --release -p sigmacatch

# Windows with native ETW (add ,driver for the kernel sensor)
cargo build --release -p sigmacatch --features etw
cargo build --release -p sigmacatch --features etw,driver

# Linux (default features — auditd + syslog + Sysmon + EVTX, no root)
cargo build --release -p sigmacatch

# Minimal one-shot EVTX pass (cross-platform)
cargo build --release -p sigmacatch --no-default-features --features evtx
```

The full feature matrix (`sysmon`, `ebpf`), the kernel-driver build and
cross-compilation are in [Build](dev/build.md).

## 2. First run — fill in `config.yaml`

Run the binary in the directory that will hold your work:

```bash
./target/release/sigmacatch
```

The first run writes a `config.yaml` with placeholder values and **stops
with `exit 1`**. Edit the file:

```yaml
git:
  author: "your-github-username"      # the placeholder "sigmacatch" is rejected
  email: "you@example.com"            # required, must contain @
  fork_repo_url: "git@github.com:your-github-username/sigma.git"
```

Every other key has a working default. Re-run the same command.

## 3. What happens next

1. The sigma repo is cloned **shallow and sparse** (only `rules/`,
   `rules-emerging-threats/` and `regression_data/` materialize) under `./sigma`.
2. A working branch is created from it: `sigmacatch/<YYYYMMDD>` with
   `contrib: true`, the single branch `sigmacatch/local` otherwise.
3. The collector starts — the live Winevt collector together with one process
   source on Windows (the `sigmacatch` kernel driver when it is loaded, native
   ETW otherwise), or the selected Linux inputs in parallel (every compiled and
   available source by default) — and the engine evaluates events against the
   loaded rules.
4. Every 30 s, matched events are written as regression data under
   `./sigma/regression_data/` — one commit per captured rule.
5. With `git.contrib: true` (or `--contrib`), the commits are pushed to your
   fork after each cycle that produced commits, and once more on the final
   flush.

The full git mechanics are in [SigmaHQ workflow](dev/git.md); the output
format is specified in [Regression data](regression_data/index.md).

## 4. Stop the run

- **Graceful stop** (the in-flight cycle is drained, flushed and committed):
  `touch .sigmacatch.stop`
- **Bounded run**: `-r <N>` exits after N collection cycles
- **Ctrl+C**: the same graceful shutdown watch as the stop file — the
  in-flight cycle finishes, then the final flush drains, generates and
  uploads (upload errors are logged, not propagated)

## 5. Check what was produced

```bash
cargo build --release -p sigmacatch-regressiondata-check
./target/release/regressiondata-check
```

It replays every stored event through the detection engine and prints a
pass/fail summary (exit 1 on any failure). Full reference:
[regressiondata-check](user/regressiondata-check.md).

## Next steps

- [CLI](user/cli.md) — flags and `--evtx`
- [Diagnostic subcommands](user/diagnostics.md) — `check-filter`, `list-rules`
- [Configuration](user/config.md) — every `config.yaml` key
- [Troubleshooting](user/troubleshooting.md) — when the run refuses to go
- [regressiondata-check](user/regressiondata-check.md) — validate what was produced
- [overlapdata-check](user/overlapdata-check.md) — see which other rules also match a sample or a rule
- [Windows telemetry](dev/windows/index.md) — ETW and kernel-driver telemetry
