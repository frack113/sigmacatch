# CLI

`sigmacatch` is the collector binary: it captures live events (the Windows
Event Log channels next to one process source — the kernel driver when loaded,
native ETW otherwise — or the selected Linux inputs in parallel) and writes
SigmaHQ regression data. The one-shot EVTX pass is the `--evtx` flag below.

The standalone validator has its own page:
[`regressiondata-check`](regressiondata-check.md); the overlap checker has
[`overlapdata-check`](overlapdata-check.md). The diagnostic subcommands
(`check-filter`, `list-rules`) are in [Diagnostic subcommands](diagnostics.md).

The settings come from a single `config.yaml` in the working directory — there
is no `--config` flag. See [Configuration](config.md).

## Flags of the collector binary

```text
sigmacatch [OPTIONS]

  -a, --all-rules    Load all rules (ignore existing regression data)
  -c, --contrib      Enable push to the remote fork (neutralized by --offline)
  -o, --offline      No git operations at all (on-disk files as-is, no commit/push)
  -r, --max-runs <N> Exit after N collection cycles (0 = unlimited)
  -v, --verbose      Info-level logging on stderr
  -n, --dry-run      Read-only check: load the rules from git.sigma_repo_path
                     (default ./sigma) and build the engine — no data written,
                     no git/network operation (a given --hir-cache still writes)
      --author <NAME> Override the git author from config.yaml for this run
      --branch <NAME> Working branch name (default: sigmacatch/<YYYYMMDD> with
                      contrib on, sigmacatch/local otherwise)
       --evtx <PATH>  Directory of EVTX files to process (one-shot evtx input;
                      fails if the `evtx` feature is not compiled in)
      --hir-cache <PATH> Persistent HIR cache file (warm-start: skip rule
                      recompilation on next run; omit the flag to compile every run)
      --inputs <LIST> Linux sources to run, comma-separated (auditd, syslog,
                      sysmon, ebpf; default: all available)
      --diagnostics   Write one JSONL diagnostics object per generation cycle to
                      logs/diagnostics.jsonl (truncated at start)
  --help, -h         Print help and exit
```

A flag that takes a value (`--author`, `--branch`, `--evtx`, `--hir-cache`,
`--inputs`, `-r/--max-runs`) is rejected when it is given twice, with the
reason on stderr and exit 1 — the last value is never kept silently. A generation task that fails
ends the run with a non-zero status, and the final diagnostics object names the
failure. An
argument that is not valid UTF-8 (a file name with such bytes) is accepted as
the value of `--evtx` and `--hir-cache` only; anywhere else it is rejected the
same way instead of crashing. An empty author — `author: ""` in
`config.yaml` or `--author ""` — is refused like the placeholder one, unless
the run is offline.

`--diagnostics` writes the session's diagnostics file: a session header, one
cycle object per 30-second generation cycle and a final object after the final
flush. One line naming the file is printed on stderr at start; nothing else
changes (`-v`, `RUST_LOG` and `log.level_file` keep their meaning, nothing goes
to stdout, and `--dry-run` writes no file). The schema and the counters are on
[Diagnostic subcommands](diagnostics.md#-diagnostics-run-diagnostics-file).
Source losses (ETW lost events, driver ring overwritten records) are logged as
a warning once per source whether or not the flag is set: the generated
regression data may be incomplete.

`--dry-run` runs **before** logger init: it creates neither `config.yaml`
nor `logs/`, skips config validation entirely (git, filter, regression,
timeouts — only `placeholders:` is validated) and loads the rules from
`git.sigma_repo_path` (default `./sigma`) + builds the detection engine. The
only file it may write is the HIR cache when `--hir-cache` is given. Rules the engine rejects
cannot be detected, so the summary lists them individually — today that means
an unresolved `|expand` placeholder not configured under `placeholders:` (see
[troubleshooting](troubleshooting/run.md#a-rule-is-skipped-for-an-unresolved-expand-placeholder)) —
and the run still exits 0: one rejected rule must not hide the rest.

## `--evtx` — one-shot EVTX input (single run)

Requires the `evtx` feature (compiled in every default build). Instead of a
live source, the run reads a directory: it recursively scans `<EVTX_PATH>` for
`.evtx` files, parses each event in pure Rust and evaluates the rules. Matches
are written as SigmaHQ regression data (pure-Rust EVTX writer — never
`EvtExportLog`, since static events are not in the live Event Log), committed
per rule, and pushed to the configured working branch (default
`sigmacatch/<YYYYMMDD>`) on the configured fork. The run ends when the last
file is drained: one pass — read, detect, generate, commit/push — with no
collection loop. A failed final upload exits with a non-zero status. A commit or push that fails during a cycle is retried with the
next upload and by the final flush; data that cannot be sent at all leaves the
run with a non-zero status and an error naming its rules, the files staying
on disk.

**Usage:**

```text
sigmacatch --evtx <EVTX_PATH> [OPTIONS]

       --evtx <EVTX_PATH>  Directory of .evtx files, scanned recursively
   -v, --verbose        Info-level logging on stderr
   -h, --help           Print help and exit
```

It supports the common flags (`-a`, `-c`, `-o`, `-v`, `-n`, `--author`,
`--branch`); `--inputs` is not compatible with `--evtx` (the one-shot pass has
a single input). `-r/--max-runs N` is not ignored: the pass generates on the same
30-second cycle and stops after N cycles, then drains the already-running
enumeration for up to 10 s and generates one last time — a very small limit can
therefore still capture what it drained, and a large directory is cut short
only when the drain timeout expires. `-n/--dry-run` keeps its read-only
semantics.

The sigma repository and the regression output come from the config
(`git.sigma_repo_path`, relative paths resolved against the config file's
directory); regression data is written under
`<sigma_repo_path>/regression_data`.

## Linux: which sources run

Without `--inputs`, every compiled and available source runs in parallel (the
historical behaviour). `--inputs` selects a subset:

| Value | Source |
|---|---|
| `auditd` | auditd log at `/var/log/audit/audit.log` |
| `syslog` | builtin syslog files (central, authpriv, cron) |
| `sysmon` | Sysmon-for-Linux XML tail (requires the syslog file) |
| `ebpf` | native eBPF probes (requires root or CAP_BPF+CAP_PERFMON) |

`ebpf` and `sysmon` are alternative process sources and cannot be combined.
Naming a source that is not compiled in, or not available at startup, is a
clear error rather than a silent fallback:

```bash
sigmacatch --inputs auditd,syslog          # no eBPF, no privilege requirement
sigmacatch --inputs ebpf                   # fail fast if privileges are missing
```

The Linux release binaries are `sigmacatch-linux-sysmon` (standard:
`auditd`, `syslog`, `sysmon`, `evtx`) and `sigmacatch-linux-ebpf` (`auditd`,
`syslog`, `ebpf`).

## Windows: which sources run

There is no flag for this — the binary name and the machine decide:

| Binary | Build | Sources |
|---|---|---|
| `sigmacatch-windows-sysmon.exe` | `winevt,evtx` | Event Log channels (the Sysmon channel is collected when the loaded rules request it and Sysmon is installed) + one-shot EVTX |
| `sigmacatch-windows-etw.exe` | `winevt,evtx,etw,driver` | Event Log channels + native ETW, no Sysmon needed; the kernel driver when loaded, else native ETW; + one-shot EVTX |

The kernel driver ships apart, unsigned, as `sigmacatch_driver.sys`. It is
**lab only, never for production**: it may crash the operating system, and
loading it needs test-signing, see
[Driver distribution](../dev/windows/driver.md#distribution).

The `-sysmon` binary is the Event Log route and does not require Sysmon for
Windows. The `-etw` binary is the native route; it still reads the Event Log
channels and adds ETW/driver. Source builds use the same features:
`cargo build` is `winevt+evtx`; add `--features etw,driver` for the native
route.

On macOS the `macos` feature selects the single Endpoint Security collector
(`macos-es`): the native `endpoint-sec` client when the binary is entitled,
Apple's `eslogger` otherwise — see [macOS collector](../dev/collectors/macos.md).

The kernel driver (`sensor/windows`, a separate test-signed build) is
detected at startup by opening `\\.\sigmacatch`, and only one process source
runs at a time so nothing is reported twice. The driver owns process, file,
image, pipe, thread and registry-rename events; the ETW main session still
supplies what only user mode can observe (network connections, DNS, WMI,
registry create/set/delete, image/driver unload).

ETW needs an **elevated token** (`SeSystemProfilePrivilege`): without it the
ETW source fails, the fan-in logs the failure as a warning and the Event Log
channels keep running. In the driver build the ETW main session is its own
source (network, DNS, WMI, registry create/set, unloads), so its failure fails
that source the same way. The Sysmon-schema events are published under the
`sigmacatch` provider / `sigmacatch/Operational` channel, so stock Sysmon
rules (`service: sysmon`) match unchanged — the coverage comparison is
[Sysmon vs sigmacatch](../dev/windows/coverage.md), the implementation
notes are [Windows telemetry](../dev/windows/index.md).
