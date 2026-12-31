# Diagnostics measurement round

The fixed measurement round behind the figures published in
[diagnostics synthesis](../docs/dev/diagnostics-synthesis.md). The same round is
run on every test VM at every version, so the figures of one version can be
compared with the figures of the previous one.

It is not the SigmaHQ clone and it is not the correlation test lot
(`tests/sigma-rules/`): the rules here are written for this round and match what
the payload does.

## Layout

| Path | Role |
|---|---|
| `config.yaml` | Run sigmacatch from this directory; it loads `./rules` and writes `./regression_data`. |
| `rules/<os>/` | The fixed rule set: `windows`, `linux`, `macos`. It includes correlation rules. |
| `regression_data/` | Empty at the start of every run. It is ignored by git; what a round writes stays on the VM. |
| `payload/` | What fires the rules on each VM. sigmacatch does not read it. |

## Rules of the round

- The rule set and the payload are frozen. They change together, and only when
  new telemetry is added.
- A rule has succeeded when the regression data it generated is on disk at the
  end of the run.
- The run is offline, with an empty `regression_data`, so every rule loads.
- The payload ends with a 30 second sleep and then writes the stop file, which
  stops sigmacatch.
- A round is launched only when its preconditions are met: macOS capture
  started, release builds everywhere, the driver loaded on Windows, a non-idle
  Linux VM, a conforming VM configuration.
- Windows and Linux are each measured in two modes: with and without the kernel
  driver on Windows, with and without the eBPF probe on Linux.
- Two or three runs are taken per version and mode. An intruder run is discarded
  and the median of the kept runs is published.

## Running a round

1. Copy this directory to the VM, or clone the repository at the version's tag.
2. Check that `regression_data/` is empty.
3. Start sigmacatch from this directory with `--diagnostics`.
4. Run the payload for the VM's platform.
5. Keep `logs/diagnostics.jsonl` and the list of the files written under
   `regression_data/`.

## macOS

Rules under `rules/macos/`, payload `payload/macos.sh`. A round is complete
when `regression_data/rules/macos/` holds one directory per rule of the first
column below (8 entries) and none for the control rule.

| Rule | Log source | Payload action |
|---|---|---|
| `dg_macos_marker_command` | `process_creation` | `/bin/echo sigmacatch-diag-echo` |
| `dg_macos_exact_image` | `process_creation` | `/usr/bin/true` |
| `dg_macos_tool_from_shell` | `process_creation` | `mkdir` of the work directory, started by the shell |
| `dg_macos_stages_temporal_ordered` | `process_creation` (correlation, `temporal_ordered`) | stage 1 marker, then stage 2 marker |
| `dg_macos_burst_event_count` | `process_creation` (correlation, `event_count`) | three runs of the burst marker |
| `dg_macos_file_created` | `file_event` | creation of `payload.created` (`create` event) |
| `dg_macos_file_deleted` | `file_event` | deletion of `payload.deleted` (`unlink` event) |
| `dg_macos_file_renamed` | `file_rename` | rename of `payload.rename.source` |
| `dg_macos_control_never_fires` | `process_creation` | nothing; must stay active |

The rule files load (`sigmacatch --dry-run` with `filter.product: macos`) and
`regressiondata-check` replays samples of each payload event, including a
negative test for the control rule. On the macOS test VMs (macOS 26 x86_64 and
macOS 27 arm64, 0.13.0, `eslogger` backend, run as root) the round wrote the
8 expected entries and nothing for the control rule, and sigmacatch stopped by
itself on the payload's stop file.

Two facts of the macOS capture matter when a rule is added to this set:

- `file_event` receives both `create` and `unlink` events. A rule that reads
  only the file name matches the creation of a file it wants to see deleted,
  so it must also select the `EventType`.
- Paths are canonical (`/private/tmp/...` for `/tmp/...`), and a file event
  carries neither `CommandLine` nor `ParentImage`.

Not covered yet on macOS: `setuid`, `sudo`, kernel extension load and console
login events, which carry no Sigma category of their own.
