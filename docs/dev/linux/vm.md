# Linux dev VM (AlmaLinux 10)

The QEMU/KVM AlmaLinux 10 VM used to validate the Linux collectors, a plain
QEMU process named `almalinux10` on the Linux host. It is the test box for the
`auditd`, `builtin`, `sysmon` and `ebpf` features, the Linux analogue of the
[Windows dev VM](../windows/vm.md).

## What is on it

- **AlmaLinux 10**, reached over SSH. Its DHCP address can change between
  boots; resolve it from the lease table rather than hard-coding it.
- `/usr/local/bin/sigmacatch-linux` — the deployed collector binary, plus
  `/usr/local/bin/sc_start.sh` and `sc_stop.sh` to run and stop it.
- `~/sigma` — a full SigmaHQ clone (not shallow: the collector fetches with
  complete history and builds its pushes on top), `~/config.yaml`,
  `~/AtomicRedTeam` and `~/logs`.
- `git` and an SSH key for git auth to the `frack113/sigma` fork.

The VM has **no Rust toolchain**: no `cargo`, `rustc`, `rustfmt` or `clippy`.
Build and lint on the host, upload the binaries, and use the VM only to check
runtime behaviour. `cargo fmt` / `clippy` / `test` and the `xwin` build stay on
the host; the VM answers the question the host cannot — do real auditd events
actually match?

## Discovering and reaching it

The helper scripts for this lab are local to the test environment, **not** in
this repository; a fresh clone does not have them. The underlying steps are:

```sh
# start the VM if needed; QEMU forwards the guest's SSH to the host
scripts/qemu-vm.sh start almalinux10     # the launcher lives outside this repo
scripts/qemu-vm.sh status almalinux10
ssh -p 2222 frack113@127.0.0.1
```

The VM runs as a plain QEMU process: no libvirt, no `virsh`, no bridge and no
DHCP — `-netdev user` forwards `127.0.0.1:2222` to the guest's port 22, and
nothing resolves the hostname `almalinux10`. Over SSH, `sudo` asks for the
password: supply it interactively or through your own secret manager, and never
store it in the repository. An exported `SSHPASS` is empty in the remote shell.

## Reference state before a validation

A validation must start from the same VM every time. A round run on a VM
changed by the previous one inherits its rotated logs, the files left in the
clone and the packages it gained, and two rounds no longer compare. Before the
first round, the VM therefore returns to its reference state: its base disk,
`almalinux10.qcow2`, with a fresh overlay on it. The launcher opens the overlay
by its exact name, so the new overlay takes the old one's name.

```bash
# VM stopped cleanly (qemu-vm.sh stop) and no qemu-system process left
cd /run/media/papa/Vm/Qemu/qcow2
qemu-img check almalinux10.1793480314
qemu-img create -f qcow2 -b "$PWD/almalinux10.qcow2" -B qcow2 almalinux10.1793480314.new
qemu-img info almalinux10.1793480314.new   # backing file: the absolute base path, 50 GiB
mv almalinux10.1793480314 almalinux10.1793480314.old-$(date +%Y%m%d-%H%M)
mv almalinux10.1793480314.new almalinux10.1793480314
```

The replaced overlay is kept as `.old-<date>`: it holds everything the VM
received since its base and is put back by renaming it. The rollback does not
touch the NVRAM. The base holds the VM as it was installed, so at the first
boot check what the round needs is there before relying on it — the git key
`~/.ssh/id_sigmacatch`, `~/config.yaml`, `sc_start.sh` and `sc_stop.sh`,
`~/AtomicRedTeam` — and push again what is missing. The [clean-room
reset](#clean-room-reset) of `~/sigma` then completes the reference state.

## Clean-room reset

Reusing `~/sigma` accumulates `sigmacatch/*` branches, untracked upstream files
from earlier fetches and locally generated regression data. Reset from scratch
instead of repairing: stop the collector, wipe `~/sigma`, re-clone with full
history, push a known `config.yaml` and verify with a read-only
`sigmacatch --dry-run --offline -v`. There is then nothing to restore after a
run.

For a validation run, force `contrib: false` in the pushed config: the log then
reads `No-contrib mode: push disabled — commits will be local only`, so nothing
reaches the remote fork. Do **not** force `offline: true` as well — offline
skips the `fetch` that makes the run representative. Local commits and the
`sigmacatch/<date>` branch are harmless on a fresh clone; the next reset wipes
them.

## A validation run

A validation run starts from the reference state: the VM was returned to
its base (see [Reference state before a
validation](#reference-state-before-a-validation)) and `~/sigma` was reset
(see [Clean-room reset](#clean-room-reset)). It then goes like this:

1. Record the baseline in `~/sigma` (`git log --oneline -1`, current branch,
   `git status`), so any side effect can be undone.
2. Build on the host:
   `cargo build --release -p sigmacatch --no-default-features --features auditd,builtin`
   and `cargo build --release -p sigmacatch-regressiondata-check`.
3. Upload both binaries to the VM as `sigmacatch-new` and
   `regressiondata-check-new`.
4. Validate regression data against the VM's **own** clone:
   `./regressiondata-check-new --path ~/sigma` — this differs from the host's
   clone. To attribute a mismatch to a dependency change, build the same tool
   against the older revision and compare the two outputs.
5. Check rule loading read-only: `./sigmacatch-new --dry-run --offline -v`.
   The `Loaded ...` line prints prose labels, not `LoadStats` field names:
   rule files failed to parse, rules ignore their timeframe, correlation rules
   dropped, filter rules dropped and generic network rules out of scope (the
   `LoadStats` fields are `rules_parse_failed`, `rules_timeframe_ignored`,
   `correlation_rules_dropped`, `filter_rules_dropped`,
   `network_rules_out_of_scope`).
6. Install the binary as `/usr/local/bin/sigmacatch-linux`, start a live
   capture with `sc_start.sh`, wait, then read `~/logs/sc_run.log` for the same
   counters. Stop with `sc_stop.sh`.
7. Restore: reset `~/sigma` to the baseline commit, force `master` back onto it
   and move `HEAD` with `git symbolic-ref HEAD refs/heads/master` (a plain
   `git checkout master` fails when untracked files block it). Confirm with
   `git ls-remote --heads origin 'sigmacatch/*'` that no push escaped.

Never run `git clean -fd` on this clone: the untracked Windows `.evtx`
regression entries are pre-existing data, not collector output.

## Regenerating the committed auditd fixture

The `passwd -S` sample in `crates/tools/regressiondata-check/tests/fixtures/sigma/` was captured on
this VM. To reproduce it, build with
`cargo build --release -p sigmacatch --no-default-features --features auditd,builtin`,
run the binary with a filter config pointing at the rule, execute `passwd -S`,
then stop gracefully with `touch .sigmacatch.stop`. Full details are in that
directory's `README.md`.

## Operational pitfalls

- Before any `lvremove` on the VM, check `/proc/cmdline` for `rd.lvm.lv=VG/LV`:
  deleting a boot-referenced logical volume drops the guest into a dracut
  emergency shell, whose shell has no `lvcreate` to repair it. Resize the disk
  with `qemu-img resize` or recreate the LV under the **same name** instead.
- Do not disable a feature to dodge an environment constraint. Install what is
  missing rather than neutralising the code under test.
- If a step fails, stop and report rather than working around it.
