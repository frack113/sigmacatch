# Diagnostics measurement round

The fixed measurement round behind the figures published in
[diagnostics synthesis](../docs/dev/diagnostics-synthesis.md). The same round is
run on every test VM at every version, so the figures of one version can be
compared with the figures of the previous one.

Unlike the SigmaHQ clone or the correlation test lot (`tests/sigma-rules/`),
the rules here are written for this round and match what the payload does.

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

## Scoring a round

`score.sh` reads what a run left behind and says nothing else: run it from
the directory sigmacatch ran in, after it stopped. It works on the files of
any platform, so the artifacts copied back from a Windows VM are scored on a
Linux host with `PLATFORM=windows`.

```sh
bash score.sh                      # the platform of this host
PLATFORM=windows bash score.sh     # files copied back from another host
```

It lists the rules that wrote nothing, gives the score (rules with regression
data over rules of the set, the control rule excluded), says whether the
control rule wrote anything, and compares the files on disk with the
`files_written` counter of the diagnostics file. It exits with a non-zero
status when the control rule wrote data.

## Command lines per VM and mode

A round is the same five steps on every VM: build, copy, run, payload,
score. The checkout holds the build commands, this directory and
`score.sh`. It does not hold what starts the VMs, what reaches them and,
on Windows, what runs a command with an elevated token: that tooling lives
with the maintainer and is described with each machine on the VM pages
([Linux](../docs/dev/linux/vm.md), [Windows](../docs/dev/windows/vm.md),
[macOS](../docs/dev/macos/vm.md)). The lines below call it through seven
variables; set them first with your own tooling.

```sh
VM=/path/to/vm-launcher                # $VM start <vm>, $VM stop <vm>
SSHOPTS="-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null"   # local port forwards: the host key changes with a reset
LSSH="ssh $SSHOPTS -p 2222 frack113@127.0.0.1"    # AlmaLinux 10
MSSH="ssh $SSHOPTS -p 2222 frack113@127.0.0.1"    # macOS x86_64 (arm64: port 2223, user frack)
WRM="/path/to/winrm-client"      # $WRM run '<command>' (prints the guest's exit status as STATUS: <n>),
                                 # $WRM put <local> <remote>, $WRM get <remote> <local>, $WRM ps (script on stdin)
SUDO_PASS='<password>'           # password of frack113 on the AlmaLinux VM
OUT=/tmp/diags-round              # a directory outside the checkout
mkdir -p "$OUT"
```

Six facts hold on every VM:

- sigmacatch is started from the directory that holds the `config.yaml` of
  this directory. Started from a directory without one, it writes a default
  `config.yaml` and exits, and that file then hides the one of the round.
- `logs/`, `regression_data/` and `.sigmacatch.stop` are removed before every
  run.
- sigmacatch is started detached: its standard streams go to files, and the
  start line ends with `;` before `nohup`, or the remote shell keeps the SSH
  session open. The number of its process is kept in `run.pid`, and the end
  of the round is the end of that process; a process started as root is
  waited for as root.
- The payload is started about 10 seconds after sigmacatch, once the first
  line of `logs/diagnostics.jsonl` (the `session` record) is there.
- The payload ends by writing the stop file; sigmacatch stops by itself and
  the round is scored afterwards.
- Nothing waits for a guest to answer after `$VM start <vm>`: the first line
  that reaches it runs once it does.

### Linux (AlmaLinux 10)

Two binaries are built on the host, one per mode, and each is sent with the
files of the round, under its own name.

```sh
D=/home/frack113/diag-round
$VM start almalinux10

cargo build --locked --release -p sigmacatch --no-default-features --features auditd,builtin,sysmon
tar -czf - -C diags . -C "$PWD/target/release" sigmacatch | $LSSH "mkdir -p $D && tar -xzf - -C $D && mv $D/sigmacatch $D/sigmacatch-noprobe"

cargo +nightly build --locked --release -p sigmacatch --no-default-features --features auditd,builtin,ebpf
ls -l target/release/build/sigmacatch-input-ebpf/*/out/sigmacatch_ebpf.o   # not 0 bytes, or the probe was not compiled
tar -czf - -C diags . -C "$PWD/target/release" sigmacatch | $LSSH "tar -xzf - -C $D && mv $D/sigmacatch $D/sigmacatch-ebpf"
```

Without the probe, as a regular user:

```sh
$LSSH "cd $D && rm -rf logs regression_data .sigmacatch.stop run.out run.err run.pid"
$LSSH "cd $D; nohup ./sigmacatch-noprobe --diagnostics --inputs auditd,syslog,sysmon > run.out 2> run.err < /dev/null & echo \$! > $D/run.pid"
sleep 10
$LSSH "head -1 $D/logs/diagnostics.jsonl"       # sources: auditd, syslog, sysmon
$LSSH "cd $D && bash payload/linux.sh"
$LSSH "while kill -0 \$(cat $D/run.pid) 2> /dev/null; do sleep 2; done"
$LSSH "cd $D && bash score.sh"
```

With the probe, as root (the payload too, for the raw disk read):

```sh
$LSSH "echo '$SUDO_PASS' | sudo -S -p '' rm -rf $D/logs $D/regression_data $D/.sigmacatch.stop $D/run.out $D/run.err $D/run.pid /tmp/sigmacatch-diag"
$LSSH "echo '$SUDO_PASS' | sudo -S -p '' bash -c 'cd $D; nohup ./sigmacatch-ebpf --diagnostics --inputs auditd,syslog,ebpf > run.out 2> run.err < /dev/null & echo \$! > $D/run.pid'"
sleep 10
$LSSH "head -1 $D/logs/diagnostics.jsonl"       # sources: auditd, syslog, ebpf
$LSSH "echo '$SUDO_PASS' | sudo -S -p '' bash -c 'cd $D && bash payload/linux.sh'"
$LSSH "echo '$SUDO_PASS' | sudo -S -p '' sh -c 'while kill -0 \$(cat $D/run.pid) 2> /dev/null; do sleep 2; done'"
$LSSH "cd $D && echo '$SUDO_PASS' | sudo -S -p '' bash score.sh"
```

End of the two modes:

```sh
$LSSH "echo '$SUDO_PASS' | sudo -S -p '' rm -rf $D /tmp/sigmacatch-diag"
$VM stop almalinux10
```

### Windows 11

One binary serves both modes: the kernel driver decides the mode when its
service is loaded. Both need an elevated token for the ETW sessions; a WinRM
session has a filtered one, so sigmacatch is started by a scheduled task that
runs with the highest privileges. The `$WRM run` lines are checked through
their output: a client that returns 0 whatever the guest answered says
nothing about a failure.

The driver mode needs the driver: built on the build VM
([Windows dev VM](../docs/dev/windows/vm.md)), copied on the test VM as
`C:\sigmacatch_driver_v7.sys`, signed with the VM's test certificate
(`CN=sigmacatch test`) and loaded by the service `sigmacatch`.

```sh
D='C:\Users\frack113\diag-round'
cargo xwin build --locked --release --target x86_64-pc-windows-msvc -p sigmacatch --no-default-features --features winevt,evtx,etw,driver
$VM start win11
tar -czf "$OUT/diags-win.tgz" -C diags . -C "$PWD/target/x86_64-pc-windows-msvc/release" sigmacatch.exe
$WRM run "cmd /c \"if not exist $D mkdir $D\""
$WRM put "$OUT/diags-win.tgz" "$D\\diags-win.tgz"
$WRM run "cmd /c \"cd /d $D && tar -xzf diags-win.tgz && findstr /c:offline: config.yaml\""
```

Without the driver:

```sh
$WRM ps <<'powershell'
$action = New-ScheduledTaskAction -Execute 'cmd.exe' -Argument '/c cd /d C:\Users\frack113\diag-round && sigmacatch.exe --diagnostics 1> run.out 2> run.err'
Register-ScheduledTask diag-run -Action $action -User frack113 -Password '<password>' -RunLevel Highest -Force | Out-Null
powershell
$WRM run 'cmd /c "cd /d C:\Users\frack113\diag-round && rmdir /s /q logs 2>nul & rmdir /s /q regression_data 2>nul & del /q .sigmacatch.stop 2>nul"'
$WRM ps <<'powershell'
Start-ScheduledTask diag-run
powershell
```

With the driver, the task starts its service first. The directory is cleaned
as above, the task is registered with this action and started:

```sh
$WRM run 'cmd /c "cd /d C:\Users\frack113\diag-round && rmdir /s /q logs 2>nul & rmdir /s /q regression_data 2>nul & del /q .sigmacatch.stop 2>nul"'
$WRM ps <<'powershell'
$action = New-ScheduledTaskAction -Execute 'cmd.exe' -Argument '/c sc start sigmacatch & cd /d C:\Users\frack113\diag-round && sigmacatch.exe --diagnostics 1> run.out 2> run.err'
Register-ScheduledTask diag-run -Action $action -User frack113 -Password '<password>' -RunLevel Highest -Force | Out-Null
Start-ScheduledTask diag-run
powershell
```

Payload and end of a round, either mode:

```sh
sleep 12
$WRM run 'cmd /c "findstr session C:\Users\frack113\diag-round\logs\diagnostics.jsonl"'   # sources of the mode
$WRM ps <<'powershell'
Set-Location C:\Users\frack113\diag-round
powershell.exe -ExecutionPolicy Bypass -File payload\windows.ps1 -SigmacatchCwd . -Marker sigmacatch-diag-ps
powershell
until $WRM run 'cmd /c "tasklist /NH | findstr /I sigmacatch.exe >nul"' | grep -q 'STATUS: 1'; do sleep 2; done
```

The score is computed on the host, from the files copied back:

```sh
$WRM run "cmd /c \"cd /d $D && tar.exe -czf round.tgz logs\diagnostics.jsonl regression_data\""
$WRM get "$D\\round.tgz" "$OUT/round.tgz"
rm -rf "$OUT/win" && mkdir "$OUT/win" && tar -xzf "$OUT/round.tgz" -C "$OUT/win" && cp -r diags/rules diags/score.sh "$OUT/win/"
(cd "$OUT/win" && PLATFORM=windows bash score.sh)
```

Another round after one with the driver needs a reboot first: the filter of
the driver stays loaded while its service is only stopped.

```sh
$WRM run 'shutdown /r /t 5'; sleep 75
```

End of the two modes. The filter of the driver is unloaded by the next boot
of the VM.

```sh
$WRM ps <<'powershell'
Unregister-ScheduledTask diag-run -Confirm:$false
Remove-Item -Recurse -Force C:\Users\frack113\diag-round
powershell
$VM stop win11
```

### macOS

The binary is built in the guest, from a copy of the checkout. For the arm64
guest, the port is 2223, the user `frack` and the target `aarch64-apple-darwin`.

```sh
$VM start macos
rsync -az --delete --exclude /.git --exclude /target --exclude /sigma --exclude /.venv-docs --exclude /site --exclude /.archify \
  -e "ssh $SSHOPTS -o BatchMode=yes -p 2222" \
  ./ frack113@127.0.0.1:~/sigmacatch/
$MSSH 'cd ~/sigmacatch && . "$HOME/.cargo/env" && cargo build --locked --release --target x86_64-apple-darwin -p sigmacatch --no-default-features --features macos'

D=/Users/frack113/diag-round
tar -czf - -C diags . | $MSSH "sudo -n rm -rf $D /tmp/sigmacatch-diag && mkdir -p $D && tar -xzf - -C $D && cp ~/sigmacatch/target/x86_64-apple-darwin/release/sigmacatch $D/"
$MSSH "cd $D && sudo -n ./sigmacatch --dry-run"
```

The collector runs as root (`sudo` without password on the VMs) and the
payload as the user.

```sh
$MSSH "cd $D && sudo -n rm -rf logs regression_data .sigmacatch.stop run.out run.err run.pid"
$MSSH "cd $D; sudo -n nohup ./sigmacatch --diagnostics > run.out 2> run.err < /dev/null & echo \$! > $D/run.pid"
sleep 10
$MSSH "head -1 $D/logs/diagnostics.jsonl"       # sources: macos-es
$MSSH "cd $D && bash payload/macos.sh"
$MSSH "while kill -0 \$(cat $D/run.pid) 2> /dev/null; do sleep 2; done"
$MSSH "cd $D && sudo -n bash score.sh"

$MSSH "sudo -n rm -rf $D /tmp/sigmacatch-diag"
$VM stop macos
```

## macOS

Rules under `rules/macos/`, payload `payload/macos.sh`. A round is complete
when `regression_data/rules/macos/` holds one directory per rule of the first
column below (11 entries) and none for the control rule.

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
| `dg_macos_whoami_from_shell` | `process_creation` | `/usr/bin/whoami` started by the shell |
| `dg_macos_markers_temporal` | `process_creation` (correlation, `temporal`) | two markers, in any order |
| `dg_macos_sudo` | no category (`sudo` event) | `sudo /bin/echo`, run by the payload |
| `dg_macos_control_never_fires` | `process_creation` | nothing; must stay active |

The three rules above the control rule were added after the first validation.
`dg_macos_sudo` was written on the VMs at its second attempt only: the `sudo`
event carries `CommandLine` = `/bin/echo`, without the arguments, so the rule
selects the event type and the image only.

The rule files load (`sigmacatch --dry-run` with `filter.product: macos`) and
`regressiondata-check` replays samples of each payload event, including a
negative test for the control rule. On the macOS test VMs (macOS 26.7.3
x86_64 and macOS 27.2.1 arm64, 0.13.0, `eslogger` backend, run as root) the
round of 2027-01-01 wrote the 11 expected entries and nothing for the control
rule, and sigmacatch stopped by itself on the payload's stop file. The first
validation had written the 8 entries of its rule set.

Two facts of the macOS capture matter when a rule is added to this set:

- `file_event` receives both `create` and `unlink` events. A rule that reads
  only the file name matches the creation of a file it wants to see deleted,
  so it must also select the `EventType`.
- Paths are canonical (`/private/tmp/...` for `/tmp/...`), and a file event
  carries neither `CommandLine` nor `ParentImage`.

Not covered yet on macOS: `setuid`, kernel extension load and console login
events, which carry no Sigma category of their own.

## Linux

Rules under `rules/linux/`, payload `payload/linux.sh`. The Linux VM is
measured in two modes. The eBPF probe and the Sysmon-for-Linux tail are
alternative process sources: sigmacatch refuses to run both
(`--inputs` cannot combine `ebpf` and `sysmon`).

| Mode | Build and run | Sources | Entries expected in `regression_data/rules/linux/` |
|---|---|---|---|
| with the eBPF probe | `--features auditd,builtin,ebpf` (nightly), `--inputs auditd,syslog,ebpf`, as root (the payload too, for the raw disk read) | `auditd`, `syslog`, the eBPF probe | 16 |
| without it | default features, as a regular user, `--inputs auditd,syslog,sysmon` | `auditd`, `syslog`, the Sysmon-for-Linux tail (Sysmon is installed on the VM) | 7 |

The rule set counts one control rule, which must stay active in both modes and
write nothing.

| Rule | Source | Payload action |
|---|---|---|
| `dg_linux_auditd_marker_exec` | auditd (`EXECVE` record) | `/bin/echo sigmacatch-diag-echo` |
| `dg_linux_auditd_burst_event_count` | auditd (correlation, `event_count`) | three runs of the burst marker |
| `dg_linux_syslog_marker` | builtin syslog | a `logger` line tagged `sigmacatch-diag` |
| `dg_linux_sysmon_marker_command` | Sysmon schema (`process_creation`) | `/bin/echo sigmacatch-diag-echo` |
| `dg_linux_sysmon_file_created` | Sysmon schema (`file_event`) | creation of `payload.created` |
| `dg_linux_sysmon_loopback_connection` | Sysmon schema (`network_connection`) | a TCP connection to `127.0.0.1:59999` opened by bash |
| `dg_linux_sysmon_process_terminated` | Sysmon schema (`process_termination`) | `hostname` run and finished |
| `dg_linux_sysmon_file_written` | Sysmon schema (`file_change`) | a write to `payload.written` through `tee` |
| `dg_linux_sysmon_file_truncated` | Sysmon schema (`file_truncate`, sigmacatch extension) | truncation of `payload.truncate` |
| `dg_linux_sysmon_file_chmod` | Sysmon schema (`file_chmod`, sigmacatch extension) | `chmod 600` on `payload.chmod` |
| `dg_linux_sysmon_file_renamed` | Sysmon schema (`file_rename`, sigmacatch extension) | rename of `payload.rename.source` |
| `dg_linux_sysmon_file_deleted` | Sysmon schema (`file_delete`) | deletion of `payload.trash` |
| `dg_linux_sysmon_pipe_created` | Sysmon schema (`pipe_created`) | the named pipe `payload.fifo` |
| `dg_linux_sysmon_listen` | Sysmon schema (`network_listen`, sigmacatch extension) | the loopback listener on port 59999 |
| `dg_linux_sysmon_dns_query` | Sysmon schema (`dns_query`) | a query for `sigmacatch-diag.invalid` |
| `dg_linux_sysmon_raw_device_read` | Sysmon schema (`raw_access_thread`) | a read of the first sector of the root disk |
| `dg_linux_auditd_control_never_fires` | auditd | nothing; must stay active |

The rules after `dg_linux_sysmon_file_created` were added after the first
validation. With the eBPF sensor, the payload run as root, a round on the VM
writes all of them. The probe reports a raw path only (`/dev/dm-0`, not
`/dev/mapper/...`), so the payload resolves the path before it reads the root
disk. With the Sysmon tail, the configuration of the VM reports the process
termination and the file deletion of these rules.

Not covered on Linux: driver and module load (event 6), process access (10),
process tampering (25), credential and capability change (501, 502).

The probe keeps the path of a descriptor from its open to its close, keyed by
the process that opened it. A descriptor inherited from another process (a
shell redirection) is therefore resolved only while it stays open.

The three Sysmon schema rules read the events of the eBPF probe and of
Sysmon-for-Linux alike. Without the probe, only `dg_linux_sysmon_file_created`
stays active: the Sysmon configuration of the VM does not report the creation
of the file. That lower score is expected and must be the same at every
version.

The `session` line of the diagnostics file names the sources: `ebpf` with
the probe, `sysmon` with the tail, next to `auditd` and `syslog` in both
modes.

Validated on the AlmaLinux 10 VM with sigmacatch 0.13.0 release: the first
six rules written 6/6 with the probe and 5/5 without it, the control rule active in both, sigmacatch
stopped by itself on the payload's stop file. `regressiondata-check` replays
the samples captured on the VM (5/5 and 6/6). On 2027-01-01 (0.13.0, six
kernel 6.12.0) a round wrote 16/16 with the probe and 7/16 without it.

Facts of the Linux capture that matter when a rule is added to this set:

- `Image` differs by source: the probe reports the path as typed (`/bin/echo`),
  Sysmon-for-Linux the resolved path (`/usr/bin/echo`), auditd `exe=` the
  resolved path.
- The syslog line of the payload is written to `/var/log/messages` with its
  tag unchanged.

## Windows

Rules under `rules/windows/`, payload `payload/windows.ps1` (PowerShell 5.1).
Windows is measured in two modes with the same rule set, since the kernel
driver and the ETW process session are alternative process sources. Both modes
need the `etw` feature and an elevated token for the ETW session; the
`driver` feature adds the driver mode.

| Mode | Sources of sigmacatch |
|---|---|
| with the driver | `winevt`, `driver`, `etw` (main session only) |
| without it | `winevt`, `etw` (both sessions) |

The rule set counts one control rule, which must stay active in both modes and
write nothing. It did on every run of the Windows VM.

| Rule | Source | Payload action |
|---|---|---|
| `dg_windows_powershell_start` | Event Log channel `Windows PowerShell` (event 400) | the payload is started with the marker on its command line |
| `dg_windows_marker_command` | Sysmon schema (`process_creation`) | `cmd.exe /c echo sigmacatch-diag-echo` |
| `dg_windows_burst_event_count` | Sysmon schema (correlation, `event_count`) | three runs of the burst marker |
| `dg_windows_file_created` | Sysmon schema (`file_event`) | creation of `payload.created` |
| `dg_windows_loopback_connection` | Sysmon schema (`network_connection`) | a TCP connection to `127.0.0.1:59999` opened by PowerShell |
| `dg_windows_dns_query` | Sysmon schema (`dns_query`) | a query for `sigmacatch-diag.invalid` |
| `dg_windows_registry_value_set` | Sysmon schema (`registry_set`) | a value written under `HKCU\sigmacatch-probe` |
| `dg_windows_registry_key_created` | Sysmon schema (`registry_add`) | creation of the key `HKCU\sigmacatch-probe` |
| `dg_windows_registry_key_renamed` | Sysmon schema (`registry_rename`), driver only | rename of the key to `sigmacatch-probe-renamed` with `NtRenameKey` |
| `dg_windows_registry_key_deleted` | Sysmon schema (`registry_delete`) | deletion of the renamed key |
| `dg_windows_file_executable_detected` | Sysmon schema (`file_executable_detected`), driver only | a file starting with `MZ` (`payload.exe.mz`) |
| `dg_windows_file_deleted` | Sysmon schema (`file_delete`), driver only | deletion of `payload.deleted` |
| `dg_windows_file_creation_time_changed` | Sysmon schema (`file_change`), driver only | a new creation time on `payload.created` |
| `dg_windows_stream_created` | Sysmon schema (`create_stream_hash`), driver only | an alternate data stream on `payload.stream` |
| `dg_windows_image_loaded` | Sysmon schema (`image_load`), driver only | `msi.dll` loaded by PowerShell |
| `dg_windows_pipe_created` | Sysmon schema (`pipe_created`), driver only | the named pipe `sigmacatch-diag-pipe` |
| `dg_windows_process_terminated` | Sysmon schema (`process_termination`), driver only | `hostname.exe` run and finished |
| `dg_windows_process_accessed` | Sysmon schema (`process_access`), driver only | `timeout.exe` opened for read by PowerShell |
| `dg_windows_remote_thread` | Sysmon schema (`create_remote_thread`), driver only | a thread created by PowerShell in `timeout.exe` |
| `dg_windows_raw_device_read` | Sysmon schema (`raw_access_thread`), driver only | the first 512 bytes of `\\.\PhysicalDrive0` |
| `dg_windows_control_never_fires` | Sysmon schema (`process_creation`) | nothing; must stay active |

The rules marked "driver only" need the kernel driver; they stay active in the
mode without it, as do `dg_windows_file_created` and
`dg_windows_file_executable_detected`. The payload steps for the registry
rename, the process access, the remote thread and the raw device read call
the Win32 and NT APIs. `Rename-Item` is not used for the key: it recreates the
key under its new name instead of renaming it.

Not covered on Windows: driver load (event 6), process tampering (25), WMI
events (19 to 21), and every Event Log channel log source other than the
PowerShell start.

### State on the Windows VM (sigmacatch 0.13.0)

The rules load (`sigmacatch --dry-run` with `filter.product: windows`: 21
rules) and `regressiondata-check` replays hand-written samples of each payload
event. On the Windows VM (sigmacatch 0.13.0, `winevt,etw,driver`, elevated) a
round wrote:

- with a driver built since the fix of #282, 20 of the 20 rules;
- without the driver, the 7 rules this mode produces (`process_creation`,
  the correlation, `dns_query`, `registry_add`, `registry_set`,
  `registry_delete`, `network_connection`).

On 2027-01-01, on a VM whose Event Log channels still held the payloads of
31 December, the same two rounds wrote 20 of 20 with the driver and 12 of 20
without it:

- with the driver, 11 entries came from the payload's own events (provider
  `sigmacatch`, dated inside the round); the other 9 were written by events
  of 31 December, replayed at the start;
- without the driver, the 3 `registry_*` entries came from the payload's
  own events (provider `sigmacatch`, through the ETW main session); the
  other 9 were written by replayed events of 31 December.

The four other rules of the mode without the driver (`process_creation`, the
correlation, `dns_query`, `network_connection`) were retired by replayed
Sysmon events of 31 December before the payload ran: the trap described
below. The seven rules of the earlier run need channels that hold no earlier
payload.

The Event Log channels are read live since #276 (the first events of the
payload reach the engine 0.3 to 0.5 s after its start). Sysmon is installed on
the VM, so its channel is followed live too: in the mode without the driver,
rules of the Sysmon schema can be written from a live Sysmon event, and the
entry then measures Sysmon, not sigmacatch.

Two choices of the rules follow from what the driver reports:

- `dg_windows_burst_event_count` groups on `Event.EventData.ParentProcessId`,
  not on `User`: the process creation of a process that already exited
  carries no `User`, and an event that lacks the group-by field is ignored
  by the correlation. `ParentProcessId` is always carried.
- `dg_windows_registry_key_renamed` reads the new key name in `TargetObject`,
  as the rules written against Sysmon do; a binary built before the fix put
  the old name there.

Two traps of the Windows VM for this round:

- Sysmon is installed on it and writes the Sysmon channel. At each start of
  sigmacatch the channel is replayed, and a rule without a marker of its own
  (`dg_windows_loopback_connection`, fixed port) is satisfied by an earlier
  payload's event before the live one arrives.
- The next start of sigmacatch replays the events of the previous payload
  through the same channel.

The channels keep the events of the earlier payloads across a reboot. At the
first start after one, sigmacatch drains them again and replays the events of
the previous payloads (44 293 events received in the first cycle on
2027-01-01), which retires rules on stale events. A round on such a VM
measures the replay as much as the payload; one without it needs the two
channels emptied first.

Three facts of the Windows capture matter when a rule is added to this set:

- correlation fields read the raw event paths (`Event.EventData.ParentProcessId`),
  because the Windows field-name pipeline maps the names of detection rules
  only;
- classic PowerShell events are read on the channel named `Windows PowerShell`,
  and their unnamed data elements are joined into the `Data` field;
- paths differ by source: the driver reports NT paths (`\??\C:\...` and
  `\Device\HarddiskVolume...`), the ETW sessions DOS paths, and the registry
  rule reads `TargetObject` under `HKU\<SID>`, not `HKCU`.
