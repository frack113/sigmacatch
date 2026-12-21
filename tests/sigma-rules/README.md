# Correlation and placeholder rule test lot

One self-contained Sigma root for validating every correlation type sigmacatch
supports on the three test platforms — the seven types of Sigma Correlation
Rules Specification v2.1.0 (`event_count`, `value_count`, `temporal`,
`temporal_ordered`, `value_sum`, `value_avg`, `value_percentile`) plus the
rsigma-only `value_median` — and five multi-source correlations whose sample
spans several files (see [Multi-file correlations](#multi-file-correlations)).
Four detection rules resolve `|expand` placeholders from CSV lookup tables
named in the `placeholders:` block of `config.yaml` (see
[Placeholder rules](#placeholder-rules)).

| Platform | Rules | Log source |
| --- | --- | --- |
| Linux | `rules/linux/**` | `sshd` syslog lines and `auditd` (`USER_AUTH`, `EXECVE`) |
| Windows | `rules/windows/**` | Security logon events `4625` (failure) and `4624` (success) |
| macOS | `rules/macos/**` | Endpoint Security `process_creation` events (flat fields) |

`config.yaml` sets `regression.correlation: true` and leaves `filter.product`
empty, so the collector applies its own platform default (`linux`, `windows`
or `macos`) and only that platform's rules load: 18 base rules and 11
correlations on Linux, 16 and 10 on Windows, 10 and 8 on macOS.

## Linux (AlmaLinux VM)

Eight single-source correlations, all SSH-themed, plus the three multi-source
ones of [Multi-file correlations](#multi-file-correlations). `sshd` login lines have no numeric field,
so the value aggregations run on auditd `EXECVE` records (`argc`).

| File under `rules/linux/` | Type | Trigger |
| --- | --- | --- |
| `builtin/sshd/mr_ssh_failed_login_event_count.yml` | `event_count` (`gte: 3`) | Three failed SSH password logins |
| `auditd/mr_ssh_failed_login_value_count.yml` | `value_count` (`field: msg`, `gte: 2`) | Two failed logins for different accounts |
| `builtin/sshd/mr_ssh_failed_then_success_temporal.yml` | `temporal` | Failed password then successful password login |
| `builtin/sshd/mr_ssh_failed_then_success_temporal_ordered.yml` | `temporal_ordered` | Same, in order |
| `auditd/execve/mr_ssh_exec_argc_value_sum.yml` | `value_sum` (`argc`, `gte: 4`) | `/bin/echo mr_sum_probe` twice |
| `auditd/execve/mr_ssh_exec_argc_value_avg.yml` | `value_avg` (`argc`, `gte: 3`) | `/bin/echo mr_avg_probe` then `... x y mr_avg_probe` |
| `auditd/execve/mr_ssh_exec_argc_value_percentile.yml` | `value_percentile` (`percentile: 50`, `argc`, `gte: 3`) | `/bin/echo mr_pct_probe` then `... x y mr_pct_probe` |
| `auditd/execve/mr_ssh_exec_argc_value_median.yml` | `value_median` (`argc`, `gte: 3`) | `/bin/echo mr_med_probe` then `... x y mr_med_probe` |

Offline replay (no collector): `regressiondata-check --path ./tests/sigma-rules`
replays the 25 stored samples — thirteen Linux `.log` samples under
`regression_data/rules/linux/` and twelve Windows `.evtx` samples under
`regression_data/rules/windows/`; it reads the placeholder values from this
directory's `config.yaml`. The multi-source samples (three Linux, two
Windows) were captured live on the VMs on 2026-12-20, the Linux ones with the
VM on UTC. The replay is not bound by the host clock: a sample whose events
are ahead of it (a fresh capture east of UTC) still replays.

Live test on a collector built from the current tree
(`--no-default-features --features auditd,builtin`):

```sh
rm -rf ~/corr_live && mkdir -p ~/corr_live/rules
scp -P 2222 -r tests/sigma-rules/rules/linux/. frack113@127.0.0.1:~/corr_live/rules/linux/
scp -P 2222 tests/sigma-rules/config.yaml frack113@127.0.0.1:~/corr_live/config.yaml
```

Run the collector from `~/corr_live` as `frack113` (member of `adm`, can read
`/var/log/secure` and `/var/log/audit/audit.log`) with `--inputs auditd,syslog`,
then from the host run `SSH_HOST=127.0.0.1 SSH_PORT=2222 SSH_USER=frack113
SSH_PASS=azerty ./probe_ssh.sh`. Wait one 30 s cycle, stop with
`touch .sigmacatch.stop`, and check the thirteen `info.yml` files under
`regression_data/`.

## Windows (Win11 VM)

Ten base rules / eight single-channel correlations, plus the two
multi-channel ones of [Multi-file correlations](#multi-file-correlations). Base rules match Security events `4625`
and `4624`; correlation fields use the raw JSON paths (`Event.System.*`,
`Event.EventData.*`) because the Windows field-name pipeline applies only to
detection rules, not to correlation rules.

| File under `rules/windows/builtin/security/` | Type | Trigger |
| --- | --- | --- |
| `mr_win_failed_logon_event_count.yml` | `event_count` (`gte: 3`, `group-by: TargetUserName`) | Three failed logons for one account |
| `mr_win_failed_logon_value_count.yml` | `value_count` (`TargetUserName`, `gte: 2`, `group-by: Computer`) | Failed logons for two accounts |
| `mr_win_logon_failure_then_success_temporal.yml` | `temporal` (4625 + 4624, same account) | Failure and success within 5 min |
| `mr_win_logon_failure_then_success_temporal_ordered.yml` | `temporal_ordered` | Failure then success |
| `mr_win_logon_eventid_value_sum.yml` | `value_sum` (`Event.System.EventID`, `gte: 9249`) | 4624 + 4625 for one account |
| `mr_win_logon_eventid_value_avg.yml` | `value_avg` (`> 4624` and `< 4625`) | One 4624 plus one 4625 (average 4624.5) |
| `mr_win_logon_eventid_value_percentile.yml` | `value_percentile` (`percentile: 50`, `> 4624` and `< 4625`) | Same pair (p50 4624.5) |
| `mr_win_logon_eventid_value_median.yml` | `value_median` (`> 4624` and `< 4625`) | Balanced 4624/4625 counts (median 4624.5) |

The synthetic JSON replay used to check these rules lives outside the shipped
lot; on the VM, `probe_windows.py` drives WinRM:

```sh
uv run --with 'pywinrm==0.5.0' --with 'requests-ntlm==1.3.0' \
    python probe_windows.py
```

It sends failed WinRM logons for `mr_win_burst` (3), `mr_win_spray1/2`,
`mr_win_multi` (2) and `frack113` (2), then one successful `frack113` logon —
which creates the 4624 needed by the temporal and numeric rules, and starts
PowerShell twice with the `mr_win_multi_probe` marker for the multi-channel
rules. Every WinRM session authenticating as
`frack113` also logs a 4624 (including the one that starts the collector), so
trigger the probes at least five minutes after the last `frack113` activity
when you want the numeric windows to contain only the probe events. The current
Windows collector reads events during its initial drain; start it after the
probes with `C:\Users\frack113\sigmacatch.exe -r 1 -v` (a build from the current
tree with `regression.correlation` support) from a fresh directory holding only
`rules/windows/` and `config.yaml`. Do **not** copy the shipped
`regression_data/` into a live directory: it now holds validated Linux and
Windows samples, and those entries mark their correlations as already
captured.

## macOS (macOS VM)

Ten base rules / eight correlations on `product: macos`,
`category: process_creation`. macOS events are flat JSON with Sigma field names
(`Image`, `ParentImage`, `CommandLine`, `User`, `ProcessId`, `UserId`), so the
correlation field references are the plain names.

| File under `rules/macos/process_creation/` | Type | Trigger |
| --- | --- | --- |
| `mr_macos_ssh_recon_event_count.yml` | `event_count` (`gte: 3`, `group-by: User`) | `id`, `whoami`, `uname` |
| `mr_macos_ssh_recon_value_count.yml` | `value_count` (`Image`, `gte: 2`) | Two distinct recon commands |
| `mr_macos_ssh_shell_then_recon_temporal.yml` | `temporal` (sshd shell + recon) | SSH shell and recon command |
| `mr_macos_ssh_shell_then_recon_temporal_ordered.yml` | `temporal_ordered` | Shell start then recon |
| `mr_macos_ssh_probe_value_sum.yml` | `value_sum` (`ProcessId`, `gt: 0`) | `/bin/echo mr_macos_sum_probe` |
| `mr_macos_ssh_probe_value_avg.yml` | `value_avg` (`ProcessId`, `gt: 0`) | `/bin/echo mr_macos_avg_probe` |
| `mr_macos_ssh_probe_value_percentile.yml` | `value_percentile` (`percentile: 50`, `ProcessId`, `gt: 0`) | `/bin/echo mr_macos_pct_probe` |
| `mr_macos_ssh_probe_value_median.yml` | `value_median` (`ProcessId`, `gt: 0`) | `/bin/echo mr_macos_med_probe` |

Endpoint Security events expose only `ProcessId`, `ParentProcessId` and
`UserId` as numeric fields, so the four value aggregations fire on the first
matching execution (`ProcessId > 0`). The macOS Endpoint Security runtime
needs root plus an interactive TCC approval and is not automatable from SSH;
`probe_macos.sh` is ready for a session where the `eslogger` backend is
allowed. The rules load cleanly with a macOS filter (`sigmacatch --dry-run` with
`filter.product: macos`). Note that `regressiondata-check` currently reinjects
`product: windows` for JSON samples, so macOS entries cannot be replayed by the
validator yet; use the live backend or a rule-loading dry-run.

## Multi-file correlations

These correlations combine base rules that read different log sources, so the
writer must split the sample into one file per source and list every file in
`info.yml` `path`. They check the multi-file output and the cross-file event
ordering of `regressiondata-check`.

| File | Type | Sources → sample files | Trigger |
| --- | --- | --- | --- |
| `rules/linux/correlation/mr_ssh_failed_login_multisource_temporal.yml` | `temporal` | sshd + auditd `USER_AUTH` → `sshd.log`, `audit.log` | One failed `frack113` password login |
| `rules/linux/correlation/mr_ssh_failed_login_multisource_event_count.yml` | `event_count` (`gte: 4`) | same → two events per file | Two failed `frack113` password logins |
| `rules/linux/correlation/mr_ssh_login_then_exec_multisource_temporal_ordered.yml` | `temporal_ordered` | sshd `Accepted` then auditd `EXECVE` → `sshd.log`, `audit.log` | `ssh frack113@vm 'sleep 2; /bin/echo mr_multi_probe'` |
| `rules/windows/correlation/mr_win_failed_logon_then_powershell_temporal_ordered.yml` | `temporal_ordered` | Security 4625 then Windows PowerShell 400 → `Security.evtx`, `Windows PowerShell.evtx` | Failed `mr_win_multi` logon, then `powershell … mr_win_multi_probe` |
| `rules/windows/correlation/mr_win_failed_logon_powershell_event_count.yml` | `event_count` (`gte: 4`) | same → two records per file | Two failed `mr_win_multi` logons, two PowerShell starts |

Expected output, per entry: one `info.yml` whose `path` lists exactly the two
files above, each file holding only that source's contributing events (every
record of each auditd event, the exported EVTX records), and
`regressiondata-check --path <dir>` passing on the captured directory.

The Linux samples mix dateless RFC3164 lines with timed auditd records. The
replay reads dateless lines in UTC, so the capture refuses such a sample (an
`error` naming the host UTC offset) when the VM is not on UTC: check
`timedatectl` first, or keep a non-UTC run to verify the refusal. The probe
fails `frack113` twice only, under the usual `pam_faillock` threshold of three.

## Placeholder rules

Four detection rules under `rules/<platform>/placeholder/` use `|expand`; their
values come from the CSV lookup tables of `lookups/`, which the `placeholders:`
block of `config.yaml` names (`file:`, plus `column:` when the values are not
in the first column). The collector and `regressiondata-check` both read
them. Each platform has one positive
rule and one where the placeholder sits in a negated filter — the case an
unresolved placeholder used to break silently (#129).

| File | Placeholder | Trigger |
| --- | --- | --- |
| `rules/linux/placeholder/mr_lnx_exec_probe_expand.yml` | `%LinuxProbes%` (custom name; `linux_probes.csv`, column `probe`: one exact value, one wildcard) | `/bin/echo mr_ph_echo_probe` and `/bin/echo mr_ph_alt_one`, not `/bin/echo mr_ph_unlisted` |
| `rules/linux/placeholder/mr_lnx_sshd_invalid_user_not_allowed_expand.yml` | `%SshAllowedProbes%` (`ssh_allowed_probes.csv`, a quoted wildcard) in `not filter_allowed` | Failed login for `mr_ph_blocked`; `mr_ph_allowed` is filtered |
| `rules/windows/placeholder/mr_win_failed_logon_admin_expand.yml` | `%Administrators%` (`administrators.csv`, two accounts) | Failed logons for `mr_win_ph_admin` and `mr_win_ph_root` |
| `rules/windows/placeholder/mr_win_failed_logon_not_service_expand.yml` | `%ServiceAccounts%` (`service_accounts.csv`, a wildcard) in `not filter_service` | Failed logon for any `mr_win_ph_` account but `mr_win_ph_svc1` |

The probes are the last section of `probe_ssh.sh` and `probe_windows.py`. The
samples were captured live on the VMs on 2026-12-20 (the Linux one on UTC),
from a fresh directory holding only the `placeholder/` rules and
`config.yaml`: one cycle counted 3 alerts on Linux (two probes, one account)
and 5 on Windows (two accounts for the administrator rule, three for the
not-service rule), so the wildcard values matched and both filters held. The
writer keeps the first matching event, so each sample holds one event.

Without the `placeholders:` block the four rules are rejected at load time and
their entries fail as `RULE NOT MATCHED`; a missing lookup file or column
fails the load and names the placeholder.

## Layout

Each YAML file is a multi-document file: one correlation document and its base
rule(s) in the same file, so the base rules are internal and only the
correlation writes a regression entry. The multi-file correlations live under
`rules/<platform>/correlation/`.
