# Linux collection

Capture-source problems specific to Linux. Back to [run and git failures](run.md).

## Permission denied on the log files

**Symptom:** `collector finished with error: syslog: failed to open
/var/log/messages: Permission denied (os error 13)`, then `all N collector(s)
failed — no source active anymore`, and the run stops with that error (a live
run no longer idles once no source is left).

**Cause:** the collectors tail the log files as the user running sigmacatch.
Fedora and RHEL keep `/var/log/messages`, `/var/log/secure` and
`/var/log/audit/` readable by root only; Debian and Ubuntu let the `adm` group
read `/var/log/syslog` and `/var/log/auth.log`.

**Fix:** run sigmacatch as root, or give its user read access: on Debian and
Ubuntu, add it to `adm` (`sudo usermod -aG adm "$USER"`, then log in again);
for auditd, set `log_group` in `/etc/audit/auditd.conf` (see `auditd.conf(5)`)
to a group of that user, check that `/var/log/audit/` lets that group in, and
restart auditd. The `--inputs` flag limits the run to the sources it can
read.

## No capture source (Linux)

**Symptom:** startup bail when no compiled input has a source available.

**Cause:** each Linux collector is guarded by its source — the auditd
collector needs `/var/log/audit/audit.log`, the builtin syslog collector
needs one of the central/authpriv/cron files, and the Sysmon tail needs the
central syslog file to exist (it emits nothing until `sysmon`-tagged lines
appear).

**Fix:** start the source (auditd, syslog) or select a compiled source with
`--inputs`. The eBPF collector also needs root, `CAP_SYS_ADMIN`, or
`CAP_BPF`+`CAP_PERFMON`:
without them an automatic eBPF run aborts at startup (`insufficient privileges
for the eBPF collector`); `--inputs auditd,syslog` opts out without eBPF.
A missing kernel BTF is not checked up front. An explicit eBPF load failure
aborts the run; an automatic one aborts too unless the binary also has `sysmon`
and the Sysmon-for-Linux syslog file is available — it then warns and falls
back to the tail.
