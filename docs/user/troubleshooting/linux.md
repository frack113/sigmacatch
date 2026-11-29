# Linux collection

Capture-source problems specific to Linux. Back to [run and git failures](run.md).

## No capture source (Linux)

**Symptom:** startup bail when no compiled input has a source available.

**Cause:** each Linux collector is guarded by its source — the auditd
collector needs `/var/log/audit/audit.log`, the builtin syslog collector
needs one of the central/authpriv/cron files, the Sysmon tail needs
`sysmon`-tagged lines in central syslog.

**Fix:** start the source (auditd, syslog) or select a compiled source with
`--inputs`. The eBPF collector also needs root or `CAP_BPF`+`CAP_PERFMON`:
without them an automatic eBPF run aborts at startup (`insufficient privileges
for the eBPF collector`); `--inputs auditd,syslog` opts out without eBPF.
A missing kernel BTF is not checked up front. An explicit eBPF load failure
aborts the run; an automatic one aborts too unless the binary also has `sysmon`
and the Sysmon-for-Linux syslog file is available — it then warns and falls
back to the tail.
