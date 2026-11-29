# Linux collection

Capture-source problems specific to Linux. Back to [run and git failures](run.md).

## No capture source (Linux)

**Symptom:** startup bail when no compiled input has a source available.

**Cause:** each Linux collector is guarded by its source — the auditd
collector needs `/var/log/audit/audit.log`, the builtin syslog collector
needs one of the central/authpriv/cron files, the Sysmon tail needs
`sysmon`-tagged lines in central syslog.

**Fix:** start the source (auditd, syslog) or compile a feature whose
source exists. The eBPF collector also needs root or `CAP_BPF`+`CAP_PERFMON`:
without them the run aborts at startup (`insufficient privileges for the eBPF
collector`). A missing kernel BTF is not checked up front — the probe load
fails with a warning instead. A build with both `ebpf` and `sysmon` then falls
back to the Sysmon-for-Linux syslog tail; a build without `sysmon` runs
auditd/syslog with no sysmon source.
