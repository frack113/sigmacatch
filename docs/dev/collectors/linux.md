# Linux collectors

Each collector is guarded by its source; no source available → the collector
bails at startup.

- **auditd** — when `/var/log/audit/audit.log` exists: tail,
  linux-audit-parser parsing, grouping by event id `timestamp:sequence`,
  logsource `product:linux, service:auditd`. The events are built by
  `sigmacatch_core::audit_reader::EventGrouper`; `regressiondata-check` replays
  `.log` entries with `EventGrouper::replay()`, a detection-only view: the same
  fields (`node` included), a minimal `{stamp}` raw view for event time, and no
  group lines or raw field map. A line whose event id is not a wall-clock time
  (before 2000-01-01, or from 2100-01-01 on) is dropped like an unparsable
  line: the audit parser multiplies the id's seconds unchecked, which panics
  or wraps on an oversized value.
- **builtin syslog** — tails every existing file among central
  (`/var/log/messages`, `/var/log/syslog`), authpriv (`/var/log/secure`,
  `/var/log/auth.log`) and cron (`/var/log/cron`, `/var/log/cron.log`):
  RFC3164 lines, service derived from the program tag (fallback per file group:
  authpriv → `auth`, cron → `cron`). Lines tagged `sysmon` are excluded
  (handled by the dedicated collector).

The `sysmon` and `ebpf` features add a dedicated collector:

- **Sysmon eBPF (feature `ebpf`)** — embedded Aya probes
  (`sensor/ebpf`, nightly+bpf-linker, excluded from workspace). Coverage includes
  process creation/termination (EID 1/5), writes (EID 2, regular files only), network
  connect/accept/listen (EID 3/500), driver/module load (EID 6, including legacy
  `init_module` and `finit_module`), raw access to a device (EID 9), process
  access (EID 10), file create/delete (EID 11/23), pipe creation (EID 17), DNS
  query/response (EID 22/508), process tampering (EID 25), and extensions
  501-507 for credential/capability changes, rename/chmod/chown/truncate and
  module unload. Events are rendered as nested
  Sysmon-shaped JSON, mapped through the Linux field pipeline and injected via the same
  engine. Fork lineage, `accept(NULL)`, `recvfrom(NULL)` and `execveat(AT_EMPTY_PATH)` are
  handled explicitly. Runtime requirements: root, CAP_SYS_ADMIN, or both CAP_BPF+CAP_PERFMON
  (`has_required_privileges`; an automatic eBPF run bails without them, and
  `--inputs auditd,syslog` opts out) + a kernel with BTF — that last one is only
  discovered when the probe loads. SHA256 hashing of images is calculated
  userspace with cache (path,mtime). The probe embeds an `EVENTS_ABI_V3` marker; a prebuilt
  `SIGMACATCH_EBPF_OBJECT` without it is rejected. A failed probe load aborts an
  explicit eBPF run, or an automatic one without a fallback; an automatic run
  in a build with both `ebpf` and `sysmon` falls back to the Sysmon-for-Linux
  syslog tail when its file is available.
- **Sysmon-for-Linux tail (feature `sysmon`)** — central syslog
  lines tagged `sysmon` whose body is winevt XML (`parse_winevt_xml_both`, one parse for both
  views) → logsource
  `product:linux, service:sysmon` via channel `Linux-Sysmon/Operational`. Read-only, no
  Aya dependency.

## From sources to the engine

<!-- markdownlint-disable MD033 -->
<iframe src="../../media/interactive/linux-telemetry-flow.html?embed=1" loading="lazy"
        title="Linux sources and the shared tail, interactive (Flow + Live)"
        style="display:block;width:100%;aspect-ratio:1068/626;border:0;margin:0 auto"></iframe>
<!-- markdownlint-enable MD033 -->

*Four independent inputs behind source guards: three share the tail driver, eBPF
renders JSON, and `FanIn` merges the selected sources.*

## Shared tail driver

The `sigmacatch-input-tail` crate (`crates/collector/tail/src/lib.rs`) is the
shared tail driver for the Linux file collectors (auditd, builtin syslog,
sysmon): it owns the file handle, the 100 ms poll loop, replacement
detection and the channel, and drives a pure `LineHandler` per collector. A
poll reads up to 1 MiB and goes on reading at once when that budget is spent,
so a burst is read at parsing speed. Two kinds of replacement are detected
before a read:

- **rotation** — a new inode at the path: the unread tail of the replaced file
  is drained first, within the same per-poll budget, then the new file is read
  from offset 0. The lines written to the old file since the previous poll are
  not lost;
- **truncation in place** (`copytruncate`) — the same inode, shorter than the
  read offset: the read restarts at offset 0.

`LineHandler::on_rotate` fires once between the last line of the old content
and the first one of the new; just before it, `LineHandler::on_idle` fires at
the end of the replaced (or truncated) file, so an audit event still grouped
there is emitted. The unterminated tail of a replaced file is dropped. An unterminated line is held up to 1 MiB; a longer one is dropped up
to its newline with a warning. Each `LineHandler` turns whole lines into
events (`auditd` groups records by event id and flushes on sequence change or
idle poll; `syslog` emits one event per RFC3164 line, excluding `sysmon` lines;
`sysmon` parses XML bodies, skipping truncated ones). Gated on the tailing
features.
