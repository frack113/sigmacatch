#!/bin/bash
# SPDX-License-Identifier: MIT
# SPDX-FileCopyrightText: 2026 sigmacatch contributors
# Diagnostics measurement round: the Linux payload (auditd, builtin syslog, Sysmon schema).
#
# Fires the rules under diags/rules/linux, then stops sigmacatch. The rules of the
# Sysmon schema read the events of the eBPF probe and of Sysmon-for-Linux alike.
# Run it on the Linux VM, in the directory sigmacatch was started from, while
# sigmacatch captures with --diagnostics:
#   bash payload/linux.sh
# To run it from another directory, give the directory sigmacatch runs in:
#   SIGMACATCH_CWD=/path/to/diag bash payload/linux.sh
#
# The payload is frozen: it changes only together with the rule set.
set -euo pipefail

SIGMACATCH_CWD="${SIGMACATCH_CWD:-.}"
STOP_FILE="${STOP_FILE:-$SIGMACATCH_CWD/.sigmacatch.stop}"
WORK="/tmp/sigmacatch-diag"
PORT=59999
SLEEP_SECONDS="${SLEEP_SECONDS:-30}"

# A stop file left by an earlier run would stop sigmacatch at once.
rm -f "$STOP_FILE"
rm -rf "$WORK"
mkdir -p "$WORK"

# dg_linux_sysmon_file_created (file create, by the shell itself)
printf 'diagnostics measurement round\n' > "$WORK/payload.created"

# dg_linux_auditd_marker_exec and dg_linux_sysmon_marker_command (one exec, two sources)
/bin/echo sigmacatch-diag-echo

# dg_linux_syslog_marker (a syslog line with the payload's program tag)
/usr/bin/logger -t sigmacatch-diag "sigmacatch-diag-syslog"

# dg_linux_auditd_burst_event_count (three execs of one command)
/bin/echo sigmacatch-diag-burst
/bin/echo sigmacatch-diag-burst
/bin/echo sigmacatch-diag-burst

# dg_linux_sysmon_loopback_connection and dg_linux_sysmon_listen (a TCP
# connection opened by bash to a loopback listener).
# A python listener accepts it once; without python3 the step is skipped and
# the rules stay active, which the score of the round shows.
if command -v python3 >/dev/null 2>&1; then
    python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 59999)); s.listen(1); c, _ = s.accept(); c.close()' &
    listener=$!
    sleep 1
    exec 3<>/dev/tcp/127.0.0.1/$PORT
    exec 3>&-
    wait "$listener"
else
    echo "python3 not found: the loopback connection step is skipped" >&2
fi

# dg_linux_sysmon_file_written (a write to a regular file). The descriptor is
# opened by the process that writes it: tee opens the file itself, while a
# shell redirection would open it in the shell and the probe resolves a
# descriptor only for the process that opened it.
printf 'diagnostics measurement round\n' | /usr/bin/tee "$WORK/payload.written" > /dev/null

# dg_linux_sysmon_file_truncated (the path is read back from the open of the descriptor)
printf 'data\n' > "$WORK/payload.truncate"
/usr/bin/truncate -s 0 "$WORK/payload.truncate"

# dg_linux_sysmon_file_chmod
printf 'mode\n' > "$WORK/payload.chmod"
/bin/chmod 600 "$WORK/payload.chmod"

# dg_linux_sysmon_file_renamed (source path and target path)
printf 'rename\n' > "$WORK/payload.rename.source"
/bin/mv "$WORK/payload.rename.source" "$WORK/payload.renamed"

# dg_linux_sysmon_file_deleted
/usr/bin/touch "$WORK/payload.trash"
/bin/rm "$WORK/payload.trash"

# dg_linux_sysmon_pipe_created (a named pipe)
/usr/bin/mkfifo "$WORK/payload.fifo"

# dg_linux_sysmon_process_terminated
/usr/bin/hostname > /dev/null

# dg_linux_sysmon_dns_query (a query for a name that does not resolve)
/usr/bin/getent hosts sigmacatch-diag.invalid > /dev/null 2>&1 || true

# dg_linux_sysmon_raw_device_read (the first sector of the root disk). The probe
# recognises raw paths only (/dev/sda, /dev/dm-0, ...), so the device is resolved
# first. Reading a block device needs root: run the payload as root in this
# mode, otherwise the step fails and the rule stays active.
root_device="$(readlink -f "$(findmnt -n -o SOURCE / 2>/dev/null)" 2>/dev/null || true)"
case "$root_device" in
    /dev/*) /usr/bin/dd if="$root_device" of=/dev/null bs=512 count=1 2>/dev/null || echo "root disk read failed (run the payload as root)" >&2 ;;
    *) echo "root disk not found: the raw device read step is skipped" >&2 ;;
esac

echo "Linux payload done; sleeping $SLEEP_SECONDS s before the stop file"
sleep "$SLEEP_SECONDS"

# Stop sigmacatch (graceful shutdown: drain, then flush).
/usr/bin/touch "$STOP_FILE"
