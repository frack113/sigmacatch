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

# dg_linux_sysmon_loopback_connection (a TCP connection opened by bash).
# A python listener accepts it once; without python3 the step is skipped and
# the rule stays active, which the score of the round shows.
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

echo "Linux payload done; sleeping $SLEEP_SECONDS s before the stop file"
sleep "$SLEEP_SECONDS"

# Stop sigmacatch (graceful shutdown: drain, then flush).
/usr/bin/touch "$STOP_FILE"
