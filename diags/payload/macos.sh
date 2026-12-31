#!/bin/bash
# SPDX-License-Identifier: MIT
# SPDX-FileCopyrightText: 2026 sigmacatch contributors
# Diagnostics measurement round: the macOS payload.
#
# Fires the rules under diags/rules/macos, then stops sigmacatch.
# Run it on the macOS VM, in the directory sigmacatch was started from, while
# sigmacatch captures with --diagnostics:
#   bash payload/macos.sh
# To run it from another directory, give the directory sigmacatch runs in:
#   SIGMACATCH_CWD=/path/to/diag bash payload/macos.sh
#
# The payload is frozen: it changes only together with the rule set.
set -euo pipefail

SIGMACATCH_CWD="${SIGMACATCH_CWD:-.}"
STOP_FILE="${STOP_FILE:-$SIGMACATCH_CWD/.sigmacatch.stop}"
WORK="/tmp/sigmacatch-diag"
SLEEP_SECONDS="${SLEEP_SECONDS:-30}"

# A stop file left by an earlier run would stop sigmacatch at once.
rm -f "$STOP_FILE"
rm -rf "$WORK"
# dg_macos_tool_from_shell fires on this mkdir
mkdir -p "$WORK"

# dg_macos_file_created (create, by the shell itself)
printf 'diagnostics measurement round\n' > "$WORK/payload.created"

# dg_macos_marker_command (command line marker)
/bin/echo sigmacatch-diag-echo

# dg_macos_exact_image (exact image path)
/usr/bin/true

# dg_macos_tool_from_shell (mkdir started by the shell): the mkdir of $WORK above

# dg_macos_stages_temporal_ordered (stage one, then stage two)
/bin/echo sigmacatch-diag-stage-1
/bin/echo sigmacatch-diag-stage-2

# dg_macos_burst_event_count (three runs of one command)
/bin/echo sigmacatch-diag-burst
/bin/echo sigmacatch-diag-burst
/bin/echo sigmacatch-diag-burst

# dg_macos_markers_temporal (two markers, any order)
/bin/echo sigmacatch-diag-temporal-a
/bin/echo sigmacatch-diag-temporal-b

# dg_macos_whoami_from_shell (whoami started by the shell)
/usr/bin/whoami

# dg_macos_sudo (a sudo invocation; the event carries no Sigma category)
if [ -x /usr/bin/sudo ]; then
    /usr/bin/sudo -n /bin/echo sigmacatch-diag-sudo || echo "sudo step skipped" >&2
fi

# dg_macos_file_renamed (source path and target path)
printf 'rename\n' > "$WORK/payload.rename.source"
/bin/mv "$WORK/payload.rename.source" "$WORK/payload.renamed"

# dg_macos_file_deleted (unlink)
printf 'delete\n' > "$WORK/payload.deleted"
/bin/rm "$WORK/payload.deleted"

echo "macOS payload done; sleeping $SLEEP_SECONDS s before the stop file"
sleep "$SLEEP_SECONDS"

# Stop sigmacatch (graceful shutdown: drain, then flush).
# /usr/bin/touch: macOS has no /bin/touch.
/usr/bin/touch "$STOP_FILE"
