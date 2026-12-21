#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# SPDX-FileCopyrightText: 2026 sigmacatch contributors
# Trigger the macOS correlation rules of this lot over SSH.
#
# Run from the host while sigmacatch is capturing on the macOS VM (Endpoint
# Security backend approved):
#   MACOS_HOST=127.0.0.1 MACOS_PORT=2222 MACOS_USER=frack113 ./probe_macos.sh
set -euo pipefail

MACOS_HOST="${MACOS_HOST:-127.0.0.1}"
MACOS_PORT="${MACOS_PORT:-2222}"
MACOS_USER="${MACOS_USER:-frack113}"

SSH_OPTS=(
    -p "$MACOS_PORT"
    -o BatchMode=yes
    -o StrictHostKeyChecking=no
    -o UserKnownHostsFile=/dev/null
    -o ConnectTimeout=10
)

remote() {
    ssh "${SSH_OPTS[@]}" "${MACOS_USER}@${MACOS_HOST}" "$1" >/dev/null
}

echo "== event_count + value_count + temporal + temporal_ordered: SSH shell + recon commands =="
remote "id; whoami; uname"
sleep 1

echo "== value_sum probe =="
remote "/bin/echo mr_macos_sum_probe"
sleep 1

echo "== value_avg probe =="
remote "/bin/echo mr_macos_avg_probe"
sleep 1

echo "== value_percentile probe =="
remote "/bin/echo mr_macos_pct_probe"
sleep 1

echo "== value_median probe =="
remote "/bin/echo mr_macos_med_probe"

echo "== probes sent; wait one capture cycle before stopping the collector =="
