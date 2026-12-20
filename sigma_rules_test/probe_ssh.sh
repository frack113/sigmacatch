#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# SPDX-FileCopyrightText: 2026 sigmacatch contributors
# Trigger the eleven correlation rules and the two placeholder rules of this
# lot against a Linux VM.
#
# Run from the host while sigmacatch is capturing on the VM:
#   SSH_HOST=127.0.0.1 SSH_PORT=2222 SSH_USER=frack113 SSH_PASS=azerty ./probe_ssh.sh
#
# The script only generates activity on the target; it does not read or
# change the collector state on the VM.
set -euo pipefail

SSH_HOST="${SSH_HOST:-127.0.0.1}"
SSH_PORT="${SSH_PORT:-2222}"
SSH_USER="${SSH_USER:-frack113}"
SSH_PASS="${SSH_PASS:-azerty}"

SSH_OPTS=(
    -o StrictHostKeyChecking=no
    -o UserKnownHostsFile=/dev/null
    -o ConnectTimeout=10
    -o PreferredAuthentications=password
    -o PubkeyAuthentication=no
    -o KbdInteractiveAuthentication=no
    -o NumberOfPasswordPrompts=1
)

fail_login() {
    local user="$1"
    SSHPASS=wrong-password sshpass -e ssh "${SSH_OPTS[@]}" -p "$SSH_PORT" \
        "${user}@${SSH_HOST}" true >/dev/null 2>&1 || true
}

ok_login() {
    local command="$1"
    SSHPASS="$SSH_PASS" sshpass -e ssh "${SSH_OPTS[@]}" -p "$SSH_PORT" \
        "${SSH_USER}@${SSH_HOST}" "$command" >/dev/null
}

# First, so no other Accepted line falls in the multi-source windows.
echo "== multi-source (sshd + auditd): two failed frack113 logins, then login and exec =="
fail_login "$SSH_USER"
sleep 2
fail_login "$SSH_USER"
sleep 1
# The exec comes 2 s after the Accepted line: temporal_ordered orders by event
# time across sshd.log (second resolution) and audit.log.
ok_login "sleep 2; /bin/echo mr_multi_probe"
sleep 1

echo "== event_count + value_count: three failed SSH logins (two accounts) =="
fail_login "mr_corr_alpha"
fail_login "mr_corr_alpha"
fail_login "mr_corr_beta"
sleep 1

echo "== temporal + temporal_ordered: failed login then successful password login =="
fail_login "mr_corr_gamma"
sleep 1
ok_login "true"
sleep 1

echo "== value_sum: two /bin/echo calls with argc 2 (sum 4) =="
ok_login "/bin/echo mr_sum_probe; /bin/echo mr_sum_probe"
sleep 1

echo "== value_avg: argc 2 then argc 4 (average 3) =="
ok_login "/bin/echo mr_avg_probe; /bin/echo x y mr_avg_probe"
sleep 1

echo "== value_percentile: argc 2 then argc 4 (p50 3) =="
ok_login "/bin/echo mr_pct_probe; /bin/echo x y mr_pct_probe"
sleep 1

echo "== value_median: argc 2 then argc 4 (median 3) =="
ok_login "/bin/echo mr_med_probe; /bin/echo x y mr_med_probe"

sleep 1

# Last, so the extra failed logins land after the correlation windows above.
echo "== placeholders: listed and unlisted probes, blocked and allowed accounts =="
# %LinuxProbes%: the exact value and the wildcard one match, the third does not.
ok_login "/bin/echo mr_ph_echo_probe; /bin/echo mr_ph_alt_one; /bin/echo mr_ph_unlisted"
# %SshAllowedProbes% filters the second account out.
fail_login "mr_ph_allowed"
fail_login "mr_ph_blocked"

echo "== probes sent; wait one capture cycle before stopping the collector =="
