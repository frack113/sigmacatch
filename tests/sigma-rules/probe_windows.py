#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# SPDX-FileCopyrightText: 2026 sigmacatch contributors
"""Trigger the Windows correlation and placeholder rules of this lot on the Win11 VM.

Run from the host while sigmacatch is capturing on the VM:

    uv run --with 'pywinrm==0.5.0' --with 'requests-ntlm==1.3.0' \
        python probe_windows.py

Environment: WINRM_URL (default http://127.0.0.1:5985/wsman), WINRM_USER
(default frack113), WINRM_PASS (default azerty).
"""

import os
import time

import winrm

WINRM_URL = os.environ.get("WINRM_URL", "http://127.0.0.1:5985/wsman")
WINRM_USER = os.environ.get("WINRM_USER", "frack113")
WINRM_PASS = os.environ.get("WINRM_PASS", "azerty")
MULTI_PROBE = 'powershell -NoProfile -Command "Write-Output mr_win_multi_probe"'


def failed_logon(user: str) -> None:
    session = winrm.Session(
        WINRM_URL,
        auth=(user, "wrong-password"),
        transport="ntlm",
        read_timeout_sec=30,
        operation_timeout_sec=10,
    )
    try:
        session.run_cmd("whoami")
    except Exception:
        pass


def successful_logon(command: str) -> None:
    session = winrm.Session(
        WINRM_URL,
        auth=(WINRM_USER, WINRM_PASS),
        transport="ntlm",
        read_timeout_sec=60,
        operation_timeout_sec=30,
    )
    result = session.run_cmd(command)
    if result.status_code != 0:
        raise SystemExit(f"WinRM command failed ({result.status_code}): {command}")


def main() -> None:
    print("== event_count: three failed logons for one account ==")
    for _ in range(3):
        failed_logon("mr_win_burst")

    print("== value_count: failed logons for two distinct accounts ==")
    failed_logon("mr_win_spray1")
    failed_logon("mr_win_spray2")

    print("== multi-channel: two failed logons for mr_win_multi (Security 4625) ==")
    failed_logon("mr_win_multi")
    failed_logon("mr_win_multi")

    print("== numeric types + temporal: failed frack113 twice, then successful frack113 ==")
    failed_logon(WINRM_USER)
    failed_logon(WINRM_USER)
    # The temporal_ordered multi-channel rule orders by event time: keep the
    # PowerShell starts clearly after the mr_win_multi failures.
    time.sleep(2)
    # One session only, so frack113 keeps two 4625 and one 4624 for the
    # numeric rules; it also starts PowerShell twice with the multi-channel
    # marker (Windows PowerShell 400).
    successful_logon(
        "whoami"
        f" & {MULTI_PROBE}"
        f" & {MULTI_PROBE}"
    )

    # Last, so these failures stay out of the windows above.
    print("== placeholders: service, administrator and other mr_win_ph_ accounts ==")
    # %ServiceAccounts% filters the first out of the not-service rule; the
    # %Administrators% CSV lists the next two; the last matches only the
    # not-service rule.
    for user in ("mr_win_ph_svc1", "mr_win_ph_admin", "mr_win_ph_root", "mr_win_ph_other"):
        failed_logon(user)

    print("== probes sent; wait one capture cycle before stopping the collector ==")


if __name__ == "__main__":
    main()
