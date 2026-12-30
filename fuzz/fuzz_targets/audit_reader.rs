// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 sigmacatch contributors

//! Fuzz the auditd record parser and its event grouping, live and replay.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = sigmacatch_core::audit_reader::parse_auditd_lines(data);
    let _ = sigmacatch_core::audit_reader::parse_auditd_lines_replay(data);
});
