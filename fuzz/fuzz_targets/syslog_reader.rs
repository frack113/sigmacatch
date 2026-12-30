// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 sigmacatch contributors

//! Fuzz the syslog line parser, live and replay shapes.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = sigmacatch_core::syslog_reader::parse_syslog_lines(data, Some("sshd"));
    let _ = sigmacatch_core::syslog_reader::parse_syslog_lines_replay(data, None);
});
