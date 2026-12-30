// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 sigmacatch contributors

//! Fuzz the Winevt event XML parser (both views) and the event builder that
//! injects the Windows logsource.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(xml) = std::str::from_utf8(data) else {
        return;
    };
    let _ = sigmacatch_core::exchange::parse_winevt_xml_both(xml);
    let _ = sigmacatch_core::exchange::Event::from_xml(xml);
});
