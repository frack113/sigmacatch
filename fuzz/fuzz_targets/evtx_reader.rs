// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 sigmacatch contributors

//! Fuzz the EVTX reader: third-party `.evtx` files are the only parser fed
//! arbitrary bytes from untrusted files.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = sigmacatch_core::evtx_reader::parse_evtx_bytes(data);
});
