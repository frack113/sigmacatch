// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 sigmacatch contributors

//! Fuzz the `config.yaml` loader's schema parsing (no file lookup or
//! validation, which the loaders run after it).

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(yaml) = std::str::from_utf8(data) else {
        return;
    };
    let _ = sigmacatch_core::config::Config::parse_yaml(yaml);
});
