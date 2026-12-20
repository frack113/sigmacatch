// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 sigmacatch contributors

//! Sysmon-schema field rendering shared by every sigmacatch input.
//!
//! The ETW, kernel-sensor, eBPF and Endpoint Security inputs all emit events in
//! the Sysmon schema, and the committed regression data is matched against
//! their exact field shapes. The renderers live here once, platform-neutral,
//! so their unit tests run on every CI leg.

mod hex;
mod network;
mod timestamp;

pub use crate::hex::to_hex;
pub use crate::network::{community_id, dns_type_name};
pub use crate::timestamp::{rfc3339_auto, rfc3339_micros, rfc3339_nanos, sysmon_utc};
