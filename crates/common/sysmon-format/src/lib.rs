// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 sigmacatch contributors

//! Schema field rendering shared by the sigmacatch inputs.
//!
//! The ETW, kernel-sensor and eBPF inputs emit events in the Sysmon schema,
//! and the committed regression data is matched against their exact field
//! shapes; macOS Endpoint Security uses macOS Sigma field names and shares
//! the timestamp and hex renderers. The renderers live here once,
//! platform-neutral, so their unit tests run on every CI leg.

mod hex;
mod network;
mod timestamp;

pub use crate::hex::to_hex;
pub use crate::network::{community_id, dns_type_name};
pub use crate::timestamp::{rfc3339_auto, rfc3339_micros, rfc3339_nanos, sysmon_utc};
