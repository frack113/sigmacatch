// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 sigmacatch contributors

//! Sysmon-schema timestamp rendering shared by the Windows ETW inputs.
//!
//! Pure `time`-based formatters, kept target-agnostic so their unit tests run
//! in the Linux CI legs — the pattern `pe_format` / `registry_format` /
//! `wmi_format` follow. The Sysmon event XML builders in `etw_sysmon` and the
//! kernel-driver sensor consume these; the rendered shapes are the contract the
//! committed regression data is matched against.

use time::OffsetDateTime;

/// RFC 3339 UTC with fixed nanosecond precision (`YYYY-MM-DDTHH:MM:SS` plus
/// nine fractional digits and `Z`) — the `TimeCreated` rendering the
/// Sysmon-schema events carry. Built by hand instead of a format description
/// so the output keeps exactly nine fractional digits (the `Rfc3339`
/// well-known format truncates trailing zeros) and the ETW callback path never
/// formats through a panicking formatter.
pub fn rfc3339_nanos(at: OffsetDateTime) -> String {
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:09}Z",
        at.year(),
        at.month() as u8,
        at.day(),
        at.hour(),
        at.minute(),
        at.second(),
        at.nanosecond()
    )
}

/// Sysmon's `UtcTime` format: `YYYY-MM-DD HH:MM:SS.mmm`.
///
/// Built by hand: no format-description machinery runs inside the ETW
/// callback, so a formatting failure cannot cost the whole capture.
pub fn sysmon_utc(time: OffsetDateTime) -> String {
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}.{:03}",
        time.year(),
        time.month() as u8,
        time.day(),
        time.hour(),
        time.minute(),
        time.second(),
        time.nanosecond() / 1_000_000
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc3339_keeps_nine_fractional_digits() {
        // Byte-identical to chrono's `to_rfc3339_opts(SecondsFormat::Nanos, true)`.
        let at = OffsetDateTime::from_unix_timestamp_nanos(1_768_490_000_123_456_789_i128)
            .expect("valid instant");
        assert_eq!(rfc3339_nanos(at), "2026-01-15T15:13:20.123456789Z");
        // Zero subsecond keeps the nine digits, never truncates.
        let exact = OffsetDateTime::from_unix_timestamp_nanos(1_768_490_000_000_000_000_i128)
            .expect("valid instant");
        assert_eq!(rfc3339_nanos(exact), "2026-01-15T15:13:20.000000000Z");
    }

    #[test]
    fn sysmon_utc_millisecond_format() {
        let at = OffsetDateTime::from_unix_timestamp_nanos(1_768_490_000_123_456_789_i128)
            .expect("valid instant");
        assert_eq!(sysmon_utc(at), "2026-01-15 15:13:20.123");
        let exact = OffsetDateTime::from_unix_timestamp_nanos(1_768_490_000_000_000_000_i128)
            .expect("valid instant");
        assert_eq!(sysmon_utc(exact), "2026-01-15 15:13:20.000");
    }
}
