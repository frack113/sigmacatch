// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 sigmacatch contributors

//! Timestamp renderers.
//!
//! Built by hand instead of format descriptions: the outputs keep exact
//! digit counts (the `Rfc3339` well-known format truncates trailing zeros),
//! and no formatter that can fail runs inside a collector callback.

use time::OffsetDateTime;

/// RFC 3339 UTC with fixed microsecond precision (six fractional digits and
/// `Z`), the rendering the macOS Endpoint Security events carry.
pub fn rfc3339_micros(at: OffsetDateTime) -> String {
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:06}Z",
        at.year(),
        at.month() as u8,
        at.day(),
        at.hour(),
        at.minute(),
        at.second(),
        at.nanosecond() / 1_000
    )
}

/// RFC 3339 UTC with fixed nanosecond precision (`YYYY-MM-DDTHH:MM:SS` plus
/// nine fractional digits and `Z`) — the `TimeCreated` rendering the
/// Sysmon-schema events carry.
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

/// RFC 3339 with the automatic subsecond precision chrono's `to_rfc3339()`
/// produced (`AutoSi`): no fractional part at whole seconds, milliseconds
/// when the nanoseconds are a whole number of milliseconds, microseconds when
/// a whole number of microseconds, nine digits otherwise — and a `+00:00`
/// offset, never `Z`. Built by hand so the rendered fields keep their exact shape.
pub fn rfc3339_auto(at: OffsetDateTime) -> String {
    let fraction = at.nanosecond();
    let suffix = if fraction == 0 {
        String::new()
    } else if fraction.is_multiple_of(1_000_000) {
        format!(".{:03}", fraction / 1_000_000)
    } else if fraction.is_multiple_of(1_000) {
        format!(".{:06}", fraction / 1_000)
    } else {
        format!(".{fraction:09}")
    };
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}{suffix}+00:00",
        at.year(),
        at.month() as u8,
        at.day(),
        at.hour(),
        at.minute(),
        at.second()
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

    #[test]
    fn rfc3339_micros_keeps_six_fractional_digits() {
        let at = OffsetDateTime::from_unix_timestamp_nanos(1_768_490_000_123_456_789_i128)
            .expect("valid instant");
        assert_eq!(rfc3339_micros(at), "2026-01-15T15:13:20.123456Z");
        let exact = OffsetDateTime::from_unix_timestamp_nanos(1_768_490_000_000_000_000_i128)
            .expect("valid instant");
        assert_eq!(rfc3339_micros(exact), "2026-01-15T15:13:20.000000Z");
    }

    /// The hand-rolled renderers must keep chrono's exact output shapes:
    /// `rfc3339_auto` reproduces `to_rfc3339()`'s AutoSi subsecond ladder
    /// (none / 3 / 6 / 9 digits) with a `+00:00` offset, `sysmon_utc` the fixed
    /// millisecond Sysmon `UtcTime`. Pinned byte-for-byte so a refactor of the
    /// precision ladder cannot silently change the committed event shape.
    #[test]
    fn rfc3339_auto_and_sysmon_utc_keep_chrono_shapes() {
        let at = |nanos: i128| {
            OffsetDateTime::from_unix_timestamp_nanos(1_768_490_000_000_000_000_i128 + nanos)
                .expect("valid instant")
        };
        // Whole second: no fractional part.
        assert_eq!(rfc3339_auto(at(0)), "2026-01-15T15:13:20+00:00");
        // Millisecond: three digits.
        assert_eq!(
            rfc3339_auto(at(123_000_000)),
            "2026-01-15T15:13:20.123+00:00"
        );
        // Microsecond: six digits.
        assert_eq!(
            rfc3339_auto(at(123_456_000)),
            "2026-01-15T15:13:20.123456+00:00"
        );
        // Nanosecond: nine digits.
        assert_eq!(
            rfc3339_auto(at(123_456_789)),
            "2026-01-15T15:13:20.123456789+00:00"
        );
        // UtcTime always carries exactly three fractional digits.
        assert_eq!(sysmon_utc(at(123_456_789)), "2026-01-15 15:13:20.123");
        assert_eq!(sysmon_utc(at(0)), "2026-01-15 15:13:20.000");
    }
}
