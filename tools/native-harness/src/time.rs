//! Deterministic pure-Rust RFC 3339 UTC timestamp formatting (zero external date crates).

use std::time::{SystemTime, UNIX_EPOCH};

/// Return the current wall-clock UTC timestamp in RFC 3339 format (`YYYY-MM-DDTHH:MM:SSZ`).
#[must_use]
pub fn now_utc_rfc3339() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    format_unix_secs_rfc3339(secs)
}

/// Format a UNIX timestamp in seconds into `YYYY-MM-DDTHH:MM:SSZ`.
///
/// Uses Howard Hinnant's proleptic Gregorian `civil_from_days` algorithm with checked
/// integer arithmetic.
#[must_use]
pub fn format_unix_secs_rfc3339(unix_secs: u64) -> String {
    let days_since_epoch = unix_secs / 86_400;
    let secs_of_day = unix_secs % 86_400;
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;

    let z = i64::try_from(days_since_epoch).unwrap_or(0) + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097; // [0, 146096]
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    let year = if m <= 2 { y + 1 } else { y };

    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{minute:02}:{second:02}Z")
}

#[cfg(test)]
mod tests {
    use super::format_unix_secs_rfc3339;

    #[test]
    fn formats_known_utc_epochs() {
        assert_eq!(format_unix_secs_rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(
            format_unix_secs_rfc3339(1_764_340_200),
            "2025-11-28T14:30:00Z"
        );
        // Leap day 2024-02-29T23:59:59Z
        assert_eq!(
            format_unix_secs_rfc3339(1_709_251_199),
            "2024-02-29T23:59:59Z"
        );
    }
}
