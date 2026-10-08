//! Timestamps: Rust-native, no subprocess. Distinguishes observed_at
//! (when the event happened) from recorded_at (when the ledger stored it).
use std::time::{SystemTime, UNIX_EPOCH};

/// Seconds since Unix epoch.
pub fn now_secs() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs()
}

/// Milliseconds since Unix epoch.
pub fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis() as u64
}

/// Format epoch seconds as UTC ISO-8601. Howard Hinnant's civil-from-days.
pub fn iso8601(secs: u64) -> String {
    let days = (secs / 86400) as i64;
    let sod = (secs % 86400) as i64;
    // civil from days
    let z = days + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365; // [0, 399]
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    let y = if m <= 2 { y + 1 } else { y };
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        y, m, d, sod / 3600, (sod % 3600) / 60, sod % 60
    )
}

pub fn now_iso() -> String {
    iso8601(now_secs())
}

/// Strict parse of `%Y-%m-%dT%H:%M:%SZ` -> epoch seconds. Rejects anything
/// else (no offsets, no fractional seconds, no missing fields). Used by the
/// freshness check: timestamps that don't parse are a hard failure, not a
/// skipped check.
pub fn parse_iso8601(s: &str) -> Result<u64, String> {
    let b = s.as_bytes();
    if b.len() != 20
        || b[4] != b'-' || b[7] != b'-' || b[10] != b'T'
        || b[13] != b':' || b[16] != b':' || b[19] != b'Z'
    {
        return Err(format!("bad timestamp shape {:?}", s));
    }
    let num = |a: usize, c: usize| -> Result<i64, String> {
        s[a..a + c]
            .parse::<i64>()
            .map_err(|_| format!("bad timestamp field {:?}", s))
    };
    let (y, mo, d) = (num(0, 4)?, num(5, 2)?, num(8, 2)?);
    let (h, mi, se) = (num(11, 2)?, num(14, 2)?, num(17, 2)?);
    if !(1..=12).contains(&mo) || !(1..=31).contains(&d)
        || h > 23 || mi > 59 || se > 60
    {
        return Err(format!("timestamp out of range {:?}", s));
    }
    // days from civil (inverse of iso8601)
    let y2 = if mo <= 2 { y - 1 } else { y };
    let era = if y2 >= 0 { y2 } else { y2 - 399 } / 400;
    let yoe = y2 - era * 400;
    let mp = (mo + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    Ok((days * 86400 + h * 3600 + mi * 60 + se) as u64)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn epoch_zero() {
        assert_eq!(iso8601(0), "1970-01-01T00:00:00Z");
    }
    #[test]
    fn known_date() {
        // 2026-10-08T17:00:00Z
        assert_eq!(iso8601(1791478800), "2026-10-08T17:00:00Z");
    }
    #[test]
    fn parse_roundtrip() {
        assert_eq!(parse_iso8601("2026-10-08T17:00:00Z"), Ok(1791478800));
        assert_eq!(parse_iso8601("1970-01-01T00:00:00Z"), Ok(0));
    }
    #[test]
    fn parse_rejects() {
        assert!(parse_iso8601("2026-10-08 17:00:00").is_err());
        assert!(parse_iso8601("2026-10-08T17:00:00+00:00").is_err());
        assert!(parse_iso8601("yesterday").is_err());
        assert!(parse_iso8601("2026-13-08T17:00:00Z").is_err());
    }
}
