//! Small formatting/parsing helpers replacing the `hex`, `humansize`, and
//! `chrono` crates. Each helper preserves the exact output shape of the
//! crate it replaces so JSON/text reports do not change.

const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";

/// Encodes bytes as lowercase hex (same output as the `hex` crate).
pub fn encode_hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(HEX_DIGITS[(byte >> 4) as usize] as char);
        out.push(HEX_DIGITS[(byte & 0x0f) as usize] as char);
    }
    out
}

const SIZE_UNITS: [&str; 9] = ["B", "kB", "MB", "GB", "TB", "PB", "EB", "ZB", "YB"];

/// Formats a byte count with decimal (base-1000) units, matching
/// `humansize::format_size(size, DECIMAL)` default options: no decimal
/// places for whole values, two decimal places otherwise (for example
/// `2.30 kB`, `4.20 MB`).
pub fn format_size_decimal(size_bytes: u64) -> String {
    if size_bytes < 1000 {
        return format!("{size_bytes} B");
    }
    let mut value = size_bytes as f64;
    let mut unit = 0usize;
    while value >= 1000.0 && unit < SIZE_UNITS.len() - 1 {
        value /= 1000.0;
        unit += 1;
    }
    if value.fract() == 0.0 {
        format!("{value:.0} {}", SIZE_UNITS[unit])
    } else {
        format!("{value:.2} {}", SIZE_UNITS[unit])
    }
}

/// Days from civil date (Howard Hinnant's algorithm), epoch 1970-01-01.
fn days_from_civil(years: i64, month: i64, day: i64) -> i64 {
    let years = if month <= 2 { years - 1 } else { years };
    let era = if years >= 0 { years } else { years - 399 } / 400;
    let year_of_era = years - era * 400;
    let day_of_year = (153 * (if month > 2 { month - 3 } else { month + 9 }) + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146097 + day_of_era - 719468
}

/// Civil date from days since epoch (inverse of `days_from_civil`).
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let shifted = days + 719468;
    let era = if shifted >= 0 {
        shifted
    } else {
        shifted - 146096
    } / 146097;
    let day_of_era = shifted - era * 146097;
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36524 - day_of_era / 146096) / 365;
    let years = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_prime = (5 * day_of_year + 2) / 153;
    let day = (day_of_year - (153 * month_prime + 2) / 5 + 1) as u32;
    let month = if month_prime < 10 {
        month_prime + 3
    } else {
        month_prime - 9
    } as u32;
    (if month <= 2 { years + 1 } else { years }, month, day)
}

fn split_epoch(epoch_seconds: i64) -> (i64, u32, u32, u32, u32, u32) {
    let days = epoch_seconds.div_euclid(86_400);
    let secs = epoch_seconds.rem_euclid(86_400);
    let (years, month, day) = civil_from_days(days);
    (
        years,
        month,
        day,
        (secs / 3600) as u32,
        ((secs % 3600) / 60) as u32,
        (secs % 60) as u32,
    )
}

/// Current UTC time formatted as RFC 3339 with `+00:00` offset,
/// matching `chrono::Utc::now().to_rfc3339()` at second precision.
pub fn now_rfc3339_utc() -> String {
    let epoch = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    format_rfc3339_utc(epoch)
}

/// Formats epoch seconds as RFC 3339 UTC (same shape as
/// `now_rfc3339_utc`, for arbitrary instants like filesystem times).
pub fn format_rfc3339_utc(epoch_seconds: i64) -> String {
    let (y, mo, d, h, mi, s) = split_epoch(epoch_seconds);
    format!("{y:04}-{mo:02}-{d:02}T{h:02}:{mi:02}:{s:02}+00:00")
}

/// Formats a `SystemTime` as RFC 3339 UTC, or `None` if it predates the
/// epoch (not expected for filesystem times, but never panic).
pub fn system_time_rfc3339(time: std::time::SystemTime) -> Option<String> {
    let epoch = time.duration_since(std::time::UNIX_EPOCH).ok()?;
    Some(format_rfc3339_utc(epoch.as_secs() as i64))
}

/// Formats epoch seconds as `YYYY-MM-DD HH:MM:SS`, matching chrono's
/// `NaiveDateTime` Display output.
pub fn format_naive_datetime(epoch_seconds: i64) -> String {
    let (y, mo, d, h, mi, s) = split_epoch(epoch_seconds);
    format!("{y:04}-{mo:02}-{d:02} {h:02}:{mi:02}:{s:02}")
}

fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

/// Parses `YYYY-MM-DD`, `YYYY/MM/DD` style date-times separated by a space
/// or `T`, returning epoch seconds (UTC). Accepts the three separator
/// combinations the previous chrono formats accepted:
/// `%Y:%m:%d %H:%M:%S`, `%Y-%m-%d %H:%M:%S`, `%Y-%m-%dT%H:%M:%S`.
pub fn parse_exif_datetime(text: &str) -> Option<i64> {
    let bytes = text.trim().as_bytes();
    if bytes.len() != 19 {
        return None;
    }
    let date_sep = bytes[4];
    if !matches!(date_sep, b'-' | b':') || bytes[7] != date_sep {
        return None;
    }
    if bytes[10] != b' ' && bytes[10] != b'T' {
        return None;
    }
    if date_sep == b':' && bytes[10] != b' ' {
        return None;
    }
    if bytes[13] != b':' || bytes[16] != b':' {
        return None;
    }
    let digits = |start: usize, len: usize| -> Option<i64> {
        let mut value: i64 = 0;
        for &b in &bytes[start..start + len] {
            if !b.is_ascii_digit() {
                return None;
            }
            value = value * 10 + i64::from(b - b'0');
        }
        Some(value)
    };
    let years = digits(0, 4)?;
    let month = digits(5, 2)?;
    let day = digits(8, 2)?;
    let hour = digits(11, 2)?;
    let minute = digits(14, 2)?;
    let second = digits(17, 2)?;
    if !(1..=12).contains(&month) || hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    let days_in_month = [
        31,
        if is_leap_year(years) { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ][(month - 1) as usize];
    if day < 1 || day > days_in_month {
        return None;
    }
    let days = days_from_civil(years, month, day);
    Some(days * 86_400 + hour * 3_600 + minute * 60 + second)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encode_hex_lower_matches_known_vectors() {
        assert_eq!(encode_hex_lower(b""), "");
        assert_eq!(encode_hex_lower(b"abc"), "616263");
        assert_eq!(encode_hex_lower(&[0x00, 0xff, 0x10]), "00ff10");
    }

    #[test]
    fn format_size_decimal_matches_humansize_decimal() {
        assert_eq!(format_size_decimal(0), "0 B");
        assert_eq!(format_size_decimal(500), "500 B");
        assert_eq!(format_size_decimal(999), "999 B");
        assert_eq!(format_size_decimal(1000), "1 kB");
        assert_eq!(format_size_decimal(1500), "1.50 kB");
        assert_eq!(format_size_decimal(2298), "2.30 kB");
        assert_eq!(format_size_decimal(4_200_000), "4.20 MB");
        assert_eq!(format_size_decimal(2_500_000_000), "2.50 GB");
    }

    #[test]
    fn parse_exif_datetime_accepts_all_three_formats() {
        // 2024-01-01T12:00:00Z == 1704110400
        assert_eq!(
            parse_exif_datetime("2024:01:01 12:00:00"),
            Some(1_704_110_400)
        );
        assert_eq!(
            parse_exif_datetime("2024-01-01 12:00:00"),
            Some(1_704_110_400)
        );
        assert_eq!(
            parse_exif_datetime("2024-01-01T12:00:00"),
            Some(1_704_110_400)
        );
    }

    #[test]
    fn parse_exif_datetime_handles_leap_day_and_rejects_invalid() {
        // 2024-02-29T00:00:00Z == 1709164800
        assert_eq!(
            parse_exif_datetime("2024-02-29 00:00:00"),
            Some(1_709_164_800)
        );
        assert_eq!(parse_exif_datetime("2023-02-29 00:00:00"), None);
        assert_eq!(parse_exif_datetime("2024-13-01 00:00:00"), None);
        assert_eq!(parse_exif_datetime("2024-01-01 24:00:00"), None);
        assert_eq!(parse_exif_datetime("not a datetime!!!"), None);
        assert_eq!(parse_exif_datetime("2024-01-01"), None);
    }

    #[test]
    fn naive_datetime_round_trips_epoch() {
        assert_eq!(format_naive_datetime(1_704_110_400), "2024-01-01 12:00:00");
        assert_eq!(format_naive_datetime(0), "1970-01-01 00:00:00");
    }
}
