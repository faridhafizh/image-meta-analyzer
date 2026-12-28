//! Hand-written scanners replacing the four `regex` patterns previously
//! used in `security.rs`. Each returns the first match as a slice.
//!
//! Semantics mirror the original patterns with ASCII classes:
//! - phone: `\b\d{3}[-.\s]\d{3}[-.\s]\d{4}\b`
//! - email: `\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b`
//! - name: `\b[A-Z][a-z]+ [A-Z][a-z]+\b`
//! - version: `\b[\w\s]+\d+\.\d+\b` where `\w` is `[A-Za-z0-9_]`

fn is_word_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

fn is_boundary(bytes: &[u8], index: usize) -> bool {
    // Word boundary: exactly one side of the position is a word byte.
    let before = index > 0 && is_word_byte(bytes[index - 1]);
    let after = index < bytes.len() && is_word_byte(bytes[index]);
    before != after
}

/// Returns the first phone-like match `\d{3}[-.\s]\d{3}[-.\s]\d{4}`.
pub fn find_phone(text: &str) -> Option<&str> {
    let bytes = text.as_bytes();
    if bytes.len() < 12 {
        return None;
    }
    for start in 0..=bytes.len() - 12 {
        if !is_boundary(bytes, start) || !bytes[start].is_ascii_digit() {
            continue;
        }
        if let Some(end) = match_phone_at(bytes, start) {
            if is_boundary(bytes, end) {
                return Some(&text[start..end]);
            }
        }
    }
    None
}

fn match_phone_at(bytes: &[u8], start: usize) -> Option<usize> {
    let digit_run = |from: usize, count: usize| -> Option<usize> {
        let end = from + count;
        if bytes[from..end].iter().all(|b| b.is_ascii_digit()) {
            Some(end)
        } else {
            None
        }
    };
    let is_separator = |byte: u8| byte == b'-' || byte == b'.' || byte.is_ascii_whitespace();
    let first_end = digit_run(start, 3)?;
    if !is_separator(*bytes.get(first_end)?) {
        return None;
    }
    let second_end = digit_run(first_end + 1, 3)?;
    if !is_separator(*bytes.get(second_end)?) {
        return None;
    }
    digit_run(second_end + 1, 4)
}

fn is_email_local_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'%' | b'+' | b'-')
}

fn is_email_domain_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'.' || byte == b'-'
}

/// Returns the first email-like match.
pub fn find_email(text: &str) -> Option<&str> {
    let bytes = text.as_bytes();
    for start in 0..bytes.len() {
        if !is_boundary(bytes, start) || !is_email_local_byte(bytes[start]) {
            continue;
        }
        if let Some(end) = match_email_at(bytes, start) {
            return Some(&text[start..end]);
        }
    }
    None
}

fn match_email_at(bytes: &[u8], start: usize) -> Option<usize> {
    let mut at = start;
    while at < bytes.len() && is_email_local_byte(bytes[at]) {
        at += 1;
    }
    if at >= bytes.len() || bytes[at] != b'@' {
        return None;
    }
    let domain_start = at + 1;
    let mut domain_end = domain_start;
    while domain_end < bytes.len() && is_email_domain_byte(bytes[domain_end]) {
        domain_end += 1;
    }
    // Greedy domain matching backtracks to the last dot that is followed
    // by at least two ASCII letters ending at a word boundary.
    let mut split = domain_end;
    while split > domain_start {
        split -= 1;
        if bytes[split] != b'.' {
            continue;
        }
        let tld_start = split + 1;
        let mut tld_end = tld_start;
        while tld_end < domain_end && bytes[tld_end].is_ascii_alphabetic() {
            tld_end += 1;
        }
        // The TLD must reach domain_end (otherwise trailing domain bytes
        // such as digits would remain unmatched) and end at a boundary.
        if tld_end == domain_end && tld_end - tld_start >= 2 && is_boundary(bytes, tld_end) {
            return Some(tld_end);
        }
    }
    None
}

fn match_capitalized_word(bytes: &[u8], start: usize) -> Option<usize> {
    if !bytes.get(start).is_some_and(|b| b.is_ascii_uppercase()) {
        return None;
    }
    let mut end = start + 1;
    while end < bytes.len() && bytes[end].is_ascii_lowercase() {
        end += 1;
    }
    if end - start >= 2 {
        Some(end)
    } else {
        None
    }
}

/// Returns the first `Capitalized Capitalized` name match.
pub fn find_name(text: &str) -> Option<&str> {
    let bytes = text.as_bytes();
    for start in 0..bytes.len() {
        if !is_boundary(bytes, start) {
            continue;
        }
        let Some(first_end) = match_capitalized_word(bytes, start) else {
            continue;
        };
        if bytes.get(first_end) != Some(&b' ') {
            continue;
        }
        let Some(second_end) = match_capitalized_word(bytes, first_end + 1) else {
            continue;
        };
        if is_boundary(bytes, second_end) {
            return Some(&text[start..second_end]);
        }
    }
    None
}

fn is_version_char(byte: u8) -> bool {
    is_word_byte(byte) || byte.is_ascii_whitespace()
}

/// Returns the first version-like match `[\w\s]+\d+\.\d+`.
pub fn find_version(text: &str) -> Option<&str> {
    let bytes = text.as_bytes();
    for start in 0..bytes.len() {
        if !is_boundary(bytes, start) || !is_version_char(bytes[start]) {
            continue;
        }
        // The match is word/space characters containing `<digits>.<digits>`;
        // the greedy prefix backtracks so the integer part is the digit
        // run immediately before the dot.
        if let Some(end) = match_version_end(bytes, start) {
            return Some(&text[start..end]);
        }
    }
    None
}

fn match_version_end(bytes: &[u8], start: usize) -> Option<usize> {
    // Prefer the earliest dot whose fraction ends at a word boundary;
    // otherwise keep scanning so a later dot can still match. Everything
    // before the dot must be word/space characters.
    for dot in start..bytes.len() {
        if bytes[dot] != b'.' {
            continue;
        }
        if !bytes[start..dot].iter().all(|&b| is_version_char(b)) {
            return None;
        }
        let mut int_start = dot;
        while int_start > start && bytes[int_start - 1].is_ascii_digit() {
            int_start -= 1;
        }
        if int_start == dot {
            continue; // no integer digits before the dot
        }
        let frac_start = dot + 1;
        let mut frac_end = frac_start;
        while frac_end < bytes.len() && bytes[frac_end].is_ascii_digit() {
            frac_end += 1;
        }
        if frac_end == frac_start {
            continue; // no fraction digits after the dot
        }
        if is_boundary(bytes, frac_end) {
            return Some(frac_end);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn find_phone_detects_common_formats() {
        assert_eq!(find_phone("Call 555-123-4567 now"), Some("555-123-4567"));
        assert_eq!(find_phone("555.123.4567"), Some("555.123.4567"));
        assert_eq!(find_phone("555 123 4567"), Some("555 123 4567"));
        assert_eq!(find_phone("no digits here"), None);
        assert_eq!(find_phone("1234-567-8901"), None);
        assert_eq!(find_phone("12-345-6789"), None);
    }

    #[test]
    fn find_email_detects_common_addresses() {
        assert_eq!(find_email("user@example.com"), Some("user@example.com"));
        assert_eq!(
            find_email("mail me at first.last+tag@sub.domain.co.uk please"),
            Some("first.last+tag@sub.domain.co.uk")
        );
        assert_eq!(find_email("not-an-email@"), None);
        assert_eq!(find_email("missing@tld"), None);
        assert_eq!(find_email("short@x.c"), None);
    }

    #[test]
    fn find_name_detects_capitalized_pairs() {
        assert_eq!(find_name("photo by John Smith today"), Some("John Smith"));
        assert_eq!(find_name("Sunset over the bay"), None);
        assert_eq!(find_name("a B C phrase"), None);
    }

    #[test]
    fn find_version_detects_version_suffixes() {
        assert_eq!(
            find_version("Adobe Photoshop 25.11"),
            Some("Adobe Photoshop 25.11")
        );
        assert_eq!(find_version("Lightroom 13.2"), Some("Lightroom 13.2"));
        assert_eq!(find_version("GIMP"), None);
        assert_eq!(find_version("version seven point two"), None);
    }
}
