//! Minimal ANSI styling replacing the `colored` crate.
//!
//! Coloring is enabled only when stdout is a terminal and neither
//! `NO_COLOR` nor `CLICOLOR=0` disables it, mirroring `colored` semantics.
//! `CLICOLOR_FORCE` values other than `0` force coloring on.

use std::io::IsTerminal;
use std::sync::OnceLock;

fn coloring_enabled() -> bool {
    static ENABLED: OnceLock<bool> = OnceLock::new();
    *ENABLED.get_or_init(|| {
        if std::env::var_os("NO_COLOR").is_some() {
            return false;
        }
        if let Ok(force) = std::env::var("CLICOLOR_FORCE") {
            if force != "0" && !force.is_empty() {
                return true;
            }
        }
        if let Ok(clicolor) = std::env::var("CLICOLOR") {
            if clicolor == "0" {
                return false;
            }
        }
        std::io::stdout().is_terminal()
    })
}

fn paint(text: &str, codes: &[&str]) -> String {
    if !coloring_enabled() {
        return text.to_string();
    }
    paint_always(text, codes)
}

fn paint_always(text: &str, codes: &[&str]) -> String {
    if codes.is_empty() {
        return text.to_string();
    }
    format!("\x1b[{}m{}\x1b[0m", codes.join(";"), text)
}

/// Extension trait providing the chained styling calls previously
/// provided by `colored::Colorize` (`"text".red().bold()`).
pub trait StyleExt {
    /// Wraps the text in bold.
    fn bold(&self) -> String;
    /// Wraps the text in dimmed style.
    fn dimmed(&self) -> String;
    /// Wraps the text in italic style.
    fn italic(&self) -> String;
    /// Wraps the text in underlined style.
    fn underline(&self) -> String;
    /// Wraps the text in red.
    fn red(&self) -> String;
    /// Wraps the text in green.
    fn green(&self) -> String;
    /// Wraps the text in yellow.
    fn yellow(&self) -> String;
    /// Wraps the text in bright red.
    fn bright_red(&self) -> String;
    /// Wraps the text in bright black (dark gray).
    fn bright_black(&self) -> String;
    /// Wraps the text in cyan.
    fn cyan(&self) -> String;
    /// Wraps the text in white.
    fn white(&self) -> String;
    /// Wraps the text in a 24-bit RGB color.
    fn truecolor(&self, red: u8, green: u8, blue: u8) -> String;
}

impl StyleExt for str {
    fn bold(&self) -> String {
        paint(self, &["1"])
    }
    fn dimmed(&self) -> String {
        paint(self, &["2"])
    }
    fn italic(&self) -> String {
        paint(self, &["3"])
    }
    fn underline(&self) -> String {
        paint(self, &["4"])
    }
    fn red(&self) -> String {
        paint(self, &["31"])
    }
    fn green(&self) -> String {
        paint(self, &["32"])
    }
    fn yellow(&self) -> String {
        paint(self, &["33"])
    }
    fn bright_red(&self) -> String {
        paint(self, &["91"])
    }
    fn bright_black(&self) -> String {
        paint(self, &["90"])
    }
    fn cyan(&self) -> String {
        paint(self, &["36"])
    }
    fn white(&self) -> String {
        paint(self, &["37"])
    }
    fn truecolor(&self, red: u8, green: u8, blue: u8) -> String {
        if !coloring_enabled() {
            return self.to_string();
        }
        format!("\x1b[38;2;{red};{green};{blue}m{self}\x1b[0m")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paint_without_color_returns_plain_text() {
        // Tests run non-interactively, so coloring is disabled and
        // styling must be a no-op for exact-output comparisons.
        if !coloring_enabled() {
            assert_eq!("x".red().bold(), "x");
            assert_eq!("y".truecolor(255, 165, 0), "y");
        }
    }

    #[test]
    fn paint_with_codes_wraps_ansi() {
        assert_eq!(paint_always("x", &["31"]), "\x1b[31mx\x1b[0m");
        assert_eq!(paint_always("x", &[]), "x");
    }
}
