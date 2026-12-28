//! Read-only terminal UI built on `ratatui` + `crossterm`.
//!
//! All analysis is delegated to the library (`analyzer::analyze_image`);
//! this module only renders already-computed `ImageReport`s. It never
//! writes to the analyzed files.

use std::io::{self, Stdout};

use crossterm::event::{self, Event, KeyCode, KeyEventKind};
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use crossterm::ExecutableCommand;
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Constraint, Layout};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, List, ListItem, Paragraph};
use ratatui::{Frame, Terminal};

use crate::analyzer::ImageReport;
use crate::security::Severity;

/// One row of the file list: either a completed report or an error label.
pub enum Entry {
    Report(Box<ImageReport>),
    Error(String),
}

impl Entry {
    fn label(&self) -> String {
        match self {
            Entry::Report(report) => format!("{} [{}]", report.file_name, report.risk_level),
            Entry::Error(message) => format!("ERROR: {message}"),
        }
    }

    fn risk_color(&self) -> Color {
        match self {
            Entry::Report(report) => risk_style(&report.risk_level).fg.unwrap_or(Color::White),
            Entry::Error(_) => Color::Red,
        }
    }
}

/// Application state for the TUI event loop.
pub struct TuiApp {
    entries: Vec<Entry>,
    selected: usize,
    detail_scroll: u16,
    warnings_only: bool,
    should_quit: bool,
}

impl TuiApp {
    /// Creates a new app over already-analyzed entries.
    pub fn new(entries: Vec<Entry>, warnings_only: bool) -> Self {
        Self {
            entries,
            selected: 0,
            detail_scroll: 0,
            warnings_only,
            should_quit: false,
        }
    }

    fn move_selection(&mut self, delta: i32) {
        if self.entries.is_empty() {
            return;
        }
        let current = self.selected as i32;
        let next = (current + delta).clamp(0, self.entries.len() as i32 - 1);
        self.selected = next as usize;
        self.detail_scroll = 0;
    }

    fn handle_key(&mut self, code: KeyCode) {
        match code {
            KeyCode::Char('q') | KeyCode::Esc => self.should_quit = true,
            KeyCode::Down | KeyCode::Char('j') => self.move_selection(1),
            KeyCode::Up | KeyCode::Char('k') => self.move_selection(-1),
            KeyCode::Char('w') => self.warnings_only = !self.warnings_only,
            KeyCode::PageDown => {
                self.detail_scroll = self.detail_scroll.saturating_add(5);
            }
            KeyCode::PageUp => {
                self.detail_scroll = self.detail_scroll.saturating_sub(5);
            }
            KeyCode::Home | KeyCode::Char('g') => self.detail_scroll = 0,
            _ => {}
        }
    }
}

fn no_color() -> bool {
    std::env::var_os("NO_COLOR").is_some()
}

fn risk_style(level: &str) -> Style {
    if no_color() {
        return Style::default();
    }
    let color = match level {
        "CLEAN" => Color::Green,
        "LOW" => Color::Yellow,
        "MEDIUM" => Color::Rgb(255, 165, 0),
        "HIGH" => Color::Red,
        "CRITICAL" => Color::LightRed,
        _ => Color::White,
    };
    Style::default().fg(color).add_modifier(Modifier::BOLD)
}

fn severity_style(severity: &Severity) -> Style {
    if no_color() {
        return Style::default();
    }
    match severity {
        Severity::Info => Style::default().fg(Color::White),
        Severity::Low => Style::default().fg(Color::Yellow),
        Severity::Medium => Style::default().fg(Color::Rgb(255, 165, 0)),
        Severity::High => Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
        Severity::Critical => Style::default()
            .fg(Color::LightRed)
            .add_modifier(Modifier::BOLD),
    }
}

fn section_lines(title: &str, rows: Vec<(&str, String)>) -> Vec<Line<'static>> {
    let mut lines = vec![Line::from(Span::styled(
        title.to_string(),
        Style::default().add_modifier(Modifier::BOLD | Modifier::UNDERLINED),
    ))];
    for (key, value) in rows {
        if value.trim().is_empty() {
            continue;
        }
        lines.push(Line::from(vec![
            Span::styled(format!("  {key:25}"), Style::default().fg(Color::DarkGray)),
            Span::raw(value),
        ]));
    }
    lines.push(Line::from(""));
    lines
}

fn opt(value: &Option<String>) -> String {
    value.clone().unwrap_or_default()
}

fn detail_lines(entry: &Entry, warnings_only: bool) -> Vec<Line<'static>> {
    let report = match entry {
        Entry::Error(message) => {
            return vec![
                Line::from(Span::styled(
                    "Analysis failed".to_string(),
                    Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
                )),
                Line::from(message.clone()),
            ];
        }
        Entry::Report(report) => report,
    };

    let mut lines = vec![
        Line::from(vec![
            Span::styled(
                "RISK LEVEL: ",
                Style::default().add_modifier(Modifier::BOLD),
            ),
            Span::styled(report.risk_level.clone(), risk_style(&report.risk_level)),
            Span::raw(format!(
                "  (score: {})  {} finding(s)",
                report.risk_score,
                report.security_findings.len()
            )),
        ]),
        Line::from(""),
    ];

    if !warnings_only {
        lines.extend(section_lines(
            "File Information",
            vec![
                ("Format:", report.file_info.format.clone()),
                ("MIME Type:", report.file_info.mime_type.clone()),
                ("Size:", report.file_info.size_human.clone()),
                ("SHA-256:", report.file_info.sha256.clone()),
                ("MD5:", report.file_info.md5.clone()),
            ],
        ));
        lines.extend(section_lines(
            "Image Properties",
            vec![
                (
                    "Dimensions:",
                    format!(
                        "{}x{} px",
                        report.image_info.width, report.image_info.height
                    ),
                ),
                ("Color Mode:", report.image_info.color_mode.clone()),
                ("Orientation:", opt(&report.image_info.orientation)),
                ("Color Space:", opt(&report.image_info.color_space)),
                ("X Resolution:", opt(&report.image_info.x_resolution)),
                ("Y Resolution:", opt(&report.image_info.y_resolution)),
            ],
        ));
        if report.camera_info.make.is_some() || report.camera_info.model.is_some() {
            lines.extend(section_lines(
                "Camera Information",
                vec![
                    ("Make:", opt(&report.camera_info.make)),
                    ("Model:", opt(&report.camera_info.model)),
                    ("Lens Make:", opt(&report.camera_info.lens_make)),
                    ("Lens Model:", opt(&report.camera_info.lens_model)),
                    ("Serial Number:", opt(&report.camera_info.serial_number)),
                    ("Body Serial:", opt(&report.camera_info.body_serial)),
                    ("Exposure Time:", opt(&report.camera_info.exposure_time)),
                    ("F-Number:", opt(&report.camera_info.f_number)),
                    ("ISO:", opt(&report.camera_info.iso)),
                    ("Focal Length:", opt(&report.camera_info.focal_length)),
                    ("Flash:", opt(&report.camera_info.flash)),
                    ("White Balance:", opt(&report.camera_info.white_balance)),
                ],
            ));
        }
        if let Some(gps) = &report.gps_info {
            lines.extend(section_lines(
                "GPS Location",
                vec![
                    (
                        "Latitude:",
                        format!("{:.6}  ({})", gps.latitude, gps.latitude_dms),
                    ),
                    (
                        "Longitude:",
                        format!("{:.6}  ({})", gps.longitude, gps.longitude_dms),
                    ),
                    (
                        "Altitude:",
                        gps.altitude
                            .map(|a| format!("{a:.1} m"))
                            .unwrap_or_default(),
                    ),
                    ("GPS Date:", opt(&gps.gps_datestamp)),
                    ("GPS Time:", opt(&gps.gps_timestamp)),
                    ("Speed:", opt(&gps.speed)),
                    ("Maps URL:", gps.maps_url.clone()),
                ],
            ));
        }
        if report.timestamps.datetime_original.is_some()
            || report.timestamps.datetime_modified.is_some()
        {
            lines.extend(section_lines(
                "Timestamps",
                vec![
                    ("Original:", opt(&report.timestamps.datetime_original)),
                    ("Digitized:", opt(&report.timestamps.datetime_digitized)),
                    ("Modified:", opt(&report.timestamps.datetime_modified)),
                ],
            ));
        }
        let has_software = report.software_info.software.is_some()
            || report.software_info.artist.is_some()
            || report.software_info.host_computer.is_some()
            || report.software_info.xp_author.is_some()
            || report.software_info.xp_comment.is_some()
            || report
                .software_info
                .user_comment
                .as_ref()
                .is_some_and(|s| !s.is_empty());
        if has_software {
            lines.extend(section_lines(
                "Software & Authorship",
                vec![
                    ("Software:", opt(&report.software_info.software)),
                    ("Artist:", opt(&report.software_info.artist)),
                    ("Copyright:", opt(&report.software_info.copyright)),
                    ("Host Computer:", opt(&report.software_info.host_computer)),
                    ("User Comment:", opt(&report.software_info.user_comment)),
                    ("Description:", opt(&report.software_info.image_description)),
                    ("XP Author:", opt(&report.software_info.xp_author)),
                    ("XP Comment:", opt(&report.software_info.xp_comment)),
                    ("XP Keywords:", opt(&report.software_info.xp_keywords)),
                    ("XP Title:", opt(&report.software_info.xp_title)),
                ],
            ));
        }
        if let Some(ai) = &report.ai_detection {
            lines.extend(section_lines(
                "AI Detection",
                vec![
                    ("Label:", ai.label.clone()),
                    (
                        "AI Probability:",
                        format!("{:.1}%", ai.probability_ai * 100.0),
                    ),
                    ("Threshold:", format!("{:.0}%", ai.threshold * 100.0)),
                ],
            ));
        }
    }

    lines.push(Line::from(Span::styled(
        "Security Findings".to_string(),
        Style::default().add_modifier(Modifier::BOLD | Modifier::UNDERLINED),
    )));
    if report.security_findings.is_empty() {
        lines.push(Line::from("  No security issues found."));
    }
    for finding in &report.security_findings {
        lines.push(Line::from(vec![
            Span::styled(
                format!("  [{}] ", finding.severity.label()),
                severity_style(&finding.severity),
            ),
            Span::styled(
                format!("[{}] {}", finding.id, finding.title),
                Style::default().add_modifier(Modifier::BOLD),
            ),
        ]));
        lines.push(Line::from(format!("     {}", finding.description)));
        if let Some(detail) = &finding.detail {
            for detail_line in detail.lines() {
                lines.push(Line::from(Span::styled(
                    format!("     -> {detail_line}"),
                    Style::default().fg(Color::Cyan),
                )));
            }
        }
        lines.push(Line::from(format!("     Tip: {}", finding.recommendation)));
        lines.push(Line::from(""));
    }
    lines
}

fn draw(frame: &mut Frame, app: &TuiApp) {
    let vertical = Layout::vertical([
        Constraint::Length(3),
        Constraint::Min(0),
        Constraint::Length(1),
    ]);
    let [header_area, body_area, footer_area] = vertical.areas(frame.area());

    let header = Paragraph::new("IMAGE METADATA SECURITY ANALYZER  (TUI)")
        .style(Style::default().add_modifier(Modifier::BOLD))
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(" image-meta-analyzer "),
        );
    frame.render_widget(header, header_area);

    let horizontal = Layout::horizontal([Constraint::Percentage(30), Constraint::Percentage(70)]);
    let [list_area, detail_area] = horizontal.areas(body_area);

    let items: Vec<ListItem> = app
        .entries
        .iter()
        .map(|entry| {
            let style = Style::default().fg(entry.risk_color());
            ListItem::new(entry.label()).style(style)
        })
        .collect();
    let list = List::new(items)
        .block(Block::default().borders(Borders::ALL).title(" Files "))
        .highlight_style(Style::default().add_modifier(Modifier::REVERSED));
    let mut list_state = ratatui::widgets::ListState::default();
    if !app.entries.is_empty() {
        list_state.select(Some(app.selected));
    }
    frame.render_stateful_widget(list, list_area, &mut list_state);

    let detail_text = app
        .entries
        .get(app.selected)
        .map(|entry| detail_lines(entry, app.warnings_only))
        .unwrap_or_default();
    let detail = Paragraph::new(detail_text)
        .block(Block::default().borders(Borders::ALL).title(" Details "))
        .scroll((app.detail_scroll, 0));
    frame.render_widget(detail, detail_area);

    let footer = Paragraph::new(
        "Up/Down select  |  PgUp/PgDn scroll  |  w warnings-only  |  g top  |  q quit",
    );
    frame.render_widget(footer, footer_area);
}

fn restore_terminal() {
    let _ = disable_raw_mode();
    let _ = io::stdout().execute(LeaveAlternateScreen);
    let _ = io::stdout().execute(crossterm::cursor::Show);
}

/// Runs the TUI event loop until the user quits.
pub fn run(entries: Vec<Entry>, warnings_only: bool) -> io::Result<()> {
    enable_raw_mode()?;
    let mut stdout = io::stdout();
    // Restore the terminal even when a panic aborts the process.
    let original_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |panic_info| {
        restore_terminal();
        original_hook(panic_info);
    }));
    stdout.execute(EnterAlternateScreen)?;
    stdout.execute(crossterm::cursor::Hide)?;

    let backend = CrosstermBackend::new(stdout);
    let mut terminal: Terminal<CrosstermBackend<Stdout>> = Terminal::new(backend)?;
    let mut app = TuiApp::new(entries, warnings_only);

    let result = loop {
        if let Err(error) = terminal.draw(|frame| draw(frame, &app)) {
            break Err(error);
        }
        if app.should_quit {
            break Ok(());
        }
        match event::read() {
            Ok(Event::Key(key_event)) if key_event.kind == KeyEventKind::Press => {
                app.handle_key(key_event.code);
            }
            Ok(_) => {}
            Err(error) => break Err(error),
        }
    };

    restore_terminal();
    let _ = std::panic::take_hook();
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry_from(report: ImageReport) -> Entry {
        Entry::Report(Box::new(report))
    }

    #[test]
    fn selection_clamps_to_bounds() {
        let mut app = TuiApp::new(vec![], false);
        app.move_selection(1);
        assert_eq!(app.selected, 0);

        let mut app = TuiApp::new(
            vec![Entry::Error("a".to_string()), Entry::Error("b".to_string())],
            false,
        );
        app.move_selection(10);
        assert_eq!(app.selected, 1);
        app.move_selection(-10);
        assert_eq!(app.selected, 0);
    }

    #[test]
    fn quit_key_sets_should_quit() {
        let mut app = TuiApp::new(vec![], false);
        app.handle_key(KeyCode::Char('q'));
        assert!(app.should_quit);
    }

    #[test]
    fn detail_lines_render_error_entry() {
        let lines = detail_lines(&Entry::Error("boom".to_string()), false);
        let text: Vec<String> = lines.iter().map(|line| line.to_string()).collect();
        assert!(text.iter().any(|line| line.contains("boom")));
    }

    fn minimal_report() -> ImageReport {
        use crate::analyzer::{
            CameraInfo, FileInfo, FindingsSummary, GpsInfo, ImageInfo, SoftwareInfo, TimestampInfo,
        };
        ImageReport {
            file_path: String::new(),
            file_name: "sample.jpg".to_string(),
            analysis_timestamp: String::new(),
            file_info: FileInfo::default(),
            image_info: ImageInfo::default(),
            camera_info: CameraInfo::default(),
            gps_info: Some(GpsInfo::default()),
            timestamps: TimestampInfo::default(),
            software_info: SoftwareInfo::default(),
            raw_exif: std::collections::HashMap::new(),
            ai_detection: None,
            security_findings: Vec::new(),
            findings_summary: FindingsSummary::default(),
            risk_level: "CLEAN".to_string(),
            risk_score: 0,
        }
    }

    #[test]
    fn detail_lines_include_file_info() {
        let lines = detail_lines(&entry_from(minimal_report()), false);
        let text: Vec<String> = lines.iter().map(|line| line.to_string()).collect();
        assert!(text.iter().any(|line| line.contains("File Information")));
    }
}
