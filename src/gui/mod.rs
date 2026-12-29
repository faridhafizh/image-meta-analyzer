//! Read-only desktop GUI built on `egui`/`eframe` (feature `gui`).
//!
//! All analysis is delegated to the library (`analyzer::analyze_image`);
//! this module only renders already-computed `ImageReport`s. It never
//! writes to the analyzed files.

use std::path::PathBuf;
use std::sync::mpsc::{channel, Receiver, TryRecvError};
use std::sync::Arc;

use eframe::egui::{
    self, Align, CentralPanel, CollapsingHeader, Color32, Layout, Panel, RichText, ScrollArea,
    TextEdit,
};

use crate::ai::AiEngine;
use crate::analyzer::ImageReport;
use crate::security::Severity;

/// One row of the file sidebar: either a completed report or an error label.
pub enum GuiEntry {
    Report(Box<ImageReport>),
    Error(String),
}

impl GuiEntry {
    fn label(&self) -> String {
        match self {
            GuiEntry::Report(report) => {
                format!("{}  [{}]", report.file_name, report.risk_level)
            }
            GuiEntry::Error(message) => format!("ERROR: {message}"),
        }
    }

    fn risk_color(&self) -> Color32 {
        match self {
            GuiEntry::Report(report) => risk_color(&report.risk_level),
            GuiEntry::Error(_) => Color32::RED,
        }
    }
}

/// Configuration handed from the binary entry point to the GUI.
pub struct GuiConfig {
    pub initial_files: Vec<PathBuf>,
    pub verbose: bool,
    pub ai_engine: Option<Arc<AiEngine>>,
    pub ai_threshold: f64,
}

fn risk_color(level: &str) -> Color32 {
    match level {
        "CLEAN" => Color32::GREEN,
        "LOW" => Color32::YELLOW,
        "MEDIUM" => Color32::from_rgb(255, 165, 0),
        "HIGH" => Color32::RED,
        "CRITICAL" => Color32::LIGHT_RED,
        _ => Color32::WHITE,
    }
}

fn severity_color(severity: &Severity) -> Color32 {
    match severity {
        Severity::Info => Color32::WHITE,
        Severity::Low => Color32::YELLOW,
        Severity::Medium => Color32::from_rgb(255, 165, 0),
        Severity::High => Color32::RED,
        Severity::Critical => Color32::LIGHT_RED,
    }
}

fn analyze_paths(
    paths: &[PathBuf],
    verbose: bool,
    ai_engine: Option<Arc<AiEngine>>,
    ai_threshold: f64,
) -> Vec<GuiEntry> {
    paths
        .iter()
        .map(|path| {
            crate::analyzer::analyze_image(path, verbose, ai_engine.as_deref(), ai_threshold)
                .map(|report| GuiEntry::Report(Box::new(report)))
                .unwrap_or_else(|error| GuiEntry::Error(format!("{}: {error}", path.display())))
        })
        .collect()
}

/// GUI application state.
pub struct GuiApp {
    config: GuiConfig,
    entries: Vec<GuiEntry>,
    selected: usize,
    warnings_only: bool,
    path_input: String,
    status: String,
    receiver: Option<Receiver<Vec<GuiEntry>>>,
}

impl GuiApp {
    /// Creates the app and starts analyzing `config.initial_files` in the
    /// background so the window opens immediately.
    pub fn new(config: GuiConfig) -> Self {
        let mut app = Self {
            config,
            entries: Vec::new(),
            selected: 0,
            warnings_only: false,
            path_input: String::new(),
            status: "Ready".to_string(),
            receiver: None,
        };
        if !app.config.initial_files.is_empty() {
            let paths = app.config.initial_files.clone();
            app.start_analysis(paths);
        }
        app
    }

    fn start_analysis(&mut self, paths: Vec<PathBuf>) {
        let count = paths.len();
        let (sender, receiver) = channel();
        let verbose = self.config.verbose;
        let ai_engine = self.config.ai_engine.clone();
        let ai_threshold = self.config.ai_threshold;
        std::thread::spawn(move || {
            let entries = analyze_paths(&paths, verbose, ai_engine, ai_threshold);
            let _ = sender.send(entries);
        });
        self.receiver = Some(receiver);
        self.status = format!("Analyzing {count} file(s)...");
    }

    fn poll_receiver(&mut self) {
        let Some(receiver) = &self.receiver else {
            return;
        };
        match receiver.try_recv() {
            Ok(entries) => {
                let count = entries.len();
                self.entries = entries;
                self.selected = 0;
                self.receiver = None;
                self.status = format!("Analyzed {count} file(s)");
            }
            Err(TryRecvError::Empty) => {}
            Err(TryRecvError::Disconnected) => {
                self.receiver = None;
                self.status = "Analysis thread stopped".to_string();
            }
        }
    }

    fn pick_files(&mut self) {
        if let Some(paths) = rfd::FileDialog::new()
            .set_title("Select images to analyze")
            .add_filter(
                "Images",
                &[
                    "jpg", "jpeg", "png", "gif", "webp", "tiff", "tif", "bmp", "heic", "heif",
                ],
            )
            .pick_files()
        {
            if !paths.is_empty() {
                self.start_analysis(paths);
            }
        }
    }

    fn analyze_typed_path(&mut self) {
        let trimmed = self.path_input.trim();
        if trimmed.is_empty() {
            self.status = "Type a file path first".to_string();
            return;
        }
        self.start_analysis(vec![PathBuf::from(trimmed)]);
    }
}

fn opt(value: &Option<String>) -> String {
    value.clone().unwrap_or_default()
}

fn label_value(ui: &mut egui::Ui, key: &str, value: &str) {
    if value.trim().is_empty() {
        return;
    }
    ui.horizontal(|ui| {
        ui.label(RichText::new(format!("{key:25}")).color(Color32::GRAY));
        ui.label(value);
    });
}

fn section(ui: &mut egui::Ui, title: &str, rows: Vec<(&str, String)>) {
    let has_rows = rows.iter().any(|(_, value)| !value.trim().is_empty());
    if !has_rows {
        return;
    }
    CollapsingHeader::new(title)
        .default_open(true)
        .show(ui, |ui| {
            for (key, value) in &rows {
                label_value(ui, key, value);
            }
        });
}

fn render_report(ui: &mut egui::Ui, report: &ImageReport, warnings_only: bool) {
    ui.horizontal(|ui| {
        ui.label(RichText::new("RISK LEVEL: ").strong());
        ui.label(
            RichText::new(&report.risk_level)
                .color(risk_color(&report.risk_level))
                .strong(),
        );
        ui.label(format!(
            "(score: {})  {} finding(s)  |  {}",
            report.risk_score,
            report.security_findings.len(),
            report.analysis_timestamp
        ));
    });
    ui.separator();

    if !warnings_only {
        section(
            ui,
            "File Information",
            vec![
                ("Format:", report.file_info.format.clone()),
                ("MIME Type:", report.file_info.mime_type.clone()),
                ("Size:", report.file_info.size_human.clone()),
                ("SHA-256:", report.file_info.sha256.clone()),
                ("MD5:", report.file_info.md5.clone()),
            ],
        );
        section(
            ui,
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
        );
        if report.camera_info.make.is_some() || report.camera_info.model.is_some() {
            section(
                ui,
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
            );
        }
        if let Some(gps) = &report.gps_info {
            section(
                ui,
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
            );
        }
        if report.timestamps.datetime_original.is_some()
            || report.timestamps.datetime_modified.is_some()
        {
            section(
                ui,
                "Timestamps",
                vec![
                    ("Original:", opt(&report.timestamps.datetime_original)),
                    ("Digitized:", opt(&report.timestamps.datetime_digitized)),
                    ("Modified:", opt(&report.timestamps.datetime_modified)),
                ],
            );
        }
        section(
            ui,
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
        );
        if let Some(ai) = &report.ai_detection {
            section(
                ui,
                "AI Detection",
                vec![
                    ("Label:", ai.label.clone()),
                    (
                        "AI Probability:",
                        format!("{:.1}%", ai.probability_ai * 100.0),
                    ),
                    ("Threshold:", format!("{:.0}%", ai.threshold * 100.0)),
                ],
            );
        }
    }

    CollapsingHeader::new("Security Findings")
        .default_open(true)
        .show(ui, |ui| {
            if report.security_findings.is_empty() {
                ui.label("No security issues found.");
            }
            for finding in &report.security_findings {
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new(finding.severity.label())
                            .color(severity_color(&finding.severity))
                            .strong(),
                    );
                    ui.label(RichText::new(format!("[{}] {}", finding.id, finding.title)).strong());
                });
                ui.label(&finding.description);
                if let Some(detail) = &finding.detail {
                    for line in detail.lines() {
                        ui.label(RichText::new(format!("-> {line}")).color(Color32::LIGHT_BLUE));
                    }
                }
                ui.label(
                    RichText::new(format!("Tip: {}", finding.recommendation)).color(Color32::GRAY),
                );
                ui.separator();
            }
        });
}

impl eframe::App for GuiApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.poll_receiver();

        Panel::top("toolbar").show(ui, |ui| {
            let mut want_pick_files = false;
            ui.horizontal(|ui| {
                if ui.button("Add files...").clicked() {
                    want_pick_files = true;
                }
                ui.add(
                    TextEdit::singleline(&mut self.path_input)
                        .hint_text("Path to an image file")
                        .desired_width(320.0),
                );
                let analyze_clicked = ui.button("Analyze path").clicked();
                ui.checkbox(&mut self.warnings_only, "Warnings only");
                ui.label(&self.status);
                if analyze_clicked {
                    self.analyze_typed_path();
                }
            });
            if want_pick_files {
                self.pick_files();
            }
        });

        Panel::left("files").default_size(260.0).show(ui, |ui| {
            ui.label(RichText::new("Files").strong());
            ui.separator();
            ScrollArea::vertical().show(ui, |ui| {
                for (index, entry) in self.entries.iter().enumerate() {
                    let selected = index == self.selected;
                    if ui
                        .selectable_label(
                            selected,
                            RichText::new(entry.label()).color(entry.risk_color()),
                        )
                        .clicked()
                    {
                        self.selected = index;
                    }
                }
                if self.entries.is_empty() {
                    ui.label("No files analyzed yet.");
                    ui.label("Use \"Add files...\" or type a path above.");
                }
            });
        });

        CentralPanel::default().show(ui, |ui| {
            ScrollArea::vertical().show(ui, |ui| {
                ui.with_layout(Layout::top_down(Align::LEFT), |ui| {
                    match self.entries.get(self.selected) {
                        Some(GuiEntry::Report(report)) => {
                            let warnings_only = self.warnings_only;
                            render_report(ui, report, warnings_only);
                        }
                        Some(GuiEntry::Error(message)) => {
                            ui.label(
                                RichText::new("Analysis failed")
                                    .color(Color32::RED)
                                    .strong(),
                            );
                            ui.label(message.as_str());
                        }
                        None => {
                            ui.label("Select or add an image file to analyze.");
                        }
                    }
                });
            });
        });
    }
}

/// Runs the GUI event loop until the window is closed.
pub fn run(config: GuiConfig) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1100.0, 750.0])
            .with_title("Madany — Image Metadata Security Analyzer"),
        ..Default::default()
    };
    Ok(eframe::run_native(
        "Madany — Image Metadata Security Analyzer",
        options,
        Box::new(|creation_context| {
            creation_context.egui_ctx.set_visuals(egui::Visuals::dark());
            Ok(Box::new(GuiApp::new(config)))
        }),
    )?)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn empty_config() -> GuiConfig {
        GuiConfig {
            initial_files: Vec::new(),
            verbose: false,
            ai_engine: None,
            ai_threshold: 0.5,
        }
    }

    #[test]
    fn new_app_has_empty_state() {
        let app = GuiApp::new(empty_config());
        assert!(app.entries.is_empty());
        assert_eq!(app.selected, 0);
        assert!(app.receiver.is_none());
    }

    #[test]
    fn error_entry_label_contains_message() {
        let entry = GuiEntry::Error("boom".to_string());
        assert!(entry.label().contains("boom"));
        assert_eq!(entry.risk_color(), Color32::RED);
    }

    #[test]
    fn risk_color_maps_known_levels() {
        assert_eq!(risk_color("CLEAN"), Color32::GREEN);
        assert_eq!(risk_color("CRITICAL"), Color32::LIGHT_RED);
        assert_eq!(risk_color("UNKNOWN"), Color32::WHITE);
    }
}
