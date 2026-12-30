//! Shared analysis library for Madany.
//!
//! The CLI (`src/main.rs`), TUI (`src/tui`), and GUI (`src/gui`) frontends
//! all consume this crate. Analysis entry points are re-exported at the
//! crate root so frontends do not depend on internal module layout.

pub mod ai;
pub mod analyzer;
pub mod dimensions;
pub mod format;
#[cfg(feature = "gui")]
pub mod gui;
pub mod hash;
pub mod patterns;
pub mod report;
pub mod security;
pub mod style;
pub mod sweep;
#[cfg(feature = "tui")]
pub mod tui;
pub mod update;

pub use ai::{AiDetection, AiEngine};
pub use analyzer::{
    analyze_image, CameraInfo, FileInfo, FindingsSummary, GpsInfo, ImageInfo, ImageReport,
    SoftwareInfo, TimestampInfo,
};
pub use security::{Category, SecurityFinding, Severity};
pub use sweep::MetadataSweep;
