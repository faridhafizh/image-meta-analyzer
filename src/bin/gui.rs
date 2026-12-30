//! Desktop GUI entry point (`--features gui`).
//!
//! Parses optional initial files and AI options, then hands control to the
//! read-only egui frontend. The AI engine is loaded once at startup, like
//! the CLI, so a missing model fails fast before the window opens.

use std::path::PathBuf;
use std::process;
use std::sync::Arc;

use clap::Parser;
use madany::gui::{self, GuiConfig};
use madany::style::StyleExt;

/// Madany — Image Metadata Security Analyzer (GUI)
#[derive(Parser, Debug)]
#[command(author, version, about, long_about = None)]
struct Args {
    /// Image file(s) to analyze on startup (optional)
    #[arg(value_name = "FILE")]
    files: Vec<PathBuf>,

    /// Verbose analysis (include all raw EXIF tags)
    #[arg(short, long)]
    verbose: bool,

    /// Run the local AI-generated-image classifier (uses the built-in model)
    #[arg(long)]
    ai: bool,

    /// Override the ONNX AI-detector model (implies --ai)
    #[arg(long, value_name = "PATH")]
    ai_model: Option<PathBuf>,

    /// Probability threshold (0.0-1.0) for the "ai_generated" AI label
    #[arg(long, value_name = "P", value_parser = clap::value_parser!(f64))]
    ai_threshold: Option<f64>,
}

fn main() {
    let args = Args::parse();
    let ai_threshold = args.ai_threshold.unwrap_or(0.5);
    if !(0.0..=1.0).contains(&ai_threshold) {
        eprintln!(
            "{} --ai-threshold must be within 0.0..=1.0 (got {ai_threshold})",
            "ERROR".red().bold()
        );
        process::exit(2);
    }

    let wants_ai = args.ai || args.ai_model.is_some();
    let ai_engine: Option<Arc<madany::AiEngine>> = if wants_ai {
        let result = match &args.ai_model {
            Some(path) => madany::AiEngine::load(path)
                .map_err(|error| (format!("'{}'", path.display()), error)),
            None => madany::AiEngine::load_default()
                .map_err(|error| ("built-in/default".to_string(), error)),
        };
        match result {
            Ok(engine) => Some(Arc::new(engine)),
            Err((label, error)) => {
                eprintln!(
                    "{} Failed to load AI model {}: {}",
                    "ERROR".red().bold(),
                    label,
                    error
                );
                process::exit(1);
            }
        }
    } else {
        None
    };

    let config = GuiConfig {
        initial_files: args.files,
        verbose: args.verbose,
        ai_engine,
        ai_threshold,
    };
    if let Err(error) = gui::run(config) {
        eprintln!("{} GUI error: {}", "ERROR".red().bold(), error);
        process::exit(1);
    }
}
