//! Terminal UI entry point (`--features tui`).
//!
//! Parses arguments, analyzes files through the shared library, then hands
//! the results to the read-only ratatui frontend.

use std::path::PathBuf;
use std::process;
use std::sync::Arc;

use clap::Parser;
use madany::style::StyleExt;
use madany::tui::{self, Entry};
use rayon::prelude::*;

/// Madany — Image Metadata Security Analyzer (TUI)
#[derive(Parser, Debug)]
#[command(author, version, about, long_about = None)]
struct Args {
    /// Image file(s) to analyze
    #[arg(required = true, value_name = "FILE")]
    files: Vec<PathBuf>,

    /// Show only security warnings (suppress informational fields)
    #[arg(short, long)]
    warnings_only: bool,

    /// Verbose: include all raw EXIF tags
    #[arg(short, long)]
    verbose: bool,

    /// Number of files to analyze in parallel (default: CPU cores)
    #[arg(long, value_name = "N", value_parser = clap::value_parser!(usize))]
    jobs: Option<usize>,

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

fn analyze_entries(args: &Args) -> Vec<Entry> {
    let ai = args.ai || args.ai_model.is_some();
    let ai_threshold = args.ai_threshold.unwrap_or(0.5);
    if !(0.0..=1.0).contains(&ai_threshold) {
        eprintln!(
            "{} --ai-threshold must be within 0.0..=1.0 (got {ai_threshold})",
            "ERROR".red().bold()
        );
        process::exit(2);
    }
    if args.jobs == Some(0) {
        eprintln!("{} --jobs must be at least 1", "ERROR".red().bold());
        process::exit(2);
    }

    let ai_engine: Option<Arc<madany::AiEngine>> = if ai {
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

    let jobs = args.jobs.unwrap_or_else(|| {
        std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1)
    });

    let analyze_one = |path: &std::path::Path| {
        madany::analyze_image(path, args.verbose, ai_engine.as_deref(), ai_threshold)
            .map(|report| Entry::Report(Box::new(report)))
            .unwrap_or_else(|error| Entry::Error(format!("{}: {error}", path.display())))
    };

    if jobs == 1 || args.files.len() == 1 {
        args.files.iter().map(|path| analyze_one(path)).collect()
    } else {
        args.files
            .par_iter()
            .map(|path| analyze_one(path))
            .collect()
    }
}

fn main() {
    let args = Args::parse();
    let entries = analyze_entries(&args);
    if let Err(error) = tui::run(entries, args.warnings_only) {
        eprintln!("{} TUI error: {}", "ERROR".red().bold(), error);
        process::exit(1);
    }
}
