mod ai;
mod analyzer;
mod dimensions;
mod format;
mod hash;
mod patterns;
mod report;
mod security;
mod style;

use std::io::{BufWriter, Write};
use std::path::PathBuf;
use std::process;
use std::sync::Arc;

use clap::Parser;
use rayon::prelude::*;

use style::StyleExt;

/// Image Metadata Security Analyzer
/// Extracts and audits EXIF/metadata from images for security and privacy risks.
#[derive(Parser, Debug)]
#[command(author, version, about, long_about = None)]
struct Args {
    /// Image file(s) to analyze (supports glob patterns)
    #[arg(required = true, value_name = "FILE")]
    files: Vec<PathBuf>,

    /// Output report as JSON
    #[arg(short, long)]
    json: bool,

    /// Save report to a file instead of stdout
    #[arg(short, long, value_name = "OUTPUT")]
    output: Option<PathBuf>,

    /// Show only security warnings (suppress informational fields)
    #[arg(short, long)]
    warnings_only: bool,

    /// Verbose: print all raw EXIF tags
    #[arg(short, long)]
    verbose: bool,

    /// Number of files to analyze in parallel (default: number of CPU cores)
    #[arg(long, value_name = "N", value_parser = clap::value_parser!(usize))]
    jobs: Option<usize>,

    /// Run the local AI-generated-image classifier (requires the `ai`
    /// Cargo feature and an ONNX model; see --ai-model)
    #[arg(long)]
    ai: bool,

    /// Path to the ONNX AI-detector model (implies --ai). Defaults to
    /// $IMAGE_META_AI_MODEL or ./ai-detector.onnx when omitted.
    #[arg(long, value_name = "PATH")]
    ai_model: Option<PathBuf>,

    /// Probability threshold (0.0-1.0) for the "ai_generated" AI label
    #[arg(long, value_name = "P", value_parser = clap::value_parser!(f64))]
    ai_threshold: Option<f64>,
}

fn analyze_one(
    path: &std::path::Path,
    verbose: bool,
    ai_engine: Option<&ai::AiEngine>,
    ai_threshold: f64,
) -> Result<analyzer::ImageReport, String> {
    analyzer::analyze_image(path, verbose, ai_engine, ai_threshold)
        .map_err(|e| format!("{path}: {e}", path = path.display()))
}

fn main() {
    let mut args = Args::parse();
    if args.ai_model.is_some() {
        args.ai = true;
    }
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

    // Keep `--json` stdout machine-parseable; the banner would corrupt it.
    if !args.json {
        print_banner();
    }

    // Load the AI model once, before any file is processed. A missing or
    // invalid model is a hard error: the user explicitly asked for AI.
    let ai_engine: Option<Arc<ai::AiEngine>> = if args.ai {
        let model_path = args.ai_model.clone().unwrap_or_else(ai::default_model_path);
        match ai::AiEngine::load(&model_path) {
            Ok(engine) => Some(Arc::new(engine)),
            Err(e) => {
                eprintln!(
                    "{} Failed to load AI model '{}': {}",
                    "ERROR".red().bold(),
                    model_path.display(),
                    e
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

    // Analyze in parallel; results stay in input order for deterministic
    // text/JSON output. Text reports print after collection, so parallel
    // workers never interleave terminal output. A single file skips pool
    // construction entirely.
    let results: Vec<Result<analyzer::ImageReport, String>> = if jobs == 1 || args.files.len() == 1
    {
        args.files
            .iter()
            .map(|path| analyze_one(path, args.verbose, ai_engine.as_deref(), ai_threshold))
            .collect()
    } else {
        rayon::ThreadPoolBuilder::new()
            .num_threads(jobs)
            .build()
            .map(|pool| {
                pool.install(|| {
                    args.files
                        .par_iter()
                        .map(|path| {
                            analyze_one(path, args.verbose, ai_engine.as_deref(), ai_threshold)
                        })
                        .collect()
                })
            })
            .unwrap_or_else(|_| {
                args.files
                    .iter()
                    .map(|path| analyze_one(path, args.verbose, ai_engine.as_deref(), ai_threshold))
                    .collect()
            })
    };

    let mut all_reports = Vec::new();
    let mut had_error = false;
    for (path, result) in args.files.iter().zip(results) {
        match result {
            Ok(report) => {
                if args.json {
                    all_reports.push(report);
                } else {
                    report::print_report(&report, args.warnings_only);
                }
            }
            Err(e) => {
                eprintln!(
                    "{} Failed to analyze '{}': {}",
                    "ERROR".red().bold(),
                    path.display(),
                    strip_path_prefix(&e, path)
                );
                had_error = true;
            }
        }
    }

    if args.json {
        // Stream the JSON through a buffered writer instead of building
        // one giant String for the whole batch in memory.
        let write_error = |context: &str, e: &dyn std::fmt::Display| {
            eprintln!("{} Could not {}: {}", "ERROR".red().bold(), context, e);
            process::exit(1);
        };
        if let Some(ref out_path) = args.output {
            match std::fs::File::create(out_path) {
                Ok(file) => {
                    let mut writer = BufWriter::new(file);
                    if let Err(e) = serde_json::to_writer_pretty(&mut writer, &all_reports) {
                        write_error(&format!("serialize report to '{}'", out_path.display()), &e);
                    }
                    if let Err(e) = writeln!(writer).and_then(|()| writer.flush()) {
                        write_error(&format!("write report to '{}'", out_path.display()), &e);
                    }
                }
                Err(e) => {
                    eprintln!(
                        "{} Could not write to '{}': {}",
                        "ERROR".red().bold(),
                        out_path.display(),
                        e
                    );
                    process::exit(1);
                }
            }
            println!(
                "{} Report saved to '{}'",
                "✓".green().bold(),
                out_path.display()
            );
        } else {
            let stdout = std::io::stdout();
            let mut writer = BufWriter::new(stdout.lock());
            if let Err(e) = serde_json::to_writer_pretty(&mut writer, &all_reports) {
                write_error("serialize report to stdout", &e);
            }
            if let Err(e) = writeln!(writer).and_then(|()| writer.flush()) {
                write_error("write report to stdout", &e);
            }
        }
    }

    if had_error {
        process::exit(1);
    }
}

fn strip_path_prefix(msg: &str, path: &std::path::Path) -> String {
    let prefix = format!("{}: ", path.display());
    msg.strip_prefix(&prefix).unwrap_or(msg).to_string()
}

fn print_banner() {
    println!(
        "{}",
        r#"
╔══════════════════════════════════════════════════════════╗
║        IMAGE METADATA SECURITY ANALYZER  v1.0.0         ║
║          Detect privacy leaks hidden in images           ║
╚══════════════════════════════════════════════════════════╝"#
            .cyan()
            .bold()
    );
    println!();
}
