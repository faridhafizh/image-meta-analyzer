use std::io::{BufWriter, IsTerminal, Write};
use std::path::PathBuf;
use std::process;
use std::sync::Arc;

use clap::Parser;
use madany::style::StyleExt;
use madany::{ai, analyzer, report};
use rayon::prelude::*;

/// Madany — Image Metadata Security Analyzer
/// Extracts and audits EXIF/metadata from images for security and privacy risks.
#[derive(Parser, Debug)]
#[command(author, version, about, long_about = None)]
struct Args {
    /// Image file(s) to analyze. Omit to start interactive CLI mode.
    #[arg(value_name = "FILE")]
    files: Vec<PathBuf>,

    /// Launch the interactive terminal UI (TUI)
    #[arg(long, conflicts_with = "gui")]
    tui: bool,

    /// Launch the desktop GUI
    #[arg(long, conflicts_with = "tui")]
    gui: bool,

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
    /// $MADANY_AI_MODEL or ./ai-detector.onnx when omitted.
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
    // `madany update|uninstall ...` are subcommands, not image files:
    // intercept before Clap. A literal file named like them still works
    // as ./update or ./uninstall.
    let argv: Vec<String> = std::env::args_os()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    if argv.get(1).map(String::as_str) == Some("update") {
        process::exit(madany::update::run_update(&argv[2..]));
    }
    if argv.get(1).map(String::as_str) == Some("uninstall") {
        process::exit(madany::update::run_uninstall(&argv[2..]));
    }

    let mut args = Args::parse();
    if args.ai_model.is_some() {
        args.ai = true;
    }

    if args.tui {
        run_tui_mode(&args);
        return;
    }
    if args.gui {
        run_gui_mode(&args);
        return;
    }

    // No files: interactive CLI when attached to a terminal, otherwise error.
    if args.files.is_empty() {
        run_interactive_cli(&args);
        return;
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
        madany::update::notify_if_update_available();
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
                    report::print_report(&report, args.warnings_only, args.verbose);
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

fn load_ai_engine(args: &Args) -> Option<Arc<ai::AiEngine>> {
    if !args.ai {
        return None;
    }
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
}

fn run_tui_mode(args: &Args) {
    #[cfg(not(feature = "tui"))]
    {
        let _ = args;
        eprintln!(
            "{} This madany build was compiled without TUI support.\n\
             Install a full release, or rebuild with: cargo build --release --features tui",
            "ERROR".red().bold()
        );
        process::exit(1);
    }
    #[cfg(feature = "tui")]
    {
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
        let ai_engine = load_ai_engine(args);
        let files = if args.files.is_empty() {
            prompt_for_paths()
        } else {
            args.files.clone()
        };
        if files.is_empty() {
            eprintln!("{} No files to analyze.", "ERROR".red().bold());
            process::exit(2);
        }
        let jobs = args.jobs.unwrap_or_else(|| {
            std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(1)
        });
        let analyze_one = |path: &std::path::Path| {
            analyzer::analyze_image(path, args.verbose, ai_engine.as_deref(), ai_threshold)
                .map(|report| madany::tui::Entry::Report(Box::new(report)))
                .unwrap_or_else(|error| {
                    madany::tui::Entry::Error(format!("{}: {error}", path.display()))
                })
        };
        let entries = if jobs == 1 || files.len() == 1 {
            files.iter().map(|path| analyze_one(path)).collect()
        } else {
            files.par_iter().map(|path| analyze_one(path)).collect()
        };
        if let Err(error) = madany::tui::run(entries, args.warnings_only) {
            eprintln!("{} TUI error: {}", "ERROR".red().bold(), error);
            process::exit(1);
        }
    }
}

fn run_gui_mode(args: &Args) {
    #[cfg(not(feature = "gui"))]
    {
        let _ = args;
        eprintln!(
            "{} This madany build was compiled without GUI support.\n\
             Install a full release, or rebuild with: cargo build --release --features gui",
            "ERROR".red().bold()
        );
        process::exit(1);
    }
    #[cfg(feature = "gui")]
    {
        let ai_threshold = args.ai_threshold.unwrap_or(0.5);
        if !(0.0..=1.0).contains(&ai_threshold) {
            eprintln!(
                "{} --ai-threshold must be within 0.0..=1.0 (got {ai_threshold})",
                "ERROR".red().bold()
            );
            process::exit(2);
        }
        let ai_engine = load_ai_engine(args);
        let config = madany::gui::GuiConfig {
            initial_files: args.files.clone(),
            verbose: args.verbose,
            ai_engine,
            ai_threshold,
        };
        if let Err(error) = madany::gui::run(config) {
            eprintln!("{} GUI error: {}", "ERROR".red().bold(), error);
            process::exit(1);
        }
    }
}

#[cfg(feature = "tui")]
fn prompt_for_paths() -> Vec<PathBuf> {
    eprint!("Image path(s) (drag & drop or type, then Enter): ");
    let _ = std::io::stderr().flush();
    let mut line = String::new();
    if std::io::stdin().read_line(&mut line).is_err() {
        return Vec::new();
    }
    parse_path_line(&line)
}

fn parse_path_line(line: &str) -> Vec<PathBuf> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    // Windows drag-and-drop may wrap a single path in quotes.
    if (trimmed.starts_with('"') && trimmed.ends_with('"'))
        || (trimmed.starts_with('\'') && trimmed.ends_with('\''))
    {
        let inner = &trimmed[1..trimmed.len() - 1];
        if !inner.is_empty() {
            return vec![PathBuf::from(inner)];
        }
    }
    // Try to parse multiple quoted/space-separated paths (basic).
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    for ch in trimmed.chars() {
        match quote {
            Some(q) if ch == q => {
                quote = None;
            }
            Some(_) => cur.push(ch),
            None if ch == '"' || ch == '\'' => {
                quote = Some(ch);
            }
            None if ch.is_whitespace() => {
                if !cur.is_empty() {
                    out.push(PathBuf::from(std::mem::take(&mut cur)));
                }
            }
            None => cur.push(ch),
        }
    }
    if !cur.is_empty() {
        out.push(PathBuf::from(cur));
    }
    if out.is_empty() {
        vec![PathBuf::from(trimmed)]
    } else {
        out
    }
}

fn run_interactive_cli(args: &Args) {
    if !std::io::stdin().is_terminal() {
        eprintln!(
            "{} No input files given. Usage: madany <FILE>... or run `madany` in a terminal for interactive mode.",
            "ERROR".red().bold()
        );
        process::exit(2);
    }

    let ai_engine = load_ai_engine(args);
    let ai_threshold = args.ai_threshold.unwrap_or(0.5);
    if !(0.0..=1.0).contains(&ai_threshold) {
        eprintln!(
            "{} --ai-threshold must be within 0.0..=1.0 (got {ai_threshold})",
            "ERROR".red().bold()
        );
        process::exit(2);
    }
    println!(
        "{}",
        "Interactive mode. Analyze images one by one (or paste multiple paths).".dimmed()
    );
    println!("{}", "Type 'q' to quit.\n".dimmed());

    loop {
        eprint!("{}", "madany> image path: ".cyan().bold());
        let _ = std::io::stderr().flush();
        let mut line = String::new();
        match std::io::stdin().read_line(&mut line) {
            Ok(0) => break, // EOF
            Ok(_) => {}
            Err(e) => {
                eprintln!("{} Failed to read input: {e}", "ERROR".red().bold());
                break;
            }
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.eq_ignore_ascii_case("q")
            || trimmed.eq_ignore_ascii_case("quit")
            || trimmed.eq_ignore_ascii_case("exit")
        {
            break;
        }

        let paths = parse_path_line(trimmed);
        for path in &paths {
            match analyze_one(path, args.verbose, ai_engine.as_deref(), ai_threshold) {
                Ok(report) => {
                    if args.json {
                        // In interactive mode, print one JSON report per analysis.
                        let _ = serde_json::to_writer_pretty(std::io::stdout(), &report);
                        println!();
                    } else {
                        report::print_report(&report, args.warnings_only, args.verbose);
                    }
                }
                Err(e) => {
                    eprintln!(
                        "{} Failed to analyze '{}': {}",
                        "ERROR".red().bold(),
                        path.display(),
                        strip_path_prefix(&e, path)
                    );
                }
            }
        }
        println!();
    }
}

fn print_banner() {
    // Center "MADANY  v<version>" in the 58-wide box so any version fits.
    let title = format!("MADANY  v{}", env!("CARGO_PKG_VERSION"));
    let inner = 58usize;
    let left = (inner - title.chars().count()) / 2;
    let right = inner - title.chars().count() - left;
    let border = "═".repeat(inner);
    println!(
        "{}",
        format!(
            "\n╔{border}╗\n║{padl}{title}{padr}║\n║             Image Metadata Security Analyzer             ║\n║          Detect privacy leaks hidden in images           ║\n╚{border}╝",
            padl = " ".repeat(left),
            padr = " ".repeat(right),
        )
        .cyan()
        .bold()
    );
    println!();
}
