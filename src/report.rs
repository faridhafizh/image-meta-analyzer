use crate::analyzer::ImageReport;
use crate::security::{SecurityFinding, Severity};
use crate::style::StyleExt;

pub fn print_report(report: &ImageReport, warnings_only: bool, verbose: bool) {
    let divider = "─".repeat(62);

    // ── Header ────────────────────────────────────────────────────────────────
    println!("{}", divider.bright_black());
    println!(" {} {}", "FILE:".bold(), report.file_name.white().bold());
    println!(
        " {} {}  {}  {}",
        "PATH:".dimmed(),
        report.file_path.dimmed(),
        "|".bright_black(),
        report.analysis_timestamp.dimmed()
    );
    println!("{}", divider.bright_black());

    // ── Risk summary ──────────────────────────────────────────────────────────
    let risk_colored = match report.risk_level.as_str() {
        "CLEAN" => report.risk_level.green().bold(),
        "LOW" => report.risk_level.yellow().bold(),
        "MEDIUM" => report.risk_level.truecolor(255, 165, 0).bold(),
        "HIGH" => report.risk_level.red().bold(),
        "CRITICAL" => report.risk_level.bright_red().bold(),
        _ => report.risk_level.white().bold(),
    };
    println!(
        " {}  {}  (score: {})",
        "RISK LEVEL:".bold(),
        risk_colored,
        report.risk_score
    );
    println!(
        " {}  {} findings",
        "FINDINGS:".bold(),
        report.security_findings.len()
    );
    println!();

    if !warnings_only {
        // ── File Info ─────────────────────────────────────────────────────────
        section_header("File Information");
        kv("Format", &report.file_info.format);
        kv("MIME Type", &report.file_info.mime_type);
        kv("Size", &report.file_info.size_human);
        kv("SHA-256", &report.file_info.sha256);
        kv("MD5", &report.file_info.md5);
        println!();

        // ── Image Info ────────────────────────────────────────────────────────
        section_header("Image Properties");
        kv(
            "Dimensions",
            &format!(
                "{}×{} px",
                report.image_info.width, report.image_info.height
            ),
        );
        kv("Color Mode", &report.image_info.color_mode);
        if let Some(bit_depth) = report.image_info.bit_depth {
            kv("Bit Depth", &format!("{bit_depth}"));
        }
        kv_opt("Orientation", report.image_info.orientation.as_deref());
        kv_opt("Color Space", report.image_info.color_space.as_deref());
        kv_opt("X Resolution", report.image_info.x_resolution.as_deref());
        kv_opt("Y Resolution", report.image_info.y_resolution.as_deref());
        println!();

        // ── Camera ────────────────────────────────────────────────────────────
        let cam = &report.camera_info;
        let has_camera = cam.make.is_some()
            || cam.model.is_some()
            || cam.lens_make.is_some()
            || cam.lens_model.is_some()
            || cam.serial_number.is_some()
            || cam.body_serial.is_some()
            || cam.exposure_time.is_some()
            || cam.f_number.is_some()
            || cam.iso.is_some()
            || cam.focal_length.is_some()
            || cam.focal_length_35mm.is_some()
            || cam.flash.is_some()
            || cam.white_balance.is_some()
            || cam.metering_mode.is_some()
            || cam.exposure_program.is_some()
            || cam.exposure_bias.is_some();
        if has_camera {
            section_header("Camera Information");
            kv_opt("Make", report.camera_info.make.as_deref());
            kv_opt("Model", report.camera_info.model.as_deref());
            kv_opt("Lens Make", report.camera_info.lens_make.as_deref());
            kv_opt("Lens Model", report.camera_info.lens_model.as_deref());
            kv_opt("Serial Number", report.camera_info.serial_number.as_deref());
            kv_opt("Body Serial", report.camera_info.body_serial.as_deref());
            kv_opt("Exposure Time", report.camera_info.exposure_time.as_deref());
            kv_opt("F-Number", report.camera_info.f_number.as_deref());
            kv_opt("ISO", report.camera_info.iso.as_deref());
            kv_opt("Focal Length", report.camera_info.focal_length.as_deref());
            kv_opt(
                "Focal Length (35mm)",
                report.camera_info.focal_length_35mm.as_deref(),
            );
            kv_opt("Flash", report.camera_info.flash.as_deref());
            kv_opt("White Balance", report.camera_info.white_balance.as_deref());
            println!();
        }

        // ── GPS ───────────────────────────────────────────────────────────────
        if let Some(ref gps) = report.gps_info {
            section_header("GPS Location");
            kv(
                "Latitude",
                &format!("{:.6}  ({})", gps.latitude, gps.latitude_dms),
            );
            kv(
                "Longitude",
                &format!("{:.6}  ({})", gps.longitude, gps.longitude_dms),
            );
            if let Some(alt) = gps.altitude {
                kv("Altitude", &format!("{:.1} m", alt));
            }
            kv_opt("GPS Date", gps.gps_datestamp.as_deref());
            kv_opt("GPS Time", gps.gps_timestamp.as_deref());
            kv_opt("Speed", gps.speed.as_deref());
            kv("Maps URL", &gps.maps_url);
            println!();
        }

        // ── Timestamps ────────────────────────────────────────────────────────
        let ts = &report.timestamps;
        let has_timestamps = ts.datetime_original.is_some()
            || ts.datetime_digitized.is_some()
            || ts.datetime_modified.is_some()
            || ts.subsec_time.is_some()
            || ts.timezone_offset.is_some();
        if has_timestamps {
            section_header("Timestamps");
            kv_opt("Original", ts.datetime_original.as_deref());
            kv_opt("Digitized", ts.datetime_digitized.as_deref());
            kv_opt("Modified", ts.datetime_modified.as_deref());
            kv_opt("Sub-second", ts.subsec_time.as_deref());
            kv_opt("Timezone Offset", ts.timezone_offset.as_deref());
            println!();
        }

        // ── Software / Author ─────────────────────────────────────────────────
        let has_sw = report.software_info.software.is_some()
            || report.software_info.artist.is_some()
            || report.software_info.host_computer.is_some()
            || report.software_info.xp_author.is_some()
            || report.software_info.xp_comment.is_some()
            || report.software_info.xp_title.is_some()
            || report.software_info.xp_keywords.is_some()
            || report
                .software_info
                .user_comment
                .as_ref()
                .map(|s| !s.is_empty())
                .unwrap_or(false);

        if has_sw {
            section_header("Software & Authorship");
            kv_opt("Software", report.software_info.software.as_deref());
            kv_opt("Artist", report.software_info.artist.as_deref());
            kv_opt("Copyright", report.software_info.copyright.as_deref());
            kv_opt(
                "Host Computer",
                report.software_info.host_computer.as_deref(),
            );
            kv_opt("User Comment", report.software_info.user_comment.as_deref());
            kv_opt(
                "Description",
                report.software_info.image_description.as_deref(),
            );
            kv_opt("XP Author", report.software_info.xp_author.as_deref());
            kv_opt("XP Title", report.software_info.xp_title.as_deref());
            kv_opt("XP Comment", report.software_info.xp_comment.as_deref());
            kv_opt("XP Keywords", report.software_info.xp_keywords.as_deref());
            println!();
        }

        // ── AI pixel detection (only when --ai ran) ──────────────────────────
        if let Some(ref ai) = report.ai_detection {
            section_header("AI Detection");
            kv("Label", &ai.label);
            kv(
                "AI Probability",
                &format!("{:.1}%", ai.probability_ai * 100.0),
            );
            kv("Threshold", &format!("{:.0}%", ai.threshold * 100.0));
            println!();
        }

        // ── Deep forensic sweep ───────────────────────────────────────────────
        // Informational: shown whenever found, independent of risk level.
        let sweep = &report.metadata_sweep;

        if let Some(fs) = &sweep.filesystem {
            if fs.created.is_some() || fs.modified.is_some() || fs.accessed.is_some() {
                section_header("Filesystem Times (UTC)");
                kv_opt("Created", fs.created.as_deref());
                kv_opt("Modified", fs.modified.as_deref());
                kv_opt("Accessed", fs.accessed.as_deref());
                println!();
            }
        }

        if !sweep.segments.is_empty() {
            section_header("Container Segments");
            for seg in &sweep.segments {
                let detail = seg.detail.as_deref().unwrap_or("");
                println!(
                    "    {:<18} {:>10} B  @ {:<8} {}",
                    seg.kind,
                    seg.size,
                    seg.offset,
                    detail.dimmed()
                );
            }
            println!();
        }

        if let Some(jfif) = &sweep.jfif {
            section_header("JFIF Header");
            kv("Version", &jfif.version);
            kv(
                "Density",
                &format!(
                    "{}x{} {}",
                    jfif.x_density, jfif.y_density, jfif.density_unit
                ),
            );
            if jfif.thumbnail_width > 0 || jfif.thumbnail_height > 0 {
                kv(
                    "JFIF Thumbnail",
                    &format!("{}x{}", jfif.thumbnail_width, jfif.thumbnail_height),
                );
            }
            println!();
        }

        if !sweep.texts.is_empty() {
            section_header("Embedded Text");
            for text in &sweep.texts {
                kv(
                    &format!("{}:{}", text.source, text.key),
                    &truncate_display(&text.value, 300),
                );
            }
            println!();
        }

        if let Some(xmp) = &sweep.xmp {
            if !xmp.fields.is_empty() {
                section_header("XMP Metadata");
                for (key, value) in &xmp.fields {
                    kv(key, &truncate_display(value, 300));
                }
                println!();
            }
        }

        if !sweep.iptc.is_empty() {
            section_header("IPTC Metadata");
            for field in &sweep.iptc {
                kv(&field.name, &truncate_display(&field.value, 300));
            }
            println!();
        }

        if let Some(icc) = &sweep.icc_profile {
            section_header("ICC Profile");
            kv_opt("Name", icc.name.as_deref());
            kv_opt("Description", icc.description.as_deref());
            kv_opt("Device Class", icc.device_class.as_deref());
            kv("Size", &format!("{} bytes", icc.size));
            kv("SHA-256", &icc.sha256);
            println!();
        }

        if let Some(gif) = &sweep.gif {
            section_header("GIF Header");
            kv("Version", &gif.version);
            kv("Logical Screen", &format!("{}x{}", gif.width, gif.height));
            kv(
                "Global Color Table",
                &format!(
                    "{} ({} entries)",
                    gif.has_global_color_table, gif.global_color_table_entries
                ),
            );
            kv("Background Index", &gif.background_color_index.to_string());
            if let Some(loop_count) = gif.loop_count {
                kv("Loop Count (NETSCAPE)", &loop_count.to_string());
            }
            println!();
        }

        if let Some(webp) = &sweep.webp {
            section_header("WebP (VP8X)");
            kv(
                "Canvas",
                &format!("{}x{}", webp.canvas_width, webp.canvas_height),
            );
            kv(
                "Features",
                &format!(
                    "icc={} alpha={} exif={} xmp={} animated={}",
                    webp.has_icc_profile,
                    webp.has_alpha,
                    webp.has_exif,
                    webp.has_xmp,
                    webp.is_animated
                ),
            );
            println!();
        }

        if let Some(time) = &sweep.png_time {
            section_header("PNG tIME Chunk");
            kv("Modified (UTC)", time);
            println!();
        }

        if let Some(thumb) = &sweep.thumbnail {
            section_header("Embedded EXIF Thumbnail");
            kv("Format", &thumb.format);
            kv("Size", &format!("{} bytes", thumb.size));
            if let (Some(w), Some(h)) = (thumb.width, thumb.height) {
                kv("Dimensions", &format!("{w}x{h}"));
            }
            kv("SHA-256", &thumb.sha256);
            println!();
        }

        if let Some(trailing) = &sweep.trailing_data {
            section_header("Trailing Data After Image End");
            println!(
                "    {} {} bytes of data follow the logical end of the image (possible appended payload).",
                "⚠".yellow().bold(),
                trailing.size
            );
            kv("SHA-256", &trailing.sha256);
            kv("First Bytes (hex)", &trailing.preview_hex);
            println!();
        }

        if verbose && !report.raw_exif.is_empty() {
            section_header("Raw Metadata (verbose)");
            let mut entries: Vec<(&String, &String)> = report.raw_exif.iter().collect();
            entries.sort_by(|a, b| a.0.cmp(b.0));
            for (key, value) in entries {
                println!(
                    "    {} {}",
                    format!("{key}:").bright_black(),
                    truncate_display(value, 300).white()
                );
            }
            println!();
        }
    }

    // ── Security Findings ─────────────────────────────────────────────────────
    section_header("Security Findings");

    if report.security_findings.is_empty() {
        println!("  {} No security issues found.", "✓".green().bold());
    } else {
        for finding in &report.security_findings {
            print_finding(finding);
        }
    }

    println!("{}", divider.bright_black());
    println!();
}

fn print_finding(f: &SecurityFinding) {
    let (icon, label_colored) = match f.severity {
        Severity::Info => ("ℹ", f.severity.label().white()),
        Severity::Low => ("▲", f.severity.label().yellow()),
        Severity::Medium => ("⚠", f.severity.label().truecolor(255, 165, 0)),
        Severity::High => ("✖", f.severity.label().red().bold()),
        Severity::Critical => ("☢", f.severity.label().bright_red().bold()),
    };

    println!(
        "  {} [{}] [{}] {}",
        icon,
        label_colored,
        f.id.bright_black(),
        f.title.bold()
    );
    println!("     {}", f.description.dimmed());

    if let Some(ref detail) = f.detail {
        for line in detail.lines() {
            println!("     → {}", line.cyan());
        }
    }

    println!("     💡 {}", f.recommendation.bright_black().italic());
    println!();
}

fn section_header(title: &str) {
    println!("  {}", title.underline().bold());
}

fn kv(key: &str, value: &str) {
    println!(
        "    {:25} {}",
        format!("{}:", key).bright_black(),
        value.white()
    );
}

fn kv_opt(key: &str, value: Option<&str>) {
    if let Some(v) = value {
        if !v.trim().is_empty() {
            kv(key, v);
        }
    }
}

/// Collapses whitespace/newlines and bounds display length (char-safe).
fn truncate_display(text: &str, max_chars: usize) -> String {
    let flat: String = text
        .chars()
        .map(|c| if c == '\n' || c == '\r' { ' ' } else { c })
        .collect();
    let flat = flat.trim();
    if flat.chars().count() <= max_chars {
        return flat.to_string();
    }
    let mut out: String = flat.chars().take(max_chars).collect();
    out.push('…');
    out
}
