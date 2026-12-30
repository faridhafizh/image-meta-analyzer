use std::collections::HashMap;
use std::fs::File;
use std::io::{BufReader, Read, Seek, SeekFrom};
use std::path::Path;

use exif::{In, Reader, Tag, Value};
use serde::{Deserialize, Serialize};

use crate::ai::{AiDetection, AiEngine};
use crate::dimensions;
use crate::format::{format_size_decimal, now_rfc3339_utc, system_time_rfc3339};
use crate::hash;
use crate::security::{self, SecurityFinding};
use crate::sweep::{self, FilesystemTimes, MetadataSweep, ThumbnailInfo};

// ──────────────────────────────────────────────────────────────────────────────
// Data structures
// ──────────────────────────────────────────────────────────────────────────────

#[derive(Debug, Serialize, Deserialize)]
pub struct ImageReport {
    pub file_path: String,
    pub file_name: String,
    pub analysis_timestamp: String,

    pub file_info: FileInfo,
    pub image_info: ImageInfo,
    pub camera_info: CameraInfo,
    pub gps_info: Option<GpsInfo>,
    pub timestamps: TimestampInfo,
    pub software_info: SoftwareInfo,
    pub raw_exif: HashMap<String, String>,

    /// Deep forensic sweep beyond EXIF: container segment/chunk
    /// inventory, XMP, IPTC, ICC profile, embedded thumbnail summary,
    /// trailing data, filesystem times, and GIF/WebP details.
    /// Informational only — never affects the risk score by itself.
    pub metadata_sweep: MetadataSweep,

    /// Present only when `--ai` inference ran for this file. Skipped in
    /// serialization when absent so default JSON output is unchanged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ai_detection: Option<AiDetection>,

    pub security_findings: Vec<SecurityFinding>,
    pub findings_summary: FindingsSummary,
    pub risk_level: String,
    pub risk_score: u32,
}

#[derive(Debug, Serialize, Deserialize, Default)]
pub struct FindingsSummary {
    pub total: u32,
    pub by_severity: HashMap<String, u32>,
    pub by_category: HashMap<String, u32>,
}

#[derive(Debug, Serialize, Deserialize, Default)]
pub struct FileInfo {
    pub size_bytes: u64,
    pub size_human: String,
    pub format: String,
    pub sha256: String,
    pub md5: String,
    pub mime_type: String,
}

#[derive(Debug, Serialize, Deserialize, Default)]
pub struct ImageInfo {
    pub width: u32,
    pub height: u32,
    pub color_mode: String,
    pub bit_depth: Option<u32>,
    pub compression: Option<String>,
    pub orientation: Option<String>,
    pub x_resolution: Option<String>,
    pub y_resolution: Option<String>,
    pub resolution_unit: Option<String>,
    pub color_space: Option<String>,
    pub icc_profile: Option<String>,
}

#[derive(Debug, Serialize, Deserialize, Default)]
pub struct CameraInfo {
    pub make: Option<String>,
    pub model: Option<String>,
    pub lens_make: Option<String>,
    pub lens_model: Option<String>,
    pub serial_number: Option<String>,
    pub body_serial: Option<String>,
    pub exposure_time: Option<String>,
    pub f_number: Option<String>,
    pub iso: Option<String>,
    pub focal_length: Option<String>,
    pub focal_length_35mm: Option<String>,
    pub flash: Option<String>,
    pub white_balance: Option<String>,
    pub metering_mode: Option<String>,
    pub exposure_program: Option<String>,
    pub exposure_bias: Option<String>,
}

#[derive(Debug, Serialize, Deserialize, Default)]
pub struct GpsInfo {
    pub latitude: f64,
    pub longitude: f64,
    pub altitude: Option<f64>,
    pub latitude_dms: String,
    pub longitude_dms: String,
    pub latitude_denominator: Option<u32>,
    pub longitude_denominator: Option<u32>,
    pub gps_timestamp: Option<String>,
    pub gps_datestamp: Option<String>,
    pub speed: Option<String>,
    pub direction: Option<String>,
    pub maps_url: String,
}

#[derive(Debug, Serialize, Deserialize, Default)]
pub struct TimestampInfo {
    pub datetime_original: Option<String>,
    pub datetime_digitized: Option<String>,
    pub datetime_modified: Option<String>,
    pub subsec_time: Option<String>,
    pub timezone_offset: Option<String>,
}

#[derive(Debug, Serialize, Deserialize, Default)]
pub struct SoftwareInfo {
    pub software: Option<String>,
    pub processing_software: Option<String>,
    pub artist: Option<String>,
    pub copyright: Option<String>,
    pub image_description: Option<String>,
    pub user_comment: Option<String>,
    pub xp_author: Option<String>,
    pub xp_comment: Option<String>,
    pub xp_keywords: Option<String>,
    pub xp_title: Option<String>,
    pub document_name: Option<String>,
    pub host_computer: Option<String>,
}

// ──────────────────────────────────────────────────────────────────────────────
// Main analysis entry point
//
// Single file open throughout: header sniff -> streaming hash -> header-only
// dimensions -> single-pass EXIF -> PNG text chunks -> optional AI decode.
// The reader is re-seeked between passes; the file is never loaded whole
// into memory (except when `--ai` explicitly decodes pixels).
// ──────────────────────────────────────────────────────────────────────────────

pub fn analyze_image(
    path: &Path,
    verbose: bool,
    ai_engine: Option<&AiEngine>,
    ai_threshold: f64,
) -> Result<ImageReport, Box<dyn std::error::Error>> {
    let file = File::open(path)?;
    let metadata = file.metadata()?;
    let size_bytes = metadata.len();
    let filesystem_times = FilesystemTimes {
        created: metadata.created().ok().and_then(system_time_rfc3339),
        modified: metadata.modified().ok().and_then(system_time_rfc3339),
        accessed: metadata.accessed().ok().and_then(system_time_rfc3339),
    };
    // One buffered reader is reused (and re-seeked) for every pass so the
    // file is opened once and reads stay buffered throughout.
    let mut reader = BufReader::with_capacity(256 * 1024, &file);

    // ── Format sniff from magic bytes (first 16 bytes only) ──────────────────
    let mut header = [0u8; 16];
    let header_len = reader.read(&mut header)?;
    let format = detect_format(&header[..header_len]);
    let mime_type = format_to_mime(&format);
    let size_human = format_size_decimal(size_bytes);

    // ── Streaming hashes ─────────────────────────────────────────────────────
    reader.seek(SeekFrom::Start(0))?;
    let (sha256, md5) = hash::compute_hashes(&mut reader)?;

    let file_info = FileInfo {
        size_bytes,
        size_human,
        format: format.clone(),
        sha256,
        md5,
        mime_type,
    };

    // ── Pixel dimensions + color mode from headers only (no full decode) ─────
    let mut image_info = ImageInfo::default();
    if let Some(info) = dimensions::parse_header_info(&mut reader, &format) {
        image_info.width = info.width;
        image_info.height = info.height;
        image_info.color_mode = info.color_mode;
    }

    // ── Deep forensic sweep (container segments, XMP/IPTC/ICC, ...) ────────
    // Runs before EXIF so its EXIF-payload offset can locate the embedded
    // thumbnail. Informational: findings below still come from EXIF +
    // the pattern scanners over the merged raw map.
    reader.seek(SeekFrom::Start(0))?;
    let mut metadata_sweep = sweep::sweep(&mut reader, &format, size_bytes);
    if let Some(bit_depth) = metadata_sweep.detected_bit_depth {
        image_info.bit_depth = Some(bit_depth);
    }

    // ── EXIF parsing (single pass) ───────────────────────────────────────────
    let mut camera_info = CameraInfo::default();
    let mut gps_info_opt: Option<GpsInfo> = None;
    let mut timestamps = TimestampInfo::default();
    let mut software_info = SoftwareInfo::default();
    let mut raw_exif: HashMap<String, String> = HashMap::new();
    let mut thumbnail_info: Option<ThumbnailInfo> = None;
    reader.seek(SeekFrom::Start(0))?;
    {
        let exif_reader = Reader::new();
        if let Ok(exif) = exif_reader.read_from_container(&mut reader) {
            for field in exif.fields() {
                let tag_name = format!("{}", field.tag);
                let value_str = field.display_value().with_unit(&exif).to_string();

                // Preserve the historical raw_exif key shapes exactly:
                // verbose keys carry the IFD, non-verbose keys are plain.
                let raw_key = if verbose {
                    format!("{} (IFD:{:?})", tag_name, field.ifd_num)
                } else {
                    tag_name
                };
                raw_exif.insert(raw_key, value_str.clone());

                match field.tag {
                    // ── Image info ───────────────────────────────────────────
                    Tag::Orientation => {
                        image_info.orientation = Some(decode_orientation(&field.value))
                    }
                    Tag::XResolution => image_info.x_resolution = Some(value_str),
                    Tag::YResolution => image_info.y_resolution = Some(value_str),
                    Tag::ResolutionUnit => image_info.resolution_unit = Some(value_str),
                    Tag::ColorSpace => image_info.color_space = Some(value_str),

                    // ── Camera ───────────────────────────────────────────────
                    Tag::Make => camera_info.make = Some(value_str),
                    Tag::Model => camera_info.model = Some(value_str),
                    Tag::LensMake => camera_info.lens_make = Some(value_str),
                    Tag::LensModel => camera_info.lens_model = Some(value_str),
                    // BodySerialNumber (0xA431) is the camera body serial;
                    // it was previously stored in `serial_number`, leaving
                    // `body_serial` permanently empty.
                    Tag::BodySerialNumber => camera_info.body_serial = Some(value_str),
                    Tag::ExposureTime => camera_info.exposure_time = Some(value_str),
                    Tag::FNumber => camera_info.f_number = Some(value_str),
                    Tag::PhotographicSensitivity => camera_info.iso = Some(value_str),
                    Tag::FocalLength => camera_info.focal_length = Some(value_str),
                    Tag::FocalLengthIn35mmFilm => camera_info.focal_length_35mm = Some(value_str),
                    Tag::Flash => camera_info.flash = Some(value_str),
                    Tag::WhiteBalance => camera_info.white_balance = Some(value_str),
                    Tag::MeteringMode => camera_info.metering_mode = Some(value_str),
                    Tag::ExposureProgram => camera_info.exposure_program = Some(value_str),
                    Tag::ExposureBiasValue => camera_info.exposure_bias = Some(value_str),

                    // ── Timestamps ───────────────────────────────────────────
                    Tag::DateTimeOriginal => timestamps.datetime_original = Some(value_str),
                    Tag::DateTimeDigitized => timestamps.datetime_digitized = Some(value_str),
                    Tag::DateTime => timestamps.datetime_modified = Some(value_str),
                    Tag::SubSecTime => timestamps.subsec_time = Some(value_str),
                    Tag::OffsetTimeOriginal => timestamps.timezone_offset = Some(value_str),
                    Tag::OffsetTime | Tag::OffsetTimeDigitized => {
                        if timestamps.timezone_offset.is_none() {
                            timestamps.timezone_offset = Some(value_str)
                        }
                    }

                    // ── Software / Authoring ─────────────────────────────────
                    Tag::Software => software_info.software = Some(value_str),
                    Tag::Artist => software_info.artist = Some(value_str),
                    Tag::Copyright => software_info.copyright = Some(value_str),
                    Tag::ImageDescription => software_info.image_description = Some(value_str),
                    Tag::UserComment => {
                        software_info.user_comment = Some(clean_user_comment(&field.value))
                    }
                    // Windows XP tags are not in kamadak-exif's Tag enum;
                    // match by number and decode their UTF-16LE payloads.
                    t if t.number() == 0x9c9e => {
                        software_info.xp_comment = decode_utf16le_value(&field.value)
                    }
                    t if t.number() == 0x9c9f => {
                        software_info.xp_title = decode_utf16le_value(&field.value)
                    }
                    t if t.number() == 0x9ca0 => {
                        software_info.xp_author = decode_utf16le_value(&field.value)
                    }
                    t if t.number() == 0x9ca1 => {
                        software_info.xp_keywords = decode_utf16le_value(&field.value)
                    }
                    t if t.number() == 0x010d => software_info.document_name = Some(value_str),
                    t if t.number() == 0x013c => software_info.host_computer = Some(value_str),

                    // ── GPS ──────────────────────────────────────────────────
                    Tag::GPSLatitude
                    | Tag::GPSLongitude
                    | Tag::GPSAltitude
                    | Tag::GPSLatitudeRef
                    | Tag::GPSLongitudeRef
                    | Tag::GPSAltitudeRef
                    | Tag::GPSTimeStamp
                    | Tag::GPSDateStamp
                    | Tag::GPSSpeed
                    | Tag::GPSTrack => {
                        // Handled in a second pass below for clarity
                    }

                    _ => {}
                }
            }

            gps_info_opt = extract_gps(&exif);
            thumbnail_info = extract_thumbnail(&exif, metadata_sweep.exif_tiff_offset, &mut reader);
        }
    }

    // ── PNG textual chunks (tEXt / uncompressed iTXt) ────────────────────────
    // Generation tools stash prompts/parameters here; EXIF parsing alone
    // misses them entirely. Exposed via raw_exif so the security checks
    // (which scan keys and values) see them.
    if format == "PNG" {
        reader.seek(SeekFrom::Start(0))?;
        for (keyword, text) in collect_png_text(&mut reader) {
            raw_exif.insert(format!("PngText:{keyword}"), text);
        }
    }
    drop(reader);

    // ── Merge the sweep into the scannable raw map ───────────────────────────
    // Keys are prefixed by source (PngText:, JpegComment:, Xmp:, Iptc:, ...)
    // so the existing AI-metadata / PII pattern scanners see this content
    // exactly like EXIF values. GIF "Comment" keys keep their index.
    for text in &metadata_sweep.texts {
        raw_exif.insert(format!("{}:{}", text.source, text.key), text.value.clone());
    }
    if let Some(ref xmp) = metadata_sweep.xmp {
        for (key, value) in &xmp.fields {
            raw_exif.insert(format!("Xmp:{key}"), value.clone());
        }
    }
    for field in &metadata_sweep.iptc {
        raw_exif.insert(format!("Iptc:{}", field.name), field.value.clone());
    }
    if let Some(ref icc) = metadata_sweep.icc_profile {
        if let Some(name) = &icc.name {
            raw_exif.insert("IccProfileName".to_string(), name.clone());
        }
        if let Some(desc) = &icc.description {
            raw_exif.insert("IccProfileDescription".to_string(), desc.clone());
        }
    }
    metadata_sweep.thumbnail = thumbnail_info;
    metadata_sweep.filesystem = Some(filesystem_times);

    // ── Optional local AI pixel classification ───────────────────────────────
    let ai_detection = run_ai_classification(&file, ai_engine, ai_threshold);

    // ── Security analysis ────────────────────────────────────────────────────
    let security_findings = security::analyze(
        &file_info,
        &camera_info,
        &gps_info_opt,
        &timestamps,
        &software_info,
        &raw_exif,
        ai_detection.as_ref(),
    );

    let risk_score = security_findings.iter().map(|f| f.severity.score()).sum();
    let risk_level = severity_label(risk_score);

    let mut by_severity: HashMap<String, u32> = HashMap::new();
    let mut by_category: HashMap<String, u32> = HashMap::new();
    for f in &security_findings {
        *by_severity
            .entry(f.severity.label().to_string())
            .or_insert(0) += 1;
        *by_category.entry(f.category.to_string()).or_insert(0) += 1;
    }
    let findings_summary = FindingsSummary {
        total: security_findings.len() as u32,
        by_severity,
        by_category,
    };

    Ok(ImageReport {
        file_path: path.display().to_string(),
        file_name: path
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .to_string(),
        analysis_timestamp: now_rfc3339_utc(),
        file_info,
        image_info,
        camera_info,
        gps_info: gps_info_opt,
        timestamps,
        software_info,
        raw_exif,
        metadata_sweep,
        ai_detection,
        security_findings,
        findings_summary,
        risk_level,
        risk_score,
    })
}

/// Decodes pixels and classifies, but only when an engine was supplied.
/// A per-file decode/inference failure warns on stderr and yields `None`;
/// model-level problems already failed fast at startup in `main`.
#[allow(unused_variables)]
fn run_ai_classification(
    file: &File,
    ai_engine: Option<&AiEngine>,
    ai_threshold: f64,
) -> Option<AiDetection> {
    #[cfg(not(feature = "ai"))]
    {
        let _ = (file, ai_engine, ai_threshold);
        None
    }
    #[cfg(feature = "ai")]
    {
        let engine = ai_engine?;
        let mut file = file;
        file.seek(SeekFrom::Start(0)).ok()?;
        let reader = image::ImageReader::new(BufReader::new(&mut file))
            .with_guessed_format()
            .ok()?;
        let img = match reader.decode() {
            Ok(img) => img,
            Err(e) => {
                eprintln!("WARNING: AI classification skipped (cannot decode image): {e}");
                return None;
            }
        };
        match engine.classify(&img, ai_threshold) {
            Ok(detection) => Some(detection),
            Err(e) => {
                eprintln!("WARNING: AI classification skipped: {e}");
                None
            }
        }
    }
}

// ──────────────────────────────────────────────────────────────────────────────
// GPS helpers
// ──────────────────────────────────────────────────────────────────────────────

fn extract_gps(exif: &exif::Exif) -> Option<GpsInfo> {
    let (lat, lat_denominator) =
        rational_to_degrees(exif.get_field(Tag::GPSLatitude, In::PRIMARY)?)?;
    let lat_ref = exif
        .get_field(Tag::GPSLatitudeRef, In::PRIMARY)
        .and_then(|f| ascii_value(&f.value));
    let (lon, lon_denominator) =
        rational_to_degrees(exif.get_field(Tag::GPSLongitude, In::PRIMARY)?)?;
    let lon_ref = exif
        .get_field(Tag::GPSLongitudeRef, In::PRIMARY)
        .and_then(|f| ascii_value(&f.value));

    let lat_signed = if lat_ref.as_deref() == Some("S") {
        -lat
    } else {
        lat
    };
    let lon_signed = if lon_ref.as_deref() == Some("W") {
        -lon
    } else {
        lon
    };

    let altitude_raw = exif.get_field(Tag::GPSAltitude, In::PRIMARY).and_then(|f| {
        if let Value::Rational(ref rationals) = f.value {
            rationals.first().map(|r| r.to_f64())
        } else {
            None
        }
    });
    // GPSAltitudeRef: 0 = above sea level, 1 = below sea level.
    let below_sea_level = exif
        .get_field(Tag::GPSAltitudeRef, In::PRIMARY)
        .and_then(|f| f.value.get_uint(0))
        .map(|v| v == 1)
        .unwrap_or(false);
    let altitude = altitude_raw.map(|a| signed_altitude(a, below_sea_level));

    let gps_timestamp = exif
        .get_field(Tag::GPSTimeStamp, In::PRIMARY)
        .map(|f| f.display_value().to_string());
    let gps_datestamp = exif
        .get_field(Tag::GPSDateStamp, In::PRIMARY)
        .map(|f| f.display_value().to_string());

    let speed = exif
        .get_field(Tag::GPSSpeed, In::PRIMARY)
        .map(|f| f.display_value().to_string());
    let direction = exif
        .get_field(Tag::GPSTrack, In::PRIMARY)
        .map(|f| f.display_value().to_string());

    Some(GpsInfo {
        latitude: lat_signed,
        longitude: lon_signed,
        altitude,
        latitude_dms: decimal_to_dms(lat_signed, true),
        longitude_dms: decimal_to_dms(lon_signed, false),
        latitude_denominator: Some(lat_denominator),
        longitude_denominator: Some(lon_denominator),
        gps_timestamp,
        gps_datestamp,
        speed,
        direction,
        maps_url: format!(
            "https://www.google.com/maps?q={:.6},{:.6}",
            lat_signed, lon_signed
        ),
    })
}

/// Locates the embedded EXIF thumbnail (IFD1 JPEGInterchangeFormat /
/// Length, relative to the TIFF header) and summarizes it: size, SHA-256,
/// format, and decoded dimensions. The bytes themselves are never written
/// to disk.
fn extract_thumbnail<R: Read + Seek>(
    exif: &exif::Exif,
    tiff_offset: Option<u64>,
    reader: &mut R,
) -> Option<ThumbnailInfo> {
    let tiff_offset = tiff_offset?;
    let offset = exif
        .get_field(Tag::JPEGInterchangeFormat, In::THUMBNAIL)?
        .value
        .get_uint(0)? as u64;
    let length = exif
        .get_field(Tag::JPEGInterchangeFormatLength, In::THUMBNAIL)?
        .value
        .get_uint(0)? as usize;
    if length == 0 || length > 16 * 1024 * 1024 {
        return None;
    }
    reader.seek(SeekFrom::Start(tiff_offset + offset)).ok()?;
    let mut bytes = vec![0u8; length];
    reader.read_exact(&mut bytes).ok()?;
    let format = detect_format(&bytes[..bytes.len().min(16)]).to_string();
    let dims = dimensions::parse_header_info(&mut std::io::Cursor::new(&bytes), &format);
    let (sha256, _) = hash::compute_hashes(&mut std::io::Cursor::new(&bytes)).ok()?;
    Some(ThumbnailInfo {
        size: bytes.len() as u64,
        sha256,
        format,
        width: dims.as_ref().map(|d| d.width),
        height: dims.as_ref().map(|d| d.height),
    })
}

fn signed_altitude(altitude: f64, below_sea_level: bool) -> f64 {
    if below_sea_level {
        -altitude.abs()
    } else {
        altitude
    }
}

/// Returns decimal degrees plus the denominator of the seconds component.
/// That denominator is the coordinate resolution: `1/denom` arcseconds.
fn rational_to_degrees(field: &exif::Field) -> Option<(f64, u32)> {
    if let Value::Rational(v) = &field.value {
        if v.len() >= 3 {
            let deg = v[0].to_f64();
            let min = v[1].to_f64();
            let sec = v[2].to_f64();
            return Some((deg + min / 60.0 + sec / 3600.0, v[2].denom));
        }
    }
    None
}

fn ascii_value(val: &Value) -> Option<String> {
    if let Value::Ascii(ref v) = val {
        v.first()
            .and_then(|b| std::str::from_utf8(b).ok())
            .map(|s| s.trim_end_matches('\0').to_string())
    } else {
        None
    }
}

fn decimal_to_dms(decimal: f64, is_lat: bool) -> String {
    let abs = decimal.abs();
    let deg = abs as u32;
    let min = ((abs - deg as f64) * 60.0) as u32;
    let sec = (abs - deg as f64 - min as f64 / 60.0) * 3600.0;
    let dir = if is_lat {
        if decimal >= 0.0 {
            "N"
        } else {
            "S"
        }
    } else {
        if decimal >= 0.0 {
            "E"
        } else {
            "W"
        }
    };
    format!("{}°{}'{:.2}\"{}", deg, min, sec, dir)
}

// ──────────────────────────────────────────────────────────────────────────────
// PNG text helpers
// ──────────────────────────────────────────────────────────────────────────────

const PNG_SIGNATURE: [u8; 8] = [0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a];
const MAX_TEXT_CHUNK: u32 = 1_000_000;

/// Extracts (keyword, text) from tEXt and uncompressed iTXt chunks.
/// Compressed iTXt/zTXt chunks are skipped (no decompression dependency);
/// CRCs are not verified — this is best-effort metadata scanning.
fn collect_png_text<R: Read + Seek>(reader: &mut R) -> Vec<(String, String)> {
    let mut found = Vec::new();
    let mut sig = [0u8; 8];
    if reader.read_exact(&mut sig).is_err() || sig != PNG_SIGNATURE {
        return found;
    }
    loop {
        let mut header = [0u8; 8];
        if reader.read_exact(&mut header).is_err() {
            break;
        }
        let len = u32::from_be_bytes(
            header[..4]
                .try_into()
                .expect("chunk length slice is exactly 4 bytes"),
        );
        let chunk_type = &header[4..8];
        if len > 64 * 1024 * 1024 {
            break; // implausible chunk size: stop scanning this file
        }
        match chunk_type {
            b"tEXt" if len <= MAX_TEXT_CHUNK => {
                let mut data = vec![0u8; len as usize];
                if reader.read_exact(&mut data).is_err() {
                    break;
                }
                if let Some((k, v)) = split_keyword(&data) {
                    found.push((k, v));
                }
                if reader.seek(SeekFrom::Current(4)).is_err() {
                    break;
                }
            }
            b"iTXt" if len <= MAX_TEXT_CHUNK => {
                let mut data = vec![0u8; len as usize];
                if reader.read_exact(&mut data).is_err() {
                    break;
                }
                if let Some((k, v)) = parse_itxt(&data) {
                    found.push((k, v));
                }
                if reader.seek(SeekFrom::Current(4)).is_err() {
                    break;
                }
            }
            b"IEND" => break,
            _ => {
                if reader.seek(SeekFrom::Current(len as i64 + 4)).is_err() {
                    break;
                }
            }
        }
    }
    found
}

fn latin1(bytes: &[u8]) -> String {
    bytes.iter().map(|&b| b as char).collect()
}

fn split_keyword(data: &[u8]) -> Option<(String, String)> {
    let pos = data.iter().position(|&b| b == 0)?;
    Some((
        latin1(&data[..pos]),
        latin1(&data[pos + 1..]).trim_end_matches('\0').to_string(),
    ))
}

fn parse_itxt(data: &[u8]) -> Option<(String, String)> {
    // keyword\0 compression_flag(1) compression_method(1) lang\0 translated\0 text
    let pos = data.iter().position(|&b| b == 0)?;
    let keyword = latin1(&data[..pos]);
    let rest = data.get(pos + 1..)?;
    if rest.len() < 2 || rest[0] != 0 {
        return None; // compressed iTXt is not supported
    }
    let rest = &rest[2..];
    let lang_end = rest.iter().position(|&b| b == 0)?;
    let rest = rest.get(lang_end + 1..)?;
    let translated_end = rest.iter().position(|&b| b == 0)?;
    let text = rest.get(translated_end + 1..)?;
    Some((
        keyword,
        String::from_utf8_lossy(text)
            .trim_end_matches('\0')
            .to_string(),
    ))
}

// ──────────────────────────────────────────────────────────────────────────────
// Misc helpers
// ──────────────────────────────────────────────────────────────────────────────

fn detect_format(bytes: &[u8]) -> String {
    if bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
        "JPEG".into()
    } else if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        "PNG".into()
    } else if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        "GIF".into()
    } else if bytes.starts_with(b"II\x2A\x00") || bytes.starts_with(b"MM\x00\x2A") {
        "TIFF".into()
    } else if bytes.starts_with(b"RIFF") && bytes.len() > 12 && &bytes[8..12] == b"WEBP" {
        "WEBP".into()
    } else if bytes.starts_with(b"BM") {
        "BMP".into()
    } else if bytes.len() >= 12
        && &bytes[4..8] == b"ftyp"
        && matches!(
            &bytes[8..12],
            b"heic" | b"heix" | b"hevc" | b"hevx" | b"heim" | b"heis" | b"heif" | b"mif1" | b"msf1"
        )
    {
        "HEIC".into()
    } else if bytes.starts_with(b"\x00\x00\x00\x0C\x6A\x50") {
        "JPEG2000".into()
    } else {
        "Unknown".into()
    }
}

fn format_to_mime(fmt: &str) -> String {
    match fmt {
        "JPEG" => "image/jpeg",
        "PNG" => "image/png",
        "GIF" => "image/gif",
        "TIFF" => "image/tiff",
        "WEBP" => "image/webp",
        "BMP" => "image/bmp",
        "JPEG2000" => "image/jp2",
        "HEIC" => "image/heic",
        _ => "application/octet-stream",
    }
    .to_string()
}

fn decode_orientation(val: &Value) -> String {
    if let Value::Short(ref v) = val {
        return match v.first() {
            Some(1) => "Normal (0°)".into(),
            Some(2) => "Flipped Horizontally".into(),
            Some(3) => "Rotated 180°".into(),
            Some(4) => "Flipped Vertically".into(),
            Some(5) => "Transposed".into(),
            Some(6) => "Rotated 90° CW".into(),
            Some(7) => "Transverse".into(),
            Some(8) => "Rotated 270° CW".into(),
            _ => "Unknown".into(),
        };
    }
    "Unknown".into()
}

fn clean_user_comment(val: &Value) -> String {
    if let Value::Undefined(ref bytes, _) = val {
        // First 8 bytes are charset identifier
        if bytes.len() > 8 {
            let payload = &bytes[8..];
            return String::from_utf8_lossy(payload)
                .trim_matches('\0')
                .to_string();
        }
    }
    String::new()
}

/// Decodes a Windows XP EXIF string (UTF-16LE, NUL-terminated BYTE data).
fn decode_utf16le_value(val: &Value) -> Option<String> {
    let bytes: Vec<u8> = match val {
        Value::Byte(b) => b.clone(),
        Value::Undefined(b, _) => b.clone(),
        Value::Ascii(v) => v.first().cloned().unwrap_or_default(),
        _ => return None,
    };
    let units: Vec<u16> = bytes
        .chunks(2)
        .filter_map(|pair| pair.try_into().ok().map(u16::from_le_bytes))
        .collect();
    let text = String::from_utf16_lossy(&units);
    let text = text.trim_start_matches('\u{feff}').trim_end_matches('\0');
    if text.is_empty() {
        None
    } else {
        Some(text.to_string())
    }
}

fn severity_label(score: u32) -> String {
    match score {
        0 => "CLEAN".into(),
        1..=5 => "LOW".into(),
        6..=15 => "MEDIUM".into(),
        16..=30 => "HIGH".into(),
        _ => "CRITICAL".into(),
    }
}

// ──────────────────────────────────────────────────────────────────────────────
// Tests (synthetic fixtures; no sample images committed)
// ──────────────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn write_temp(name: &str, bytes: &[u8]) -> std::path::PathBuf {
        let path = std::env::temp_dir().join(format!("ima_test_{}_{}", std::process::id(), name));
        std::fs::write(&path, bytes).unwrap();
        path
    }

    // Minimal little-endian TIFF/JPEG fixture builder. Types: 1=BYTE, 2=ASCII,
    // 4=LONG, 5=RATIONAL. Entries are (tag, type, count, raw data bytes).
    fn build_exif_jpeg() -> Vec<u8> {
        fn entry_bytes(value: &[u8], count: u32, typ: u16) -> Vec<u8> {
            let _ = (count, typ);
            value.to_vec()
        }
        let ascii = |s: &str| entry_bytes(s.as_bytes(), s.len() as u32, 2);
        let rational = |pairs: &[(u32, u32)]| -> Vec<u8> {
            pairs
                .iter()
                .flat_map(|(n, d)| n.to_le_bytes().into_iter().chain(d.to_le_bytes()))
                .collect()
        };
        let utf16le = |s: &str| -> Vec<u8> {
            let mut s = s.to_string();
            s.push('\0');
            s.encode_utf16().flat_map(|u| u.to_le_bytes()).collect()
        };

        // IFD0 entries (GPS/ExifIFD pointer values patched later).
        let ifd0: Vec<(u16, u16, u32, Vec<u8>)> = vec![
            (0x010f, 2, 8, ascii("TestCam\0")),
            (0x0110, 2, 5, ascii("TC-1\0")),
            (0x9c9e, 1, 18, utf16le("hello xp")),
            (0x8825, 4, 1, vec![0u8; 4]), // GPS IFD pointer, patched below
            (0x8769, 4, 1, vec![0u8; 4]), // Exif IFD pointer, patched below
        ];
        // BodySerialNumber belongs to the EXIF sub-IFD on real cameras.
        let exif_ifd: Vec<(u16, u16, u32, Vec<u8>)> = vec![(0xa431, 2, 8, ascii("BODY123\0"))];
        let gps_ifd: Vec<(u16, u16, u32, Vec<u8>)> = vec![
            (0x0001, 2, 2, ascii("N\0")),
            (0x0002, 5, 3, rational(&[(48, 1), (51, 1), (3100, 100)])),
            (0x0003, 2, 2, ascii("W\0")),
            (0x0004, 5, 3, rational(&[(2, 1), (17, 1), (3960, 100)])),
            (0x0005, 1, 1, vec![1]),
            (0x0006, 5, 1, rational(&[(50, 1)])),
        ];

        let header_len = 8usize;
        let ifd0_len = 2 + ifd0.len() * 12 + 4;
        let exif_offset = (header_len + ifd0_len) as u32;
        let exif_len = 2 + exif_ifd.len() * 12 + 4;
        let gps_offset = exif_offset + exif_len as u32;
        let gps_len = 2 + gps_ifd.len() * 12 + 4;
        let data_start = gps_offset as usize + gps_len;

        fn write_ifd(
            out: &mut Vec<u8>,
            entries: &[(u16, u16, u32, Vec<u8>)],
            ifd_offset: u32,
            data_offset: &mut u32,
            data_pool: &mut Vec<u8>,
            patch: Option<(usize, u32)>,
        ) {
            assert_eq!(out.len() as u32, ifd_offset);
            out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
            for (tag, typ, count, value) in entries {
                out.extend_from_slice(&tag.to_le_bytes());
                out.extend_from_slice(&typ.to_le_bytes());
                out.extend_from_slice(&count.to_le_bytes());
                if value.len() <= 4 {
                    let mut padded = value.clone();
                    padded.resize(4, 0);
                    out.extend_from_slice(&padded);
                } else {
                    out.extend_from_slice(&data_offset.to_le_bytes());
                    *data_offset += value.len() as u32;
                    data_pool.extend_from_slice(value);
                }
            }
            out.extend_from_slice(&0u32.to_le_bytes()); // next IFD
            let _ = patch;
        }

        let mut tiff: Vec<u8> = Vec::new();
        tiff.extend_from_slice(b"II");
        tiff.extend_from_slice(&42u16.to_le_bytes());
        tiff.extend_from_slice(&8u32.to_le_bytes());
        let mut data_offset = data_start as u32;
        let mut pool: Vec<u8> = Vec::new();
        write_ifd(&mut tiff, &ifd0, 8, &mut data_offset, &mut pool, None);
        // Patch GPS (entry idx 3) and Exif (idx 4) IFD pointers.
        for (idx, target) in [(3usize, gps_offset), (4usize, exif_offset)] {
            let pos = 8 + 2 + idx * 12 + 8;
            tiff[pos..pos + 4].copy_from_slice(&target.to_le_bytes());
        }
        write_ifd(
            &mut tiff,
            &exif_ifd,
            exif_offset,
            &mut data_offset,
            &mut pool,
            None,
        );
        write_ifd(
            &mut tiff,
            &gps_ifd,
            gps_offset,
            &mut data_offset,
            &mut pool,
            None,
        );
        tiff.extend_from_slice(&pool);

        // JPEG: SOI + APP1 Exif segment (no pixel data needed for EXIF tests).
        let mut jpeg: Vec<u8> = vec![0xff, 0xd8, 0xff, 0xe1];
        let app1_len = (tiff.len() + 2 + 6) as u16;
        jpeg.extend_from_slice(&app1_len.to_be_bytes());
        jpeg.extend_from_slice(b"Exif\0\0");
        jpeg.extend_from_slice(&tiff);
        jpeg.extend_from_slice(&[0xff, 0xd9]);
        jpeg
    }

    #[test]
    fn exif_fixture_maps_serial_xp_and_signed_altitude() {
        let path = write_temp("fixture_exif.jpg", &build_exif_jpeg());
        let report = analyze_image(&path, false, None, 0.5).unwrap();

        // kamadak-exif renders ASCII display values quoted; that historical
        // shape is preserved for JSON compatibility.
        assert_eq!(report.camera_info.make.as_deref(), Some("\"TestCam\""));
        assert_eq!(
            report.camera_info.body_serial.as_deref(),
            Some("\"BODY123\"")
        );
        assert_eq!(report.camera_info.serial_number, None);
        assert_eq!(report.software_info.xp_comment.as_deref(), Some("hello xp"));

        let gps = report.gps_info.expect("gps present");
        assert!(
            (gps.latitude - 48.858611).abs() < 1e-4,
            "lat {}",
            gps.latitude
        );
        assert!(gps.longitude < 0.0, "W longitude must be negative");
        assert_eq!(
            gps.altitude,
            Some(-50.0),
            "altitude ref 1 = below sea level"
        );

        // Body serial must surface as DEV-003 (was: wrong DEV-002/empty field).
        assert!(report.security_findings.iter().any(|f| f.id == "DEV-003"));
        // XP tag must surface as a personal-data finding.
        assert!(report.security_findings.iter().any(|f| f.id == "PII-006"));
    }

    #[test]
    fn signed_altitude_helper() {
        assert_eq!(signed_altitude(50.0, true), -50.0);
        assert_eq!(signed_altitude(50.0, false), 50.0);
        assert_eq!(signed_altitude(-30.0, true), -30.0);
    }

    #[test]
    fn utf16le_decode() {
        let mut bytes: Vec<u8> = "héllo"
            .encode_utf16()
            .flat_map(|u| u.to_le_bytes())
            .collect();
        bytes.extend_from_slice(&[0, 0]);
        assert_eq!(
            decode_utf16le_value(&Value::Byte(bytes)).as_deref(),
            Some("héllo")
        );
        assert_eq!(decode_utf16le_value(&Value::Byte(vec![0, 0])), None);
    }

    fn crc32_png(bytes: &[u8]) -> u32 {
        let mut crc: u32 = 0xffff_ffff;
        for &b in bytes {
            crc ^= b as u32;
            for _ in 0..8 {
                crc = if crc & 1 != 0 {
                    (crc >> 1) ^ 0xedb8_8320
                } else {
                    crc >> 1
                };
            }
        }
        crc ^ 0xffff_ffff
    }

    fn png_chunk(typ: &[u8; 4], data: &[u8]) -> Vec<u8> {
        let mut chunk = Vec::new();
        chunk.extend_from_slice(&(data.len() as u32).to_be_bytes());
        chunk.extend_from_slice(typ);
        chunk.extend_from_slice(data);
        let mut crc_data = typ.to_vec();
        crc_data.extend_from_slice(data);
        chunk.extend_from_slice(&crc32_png(&crc_data).to_be_bytes());
        chunk
    }

    #[test]
    fn sweep_surfaces_xmp_trailing_and_filesystem() {
        // EXIF fixture + an XMP APP1 (inserted after SOI) + appended bytes.
        let mut jpeg = build_exif_jpeg();
        let xmp_packet = b"<rdf:RDF><rdf:Description dc:description=\"Stable Diffusion, Steps: 20, Sampler: Euler\"/></rdf:RDF>";
        let mut app1_payload = b"http://ns.adobe.com/xap/1.0/\0".to_vec();
        app1_payload.extend_from_slice(xmp_packet);
        let mut app1 = vec![0xff, 0xe1];
        app1.extend_from_slice(&((app1_payload.len() + 2) as u16).to_be_bytes());
        app1.extend_from_slice(&app1_payload);
        jpeg.splice(2..2, app1);
        jpeg.extend_from_slice(b"hidden");

        let path = write_temp("fixture_sweep.jpg", &jpeg);
        let report = analyze_image(&path, false, None, 0.5).unwrap();

        let xmp = report.metadata_sweep.xmp.as_ref().expect("xmp surfaced");
        assert_eq!(
            xmp.fields.get("dc:description").map(String::as_str),
            Some("Stable Diffusion, Steps: 20, Sampler: Euler")
        );
        // Merged into the scannable raw map under the Xmp: prefix...
        assert!(report.raw_exif.contains_key("Xmp:dc:description"));
        // ...so the existing AI-metadata scanner fires on it.
        assert!(report.security_findings.iter().any(|f| f.id == "AI-001"));
        // Trailing bytes after EOI are inventoried, not scored.
        assert_eq!(
            report.metadata_sweep.trailing_data.as_ref().map(|t| t.size),
            Some(6)
        );
        // Filesystem times are always captured.
        let fs = report.metadata_sweep.filesystem.expect("fs times");
        assert!(fs.modified.is_some());
    }

    #[test]
    fn png_text_chunk_is_surfaced_and_scanned() {
        // Encode a real 3x2 PNG with the image crate, then splice a tEXt
        // chunk in before IEND (where generation tools put parameters).
        let img = image::DynamicImage::new_rgb8(3, 2);
        let mut png: Vec<u8> = Vec::new();
        img.write_to(&mut Cursor::new(&mut png), image::ImageFormat::Png)
            .unwrap();
        let iend_at = png.len() - 12; // length+type+CRC of the IEND chunk
        let mut text_data = b"parameters\0a castle, Steps: 20, Sampler: Euler".to_vec();
        text_data.push(0);
        let chunk = png_chunk(b"tEXt", &text_data);
        png.splice(iend_at..iend_at, chunk);

        let path = write_temp("fixture_text.png", &png);
        let report = analyze_image(&path, false, None, 0.5).unwrap();

        assert_eq!(report.image_info.width, 3);
        assert_eq!(report.image_info.height, 2);
        let params = report
            .raw_exif
            .get("PngText:parameters")
            .expect("png text surfaced");
        assert!(params.contains("Steps: 20"));
        assert!(report.security_findings.iter().any(|f| f.id == "AI-002"));
    }

    #[test]
    fn png_itxt_uncompressed_parsed_compressed_skipped() {
        let mut data = Vec::new();
        data.extend_from_slice(b"Comment\0");
        data.push(0); // compression flag: none
        data.push(0); // compression method
        data.extend_from_slice(b"\0"); // language
        data.extend_from_slice(b"\0"); // translated keyword
        data.extend_from_slice("héllo itxt".as_bytes());
        let mut png = PNG_SIGNATURE.to_vec();
        png.extend_from_slice(&png_chunk(b"iTXt", &data));
        png.extend_from_slice(&png_chunk(b"IEND", &[]));

        let mut reader = Cursor::new(png);
        let found = collect_png_text(&mut reader);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].0, "Comment");
        assert_eq!(found[0].1, "héllo itxt");

        let mut compressed = data.clone();
        compressed[9] = 1; // "Comment\0" is 8 bytes; flag at offset 8
        compressed[8] = 1;
        let mut png2 = PNG_SIGNATURE.to_vec();
        png2.extend_from_slice(&png_chunk(b"iTXt", &compressed));
        png2.extend_from_slice(&png_chunk(b"IEND", &[]));
        let mut reader = Cursor::new(png2);
        assert!(collect_png_text(&mut reader).is_empty());
    }

    #[test]
    fn format_detection_spot_checks() {
        assert_eq!(detect_format(b"\xff\xd8\xff\xe0"), "JPEG");
        assert_eq!(detect_format(&PNG_SIGNATURE), "PNG");
        let mut heic = vec![0u8; 4];
        heic.extend_from_slice(b"ftyp");
        heic.extend_from_slice(b"heic");
        assert_eq!(detect_format(&heic), "HEIC");
        assert_eq!(detect_format(b""), "Unknown");
    }
}
