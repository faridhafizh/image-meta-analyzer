//! Deep forensic metadata sweep beyond EXIF.
//!
//! Hand-rolled, header/segment-level parsers (no pixel decoding) for:
//! - JPEG: segment inventory, JFIF header, XMP packet, Photoshop IRB → IPTC,
//!   ICC profile reassembly (APP2 chunks), Adobe APP14, comments (COM),
//!   SOF/DQT/DHT details, and data trailing after the EOI marker.
//! - PNG: chunk inventory with CRC validation, tEXt/zTXt/iTXt (incl.
//!   zlib-compressed), iCCP, eXIf offset, tIME, trailing data after IEND.
//! - WebP: RIFF chunk inventory, VP8X feature flags/canvas, EXIF/XMP/ICCP
//!   payloads, trailing data beyond the RIFF size.
//! - GIF: logical screen descriptor, GCE/comment/application/plain-text
//!   extensions (incl. NETSCAPE loop count), image descriptors, trailer
//!   and trailing data.
//!
//! Everything found is *informational*: it is reported and fed to the
//! existing pattern scanners, but mere presence never raises the risk
//! score. Filesystem times are filled in by the analyzer (it owns the
//! metadata), as is the EXIF thumbnail summary.

use std::collections::BTreeMap;
use std::io::{Read, Seek, SeekFrom};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::format::encode_hex_lower;

// ──────────────────────────────────────────────────────────────────────────────
// Report structures (additive JSON section: `metadata_sweep`)
// ──────────────────────────────────────────────────────────────────────────────

#[derive(Debug, Serialize, Deserialize, Default)]
pub struct MetadataSweep {
    pub segments: Vec<SegmentInfo>,
    pub texts: Vec<TextEntry>,
    pub jfif: Option<JfifInfo>,
    pub xmp: Option<XmpInfo>,
    pub iptc: Vec<IptcField>,
    pub icc_profile: Option<IccInfo>,
    pub thumbnail: Option<ThumbnailInfo>,
    pub trailing_data: Option<TrailingData>,
    pub filesystem: Option<FilesystemTimes>,
    pub gif: Option<GifInfo>,
    pub webp: Option<WebpInfo>,
    pub png_time: Option<String>,
    pub detected_bit_depth: Option<u32>,
    /// Absolute file offset of the TIFF header inside the EXIF payload.
    /// Used by the analyzer to locate the embedded thumbnail; not part
    /// of the serialized report.
    #[serde(skip)]
    pub exif_tiff_offset: Option<u64>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct SegmentInfo {
    /// Marker/chunk/block name, e.g. "APP1", "tEXt", "VP8X", "CommentExt".
    pub kind: String,
    pub offset: u64,
    /// Total bytes occupied (marker+length+payload for JPEG, etc.).
    pub size: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    /// PNG CRC check result, when the chunk payload was read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crc_valid: Option<bool>,
}

impl SegmentInfo {
    fn new(kind: &str, offset: u64, size: u64) -> Self {
        Self {
            kind: kind.to_string(),
            offset,
            size,
            detail: None,
            crc_valid: None,
        }
    }
    fn with_detail(kind: &str, offset: u64, size: u64, detail: String) -> Self {
        Self {
            kind: kind.to_string(),
            offset,
            size,
            detail: Some(detail),
            crc_valid: None,
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct TextEntry {
    /// Scanner/report prefix, e.g. "PngText", "JpegComment", "GifComment".
    pub source: String,
    pub key: String,
    pub value: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct JfifInfo {
    pub version: String,
    pub density_unit: String,
    pub x_density: u32,
    pub y_density: u32,
    pub thumbnail_width: u32,
    pub thumbnail_height: u32,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct XmpInfo {
    /// Flattened `prefix:local` properties (attributes and element text).
    pub fields: BTreeMap<String, String>,
    /// Raw packet text, capped (see `raw_truncated`).
    pub raw: String,
    pub raw_truncated: bool,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct IptcField {
    pub name: String,
    pub value: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct IccInfo {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub size: u64,
    pub sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_class: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ThumbnailInfo {
    pub size: u64,
    pub sha256: String,
    pub format: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub width: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub height: Option<u32>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct TrailingData {
    pub size: u64,
    pub sha256: String,
    /// Hex of the first bytes after the logical end of image.
    pub preview_hex: String,
}

#[derive(Debug, Serialize, Deserialize, Default)]
pub struct FilesystemTimes {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub modified: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accessed: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct GifInfo {
    pub version: String,
    pub width: u32,
    pub height: u32,
    pub has_global_color_table: bool,
    pub global_color_table_entries: u32,
    pub background_color_index: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub loop_count: Option<u32>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct WebpInfo {
    pub canvas_width: u32,
    pub canvas_height: u32,
    pub has_icc_profile: bool,
    pub has_alpha: bool,
    pub has_exif: bool,
    pub has_xmp: bool,
    pub is_animated: bool,
}

// ──────────────────────────────────────────────────────────────────────────────
// Entry point
// ──────────────────────────────────────────────────────────────────────────────

const MAX_PAYLOAD: usize = 4 * 1024 * 1024;
const MAX_TEXT: usize = 1024 * 1024;
const MAX_XMP_RAW: usize = 256 * 1024;

/// Runs the sweep parser matching `format` ("JPEG"/"PNG"/"WEBP"/"GIF") and
/// returns whatever was found. Never fails: any parse problem yields the
/// partial result gathered so far.
pub fn sweep<R: Read + Seek>(reader: &mut R, format: &str, file_size: u64) -> MetadataSweep {
    let mut out = MetadataSweep::default();
    match format {
        "JPEG" => sweep_jpeg(reader, file_size, &mut out),
        "PNG" => sweep_png(reader, file_size, &mut out),
        "WEBP" => sweep_webp(reader, file_size, &mut out),
        "GIF" => sweep_gif(reader, file_size, &mut out),
        _ => {}
    }
    out
}

// ──────────────────────────────────────────────────────────────────────────────
// Shared helpers
// ──────────────────────────────────────────────────────────────────────────────

fn read_at<R: Read + Seek>(reader: &mut R, offset: u64, len: usize) -> Option<Vec<u8>> {
    if len > MAX_PAYLOAD {
        return None;
    }
    reader.seek(SeekFrom::Start(offset)).ok()?;
    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf).ok()?;
    Some(buf)
}

fn sha256_hex(bytes: &[u8]) -> String {
    encode_hex_lower(&Sha256::digest(bytes))
}

/// Streams bytes `[offset, offset+len)` through SHA-256 without loading
/// them whole (trailing payloads can be arbitrarily large).
fn stream_sha256<R: Read + Seek>(reader: &mut R, offset: u64, len: u64) -> Option<String> {
    reader.seek(SeekFrom::Start(offset)).ok()?;
    let mut hasher = Sha256::new();
    let mut remaining = len;
    let mut buf = [0u8; 64 * 1024];
    while remaining > 0 {
        let want = remaining.min(buf.len() as u64) as usize;
        let n = reader.read(&mut buf[..want]).ok()?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        remaining -= n as u64;
    }
    Some(encode_hex_lower(&hasher.finalize()))
}

fn note_trailing<R: Read + Seek>(
    reader: &mut R,
    out: &mut MetadataSweep,
    logical_end: u64,
    file_size: u64,
) {
    if logical_end >= file_size {
        return;
    }
    let size = file_size - logical_end;
    let preview_len = size.min(16) as usize;
    let preview = read_at(reader, logical_end, preview_len).unwrap_or_default();
    if let Some(digest) = stream_sha256(reader, logical_end, size) {
        out.trailing_data = Some(TrailingData {
            size,
            sha256: digest,
            preview_hex: encode_hex_lower(&preview),
        });
    }
}

fn latin1(bytes: &[u8]) -> String {
    bytes.iter().map(|&b| b as char).collect()
}

fn read_byte_at<R: Read + Seek>(reader: &mut R, offset: u64) -> Option<u8> {
    reader.seek(SeekFrom::Start(offset)).ok()?;
    let mut byte = [0u8; 1];
    reader.read_exact(&mut byte).ok()?;
    Some(byte[0])
}

fn lossy_text(bytes: &[u8]) -> String {
    match std::str::from_utf8(bytes) {
        Ok(s) => s.trim_end_matches('\0').to_string(),
        Err(_) => latin1(bytes).trim_end_matches('\0').to_string(),
    }
}

/// Decompresses zlib data (PNG zTXt/iTXt/iCCP), capped at `MAX_TEXT`.
fn zlib_decompress_capped(data: &[u8]) -> Option<Vec<u8>> {
    use std::io::Read as _;
    let decoder = flate2::read::ZlibDecoder::new(data);
    let mut out = Vec::new();
    let mut limited = decoder.take((MAX_TEXT + 1) as u64);
    limited.read_to_end(&mut out).ok()?;
    out.truncate(MAX_TEXT);
    Some(out)
}

/// PNG CRC-32 (same polynomial as zlib's crc32).
fn png_crc32(data: &[u8], crc: u32) -> u32 {
    let mut crc = !crc;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

fn icc_info_from_bytes(name: Option<String>, bytes: &[u8]) -> IccInfo {
    let mut info = IccInfo {
        name,
        size: bytes.len() as u64,
        sha256: sha256_hex(bytes),
        description: None,
        device_class: None,
    };
    if bytes.len() >= 40 {
        let class = lossy_text(&bytes[36..40]);
        let printable = !class.is_empty() && class.bytes().all(|b| (0x20..0x7f).contains(&b));
        if printable {
            info.device_class = Some(class.trim().to_string());
        }
    }
    // Tag table starts at byte 128: count (u32 BE), then 12-byte entries.
    if bytes.len() > 132 {
        let count = u32::from_be_bytes(bytes[128..132].try_into().unwrap_or_default()) as usize;
        for i in 0..count.min(512) {
            let entry = 132 + i * 12;
            if entry + 12 > bytes.len() {
                break;
            }
            if &bytes[entry..entry + 4] != b"desc" {
                continue;
            }
            let offset =
                u32::from_be_bytes(bytes[entry + 4..entry + 8].try_into().unwrap_or_default())
                    as usize;
            let size =
                u32::from_be_bytes(bytes[entry + 8..entry + 12].try_into().unwrap_or_default())
                    as usize;
            if offset + 8 <= bytes.len() && bytes[offset..].starts_with(b"mluc") {
                info.description = mluc_first_string(bytes, offset, size);
            } else if offset + 8 <= bytes.len() && bytes[offset..].starts_with(b"text") {
                let end = (offset + 8 + size.saturating_sub(8)).min(bytes.len());
                let text = lossy_text(&bytes[offset + 8..end]);
                if !text.is_empty() {
                    info.description = Some(text);
                }
            }
            break;
        }
    }
    info
}

/// Extracts the first string record from an `mluc` (multi-localized
/// unicode) ICC description tag. Best-effort; `None` on any surprise.
fn mluc_first_string(bytes: &[u8], offset: usize, _size: usize) -> Option<String> {
    // Header: sig(4) reserved(4) count(4) record-size(4), then records of
    // language(2) country(2) length(4) offset(4) — offset from tag start.
    if offset + 16 > bytes.len() {
        return None;
    }
    let count = u32::from_be_bytes(bytes[offset + 8..offset + 12].try_into().ok()?) as usize;
    let record_size = u32::from_be_bytes(bytes[offset + 12..offset + 16].try_into().ok()?) as usize;
    if count == 0 || record_size < 12 {
        return None;
    }
    let rec = offset + 16;
    if rec + 12 > bytes.len() {
        return None;
    }
    let len = u32::from_be_bytes(bytes[rec + 4..rec + 8].try_into().ok()?) as usize;
    let rel = u32::from_be_bytes(bytes[rec + 8..rec + 12].try_into().ok()?) as usize;
    let start = offset.checked_add(rel)?;
    let end = start.checked_add(len)?.min(bytes.len());
    if start >= end {
        return None;
    }
    // mluc strings are UTF-16BE.
    let units: Vec<u16> = bytes[start..end]
        .chunks(2)
        .filter_map(|p| p.try_into().ok().map(u16::from_be_bytes))
        .collect();
    let text = String::from_utf16_lossy(&units)
        .trim_matches('\0')
        .to_string();
    if text.is_empty() {
        None
    } else {
        Some(text)
    }
}

// ──────────────────────────────────────────────────────────────────────────────
// XMP parsing (generic RDF flattening, no XML crate)
// ──────────────────────────────────────────────────────────────────────────────

const RDF_STRUCTURAL: &[&str] = &[
    "rdf:RDF",
    "rdf:Alt",
    "rdf:Bag",
    "rdf:Seq",
    "rdf:li",
    "rdf:Description",
    "rdf:parseType",
];

pub fn parse_xmp(packet: &[u8]) -> XmpInfo {
    let text = String::from_utf8_lossy(packet).into_owned();
    let raw_truncated = text.len() > MAX_XMP_RAW;
    let raw: String = text.chars().take(MAX_XMP_RAW).collect();
    let mut fields: BTreeMap<String, String> = BTreeMap::new();

    // Token scan: tags on '<' boundaries, text accumulated per element.
    let bytes = text.as_bytes();
    let mut stack: Vec<String> = Vec::new();
    let mut pos = 0usize;
    while pos < bytes.len() {
        let Some(lt) = bytes[pos..].iter().position(|&b| b == b'<') else {
            break;
        };
        let lt = pos + lt;
        // Text between previous tag and this one belongs to the stack top.
        append_element_text(&text[pos..lt], &stack, &mut fields);
        let Some(gt_rel) = bytes[lt..].iter().position(|&b| b == b'>') else {
            break;
        };
        let gt = lt + gt_rel;
        let tag = &text[lt + 1..gt];
        pos = gt + 1;
        if let Some(name) = tag.strip_prefix('/') {
            let name = name.trim();
            if let Some(idx) = stack.iter().rposition(|n| n == name) {
                stack.truncate(idx);
            }
            continue;
        }
        if tag.starts_with('?') || tag.starts_with('!') {
            continue;
        }
        let self_closing = tag.trim_end().ends_with('/');
        let mut parts = tag.splitn(2, |c: char| c.is_whitespace());
        let name = parts.next().unwrap_or("").trim_end_matches('/');
        if name.is_empty() {
            continue;
        }
        // Attributes: namespace:name="value" pairs (excluding xmlns decls).
        let attrs = parts.next().unwrap_or("");
        for (attr_name, attr_value) in parse_xml_attrs(attrs) {
            if attr_name.contains(':') && !attr_name.starts_with("xmlns") {
                insert_field(&mut fields, &attr_name, &decode_entities(&attr_value));
            }
        }
        if !self_closing {
            stack.push(name.to_string());
        }
    }

    XmpInfo {
        fields,
        raw,
        raw_truncated,
    }
}

fn append_element_text(raw_text: &str, stack: &[String], fields: &mut BTreeMap<String, String>) {
    let value = decode_entities(raw_text).trim().to_string();
    if value.is_empty() || stack.is_empty() {
        return;
    }
    // Text inside rdf:li belongs to the nearest namespaced ancestor
    // property (dc:creator, dc:title, ...); same for any structural tag.
    let owner = stack
        .iter()
        .rev()
        .find(|n| n.contains(':') && !RDF_STRUCTURAL.contains(&n.as_str()));
    if let Some(owner) = owner {
        insert_field(fields, owner, &value);
    }
}

fn insert_field(fields: &mut BTreeMap<String, String>, key: &str, value: &str) {
    if fields.len() > 512 {
        return;
    }
    let value: String = value.chars().take(2000).collect();
    match fields.get_mut(key) {
        Some(existing) => {
            if !existing.contains(&value) && existing.len() < 8000 {
                existing.push_str(" | ");
                existing.push_str(&value);
            }
        }
        None => {
            fields.insert(key.to_string(), value);
        }
    }
}

/// Parses `name="value"` / `name='value'` pairs out of a tag's attr text.
fn parse_xml_attrs(text: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let bytes = text.as_bytes();
    let mut pos = 0usize;
    while pos < bytes.len() {
        // Find '=' then the quoted value; the name is the token before it.
        let Some(eq_rel) = bytes[pos..].iter().position(|&b| b == b'=') else {
            break;
        };
        let eq = pos + eq_rel;
        let name_start = text[..eq]
            .rfind(|c: char| c.is_whitespace())
            .map(|i| i + 1)
            .unwrap_or(0);
        let name = text[name_start..eq].trim().to_string();
        let mut cursor = eq + 1;
        while cursor < bytes.len() && bytes[cursor].is_ascii_whitespace() {
            cursor += 1;
        }
        if cursor >= bytes.len() || (bytes[cursor] != b'"' && bytes[cursor] != b'\'') {
            pos = eq + 1;
            continue;
        }
        let quote = bytes[cursor];
        let value_start = cursor + 1;
        let Some(end_rel) = bytes[value_start..].iter().position(|&b| b == quote) else {
            break;
        };
        let value_end = value_start + end_rel;
        if !name.is_empty() {
            out.push((name, text[value_start..value_end].to_string()));
        }
        pos = value_end + 1;
    }
    out
}

fn decode_entities(text: &str) -> String {
    if !text.contains('&') {
        return text.to_string();
    }
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let after = &rest[amp + 1..];
        let Some(semi) = after.find(';') else {
            out.push('&');
            break;
        };
        let entity = &after[..semi];
        match entity {
            "amp" => out.push('&'),
            "lt" => out.push('<'),
            "gt" => out.push('>'),
            "quot" => out.push('"'),
            "apos" => out.push('\''),
            _ => {
                let decoded = entity
                    .strip_prefix("#x")
                    .and_then(|h| u32::from_str_radix(h, 16).ok())
                    .or_else(|| entity.strip_prefix('#').and_then(|d| d.parse::<u32>().ok()))
                    .and_then(char::from_u32);
                match decoded {
                    Some(c) => out.push(c),
                    None => {
                        out.push('&');
                        out.push_str(entity);
                        out.push(';');
                    }
                }
            }
        }
        rest = &after[semi + 1..];
    }
    out.push_str(rest);
    out
}

// ──────────────────────────────────────────────────────────────────────────────
// Photoshop IRB → IPTC (JPEG APP13)
// ──────────────────────────────────────────────────────────────────────────────

fn parse_photoshop_iptc(payload: &[u8]) -> Vec<IptcField> {
    let mut fields = Vec::new();
    let mut pos = 14usize; // "Photoshop 3.0\0"
    while pos + 4 <= payload.len() {
        if &payload[pos..pos + 4] != b"8BIM" && &payload[pos..pos + 4] != b"PHUT" {
            break;
        }
        pos += 4;
        if pos + 3 > payload.len() {
            break;
        }
        let resource_id = u16::from_be_bytes(payload[pos..pos + 2].try_into().unwrap_or_default());
        pos += 2;
        // Pascal-string name, padded so name field (incl. size byte) is even.
        let name_len = payload[pos] as usize;
        pos += 1 + name_len;
        if (1 + name_len) % 2 == 1 {
            pos += 1;
        }
        if pos + 4 > payload.len() {
            break;
        }
        let data_len =
            u32::from_be_bytes(payload[pos..pos + 4].try_into().unwrap_or_default()) as usize;
        pos += 4;
        let data_end = (pos + data_len).min(payload.len());
        if resource_id == 0x0404 && data_len > 0 {
            parse_iptc_iim(&payload[pos..data_end], &mut fields);
        }
        pos = data_end + (data_len % 2);
    }
    fields
}

fn iptc_name(record: u8, dataset: u8) -> String {
    let name = match (record, dataset) {
        (2, 5) => "ObjectName",
        (2, 7) => "EditStatus",
        (2, 10) => "Urgency",
        (2, 12) => "SubjectReference",
        (2, 15) => "Category",
        (2, 20) => "ContentLocationCode",
        (2, 22) => "ContentLocationName",
        (2, 25) => "Keywords",
        (2, 26) => "ContentLocationCode2",
        (2, 37) => "DateCreated",
        (2, 38) => "TimeCreated",
        (2, 40) => "SpecialInstructions",
        (2, 55) => "DateCreated2",
        (2, 62) => "ProductId",
        (2, 65) => "ProductId2",
        (2, 70) => "ProgramVersion",
        (2, 75) => "ObjectCycle",
        (2, 80) => "ByLine",
        (2, 82) => "ByLineTitle",
        (2, 85) => "City",
        (2, 90) => "Sublocation",
        (2, 92) => "ProvinceState",
        (2, 95) => "CountryCode",
        (2, 100) => "CountryName",
        (2, 103) => "ReferenceService",
        (2, 105) => "ReferenceDate",
        (2, 110) => "ReferenceNumber",
        (2, 115) => "Credit",
        (2, 116) => "CopyrightNotice",
        (2, 118) => "Contact",
        (2, 120) => "CaptionAbstract",
        (2, 122) => "WriterEditor",
        (2, 125) => "RasterizedCaptionDesc",
        (2, 130) => "ImageType",
        (2, 131) => "ImageOrientation",
        (2, 135) => "LanguageId",
        (2, 150) => "ExifHeaderData",
        (2, 200) => "CustomField1",
        (1, 90) => "CityRecord1",
        (1, 100) => "CountryRecord1",
        _ => return format!("Iptc{record}:{dataset}"),
    };
    name.to_string()
}

fn parse_iptc_iim(data: &[u8], fields: &mut Vec<IptcField>) {
    let mut pos = 0usize;
    while pos + 5 <= data.len() {
        if data[pos] != 0x1c {
            break;
        }
        let record = data[pos + 1];
        let dataset = data[pos + 2];
        let len_word = u16::from_be_bytes(data[pos + 3..pos + 5].try_into().unwrap_or_default());
        pos += 5;
        let value_len = if len_word & 0x8000 != 0 {
            let len_bytes = (len_word & 0x7fff) as usize;
            if len_bytes == 0 || len_bytes > 4 || pos + len_bytes > data.len() {
                break;
            }
            let mut v = 0usize;
            for &b in &data[pos..pos + len_bytes] {
                v = (v << 8) | usize::from(b);
            }
            pos += len_bytes;
            v
        } else {
            usize::from(len_word)
        };
        let end = (pos + value_len).min(data.len());
        if value_len > 0 && end > pos {
            fields.push(IptcField {
                name: iptc_name(record, dataset),
                value: lossy_text(&data[pos..end]).trim().to_string(),
            });
        }
        pos = end;
    }
}

// ──────────────────────────────────────────────────────────────────────────────
// JPEG
// ──────────────────────────────────────────────────────────────────────────────

fn jpeg_segment_name(code: u8) -> &'static str {
    match code {
        0xd8 => "SOI",
        0xd9 => "EOI",
        0xda => "SOS",
        0xdb => "DQT",
        0xdc => "DNL",
        0xdd => "DRI",
        0xde => "DHP",
        0xdf => "EXP",
        0xc4 => "DHT",
        0xc8 => "JPG",
        0xcc => "DAC",
        0xfe => "COM",
        0xe0 => "APP0",
        0xe1 => "APP1",
        0xe2 => "APP2",
        0xe3 => "APP3",
        0xe4 => "APP4",
        0xe5 => "APP5",
        0xe6 => "APP6",
        0xe7 => "APP7",
        0xe8 => "APP8",
        0xe9 => "APP9",
        0xea => "APP10",
        0xeb => "APP11",
        0xec => "APP12",
        0xed => "APP13",
        0xee => "APP14",
        0xef => "APP15",
        0xc0 => "SOF0",
        0xc1 => "SOF1",
        0xc2 => "SOF2",
        0xc3 => "SOF3",
        0xc5 => "SOF5",
        0xc6 => "SOF6",
        0xc7 => "SOF7",
        0xc9 => "SOF9",
        0xca => "SOF10",
        0xcb => "SOF11",
        0xcd => "SOF13",
        0xce => "SOF14",
        0xcf => "SOF15",
        0xf0 => "JPGn0",
        0xfd => "JPGn13",
        0x01 => "TEM",
        _ => "MARKER",
    }
}

fn printable_prefix(payload: &[u8], max: usize) -> String {
    let slice = &payload[..payload.len().min(max)];
    let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    lossy_text(&slice[..end])
}

fn sweep_jpeg<R: Read + Seek>(reader: &mut R, file_size: u64, out: &mut MetadataSweep) {
    let _ = reader.seek(SeekFrom::Start(0));
    let mut soi = [0u8; 2];
    if reader.read_exact(&mut soi).is_err() || soi != [0xff, 0xd8] {
        return;
    }
    out.segments.push(SegmentInfo::new("SOI", 0, 2));

    let mut pos: u64 = 2;
    let mut icc_chunks: Vec<(u8, u8, Vec<u8>)> = Vec::new();
    let mut comment_index = 0u32;
    let mut eoi_end: Option<u64> = None;

    loop {
        if pos + 4 > file_size {
            break;
        }
        // Find the next marker prefix.
        let _ = reader.seek(SeekFrom::Start(pos));
        let mut byte = [0u8; 1];
        let mut found: Option<(u64, u8)> = None;
        let mut cursor = pos;
        while cursor + 2 <= file_size {
            if reader.read_exact(&mut byte).is_err() {
                break;
            }
            cursor += 1;
            if byte[0] != 0xff {
                continue;
            }
            if reader.read_exact(&mut byte).is_err() {
                break;
            }
            cursor += 1;
            if byte[0] == 0xff {
                continue; // fill byte
            }
            found = Some((cursor - 2, byte[0]));
            break;
        }
        let Some((marker_offset, code)) = found else {
            break;
        };
        let name = jpeg_segment_name(code);
        // Standalone markers: no length field.
        if code == 0x01 || (0xd0..=0xd8).contains(&code) {
            out.segments.push(SegmentInfo::new(name, marker_offset, 2));
            if code == 0xd8 {
                break;
            }
            pos = marker_offset + 2;
            continue;
        }
        if code == 0xd9 {
            out.segments.push(SegmentInfo::new(name, marker_offset, 2));
            eoi_end = Some(marker_offset + 2);
            break;
        }
        let mut len_bytes = [0u8; 2];
        if reader.read_exact(&mut len_bytes).is_err() {
            break;
        }
        let seg_len = usize::from(u16::from_be_bytes(len_bytes));
        if seg_len < 2 {
            break;
        }
        let payload_len = seg_len - 2;
        let payload_offset = marker_offset + 4;
        let total = 2 + seg_len as u64;
        let payload = read_at(reader, payload_offset, payload_len).unwrap_or_default();
        let mut segment = SegmentInfo::new(name, marker_offset, total);

        match code {
            0xe0 if payload.starts_with(b"JFIF\0") => {
                segment.detail = Some("JFIF".to_string());
                if payload.len() >= 14 {
                    // JFIF layout after "JFIF\0": version(2) units(1)
                    // x-density(2) y-density(2) thumb-w(1) thumb-h(1).
                    let units = match payload[7] {
                        1 => "pixels/inch",
                        2 => "pixels/cm",
                        _ => "aspect only",
                    };
                    out.jfif = Some(JfifInfo {
                        version: format!("{}.{}", payload[5], payload[6]),
                        density_unit: units.to_string(),
                        x_density: u16::from_be_bytes(
                            payload[8..10].try_into().unwrap_or_default(),
                        ) as u32,
                        y_density: u16::from_be_bytes(
                            payload[10..12].try_into().unwrap_or_default(),
                        ) as u32,
                        thumbnail_width: u32::from(payload.get(12).copied().unwrap_or(0)),
                        thumbnail_height: u32::from(payload.get(13).copied().unwrap_or(0)),
                    });
                }
            }
            0xe0 if payload.starts_with(b"JFXX\0") => {
                segment.detail = Some("JFXX thumbnail extension".to_string());
            }
            0xe1 if payload.starts_with(b"Exif\0\0") => {
                segment.detail = Some("EXIF".to_string());
                out.exif_tiff_offset = Some(payload_offset + 6);
            }
            0xe1 if payload.starts_with(b"http://ns.adobe.com/xap/1.0/\0") => {
                let packet = &payload[29..];
                segment.detail = Some(format!("XMP ({} bytes)", packet.len()));
                if out.xmp.is_none() {
                    out.xmp = Some(parse_xmp(packet));
                }
            }
            0xe1 if payload.starts_with(b"http://ns.adobe.com/xmp/extension/\0") => {
                segment.detail = Some("XMP extension".to_string());
            }
            0xe2 if payload.starts_with(b"ICC_PROFILE\0") && payload.len() >= 14 => {
                let seq = payload[12];
                let total_chunks = payload[13];
                segment.detail = Some(format!("ICC_PROFILE chunk {seq}/{total_chunks}"));
                icc_chunks.push((seq, total_chunks, payload[14..].to_vec()));
            }
            0xed if payload.starts_with(b"Photoshop 3.0\0") => {
                let iptc = parse_photoshop_iptc(&payload);
                segment.detail = Some(format!("Photoshop IRB ({} IPTC fields)", iptc.len()));
                out.iptc.extend(iptc);
            }
            0xee if payload.starts_with(b"Adobe") => {
                let transform = payload.get(11).copied().unwrap_or(0);
                segment.detail = Some(format!("Adobe transform={transform}"));
            }
            0xec => {
                let id = printable_prefix(&payload, 16);
                if !id.is_empty() {
                    segment.detail = Some(id);
                }
            }
            0xfe => {
                let text = lossy_text(&payload);
                segment.detail = Some(format!("{} bytes", payload.len()));
                if !text.trim().is_empty() {
                    out.texts.push(TextEntry {
                        source: "JpegComment".to_string(),
                        key: comment_index.to_string(),
                        value: text,
                    });
                    comment_index += 1;
                }
            }
            0xc0..=0xcf if !matches!(code, 0xc4 | 0xc8 | 0xcc) => {
                if payload.len() >= 6 {
                    let precision = payload[0];
                    let height = u16::from_be_bytes(payload[1..3].try_into().unwrap_or_default());
                    let width = u16::from_be_bytes(payload[3..5].try_into().unwrap_or_default());
                    let components = payload[5];
                    segment.detail = Some(format!(
                        "{precision}-bit {width}x{height} {components} component(s)"
                    ));
                    out.detected_bit_depth = Some(u32::from(precision));
                }
            }
            0xda => {
                segment.detail = Some("Start of scan".to_string());
            }
            0xe0..=0xef => {
                let id = printable_prefix(&payload, 24);
                if !id.is_empty() {
                    segment.detail = Some(id);
                }
            }
            _ => {}
        }
        out.segments.push(segment);
        pos = payload_offset + payload_len as u64;

        if code == 0xda {
            // Entropy-coded data follows: scan for EOI honoring byte
            // stuffing (FF00) and restart markers (FFD0..FFD7).
            eoi_end = scan_jpeg_entropy(reader, pos, file_size);
            break;
        }
    }

    if !icc_chunks.is_empty() {
        icc_chunks.sort_by_key(|(seq, _, _)| *seq);
        let mut bytes = Vec::new();
        for (_, _, chunk) in &icc_chunks {
            bytes.extend_from_slice(chunk);
        }
        out.icc_profile = Some(icc_info_from_bytes(None, &bytes));
    }

    if let Some(end) = eoi_end {
        note_trailing(reader, out, end, file_size);
    }
}

/// Scans entropy-coded JPEG data starting at `start` for the EOI marker,
/// skipping stuffed FF00 bytes, fill FFs, and restart markers.
fn scan_jpeg_entropy<R: Read + Seek>(reader: &mut R, start: u64, file_size: u64) -> Option<u64> {
    reader.seek(SeekFrom::Start(start)).ok()?;
    let mut offset = start;
    let mut buf = [0u8; 1];
    let mut prev_ff = false;
    while offset < file_size {
        if reader.read_exact(&mut buf).is_err() {
            return None;
        }
        offset += 1;
        if prev_ff {
            prev_ff = false;
            match buf[0] {
                0x00 | 0xd0..=0xd7 => continue,
                0xff => {
                    prev_ff = true;
                    continue;
                }
                0xd9 => return Some(offset),
                _ => return None, // unexpected marker mid-scan: give up
            }
        } else if buf[0] == 0xff {
            prev_ff = true;
        }
    }
    None
}

// ──────────────────────────────────────────────────────────────────────────────
// PNG
// ──────────────────────────────────────────────────────────────────────────────

fn sweep_png<R: Read + Seek>(reader: &mut R, file_size: u64, out: &mut MetadataSweep) {
    let mut pos: u64 = 8; // signature
    loop {
        if pos + 8 > file_size {
            break;
        }
        let Some(header) = read_at(reader, pos, 8) else {
            break;
        };
        let len = u32::from_be_bytes(header[0..4].try_into().unwrap_or_default());
        let chunk_type = String::from_utf8_lossy(&header[4..8]).into_owned();
        let data_offset = pos + 8;
        let total = 12 + u64::from(len);
        let mut segment = SegmentInfo::new(&chunk_type, pos, total);

        let data: Option<Vec<u8>> = if len <= MAX_PAYLOAD as u32 {
            read_at(reader, data_offset, len as usize)
        } else {
            None // e.g. huge IDAT: inventory only, no payload read
        };
        if let Some(ref bytes) = data {
            if let Some(crc_bytes) = read_at(reader, data_offset + u64::from(len), 4) {
                let stored = u32::from_be_bytes(crc_bytes.try_into().unwrap_or_default());
                let computed = png_crc32(&header[4..8], png_crc32(bytes, 0));
                segment.crc_valid = Some(computed == stored);
            }
        }

        match chunk_type.as_str() {
            "IHDR" => {
                if let Some(ref b) = data {
                    if b.len() >= 13 {
                        out.detected_bit_depth = Some(u32::from(b[8]));
                        segment.detail = Some(format!("{}-bit color type {}", b[8], b[9]));
                    }
                }
            }
            "tEXt" => {
                if let Some(ref b) = data {
                    if let Some((k, v)) = split_keyword(b) {
                        out.texts.push(TextEntry {
                            source: "PngText".to_string(),
                            key: k,
                            value: v,
                        });
                    }
                }
            }
            "zTXt" => {
                if let Some(ref b) = data {
                    // keyword\0 compression-method(1) zlib-stream. Work on
                    // raw bytes: a String round-trip would corrupt the
                    // compressed stream above 0x7f.
                    if let Some(nul) = b.iter().position(|&x| x == 0) {
                        if nul + 2 <= b.len() {
                            if let Some(raw) = zlib_decompress_capped(&b[nul + 2..]) {
                                out.texts.push(TextEntry {
                                    source: "PngText".to_string(),
                                    key: latin1(&b[..nul]),
                                    value: latin1(&raw),
                                });
                            }
                        }
                    }
                }
            }
            "iTXt" => {
                if let Some(ref b) = data {
                    if let Some((k, text_bytes)) = parse_itxt_text(b) {
                        out.texts.push(TextEntry {
                            source: "PngText".to_string(),
                            key: k,
                            value: text_bytes,
                        });
                    }
                }
            }
            "iCCP" => {
                if let Some(ref b) = data {
                    if let Some(nul) = b.iter().position(|&x| x == 0) {
                        let name = latin1(&b[..nul]);
                        if nul + 1 < b.len() {
                            if let Some(raw) = zlib_decompress_capped(&b[nul + 2..]) {
                                segment.detail = Some(format!("profile '{name}'"));
                                out.icc_profile = Some(icc_info_from_bytes(Some(name), &raw));
                            }
                        }
                    }
                }
            }
            "eXIf" => {
                out.exif_tiff_offset = Some(data_offset);
                segment.detail = Some("EXIF".to_string());
            }
            "tIME" => {
                if let Some(ref b) = data {
                    if b.len() >= 7 {
                        let year = u16::from_be_bytes(b[0..2].try_into().unwrap_or_default());
                        let stamp = format!(
                            "{year:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
                            b[2], b[3], b[4], b[5], b[6]
                        );
                        segment.detail = Some(stamp.clone());
                        out.png_time = Some(stamp);
                    }
                }
            }
            "IEND" => {
                out.segments.push(segment);
                note_trailing(reader, out, pos + total, file_size);
                return;
            }
            _ => {}
        }
        out.segments.push(segment);
        pos += total;
    }
}

fn split_keyword(data: &[u8]) -> Option<(String, String)> {
    let pos = data.iter().position(|&b| b == 0)?;
    Some((
        latin1(&data[..pos]),
        latin1(&data[pos + 1..]).trim_end_matches('\0').to_string(),
    ))
}

/// iTXt: keyword\0 comp-flag(1) comp-method(1) lang\0 translated\0 text.
/// Compressed text (flag=1) is zlib; returns decoded text for both.
fn parse_itxt_text(data: &[u8]) -> Option<(String, String)> {
    let pos = data.iter().position(|&b| b == 0)?;
    let keyword = latin1(&data[..pos]);
    let rest = data.get(pos + 1..)?;
    if rest.len() < 2 {
        return None;
    }
    let compressed = rest[0] != 0;
    let rest = &rest[2..];
    let lang_end = rest.iter().position(|&b| b == 0)?;
    let rest = rest.get(lang_end + 1..)?;
    let translated_end = rest.iter().position(|&b| b == 0)?;
    let text = rest.get(translated_end + 1..)?;
    if compressed {
        let raw = zlib_decompress_capped(text)?;
        Some((keyword, lossy_text(&raw)))
    } else {
        Some((keyword, lossy_text(text)))
    }
}

// ──────────────────────────────────────────────────────────────────────────────
// WebP
// ──────────────────────────────────────────────────────────────────────────────

fn sweep_webp<R: Read + Seek>(reader: &mut R, file_size: u64, out: &mut MetadataSweep) {
    let Some(header) = read_at(reader, 0, 12) else {
        return;
    };
    if &header[0..4] != b"RIFF" || &header[8..12] != b"WEBP" {
        return;
    }
    let riff_size = u32::from_le_bytes(header[4..8].try_into().unwrap_or_default()) as u64;
    let logical_end = 8 + riff_size;
    let mut pos: u64 = 12;
    while pos + 8 <= file_size && pos + 8 <= logical_end {
        let Some(chunk_header) = read_at(reader, pos, 8) else {
            break;
        };
        let fourcc = String::from_utf8_lossy(&chunk_header[0..4]).into_owned();
        let size = u32::from_le_bytes(chunk_header[4..8].try_into().unwrap_or_default()) as u64;
        let data_offset = pos + 8;
        let mut segment = SegmentInfo::new(&fourcc, pos, 8 + size);
        let interesting = matches!(fourcc.as_str(), "VP8X" | "EXIF" | "XMP " | "ICCP");
        let data: Option<Vec<u8>> = if interesting && size <= MAX_PAYLOAD as u64 {
            read_at(reader, data_offset, size as usize)
        } else {
            None
        };
        match fourcc.as_str() {
            "VP8X" => {
                if let Some(ref b) = data {
                    if b.len() >= 10 {
                        let flags = b[0];
                        let rd24 = |s: &[u8]| -> u32 {
                            u32::from(s[0]) | (u32::from(s[1]) << 8) | (u32::from(s[2]) << 16)
                        };
                        let info = WebpInfo {
                            canvas_width: rd24(&b[4..7]) + 1,
                            canvas_height: rd24(&b[7..10]) + 1,
                            has_icc_profile: flags & 0x20 != 0,
                            has_alpha: flags & 0x10 != 0,
                            has_exif: flags & 0x08 != 0,
                            has_xmp: flags & 0x04 != 0,
                            is_animated: flags & 0x02 != 0,
                        };
                        segment.detail = Some(format!(
                            "canvas {}x{} icc={} alpha={} exif={} xmp={} anim={}",
                            info.canvas_width,
                            info.canvas_height,
                            info.has_icc_profile as u8,
                            info.has_alpha as u8,
                            info.has_exif as u8,
                            info.has_xmp as u8,
                            info.is_animated as u8
                        ));
                        out.webp = Some(info);
                    }
                }
            }
            "EXIF" => {
                out.exif_tiff_offset = Some(data_offset);
                segment.detail = Some("EXIF".to_string());
            }
            "XMP " => {
                if let Some(ref b) = data {
                    segment.detail = Some(format!("XMP ({} bytes)", b.len()));
                    if out.xmp.is_none() {
                        out.xmp = Some(parse_xmp(b));
                    }
                }
            }
            "ICCP" => {
                if let Some(ref b) = data {
                    out.icc_profile = Some(icc_info_from_bytes(None, b));
                }
            }
            _ => {}
        }
        out.segments.push(segment);
        pos += 8 + size + (size % 2);
    }
    if logical_end <= file_size {
        note_trailing(reader, out, logical_end, file_size);
    }
}

// ──────────────────────────────────────────────────────────────────────────────
// GIF
// ──────────────────────────────────────────────────────────────────────────────

/// Reads one GIF sub-block chain. When `collect` is set, returns the
/// concatenated sub-block payloads (capped); always advances the reader
/// past the terminating zero byte. Returns (bytes, new_offset).
fn gif_sub_blocks<R: Read + Seek>(
    reader: &mut R,
    mut pos: u64,
    file_size: u64,
    collect: bool,
) -> (Vec<u8>, u64) {
    let mut data = Vec::new();
    loop {
        if pos >= file_size {
            break;
        }
        let Some(size) = read_byte_at(reader, pos) else {
            break;
        };
        pos += 1;
        if size == 0 {
            break;
        }
        let size = usize::from(size);
        if collect && data.len() + size <= 64 * 1024 {
            if let Some(chunk) = read_at(reader, pos, size) {
                data.extend_from_slice(&chunk);
            }
        }
        pos += size as u64;
    }
    (data, pos)
}

fn sweep_gif<R: Read + Seek>(reader: &mut R, file_size: u64, out: &mut MetadataSweep) {
    let Some(header) = read_at(reader, 0, 13) else {
        return;
    };
    if !header.starts_with(b"GIF8") {
        return;
    }
    let width = u16::from_le_bytes(header[6..8].try_into().unwrap_or_default()) as u32;
    let height = u16::from_le_bytes(header[8..10].try_into().unwrap_or_default()) as u32;
    let packed = header[10];
    let has_gct = packed & 0x80 != 0;
    let gct_entries = if has_gct {
        1u32 << ((packed & 0x07) + 1)
    } else {
        0
    };
    let version = lossy_text(&header[0..6]);
    out.gif = Some(GifInfo {
        version: version.clone(),
        width,
        height,
        has_global_color_table: has_gct,
        global_color_table_entries: gct_entries,
        background_color_index: u32::from(header[11]),
        loop_count: None,
    });
    out.segments.push(SegmentInfo::with_detail(
        "Header",
        0,
        13,
        format!("{version} {width}x{height}"),
    ));

    let mut pos: u64 = 13;
    if has_gct {
        pos += u64::from(gct_entries) * 3;
    }
    let mut comment_index = 0u32;
    loop {
        if pos >= file_size {
            break;
        }
        let Some(block) = read_byte_at(reader, pos) else {
            break;
        };
        let block_offset = pos;
        pos += 1;
        match block {
            0x3b => {
                out.segments
                    .push(SegmentInfo::new("Trailer", block_offset, 1));
                note_trailing(reader, out, pos, file_size);
                return;
            }
            0x21 => {
                let Some(label) = read_byte_at(reader, pos) else {
                    break;
                };
                pos += 1;
                let (kind, collect) = match label {
                    0xf9 => ("GraphicControlExt", false),
                    0xff => ("ApplicationExt", true),
                    0xfe => ("CommentExt", true),
                    0x01 => ("PlainTextExt", false),
                    _ => ("Extension", false),
                };
                let start = pos;
                let (data, next) = gif_sub_blocks(reader, pos, file_size, collect);
                pos = next;
                let mut segment = SegmentInfo::new(kind, block_offset, pos - block_offset);
                match label {
                    0xff if data.len() >= 11 => {
                        let ident = lossy_text(&data[..11]);
                        segment.detail = Some(ident.clone());
                        // NETSCAPE2.0 looping: subsequent sub-block is
                        // [1, lo, hi] — but gif_sub_blocks concatenated
                        // everything after the 11-byte identifier; the
                        // loop record follows as 01 <lo> <hi> triples in
                        // the concatenated stream's tail sub-block data.
                        // We stored only the first sub-block content here
                        // when collect merged blocks; parse conservatively:
                        if ident == "NETSCAPE2.0" {
                            if let Some(loop_count) = netscape_loop_count(reader, start, file_size)
                            {
                                segment.detail = Some(format!("NETSCAPE2.0 loop={loop_count}"));
                                if let Some(ref mut gif) = out.gif {
                                    gif.loop_count = Some(loop_count);
                                }
                            }
                        }
                        out.texts.push(TextEntry {
                            source: "GifApplication".to_string(),
                            key: ident,
                            value: lossy_text(&data),
                        });
                    }
                    0xfe => {
                        let text = lossy_text(&data);
                        segment.detail = Some(format!("{} bytes", data.len()));
                        if !text.trim().is_empty() {
                            out.texts.push(TextEntry {
                                source: "GifComment".to_string(),
                                key: comment_index.to_string(),
                                value: text,
                            });
                            comment_index += 1;
                        }
                    }
                    0xf9 if data.len() >= 4 => {
                        segment.detail = Some(format!(
                            "delay={}cs disposal={}",
                            u16::from_le_bytes(data[1..3].try_into().unwrap_or_default()),
                            (data[0] >> 2) & 0x07
                        ));
                    }
                    _ => {}
                }
                out.segments.push(segment);
            }
            0x2c => {
                let Some(desc) = read_at(reader, pos, 9) else {
                    break;
                };
                let fw = u16::from_le_bytes(desc[4..6].try_into().unwrap_or_default());
                let fh = u16::from_le_bytes(desc[6..8].try_into().unwrap_or_default());
                let ipacked = desc[8];
                let start = pos;
                pos += 9;
                if ipacked & 0x80 != 0 {
                    pos += 3 * (1u64 << ((ipacked & 0x07) + 1));
                }
                let _ = start;
                // LZW minimum code size byte, then sub-blocks.
                pos += 1;
                let (_, next) = gif_sub_blocks(reader, pos, file_size, false);
                pos = next;
                out.segments.push(SegmentInfo::with_detail(
                    "ImageDescriptor",
                    block_offset,
                    pos - block_offset,
                    format!("{fw}x{fh}"),
                ));
            }
            _ => break,
        }
    }
}

/// Re-reads the Application extension sub-blocks at `start` (just past the
/// 0xFF label) looking for a NETSCAPE2.0 loop record: a sub-block of
/// [0x01, lo, hi].
fn netscape_loop_count<R: Read + Seek>(reader: &mut R, start: u64, file_size: u64) -> Option<u32> {
    let mut pos = start;
    let mut first = true;
    loop {
        if pos >= file_size {
            return None;
        }
        let size_byte = read_at(reader, pos, 1)?.first().copied()?;
        pos += 1;
        if size_byte == 0 {
            return None;
        }
        let data = read_at(reader, pos, usize::from(size_byte))?;
        if !first && data.len() == 3 && data[0] == 0x01 {
            return Some(u32::from(u16::from_le_bytes(
                data[1..3].try_into().unwrap_or_default(),
            )));
        }
        first = false;
        pos += u64::from(size_byte);
    }
}

// ──────────────────────────────────────────────────────────────────────────────
// Tests
// ──────────────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn crc_chunk(typ: &[u8; 4], data: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&(data.len() as u32).to_be_bytes());
        out.extend_from_slice(typ);
        out.extend_from_slice(data);
        let crc = png_crc32(typ, png_crc32(data, 0));
        out.extend_from_slice(&crc.to_be_bytes());
        out
    }

    #[test]
    fn xmp_flattens_attributes_and_elements() {
        let packet = b"<x:xmpmeta xmlns:x=\"adobe:ns:meta/\"><rdf:RDF><rdf:Description rdf:about=\"\" xmp:Rating=\"5\" photoshop:CaptionWriter=\"Jane &amp; Co\"><dc:title><rdf:Alt><rdf:li xml:lang=\"x-default\">Sunset</rdf:li></rdf:Alt></dc:title><dc:creator><rdf:Seq><rdf:li>Jane</rdf:li><rdf:li>John</rdf:li></rdf:Seq></dc:creator></rdf:Description></rdf:RDF></x:xmpmeta>";
        let info = parse_xmp(packet);
        assert_eq!(info.fields.get("xmp:Rating").map(String::as_str), Some("5"));
        assert_eq!(
            info.fields
                .get("photoshop:CaptionWriter")
                .map(String::as_str),
            Some("Jane & Co")
        );
        assert_eq!(
            info.fields.get("dc:title").map(String::as_str),
            Some("Sunset")
        );
        assert_eq!(
            info.fields.get("dc:creator").map(String::as_str),
            Some("Jane | John")
        );
    }

    #[test]
    fn iptc_irb_is_extracted_from_app13() {
        // Build a minimal Photoshop IRB with a 0x0404 IPTC resource:
        // Caption (2:120) + Keywords (2:25) + ByLine (2:80).
        fn iptc_record(record: u8, dataset: u8, value: &str) -> Vec<u8> {
            let mut v = vec![0x1c, record, dataset];
            v.extend_from_slice(&(value.len() as u16).to_be_bytes());
            v.extend_from_slice(value.as_bytes());
            v
        }
        let mut iptc = Vec::new();
        iptc.extend(iptc_record(2, 120, "A sunset"));
        iptc.extend(iptc_record(2, 25, "nature"));
        iptc.extend(iptc_record(2, 25, "water"));
        iptc.extend(iptc_record(2, 80, "Jane Doe"));

        let mut payload = b"Photoshop 3.0\0".to_vec();
        payload.extend_from_slice(b"8BIM");
        payload.extend_from_slice(&0x0404u16.to_be_bytes());
        payload.push(0); // empty Pascal name (then 1 pad byte to even)
        payload.push(0);
        payload.extend_from_slice(&(iptc.len() as u32).to_be_bytes());
        payload.extend_from_slice(&iptc);
        if iptc.len() % 2 == 1 {
            payload.push(0);
        }

        let fields = parse_photoshop_iptc(&payload);
        assert_eq!(fields.len(), 4);
        assert_eq!(fields[0].name, "CaptionAbstract");
        assert_eq!(fields[0].value, "A sunset");
        assert_eq!(fields[3].name, "ByLine");
        let keywords: Vec<&str> = fields
            .iter()
            .filter(|f| f.name == "Keywords")
            .map(|f| f.value.as_str())
            .collect();
        assert_eq!(keywords, vec!["nature", "water"]);
    }

    #[test]
    fn jpeg_sweep_finds_jfif_xmp_comment_and_trailing() {
        fn segment(marker: u8, payload: &[u8]) -> Vec<u8> {
            let mut v = vec![0xff, marker];
            v.extend_from_slice(&((payload.len() + 2) as u16).to_be_bytes());
            v.extend_from_slice(payload);
            v
        }
        let mut jpeg = vec![0xff, 0xd8];
        // APP0 JFIF, version 1.1, inch density 72x72, no thumbnail.
        let mut jfif = b"JFIF\0".to_vec();
        jfif.extend_from_slice(&[1, 1, 1]);
        jfif.extend_from_slice(&72u16.to_be_bytes());
        jfif.extend_from_slice(&72u16.to_be_bytes());
        jfif.extend_from_slice(&[0, 0]);
        jpeg.extend(segment(0xe0, &jfif));
        // APP1 XMP.
        let mut xmp = b"http://ns.adobe.com/xap/1.0/\0".to_vec();
        xmp.extend_from_slice(b"<rdf:RDF><rdf:Description xmp:Label=\"beach\"/></rdf:RDF>");
        jpeg.extend(segment(0xe1, &xmp));
        // COM.
        jpeg.extend(segment(0xfe, b"my secret comment"));
        // SOF0 8-bit 64x48 3 components, then EOI, then trailing payload.
        let mut sof = vec![8u8];
        sof.extend_from_slice(&48u16.to_be_bytes());
        sof.extend_from_slice(&64u16.to_be_bytes());
        sof.push(3);
        sof.extend_from_slice(&[1, 0x22, 0, 2, 0x11, 1, 3, 0x11, 1]);
        jpeg.extend(segment(0xc0, &sof));
        jpeg.extend_from_slice(&[0xff, 0xd9]);
        jpeg.extend_from_slice(b"APPENDED-PAYLOAD");

        let size = jpeg.len() as u64;
        let mut cursor = Cursor::new(jpeg);
        let sweep = sweep(&mut cursor, "JPEG", size);
        let jfif = sweep.jfif.expect("jfif");
        assert_eq!(jfif.version, "1.1");
        assert_eq!(jfif.x_density, 72);
        assert_eq!(jfif.y_density, 72);
        assert_eq!(jfif.density_unit, "pixels/inch");
        assert_eq!(sweep.detected_bit_depth, Some(8));
        let xmp = sweep.xmp.expect("xmp");
        assert_eq!(
            xmp.fields.get("xmp:Label").map(String::as_str),
            Some("beach")
        );
        assert_eq!(sweep.texts.len(), 1);
        assert_eq!(sweep.texts[0].source, "JpegComment");
        assert_eq!(sweep.texts[0].value, "my secret comment");
        let trailing = sweep.trailing_data.expect("trailing");
        assert_eq!(trailing.size, b"APPENDED-PAYLOAD".len() as u64);
        // APP0/APP1/COM/SOF0 segments are inventoried (SOI excluded).
        assert!(sweep.segments.iter().any(|s| s.kind == "APP1"));
        assert!(sweep.segments.iter().any(|s| s.kind == "COM"));
    }

    #[test]
    fn png_sweep_inventories_chunks_and_crc() {
        let mut png = b"\x89PNG\r\n\x1a\n".to_vec();
        // IHDR (13 bytes).
        let mut ihdr = Vec::new();
        ihdr.extend_from_slice(&1u32.to_be_bytes());
        ihdr.extend_from_slice(&1u32.to_be_bytes());
        ihdr.extend_from_slice(&[8, 2, 0, 0, 0]);
        png.extend(crc_chunk(b"IHDR", &ihdr));
        // tEXt comment.
        png.extend(crc_chunk(b"tEXt", b"Comment\0hello png"));
        // A chunk with a deliberately wrong CRC: inventory must flag it.
        let mut bad = Vec::new();
        bad.extend_from_slice(&3u32.to_be_bytes());
        bad.extend_from_slice(b"gAMA");
        bad.extend_from_slice(&[0, 1, 0]);
        bad.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
        png.extend(bad);
        png.extend(crc_chunk(b"IEND", &[]));
        png.extend_from_slice(b"tail!");

        let size = png.len() as u64;
        let mut cursor = Cursor::new(png);
        let sweep = sweep(&mut cursor, "PNG", size);
        assert_eq!(sweep.detected_bit_depth, Some(8));
        assert_eq!(sweep.texts.len(), 1);
        assert_eq!(sweep.texts[0].key, "Comment");
        let gama = sweep
            .segments
            .iter()
            .find(|s| s.kind == "gAMA")
            .expect("gAMA");
        assert_eq!(gama.crc_valid, Some(false));
        let text = sweep
            .segments
            .iter()
            .find(|s| s.kind == "tEXt")
            .expect("tEXt");
        assert_eq!(text.crc_valid, Some(true));
        assert_eq!(sweep.trailing_data.expect("trailing").size, 5);
    }

    #[test]
    fn webp_and_gif_sweeps_run() {
        // Minimal WebP: RIFF + VP8X(10) + XMP chunk.
        let xmp_packet = b"<rdf:RDF><rdf:Description dc:format=\"image/webp\"/></rdf:RDF>";
        let mut chunks = Vec::new();
        let chunk = |fourcc: &[u8; 4], data: &[u8], chunks: &mut Vec<u8>| {
            chunks.extend_from_slice(fourcc);
            chunks.extend_from_slice(&(data.len() as u32).to_le_bytes());
            chunks.extend_from_slice(data);
            if data.len() % 2 == 1 {
                chunks.push(0);
            }
        };
        // VP8X: flags exif+xmp (0x0c), canvas 32x16 (stored minus one).
        let mut vp8x = vec![0x0cu8, 0, 0, 0];
        vp8x.extend_from_slice(&31u32.to_le_bytes()[..3]);
        vp8x.extend_from_slice(&15u32.to_le_bytes()[..3]);
        chunk(b"VP8X", &vp8x, &mut chunks);
        chunk(b"XMP ", xmp_packet, &mut chunks);
        let mut webp = b"RIFF".to_vec();
        webp.extend_from_slice(&((4 + chunks.len()) as u32).to_le_bytes());
        webp.extend_from_slice(b"WEBP");
        webp.extend_from_slice(&chunks);
        let size = webp.len() as u64;
        let webp_sweep = sweep(&mut Cursor::new(webp), "WEBP", size);
        let info = webp_sweep.webp.expect("webp info");
        assert_eq!((info.canvas_width, info.canvas_height), (32, 16));
        assert!(info.has_xmp && info.has_exif);
        assert_eq!(
            webp_sweep
                .xmp
                .expect("xmp")
                .fields
                .get("dc:format")
                .map(String::as_str),
            Some("image/webp")
        );

        // Minimal GIF89a with a comment extension and NETSCAPE loop.
        let mut gif = b"GIF89a".to_vec();
        gif.extend_from_slice(&10u16.to_le_bytes());
        gif.extend_from_slice(&10u16.to_le_bytes());
        gif.extend_from_slice(&[0x70, 0, 0]); // no GCT, 8-bit color res
                                              // NETSCAPE2.0 app ext: 21 FF 0B "NETSCAPE2.0" 03 01 lo hi 00
        gif.extend_from_slice(&[0x21, 0xff, 0x0b]);
        gif.extend_from_slice(b"NETSCAPE2.0");
        gif.extend_from_slice(&[0x03, 0x01, 3, 0, 0x00]);
        // Comment ext: 21 FE len "hi there" 00
        gif.extend_from_slice(&[0x21, 0xfe, 0x08]);
        gif.extend_from_slice(b"hi there");
        gif.push(0);
        gif.push(0x3b);
        let size = gif.len() as u64;
        let gif_sweep = sweep(&mut Cursor::new(gif), "GIF", size);
        let gifinfo = gif_sweep.gif.expect("gif info");
        assert_eq!(gifinfo.loop_count, Some(3));
        assert_eq!(gif_sweep.texts.len(), 2);
        assert!(gif_sweep
            .texts
            .iter()
            .any(|t| t.source == "GifComment" && t.value == "hi there"));
    }
}
