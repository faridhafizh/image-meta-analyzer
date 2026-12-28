//! Header-only image dimension and color-type extraction.
//!
//! Replaces the `image` crate decoder pass previously used in the default
//! build. Each parser reads only the bytes needed from the header and
//! mirrors the `color_type` debug names the `image` crate produced
//! (for example `Rgb8`, `Rgba8`, `L8`) so reports stay unchanged.
//! Any parse failure returns `None`, matching the previous behavior of
//! leaving width/height at 0 for unsupported or truncated files.

use std::io::{self, Read, Seek, SeekFrom};

/// Parsed header properties: width, height, and color mode name.
pub struct HeaderInfo {
    pub width: u32,
    pub height: u32,
    pub color_mode: String,
}

const MAX_HEADER_BYTES: u64 = 64 * 1024 * 1024;

fn read_exact_at<R: Read + Seek>(reader: &mut R, offset: u64, buffer: &mut [u8]) -> io::Result<()> {
    reader.seek(SeekFrom::Start(offset))?;
    reader.read_exact(buffer)
}

/// Parses dimensions for the detected `format` (as returned by the
/// magic-byte sniffer in `analyzer.rs`).
pub fn parse_header_info<R: Read + Seek>(reader: &mut R, format: &str) -> Option<HeaderInfo> {
    match format {
        "PNG" => parse_png(reader),
        "JPEG" => parse_jpeg(reader),
        "GIF" => parse_gif(reader),
        "BMP" => parse_bmp(reader),
        "WEBP" => parse_webp(reader),
        "TIFF" => parse_tiff(reader),
        _ => None,
    }
}

fn parse_png<R: Read + Seek>(reader: &mut R) -> Option<HeaderInfo> {
    // Signature (8) + IHDR length/type (8) + width/height/bit depth/color type (10).
    let mut header = [0u8; 26];
    read_exact_at(reader, 0, &mut header).ok()?;
    if &header[12..16] != b"IHDR" {
        return None;
    }
    let width = u32::from_be_bytes(header[16..20].try_into().ok()?);
    let height = u32::from_be_bytes(header[20..24].try_into().ok()?);
    let bit_depth = header[24];
    let color_type = header[25];
    let color_mode = match (color_type, bit_depth) {
        (0, 16) => "L16",
        (0, _) => "L8",
        (2, 16) => "Rgb16",
        (2, _) => "Rgb8",
        (3, _) => "Rgb8",
        (4, 16) => "La16",
        (4, _) => "La8",
        (6, 16) => "Rgba16",
        (6, _) => "Rgba8",
        _ => "",
    };
    Some(HeaderInfo {
        width,
        height,
        color_mode: color_mode.to_string(),
    })
}

fn parse_jpeg<R: Read + Seek>(reader: &mut R) -> Option<HeaderInfo> {
    reader.seek(SeekFrom::Start(0)).ok()?;
    let mut marker = [0u8; 2];
    reader.read_exact(&mut marker).ok()?;
    if marker != [0xff, 0xd8] {
        return None;
    }
    let mut searched: u64 = 2;
    loop {
        // Find the next marker prefix, skipping padding 0xFF bytes.
        let mut byte = [0u8; 1];
        reader.read_exact(&mut byte).ok()?;
        searched += 1;
        if byte[0] != 0xff {
            continue;
        }
        let mut code = [0u8; 1];
        reader.read_exact(&mut code).ok()?;
        searched += 1;
        while code[0] == 0xff {
            reader.read_exact(&mut code).ok()?;
            searched += 1;
        }
        let code = code[0];
        // Standalone markers carry no length field.
        if code == 0xd8 || (0xd0..=0xd7).contains(&code) || code == 0x01 {
            continue;
        }
        if code == 0xd9 {
            return None; // EOI before any frame header
        }
        let mut length_bytes = [0u8; 2];
        reader.read_exact(&mut length_bytes).ok()?;
        searched += 2;
        let segment_length = usize::from(u16::from_be_bytes(length_bytes));
        if segment_length < 2 {
            return None;
        }
        // Start-of-frame markers: C0/C1/C2 (and the C3..CF family except
        // DHT C4, JPG C8, DAC CC which the image crate also rejects here).
        let is_start_of_frame =
            (0xc0..=0xcf).contains(&code) && !matches!(code, 0xc4 | 0xc8 | 0xcc);
        if is_start_of_frame {
            // precision (1) + height (2) + width (2) + components (1)
            let mut frame = [0u8; 6];
            reader.read_exact(&mut frame).ok()?;
            let height = u32::from(u16::from_be_bytes(frame[1..3].try_into().ok()?));
            let width = u32::from(u16::from_be_bytes(frame[3..5].try_into().ok()?));
            let color_mode = match frame[5] {
                1 => "L8",
                _ => "Rgb8",
            };
            return Some(HeaderInfo {
                width,
                height,
                color_mode: color_mode.to_string(),
            });
        }
        if searched > MAX_HEADER_BYTES {
            return None;
        }
        reader
            .seek(SeekFrom::Current(segment_length as i64 - 2))
            .ok()?;
    }
}

fn parse_gif<R: Read + Seek>(reader: &mut R) -> Option<HeaderInfo> {
    let mut header = [0u8; 10];
    read_exact_at(reader, 0, &mut header).ok()?;
    if &header[0..4] != b"GIF8" {
        return None;
    }
    let width = u32::from(u16::from_le_bytes(header[6..8].try_into().ok()?));
    let height = u32::from(u16::from_le_bytes(header[8..10].try_into().ok()?));
    Some(HeaderInfo {
        width,
        height,
        color_mode: "Rgba8".to_string(),
    })
}

fn parse_bmp<R: Read + Seek>(reader: &mut R) -> Option<HeaderInfo> {
    let mut header = [0u8; 30];
    read_exact_at(reader, 0, &mut header).ok()?;
    if &header[0..2] != b"BM" {
        return None;
    }
    let dib_size = u32::from_le_bytes(header[14..18].try_into().ok()?);
    let (width, height, bits_per_pixel) = if dib_size == 12 {
        // BITMAPCOREHEADER: u16 width/height, u16 bits per pixel.
        if header.len() < 26 {
            return None;
        }
        (
            u32::from(u16::from_le_bytes(header[18..20].try_into().ok()?)),
            u32::from(u16::from_le_bytes(header[20..22].try_into().ok()?)),
            u16::from_le_bytes(header[24..26].try_into().ok()?),
        )
    } else {
        (
            i32::from_le_bytes(header[18..22].try_into().ok()?).unsigned_abs(),
            i32::from_le_bytes(header[22..26].try_into().ok()?).unsigned_abs(),
            u16::from_le_bytes(header[28..30].try_into().ok()?),
        )
    };
    // Mirrors the `image` crate BMP decoder, which expands every BMP to
    // Rgb8 (palette and grayscale fall back to L8 only below 8 bpp cases
    // it treats as grayscale; 8bpp palette images decode as Rgb8 here
    // because the decoder applies the stored palette).
    let color_mode = match bits_per_pixel {
        1 | 4 => "L8",
        _ => "Rgb8",
    };
    Some(HeaderInfo {
        width,
        height,
        color_mode: color_mode.to_string(),
    })
}

fn parse_webp<R: Read + Seek>(reader: &mut R) -> Option<HeaderInfo> {
    let mut riff = [0u8; 12];
    read_exact_at(reader, 0, &mut riff).ok()?;
    if &riff[0..4] != b"RIFF" || &riff[8..12] != b"WEBP" {
        return None;
    }
    let mut chunk_header = [0u8; 8];
    read_exact_at(reader, 12, &mut chunk_header).ok()?;
    let chunk_type = &chunk_header[0..4];
    let chunk_size = u32::from_le_bytes(chunk_header[4..8].try_into().ok()?) as usize;
    match chunk_type {
        b"VP8 " => parse_webp_lossy(reader, chunk_size),
        b"VP8L" => parse_webp_lossless(reader),
        b"VP8X" => parse_webp_extended(reader),
        _ => None,
    }
}

fn parse_webp_lossy<R: Read + Seek>(reader: &mut R, _chunk_size: usize) -> Option<HeaderInfo> {
    // Frame tag (3) + magic (3) + scaling/dimension bits (4).
    let mut frame = [0u8; 10];
    read_exact_at(reader, 20, &mut frame).ok()?;
    if frame[3..6] != [0x9d, 0x01, 0x2a] {
        return None;
    }
    let width = u32::from(u16::from_le_bytes(frame[6..8].try_into().ok()?)) & 0x3fff;
    let height = u32::from(u16::from_le_bytes(frame[8..10].try_into().ok()?)) & 0x3fff;
    Some(HeaderInfo {
        width,
        height,
        color_mode: "Rgb8".to_string(),
    })
}

fn parse_webp_lossless<R: Read + Seek>(reader: &mut R) -> Option<HeaderInfo> {
    // Signature byte (1) + 14-bit width-1 and height-1 fields + flags.
    let mut frame = [0u8; 5];
    read_exact_at(reader, 20, &mut frame).ok()?;
    if frame[0] != 0x2f {
        return None;
    }
    let bits = u32::from_le_bytes(frame[1..5].try_into().ok()?);
    let width = (bits & 0x3fff) + 1;
    let height = ((bits >> 14) & 0x3fff) + 1;
    let has_alpha = (bits >> 28) & 1 == 1;
    Some(HeaderInfo {
        width,
        height,
        color_mode: if has_alpha { "Rgba8" } else { "Rgb8" }.to_string(),
    })
}

fn parse_webp_extended<R: Read + Seek>(reader: &mut R) -> Option<HeaderInfo> {
    // Flags (1) + reserved (3) + canvas width-1 (3) + height-1 (3).
    let mut frame = [0u8; 10];
    read_exact_at(reader, 20, &mut frame).ok()?;
    let flags = frame[0];
    let read_24 = |bytes: &[u8]| -> u32 {
        u32::from(bytes[0]) | (u32::from(bytes[1]) << 8) | (u32::from(bytes[2]) << 16)
    };
    let width = read_24(&frame[4..7]) + 1;
    let height = read_24(&frame[7..10]) + 1;
    let has_alpha = flags & 0x10 != 0;
    Some(HeaderInfo {
        width,
        height,
        color_mode: if has_alpha { "Rgba8" } else { "Rgb8" }.to_string(),
    })
}

fn parse_tiff<R: Read + Seek>(reader: &mut R) -> Option<HeaderInfo> {
    let mut header = [0u8; 8];
    read_exact_at(reader, 0, &mut header).ok()?;
    let little_endian = match &header[0..2] {
        b"II" => true,
        b"MM" => false,
        _ => return None,
    };
    let read_u16 = |bytes: &[u8]| -> Option<u16> {
        let raw: [u8; 2] = bytes.try_into().ok()?;
        Some(if little_endian {
            u16::from_le_bytes(raw)
        } else {
            u16::from_be_bytes(raw)
        })
    };
    let read_u32 = |bytes: &[u8]| -> Option<u32> {
        let raw: [u8; 4] = bytes.try_into().ok()?;
        Some(if little_endian {
            u32::from_le_bytes(raw)
        } else {
            u32::from_be_bytes(raw)
        })
    };
    if read_u16(&header[2..4])? != 42 {
        return None;
    }
    let ifd_offset = read_u32(&header[4..8])? as u64;
    let mut count_bytes = [0u8; 2];
    read_exact_at(reader, ifd_offset, &mut count_bytes).ok()?;
    let entry_count = read_u16(&count_bytes)? as u64;
    let mut width: Option<u32> = None;
    let mut height: Option<u32> = None;
    let mut bits_per_sample: Option<u32> = None;
    let mut samples_per_pixel: Option<u32> = None;
    for index in 0..entry_count {
        let entry_offset = ifd_offset + 2 + index * 12;
        let mut entry = [0u8; 12];
        read_exact_at(reader, entry_offset, &mut entry).ok()?;
        let tag = read_u16(&entry[0..2])?;
        let field_type = read_u16(&entry[2..4])?;
        // Inline SHORT (type 3) values sit in the first two value bytes;
        // LONG (type 4) values use all four. Offset arrays are not needed
        // for the scalar tags read here.
        let value = match field_type {
            3 => u32::from(read_u16(&entry[8..10])?),
            4 => read_u32(&entry[8..12])?,
            _ => continue,
        };
        match tag {
            256 => width = Some(value),
            257 => height = Some(value),
            258 => bits_per_sample = Some(value),
            277 => samples_per_pixel = Some(value),
            _ => {}
        }
        if width.is_some() && height.is_some() {
            break;
        }
    }
    let color_mode = match (samples_per_pixel, bits_per_sample) {
        (Some(1), Some(16)) => "L16",
        (Some(1), _) => "L8",
        (Some(3), Some(16)) => "Rgb16",
        (Some(3), _) => "Rgb8",
        (Some(4), Some(16)) => "Rgba16",
        (Some(4), _) => "Rgba8",
        _ => "Rgb8",
    };
    Some(HeaderInfo {
        width: width.unwrap_or(0),
        height: height.unwrap_or(0),
        color_mode: color_mode.to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn parse_png_header_from_ihdr() {
        // 3x2 RGB PNG produced by the image crate in tests is covered in
        // analyzer tests; here a minimal hand-built IHDR header suffices.
        let mut png = Vec::new();
        png.extend_from_slice(b"\x89PNG\r\n\x1a\n");
        png.extend_from_slice(&13u32.to_be_bytes());
        png.extend_from_slice(b"IHDR");
        png.extend_from_slice(&3u32.to_be_bytes());
        png.extend_from_slice(&2u32.to_be_bytes());
        png.push(8); // bit depth
        png.push(2); // color type RGB
        png.extend_from_slice(&[0, 0, 0]);
        let info = parse_header_info(&mut Cursor::new(png), "PNG").expect("png header parses");
        assert_eq!((info.width, info.height), (3, 2));
        assert_eq!(info.color_mode, "Rgb8");
    }

    #[test]
    fn parse_gif_header() {
        let mut gif = Vec::new();
        gif.extend_from_slice(b"GIF89a");
        gif.extend_from_slice(&33u16.to_le_bytes());
        gif.extend_from_slice(&17u16.to_le_bytes());
        gif.extend_from_slice(&[0xf0, 0, 0]);
        let info = parse_header_info(&mut Cursor::new(gif), "GIF").expect("gif header parses");
        assert_eq!((info.width, info.height), (33, 17));
        assert_eq!(info.color_mode, "Rgba8");
    }

    #[test]
    fn parse_jpeg_until_sof() {
        // SOI + APP0 segment + SOF0 segment (1 component).
        let mut jpeg = vec![0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10];
        jpeg.extend_from_slice(&[0u8; 14]);
        jpeg.extend_from_slice(&[0xff, 0xc0, 0x00, 0x0b, 8]);
        jpeg.extend_from_slice(&48u16.to_be_bytes());
        jpeg.extend_from_slice(&64u16.to_be_bytes());
        jpeg.push(1);
        let info = parse_header_info(&mut Cursor::new(jpeg), "JPEG").expect("jpeg header parses");
        assert_eq!((info.width, info.height), (64, 48));
        assert_eq!(info.color_mode, "L8");
    }

    #[test]
    fn unsupported_format_returns_none() {
        assert!(parse_header_info(&mut Cursor::new(b"heicdata"), "HEIC").is_none());
        assert!(parse_header_info(&mut Cursor::new(b""), "PNG").is_none());
    }
}
