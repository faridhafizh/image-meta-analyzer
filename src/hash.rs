use std::io::{self, Read};

use md5::{Digest as _, Md5};
use sha2::Sha256;

use crate::format::encode_hex_lower;

/// Streams `reader` once, updating SHA-256 and MD5 together, and returns
/// (sha256_hex, md5_hex). The caller owns positioning the reader.
pub fn compute_hashes<R: Read>(reader: &mut R) -> io::Result<(String, String)> {
    let mut sha = Sha256::new();
    let mut md5 = Md5::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        let chunk = &buf[..n];
        sha.update(chunk);
        md5.update(chunk);
    }
    Ok((
        encode_hex_lower(&sha.finalize()),
        encode_hex_lower(&md5.finalize()),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn known_vector_empty_and_abc() {
        let (sha, md5) = compute_hashes(&mut Cursor::new(&[][..])).unwrap();
        assert_eq!(
            sha,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(md5, "d41d8cd98f00b204e9800998ecf8427e");

        let (sha, md5) = compute_hashes(&mut Cursor::new(&b"abc"[..])).unwrap();
        assert_eq!(
            sha,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(md5, "900150983cd24fb0d6963f7d28e17f72");
    }
}
