#!/usr/bin/env bash
# Builds a .deb package for Image Metadata Security Analyzer (CLI) from a
# prebuilt binary. Used by the release workflow on Ubuntu runners.
#
# Usage: build-deb.sh <binary> <version-without-v> <deb-arch> <output.deb>
# Example: build-deb.sh target/release/image_meta_analyzer 1.0.0 amd64 dist/image-meta-analyzer_1.0.0_amd64.deb
set -euo pipefail

BINARY="${1:?usage: build-deb.sh <binary> <version> <deb-arch> <output.deb>}"
VERSION="${2:?missing version}"
DEB_ARCH="${3:?missing deb architecture (amd64|arm64)}"
OUTPUT="${4:?missing output .deb path}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

case "$DEB_ARCH" in
    amd64|arm64) ;;
    *) echo "Error: unsupported deb architecture: ${DEB_ARCH}" >&2; exit 1 ;;
esac
[ -f "$BINARY" ] || { echo "Error: binary not found: ${BINARY}" >&2; exit 1; }

STAGING="$(mktemp -d)"
trap 'rm -rf "$STAGING"' EXIT

mkdir -p "${STAGING}/DEBIAN" \
         "${STAGING}/usr/bin" \
         "${STAGING}/usr/share/doc/image-meta-analyzer"

cat > "${STAGING}/DEBIAN/control" <<EOF
Package: image-meta-analyzer
Version: ${VERSION}
Section: utils
Priority: optional
Architecture: ${DEB_ARCH}
Maintainer: image-meta-analyzer contributors
Description: Image Metadata Security Analyzer
 A security-focused CLI tool that extracts and audits EXIF/metadata
 from image files and flags potential privacy and security risks.
Installed-Size: 1024
Homepage: https://github.com/faridhafizh/image-meta-analyzer
EOF

install -m 0755 "$BINARY" "${STAGING}/usr/bin/image_meta_analyzer"
cp "${REPO_ROOT}/LICENSE" "${STAGING}/usr/share/doc/image-meta-analyzer/copyright" 2>/dev/null || true
cp "${REPO_ROOT}/README.md" "${STAGING}/usr/share/doc/image-meta-analyzer/README.md" 2>/dev/null || true
gzip -n -9 "${STAGING}/usr/share/doc/image-meta-analyzer/README.md" 2>/dev/null || true

mkdir -p "$(dirname "$OUTPUT")"
if command -v dpkg-deb >/dev/null 2>&1; then
    dpkg-deb --root-owner-group --build "$STAGING" "$OUTPUT"
else
    echo "Error: dpkg-deb not found (install dpkg-dev)." >&2
    exit 1
fi
echo "Built: ${OUTPUT}"
