#!/usr/bin/env bash
# Wizard installer for Madany — Image Metadata Security Analyzer (Linux/macOS, CLI).
#
# Downloads the official prebuilt release asset for this OS/architecture
# from GitHub Releases, verifies its SHA-256 checksum against SHA256SUMS,
# installs madany into ~/.local/bin (no sudo required),
# removes the macOS quarantine flag when present, and verifies the
# installation by running --help.
#
# Environment overrides:
#   MADANY_VERSION            release tag, e.g. v1.0.0 (default: latest)
#   MADANY_RELEASE_BASE_URL   release base URL (forks/mirrors/tests)
#   MADANY_LOCAL_ASSET        local .tar.gz asset (offline/test mode)
#   MADANY_LOCAL_SHA256SUMS   checksum file for local mode
#   MADANY_INSTALL_DIR        install dir (default: ~/.local/bin)
set -euo pipefail

REPO="faridhafizh/madany"
RELEASE_BASE_URL="${MADANY_RELEASE_BASE_URL:-https://github.com/${REPO}/releases}"
INSTALL_DIR="${MADANY_INSTALL_DIR:-${HOME}/.local/bin}"

fail() {
    echo "Error: $*" >&2
    exit 1
}

detect_os() {
    case "$(uname -s)" in
        Linux) echo "linux" ;;
        Darwin) echo "macos" ;;
        *) fail "Unsupported operating system: $(uname -s). Use install.ps1 on Windows." ;;
    esac
}

detect_arch() {
    case "$(uname -m)" in
        x86_64|amd64) echo "x86_64" ;;
        aarch64|arm64) echo "aarch64" ;;
        *) fail "Unsupported CPU architecture: $(uname -m)" ;;
    esac
}

verify_checksum() {
    local asset_path="$1" checksum_file="$2" asset_name="$3"
    local expected actual
    expected="$(awk -v name="$asset_name" '$2 == name {print tolower($1)}' "$checksum_file" | head -n 1)"
    [ -n "$expected" ] || fail "No SHA-256 entry for ${asset_name} in checksum file."
    if command -v sha256sum >/dev/null 2>&1; then
        actual="$(sha256sum "$asset_path" | awk '{print tolower($1)}')"
    elif command -v shasum >/dev/null 2>&1; then
        actual="$(shasum -a 256 "$asset_path" | awk '{print tolower($1)}')"
    else
        fail "Neither sha256sum nor shasum found; cannot verify the download."
    fi
    [ "$actual" = "$expected" ] || fail "SHA-256 mismatch for ${asset_name}. Installation aborted."
    echo "Checksum verified: ${asset_name}"
}

download() {
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL --retry 3 -o "$2" "$1"
    elif command -v wget >/dev/null 2>&1; then
        wget -q -O "$2" "$1"
    else
        fail "Neither curl nor wget found; cannot download the release asset."
    fi
}

# Global so the EXIT trap can clean up after main() returns
# (function-local variables are out of scope by then, and `set -u`
# would abort the trap).
WORK_DIR=""

cleanup() {
    if [ -n "${WORK_DIR:-}" ] && [ -d "$WORK_DIR" ]; then
        rm -rf "$WORK_DIR"
    fi
}
trap cleanup EXIT

main() {
    local os arch version asset_name asset_path checksum_path
    os="$(detect_os)"
    arch="$(detect_arch)"

    WORK_DIR="$(mktemp -d)"
    work_dir="$WORK_DIR"

    if [ -n "${MADANY_LOCAL_ASSET:-}" ]; then
        asset_path="${MADANY_LOCAL_ASSET}"
        asset_name="$(basename "$asset_path")"
        [ -f "$asset_path" ] || fail "Local asset not found: ${asset_path}"
        if [ -n "${MADANY_LOCAL_SHA256SUMS:-}" ]; then
            verify_checksum "$asset_path" "$MADANY_LOCAL_SHA256SUMS" "$asset_name"
        else
            echo "Warning: no checksum file supplied; skipping SHA-256 verification." >&2
        fi
    else
        version="${MADANY_VERSION:-}"
        if [ -z "$version" ]; then
            echo "Looking up the latest release..."
            local api_url="https://api.github.com/repos/${REPO}/releases/latest"
            local release_json=""
            if ! release_json="$(download_to_stdout "$api_url")"; then
                fail "Could not fetch the latest release from ${api_url}. No published GitHub release may exist yet — check ${RELEASE_BASE_URL} or build from source with: cargo install --git https://github.com/${REPO}.git"
            fi
            version="$(printf '%s\n' "$release_json" | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1)"
            [ -n "$version" ] || fail "Could not determine the latest release tag."
        fi
        asset_name="madany-${version}-${os}-${arch}.tar.gz"
        asset_path="${work_dir}/${asset_name}"
        checksum_path="${work_dir}/SHA256SUMS"
        echo "Installing Madany ${version} (${os}-${arch})..."
        download "${RELEASE_BASE_URL}/download/${version}/${asset_name}" "$asset_path"
        download "${RELEASE_BASE_URL}/download/${version}/SHA256SUMS" "$checksum_path"
        verify_checksum "$asset_path" "$checksum_path" "$asset_name"
    fi

    mkdir -p "$work_dir/extract"
    tar -xzf "$asset_path" -C "$work_dir/extract"
    local binary
    binary="$(find "$work_dir/extract" -name 'madany' -type f | head -n 1)"
    [ -n "$binary" ] || fail "madany not found inside the downloaded archive."

    mkdir -p "$INSTALL_DIR"
    install -m 0755 "$binary" "${INSTALL_DIR}/madany"
    if [ "$os" = "macos" ] && command -v xattr >/dev/null 2>&1; then
        xattr -dr com.apple.quarantine "${INSTALL_DIR}/madany" 2>/dev/null || true
    fi
    echo "Installed: ${INSTALL_DIR}/madany"

    "${INSTALL_DIR}/madany" --help >/dev/null \
        || fail "Installed binary failed its --help smoke test."

    # The binary reports the version baked in from Cargo.toml
    # (CARGO_PKG_VERSION), while $version is the release tag. Warn on mismatch
    # so a release built from the wrong source is immediately visible.
    local version_line reported expected
    version_line="$("${INSTALL_DIR}/madany" --version 2>/dev/null | head -n 1 || true)"
    if [[ "$version_line" =~ ([0-9]+\.[0-9]+\.[0-9]+([-+][0-9A-Za-z.-]+)?) ]]; then
        reported="${BASH_REMATCH[1]}"
        expected="${version:-}"
        expected="${expected#v}"
        if [ -n "$expected" ] && [ "$reported" != "$expected" ]; then
            echo "Warning: version mismatch: requested release ${version} but madany reports v${reported}. The installed binary may have been built from the wrong source." >&2
        else
            echo "Verified version: madany ${reported}"
        fi
    else
        echo "Warning: could not determine the installed binary version from: ${version_line}" >&2
    fi

    echo ""
    echo "Installation complete."
    case ":${PATH}:" in
        *":${INSTALL_DIR}:"*)
            echo "Run it with: madany --help"
            ;;
        *)
            echo "${INSTALL_DIR} is not on your PATH yet. Add it with:"
            case "${SHELL:-}" in
                */zsh) echo "  echo 'export PATH=\"\$HOME/.local/bin:\$PATH\"' >> ~/.zshrc && source ~/.zshrc" ;;
                */bash) echo "  echo 'export PATH=\"\$HOME/.local/bin:\$PATH\"' >> ~/.bashrc && source ~/.bashrc" ;;
                *) echo "  export PATH=\"\$HOME/.local/bin:\$PATH\"" ;;
            esac
            ;;
    esac
    echo ""
    echo "To uninstall: rm \"${INSTALL_DIR}/madany\""
}

download_to_stdout() {
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL -H "User-Agent: madany-installer" "$1"
    elif command -v wget >/dev/null 2>&1; then
        wget -q -U "madany-installer" -O - "$1"
    else
        fail "Neither curl nor wget found."
    fi
}

main "$@"
