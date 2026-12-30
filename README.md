<p align="center">
  <img src="logo.png" alt="Madany logo" width="300">
</p>

# Madany — Image Metadata Security Analyzer

[![Rust](https://img.shields.io/badge/Rust-2021_edition-orange?logo=rust)](https://www.rust-lang.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![CLI](https://img.shields.io/badge/type-CLI-lightgrey)](#usage)

**Madany** is a high-performance command-line tool written in **Rust** that extracts and audits EXIF/metadata from image files and flags potential **privacy and security risks**: GPS location, device serial numbers, personal data, software fingerprints, and more.

Every finding is assigned a severity from **Info → Low → Medium → High → Critical** together with a concrete remediation recommendation.

---

## Table of Contents

- [Features](#features)
- [Installation](#installation)
- [Usage](#usage)
- [Sample Output](#sample-output)
- [Stripping Metadata (Remediation)](#stripping-metadata-remediation)
- [Supported Formats](#supported-formats)
- [Project Structure](#project-structure)
- [Dependencies](#dependencies)
- [Contributing](#contributing)
- [License](#license)

---

## Features

| Category         | What It Detects                                                                                      |
|------------------|------------------------------------------------------------------------------------------------------|
| 📍 Location      | GPS coordinates, altitude, speed, sub-meter coordinate precision, precise maps link                  |
| 🎥 Device ID     | Camera make/model, serial numbers, lens info, MakerNote                                              |
| 👤 Personal Data | Artist name, user comments (including phone/email/name PII), host computer hostname, Windows XP tags |
| 🛠 Software      | Editing software fingerprint, version numbers, document names / file paths                           |
| ⏰ Timing        | Capture timestamp, modification timestamp, sub-24h mismatches, >24h inconsistencies                  |
| 🖼 Integrity     | Embedded thumbnail leak, unique image ID tracking                                                    |
| ⚠️ Format        | Anomalous file formats, suspiciously small files                                                     |

Additional capabilities:

- **Risk scoring**: each file gets an overall risk level and numeric score.
- **File fingerprinting**: SHA-256 and MD5 hashes for every analyzed file.
- **Batch analysis**: pass any number of files (or shell globs) in one run.
- **Machine-readable output**: JSON reports with a `findings_summary` (`total`, `by_severity`, `by_category`).
- **Actionable advice**: every finding comes with a fix you can apply right away.

---

## Installation

### Quick install (recommended, no Rust required)

The install wizard downloads the official prebuilt CLI from
[GitHub Releases](https://github.com/faridhafizh/madany/releases),
verifies its SHA-256 checksum, installs it for the current user (no
administrator rights), and runs a `--help` smoke test.

**Windows (PowerShell):**

```powershell
irm https://raw.githubusercontent.com/faridhafizh/madany/master/installer/install.ps1 | iex
```

**Linux / macOS (bash):**

```bash
curl -fsSL https://raw.githubusercontent.com/faridhafizh/madany/master/installer/install.sh | bash
```

Default install locations (user-local, no sudo/admin):

- Windows: `%LOCALAPPDATA%\Programs\Madany` (added to user `PATH`)
- Linux / macOS: `~/.local/bin` (add to `PATH` if your shell does not already include it)

To install a specific version, download `install.ps1` / `install.sh` and run it
with `-Version vX.Y.Z` (PowerShell) or `MADANY_VERSION=vX.Y.Z`
(bash).

### Native installers

Each GitHub Release also includes:

- **Windows:** `madany-vX.Y.Z-windows-<arch>-setup.exe` (Inno Setup, per-user, adds to PATH, includes uninstaller)
- **Linux:** `madany-vX.Y.Z-linux-<arch>.deb` (`sudo dpkg -i ...`)
- **macOS:** `madany-vX.Y.Z-macos-<arch>.dmg` (contains the binary + install instructions)

Native packages are currently unsigned/not notarized. Windows SmartScreen or
macOS Gatekeeper may warn on first run; the script installer removes the macOS
quarantine flag automatically, and the DMG includes the manual `xattr` step.

### Build from source

Prerequisite: Rust toolchain (stable, ≥ 1.80 recommended): <https://rustup.rs>

```bash
git clone https://github.com/faridhafizh/madany.git
cd madany
cargo build --release
```

The binary will be at `target/release/madany`.

Run without installing:

```bash
cargo run --release -- photo.jpg
```

Install to your `PATH` from source:

```bash
cargo install --path .
```

### Uninstall

```bash
madany uninstall
```

This removes the `madany` binary installed by the script/wizard, its local
config/cache (`%LOCALAPPDATA%\Madany` / `~/.config/madany`), and the user PATH
entry on Windows. For other install methods:

- **Windows (Inno Setup .exe):** also available via Apps & Features, or run `madany uninstall`.
- **Linux / macOS (script, manual):** `rm ~/.local/bin/madany` (or just `madany uninstall`)
- **Linux (.deb):** `sudo dpkg -r madany`
- **From source (`cargo`):** `cargo uninstall madany`

### Updating

Prebuilt releases can update themselves from GitHub Releases — no reinstall
needed:

```bash
madany update            # check, show release notes, ask, then install
madany update --check    # only check and report the latest version
madany update --yes      # install without prompting (scripts/CI)
madany update --version v1.2.0   # install a specific release tag
madany update --prerelease       # allow prerelease versions
madany update --rollback         # restore the previous binary (.bak)
```

The download is verified against the release's `SHA256SUMS` before anything
on disk changes, the previous binary is kept as `madany.exe.bak` /
`madany.bak`, and the new binary must pass a `--version` smoke test or the
old one is restored automatically. Binaries built from source
(`target/…` or `~/.cargo/bin`) are detected and refused — update those with
`git pull --ff-only && cargo install --path . --force`. Builds compiled
without the `update` Cargo feature print the installer commands above
instead. During normal analysis Madany also checks for a new release at
most once per 24 hours and prints a one-line notice to stderr (never to
`--json` output); set `MADANY_NO_UPDATE_CHECK=1` to disable it. A file
literally named `update` is still analyzed when passed as `./update`.

### Interactive CLI (default)

Run `madany` with no arguments in a terminal to start an interactive prompt:
type (or drag & drop) an image path, get the report, then analyze another file.
Type `q` to quit. When arguments/files are provided, `madany` stays fully
non-interactive (script/CI friendly), exactly as before.

```bash
madany
# madany> image path: photo.jpg
```

### Terminal UI (TUI)

Interactive terminal frontend (read-only), built behind the `tui` feature.
Prebuilt releases include it; for source builds enable `tui`:

```bash
madany --tui [photo.jpg ...]          # in a full/prebuilt build
cargo build --release --features tui  # source build
./target/release/madany_tui photo.jpg [more files...]   # compat alias
```

Keys: `Up`/`Down` (or `j`/`k`) select a file, `PgUp`/`PgDn` scroll details,
`w` toggles warnings-only, `g` scrolls to top, `q`/`Esc` quits.

### Desktop GUI

Windowed frontend (read-only), built behind the `gui` feature.
Prebuilt releases include it; for source builds enable `gui`:

```bash
madany --gui [files...]               # in a full/prebuilt build
cargo build --release --features gui  # source build
./target/release/madany_gui [files...]                  # compat alias
```

Use "Add files..." (file picker) or type a path and press "Analyze path".
The GUI shows the AI Detection section when started with `--ai`/`--ai-model`
(AI support is enabled by default).

Binary sizes (Windows, release, measured 2026-12-28 — see `OPTIMIZATION_PLAN.md`):
default CLI ≈ 0.9 MB (943,104 bytes); `--features tui` ≈ 1.1 MB (1,114,624 bytes);
`--features gui` ≈ 10.6 MB (11,154,944 bytes); AI-enabled builds embed the
~45 MB ONNX model, so they are correspondingly larger.

---

## Usage

```
madany [OPTIONS] <FILES>...
```

### Analyze a single image

```bash
./madany photo.jpg
```

### Analyze multiple images

```bash
./madany *.jpg *.png
```

### Show only security warnings

```bash
./madany photo.jpg --warnings-only
```

### Output as JSON

```bash
./madany photo.jpg --json
```

JSON output is a parseable array (the banner is suppressed). Each report includes a `findings_summary` object with `total`, `by_severity`, and `by_category` counts.

### Save JSON report to file

```bash
./madany photo.jpg --json --output report.json
```

### Verbose mode (dumps all raw EXIF tags)

```bash
./madany photo.jpg --verbose
```

### Full help

```bash
./madany --help
```

### Parallel batch analysis

Files are analyzed in parallel (bounded by `--jobs`; default is one worker per CPU core). Output order always matches the order files were given on the command line.

```bash
./madany *.jpg --jobs 4
```

### Local AI detection (built-in, CPU only)

A pixel-based classifier estimates whether an image is AI-generated. It runs entirely locally via [ONNX](https://onnx.ai/) inference (pure-Rust `tract`, CPU only) — no network, no GPU. The default build includes AI support and embeds a detector model, so it works out of the box:

```bash
madany photo.png --ai
```

To use your own compatible model, pass `--ai-model <path>` or set `$MADANY_AI_MODEL`:

```bash
madany photo.png --ai --ai-model ./custom-detector.onnx
```

Source builds without AI are still possible with `--no-default-features`.

**Model contract (v1):** the model takes a float32 NCHW tensor `[1, 3, H, W]` (RGB, ImageNet mean/std normalization: mean `[0.485, 0.456, 0.406]`, std `[0.229, 0.224, 0.225]`) at its declared spatial size (224×224 if dynamic), and returns either `[1, 2]` logits/probabilities (index 1 = AI-generated, index 0 = real) or `[1, 1]` for AI-generated. Any compatible `.onnx` works; choose one whose license and accuracy you have verified for your use case.

Notes:

- `--ai-model` implies `--ai`. Without it, the model is resolved from `$MADANY_AI_MODEL`, then `./ai-detector.onnx`, then next to the executable, then the built-in embedded model.
- An explicit `--ai-model`/`$MADANY_AI_MODEL` path that is missing or invalid is a hard error (exit 1) before any file is processed.
- Results appear as an `ai_detection` JSON object and an **AI Detection** report section. Above `--ai-threshold` (default `0.5`) an Info-severity `AI-005` finding is added. It never changes the risk score or level: classifier output is statistical, not proof of origin.
- `--ai` also enables full pixel decoding for classification; builds with `--no-default-features` stay lean (no inference code linked).
- HEIC pixel decoding is not supported by the `image` crate, so `--ai` is skipped (with a stderr warning) for undecodable files.

### Options summary

| Option             | Description                                      |
|--------------------|--------------------------------------------------|
| `--warnings-only`  | Show only security findings, hide informational output |
| `--json`           | Output reports as JSON (banner suppressed)       |
| `--output <FILE>`  | Write the report to a file (use with `--json`)   |
| `--verbose`        | Dump all raw EXIF tags                           |
| `--jobs <N>`       | Files to analyze in parallel (default: CPU cores) |
| `--ai` / `--ai-model <PATH>` / `--ai-threshold <P>` | Local AI-generated-image classification (built-in model) |
| `--help`           | Show help                                        |

---

## Sample Output

```
╔══════════════════════════════════════════════════════════╗
║                      MADANY  v1.0.0                      ║
║             Image Metadata Security Analyzer             ║
║          Detect privacy leaks hidden in images           ║
╚══════════════════════════════════════════════════════════╝

──────────────────────────────────────────────────────────────
 FILE: DSC_0042.jpg
 PATH: ./DSC_0042.jpg  |  2025-04-11T08:23:01Z
──────────────────────────────────────────────────────────────
 RISK LEVEL:  CRITICAL  (score: 57)
 FINDINGS:  9 findings

  File Information
    Format:                   JPEG
    Size:                     4.2 MB
    SHA-256:                  3d9f...
    MD5:                      a1b2...

  Security Findings
  ☢ [CRITICAL] [GPS-001] Precise GPS Location Embedded
     The image contains exact GPS coordinates...
     → Lat: 48.858844 (48°51'31.84"N)  Lon: 2.294351 (2°17'39.66"E)
     → Maps: https://www.google.com/maps?q=48.858844,2.294351
     💡 Strip GPS data with ExifTool before sharing.

  ✖ [HIGH] [DEV-002] Camera Serial Number Present
     A unique camera serial number is embedded...
     → Serial: 083074052489
     💡 Remove CameraSerialNumber tag immediately before sharing.
```

---

## Stripping Metadata (Remediation)

The analyzer only **reads** your files; it never modifies them. To clean an image, use one of these tools:

### Remove ALL metadata

```bash
exiftool -all= photo.jpg
```

### Remove only GPS

```bash
exiftool -gps:all= photo.jpg
```

### Remove specific dangerous tags

```bash
exiftool -CameraSerialNumber= -BodySerialNumber= -Artist= -HostComputer= photo.jpg
```

### Using ImageMagick

```bash
convert photo.jpg -strip clean_photo.jpg
```

> Tip: after cleaning, run the analyzer again to confirm nothing sensitive is left.

---

## Supported Formats

- JPEG / JFIF
- PNG
- TIFF
- WEBP
- GIF
- BMP
- JPEG2000
- HEIC / HEIF (detection and metadata analysis)

---

## Project Structure

```
madany/
├── src/
│   ├── lib.rs         # Shared library API used by CLI, TUI, and GUI
│   ├── main.rs        # Thin CLI entry point (args, batch, output)
│   ├── bin/
│   │   ├── tui.rs     # TUI entry point (feature `tui`)
│   │   └── gui.rs     # GUI entry point (feature `gui`)
│   ├── tui/mod.rs     # Read-only ratatui terminal UI
│   ├── gui/mod.rs     # Read-only egui desktop UI
│   ├── analyzer.rs    # Single-open analysis pipeline (hash, dims, EXIF, PNG text)
│   ├── security.rs    # Risk findings (GPS, PII, AI metadata/pixel checks)
│   ├── ai.rs          # Local ONNX AI-generated classifier (feature `ai`)
│   ├── hash.rs        # Streaming SHA-256/MD5
│   ├── report.rs      # Text report rendering (CLI)
│   ├── dimensions.rs  # Header-only dimension/color parsing (no decoders)
│   ├── patterns.rs    # Hand-written PII/version scanners
│   ├── format.rs      # Hex, size, and timestamp formatting/parsing
│   └── style.rs       # ANSI terminal styling (NO_COLOR/TTY aware)
├── Makefile           # `make check` runs fmt + clippy + tests (all features)
├── Cargo.toml         # Package manifest & dependencies
├── Cargo.lock         # Locked dependency versions
├── LICENSE            # MIT license
├── logo.png           # Madany logo (shown above)
└── README.md
```

Build artifacts are generated in `target/` by Cargo.

---

## Dependencies

| Crate                  | Purpose                                    |
|------------------------|--------------------------------------------|
| `kamadak-exif`         | EXIF tag parsing                           |
| `clap`                 | CLI argument parsing                       |
| `serde` / `serde_json` | JSON report streaming serialization        |
| `sha2` / `md-5`        | File integrity hashing                     |
| `rayon`                | Parallel batch analysis                    |
| `image` + `tract-onnx` (optional, `--features ai`) | Pixel decoding and pure-Rust CPU ONNX inference for the local AI classifier |
| `ratatui` + `crossterm` (optional, `--features tui`) | Terminal UI frontend |
| `egui` + `eframe` + `rfd` (optional, `--features gui`) | Desktop GUI frontend and native file picker |

Small utilities are implemented in-tree instead of pulling crates: ANSI
terminal styling (`src/style.rs`), hex/size/timestamp formatting
(`src/format.rs`), PII/version pattern scanners (`src/patterns.rs`), and
header-only dimension parsing (`src/dimensions.rs`). Pixel dimensions and
color mode are read from file headers, so the default build links no image
decoders; the `image` crate is only compiled with `--features ai`.

The release profile is tuned for speed and size (`opt-level = 3`, fat LTO,
`codegen-units = 1`, `panic = "abort"`, `strip = true`). The default build
contains no inference, decoder, TUI, or GUI code. The `ai`, `tui`, and `gui`
features are independent and each adds one optional frontend/inference stack
to its own binary (`required-features` in `Cargo.toml`).

Quality gates (also enforced in CI): `make check` runs `cargo fmt --check`,
clippy with `-D warnings`, and `cargo test` for the default build plus the
`tui`, `gui`, and `ai` feature combinations.

---

## Contributing

Issues and pull requests are welcome.

1. Fork the repository
2. Create a feature branch: `git checkout -b feature/my-feature`
3. Commit your changes and push the branch
4. Open a pull request

Before submitting, please run:

```bash
cargo fmt
cargo clippy
cargo test
cargo test --features ai   # AI engine unit tests (output mapping, errors)
```

---

## License

Released under the [MIT License](LICENSE).
