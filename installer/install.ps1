<#
.SYNOPSIS
    Wizard installer for Image Metadata Security Analyzer (Windows, CLI).

.DESCRIPTION
    Downloads the official prebuilt release asset for this machine's
    architecture from GitHub Releases, verifies its SHA-256 checksum
    against SHA256SUMS, installs image_meta_analyzer.exe into a per-user
    directory (no administrator rights required), adds it to the user
    PATH, and verifies the installation by running `--help`.

.PARAMETER Version
    Release tag to install, for example v1.0.0. Defaults to the latest
    GitHub release.

.PARAMETER InstallDir
    Destination folder. Defaults to
    %LOCALAPPDATA%\Programs\ImageMetaAnalyzer.

.PARAMETER SkipPathUpdate
    Do not add InstallDir to the user PATH environment variable.

.PARAMETER LocalAsset
    Install from a local .zip asset instead of downloading (offline/test use).

.PARAMETER LocalChecksumFile
    SHA256SUMS file used to verify a LocalAsset install.

.PARAMETER ReleaseBaseUrl
    Base URL of the GitHub repository. Defaults to
    https://github.com/faridhafizh/image-meta-analyzer/releases
    (override with $env:IMAGE_META_ANALYZER_RELEASE_BASE_URL).

.EXAMPLE
    irm https://raw.githubusercontent.com/faridhafizh/image-meta-analyzer/master/installer/install.ps1 | iex

.EXAMPLE
    .\install.ps1 -Version v1.0.0
#>
[CmdletBinding()]
param(
    [string]$Version,
    [string]$InstallDir = (Join-Path $env:LOCALAPPDATA "Programs\ImageMetaAnalyzer"),
    [switch]$SkipPathUpdate,
    [string]$LocalAsset,
    [string]$LocalChecksumFile,
    [string]$ReleaseBaseUrl = $env:IMAGE_META_ANALYZER_RELEASE_BASE_URL
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

if ([string]::IsNullOrWhiteSpace($ReleaseBaseUrl)) {
    $ReleaseBaseUrl = "https://github.com/faridhafizh/image-meta-analyzer/releases"
}
$RepoApiUrl = "https://api.github.com/repos/faridhafizh/image-meta-analyzer"

function Get-ArchSuffix {
    switch ($env:PROCESSOR_ARCHITECTURE) {
        "AMD64" { return "x86_64" }
        "ARM64" { return "aarch64" }
        default { throw "Unsupported CPU architecture: $env:PROCESSOR_ARCHITECTURE" }
    }
}

function Test-Checksum([string]$AssetPath, [string]$ChecksumFile, [string]$AssetName) {
    $line = Get-Content $ChecksumFile | Where-Object { $_ -match [regex]::Escape($AssetName) } | Select-Object -First 1
    if (-not $line) {
        throw "No SHA-256 entry for $AssetName in checksum file."
    }
    $expected = ($line -split '\s+')[0].ToLowerInvariant()
    $actual = (Get-FileHash -Algorithm SHA256 -Path $AssetPath).Hash.ToLowerInvariant()
    if ($actual -ne $expected) {
        throw "SHA-256 mismatch for $AssetName (expected $expected, got $actual). Installation aborted."
    }
    Write-Host "Checksum verified: $AssetName"
}

function Add-ToUserPath([string]$Directory) {
    $userPath = [Environment]::GetEnvironmentVariable("Path", "User")
    $entries = @()
    if ($userPath) {
        $entries = $userPath -split ';' | Where-Object { $_ -ne "" }
    }
    if ($entries -notcontains $Directory) {
        $newPath = (@($entries) + $Directory) -join ';'
        [Environment]::SetEnvironmentVariable("Path", $newPath, "User")
        $env:Path = "$env:Path;$Directory"
        Write-Host "Added to user PATH: $Directory"
    } else {
        Write-Host "Already on user PATH: $Directory"
    }
}

$arch = Get-ArchSuffix
$workDir = Join-Path $env:TEMP ("image-meta-analyzer-install-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $workDir -Force | Out-Null

try {
    if ($LocalAsset) {
        if (-not (Test-Path $LocalAsset)) { throw "Local asset not found: $LocalAsset" }
        $assetPath = (Resolve-Path $LocalAsset).Path
        $assetName = Split-Path $assetPath -Leaf
        if ($LocalChecksumFile) {
            Test-Checksum $assetPath $LocalChecksumFile $assetName
        } else {
            Write-Warning "No checksum file supplied; skipping SHA-256 verification."
        }
    } else {
        if ([string]::IsNullOrWhiteSpace($Version)) {
            Write-Host "Looking up the latest release..."
            [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
            $release = Invoke-RestMethod -Uri "$RepoApiUrl/releases/latest" -Headers @{ "User-Agent" = "image-meta-analyzer-installer" }
            $Version = $release.tag_name
        }
        Write-Host "Installing Image Metadata Security Analyzer $Version (windows-$arch)..."
        $assetName = "image-meta-analyzer-$Version-windows-$arch.zip"
        $assetPath = Join-Path $workDir $assetName
        $checksumPath = Join-Path $workDir "SHA256SUMS"
        $downloadBase = "$ReleaseBaseUrl/download/$Version"
        Invoke-WebRequest -Uri "$downloadBase/$assetName" -OutFile $assetPath
        Invoke-WebRequest -Uri "$downloadBase/SHA256SUMS" -OutFile $checksumPath
        Test-Checksum $assetPath $checksumPath $assetName
    }

    $extractDir = Join-Path $workDir "extract"
    Expand-Archive -Path $assetPath -DestinationPath $extractDir -Force
    $exe = Get-ChildItem -Path $extractDir -Filter "image_meta_analyzer.exe" -Recurse | Select-Object -First 1
    if (-not $exe) { throw "image_meta_analyzer.exe not found inside the downloaded archive." }

    New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
    Copy-Item -Path $exe.FullName -Destination (Join-Path $InstallDir "image_meta_analyzer.exe") -Force
    Write-Host "Installed: $(Join-Path $InstallDir 'image_meta_analyzer.exe')"

    if (-not $SkipPathUpdate) {
        Add-ToUserPath $InstallDir
    }

    & (Join-Path $InstallDir "image_meta_analyzer.exe") --help | Out-Null
    Write-Host ""
    Write-Host "Installation complete. Open a new terminal and run:"
    Write-Host "  image_meta_analyzer --help"
    Write-Host ""
    Write-Host "To uninstall: delete $InstallDir and remove it from the user PATH"
    Write-Host "(Settings > System > About > Advanced system settings > Environment Variables)."
}
finally {
    Remove-Item -Path $workDir -Recurse -Force -ErrorAction SilentlyContinue
}
