<#
.SYNOPSIS
    Wizard installer for Madany — Image Metadata Security Analyzer (Windows, CLI).

.DESCRIPTION
    Downloads the official prebuilt release asset for this machine's
    architecture from GitHub Releases, verifies its SHA-256 checksum
    against SHA256SUMS, installs madany.exe into a per-user
    directory (no administrator rights required), adds it to the user
    PATH, and verifies the installation by running `--help`.

.PARAMETER Version
    Release tag to install, for example v1.0.0. Defaults to the latest
    GitHub release.

.PARAMETER InstallDir
    Destination folder. Defaults to
    %LOCALAPPDATA%\Programs\Madany.

.PARAMETER SkipPathUpdate
    Do not add InstallDir to the user PATH environment variable.

.PARAMETER LocalAsset
    Install from a local .zip asset instead of downloading (offline/test use).

.PARAMETER LocalChecksumFile
    SHA256SUMS file used to verify a LocalAsset install.

.PARAMETER ReleaseBaseUrl
    Base URL of the GitHub repository. Defaults to
    https://github.com/faridhafizh/madany/releases
    (override with $env:MADANY_RELEASE_BASE_URL).

.EXAMPLE
    irm https://raw.githubusercontent.com/faridhafizh/madany/master/installer/install.ps1 | iex

.EXAMPLE
    .\install.ps1 -Version v1.0.0
#>
[CmdletBinding()]
param(
    [string]$Version,
    [string]$InstallDir = (Join-Path $env:LOCALAPPDATA "Programs\Madany"),
    [switch]$SkipPathUpdate,
    [string]$LocalAsset,
    [string]$LocalChecksumFile,
    [string]$ReleaseBaseUrl = $env:MADANY_RELEASE_BASE_URL
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

if ([string]::IsNullOrWhiteSpace($ReleaseBaseUrl)) {
    $ReleaseBaseUrl = "https://github.com/faridhafizh/madany/releases"
}
$RepoApiUrl = "https://api.github.com/repos/faridhafizh/madany"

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
$workDir = Join-Path $env:TEMP ("madany-install-" + [guid]::NewGuid().ToString("N"))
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
            try {
                $release = Invoke-RestMethod -Uri "$RepoApiUrl/releases/latest" -Headers @{ "User-Agent" = "madany-installer" }
            } catch {
                $statusCode = $null
                if ($_.Exception.PSObject.Properties["Response"] -and $_.Exception.Response) {
                    $statusCode = [int]$_.Exception.Response.StatusCode
                }
                if ($statusCode -eq 404) {
                    throw "No published GitHub release found for $RepoApiUrl. Check $ReleaseBaseUrl or build from source with: cargo install --git https://github.com/faridhafizh/madany.git"
                }
                throw "Failed to look up the latest release: $($_.Exception.Message)"
            }
            if (-not $release -or -not $release.PSObject.Properties["tag_name"] -or [string]::IsNullOrWhiteSpace($release.tag_name)) {
                throw "Could not determine the latest release tag from $RepoApiUrl/releases/latest."
            }
            $Version = $release.tag_name
        }
        Write-Host "Installing Madany $Version (windows-$arch)..."
        $assetName = "madany-$Version-windows-$arch.zip"
        $assetPath = Join-Path $workDir $assetName
        $checksumPath = Join-Path $workDir "SHA256SUMS"
        $downloadBase = "$ReleaseBaseUrl/download/$Version"
        Invoke-WebRequest -Uri "$downloadBase/$assetName" -OutFile $assetPath
        Invoke-WebRequest -Uri "$downloadBase/SHA256SUMS" -OutFile $checksumPath
        Test-Checksum $assetPath $checksumPath $assetName
    }

    $extractDir = Join-Path $workDir "extract"
    Expand-Archive -Path $assetPath -DestinationPath $extractDir -Force
    $exe = Get-ChildItem -Path $extractDir -Filter "madany.exe" -Recurse | Select-Object -First 1
    if (-not $exe) { throw "madany.exe not found inside the downloaded archive." }

    New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
    Copy-Item -Path $exe.FullName -Destination (Join-Path $InstallDir "madany.exe") -Force
    Write-Host "Installed: $(Join-Path $InstallDir 'madany.exe')"

    if (-not $SkipPathUpdate) {
        Add-ToUserPath $InstallDir
    }

    $installedExe = Join-Path $InstallDir "madany.exe"
    & $installedExe --help | Out-Null

    # The binary's self-reported version is baked from Cargo.toml
    # (CARGO_PKG_VERSION), while $Version is the release tag. A mismatch means
    # the release assets were built from the wrong source; warn loudly rather
    # than silently claiming the requested version was installed.
    $reportedVersionLine = (& $installedExe --version | Select-Object -First 1)
    if ($reportedVersionLine -and ($reportedVersionLine -match '(\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?)')) {
        $reportedVersion = $Matches[1]
        if (-not [string]::IsNullOrWhiteSpace($Version)) {
            $expectedVersion = $Version -replace '^v', ''
            if ($reportedVersion -ne $expectedVersion) {
                Write-Warning "Version mismatch: requested release $Version but madany.exe reports v$reportedVersion. The installed binary may have been built from the wrong source."
            } else {
                Write-Host "Verified version: madany $reportedVersion"
            }
        } else {
            Write-Host "Installed binary version: madany $reportedVersion"
        }
    } else {
        Write-Warning "Could not determine the installed binary version from: $reportedVersionLine"
    }

    Write-Host ""
    Write-Host "Installation complete. Open a new terminal and run:"
    Write-Host "  madany --help"
    Write-Host ""
    Write-Host "To uninstall: delete $InstallDir and remove it from the user PATH"
    Write-Host "(Settings > System > About > Advanced system settings > Environment Variables)."
}
finally {
    Remove-Item -Path $workDir -Recurse -Force -ErrorAction SilentlyContinue
}
