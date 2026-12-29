//! Self-update support behind the `update` feature.
//!
//! `madany update` checks GitHub Releases for a newer version, downloads
//! the platform asset, verifies it against the release's SHA256SUMS, and
//! swaps the running binary in place (keeping a `.bak` for `--rollback`).
//! Pure helpers (version comparison, asset naming, checksum parsing,
//! cache freshness, dev-build detection) are always compiled and tested;
//! only the network/download/extract path needs the feature. Without it,
//! `madany update` explains how to reinstall via the wizard installer.

use std::cmp::Ordering;
use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};
#[cfg(feature = "update")]
use std::time::{SystemTime, UNIX_EPOCH};

use crate::style::StyleExt;

#[cfg(feature = "update")]
const REPO_API: &str = "https://api.github.com/repos/faridhafizh/madany";
#[cfg(feature = "update")]
const RELEASE_BASE: &str = "https://github.com/faridhafizh/madany/releases";
const CHECK_INTERVAL_SECS: u64 = 24 * 60 * 60;

/// Parsed `MAJOR.MINOR.PATCH[-prerelease]` version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Version {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
    /// Dot-separated prerelease identifiers; empty for a release build.
    pub pre: Vec<String>,
}

/// Parses a version such as `1.2.3`, `v1.2.3`, or `1.2.3-rc.1`.
pub fn parse_version(text: &str) -> Option<Version> {
    let text = text.trim().strip_prefix('v').unwrap_or(text.trim());
    let (core, pre) = match text.split_once('-') {
        Some((core, pre)) => (core, pre),
        None => (text, ""),
    };
    let mut nums = core.split('.');
    let major: u64 = nums.next()?.parse().ok()?;
    let minor: u64 = nums.next()?.parse().ok()?;
    let patch: u64 = nums.next()?.parse().ok()?;
    if nums.next().is_some() {
        return None;
    }
    let pre = if pre.is_empty() {
        Vec::new()
    } else {
        pre.split('.').map(str::to_string).collect()
    };
    Some(Version {
        major,
        minor,
        patch,
        pre,
    })
}

fn cmp_pre(a: &[String], b: &[String]) -> Ordering {
    // A release version outranks any prerelease of the same core version.
    match (a.is_empty(), b.is_empty()) {
        (true, true) => return Ordering::Equal,
        (true, false) => return Ordering::Greater,
        (false, true) => return Ordering::Less,
        (false, false) => {}
    }
    for (x, y) in a.iter().zip(b.iter()) {
        let ord = match (x.parse::<u64>(), y.parse::<u64>()) {
            (Ok(xn), Ok(yn)) => xn.cmp(&yn),
            (Ok(_), Err(_)) => Ordering::Less,
            (Err(_), Ok(_)) => Ordering::Greater,
            _ => x.cmp(y),
        };
        if ord != Ordering::Equal {
            return ord;
        }
    }
    a.len().cmp(&b.len())
}

impl Ord for Version {
    fn cmp(&self, other: &Self) -> Ordering {
        (self.major, self.minor, self.patch)
            .cmp(&(other.major, other.minor, other.patch))
            .then_with(|| cmp_pre(&self.pre, &other.pre))
    }
}
impl PartialOrd for Version {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// True when `latest` parses and is strictly newer than `current`.
pub fn is_newer(latest: &str, current: &str) -> bool {
    match (parse_version(latest), parse_version(current)) {
        (Some(l), Some(c)) => l > c,
        _ => false,
    }
}

/// The release asset name for an OS/arch pair, mirroring the naming used
/// by `.github/workflows/release.yml` and the wizard installers.
pub fn asset_name(os: &str, arch: &str, tag: &str) -> Option<String> {
    let core = tag.trim().strip_prefix('v').unwrap_or(tag.trim());
    let tag = format!("v{core}");
    match os {
        "windows" => Some(format!("madany-{tag}-{os}-{arch}.zip")),
        "linux" | "macos" => Some(format!("madany-{tag}-{os}-{arch}.tar.gz")),
        _ => None,
    }
}

/// Finds the expected SHA-256 for `name` in a SHA256SUMS file body.
pub fn checksum_for(sums: &str, name: &str) -> Option<String> {
    for line in sums.lines() {
        let mut parts = line.split_whitespace();
        let (hash, file) = (parts.next()?, parts.next()?);
        if file.trim_start_matches('*') == name {
            return Some(hash.to_lowercase());
        }
    }
    None
}

/// True when a cached auto-check is still within the 24 h interval.
pub fn cache_is_fresh(last_checked: u64, now: u64) -> bool {
    now >= last_checked && now - last_checked < CHECK_INTERVAL_SECS
}

/// True for binaries produced by a local cargo build (`target/...` or
/// `~/.cargo/bin/madany`), which must not self-replace: cargo owns them.
pub fn is_dev_build(exe: &Path, home: Option<&Path>) -> bool {
    let path_str = exe.to_string_lossy().replace('\\', "/");
    if path_str.contains("/target/debug/") || path_str.contains("/target/release/") {
        return true;
    }
    if let Some(home) = home {
        let cargo_bin = home.join(".cargo").join("bin");
        if exe.parent() == Some(cargo_bin.as_path()) {
            return true;
        }
    }
    false
}

/// Parsed `madany update` flags.
#[derive(Debug, Default)]
pub struct UpdateOptions {
    pub check_only: bool,
    pub yes: bool,
    pub prerelease: bool,
    pub rollback: bool,
    pub version: Option<String>,
    pub help: bool,
}

/// Parses the arguments after `madany update`. Returns Err(usage) on bad input.
pub fn parse_update_args(args: &[String]) -> Result<UpdateOptions, String> {
    let mut opts = UpdateOptions::default();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--check" => opts.check_only = true,
            "--yes" | "-y" => opts.yes = true,
            "--prerelease" => opts.prerelease = true,
            "--rollback" => opts.rollback = true,
            "--help" | "-h" | "help" => opts.help = true,
            "--version" => {
                i += 1;
                let v = args
                    .get(i)
                    .ok_or_else(|| "--version needs a value, e.g. --version v1.2.0".to_string())?;
                opts.version = Some(v.clone());
            }
            other if other.starts_with("--version=") => {
                opts.version = Some(other["--version=".len()..].to_string());
            }
            other => return Err(format!("unknown update argument: {other}")),
        }
        i += 1;
    }
    if opts.version.as_deref() == Some("") {
        return Err("--version needs a value, e.g. --version v1.2.0".to_string());
    }
    Ok(opts)
}

pub fn print_update_help() {
    let text = format!(
        "{}\n\nCheck GitHub Releases for a newer Madany and install it in place.\n  <none>            check, show release notes, ask, then install\n  --check           only check and report (no changes)\n  --yes, -y         install without prompting\n  --version <TAG>   install a specific release tag, e.g. v1.2.0\n  --prerelease      allow prerelease versions\n  --rollback        restore the .bak binary",
        "madany update".bold(),
    );
    println!("{text}");
    println!("\nTo analyze images instead, a file literally named 'update' needs ./update.");
}

#[derive(Debug, Default)]
pub struct UninstallOptions {
    pub yes: bool,
    pub help: bool,
}

pub fn parse_uninstall_args(args: &[String]) -> Result<UninstallOptions, String> {
    let mut opts = UninstallOptions::default();
    for arg in args {
        match arg.as_str() {
            "--yes" | "-y" => opts.yes = true,
            "--help" | "-h" | "help" => opts.help = true,
            other => return Err(format!("unknown uninstall argument: {other}")),
        }
    }
    Ok(opts)
}

pub fn print_uninstall_help() {
    let text = format!(
        "{}\n\nRemove the Madany binary and its local config/cache (the opposite of the install scripts).\n  --yes, -y    uninstall without prompting",
        "madany uninstall".bold(),
    );
    println!("{text}");
}

/// Runs `madany uninstall ...`; returns the process exit code.
pub fn run_uninstall(args: &[String]) -> i32 {
    let opts = match parse_uninstall_args(args) {
        Ok(opts) => opts,
        Err(e) => {
            eprintln!("{} {e}\n", "ERROR".red().bold());
            print_uninstall_help();
            return 2;
        }
    };
    if opts.help {
        print_uninstall_help();
        return 0;
    }

    let exe = match std::env::current_exe() {
        Ok(p) => p,
        Err(e) => {
            eprintln!(
                "{} Cannot locate the madany binary: {e}",
                "ERROR".red().bold()
            );
            return 1;
        }
    };
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from);

    if is_dev_build(&exe, home.as_deref()) {
        eprintln!(
            "{} This binary looks built from source (cargo target dir or ~/.cargo/bin).\n\
             Remove it with:  cargo uninstall madany\n\
             (or delete the binary from the target directory).",
            "ERROR".red().bold()
        );
        return 1;
    }
    if is_system_managed(&exe) {
        eprintln!(
            "{} '{}' looks like a system/package-managed install.\n\
             Remove it with your package manager, e.g.:\n  \
             Linux (.deb): sudo dpkg -r madany",
            "ERROR".red().bold(),
            exe.display()
        );
        return 1;
    }

    let cfg = cache_dir();
    println!("{}", "Madany uninstall".bold());
    println!("  Binary : {}", exe.display());
    if let Some(dir) = &cfg {
        if dir.exists() {
            println!("  Config : {} (will be removed)", dir.display());
        }
    }
    #[cfg(windows)]
    {
        if let Some(dir) = exe.parent() {
            println!(
                "  PATH   : remove {} from user PATH (if present)",
                dir.display()
            );
        }
    }
    println!();

    if !opts.yes {
        if !std::io::stdin().is_terminal() {
            eprintln!(
                "{} Refusing to uninstall without a terminal. Re-run with --yes.",
                "ERROR".red().bold()
            );
            return 1;
        }
        eprint!("Remove Madany from this machine? [y/N] ");
        let _ = std::io::stderr().flush();
        let mut answer = String::new();
        if std::io::stdin().read_line(&mut answer).is_err() {
            eprintln!("\n{} Cancelled.", "ERROR".red().bold());
            return 1;
        }
        let answer = answer.trim().to_lowercase();
        if answer != "y" && answer != "yes" {
            println!("Cancelled.");
            return 0;
        }
    }

    // Remove config/cache first (safe even if binary removal is deferred).
    if let Some(dir) = &cfg {
        if dir.exists() {
            match std::fs::remove_dir_all(dir) {
                Ok(()) => println!("{} Removed {}", "✓".green().bold(), dir.display()),
                Err(e) => eprintln!(
                    "{} Could not remove {}: {e}",
                    "WARN".yellow().bold(),
                    dir.display()
                ),
            }
        }
    }

    // Best-effort: remove sibling backup/staging files.
    for p in [backup_path(&exe), staging_path(&exe)] {
        if p.exists() {
            let _ = std::fs::remove_file(&p);
        }
    }

    #[cfg(windows)]
    {
        if let Some(dir) = exe.parent() {
            remove_from_user_path_windows(dir);
        }
        // On Windows the running .exe cannot be deleted. Schedule a detached
        // self-delete after this process exits, then remove the install dir
        // if it becomes empty.
        schedule_windows_self_delete(&exe);
        println!("{} Madany has been uninstalled.", "✓".green().bold());
        println!("  The running binary will be removed automatically after this command exits.");
        0
    }

    #[cfg(not(windows))]
    {
        match std::fs::remove_file(&exe) {
            Ok(()) => {
                println!("{} Removed {}", "✓".green().bold(), exe.display());
                // Remove install dir if empty (e.g. ~/.local/bin stays, but a
                // dedicated Madany dir would be removed).
                if let Some(dir) = exe.parent() {
                    let _ = std::fs::remove_dir(dir); // only succeeds if empty
                }
                println!("{} Madany has been uninstalled.", "✓".green().bold());
                0
            }
            Err(e) => {
                eprintln!(
                    "{} Could not remove {}: {e}",
                    "ERROR".red().bold(),
                    exe.display()
                );
                eprintln!("  Remove it manually, then (if needed) remove it from your PATH.");
                1
            }
        }
    }
}

fn is_system_managed(exe: &Path) -> bool {
    let p = exe.to_string_lossy().replace('\\', "/");
    p.starts_with("/usr/bin/") || p.starts_with("/usr/lib/")
}

#[cfg(windows)]
fn remove_from_user_path_windows(dir: &Path) {
    let dir_str = dir.to_string_lossy().to_string();
    // Modify the persisted User PATH (not just process PATH).
    let ps = format!(
        "$d='{}'; $p=[Environment]::GetEnvironmentVariable('Path','User'); \
         $parts=@(); if($p){{ $parts=$p -split ';' | Where-Object {{ $_ -ne '' -and $_ -ne $d }} }}; \
         $new=($parts -join ';'); [Environment]::SetEnvironmentVariable('Path',$new,'User'); \
         if($p -ne $new){{ 'REMOVED' }} else {{ 'ABSENT' }}",
        dir_str.replace('\'', "''")
    );
    match std::process::Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", &ps])
        .output()
    {
        Ok(out) => {
            let stdout = String::from_utf8_lossy(&out.stdout);
            if stdout.contains("REMOVED") {
                println!("{} Removed {} from user PATH", "✓".green().bold(), dir_str);
            } else {
                println!("  PATH entry not present (nothing to remove).");
            }
        }
        Err(e) => {
            eprintln!(
                "{} Could not update user PATH automatically: {e}",
                "WARN".yellow().bold()
            );
            eprintln!("  Remove manually: {dir_str}");
        }
    }
}

#[cfg(windows)]
fn schedule_windows_self_delete(exe: &Path) {
    let exe_s = exe.to_string_lossy().to_string();
    let dir_s = exe
        .parent()
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_default();
    // cmd /C: wait briefly, force-delete the exe, then rmdir the dir if empty.
    let script = format!(
        "ping -n 2 127.0.0.1 >nul & del /f /q \"{exe_s}\" >nul 2>&1 & rmdir \"{dir_s}\" >nul 2>&1"
    );
    let _ = std::process::Command::new("cmd")
        .args(["/C", &script])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn();
}

#[cfg(feature = "update")]
fn current_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

/// Runs `madany update ...`; returns the process exit code.
pub fn run_update(args: &[String]) -> i32 {
    let opts = match parse_update_args(args) {
        Ok(opts) => opts,
        Err(e) => {
            eprintln!("{} {e}\n", "ERROR".red().bold());
            print_update_help();
            return 2;
        }
    };
    if opts.help {
        print_update_help();
        return 0;
    }
    if opts.rollback {
        return do_rollback();
    }
    #[cfg(feature = "update")]
    {
        run_update_with_network(&opts)
    }
    #[cfg(not(feature = "update"))]
    {
        let _ = &opts;
        eprintln!(
            "{} This madany build was compiled without update support.\n\
             Reinstall the latest release instead:\n  \
             Windows (PowerShell): irm https://raw.githubusercontent.com/faridhafizh/madany/master/installer/install.ps1 | iex\n  \
             Linux/macOS:          curl -fsSL https://raw.githubusercontent.com/faridhafizh/madany/master/installer/install.sh | bash",
            "ERROR".red().bold()
        );
        1
    }
}

fn backup_path(exe: &Path) -> PathBuf {
    if exe.extension().is_some() {
        exe.with_extension("exe.bak")
    } else {
        exe.with_extension("bak")
    }
}

fn staging_path(exe: &Path) -> PathBuf {
    if exe.extension().is_some() {
        exe.with_extension("exe.new")
    } else {
        exe.with_extension("new")
    }
}

fn do_rollback() -> i32 {
    let exe = match std::env::current_exe() {
        Ok(p) => p,
        Err(e) => {
            eprintln!(
                "{} Cannot locate the madany binary: {e}",
                "ERROR".red().bold()
            );
            return 1;
        }
    };
    let backup = backup_path(&exe);
    if !backup.exists() {
        eprintln!(
            "{} No backup found at '{}'.",
            "ERROR".red().bold(),
            backup.display()
        );
        return 1;
    }
    println!("Restoring {} ...", format!("'{}'", exe.display()).cyan());
    match swap_in(&backup) {
        Ok(()) => {
            println!("{} Rolled back to the previous binary.", "✓".green().bold());
            0
        }
        Err(e) => {
            eprintln!("{} Rollback failed: {e}", "ERROR".red().bold());
            1
        }
    }
}

/// Moves `source` onto the current executable path, keeping the outgoing
/// binary as `.bak`. Renaming the running binary first works on Windows
/// (where overwriting it directly is denied) and Unix alike.
fn swap_in(source: &Path) -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| format!("cannot locate binary: {e}"))?;
    swap_exe_in(&exe, source)
}

fn swap_exe_in(exe: &Path, source: &Path) -> Result<(), String> {
    let backup = backup_path(exe);
    let staging = staging_path(exe);
    if staging.exists() {
        std::fs::remove_file(&staging)
            .map_err(|e| format!("cannot clear '{}': {e}", staging.display()))?;
    }
    if source != staging.as_path() {
        std::fs::copy(source, &staging)
            .map_err(|e| format!("cannot write '{}': {e}", staging.display()))?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&staging, std::fs::Permissions::from_mode(0o755))
            .map_err(|e| format!("cannot mark new binary executable: {e}"))?;
    }
    if backup.exists() {
        std::fs::remove_file(&backup).map_err(|e| format!("cannot remove old backup: {e}"))?;
    }
    std::fs::rename(exe, &backup).map_err(|e| {
        format!(
            "cannot move '{}' aside ({}): {e}",
            exe.display(),
            permission_hint(exe)
        )
    })?;
    if let Err(e) = std::fs::rename(&staging, exe) {
        let _ = std::fs::rename(&backup, exe);
        return Err(format!("cannot install new binary: {e}"));
    }
    Ok(())
}

fn permission_hint(exe: &Path) -> &'static str {
    let p = exe.to_string_lossy().replace('\\', "/");
    if p.starts_with("/usr/") || p.starts_with("/opt/") {
        "installed via .deb/system package - update with your package manager or the wizard installer"
    } else {
        "check that the install directory is writable"
    }
}

#[cfg(feature = "update")]
fn smoke_test(exe: &Path) -> Result<(), String> {
    std::process::Command::new(exe)
        .arg("--version")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map_err(|e| format!("new binary cannot run: {e}"))
        .and_then(|s| {
            if s.success() {
                Ok(())
            } else {
                Err(format!("new binary exited with {s} on --version"))
            }
        })
}

#[cfg(feature = "update")]
fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Config directory for the auto-check cache (created on demand).
fn cache_dir() -> Option<PathBuf> {
    if cfg!(windows) {
        std::env::var_os("LOCALAPPDATA")
            .map(|v| PathBuf::from(v).join("Madany"))
            .or_else(|| std::env::var_os("USERPROFILE").map(|v| PathBuf::from(v).join("Madany")))
    } else if let Some(x) = std::env::var_os("XDG_CONFIG_HOME") {
        Some(PathBuf::from(x).join("madany"))
    } else {
        std::env::var_os("HOME").map(|v| PathBuf::from(v).join(".config").join("madany"))
    }
}

#[cfg(feature = "update")]
fn cache_path() -> Option<PathBuf> {
    cache_dir().map(|d| d.join("update-check.json"))
}

#[cfg(feature = "update")]
#[derive(serde::Serialize, serde::Deserialize)]
struct CheckCache {
    last_checked_unix: u64,
    latest_version: String,
}

#[cfg(feature = "update")]
fn read_cache() -> Option<CheckCache> {
    let text = std::fs::read_to_string(cache_path()?).ok()?;
    serde_json::from_str(&text).ok()
}

#[cfg(feature = "update")]
fn write_cache(cache: &CheckCache) {
    if let Some(path) = cache_path() {
        if let Some(dir) = path.parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        if let Ok(text) = serde_json::to_string(cache) {
            let _ = std::fs::write(&path, text);
        }
    }
}

#[cfg(feature = "update")]
fn update_check_disabled() -> bool {
    std::env::var("MADANY_NO_UPDATE_CHECK").is_ok_and(|v| v != "0")
}

/// Prints a one-line update notice to stderr when a newer release is
/// known. Called during normal analysis; never touches stdout (so
/// `--json` stays parseable), runs at most one network check per 24 h,
/// and is disabled by MADANY_NO_UPDATE_CHECK=1, non-TTY, or dev builds.
pub fn notify_if_update_available() {
    #[cfg(not(feature = "update"))]
    {}
    #[cfg(feature = "update")]
    {
        if update_check_disabled() || !std::io::stdout().is_terminal() {
            return;
        }
        if let Ok(exe) = std::env::current_exe() {
            let home = std::env::var_os("HOME").map(PathBuf::from);
            if is_dev_build(&exe, home.as_deref()) {
                return;
            }
        }
        let now = now_unix();
        let cached = read_cache();
        let fresh = cached
            .as_ref()
            .is_some_and(|c| cache_is_fresh(c.last_checked_unix, now));
        let latest = if fresh {
            cached.map(|c| c.latest_version)
        } else {
            match fetch_latest_tag(false) {
                Ok(tag) => {
                    write_cache(&CheckCache {
                        last_checked_unix: now,
                        latest_version: tag.clone(),
                    });
                    Some(tag)
                }
                Err(_) => None,
            }
        };
        if let Some(tag) = latest {
            if is_newer(&tag, current_version()) {
                eprintln!(
                    "{} A new Madany {tag} is available (you have v{}). Run: madany update",
                    "ℹ".cyan().bold(),
                    current_version()
                );
            }
        }
    }
}

#[cfg(feature = "update")]
fn api_base() -> String {
    std::env::var("MADANY_GITHUB_API_BASE")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .unwrap_or_else(|| REPO_API.to_string())
        .trim_end_matches('/')
        .to_string()
}

#[cfg(feature = "update")]
fn release_base() -> String {
    std::env::var("MADANY_RELEASE_BASE_URL")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .unwrap_or_else(|| RELEASE_BASE.to_string())
        .trim_end_matches('/')
        .to_string()
}

#[cfg(feature = "update")]
fn user_agent() -> String {
    format!("madany/{} (madany update)", current_version())
}

#[cfg(feature = "update")]
#[derive(serde::Deserialize)]
struct Release {
    tag_name: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    body: String,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    assets: Vec<ReleaseAsset>,
}

#[cfg(feature = "update")]
#[derive(serde::Deserialize)]
struct ReleaseAsset {
    name: String,
    browser_download_url: String,
}

#[cfg(feature = "update")]
fn http_get(url: &str, timeout_secs: u64) -> Result<(Vec<u8>, String), String> {
    let agent = ureq::Agent::new_with_config(
        ureq::config::Config::builder()
            .timeout_global(Some(std::time::Duration::from_secs(timeout_secs)))
            .build(),
    );
    let mut resp = agent
        .get(url)
        .header("User-Agent", &user_agent())
        .header("Accept", "application/vnd.github+json")
        .call()
        .map_err(|e| format!("GET {url} failed: {e}"))?;
    let mut bytes = Vec::new();
    use std::io::Read as _;
    resp.body_mut()
        .as_reader()
        .read_to_end(&mut bytes)
        .map_err(|e| format!("reading {url} failed: {e}"))?;
    Ok((bytes, url.to_string()))
}

#[cfg(feature = "update")]
fn fetch_release_json(url: &str) -> Result<Release, String> {
    let (bytes, _) = http_get(url, 30)?;
    serde_json::from_slice(&bytes).map_err(|e| format!("parsing release info from {url}: {e}"))
}

#[cfg(feature = "update")]
fn fetch_latest_tag(allow_prerelease: bool) -> Result<String, String> {
    let release = fetch_release(&FetchTarget::Latest { allow_prerelease })?;
    Ok(release.tag_name)
}

#[cfg(feature = "update")]
enum FetchTarget<'a> {
    Latest { allow_prerelease: bool },
    Tag(&'a str),
}

#[cfg(feature = "update")]
fn normalize_tag(tag: &str) -> String {
    let tag = tag.trim();
    if tag.starts_with('v') {
        tag.to_string()
    } else {
        format!("v{tag}")
    }
}

#[cfg(feature = "update")]
fn fetch_release(target: &FetchTarget) -> Result<Release, String> {
    let base = api_base();
    match target {
        // /releases/latest already excludes drafts and prereleases.
        FetchTarget::Latest {
            allow_prerelease: false,
        } => fetch_release_json(&format!("{base}/releases/latest")),
        FetchTarget::Latest {
            allow_prerelease: true,
        } => {
            let (bytes, _) = http_get(&format!("{base}/releases?per_page=5"), 30)?;
            let releases: Vec<Release> =
                serde_json::from_slice(&bytes).map_err(|e| format!("parsing releases: {e}"))?;
            releases
                .into_iter()
                .find(|r| !r.draft)
                .ok_or_else(|| "no published release found".to_string())
        }
        FetchTarget::Tag(tag) => {
            fetch_release_json(&format!("{base}/releases/tags/{}", normalize_tag(tag)))
        }
    }
}

#[cfg(feature = "update")]
fn asset_url(release: &Release, name: &str) -> String {
    if let Some(a) = release.assets.iter().find(|a| a.name == name) {
        return a.browser_download_url.clone();
    }
    format!("{}/download/{}/{}", release_base(), release.tag_name, name)
}

#[cfg(feature = "update")]
fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::Digest as _;
    crate::format::encode_hex_lower(&sha2::Sha256::digest(bytes))
}

/// Extracts the single `madany`/`madany.exe` binary from a release zip
/// (Windows) or tar.gz (Linux/macOS) payload already in memory.
#[cfg(feature = "update")]
fn extract_binary(os: &str, payload: &[u8]) -> Result<Vec<u8>, String> {
    let wanted = if os == "windows" {
        "madany.exe"
    } else {
        "madany"
    };
    if os == "windows" {
        let mut zip = zip::ZipArchive::new(std::io::Cursor::new(payload))
            .map_err(|e| format!("opening downloaded zip: {e}"))?;
        for i in 0..zip.len() {
            let mut entry = zip
                .by_index(i)
                .map_err(|e| format!("reading zip entry {i}: {e}"))?;
            let is_wanted = entry.name().rsplit('/').next().is_some_and(|n| n == wanted);
            if is_wanted && !entry.is_dir() {
                let mut buf = Vec::new();
                use std::io::Read as _;
                entry
                    .read_to_end(&mut buf)
                    .map_err(|e| format!("extracting {wanted}: {e}"))?;
                return Ok(buf);
            }
        }
    } else {
        let gz = flate2::read::GzDecoder::new(std::io::Cursor::new(payload));
        let mut tar = tar::Archive::new(gz);
        for entry in tar
            .entries()
            .map_err(|e| format!("opening downloaded tarball: {e}"))?
        {
            let mut entry = entry.map_err(|e| format!("reading tarball entry: {e}"))?;
            let is_wanted = entry
                .path()
                .ok()
                .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
                .is_some_and(|n| n == wanted);
            if is_wanted {
                let mut buf = Vec::new();
                use std::io::Read as _;
                entry
                    .read_to_end(&mut buf)
                    .map_err(|e| format!("extracting {wanted}: {e}"))?;
                return Ok(buf);
            }
        }
    }
    Err(format!(
        "{wanted} not found inside the downloaded release archive"
    ))
}

#[cfg(feature = "update")]
fn run_update_with_network(opts: &UpdateOptions) -> i32 {
    let target = match &opts.version {
        Some(tag) => FetchTarget::Tag(tag),
        None => FetchTarget::Latest {
            allow_prerelease: opts.prerelease,
        },
    };
    let release = match fetch_release(&target) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("{} Could not check for updates: {e}", "ERROR".red().bold());
            return 1;
        }
    };
    let current = current_version();
    if !opts.version.is_some() && !is_newer(&release.tag_name, current) {
        println!(
            "{} You are already on the latest version (v{current}).",
            "✓".green().bold()
        );
        update_cache(&release.tag_name);
        return 0;
    }
    println!(
        "New version available: {} (current: v{})",
        release.tag_name.cyan().bold(),
        current
    );
    if !release.name.is_empty() && release.name != release.tag_name {
        println!("{}", release.name.bold());
    }
    if !release.body.trim().is_empty() {
        println!("\n{}", release.body.trim());
    }
    if opts.check_only {
        println!("\nRun 'madany update' to install {}", release.tag_name);
        update_cache(&release.tag_name);
        return 0;
    }
    if opts.version.is_none() && parse_version(&release.tag_name).is_none() {
        eprintln!(
            "{} Unrecognized release tag '{}'.",
            "ERROR".red().bold(),
            release.tag_name
        );
        return 1;
    }

    let exe = match std::env::current_exe() {
        Ok(p) => p,
        Err(e) => {
            eprintln!(
                "{} Cannot locate the madany binary: {e}",
                "ERROR".red().bold()
            );
            return 1;
        }
    };
    if is_dev_build(&exe, std::env::var_os("HOME").map(PathBuf::from).as_deref()) {
        eprintln!(
            "{} This binary looks built from source (cargo target dir or ~/.cargo/bin).\n\
             Update it with:  git pull --ff-only && cargo install --path . --force\n\
             (Self-update only replaces binaries installed by the wizard installer.)",
            "ERROR".red().bold()
        );
        return 1;
    }

    if !opts.yes {
        if !std::io::stdin().is_terminal() {
            eprintln!(
                "{} Refusing to install without a terminal. Re-run with --yes.",
                "ERROR".red().bold()
            );
            return 1;
        }
        print!("Install {}? [y/N] ", release.tag_name);
        let _ = std::io::stdout().flush();
        let mut answer = String::new();
        if std::io::stdin().read_line(&mut answer).is_err() {
            eprintln!("\n{} Cancelled.", "ERROR".red().bold());
            return 1;
        }
        let answer = answer.trim().to_lowercase();
        if answer != "y" && answer != "yes" {
            println!("Cancelled. Run 'madany update --yes' to install without prompting.");
            return 0;
        }
    }

    match download_and_install(&release) {
        Ok(()) => {
            update_cache(&release.tag_name);
            println!(
                "{} Madany updated to {}. Restart your shell prompt is not needed; old binary kept as {}.",
                "✓".green().bold(),
                release.tag_name,
                backup_path(&exe).display()
            );
            0
        }
        Err(e) => {
            eprintln!("{} Update failed: {e}", "ERROR".red().bold());
            1
        }
    }
}

#[cfg(feature = "update")]
fn update_cache(tag: &str) {
    write_cache(&CheckCache {
        last_checked_unix: now_unix(),
        latest_version: tag.to_string(),
    });
}

#[cfg(feature = "update")]
fn download_and_install(release: &Release) -> Result<(), String> {
    let os = std::env::consts::OS;
    let arch = std::env::consts::ARCH;
    let name = asset_name(os, arch, &release.tag_name)
        .ok_or_else(|| format!("no self-update asset for {os}/{arch}"))?;

    // Verify before touching anything on disk.
    let (sums_bytes, _) = http_get(&asset_url(release, "SHA256SUMS"), 30)?;
    let sums = String::from_utf8_lossy(&sums_bytes);
    let expected = checksum_for(&sums, &name)
        .ok_or_else(|| format!("no SHA-256 entry for {name} in SHA256SUMS"))?;
    println!("Downloading {name} ...");
    let (payload, _) = http_get(&asset_url(release, &name), 300)?;
    let actual = sha256_hex(&payload);
    if actual != expected {
        return Err(format!(
            "SHA-256 mismatch for {name} (expected {expected}, got {actual}). Download discarded."
        ));
    }
    println!("Checksum verified: {name}");
    let binary = extract_binary(os, &payload)?;

    let exe = std::env::current_exe().map_err(|e| format!("cannot locate binary: {e}"))?;
    let staging = staging_path(&exe);
    std::fs::write(&staging, &binary)
        .map_err(|e| format!("cannot write '{}': {e}", staging.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&staging, std::fs::Permissions::from_mode(0o755))
            .map_err(|e| format!("cannot mark new binary executable: {e}"))?;
    }
    swap_exe_in(&exe, &staging)?;
    let _ = std::fs::remove_file(&staging);
    if let Err(e) = smoke_test(&exe) {
        // Auto-rollback: restore the .bak we just made.
        let backup = backup_path(&exe);
        let _ = swap_exe_in(&exe, &backup);
        return Err(format!("{e}; previous binary restored"));
    }
    #[cfg(target_os = "macos")]
    {
        let _ = std::process::Command::new("xattr")
            .args(["-dr", "com.apple.quarantine"])
            .arg(&exe)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_parsing_and_ordering() {
        assert!(is_newer("v1.2.0", "1.1.9"));
        assert!(is_newer("1.0.1", "v1.0.0"));
        assert!(!is_newer("v1.0.0", "1.0.0"));
        assert!(!is_newer("0.9.9", "1.0.0"));
        assert!(is_newer("v1.0.0", "1.0.0-rc.1"));
        assert!(!is_newer("v1.0.0-rc.1", "1.0.0"));
        assert!(is_newer("v2.0.0-alpha.2", "2.0.0-alpha.1"));
        assert_eq!(parse_version("v1.2"), None);
        assert_eq!(parse_version("junk"), None);
        assert_eq!(parse_version("1.2.3.4"), None);
    }

    #[test]
    fn asset_names_match_release_workflow() {
        assert_eq!(
            asset_name("windows", "x86_64", "v1.2.0").as_deref(),
            Some("madany-v1.2.0-windows-x86_64.zip")
        );
        assert_eq!(
            asset_name("linux", "aarch64", "1.2.0").as_deref(),
            Some("madany-v1.2.0-linux-aarch64.tar.gz")
        );
        assert_eq!(
            asset_name("macos", "x86_64", "v1.2.0").as_deref(),
            Some("madany-v1.2.0-macos-x86_64.tar.gz")
        );
        assert_eq!(asset_name("freebsd", "x86_64", "v1.2.0"), None);
    }

    #[test]
    fn checksum_lookup_handles_sha256sums_format() {
        let sums =
            "abc123  madany-v1.0.0-windows-x86_64.zip\nDEF456 *madany-v1.0.0-linux-x86_64.tar.gz\n";
        assert_eq!(
            checksum_for(sums, "madany-v1.0.0-windows-x86_64.zip").as_deref(),
            Some("abc123")
        );
        assert_eq!(
            checksum_for(sums, "madany-v1.0.0-linux-x86_64.tar.gz").as_deref(),
            Some("def456")
        );
        assert_eq!(checksum_for(sums, "nope"), None);
    }

    #[test]
    fn cache_freshness_window() {
        assert!(cache_is_fresh(1_000, 1_000));
        assert!(cache_is_fresh(1_000, 1_000 + CHECK_INTERVAL_SECS - 1));
        assert!(!cache_is_fresh(1_000, 1_000 + CHECK_INTERVAL_SECS));
        assert!(!cache_is_fresh(2_000, 1_000));
    }

    #[test]
    fn dev_build_detection() {
        let home = PathBuf::from("/home/tester");
        assert!(is_dev_build(
            Path::new("/home/tester/.cargo/bin/madany"),
            Some(&home)
        ));
        assert!(is_dev_build(
            Path::new("/proj/target/release/madany"),
            Some(&home)
        ));
        assert!(is_dev_build(
            Path::new(r"C:\proj\target\debug\madany.exe"),
            Some(&home)
        ));
        assert!(!is_dev_build(
            Path::new("/home/tester/.local/bin/madany"),
            Some(&home)
        ));
        assert!(!is_dev_build(
            Path::new(r"C:\Users\tester\AppData\Local\Programs\Madany\madany.exe"),
            Some(&home)
        ));
    }

    #[test]
    fn update_arg_parsing() {
        let none = parse_update_args(&[]).unwrap();
        assert!(!none.check_only && !none.yes && none.version.is_none());
        let full = parse_update_args(&[
            "--check".into(),
            "-y".into(),
            "--prerelease".into(),
            "--version=v9.9.9".into(),
        ])
        .unwrap();
        assert!(full.check_only && full.yes && full.prerelease);
        assert_eq!(full.version.as_deref(), Some("v9.9.9"));
        let spaced = parse_update_args(&["--version".into(), "v1.0.0".into()]).unwrap();
        assert_eq!(spaced.version.as_deref(), Some("v1.0.0"));
        assert!(parse_update_args(&["--bogus".into()]).is_err());
        assert!(parse_update_args(&["--version".into()]).is_err());
    }

    #[test]
    fn backup_and_staging_paths() {
        assert_eq!(
            backup_path(Path::new("madany.exe")),
            PathBuf::from("madany.exe.bak")
        );
        assert_eq!(
            backup_path(Path::new("madany")),
            PathBuf::from("madany.bak")
        );
        assert_eq!(
            staging_path(Path::new("madany.exe")),
            PathBuf::from("madany.exe.new")
        );
    }
}
