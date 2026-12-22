//! cleanly-rust — personal Rust rewrite of a CCleaner + WinDirStat style cleaner.
//!
//! Design rules (learned from auditing the Electron original):
//! - Scan first. Nothing is deleted without an explicit `--yes`.
//! - Personal files go to the system Trash/Recycle Bin, never permanent delete.
//! - Only known cache/temp roots are permanently cleaned, and only files older
//!   than 24h inside them.
//! - System folders, home root, protected top-level user folders, cloud-sync
//!   roots, credential stores, symlinks/junctions are always refused.
//! - No network, no telemetry, no API keys. Zero external crates.

use std::collections::{BTreeMap, HashMap};
use std::env;
use std::fs;
use std::hash::{Hash, Hasher};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, SystemTime};

// ---------------------------------------------------------------------------
// Formatting helpers
// ---------------------------------------------------------------------------

fn human(bytes: u64) -> String {
    const UNITS: [&str; 6] = ["B", "KB", "MB", "GB", "TB", "PB"];
    let mut v = bytes as f64;
    let mut i = 0;
    while v >= 1024.0 && i < UNITS.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{} B", bytes)
    } else {
        format!("{:.1} {}", v, UNITS[i])
    }
}

fn home() -> PathBuf {
    if cfg!(windows) {
        env::var_os("USERPROFILE").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("C:\\"))
    } else {
        env::var_os("HOME").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("/"))
    }
}

// ---------------------------------------------------------------------------
// Safety guards
// ---------------------------------------------------------------------------

const PROTECTED_TOP: &[&str] = &[
    "Desktop", "Documents", "Downloads", "Pictures", "Videos", "Movies", "Music",
    "AppData", "Library", "Applications", "OneDrive", "iCloud Drive", "Public",
    "Favorites", "Contacts", "Links", "Saved Games", "Searches", "3D Objects",
    "iCloudDrive", "Dropbox", "Google Drive", "Creative Cloud Files", ".Trash",
    ".local", ".config",
];

const SECRET_REL: &[&str] = &[
    ".ssh", ".gnupg", "Library/Keychains",
    "AppData/Roaming/Microsoft/Protect",
    "AppData/Roaming/Microsoft/Credentials",
    "AppData/Local/Microsoft/Credentials",
];

fn system_roots() -> Vec<PathBuf> {
    if cfg!(windows) {
        let drive = home().ancestors().last().map(|p| p.to_path_buf()).unwrap_or_else(|| PathBuf::from("C:\\"));
        let mut v = vec![
            drive.join("$Recycle.Bin"),
            drive.join("System Volume Information"),
            drive.join("Recovery"),
        ];
        for var in ["SystemRoot", "windir", "ProgramFiles", "ProgramFiles(x86)", "ProgramW6432", "ProgramData"] {
            if let Some(p) = env::var_os(var) {
                v.push(PathBuf::from(p));
            }
        }
        v
    } else if cfg!(target_os = "macos") {
        ["/System", "/Library", "/Applications", "/usr", "/bin", "/sbin", "/etc", "/var", "/private", "/opt", "/cores", "/dev", "/Volumes"]
            .iter().map(PathBuf::from).collect()
    } else {
        ["/usr", "/bin", "/sbin", "/etc", "/var", "/opt", "/boot", "/dev", "/proc", "/sys"]
            .iter().map(PathBuf::from).collect()
    }
}

fn is_inside(parent: &Path, child: &Path) -> bool {
    child != parent && child.starts_with(parent)
}

fn eq_ci(a: &str, b: &str) -> bool {
    a.eq_ignore_ascii_case(b)
}

/// Lexical + canonical guard for anything the user asks to move to Trash.
/// Allows only paths strictly inside the home folder that are not OS folders,
/// protected top-level user folders, or credential stores.
pub fn is_safe_user_path(p: &Path) -> bool {
    is_safe_user_path_in(p, &home())
}

pub fn is_safe_user_path_in(p: &Path, home_dir: &Path) -> bool {
    let s = p.to_string_lossy();
    if s.is_empty() || s.len() > 4096 || s.contains('\0') {
        return false;
    }
    if !p.is_absolute() {
        return false;
    }
    // No UNC / device paths.
    if s.starts_with("\\\\") || s.starts_with("//") {
        return false;
    }
    let abs = normalize(p);
    if abs.parent().is_none() {
        return false; // drive/filesystem root
    }
    // Windows trailing dot/space trick ("Documents." == "Documents")
    if cfg!(windows) {
        for comp in abs.components() {
            let c = comp.as_os_str().to_string_lossy();
            if c.ends_with('.') || c.ends_with(' ') {
                return false;
            }
        }
        // Alternate data stream "file:stream"
        if s.matches(':').count() > 1 {
            return false;
        }
    }
    if !is_inside(home_dir, &abs) {
        return false;
    }
    for sys in system_roots() {
        if abs == sys || is_inside(&sys, &abs) {
            return false;
        }
    }
    let rel = match abs.strip_prefix(home_dir) {
        Ok(r) => r,
        Err(_) => return false,
    };
    let parts: Vec<String> = rel.components().map(|c| c.as_os_str().to_string_lossy().into_owned()).collect();
    if parts.len() == 1 && PROTECTED_TOP.iter().any(|n| eq_ci(n, &parts[0])) {
        return false;
    }
    if parts.len() == 1 && (eq_ci(&parts[0], "OneDrive") || parts[0].to_lowercase().starts_with("onedrive - ")) {
        return false;
    }
    if parts.len() == 2 && (eq_ci(&parts[0], "AppData") || eq_ci(&parts[0], "Library")) {
        return false;
    }
    for secret in SECRET_REL {
        let sp = home_dir.join(secret);
        if abs == sp || is_inside(&sp, &abs) {
            return false;
        }
    }
    true
}

/// Resolve `.`/`..` lexically without touching the filesystem.
fn normalize(p: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in p.components() {
        use std::path::Component::*;
        match comp {
            CurDir => {}
            ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

enum Verdict {
    Ok(PathBuf),
    Blocked,
    Gone,
}

/// Re-run the guard on the canonical path; refuse symlinks outright so a
/// junction in a parent folder cannot point outside home.
fn resolve_safe(p: &Path) -> Verdict {
    if !is_safe_user_path(p) {
        return Verdict::Blocked;
    }
    match fs::symlink_metadata(p) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Verdict::Gone,
        Err(_) => Verdict::Blocked,
        Ok(md) => {
            if md.file_type().is_symlink() {
                return Verdict::Blocked;
            }
            match (fs::canonicalize(home()), fs::canonicalize(p)) {
                (Ok(real_home), Ok(real)) => {
                    if is_safe_user_path_in(&real, &real_home) {
                        Verdict::Ok(real)
                    } else {
                        Verdict::Blocked
                    }
                }
                _ => Verdict::Blocked,
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Walking / measuring
// ---------------------------------------------------------------------------

#[derive(Default, Clone, Copy)]
struct Measure {
    bytes: u64,
    files: u64,
    dirs: u64,
}

/// Recursive size walk. Never follows symlinks.
fn measure(path: &Path) -> Measure {
    let mut m = Measure::default();
    let md = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(_) => return m,
    };
    if md.file_type().is_symlink() {
        return m;
    }
    if md.is_file() {
        m.bytes = md.len();
        m.files = 1;
        return m;
    }
    if md.is_dir() {
        m.dirs = 1;
        if let Ok(entries) = fs::read_dir(path) {
            for e in entries.flatten() {
                let sub = measure(&e.path());
                m.bytes += sub.bytes;
                m.files += sub.files;
                m.dirs += sub.dirs;
            }
        }
    }
    m
}

fn walk_files(root: &Path, out: &mut Vec<(PathBuf, u64, SystemTime)>) {
    let md = match fs::symlink_metadata(root) {
        Ok(m) => m,
        Err(_) => return,
    };
    if md.file_type().is_symlink() {
        return;
    }
    if md.is_file() {
        out.push((root.to_path_buf(), md.len(), md.modified().unwrap_or(SystemTime::UNIX_EPOCH)));
        return;
    }
    if md.is_dir() {
        if let Ok(entries) = fs::read_dir(root) {
            for e in entries.flatten() {
                walk_files(&e.path(), out);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Junk categories (known cache/temp roots only)
// ---------------------------------------------------------------------------

struct Category {
    id: &'static str,
    label: &'static str,
    safety: &'static str, // Safe | Review | Permanent
    roots: Vec<PathBuf>,
}

fn existing(paths: Vec<PathBuf>) -> Vec<PathBuf> {
    paths.into_iter().filter(|p| p.is_dir()).collect()
}

fn chromium_caches(user_data: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Ok(entries) = fs::read_dir(user_data) {
        for e in entries.flatten() {
            let p = e.path();
            if p.is_dir() {
                for name in ["Cache", "Code Cache", "GPUCache"] {
                    let c = p.join(name);
                    if c.is_dir() {
                        out.push(c);
                    }
                }
            }
        }
    }
    out
}

fn categories() -> Vec<Category> {
    let h = home();
    let mut cats: Vec<Category> = Vec::new();
    if cfg!(windows) {
        let local = env::var_os("LOCALAPPDATA").map(PathBuf::from).unwrap_or_else(|| h.join("AppData/Local"));
        let roaming = env::var_os("APPDATA").map(PathBuf::from).unwrap_or_else(|| h.join("AppData/Roaming"));
        let win = env::var_os("SystemRoot").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("C:\\Windows"));
        let temp = env::var_os("TEMP").map(PathBuf::from).unwrap_or_else(|| local.join("Temp"));
        cats.push(Category { id: "win-temp", label: "User temp files", safety: "Safe", roots: existing(vec![temp]) });
        cats.push(Category { id: "win-system-temp", label: "Windows temp files", safety: "Safe", roots: existing(vec![win.join("Temp")]) });
        let mut browser = Vec::new();
        for ud in [
            local.join("Google/Chrome/User Data"),
            local.join("Microsoft/Edge/User Data"),
            local.join("BraveSoftware/Brave-Browser/User Data"),
            roaming.join("Opera Software/Opera Stable"),
            roaming.join("Opera Software/Opera GX Stable"),
        ] {
            browser.extend(chromium_caches(&ud));
        }
        if let Ok(entries) = fs::read_dir(roaming.join("Mozilla/Firefox/Profiles")) {
            for e in entries.flatten() {
                let c = e.path().join("cache2");
                if c.is_dir() {
                    browser.push(c);
                }
            }
        }
        cats.push(Category { id: "browser-cache", label: "Browser caches", safety: "Safe", roots: browser });
        cats.push(Category { id: "app-cache", label: "App caches", safety: "Safe", roots: existing(vec![
            local.join("Microsoft/Windows/INetCache"),
            local.join("CrashDumps"),
        ]) });
        cats.push(Category { id: "crash-reports", label: "Crash reports", safety: "Safe", roots: existing(vec![
            local.join("CrashDumps"),
            win.join("Minidump"),
        ]) });
        cats.push(Category { id: "win-update", label: "Windows Update leftovers", safety: "Review", roots: existing(vec![
            win.join("SoftwareDistribution/Download"),
        ]) });
        cats.push(Category { id: "dev-cache", label: "Developer caches", safety: "Review", roots: existing(vec![
            h.join(".npm/_cacache"),
            h.join(".cache"),
            local.join("pip/Cache"),
            h.join(".cargo/registry/cache"),
        ]) });
    } else if cfg!(target_os = "macos") {
        let lib = h.join("Library");
        cats.push(Category { id: "mac-caches", label: "App caches", safety: "Safe", roots: existing(vec![lib.join("Caches")]) });
        cats.push(Category { id: "mac-logs", label: "Logs", safety: "Safe", roots: existing(vec![lib.join("Logs")]) });
        cats.push(Category { id: "xcode", label: "Xcode derived data", safety: "Review", roots: existing(vec![
            lib.join("Developer/Xcode/DerivedData"),
        ]) });
        cats.push(Category { id: "dev-cache", label: "Developer caches", safety: "Review", roots: existing(vec![
            h.join(".npm/_cacache"),
            h.join(".cache"),
            h.join(".cargo/registry/cache"),
        ]) });
    } else {
        cats.push(Category { id: "linux-cache", label: "User cache", safety: "Safe", roots: existing(vec![h.join(".cache")]) });
        cats.push(Category { id: "dev-cache", label: "Developer caches", safety: "Review", roots: existing(vec![
            h.join(".npm/_cacache"),
            h.join(".cargo/registry/cache"),
        ]) });
    }
    cats.retain(|c| !c.roots.is_empty());
    cats
}

/// Permanently delete stale (>24h) files strictly inside a known cache root.
/// Never follows symlinks; locked files are skipped and counted.
fn clean_cache_root(root: &Path) -> (u64, u64, u64) {
    // (freed bytes, removed files, skipped)
    let cutoff = SystemTime::now() - Duration::from_secs(24 * 3600);
    let mut files = Vec::new();
    walk_files(root, &mut files);
    let mut freed = 0u64;
    let mut removed = 0u64;
    let mut skipped = 0u64;
    for (p, size, modified) in files {
        if modified >= cutoff {
            skipped += 1;
            continue;
        }
        // Re-check containment on the canonical path before touching anything.
        let real_root = match fs::canonicalize(root) {
            Ok(r) => r,
            Err(_) => return (freed, removed, skipped),
        };
        match fs::canonicalize(&p) {
            Ok(real) if is_inside(&real_root, &real) => {}
            _ => {
                skipped += 1;
                continue;
            }
        }
        match fs::remove_file(&p) {
            Ok(()) => {
                freed += size;
                removed += 1;
            }
            Err(_) => skipped += 1,
        }
    }
    // Prune now-empty directories, deepest first, never the root itself.
    prune_empty_dirs(root);
    (freed, removed, skipped)
}

fn prune_empty_dirs(root: &Path) {
    if let Ok(entries) = fs::read_dir(root) {
        for e in entries.flatten() {
            let p = e.path();
            if let Ok(md) = fs::symlink_metadata(&p) {
                if md.is_dir() && !md.file_type().is_symlink() {
                    prune_empty_dirs(&p);
                    let _ = fs::remove_dir(&p); // only succeeds when empty
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Trash (personal files: always restorable)
// ---------------------------------------------------------------------------

fn move_to_trash(p: &Path) -> io::Result<()> {
    if cfg!(windows) {
        // Microsoft.VisualBasic FileIO sends to Recycle Bin with UI suppressed.
        let script = format!(
            "Add-Type -AssemblyName Microsoft.VisualBasic; [Microsoft.VisualBasic.FileIO.FileSystem]::DeleteFile('{}','OnlyErrorDialogs','SendToRecycleBin')",
            p.to_string_lossy().replace('\'', "''")
        );
        let dir_script = format!(
            "Add-Type -AssemblyName Microsoft.VisualBasic; [Microsoft.VisualBasic.FileIO.FileSystem]::DeleteDirectory('{}','OnlyErrorDialogs','SendToRecycleBin')",
            p.to_string_lossy().replace('\'', "''")
        );
        let s = if p.is_dir() { dir_script } else { script };
        let status = Command::new("powershell.exe")
            .args(["-NoProfile", "-NonInteractive", "-Command", &s])
            .status()?;
        if status.success() { Ok(()) } else { Err(io::Error::new(io::ErrorKind::Other, "recycle failed")) }
    } else if cfg!(target_os = "macos") {
        let script = format!(
            "tell application \"Finder\" to delete POSIX file \"{}\"",
            p.to_string_lossy().replace('"', "\\\"")
        );
        let status = Command::new("osascript").args(["-e", &script]).status()?;
        if status.success() { Ok(()) } else { Err(io::Error::new(io::ErrorKind::Other, "trash failed")) }
    } else {
        for (cmd, args) in [("gio", vec!["trash"]), ("trash-put", vec![]), ("kioclient5", vec!["move"])] {
            let mut c = Command::new(cmd);
            c.args(&args).arg(p);
            if cmd == "kioclient5" {
                c.arg("trash:/");
            }
            if let Ok(status) = c.status() {
                if status.success() {
                    return Ok(());
                }
            }
        }
        Err(io::Error::new(io::ErrorKind::NotFound, "no trash tool found (gio/trash-put)"))
    }
}

fn trash_paths(paths: &[PathBuf]) -> (u64, u64, u64) {
    // (freed, removed, failed)
    let mut allowed: Vec<PathBuf> = Vec::new();
    let mut failed = 0u64;
    for p in paths {
        match resolve_safe(p) {
            Verdict::Ok(real) => {
                if !allowed.contains(&real) {
                    allowed.push(real);
                }
            }
            Verdict::Blocked => {
                eprintln!("blocked for safety: {}", p.display());
                failed += 1;
            }
            Verdict::Gone => eprintln!("already gone: {}", p.display()),
        }
    }
    // A file inside a selected folder goes with the folder.
    let list: Vec<PathBuf> = allowed
        .iter()
        .filter(|p| !allowed.iter().any(|o| o != *p && is_inside(o, p)))
        .cloned()
        .collect();
    let mut freed = 0u64;
    let mut removed = 0u64;
    for p in &list {
        let size = measure(p).bytes;
        match move_to_trash(p) {
            Ok(()) => {
                freed += size;
                removed += 1;
                println!("trashed: {} ({})", p.display(), human(size));
            }
            Err(e) => {
                eprintln!("could not trash {}: {}", p.display(), e);
                failed += 1;
            }
        }
    }
    (freed, removed, failed)
}

// ---------------------------------------------------------------------------
// Commands
// ---------------------------------------------------------------------------

fn cmd_scan() {
    println!("Cleanly (Rust) — junk scan (nothing deleted)\n");
    let mut total = 0u64;
    for cat in categories() {
        let mut bytes = 0u64;
        let mut files = 0u64;
        for root in &cat.roots {
            let m = measure(root);
            bytes += m.bytes;
            files += m.files;
        }
        total += bytes;
        println!("{:<16} {:<28} {:>10}  {:>8} files  [{}]", cat.id, cat.label, human(bytes), files, cat.safety);
        for root in &cat.roots {
            println!("                 {}", root.display());
        }
    }
    println!("\nReclaimable (approx): {}", human(total));
    println!("Clean one category:  cleanly-rust clean <id> --yes");
}

fn cmd_clean(id: &str, yes: bool) {
    let cats = categories();
    let cat = match cats.iter().find(|c| c.id == id) {
        Some(c) => c,
        None => {
            eprintln!("unknown category '{}'. Run `cleanly-rust scan` first.", id);
            std::process::exit(2);
        }
    };
    let mut bytes = 0u64;
    for root in &cat.roots {
        bytes += measure(root).bytes;
    }
    println!("{} — {} in {} root(s) [{}]", cat.label, human(bytes), cat.roots.len(), cat.safety);
    if !yes {
        println!("Dry run. Add --yes to permanently delete stale (>24h) cache files.");
        return;
    }
    let (mut freed, mut removed, mut skipped) = (0u64, 0u64, 0u64);
    for root in &cat.roots {
        let (f, r, s) = clean_cache_root(root);
        freed += f;
        removed += r;
        skipped += s;
    }
    println!("Freed {} — {} files removed, {} skipped (fresh/locked/blocked).", human(freed), removed, skipped);
}

fn cmd_space(root: &Path, depth: usize) {
    println!("Space map: {} (depth {})\n", root.display(), depth);
    fn show(path: &Path, depth: usize, max_depth: usize, total: u64) {
        let mut children: Vec<(PathBuf, u64)> = Vec::new();
        if let Ok(entries) = fs::read_dir(path) {
            for e in entries.flatten() {
                let p = e.path();
                if let Ok(md) = fs::symlink_metadata(&p) {
                    if md.file_type().is_symlink() {
                        continue;
                    }
                }
                children.push((p.clone(), measure(&p).bytes));
            }
        }
        children.sort_by(|a, b| b.1.cmp(&a.1));
        for (p, bytes) in children.iter().take(25) {
            let pct = if total > 0 { *bytes as f64 * 100.0 / total as f64 } else { 0.0 };
            let name = p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| p.display().to_string());
            println!("{}{:<40} {:>10}  {:>5.1}%", "  ".repeat(depth), name, human(*bytes), pct);
            if depth < max_depth && p.is_dir() && *bytes > 0 {
                show(p, depth + 1, max_depth, *bytes);
            }
        }
    }
    let total = measure(root).bytes;
    println!("{:<40} {:>10}", root.display().to_string(), human(total));
    show(root, 1, depth, total);
}

fn cmd_large(root: &Path, min_bytes: u64, limit: usize) {
    let mut files = Vec::new();
    walk_files(root, &mut files);
    files.retain(|(_, size, _)| *size >= min_bytes);
    files.sort_by(|a, b| b.1.cmp(&a.1));
    println!("Large files >= {} under {} ({} found)\n", human(min_bytes), root.display(), files.len());
    for (p, size, _) in files.iter().take(limit) {
        println!("{:>10}  {}", human(*size), p.display());
    }
    println!("\nMove to Trash:  cleanly-rust trash <path>... --yes");
}

fn hash_file(p: &Path) -> io::Result<u64> {
    let mut f = fs::File::open(p)?;
    let mut buf = [0u8; 64 * 1024];
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        buf[..n].hash(&mut hasher);
    }
    Ok(hasher.finish())
}

fn cmd_duplicates(root: &Path, min_bytes: u64) {
    let mut files = Vec::new();
    walk_files(root, &mut files);
    files.retain(|(_, size, _)| *size >= min_bytes);
    // Group by size first; only same-size files can be duplicates.
    let mut by_size: BTreeMap<u64, Vec<PathBuf>> = BTreeMap::new();
    for (p, size, _) in files {
        by_size.entry(size).or_default().push(p);
    }
    let mut groups: Vec<(u64, Vec<PathBuf>)> = Vec::new();
    for (size, paths) in by_size {
        if paths.len() < 2 {
            continue;
        }
        let mut by_hash: HashMap<u64, Vec<PathBuf>> = HashMap::new();
        for p in paths {
            if let Ok(h) = hash_file(&p) {
                by_hash.entry(h).or_default().push(p);
            }
        }
        for (_, ps) in by_hash {
            if ps.len() > 1 {
                groups.push((size, ps));
            }
        }
    }
    groups.sort_by(|a, b| (b.0 * (b.1.len() as u64 - 1)).cmp(&(a.0 * (a.1.len() as u64 - 1))));
    let wasted: u64 = groups.iter().map(|(s, ps)| s * (ps.len() as u64 - 1)).sum();
    println!("Duplicate groups under {}: {} (wasted {})\n", root.display(), groups.len(), human(wasted));
    for (size, ps) in groups.iter().take(50) {
        println!("{} x{} (wasted {})", human(*size), ps.len(), human(size * (ps.len() as u64 - 1)));
        for p in ps {
            println!("    {}", p.display());
        }
    }
    println!("\nNothing deleted. Trash copies you choose:  cleanly-rust trash <path>... --yes");
}

fn cmd_old_downloads(days: u64, yes: bool) {
    let dl = home().join("Downloads");
    let cutoff = SystemTime::now() - Duration::from_secs(days * 24 * 3600);
    let mut old: Vec<PathBuf> = Vec::new();
    let mut bytes = 0u64;
    if let Ok(entries) = fs::read_dir(&dl) {
        for e in entries.flatten() {
            let p = e.path();
            if let Ok(md) = fs::symlink_metadata(&p) {
                if md.file_type().is_symlink() {
                    continue;
                }
                if md.modified().map(|m| m < cutoff).unwrap_or(false) && is_safe_user_path(&p) {
                    bytes += measure(&p).bytes;
                    old.push(p);
                }
            }
        }
    }
    println!("Old downloads (> {} days) in {}: {} items, {}", days, dl.display(), old.len(), human(bytes));
    for p in &old {
        println!("    {}", p.display());
    }
    if !yes {
        println!("\nDry run. Add --yes to move them to Trash (restorable).");
        return;
    }
    let (freed, removed, failed) = trash_paths(&old);
    println!("Moved {} items ({}) to Trash, {} failed.", removed, human(freed), failed);
}

fn usage() {
    println!(
        "cleanly-rust — personal disk cleaner (CCleaner + WinDirStat, Rust edition)\n\
         \n\
         USAGE:\n\
         \x20 cleanly-rust scan                     Junk categories and reclaimable size\n\
         \x20 cleanly-rust clean <id> [--yes]       Clean one cache category (dry run without --yes)\n\
         \x20 cleanly-rust space [path] [depth]     Space map of a folder (default: home, depth 1)\n\
         \x20 cleanly-rust large [path] [minMB]     Largest files (default: home, 100 MB)\n\
         \x20 cleanly-rust duplicates [path] [minMB] Exact duplicate files (default: home, 1 MB)\n\
         \x20 cleanly-rust old-downloads [days] [--yes]  Old Downloads items (default: 90 days)\n\
         \x20 cleanly-rust trash <path>... --yes    Move paths to Trash/Recycle Bin (guarded)\n\
         \n\
         Safety: scan-first, --yes required to delete, personal files always go to\n\
         Trash, system/cloud/credential folders and symlinks are refused, no network."
    );
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let yes = args.iter().any(|a| a == "--yes");
    let pos: Vec<&String> = args.iter().filter(|a| !a.starts_with("--")).collect();
    match pos.first().map(|s| s.as_str()) {
        Some("scan") => cmd_scan(),
        Some("clean") => match pos.get(1) {
            Some(id) => cmd_clean(id, yes),
            None => {
                eprintln!("usage: cleanly-rust clean <id> [--yes]");
                std::process::exit(2);
            }
        },
        Some("space") => {
            let root = pos.get(1).map(PathBuf::from).unwrap_or_else(home);
            let depth = pos.get(2).and_then(|s| s.parse().ok()).unwrap_or(1);
            cmd_space(&root, depth);
        }
        Some("large") => {
            let root = pos.get(1).map(PathBuf::from).unwrap_or_else(home);
            let min_mb: u64 = pos.get(2).and_then(|s| s.parse().ok()).unwrap_or(100);
            cmd_large(&root, min_mb * 1024 * 1024, 50);
        }
        Some("duplicates") => {
            let root = pos.get(1).map(PathBuf::from).unwrap_or_else(home);
            let min_mb: u64 = pos.get(2).and_then(|s| s.parse().ok()).unwrap_or(1);
            cmd_duplicates(&root, min_mb * 1024 * 1024);
        }
        Some("old-downloads") => {
            let days: u64 = pos.get(1).and_then(|s| s.parse().ok()).unwrap_or(90);
            cmd_old_downloads(days, yes);
        }
        Some("trash") => {
            let paths: Vec<PathBuf> = pos.iter().skip(1).map(PathBuf::from).collect();
            if paths.is_empty() {
                eprintln!("usage: cleanly-rust trash <path>... --yes");
                std::process::exit(2);
            }
            if !yes {
                for p in &paths {
                    let verdict = match resolve_safe(p) {
                        Verdict::Ok(_) => "would trash",
                        Verdict::Blocked => "BLOCKED for safety",
                        Verdict::Gone => "already gone",
                    };
                    println!("{}: {}", verdict, p.display());
                }
                println!("Dry run. Add --yes to move to Trash.");
                return;
            }
            let (freed, removed, failed) = trash_paths(&paths);
            println!("Moved {} items ({}) to Trash, {} failed.", removed, human(freed), failed);
        }
        _ => usage(),
    }
}

// ---------------------------------------------------------------------------
// Tests — the original had none; a file-deleting tool must have them.
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn fake_home() -> PathBuf {
        if cfg!(windows) {
            PathBuf::from("C:\\Users\\bruce")
        } else {
            PathBuf::from("/home/bruce")
        }
    }

    #[test]
    fn home_itself_refused() {
        assert!(!is_safe_user_path_in(&fake_home(), &fake_home()));
    }

    #[test]
    fn protected_top_refused_but_contents_allowed() {
        let h = fake_home();
        assert!(!is_safe_user_path_in(&h.join("Documents"), &h));
        assert!(!is_safe_user_path_in(&h.join("Downloads"), &h));
        assert!(is_safe_user_path_in(&h.join("Documents/report.pdf"), &h));
        assert!(is_safe_user_path_in(&h.join("Downloads/installer.exe"), &h));
    }

    #[test]
    fn credential_stores_refused() {
        let h = fake_home();
        assert!(!is_safe_user_path_in(&h.join(".ssh"), &h));
        assert!(!is_safe_user_path_in(&h.join(".ssh/id_ed25519"), &h));
        assert!(!is_safe_user_path_in(&h.join(".gnupg/private-keys-v1.d/key"), &h));
    }

    #[test]
    fn outside_home_refused() {
        let h = fake_home();
        let outside = if cfg!(windows) { PathBuf::from("C:\\Windows\\System32\\evil.dll") } else { PathBuf::from("/etc/passwd") };
        assert!(!is_safe_user_path_in(&outside, &h));
        assert!(!is_safe_user_path_in(&h.join("../other/file.txt"), &h));
    }

    #[test]
    fn relative_and_unc_refused() {
        let h = fake_home();
        assert!(!is_safe_user_path_in(Path::new("relative/file.txt"), &h));
        assert!(!is_safe_user_path_in(Path::new("\\\\server\\share\\file.txt"), &h));
    }

    #[test]
    fn appdata_second_level_refused() {
        let h = fake_home();
        assert!(!is_safe_user_path_in(&h.join("AppData/Local"), &h));
        assert!(is_safe_user_path_in(&h.join("AppData/Local/Temp/junk.tmp"), &h));
    }

    #[test]
    fn human_format() {
        assert_eq!(human(0), "0 B");
        assert_eq!(human(1024), "1.0 KB");
        assert_eq!(human(1024 * 1024), "1.0 MB");
        assert_eq!(human(3 * 1024 * 1024 * 1024), "3.0 GB");
    }

    #[test]
    fn normalize_resolves_dotdot() {
        let p = if cfg!(windows) { PathBuf::from("C:\\Users\\bruce\\Documents\\..\\secret.txt") } else { PathBuf::from("/home/bruce/Documents/../secret.txt") };
        let n = normalize(&p);
        assert!(!n.to_string_lossy().contains(".."));
        assert!(n.ends_with("secret.txt"));
    }
}
