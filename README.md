# cleanly-rust

Personal Rust rewrite of a CCleaner + WinDirStat style disk cleaner,
inspired by auditing 0xCodez/cleanly (Electron). Written from scratch,
zero external crates, no network, no telemetry.

Binary size: ~470 KB (vs ~111 MB Electron portable).

## Commands

```
cleanly-rust scan                          junk categories + reclaimable size
cleanly-rust clean <id> [--yes]            clean one cache category (dry run default)
cleanly-rust space [path] [depth]          space map of a folder
cleanly-rust large [path] [minMB]          largest files
cleanly-rust duplicates [path] [minMB]     exact duplicate files
cleanly-rust old-downloads [days] [--yes]  old Downloads items -> Trash
cleanly-rust trash <path>... --yes         move paths to Trash/Recycle Bin (guarded)
```

## Safety model

- Scan first; deletion requires explicit `--yes`.
- Personal files always go to Trash/Recycle Bin (restorable).
- Permanent deletion only inside known cache/temp roots, only files >24h old.
- System folders, home root, protected top-level user folders
  (Documents/Desktop/Downloads/... as a whole), cloud-sync roots,
  credential stores (.ssh, .gnupg, keychains), UNC paths, alternate data
  streams, trailing-dot tricks, and symlinks/junctions are refused.
- Guard re-run on the canonical path before anything is touched.
- Unit tests cover the guards (`cargo test`).

## Build

```
cargo build --release
cargo build --release --target x86_64-pc-windows-gnu   # Windows .exe
```

## Not yet ported (v0.2 ideas)

- GUI (Tauri or egui) with bubble space map
- Startup manager + app uninstaller (Windows registry)
- Recycle Bin emptying, protection status check
- Parallel walker (rayon) for very large trees

## Signing (SignPath)

Windows builds are signed for free by the SignPath Foundation
(open-source code signing). The workflow in `.github/workflows/build.yml`
builds and tests the exe, then submits it to SignPath once these are set in
repo Settings -> Secrets and variables -> Actions:

- Variables: `SIGNPATH_ORGANIZATION_ID`, `SIGNPATH_PROJECT_SLUG`,
  `SIGNPATH_POLICY_SLUG`
- Secret: `SIGNPATH_API_TOKEN`

Until then the workflow still produces the unsigned artifact.
