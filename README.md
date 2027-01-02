# win-sweep

**A lightweight, safety-first Windows memory & storage monitor and AI coding-agent sprawl cleaner.**

- One PowerShell file, zero install, zero external modules (Windows PowerShell 5.1 / PowerShell 7).
- A Python standard-library reference core (`cleaner_core.py`) that runs anywhere and carries the same rules.
- Dry-run by default. Recycle Bin or reversible quarantine only. A hard `NEVER_TOUCH` list.
- A 12-line drop-in contract for `AGENTS.md` / `CLAUDE.md`, so the sprawl does not happen in the first place.
- **v0.2.0**: read-only `StorageMonitor v2.1`, `MemoryMonitor v1.2` (`MemoryTrend` / `Orphans`), `ArchiveVerify` (Drive ZIP/SHA-256 round-trip), `TempDryRun`, the `DiagOutputDir` bypass guard, and a windowless opt-in scheduled-task wrapper.
- **v0.3.0**: unified **`-Mode AgentSessions`** (Claude `\.claude\projects\*` + Codex `\.codex`, dry-run default, `-Apply` only, `-KeepDays`, `-ProjectFilter`, `-ArchiveTo <zip>` with SHA-256 verification before any deletion, `.chatgpt-projects` report-only, hard-protected `auth.json`/config/skills never opened), plus harvested telemetry: **Brave Service Worker Cache (>5 GiB warning)**, **VS Temp repeated installer folders (`REPEATED_EXTRACTION`)** in `Status`/`Scan`/`StorageMonitor`, and atomic writes that never leak `.tmp` files on a failed `[IO.File]::Replace`.
- **v0.4.0**: **`-Mode TempClean`** (dry-run default; `-Apply` recycles `>24h` `User Temp` candidates — `-TempMinAgeHours`/`-MinTempAgeHours`, 1h floor — targets `VS_INSTALLER`, `PYTEST_OF`, `VSCODE_STABLE_USER`, `PIP_NPM`, `TMP_NODE`, `OTHER`; guards `claude`/`pickle`, SSH, socket, auth, `DiagOutputDir`; a locked file is counted and skipped), **`-Mode Hygiene`** (Spotify `prefs` `.bak` + `storage.size=512` with `-Apply`; Brave Cache dirs over `-BraveMaxGB`; VS Temp repeated extraction over `-VSHygieneGiB` cause report; `-EmitScheduledTaskScript` prints an opt-in script — never registers), and **`-Mode RepoAudit`** (Documents `X` vs `X-main`/`X-Lab` + same-`origin` duplicates, protected repos e.g. `K-PoF RnE`, 100% report-only).
- **v0.5.0**: **strict `IN_USE_SKIPPED` default ON** for `TempClean` / `TempDryRun` (exclusive `FileStream` probe `Open`/`ReadWrite`/`Share.None` — sharing violation, access denied, enumeration failure or >2,000 files → `IN_USE_SKIPPED` (`PROTECTED_IN_USE`); one locked file locks the whole folder; no opt-out; re-probed right before the move), **`-Elevate`** (opt-in UAC relaunch, never automatic, `-Elevate` stripped) and **`-IncludeSystemTemp`** (exactly `%SystemRoot%\Temp`, Administrator only — non-admin → `skipped_requires_admin`; hard whitelist refuses `System32` and every other system path; `SoftwareDistribution\Download` never touched), plus **`-Mode WorkSweep`** (agent/project `work` folders: `work\packages`, old render cache files, old test `*.exe`; `outputs`/`output` and `.git`-root projects never touched; `source.pdf`-style names protected by `-ProtectSourcePdf` default ON; empty date folders report-only).
- **v0.5.0 fix (Q179)**: **`-Elevate` relaunch argument loss fixed** — the `Start-ElevatedSelf` helper read `$PSBoundParameters` inside a function (its own, always empty binding), so `-Mode`, `-IncludeSystemTemp`, `-Apply` and the rest were dropped and the elevated child opened default `Status`. The script now snapshots the script-level `$PSBoundParameters` (`$script:ScriptBoundParameters`) and the pure `Build-ElevateArgumentList` rebuilds the child command line (`-Command "& '<script>' ..."` with PowerShell-quoted literals, so `-ProtectSourcePdf:$false` survives; `-Elevate` stripped; `-NoExit` only for interactive runs; `Start-Process -WorkingDirectory` keeps the caller directory instead of `System32`). `TempClean` / `TempDryRun` text headers print `roots <a>, <b>` when `-IncludeSystemTemp` adds the Windows Temp root, and entries from that root carry a `[SYS]` tag.

- **v0.6.0**: **`-Mode VenvAudit`** (read-only `.venv` inventory — path, MB, `pyvenv.cfg` Python version, key packages `chess/pytest/numpy/pandas/scipy/torch/pymupdf/fitz/PIL/requests`, total MB, duplicate-package warnings; never starts the venv interpreter, never writes) and **cloud-synced folder warnings** — when the `WorkRoot` sits inside a cloud-synced folder (`Documents`, OneDrive, Dropbox, Google Drive, iCloud Drive), `WorkSweep` walks that folder read-only and reports `.git` / `target` / `node_modules` / `.venv` as `[REPORT_ONLY: SYNC_FOLDER_WARNING]` (`action=report_only`, `delete_candidate=false`, `severity` WARN at ≥100 MiB) — never a candidate, never deleted; `Status` prints the path-level `[SYNC_FOLDER]` note.
- **v0.7.0**: **`-Mode MemCheck`** (READ-ONLY RAM pressure: physical RAM used/free/total GB and %, Commit/Pagefile %, top 12 memory processes with name/PID/WS MB/private MB/command-line summary) plus report-only **`[DUPLICATE_WORKER]`** (same `auto_frontier.py` / `run_stockfish_todo.py` worker under 2+ PIDs) and **`[ORPHAN_ENGINE]`** (parentless `stockfish*`) alerts with one `Stop-Process -Id <PID>` hint — never kills. `Status` prints the same block. **WorkSweep** adds old orphan `*.tmp` (`*.engine.json.tmp`, `*.bin.tmp`) as recyclable `ORPHAN_TMP` candidates and reports `*.lock`/`*.lck`/`*.pid` as `[REPORT_ONLY: STALE_LOCK]` (dead PID or >60 min) and `.git` locks (`gc.log`/`gc.pid`/`index.lock`/`objects/pack/tmp_*`) as `[REPORT_ONLY: GIT_LOCK]` with the safe command `git -c gc.auto=0 pull` (report-only, never deleted).

> **v0.2.0 status — real Windows first run (2026-12-30, Windows 11, Windows PowerShell 5.1.26100).**
> The first real run (`-Mode Scan -Roots "$env:USERPROFILE\Downloads"`) passed: `98.2 GB · 399 files · 0.16s`. `-Mode Status` and `-Mode Memory` crashed with `System.ArgumentException: 인수 형식이 일치하지 않습니다` — that was PowerShell/PowerShell#27558 (`@(New-Object List[object])` in PS 5.1) and is fixed in `52f5421`; `Clean` now always prints a heading and a `No reclaimable candidates (0 B).` summary (`c79a40c`). Every mode is exercised on `windows-latest` with Windows PowerShell 5.1 by `.github/workflows/windows-ci.yml` → `scripts/ci-windows.ps1` (source of the workflow file: `scripts/windows-ci.workflow.yml`, because the app connection cannot push workflow files).

## The problem

Codex, Claude Code, Cursor, npm, uv and Cargo leave the same debris on every machine: a `node_modules/` per project, `target/`, `.venv/`, `__pycache__/`, orphan git worktrees, and `tmp_*` / `새 폴더` / `claude_tmp*` folders on the Desktop, in Downloads and in the home directory. They pile up quietly, and by the time the disk is full you no longer know which folder grew.

win-sweep answers two questions and then gets out of the way:

1. **What is using memory and disk right now, and what grew since yesterday?**
2. **Which junk is safe to remove — and can it be put back if I am wrong?**

## Safety contract (S1–S8)

| ID | Contract | Where it lives |
|---|---|---|
| **S1** | **Dry-run by default.** Nothing moves unless `-Apply` is given. `SupportsShouldProcess` + `-WhatIf` work everywhere. `Clean` always prints a heading and `No reclaimable candidates (0 B).` when nothing is eligible — it never finishes silently. | `Invoke-Clean` / `execute_clean(apply=False)` |
| **S2** | **Reversible moves only.** Default is the Windows Recycle Bin (`SendToRecycleBin`). `-QuarantineDir` moves into a dated folder with a `manifest.json`. Permanent delete needs `-Permanent -Apply -Force` **and** typing `DELETE`. The Python core has no permanent-delete mode at all. | `Send-ToRecycleBin`, `Invoke-Clean` / `execute_clean`, `recycle_fn` |
| **S3** | **Protected paths are never touched.** `Windows`, `Program Files*`, `ProgramData`, `$Recycle.Bin`, `AppData\Roaming`, `AppData\Local\Packages`, `.ssh/.gnupg/.aws/.azure/.kube`, `Documents/문서/Pictures/사진/Music/음악/Videos/동영상`, `OneDrive*`, any `.git` segment, and the standard temp roots (`AppData\Local\Temp`, `Windows\Temp`) themselves. | `Get-ProtectedReason` + `Test-SystemTempRoot` / `is_protected_path` + `is_system_temp_root` |
| **S3b** | **`DiagOutputDir` bypass sentinels are never touched.** An extension-less 0-byte file (for example `DiagOutputDir` or `RdClientAutoTrace`) is a deliberate user by-pass that stops Windows diagnostic trace folders from growing; it — and any folder that contains one — is `NEVER_TOUCH` with reason `DIAG_BYPASS_SENTINEL`. | `Test-DiagBypassFile` + `DiagBypass` map / `is_diag_bypass_file` |
| **S4** | **Allow-list only.** A folder becomes a candidate only if its name is on the allow-list (pure caches, rebuildable dependencies, temp dumps). Nested candidates collapse into the outermost one. | `$script:SafeCacheNames`, `$script:DepRules`, `$script:TempDirPattern` / same constants in Python |
| **S5** | **Nothing in use, nothing recent.** Newest mtime under `MinAgeHours` (default 24 h), a fresh lock file (`*.lock`, `*.lck`, `*.pid`, 60 min), a manual hold (`.win_sweep_hold`), or a running process whose command line mentions the path → blocked. Freshness is re-checked right before `-Apply` (`CHANGED_SINCE_SCAN`). | `Resolve-Candidate` steps 6–7, `Get-NewestTicks` / `classify_candidate` steps 6–7, `execute_clean` |
| **S6** | **git integrity.** If the enclosing repository is dirty, has unpushed commits (or no upstream but commits), has an `index.lock`, contains a git-tracked file inside the candidate, or git state cannot be read → `NEVER_TOUCH`. Broken/prunable worktrees are never deleted automatically: `ORPHAN_CLONE_CHECK` for manual review. | `Find-EnclosingRepo`, `Get-RepoState`, `Test-GitTracked` / `GitGuard` |
| **S7** | **`NEVER_TOUCH`, `ORPHAN_CLONE_CHECK` and `review` items are never moved.** `Clean` handles `action == recycle` only; `GenCommands` emits review-only commands for the rest. | `Invoke-Clean` filter, `Invoke-GenCommands` / `execute_clean` filter, `build_ps_commands` |
| **S8** | **Read-only monitors, audit and reversible.** `StorageMonitor`, `MemoryTrend`, `Orphans`, `ArchiveVerify` and `TempDryRun` never delete, move, kill or clean. Every Clean decision and action goes to a JSONL audit log (`%LOCALAPPDATA%\WinSweep\audit\audit-YYYY-MM-DD.jsonl`). Recycle Bin moves can be restored; quarantine keeps `manifest.json`; snapshot writes are atomic. | `Write-AuditEntry`, `Save-SweepSnapshot`, `Invoke-Clean` manifest / `save_snapshot`, `execute_clean` manifest |

Full guard order, classification matrix and snapshot schema: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).
Operating rules for agents working on this repository: [AGENTS.md](AGENTS.md).

## Quick start

### Windows — PowerShell (no install)

```powershell
# 1) Status: memory + free disk + last scan summary (no scan)
powershell -NoProfile -ExecutionPolicy Bypass -File .\win-sweep.ps1 -Mode Status

# 2) Memory detail / live watch (Ctrl+C to stop)
powershell -NoProfile -ExecutionPolicy Bypass -File .\win-sweep.ps1 -Mode Memory -Top 15
powershell -NoProfile -ExecutionPolicy Bypass -File .\win-sweep.ps1 -Mode Watch -Interval 2 -DurationSec 60

# 3) Scan + growth delta against the previous snapshot (first day has nothing to compare)
powershell -NoProfile -ExecutionPolicy Bypass -File .\win-sweep.ps1 -Mode Scan -Top 20

# 4) Cleanup dry-run (moves nothing; always prints a summary)
powershell -NoProfile -ExecutionPolicy Bypass -File .\win-sweep.ps1 -Mode Clean

# 5) Reviewable PowerShell commands (-WhatIf first) -> read, then run
powershell -NoProfile -ExecutionPolicy Bypass -File .\win-sweep.ps1 -Mode GenCommands -OutFile .\cleanup_commands.ps1

# 6) Apply for real: Recycle Bin (one ID at a time, or everything eligible); or a quarantine folder
powershell -NoProfile -ExecutionPolicy Bypass -File .\win-sweep.ps1 -Mode Clean -Apply -Id f_ab12cd34
powershell -NoProfile -ExecutionPolicy Bypass -File .\win-sweep.ps1 -Mode Clean -Apply
powershell -NoProfile -ExecutionPolicy Bypass -File .\win-sweep.ps1 -Mode Clean -Apply -QuarantineDir D:\WinSweepQuarantine

# 7) Permanent delete (not the default): requires -Apply -Force and typing DELETE
powershell -NoProfile -ExecutionPolicy Bypass -File .\win-sweep.ps1 -Mode Clean -Apply -Permanent -Force
```

### v0.2 read-only monitors

```powershell
# StorageMonitor v2.1 — Temp 2 GiB / growth 0.5 GiB / 30-day history / reparse-blocked / read-only
powershell -NoProfile -ExecutionPolicy Bypass -File .\win-sweep.ps1 -Mode StorageMonitor

# MemoryMonitor v1.2 — one 5-minute sample + leak trend (FirstGiB -> LastGiB -> DeltaGiB, 14-day JSONL)
powershell -NoProfile -ExecutionPolicy Bypass -File .\win-sweep.ps1 -Mode MemoryTrend

# Orphan processes (stockfish* flagged HIGH) — report only, never kills
powershell -NoProfile -ExecutionPolicy Bypass -File .\win-sweep.ps1 -Mode Orphans

# Safe Temp cleanup dry-run (classify only; DiagOutputDir bypass files protected)
powershell -NoProfile -ExecutionPolicy Bypass -File .\win-sweep.ps1 -Mode TempDryRun

# Retired folder archive round-trip: archive SHA-256, ZIP member sha256/bytes vs manifest, optional Drive copy
powershell -NoProfile -ExecutionPolicy Bypass -File .\win-sweep.ps1 -Mode ArchiveVerify -ArchiveDir "C:\Users\me\Downloads\Research-Retirement-20261223-112714" -DriveDir "G:\내 드라이브\CUBE-REV\...\Local_Workspace_Retirement_20261223-112714"

# Optional background tasks — NEVER registered automatically. Preview with -WhatIf first.
powershell -NoProfile -ExecutionPolicy Bypass -File .\win-sweep.ps1 -Mode StorageMonitor -InstallTask -WhatIf
powershell -NoProfile -ExecutionPolicy Bypass -File .\win-sweep.ps1 -Mode StorageMonitor -InstallTask
powershell -NoProfile -ExecutionPolicy Bypass -File .\win-sweep.ps1 -Mode MemoryTrend -InstallTask
powershell -NoProfile -ExecutionPolicy Bypass -File .\win-sweep.ps1 -Mode StorageMonitor -UninstallTask
powershell -NoProfile -ExecutionPolicy Bypass -File .\win-sweep.ps1 -Mode MemoryTrend -UninstallTask
```

Task transparency: `WinSweep-StorageMonitor` runs daily at 12:00 and `WinSweep-MemoryTrend` every 5 minutes through
`wscript.exe //B //NoLogo scripts\hidden-run.vbs <Mode> -Quiet` (no console window, no typing steal) with
`DisallowStartIfOnBatteries`, `StopIfGoingOnBatteries`, `StartWhenAvailable`, `IgnoreNew` and a 15-minute limit.
Logs live in `%LOCALAPPDATA%\WinSweep\monitor`. Remove a task with `-UninstallTask` or
`schtasks /Delete /TN "WinSweep-MemoryTrend" /F`.

### v0.3 AgentSessions (.claude / .codex session cleanup)

```powershell
# 1) DRY-RUN (default, deletes NOTHING) — Claude + Codex, keep sessions newer than 7 days
powershell -NoProfile -ExecutionPolicy Bypass -File C:\Users\kimwo\win-sweep\win-sweep.ps1 -Mode AgentSessions `
  -ClaudeRoot "C:\Users\kimwo\.claude" -CodexRoot "C:\Users\kimwo\.codex" -KeepDays 7

# 2) Structured JSON for review / automation
powershell -NoProfile -ExecutionPolicy Bypass -File C:\Users\kimwo\win-sweep\win-sweep.ps1 -Mode AgentSessions `
  -ClaudeRoot "C:\Users\kimwo\.claude" -CodexRoot "C:\Users\kimwo\.codex" -KeepDays 7 -Json

# 3) One provider only / Claude alias / project glob filter
powershell -NoProfile -ExecutionPolicy Bypass -File C:\Users\kimwo\win-sweep\win-sweep.ps1 -Mode ClaudeProjects
powershell -NoProfile -ExecutionPolicy Bypass -File C:\Users\kimwo\win-sweep\win-sweep.ps1 -Mode AgentSessions -Providers claude -ProjectFilter "*dispatch*"

# 4) REAL delete: archive to ZIP -> SHA-256 round-trip verify -> only then delete stale candidates
powershell -NoProfile -ExecutionPolicy Bypass -File C:\Users\kimwo\win-sweep\win-sweep.ps1 -Mode AgentSessions `
  -ClaudeRoot "C:\Users\kimwo\.claude" -CodexRoot "C:\Users\kimwo\.codex" -KeepDays 7 `
  -ArchiveTo "C:\Users\kimwo\AppData\Local\WinSweep\archives\agent-sessions.zip" -Apply
```

- **Claude** (`%USERPROFILE%\.claude\projects\<project>\`): targets stale `.jsonl` session transcripts and stale cache dirs (`cache`, `.cache`, `caches`, `__pycache__`, `.tmp`, `tmp`) only. HARD PROTECT: `CLAUDE.md`, `settings*.json`, memory files/dirs, and every session newer than `-KeepDays`.
- **Codex** (`%USERPROFILE%\.codex\`): safe stale targets `.tmp`, `archived_sessions`, `cache`, `sessions` (older than `-KeepDays`), `log`, `tmp` (older than `-KeepDays`).
- **REPORT-ONLY (never auto-deleted)**: `.chatgpt-projects` — top subfolders with file counts, MiB, latest write time.
- **HARD PROTECTED (never touched, never opened, never hashed)**: `packages`, `plugins`, `.sandbox-bin`, `.sandbox`, `.sandbox-secrets`, `sqlite`, `skills`, `memories`, `memories_v2`, `attachments`, `dictation-history`, `auth.json`, `config.toml`, `AGENTS.md`, `instructions.md`, `rules`.
- `-Apply` without `-ArchiveTo` deletes stale candidates directly; with `-ArchiveTo` the ZIP must verify (member bytes + SHA-256, archive SHA-256 reported) or nothing is deleted and exit code is 2. `-WhatIf` forces dry-run.

### Harvested highlights in Status / Scan (v0.3)

`-Mode Status` and `-Mode Scan` now print (and include in `-Json` under `highlights`):

- **Brave Service Worker Cache** — `%LOCALAPPDATA%\BraveSoftware\Brave-Browser\User Data\Default\Service Worker\CacheStorage` — `[SIZE_LIMIT WARNING]` when larger than `-BraveCacheWarnGiB` (default 5 GiB; also a `StorageMonitor` target).
- **VS Temp** — repeated Visual Studio installer extraction folders under `%TEMP%` — `[REPEATED_EXTRACTION WARNING]` when 2+ installer folders exist (`-VSTempWarnGiB` default 0.5 GiB also warns).

Atomic writes (`Write-TextFileAtomic`, snapshots, monitor status/history) now use a unique temp name and delete it in `finally` when `[IO.File]::Replace` fails — no `.tmp` leak (root cause found in `LEGACY_MONITORS_BACKUP_20261231`: MemoryMonitor left 76 `.tmp` files). `-TempRoot` / `-BraveUserData` override the folders for testing.

### v0.4 TempClean · Hygiene · RepoAudit — paste these 3 lines

```powershell
# 1) TempClean dry-run (default, deletes NOTHING): VS installer extracts, pytest-of-*, vscode-stable-user-*, pip-*/npm-*, .tmp/.node
powershell -NoProfile -ExecutionPolicy Bypass -File .\win-sweep.ps1 -Mode TempClean -TempMinAgeHours 24
# 2) Hygiene dry-run (default): Spotify prefs, Brave Cache dirs, VS Temp repeated extraction -> report
powershell -NoProfile -ExecutionPolicy Bypass -File .\win-sweep.ps1 -Mode Hygiene -BraveMaxGB 5 -VSHygieneGiB 2
# 3) RepoAudit (report only): Documents duplicate candidates + protected main repos
powershell -NoProfile -ExecutionPolicy Bypass -File .\win-sweep.ps1 -Mode RepoAudit -ProtectedRepo "K-PoF RnE"

# Apply (opt-in): Recycle Bin clean · Spotify prefs .bak+512 · opt-in scheduled-task script TEXT (never registered)
powershell -NoProfile -ExecutionPolicy Bypass -File .\win-sweep.ps1 -Mode TempClean -Apply
powershell -NoProfile -ExecutionPolicy Bypass -File .\win-sweep.ps1 -Mode Hygiene -Apply
powershell -NoProfile -ExecutionPolicy Bypass -File .\win-sweep.ps1 -Mode Hygiene -EmitScheduledTaskScript
```

- **TempClean** keeps every `TempDryRun` guard (`DiagOutputDir` bypass, `.win_sweep_hold`, sensitive files, fresh locks, reparse) and adds `claude`/`pickle` temp items (`PROTECTED_AGENT`), SSH agent sockets (`PROTECTED_SSH`), `*.sock` (`PROTECTED_SOCKET`), auth/token/credential temp items (`PROTECTED_AUTH`) and paths named by a running process command line (`ACTIVE_PROCESS`). Age must exceed `-MinTempAgeHours` (alias `-TempMinAgeHours`, default 24, clamped to a 1-hour floor). `-Apply` sends safe candidates to the **Recycle Bin** (default); `-Permanent` needs `-Apply -Force` plus typing `DELETE`; a locked item is counted (`locked_count`) and skipped — the sweep never aborts. JSONL audit rows use `action=tempclean`.
- **Hygiene**: Spotify `prefs` → `.bak` backup then `storage.size=512` (only with `-Apply`; 2026 clients may ignore the key). Brave Cache (`Service Worker\CacheStorage`, `Code Cache`, `GPUCache`, `Cache\Cache_Data`) over `-BraveMaxGB` (default 5) warns and says whether Brave is running — never kills Brave, never touches `Login Data`, `Cookies`, `Bookmarks`, `Extensions`. VS Temp installer folders over `-VSHygieneGiB` (default 2) print cause + recommended action. `-EmitScheduledTaskScript` only prints the script and its `schtasks /Create` line.
- **RepoAudit** is 100% report-only: protected repos (`-ProtectedRepo`, default `K-PoF RnE`) are flagged, similar names (`X` vs `X-main`, `X` vs `X-Lab`) and repos sharing one normalized `git remote get-url origin` are grouped. Nothing is deleted or moved.

### v0.5 IN_USE_SKIPPED + `-Elevate` / `-IncludeSystemTemp` · WorkSweep — paste these lines

```powershell
# 1) TempClean with opt-in UAC + Windows Temp (dry-run first; add -Apply to recycle - Recycle Bin default)
powershell -NoProfile -ExecutionPolicy Bypass -File .\win-sweep.ps1 -Mode TempClean -Elevate -IncludeSystemTemp
powershell -NoProfile -ExecutionPolicy Bypass -File .\win-sweep.ps1 -Mode TempClean -Elevate -IncludeSystemTemp -Apply
# 2) WorkSweep (dry-run default; outputs/ never touched; add -Apply to recycle - Recycle Bin default)
powershell -NoProfile -ExecutionPolicy Bypass -File .\win-sweep.ps1 -Mode WorkSweep -WorkRoot "C:\Users\kimwo\Documents\Codex"
powershell -NoProfile -ExecutionPolicy Bypass -File .\win-sweep.ps1 -Mode WorkSweep -WorkRoot "C:\Users\kimwo\Documents\Codex" -Apply
```

- **IN_USE_SKIPPED (default ON, no opt-out)** — shared by `TempClean`, `TempDryRun` and `WorkSweep`. Every would-be candidate is opened with `FileStream.Open(Open, ReadWrite, FileShare.None)` and closed at once (content, mtime and attributes are never written). Sharing violation (`0x80070020`/`0x80070021`), access denied, any other probe error, enumeration failure or more than **2,000 files** inside a folder → `IN_USE_SKIPPED` with reason `PROTECTED_IN_USE`, **0 moves** for it. A folder candidate is skipped **as a whole** when even one child file is in use. The same probe runs again right before `-Apply` moves an item. Existing guards (`ACTIVE_PROCESS`, `DiagOutputDir`, hold, sensitive, fresh lock, reparse, `claude`/`pickle`, SSH, socket, auth) all stay. The Python core matches: `execute_temp_clean` re-probes with `probe_dir_in_use`/`probe_file_in_use` (injectable `in_use_probe`) before each move and records `status=in_use_skipped`, `reason=PROTECTED_IN_USE`.
- **`-Elevate`** (switch, default off) — only when the current session is not Administrator, re-launches this script through `Start-Process -Verb RunAs -WorkingDirectory <caller dir>` with the original arguments rebuilt by `Build-ElevateArgumentList` from the script-level `$PSBoundParameters` snapshot (`-Command "& '<script>' ..."`, PowerShell-quoted literals, `-ProtectSourcePdf:$false` preserved), `-Elevate` stripped (no loop) and `-NoExit` for interactive runs so the results stay on screen. Never elevates unless the switch is given; dry-run stays read-only without it.
- **`-IncludeSystemTemp`** (switch, default off) — adds **exactly `%SystemRoot%\Temp`** (normally `C:\Windows\Temp`) to the sweep, with the same 24h+ age floor, the same guards, the same `IN_USE_SKIPPED` probe and the same Recycle Bin default (`-Permanent` needs `-Apply -Force` + typing `DELETE`). Non-Administrator: no crash — the root is skipped as `skipped_requires_admin` (`[SKIPPED_REQUIRES_ADMIN] ADMIN_REQUIRED: rerun with -Elevate ...`). `C:\Windows\System32`, `Program Files`, `ProgramData` and any other Windows system path are refused outright (even in dry-run). `SoftwareDistribution\Download` is **never** touched (unsafe without stopping the Windows Update service). Text output lists both roots in the header (`roots <user temp>, <Windows Temp>`) and tags every Windows Temp entry with `[SYS]`.
- **WorkSweep** (`-WorkRoot`, default `C:\Users\kimwo\Documents\Codex`; `-WorkMinAgeDays 7`, 1-day floor; `-ProtectSourcePdf` ON by default) — scans every `work` folder under the root: **`work\packages`** (folder, target `PACKAGES`), old **test `*.exe`** anywhere under `work` (`TEST_EXE`, e.g. `work\readability-check\*.exe`), and old **render cache** `.png/.jpg/.jpeg/.webp/.bmp/.gif/.tif/.tiff/.pdf/.svg` files (`RENDER_CACHE`). Never touched: any `outputs`/`output` folder (checked by path segment, anywhere), any project whose parent chain holds `.git` (reported as `PROTECTED_GIT_REPO`, report-only), never walked: dependency/build dirs inside a work tree — `node_modules`, `.venv`, `venv`, `target`, `__pycache__` (`$script:WorkWalkPrune` / `_WORK_WALK_PRUNE`) — and the work-tree data folders `acquire`, `examples`, `movies` (`$script:WorkDataDirs` / `_WORK_DATA_DIRS`; work-tree file walk only, so the root walk still descends into a folder with these names to find its `work` folder) — their real assets are never `RENDER_CACHE`/`TEST_EXE` candidates; source-like names (`source.pdf`, `original.*`, `input*`, `raw*` → `PROTECTED_SOURCE`; disable only in-session with `-ProtectSourcePdf:$false` — `powershell -Command "& '.\win-sweep.ps1' -Mode WorkSweep -ProtectSourcePdf:$false"`, because `-File` does not accept `-Switch:$false`), and `IN_USE_SKIPPED` (whole folder for `work\packages`). Empty `YYYY-MM-DD` date folders are reported only (`REPORT_ONLY: EMPTY_DATE_DIR`). Dry-run default; `-Apply` recycles (Recycle Bin default); `-Permanent` needs `-Apply -Force` plus typing `DELETE`.

### v0.6 VenvAudit + cloud-synced folder warnings — paste these lines

```powershell
# 1) Read-only .venv inventory (path, MB, Python version, key packages, duplicates) — deletes NOTHING
powershell -NoProfile -ExecutionPolicy Bypass -File .\win-sweep.ps1 -Mode VenvAudit
powershell -NoProfile -ExecutionPolicy Bypass -File .\win-sweep.ps1 -Mode VenvAudit -VenvRoots "$env:USERPROFILE\Documents" -Json
# 2) WorkSweep dry-run inside Documents also lists .git / target / node_modules / .venv as SYNC_FOLDER_WARNING (report only)
powershell -NoProfile -ExecutionPolicy Bypass -File .\win-sweep.ps1 -Mode WorkSweep -WorkRoot "$env:USERPROFILE\Documents\Codex"
```

- **VenvAudit** finds folders that hold `Scripts\python.exe` (or `bin/python`) / `pyvenv.cfg` under `-VenvRoots` (default: `Documents` plus `.venvs` when it exists; `-VenvMaxDepth 4`), sizes the whole folder, reads `version` / `version_info` from `pyvenv.cfg` (no interpreter is started) and matches the key packages by `site-packages` folder / dist-info name. Duplicate packages across venvs and the multi-venv total print as `!` warnings. READ-ONLY.
- **Cloud-synced folder warnings**: a WorkRoot under `Documents`, OneDrive, Dropbox, Google Drive or iCloud Drive makes WorkSweep walk that synced folder read-only for `.git` / `target` / `node_modules` / `.venv` (`[SYNC_FOLDER]` + `[REPORT_ONLY: SYNC_FOLDER_WARNING]`; JSON `sync_root`, `sync_marker`, `sync_warnings`, `sync_warning_count`, `sync_warning_bytes`; `severity` WARN at ≥100 MiB, top 25 by size). `Status` prints the same path-level note (`i [SYNC_FOLDER]`, JSON `sync_folder`). These entries are never candidates and `-Apply` never touches them.

### v0.7 MemCheck + orphan tmp/stale lock/git lock audits — paste these lines

```powershell
# 1) READ-ONLY RAM pressure: RAM/Commit GB %, top 12 with cmdline, duplicate workers + orphan engines
powershell -NoProfile -ExecutionPolicy Bypass -File .\win-sweep.ps1 -Mode MemCheck
powershell -NoProfile -ExecutionPolicy Bypass -File .\win-sweep.ps1 -Mode MemCheck -Json
# 2) Status shows the same MemCheck block
powershell -NoProfile -ExecutionPolicy Bypass -File .\win-sweep.ps1 -Mode Status
# 3) WorkSweep dry-run: orphan *.tmp candidates + report-only stale locks and .git lock diagnostics
powershell -NoProfile -ExecutionPolicy Bypass -File .\win-sweep.ps1 -Mode WorkSweep -WorkRoot "C:\Users\kimwo\Documents\Codex"
# 4) Recycle only safe ORPHAN_TMP candidates (locks are never deleted)
powershell -NoProfile -ExecutionPolicy Bypass -File .\win-sweep.ps1 -Mode WorkSweep -WorkRoot "C:\Users\kimwo\Documents\Codex" -Apply
```

- **MemCheck** (100% READ-ONLY): physical RAM (used/free/total GB and %), Commit/Pagefile % (`commit_mb`/`commit_limit_mb`), top 12 processes (name, PID, WS MB, private MB, command-line summary) and report-only alerts — `[DUPLICATE_WORKER]` (same `auto_frontier.py` or `run_stockfish_todo.py` under 2+ PIDs) and `[ORPHAN_ENGINE]` (parentless `stockfish*`); each alert prints one `Stop-Process -Id <PID>` hint for you to choose. It never kills a process. JSON fields: `ram`, `commit`, `top_processes`, `duplicate_workers`, `orphan_engines`, `alerts`, `note`. `Status` prints the same block (`memcheck` in JSON).
- **WorkSweep v0.7**: old orphan `*.tmp` files under `work` (e.g. `*.engine.json.tmp`, `*.bin.tmp`) become `ORPHAN_TMP` candidates (dry-run default; `-Apply` recycles; source-like names stay `PROTECTED_SOURCE`). `*.lock`/`*.lck`/`*.pid` files are `[REPORT_ONLY: STALE_LOCK]` (recorded PID is dead or mtime > 60 min; JSON `stale_locks`, never candidates, never deleted). `.git` lock findings are `[REPORT_ONLY: GIT_LOCK]` (`gc.log`, `gc.pid`, `index.lock`, `objects/pack/tmp_*`; JSON `git_diagnostics`; safe advice `git -c gc.auto=0 pull`).

### Any OS — Python 3.10+ reference core (no dependencies)

```bash
python3 -B -m unittest -v test_cleaner_core.py          # 193 tests
python3 -B benchmark_cleaner.py                          # synthetic benchmark (temp tree removed on exit)

python3 -B cleaner_core.py scan --root ~/Projects --snapshot-dir ~/.win_sweep/snapshots
python3 -B cleaner_core.py clean --root ~/Projects                      # dry-run
python3 -B cleaner_core.py clean --root ~/Projects --apply --quarantine-dir /tmp/quarantine
python3 -B cleaner_core.py gen-cmds --root ~/Projects --out cleanup_commands.ps1
python3 -B cleaner_core.py delta --before a.json --after b.json
python3 -B cleaner_core.py memory --file memory.json
python3 -B cleaner_core.py duplicates --root ~/Projects --min-mb 100

python3 -B cleaner_core.py storage-monitor --history ~/.win_sweep/storage-history.jsonl
python3 -B cleaner_core.py memory-trend --samples ~/.win_sweep/memory-samples.jsonl
python3 -B cleaner_core.py orphans --file processes.json
python3 -B cleaner_core.py archive-verify --bundle <bundle-dir> [--drive <drive-copy-dir>]
python3 -B cleaner_core.py temp-dryrun --temp-root /tmp

# v0.3 AgentSessions (dry-run default; --apply deletes, --archive-to verifies SHA-256 first)
python3 -B cleaner_core.py agent-sessions --claude-root ~/.claude --codex-root ~/.codex --keep-days 7 --json
python3 -B cleaner_core.py agent-sessions --providers claude --project-filter "*dispatch*"
python3 -B cleaner_core.py agent-sessions --apply --archive-to /tmp/agent-sessions.zip --json
python3 -B cleaner_core.py highlights --temp-root /tmp --json   # Brave SW Cache + VS Temp
python3 -B cleaner_core.py temp-clean --temp-root /tmp --json            # v0.4 TempClean plan (dry-run)
python3 -B cleaner_core.py hygiene --apply --json                        # v0.4 Spotify prefs .bak+512 (Brave/VS report only)
python3 -B cleaner_core.py hygiene --emit-scheduled-task-script          # opt-in script text only
python3 -B cleaner_core.py repo-audit --documents-root ~/Documents --json  # v0.4 report-only duplicates
python3 -B cleaner_core.py work-sweep --work-root ~/Documents/Codex --json  # v0.5 WorkSweep plan (dry-run)
python3 -B cleaner_core.py venv-audit --root ~/Documents --json          # v0.6 read-only .venv inventory
python3 -B cleaner_core.py memcheck --file memcheck.json --json          # v0.7 read-only RAM/worker/engine report
```

## Modes (`win-sweep.ps1`)

| Mode | What it does |
|---|---|
| `Status` (default) | Memory summary, MemCheck block (top 12 processes with command line + `[DUPLICATE_WORKER]` / `[ORPHAN_ENGINE]` alerts), free disk space, last scan summary. |
| `Memory` | RAM, commit, top processes, per-name group totals, warnings (`-Json` for structured output). |
| `MemCheck` | v0.7 READ-ONLY RAM pressure: RAM used/free/total GB and %, Commit/Pagefile %, top 12 processes (name, PID, WS MB, private MB, command-line summary), `[DUPLICATE_WORKER]` (`auto_frontier.py`/`run_stockfish_todo.py` under 2+ PIDs) and `[ORPHAN_ENGINE]` (parentless `stockfish*`) reports with one `Stop-Process -Id <PID>` hint — never kills (`-Json` included). |
| `Watch` | Refreshes memory + disk every `-Interval` seconds (`-DurationSec 0` = until Ctrl+C). |
| `Scan` | One-pass folder size scan, classification, atomic snapshot, growth delta against the previous snapshot. |
| `Clean` | Dry-run by default. `-Apply` moves recyclable items to the Recycle Bin, or to `-QuarantineDir`. |
| `GenCommands` | Writes a reviewable PowerShell bundle per finding — `-WhatIf` preview first, never a permanent delete. |
| `StorageMonitor` | v0.2 read-only StorageMonitor v2.1: 20 targets (Temp 2 GiB, CrashDumps, Visual Studio Installer, notion-updater, Spotify\Data, Google DriveFS, Ollama, WSL vhdx, uv/pip/cargo/npm, actions-runner, LucasChessR, …), SIZE_LIMIT / RAPID_GROWTH (0.5 GiB) / LOW_DISK alerts, 30-day JSONL history, reparse-point-blocked measurement. `-InstallTask` / `-UninstallTask` opt-in. |
| `MemoryTrend` | v0.2 MemoryMonitor v1.2: appends one sample (5-minute cadence by task) to 14-day JSONL, per-boot-session baseline, pid+start-time identity (PID reuse safe), group table `FirstGiB → LastGiB → DeltaGiB`, handle/thread growth alerts, ≥80 % RAM cause report. `-InstallTask` / `-UninstallTask` opt-in. |
| `Orphans` | v0.2 orphan process report (parent PID gone; `stockfish*` flagged HIGH). Report only — never kills. |
| `ArchiveVerify` | v0.2 retired-folder archive verifier: `SHA256.txt` archive hash, ZIP member SHA-256/bytes against `FileManifest-SHA256.csv` (tar.gz: archive hash + member list), optional `-DriveDir` copy parity. Exit code 2 on FAIL. Read-only. |
| `TempDryRun` | v0.2 safe Temp cleanup dry-run: classifies top-level entries (`CANDIDATE` / `RECENT` / `PROTECTED_DIAG_BYPASS` / `PROTECTED_HOLD` / `PROTECTED_SENSITIVE` / `ACTIVE_LOCK` / `IN_USE_SKIPPED` / `REPARSE_SKIPPED`). v0.5: locked/denied entries are `IN_USE_SKIPPED` (`PROTECTED_IN_USE`). Never deletes. |
| `AgentSessions` | v0.3 Claude + Codex session cleanup. **DRY-RUN default**; `-Apply` deletes only stale candidates (`-KeepDays 7` default), `-ArchiveTo <zip>` creates + SHA-256-verifies a ZIP before deleting. `.chatgpt-projects` is report-only; `auth.json`, config, skills, memories, rules are hard-protected and never opened. |
| `ClaudeProjects` | v0.3 alias for `-Mode AgentSessions -Providers claude`. |
| `TempClean` | v0.4 safe `User Temp` cleaner. **DRY-RUN default**; `-Apply` recycles safe candidates (Recycle Bin default, `-Permanent -Apply -Force` + typing `DELETE`). Targets `VS_INSTALLER` / `PYTEST_OF` / `VSCODE_STABLE_USER` / `PIP_NPM` / `TMP_NODE` / `OTHER`; `>24h` (`-MinTempAgeHours`, alias `-TempMinAgeHours`, floor 1h); protects `DiagOutputDir`, hold, sensitive, fresh lock, `claude`/`pickle`, SSH, socket, auth, active-process paths; v0.5 strict **`IN_USE_SKIPPED`** (whole-folder skip, re-probed before move), **`-Elevate`** opt-in UAC, **`-IncludeSystemTemp`** (`%SystemRoot%\Temp` only, admin only, `skipped_requires_admin` otherwise, hard whitelist refuses System32 etc.). |
| `WorkSweep` | v0.5 agent/project `work` folder sweep (`-WorkRoot`, default `C:\Users\kimwo\Documents\Codex`; `-WorkMinAgeDays 7`, floor 1d; `-ProtectSourcePdf` ON). Targets `PACKAGES` (`work\packages`), `TEST_EXE` (old `*.exe` under `work`), `RENDER_CACHE` (old `.png/.jpg/.pdf/...` under `work`). **DRY-RUN default**; `-Apply` recycles (Recycle Bin default; `-Permanent` needs `-Apply -Force` + `DELETE`). Never touches `outputs`/`output`, `.git`-root projects (`PROTECTED_GIT_REPO`), source names (`PROTECTED_SOURCE`), or `IN_USE_SKIPPED`; empty date folders report-only. v0.7 adds old orphan `*.tmp` (`*.engine.json.tmp`, `*.bin.tmp`) as recyclable `ORPHAN_TMP` candidates and report-only `STALE_LOCK` (dead PID or >60 min) and `GIT_LOCK` (`gc.log`/`gc.pid`/`index.lock`/`objects/pack/tmp_*`, advice `git -c gc.auto=0 pull`) diagnostics. A WorkRoot inside a cloud-synced folder adds report-only `SYNC_FOLDER_WARNING` entries (`.git`/`target`/`node_modules`/`.venv`, never candidates). |
| `VenvAudit` | v0.6 read-only `.venv` inventory (`-VenvRoots`, default `Documents` + `.venvs`; `-VenvMaxDepth 4`): folder path, MB, `pyvenv.cfg` Python version, key packages (`chess/pytest/numpy/pandas/scipy/torch/pymupdf/fitz/PIL/requests`), total MB, duplicate-package warnings (`-Json` included). Never starts the venv interpreter; never creates, moves or deletes. |
| `Hygiene` | v0.4 recurrence prevention. DRY-RUN default; `-Apply` backs up Spotify `prefs` (`.bak`) and sets `storage.size=512`. Brave Cache (`CacheStorage`, `Code Cache`, `GPUCache`, `Cache\Cache_Data`) over `-BraveMaxGB` (5) → warn + running check (no kill, no login/cookie/bookmark/extension touch). VS Temp > `-VSHygieneGiB` (2) → cause + recommendation. `-EmitScheduledTaskScript` emits script text only. |
| `RepoAudit` | v0.4 `Documents` audit, 100% report-only: protected repos (`-ProtectedRepo`, default `K-PoF RnE`), similar names (`X` vs `X-main`/`X-Lab`) and same-`origin` git remotes are reported as duplicate candidates. Deletes nothing. |

New v0.2 parameters: `-MonitorDir` (default `%LOCALAPPDATA%\WinSweep\monitor`), `-ArchiveDir`, `-DriveDir`, `-TempRoot`,
`-TempLimitGiB 2.0`, `-GrowthLimitGiB 0.5`, `-RetentionDays 30`, `-MemoryRetentionDays 14`, `-LowDiskFreeGiB 100`,
`-HighMemoryPercent 80`, `-MinTempAgeHours 24`, `-Quiet`, `-InstallTask`, `-UninstallTask`.
v0.3 parameters: `-Providers claude,codex`, `-ProjectFilter <glob>`, `-KeepDays 7`, `-ArchiveTo <zip>`, `-ClaudeRoot`,
`-CodexRoot`, `-BraveUserData`, `-BraveCacheWarnGiB 5.0`, `-VSTempWarnGiB 0.5`.
v0.4 parameters: `-SpotifyPrefsPath`, `-DocumentsRoot`, `-ProtectedRepo` (default `K-PoF RnE`), `-BraveMaxGB 5.0`, `-VSHygieneGiB 2.0`, `-EmitScheduledTaskScript`; `-MinTempAgeHours` also accepts the alias `-TempMinAgeHours` (floor 1h).
v0.5 parameters: `-Elevate`, `-IncludeSystemTemp`, `-WorkRoot` (default `C:\Users\kimwo\Documents\Codex`), `-WorkMinAgeDays 7` (floor 1d), `-ProtectSourcePdf` (ON by default; `-ProtectSourcePdf:$false` disables).
v0.6 parameters: `-VenvRoots` (string[], default `Documents` + `.venvs`), `-VenvMaxDepth 4`.

Memory alert thresholds (`win-sweep.ps1` `Resolve-MemoryAlerts` ≡ `cleaner_core.py analyze_memory_snapshot`):
`CRITICAL` only when RAM used ≥ 85% (`-CritUsedPercent`) or free < 4 GiB (`-CritFreeGiB`); `WARN` when used ≥ 70%
(`-WarnUsedPercent`) or free < 8 GiB (`-WarnFreeGiB`) or any alert is present; `OK` otherwise. `Memory Compression`
is informational `Kernel Compression`, never `RUNAWAY_PROCESS`. Commit usage % is shown when readable.

## Drop-in 12-line contract for `AGENTS.md` / `CLAUDE.md`

Paste the same block into both (project root, or `~/.codex/AGENTS.md` / `~/.claude/CLAUDE.md` globally). Placement notes and rationale: [AGENT_CLEANUP_SNIPPET.md](AGENT_CLEANUP_SNIPPET.md).

```markdown
## Scratch & Cleanup Contract (Hard Rule - applies to every task)
1. Create temporary files only under `.scratch/<task-id>_<YYYYMMDD>/` in the repo root, or `$env:TEMP\agent_<task-id>\` outside a repo. Never create new folders in Home, Desktop, Downloads or the repo root.
2. Print the target path before writing, reuse an existing folder or file, and move with `Move-Item -LiteralPath` instead of copying.
3. Never leave folders or files named `tmp*`, `temp*`, `output*`, `dump*`, `backup*`, `new*`, `scratch*` in the repo root, Home, Desktop or Downloads.
4. Read-only: `.git/`, `.env*`, lock files, `node_modules/`, `.venv/`, `target/`, and user documents (Documents, Pictures, ...). Never modify or delete them.
5. Delete only inside the `.scratch/<task-id>_<YYYYMMDD>/` folder you created in this task, using `-LiteralPath`. No `rm -rf` / `Remove-Item -Recurse` anywhere else.
6. Delete generated files, caches and downloads of 20 MB or more as soon as verification finishes, and report the path and the space reclaimed.
7. If a command fails or is retried, clean up the partial output first, then run it again.
8. When the destination is ambiguous, do not invent a new top-level folder: propose the path and ask first.
9. Before finishing, check `git status --short` and `.scratch/` leftovers, and delete the temporary folders you created.
10. Keep outputs of 20 MB or more outside tracked folders (`src/`, `docs/`) and never commit while temporary patterns are missing from `.gitignore`.
Clean up the paths, caches and intermediate output you created before you leave.
```

`win-sweep.ps1 -Mode Scan` flags leftovers that break those rules (`tmp*`, `새 폴더`, `claude_tmp*`) as `STALE_WORKTREE_OR_TMP` Recycle Bin candidates.

## First run on Windows (safe order)

1. `-Mode Status` — confirm the script parses and runs.
2. `-Mode Scan -Roots "<small test folder>" -Top 20` — check the classification on something disposable.
3. `-Mode Memory -Top 10` — confirm the CIM counters return numbers.
4. `-Mode Clean -Roots "<small test folder>"` — dry-run only; confirm the plan.
5. `-Mode GenCommands -Roots "<small test folder>" -OutFile .\cleanup_commands.ps1` — read the bundle; run a `-WhatIf` line.
6. Only after that, widen to the default `%USERPROFILE%`, and apply one `-Id` at a time before a full `-Apply`.
7. Do not use `-Permanent` during bring-up. The Recycle Bin and quarantine are reversible; permanent delete is not.
8. Run the v0.2 read-only modes (`StorageMonitor`, `MemoryTrend`, `Orphans`, `TempDryRun`) any time — they never change anything.

## What win-sweep will never do

- Move or delete anything without `-Apply`.
- Touch protected paths, `.git`, `.env*`, keys, databases, user documents, OneDrive folders or `DiagOutputDir` bypass sentinels.
- Delete a cache inside a dirty or unpushed repository, or anything modified in the last 24 hours.
- Kill processes (it reports PIDs instead), run `wsl --shutdown` for you, or force-clean memory (it suggests it).
- Delete anything in `TempDryRun`, modify anything in `ArchiveVerify`, or delete Google DriveFS cache (it may hold files not yet uploaded).
- Register a scheduled task automatically (only an explicit `-InstallTask` does, and `-UninstallTask` reverses it).
- Generate a permanent-delete command in `GenCommands`.

## Repository layout

```text
win-sweep.ps1                    Windows tool: Status / Memory / Watch / Scan / Clean / GenCommands + v0.2 StorageMonitor / MemoryTrend / Orphans / ArchiveVerify / TempDryRun + v0.3 AgentSessions + v0.4 TempClean / Hygiene / RepoAudit + v0.5 WorkSweep + v0.6 VenvAudit + v0.7 MemCheck (UTF-8 BOM + CRLF)
cleaner_core.py                  Python reference core + CLI (same rules as the script, testable anywhere)
test_cleaner_core.py             unittest suite (193 tests; real temp files and real git repositories)
benchmark_cleaner.py             synthetic "messy laptop" benchmark (builds, measures, removes its temp tree)
scripts/ci-windows.ps1           Windows CI driver (PowerShell 5.1 child processes + Python unittest)
scripts/hidden-run.vbs           windowless launcher for the opt-in scheduled tasks
scripts/windows-ci.workflow.yml  canonical source of .github/workflows/windows-ci.yml (owner creates it once on GitHub web)
docs/ARCHITECTURE.md             design, guard order, classification matrix, snapshot schema, verification matrix
AGENTS.md                        operating rules + shared harness pointers (dispatch-hub @ 3723ddd)
AGENT_CLEANUP_SNIPPET.md         12-line drop-in contract for AGENTS.md / CLAUDE.md
LICENSE                          MIT
```

## Tests and verification

| Check | Result |
|---|---|
| `python3 -B -m unittest -v test_cleaner_core.py` | **193 / 193 passing** (v0.1–v0.7; 9 TempClean + 6 TempClean v0.5 in-use + 8 Hygiene + 4 RepoAudit + 12 WorkSweep + 3 VenvAudit + 4 SyncFolderWarning + 3 MemCheck + 2 MemCheck report/CLI + 3 StaleLock + 3 WorkSweepV07, plus apply-time IN_USE re-probe, Q454 root-itself/sibling-prefix and data-dir hardening tests) |
| `python3 -B benchmark_cleaner.py` | 18,152 files · 1,014 folders · 100.1 MB → ~0.08 s scan, 92.8 MB reclaimable, temp tree removed |
| `win-sweep.ps1` on Windows 11 / Windows PowerShell 5.1 (2026-12-30, first run) | `Scan` OK (`98.2 GB · 399 files · 0.16s`); `Status`/`Memory` `ArgumentException` root cause PowerShell#27558 → fixed; `Clean` heading + empty-result summary added |
| `.github/workflows/windows-ci.yml` (windows-latest, PowerShell 5.1 + Python) | runs `scripts/ci-windows.ps1`: parse check, Status, Memory, Memory -Json, Scan ×2, Clean dry-run, GenCommands, Clean empty-result, Watch, StorageMonitor ×2, TempDryRun, MemoryTrend ×2, Orphans, hidden-run.vbs, InstallTask -WhatIf, ArchiveVerify PASS + tampered FAIL, AgentSessions ×8, TempClean ×6 (guards, 1h floor, Recycle Bin apply, audit jsonl), TempClean v0.5 ×5 (locked file, locked folder, IncludeSystemTemp non-admin, hard whitelist, -Elevate), WorkSweep ×4 (dry-run protections, guards, Recycle Bin apply), Elevate Q179 ×6 (arg builder unit, roots label + [SYS] helpers, non-admin simulation, relaunch round-trip ×2, IncludeSystemTemp admin header), Hygiene ×5 (.bak apply, opt-in script text only), RepoAudit ×3 (protected/SIMILAR_NAME/SAME_REMOTE), VenvAudit ×3 (fixture, -Json read-only, text), sync-folder ×2 (WorkSweep report-only warnings, Status note), MemCheck ×2 (text/JSON/Status, worker matcher), WorkSweep v0.7 ×3 (fixture, dry-run ORPHAN_TMP/stale/git locks, apply), Python unittest, py_compile — 75/75 PASS |

## License

MIT — see [LICENSE](LICENSE).
