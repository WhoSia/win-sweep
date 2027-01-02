# AGENTS.md — `WhoSia/win-sweep`

Operating rules for every agent (Claude, Codex, GPT, Gemini, local models, humans) working in this repository.

## What this repository is

- `win-sweep.ps1` — single-file Windows tool, Windows PowerShell 5.1+ / PowerShell 7+, zero external modules.
  Modes: `Status`, `Memory`, `Scan`, `Clean`, `Watch`, `GenCommands`, v0.2 `StorageMonitor`, `MemoryTrend`, `Orphans`, `ArchiveVerify`, `TempDryRun`, v0.3 `AgentSessions` (alias `ClaudeProjects`), v0.4 `TempClean`, `Hygiene`, `RepoAudit`, v0.5 `WorkSweep`, v0.6 `VenvAudit`, and v0.7 `MemCheck` (plus the `-Elevate` / `-IncludeSystemTemp` opt-ins for TempClean/TempDryRun).
- `cleaner_core.py` — Python 3.10+ standard-library reference core with the same classification and safety rules; `test_cleaner_core.py` is its unittest suite.
- `scripts/ci-windows.ps1` — Windows CI driver (runs every mode in a fresh `powershell.exe` 5.1 child on `windows-latest` + Python unittest).
- `scripts/hidden-run.vbs` — windowless launcher used only by the opt-in `-InstallTask` scheduled tasks.
- `README.md` holds the current state only; `docs/ARCHITECTURE.md` holds guard order, classification matrix, snapshot schema and the verification matrix.

## Shared harness pointers — `dispatch-hub @ 3723ddd`

The cross-repository harness lives in `WhoSia/dispatch-hub` at commit `3723ddd8a2edf88f07a77cda168be15a8673e649`.
Read ONLY the rule slice that matches the task through `HARNESS_INDEX.json` (`routes` → files); never dump whole packs into context.

- Index: <https://github.com/WhoSia/dispatch-hub/blob/3723ddd/rules/HARNESS_INDEX.json>
- Start-of-task checklist: <https://github.com/WhoSia/dispatch-hub/blob/3723ddd/rules/ANTI_SKIP_CHECKLIST_V1.md>
- **Harness Pack v3** — `GIT_BRANCH_POLICY_V1.json`, `GITHUB_IDENTITY_WHOSIA_V1.json`, `WINDOWS_BAT_PS1_HYGIENE_V1.json`, `SCAN_OCR_AND_CURRICULUM_V1.json`, `CSAT_DIGITIZATION_PIPELINE_V1.json`, `CROSS_MODEL_REVIEW_VERIFY_V1.json`, `DRIVE_BACKUP_AND_ARCHIVE_SAFETY_V1.json`, `TASK_ENVELOPE_V1.json` — <https://github.com/WhoSia/dispatch-hub/tree/3723ddd/rules>
- **Harness Pack v4** (`pickle_only: false`) — `KNOWLEDGE_LOOP_V1.json`, `SLOP_GATE_PARITY_V1.json`, `ARCHIVE_BEFORE_RETIRE_V1.json`, `DESIGN_ANTI_BUSY_V1.json`, `SHORTS_SEASON_3EP_V1.json`
- **Harness Pack v5** — `EXTERNAL_WORKER_OUTBOX_V1.json`, `VISION_LOWRES_GUARD_V1.json`

## Hard rules for this repository

- **Commit identity**: author = committer `WhoSia <71053804+WhoSia@users.noreply.github.com>`; zero AI trailers (`Co-authored-by`, bot identities). Verify with `git log -1 --format='%an <%ae> | %cn <%ce>'`.
- **Git flow**: direct small commits to `main` (1 file / 1 function / 1 test per commit is fine); `git pull --rebase origin main`, fast-forward push, never force-push.
- **Workflow files**: the Pickle GitHub App connection cannot push `.github/workflows/*` (GitHub requires the `workflows` permission). The canonical source is `scripts/windows-ci.workflow.yml`; the owner creates `.github/workflows/windows-ci.yml` once on GitHub web. All CI logic stays in `scripts/ci-windows.ps1`, which normal pushes can update.
- **Windows CI must stay green**: after every push check `gh run list -R WhoSia/win-sweep`; every stage in `scripts/ci-windows.ps1` must print `STAGE_PASS`.
- **Windows PowerShell 5.1 pitfalls (verified 2026-12-30)**:
  - Never wrap a `New-Object 'System.Collections.Generic.List[object]'` in `@(...)`: PS 5.1 throws `System.ArgumentException` ("Argument types do not match" / 인수 형식이 일치하지 않습니다, PowerShell/PowerShell#27558). Use `[System.Collections.Generic.List[object]]::new()` and `.ToArray()`.
  - `win-sweep.ps1` and other `.ps1` files: UTF-8 **with BOM** + CRLF. Files read as ASCII by 5.1: ASCII only.
  - Do not use PowerShell 7-only syntax (ternary `?:`, `&&`, `??`, `-Parallel`); this script targets 5.1.
- **Safety contract S1–S8** (README) is binding: dry-run by default; Recycle Bin or quarantine only; NEVER_TOUCH list; no process kill; no forced memory cleaning; no automatic task registration.
- **DiagOutputDir bypass sentinels**: an extension-less 0-byte file (for example `DiagOutputDir`, `RdClientAutoTrace`) is NEVER_TOUCH, and so is any folder that contains one. Keep `win-sweep.ps1` (`Test-DiagBypassFile` + `DIAG_BYPASS_SENTINEL`) and `cleaner_core.py` (`is_diag_bypass_file`) in parity.
- **Rule parity**: `win-sweep.ps1` and `cleaner_core.py` carry the same rules. Change both and their tests in the same commit series.
- **Ponytail**: standard library only, no new external dependencies; reuse before adding; delete what you no longer use.
- **Test counts**: `python -B -m unittest -v test_cleaner_core.py` (193 tests at v0.7) never goes down; new guards need a test.

## Verification commands

```powershell
python -B -m unittest -v test_cleaner_core.py
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\ci-windows.ps1
gh run list -R WhoSia/win-sweep --limit 3
```

## User-facing contract

- Give the owner PowerShell commands they can paste as-is.
- Never register a scheduled task automatically. Only an explicit `-InstallTask` (StorageMonitor or MemoryTrend) registers `WinSweep-StorageMonitor` (daily 12:00) or `WinSweep-MemoryTrend` (every 5 min) running `wscript.exe //B //NoLogo scripts\hidden-run.vbs <Mode> -Quiet`; `-WhatIf` prints the plan; `-UninstallTask` removes it. Always print the `schtasks` line, the log folder and the one-line uninstall.
- Never auto-delete, auto-kill or auto-clean memory. Report only; the owner decides.
- **AgentSessions (v0.3) safety**: dry-run default; delete only when `-Apply` is passed. `.chatgpt-projects` is report-only and must never be auto-deleted. Codex hard-protected names (`auth.json`, `config.toml`, `AGENTS.md`, `instructions.md`, `rules`, `skills`, `memories`, `memories_v2`, `packages`, `plugins`, `.sandbox*`, `sqlite`, `attachments`, `dictation-history`) are never candidates and their contents are never opened, read, or hashed into logs. Claude `CLAUDE.md`, `settings*.json`, memory files, and sessions newer than `-KeepDays` are hard-protected. With `-ArchiveTo <zip>`, the SHA-256 round-trip verification must pass before any deletion; on verification failure delete nothing and exit 2.
- **Atomic writes**: temp files (`.tmp`, `.replace-backup`) are created with a unique suffix and always removed in `finally` when `[IO.File]::Replace` fails.
- **v0.4 TempClean / Hygiene / RepoAudit safety**: `TempClean` is dry-run default; `-Apply` recycles safe candidates only (Recycle Bin default; `-Permanent` needs `-Apply -Force` + typed `DELETE`), age floor 1h (`-MinTempAgeHours`, alias `-TempMinAgeHours`), and a locked item is counted (`locked_count`) and skipped without aborting (WH11: `$ErrorActionPreference='Continue'` + `$LASTEXITCODE` inside these modes). Protected: `DiagOutputDir` bypass, hold, sensitive files, fresh locks, reparse, `claude`/`pickle` temps, SSH agent sockets, `*.sock`, auth/token/credential temps, active-process paths. `Hygiene -Apply` only touches Spotify `prefs` (`.bak` backup first, `storage.size=512`); Brave cache/login/cookies/bookmarks/extensions and VS Temp are report-only and Brave is never killed; `-EmitScheduledTaskScript` prints text only and never registers a task. `RepoAudit` is 100% report-only and flags protected repos (`-ProtectedRepo`, default `K-PoF RnE`).
- **Telemetry highlights**: `Status`/`Scan` surface Brave Service Worker Cache (>5 GiB warning) and VS Temp repeated installer folders (`REPEATED_EXTRACTION`); keep the Python (`analyze_storage_highlights`, `brave_sw_cache` target) and PowerShell (`Get-StorageHighlights`) rules in parity.
- **v0.5 IN_USE_SKIPPED (default ON, no opt-out)**: TempClean, TempDryRun and WorkSweep probe every would-be candidate (file: `FileStream.Open(Open, ReadWrite, FileShare.None)`; folder: every child file, max 2,000 files). Sharing violation `0x80070020`/`0x80070021`, access denied, probe error, enumeration failure or the file cap → `IN_USE_SKIPPED` with `reason=PROTECTED_IN_USE`; one locked child locks the WHOLE folder. The probe never writes (content/mtime/attributes untouched) and never closes another process's handle. Re-probe right before `-Apply` moves a candidate. Never add an opt-out flag (no `-NoInUseProbe`). Python parity: `probe_file_in_use`, `probe_dir_in_use`, `IN_USE_SKIPPED`, `IN_USE_REASON`. TempClean/TempDryRun text headers list every scanned root (`root <p>` or `roots <p1>, <p2>`) and mark Windows Temp entries (`-IncludeSystemTemp`) with a trailing ` · [SYS]` tag (`Format-TempRootsLabel`, `Get-TempSysTag`).
- **v0.5 `-Elevate` / `-IncludeSystemTemp`**: `-Elevate` is opt-in only — if the session is not Administrator, re-launch through `Start-Process -Verb RunAs -WorkingDirectory <caller dir>` with the original arguments rebuilt by `Build-ElevateArgumentList` from the script-level `$PSBoundParameters` snapshot (never read `$PSBoundParameters` inside a function: it is that function's own binding and empty — Q179; the child command line is `-Command "& '<script>' ..."` so `-ProtectSourcePdf:$false` survives), `-Elevate` stripped (no loop), `-NoExit` for interactive runs; never elevate without the switch. `-IncludeSystemTemp` adds exactly the Windows Temp root (`%SystemRoot%\Temp`) with the same age/guard/probe/Recycle Bin rules; non-admin → `skipped_requires_admin` (no crash, clear `-Elevate` hint); every other Windows system path (`System32`, `Program Files`, `ProgramData`, ...) is refused even in dry-run; `SoftwareDistribution\Download` is never touched. Hard whitelist: the user temp root and exactly `C:\Windows\Temp` only.
- **v0.5 WorkSweep safety**: `-WorkRoot` (default `C:\Users\kimwo\Documents\Codex`), `-WorkMinAgeDays 7` (1-day floor), `-ProtectSourcePdf` ON by default. Dry-run default; `-Apply` recycles (Recycle Bin default; `-Permanent` needs `-Apply -Force` + typed `DELETE`). Targets only `work\packages` (folder), old `*.exe` under `work` and old render cache files. NEVER touched: any `outputs`/`output` path segment, any project whose parent chain has `.git` (`PROTECTED_GIT_REPO`, report-only), source-like names (`source.pdf`, `original.*`, `input*`, `raw*` → `PROTECTED_SOURCE`), `IN_USE_SKIPPED`; empty `YYYY-MM-DD` date folders are report-only. Work-tree data folders `acquire`, `examples`, `movies` are never walked for candidates (`$script:WorkDataDirs` / `_WORK_DATA_DIRS`, work-tree file walk only — the root walk still descends into those names). Keep `plan_work_sweep` / `Invoke-WorkSweep` in parity.
- **v0.6 VenvAudit + cloud-synced folder warnings**: `VenvAudit` is 100% read-only — it detects a virtualenv by `Scripts/python.exe` (or `bin/python`) / `pyvenv.cfg`, sizes the folder, reads `version` / `version_info` from `pyvenv.cfg` (never starts the venv interpreter) and matches key packages by `site-packages` folder / dist-info name (`VENV_KEY_PACKAGES` ≡ `$script:VenvKeyPackages`, alias table `_VENV_PKG_ALIASES` ≡ `$script:VenvPackageAliases`; `-VenvRoots` default `Documents` + `.venvs`, `-VenvMaxDepth 4`). It never creates, moves or deletes. **Cloud-synced folder warnings are report-only**: when the WorkRoot sits inside `Documents` / OneDrive / Dropbox / Google Drive / iCloud Drive (`find_sync_root` ≡ `Find-WorkSyncRoot`), WorkSweep walks that folder read-only for `.git` / `target` / `node_modules` / `.venv` (`SYNC_RISK_DIRS` ≡ `$script:SyncRiskDirs`) and reports them as `SYNC_FOLDER_WARNING` with `action=report_only`, `delete_candidate=false`, `severity` WARN at ≥100 MiB, top 25 (`SYNC_WARN_LIMIT`). They are never WorkSweep candidates, never enter `items`, and `-Apply` never touches them; `Status` prints the path-level `[SYNC_FOLDER]` note. Python `--no-sync-audit` turns the walk off.

## Anti-Drift & Lean Context (H33)
- Pin at start (immutable across compactions): write 3–5 lines once — `GOAL` (exact user outcome), `KEEP/BAN` (hard constraints & exact IDs/terms), `VERIFY` (done criteria) — never paraphrase from summary memory; re-read the pinned block after any compaction/long gap.
- Log short, pointer-first: ≤1 line per step (`fact + ID/path/commit/hash + delta`); no prose recaps, pasted outputs, or stacked history (details live in Git/Drive/receipt).
- Read lean, preserve essence: load JSON/TOC/targeted diffs before full files; never trim hard constraints, exact numbers, or user prohibitions to save tokens.
