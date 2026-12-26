# win-sweep

**A lightweight, safety-first Windows memory & storage monitor and AI coding-agent sprawl cleaner.**

- One PowerShell file, zero install, zero external modules (Windows PowerShell 5.1 / PowerShell 7).
- A Python standard-library reference core (`cleaner_core.py`) that runs anywhere and carries the same rules.
- Dry-run by default. Recycle Bin or reversible quarantine only. A hard `NEVER_TOUCH` list.
- A 12-line drop-in contract for `AGENTS.md` / `CLAUDE.md`, so the sprawl does not happen in the first place.

> **v0.1.0 status — read this first.** `win-sweep.ps1` has **not yet been executed on Windows**. It was written and statically checked on Linux. The classification rules, safety guards, snapshot/delta logic, PowerShell quoting and CLI are exercised end-to-end through the Python reference core (`cleaner_core.py`: 53 unit tests, all passing; synthetic benchmark: 18,152 files scanned in ~0.08 s). The Windows-only pieces — CIM memory counters, `Win32_Process`, the `Microsoft.VisualBasic` Recycle Bin call, `Shell.Application` — stay unverified until the first Windows run. Use the [first-run checklist](#first-run-on-windows-safe-order) before pointing it at a real profile.

## The problem

Codex, Claude Code, Cursor, npm, uv and Cargo leave the same debris on every machine: a `node_modules/` per project, `target/`, `.venv/`, `__pycache__/`, orphan git worktrees, and `tmp_*` / `새 폴더` / `claude_tmp*` folders on the Desktop, in Downloads and in the home directory. They pile up quietly, and by the time the disk is full you no longer know which folder grew.

win-sweep answers two questions and then gets out of the way:

1. **What is using memory and disk right now, and what grew since yesterday?**
2. **Which junk is safe to remove — and can it be put back if I am wrong?**

## Safety contract (S1–S8)

| ID | Contract | Where it lives |
|---|---|---|
| **S1** | **Dry-run by default.** Nothing moves unless `-Apply` is given. `SupportsShouldProcess` + `-WhatIf` work everywhere. | `Invoke-Clean` / `execute_clean(apply=False)` |
| **S2** | **Reversible moves only.** Default is the Windows Recycle Bin (`SendToRecycleBin`). `-QuarantineDir` moves into a dated folder with a `manifest.json`. Permanent delete needs `-Permanent -Apply -Force` **and** typing `DELETE`. The Python core has no permanent-delete mode at all. | `Send-ToRecycleBin`, `Invoke-Clean` / `execute_clean`, `recycle_fn` |
| **S3** | **Protected paths are never touched.** `Windows`, `Program Files*`, `ProgramData`, `$Recycle.Bin`, `AppData\Roaming`, `AppData\Local\Packages`, `.ssh/.gnupg/.aws/.azure/.kube`, `Documents/문서/Pictures/사진/Music/음악/Videos/동영상`, `OneDrive*`, any `.git` segment, and the standard temp roots (`AppData\Local\Temp`, `Windows\Temp`) themselves. | `Get-ProtectedReason` + `Test-SystemTempRoot` / `is_protected_path` + `is_system_temp_root` |
| **S4** | **Allow-list only.** A folder becomes a candidate only if its name is on the allow-list (pure caches, rebuildable dependencies, temp dumps). Nested candidates collapse into the outermost one. | `$script:SafeCacheNames`, `$script:DepRules`, `$script:TempDirPattern` / same constants in Python |
| **S5** | **Nothing in use, nothing recent.** Newest mtime under `MinAgeHours` (default 24 h), a fresh lock file (`*.lock`, `*.lck`, `*.pid`, 60 min), a manual hold (`.win_sweep_hold`), or a running process whose command line mentions the path → blocked. Freshness is re-checked right before `-Apply` (`CHANGED_SINCE_SCAN`). | `Resolve-Candidate` steps 6–7, `Get-NewestTicks` / `classify_candidate` steps 6–7, `execute_clean` |
| **S6** | **git integrity.** If the enclosing repository is dirty, has unpushed commits (or no upstream but commits), has an `index.lock`, contains a git-tracked file inside the candidate, or git state cannot be read → `NEVER_TOUCH`. Broken/prunable worktrees are never deleted automatically: `ORPHAN_CLONE_CHECK` for manual review. | `Find-EnclosingRepo`, `Get-RepoState`, `Test-GitTracked` / `GitGuard` |
| **S7** | **`NEVER_TOUCH`, `ORPHAN_CLONE_CHECK` and `review` items are never moved.** `Clean` handles `action == recycle` only; `GenCommands` emits review-only commands for the rest. | `Invoke-Clean` filter, `Invoke-GenCommands` / `execute_clean` filter, `build_ps_commands` |
| **S8** | **Audit and reversible.** Every decision and action goes to a JSONL audit log (`%LOCALAPPDATA%\WinSweep\audit\audit-YYYY-MM-DD.jsonl`). Recycle Bin moves can be restored; quarantine keeps `manifest.json`. The tool leaves no temporary files behind (atomic snapshot writes). | `Write-AuditEntry`, `Save-SweepSnapshot`, `Invoke-Clean` manifest / `save_snapshot`, `execute_clean` manifest |

Full guard order, classification matrix and snapshot schema: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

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

# 4) Cleanup dry-run (moves nothing)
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

### Any OS — Python 3.10+ reference core (no dependencies)

```bash
python3 -B -m unittest -v test_cleaner_core.py          # 53 tests
python3 -B benchmark_cleaner.py                          # synthetic benchmark (temp tree removed on exit)

python3 -B cleaner_core.py scan --root ~/Projects --snapshot-dir ~/.win_sweep/snapshots
python3 -B cleaner_core.py clean --root ~/Projects                      # dry-run
python3 -B cleaner_core.py clean --root ~/Projects --apply --quarantine-dir /tmp/quarantine
python3 -B cleaner_core.py gen-cmds --root ~/Projects --out cleanup_commands.ps1
python3 -B cleaner_core.py delta --before a.json --after b.json
python3 -B cleaner_core.py memory --file memory.json
python3 -B cleaner_core.py duplicates --root ~/Projects --min-mb 100
```

## Modes (`win-sweep.ps1`)

| Mode | What it does |
|---|---|
| `Status` (default) | Memory summary, free disk space, last scan summary. |
| `Memory` | RAM, commit, top processes, per-name group totals, warnings (`-Json` for structured output). |
| `Watch` | Refreshes memory + disk every `-Interval` seconds (`-DurationSec 0` = until Ctrl+C). |
| `Scan` | One-pass folder size scan, classification, atomic snapshot, growth delta against the previous snapshot. |
| `Clean` | Dry-run by default. `-Apply` moves recyclable items to the Recycle Bin, or to `-QuarantineDir`. |
| `GenCommands` | Writes a reviewable PowerShell bundle per finding — `-WhatIf` preview first, never a permanent delete. |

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

If the first run throws, the exception line is the bug report: the PowerShell script was never executed on Windows in v0.1.0.

## What win-sweep will never do

- Move or delete anything without `-Apply`.
- Touch protected paths, `.git`, `.env*`, keys, databases, user documents or OneDrive folders.
- Delete a cache inside a dirty or unpushed repository, or anything modified in the last 24 hours.
- Kill processes (it reports PIDs instead) or run `wsl --shutdown` for you (it suggests it).
- Generate a permanent-delete command in `GenCommands`.

## Repository layout

```text
win-sweep.ps1              Windows MVP: Status / Memory / Watch / Scan / Clean / GenCommands (UTF-8 BOM + CRLF)
cleaner_core.py            Python reference core + CLI (same rules as the script, testable anywhere)
test_cleaner_core.py       unittest suite (53 tests; real temp files and real git repositories)
benchmark_cleaner.py       synthetic "messy laptop" benchmark (builds, measures, removes its temp tree)
docs/ARCHITECTURE.md       design, guard order, classification matrix, snapshot schema, verification matrix
AGENT_CLEANUP_SNIPPET.md   12-line drop-in contract for AGENTS.md / CLAUDE.md
LICENSE                    MIT
```

## Tests and benchmark (Linux sandbox, v0.1.0)

| Check | Result |
|---|---|
| `python3 -B -m unittest discover` | **53 / 53 passing** (~0.4 s) |
| `python3 -B benchmark_cleaner.py` | 18,152 files · 1,014 folders · 100.1 MB → **0.0755 s** scan (≈240k files/s), 92.8 MB reclaimable, snapshot 0.12 MB, delta 0.3 ms, duplicate pass 0.07 s, peak RSS 31.1 MB; temp tree removed |
| `win-sweep.ps1` static check | bracket/quote balance (string/comment-aware), UTF-8 BOM + CRLF, no smart quotes — **not** a PowerShell parser |
| `win-sweep.ps1` on Windows | **not executed yet** (see status note above) |

## License

MIT — see [LICENSE](LICENSE).
