# win-sweep — design and architecture

> v0.1.0 · Design + runnable prototype. The Python core is verified on Linux; the PowerShell script has **not yet been executed on Windows**.

## 0. Conclusions at a glance

- **Zero-install MVP = a single PowerShell script, `win-sweep.ps1`** (PS 5.1 / 7, zero external modules). It uses only Windows built-ins: CIM, `Get-Process`, .NET Recycle Bin, `Shell.Application`.
- **Verified reference implementation = `cleaner_core.py`** (Python 3.10+, standard library only). It carries the **same classification rules and guard order** as the script, and is exercised by 53 unit tests and a synthetic benchmark on Linux.
- **Safety first**: dry-run by default → Recycle Bin / quarantine moves only → a 9-step `NEVER_TOUCH` guard → JSONL audit log.
- **Prevention**: a 12-line block for `AGENTS.md` (Codex) and `CLAUDE.md` (Claude Code) stops the folder sprawl at the source — see `AGENT_CLEANUP_SNIPPET.md`.
- **Technology call (minimal dependencies, measure first)**: for now a single PS1 file plus a Python verification core is enough. A Rust single binary (~1–2 MB) enters only **after profiling on a real laptop** shows the scan missing its time budget, and then only on the hot path (walk + snapshot write).

---

## 1. Problem definition — how Codex / Claude eat a laptop

| Resource | The actual culprit | win-sweep's answer |
|---|---|---|
| **Disk** | a `node_modules/` per project, Rust `target/`, Python `.venv/` · `__pycache__/` · `.pytest_cache/`, duplicate git worktrees/clones, `tmp_*` · `새 폴더` · `claude_tmp*` junk folders in `Desktop/Downloads/Home`, tool caches under `AppData\Local` (pip/npm/pnpm/uv/yarn) | one-pass scan → 5 categories (`SAFE_CACHE` / `REBUILDABLE_DEP` / `STALE_WORKTREE_OR_TMP` / `ORPHAN_CLONE_CHECK` / `NEVER_TOUCH`) → snapshot growth delta (which folder grew by 5 GB) → Recycle Bin / quarantine move |
| **Memory** | idle `node.exe` (Claude Code, dev servers), `python.exe`, `cargo`/`rustc`, `codex`, Cursor/VS Code, browser tabs, **WSL2 `vmmemWSL`** (holds memory after the work inside WSL is done) | RAM / commit / top process / group-name snapshot + runaway detection + a `wsl --shutdown` suggestion (never run automatically; the user decides after saving WSL work) |

Key idea: **before deleting anything, show what grew and by how much; when deleting, only do what can be undone (Recycle Bin).**

---

## 2. System architecture

```
┌─────────────────────────────────────────────────────────────────────┐
│                        win-sweep.ps1  (single Windows file)          │
│  Mode: Status | Memory | Watch | Scan | Clean | GenCommands          │
│                                                                     │
│  ┌───────────────┐   ┌──────────────────────────────────────────┐   │
│  │ Memory Plane  │   │ Storage Plane                            │   │
│  │ CIM OS/Perf   │   │ one post-order scan (stack, no recursion)│   │
│  │ Get-Process   │   │   → dirTotal/Direct/Files/Newest rollup  │   │
│  │ group sums    │   │   → candidate hints (allow-list+worktree)│   │
│  │ alerts/WSL    │   │   → 9-step safety guard → Finding        │   │
│  │ Watch loop    │   │   → snapshot JSON + growth delta         │   │
│  └───────────────┘   └──────────────────────────────────────────┘   │
│                                   │                                 │
│             ┌─────────────────────┴─────────────────────┐           │
│             ▼                                           ▼           │
│   ┌──────────────────┐                       ┌────────────────────┐ │
│   │ Clean (reversible)│                      │ GenCommands        │ │
│   │ dry-run default   │                      │ -WhatIf preview    │ │
│   │ -Apply → Recycle  │                      │ priority script    │ │
│   │ -QuarantineDir    │                      │ (uncomment = intent)│ │
│   │ audit JSONL       │                      └────────────────────┘ │
│   └──────────────────┘                                              │
└─────────────────────────────────────────────────────────────────────┘
             ▲                                    ▲
             │ same rules (oracle)                │ 12-line prevention rule
┌────────────┴─────────────┐          ┌───────────┴─────────────────┐
│ cleaner_core.py + tests  │          │ AGENT_CLEANUP_SNIPPET.md    │
│ Linux/CI run·verify·bench│          │ AGENTS.md / CLAUDE.md drop-in│
└──────────────────────────┘          └─────────────────────────────┘
```

### Why a PS1 script and a Python core (deliberate design)

- **PS1** is the actual product (MVP) on Windows with zero install. The Recycle Bin (.NET `Microsoft.VisualBasic.FileIO.FileSystem`), CIM and process APIs are Windows-only and cannot run on Linux.
- **Python core** is (1) the **reference implementation we can actually run** on a Linux sandbox, (2) the **unit-test oracle** for classification, guards, command quoting, delta and the memory parser, (3) a CLI on Windows too if Python is present, and (4) the **golden-test baseline** for any future Rust port.
- Both implementations keep the same constant tables, guard order and reason codes (`GIT_DIRTY`, `ACTIVE_LOCK`, `PROTECTED_CONTENT_INSIDE`, ...). Change a rule in one, change it in the other, rerun the tests.

---

## 3. Safety-first contract (S1–S8)

| ID | Contract | Implementation (PS1 / Python) |
|---|---|---|
| **S1** | **Dry-run by default.** Without `-Apply` no file is moved or deleted. `SupportsShouldProcess` + `-WhatIf`. | `Invoke-Clean` (`if (-not $Apply)`) / `execute_clean(apply=False)` → `planned` only |
| **S2** | **Reversible moves only.** Default is the Windows Recycle Bin (`SendToRecycleBin`). `-QuarantineDir` moves into a dated folder + `manifest.json`. Permanent delete requires `-Permanent -Apply -Force` **and** typing `DELETE`. The Python core has no permanent-delete mode (quarantine move only). | `Send-ToRecycleBin`, `Invoke-CleanMode`, `Invoke-Clean` / `execute_clean(quarantine_dir=...)`, `recycle_fn` |
| **S3** | **Protected paths are impossible.** `Windows`, `Program Files*`, `ProgramData`, `$Recycle.Bin`, `AppData\Roaming`, `AppData\Local\Packages`, `.ssh/.gnupg/.aws/.azure/.kube`, `Documents/문서/Pictures/사진/Music/음악/Videos/동영상`, `OneDrive*`, any `.git` segment, the standard temp roots (`AppData\Local\Temp`, `Windows\Temp`) themselves. | `Get-ProtectedReason` + `Test-SystemTempRoot` + explicit guards / `is_protected_path` + `is_system_temp_root` |
| **S4** | **Allow-list candidates only.** Only folder names on the allow-list are considered. Nested candidates (`node_modules/x/__pycache__`) merge into the outer candidate. | `$script:SafeCacheNames`, `$script:DepRules`, `$script:TempDirPattern` / same constants |
| **S5** | **In-use / recent items are blocked.** Newest mtime within `MinAgeHours` (default 24 h), a fresh lock file (`*.lock`, `*.lck`, `*.pid`, 60 min), a manual hold (`.win_sweep_hold`), or a running process command line referencing the path → blocked. Freshness is **re-checked** right before `-Apply` (`CHANGED_SINCE_SCAN`). | `Resolve-Candidate` steps 6–7, `Get-NewestTicks` re-check / `classify_candidate` steps 6–7, `_current_newest_mtime` in `execute_clean` |
| **S6** | **git repository integrity.** If the enclosing repository is dirty, unpushed (unpushed commits, or no upstream but local commits), has `index.lock`, has a **git-tracked file** inside the candidate, or git status cannot be read → `NEVER_TOUCH`. Broken/prunable worktrees go to `ORPHAN_CLONE_CHECK` for manual review, never auto-delete. | `Find-EnclosingRepo`, `Get-RepoState`, `Test-GitTracked` / `GitGuard` |
| **S7** | **`NEVER_TOUCH`, `ORPHAN_CLONE_CHECK` and `review` items are never moved.** `Clean` handles `action == recycle` only. `GenCommands` emits review commands for review items. | `Invoke-Clean` filter, `Invoke-GenCommands` / `execute_clean` filter, `build_ps_commands` |
| **S8** | **Audit, reversible, clean.** Every decision/action is appended to the JSONL audit log (`%LOCALAPPDATA%\WinSweep\audit\audit-YYYY-MM-DD.jsonl`). Recycle Bin moves can be restored; quarantine keeps `manifest.json`. The tool leaves no temporary files (atomic snapshot writes). | `Write-AuditEntry`, `Save-SweepSnapshot`, `Invoke-Clean` manifest / `save_snapshot`, `execute_clean` manifest |

### 3.1 Guard order (candidate → verdict; first match wins)

```
0. Is it the scan root itself?                 → NEVER_TOUCH (SCAN_ROOT)
1. Protected path segment / standard temp root? → NEVER_TOUCH (PROTECTED_PATH / SYSTEM_TEMP_ROOT)
2. Does the candidate itself hold .git?
   - .git file points to a missing gitdir       → ORPHAN_CLONE_CHECK (BROKEN_WORKTREE_LINK) [review]
   - prunable worktree                          → ORPHAN_CLONE_CHECK (PRUNABLE_WORKTREE) [review]
   - temp-named folder is a git repository      → ORPHAN_CLONE_CHECK (TEMP_DIR_IS_GIT_REPO) [review]
   - anything else (e.g. .git inside node_modules) → NEVER_TOUCH (CANDIDATE_IS_GIT_REPO)
3. Does the subtree contain a git repository?
   - temp-named folder                          → ORPHAN_CLONE_CHECK (CONTAINS_NESTED_GIT_REPO) [review]
   - anything else                              → NEVER_TOUCH (CONTAINS_GIT_REPO)
4. Sensitive file inside (.env*, *.pem, *.key, *.db, *.sqlite*, id_rsa*, ...)? → NEVER_TOUCH (PROTECTED_CONTENT_INSIDE)
5. .win_sweep_hold sentinel?                    → NEVER_TOUCH (MANUAL_HOLD)
6. Active lock (*.lock/*.lck/*.pid within 60 min)? → NEVER_TOUCH (ACTIVE_LOCK)
   Running process command line mentions the path? → NEVER_TOUCH (ACTIVE_PROCESS)
7. Newest mtime < MinAgeHours (24 h)?           → NEVER_TOUCH (RECENTLY_MODIFIED)
8. Enclosing git repository:
   index.lock / status failed / dirty / unpushed / tracked / ls-files failed
                                                → NEVER_TOUCH (GIT_*)
9. Final allow-list classification:
   SAFE_CACHE name / global tool cache          → SAFE_CACHE [recycle]
   DEP name + parent manifest present           → REBUILDABLE_DEP [recycle]
   DEP name + no parent manifest                → STALE_WORKTREE_OR_TMP (ORPHAN_DEP_NO_MANIFEST) [review]
   Temp name + contains a manifest              → NEVER_TOUCH (TEMP_NAME_CONTAINS_PROJECT_FILES)
   Temp name + clean                            → STALE_WORKTREE_OR_TMP (STALE_TEMP_DUMP) [recycle]
```

> **Conservative by design**: `__pycache__` and `node_modules` inside a dirty repository are blocked as well. That is the intended consequence of putting S6 first ("never touch a repository that is being worked on"). Commit or stash to make the repository clean, then run again. For the same reason a `target/` that just grew is protected by `RECENTLY_MODIFIED` for 24 hours (also visible in the benchmark — section 8).

### 3.2 Classification matrix

| Category | Allowed name / condition | Required context | Default action | Auto-move |
|---|---|---|---|---|
| `SAFE_CACHE` | `__pycache__`, `.pytest_cache`, `.mypy_cache`, `.ruff_cache`, `.hypothesis`, `.tox`, `.nox`, `.pytype`, `.parcel-cache`, `.turbo`, `.sass-cache`; path suffixes `AppData\Local\{pip\cache, npm-cache, pnpm\store, uv\cache, yarn\cache}` | none (regenerable) | recycle | yes (when guards pass) |
| `REBUILDABLE_DEP` | `node_modules` (parent has `package.json`/lock file), `target` (`Cargo.toml`/`pom.xml`), `.venv`/`venv` (`pyproject.toml`/`requirements*.txt`/`setup.py`/`Pipfile`/`setup.cfg`), `.next`/`.nuxt`/`.svelte-kit` (`package.json`), `.gradle` (Gradle build files) | parent manifest + not git-tracked + clean repository | recycle | yes |
| `STALE_WORKTREE_OR_TMP` | temp name pattern (below) with no manifest / sensitive file / git → `STALE_TEMP_DUMP`; DEP name with no parent manifest → `ORPHAN_DEP_NO_MANIFEST` | temp: no manifest, no git; orphan dep: manual review | recycle / review | `STALE_TEMP_DUMP` only |
| `ORPHAN_CLONE_CHECK` | broken `.git` file (missing gitdir), prunable worktree, temp-named git repository, subtree containing a git repository | always manual review | review | **no** |
| `NEVER_TOUCH` | everything caught by the guards above (protected path, sensitive content, recent edit, lock, git dirty/unpushed/tracked, temp folder with a manifest, ...) | — | keep | **no** |

**Temp name pattern** (`TEMP_DIR_RE`, case-insensitive):
`tmp`, `temp`, `scratch`, `scratchpad`, `dump(s)`, `stray`, `junk`, `new folder`/`new_folder`, `agent_tmp`/`codex_tmp`/`codex_scratch`/`codex_sandbox`/`claude_tmp*`/`cursor_tmp*`/`gpt_tmp*` (+ trailing `_…` allowed), `새 폴더`/`새폴더`, `임시`/`임시폴더`, `테스트 폴더`, and the `*_tmp`/`*_temp`/`*_dump`/`*_scratch` suffixes.
The standard temp roots (`AppData\Local\Temp`, `Windows\Temp`) **themselves** are excluded from candidates even though they are named `Temp`; only named junk folders inside them are considered (so nested-candidate collapsing does not hide them).

**Sensitive files (any one inside a candidate blocks it)**: `.env`, `.env.*`, `.npmrc`, `.pypirc`, `.netrc`, `*.pem`, `*.key`, `*.p12`, `*.pfx`, `*.kdbx`, `*.db`, `*.sqlite`, `*.sqlite3`, `*.duckdb`, `id_rsa*`, `id_ed25519*`, `id_ecdsa*`.

**Manual hold**: putting a `.win_sweep_hold` file in the candidate (or any child) blocks it permanently — use it to mark "never clean this folder".

---

## 4. Memory monitor design

### 4.1 Data collected (`-Mode Memory`, `-Json` → Python `analyze_memory_snapshot` input)

| Field | Source (Windows) | Notes |
|---|---|---|
| `total_mb`, `free_mb`, `used_mb`, `used_percent` | `Get-CimInstance Win32_OperatingSystem` (`TotalVisibleMemorySize`, `FreePhysicalMemory`) × 1 KB | physical RAM, page file excluded |
| `commit_mb`, `commit_limit_mb` | `Win32_PerfRawData_PerfOS_Memory` (`CommittedBytes`, `CommitLimit`) | `null` (n/a) on failure — uses a language-neutral CIM class |
| `top_processes[]` | `Get-Process` → `Name, Id, WorkingSet64, PrivateMemorySize64, CPU`, top `-Top` | rounded to MB / seconds |
| `groups_mb{}` | sum of `WorkingSet64` per process name, top 25 | for group totals such as `node`, `msedge`, `vmmemWSL` |

### 4.2 Alert rules (`Resolve-MemoryAlerts` ≡ `analyze_memory_snapshot`)

- `LOW_MEMORY`: free RAM ratio `< WarnFreePercent` (default 10%).
- `RUNAWAY_PROCESS`: a single process working set `≥ RunawayMB` (default 2048 MB) → warning with PID.
  **Exception: `Memory Compression`** (the Windows kernel page-compression worker — large shared working set, private ~6 MB, CPU 0 s) is never a runaway. Both implementations report it under the informational **`Kernel Compression`** category (`kernel_compression[]`, `category: "Kernel Compression"`, printed as `i [Kernel Compression] ...`) and raise no alert.
- `AI_DEV_GROUP_HIGH`: total of a `node`, `python`, `python3`, `cargo`, `rustc`, `codex`, `claude`, `code`, `cursor`, `windsurf` group `≥ RunawayMB`.
- `WSL_MEMORY`: `vmmemWSL`/`vmmem` `≥ WslWarnMB` (default 1024 MB) → **suggestion only**: save and close WSL work, then the user runs `wsl --shutdown` (the tool never runs it). WSL2 often holds memory after the work is finished, a common "why is my RAM still full?" culprit.
- **Status thresholds (recalibrated 2026-12-30)** — `status` follows RAM pressure, not the presence of an alert:
  - `CRITICAL` only when RAM used `≥ CritUsedPercent` (default 85%) **or** free `< CritFreeGiB` (default 4 GiB)
  - `WARN` when used `≥ WarnUsedPercent` (default 70%) **or** free `< WarnFreeGiB` (default 8 GiB), or when any alert above is present
  - `OK` otherwise, with no alerts
  - Example: `RAM 65.1% used · free 11.3 GB` → `OK` (before the recalibration a `Memory Compression` runaway turned this into `CRITICAL`). `pressure` holds the threshold verdict alone; `status` is `pressure` lifted to `WARN` by alerts (never to `CRITICAL`).
  - The commit ratio (`commit_mb / commit_limit_mb`) is printed next to `Commit:` (and in the `Status` memory line) when the counter is readable; it is informational.
  - Analysis output adds `pressure`, `kernel_compression[]` and `thresholds{}` alongside the existing fields.

### 4.3 Usage

- `-Mode Memory -Top 15`: one-shot detail table.
- `-Mode Watch -Interval 2 [-DurationSec 60]`: periodic one-line status (time, RAM%, free GB, Commit, top 3, C: free) plus warnings/suggestions. Ctrl+C to stop.
- `-Mode Memory -Json > memory.json`, then `python cleaner_core.py memory --file memory.json`: cross-check/automate the PS JSON with the Python analyzer.

### 4.4 Known limits (honest)

- It **never kills processes** — the user reads the PID and decides (the tool only observes and suggests).
- `Win32_Process` does not expose the working directory → the `ACTIVE_PROCESS` guard matches on the CommandLine/ExecutablePath string (conservative, not complete). Lock files, freshness and the git guard are the primary lines of defence.
- Where the commit counter cannot be read (permissions / damaged performance counters) it shows `n/a`.

---

## 5. Storage monitor design

### 5.1 Single-pass post-order scan (measure first; never rewrite the tree before measuring)

1. Push `D|path` on a stack → pop → push `V|path` and then the child `D|` entries (depth-first).
2. **Non-recursive stack**, so deep trees cannot overflow the call stack. Symlinks and junctions (`ReparsePoint`) are not followed, blocking cycles and double counting. `$Recycle.Bin` and `System Volume Information` are skipped.
3. For every file, update **that folder's direct** bytes, file count and newest mtime. Side metadata (sensitive file, lock, sentinel, manifest, `.git` presence) is stored in sparse maps only when needed.
4. When `V|` is popped the children's completed totals are already added to the parent accumulators, so only `total = direct + accumulated` is finalised and propagated upward — **one pass, no second traversal**. Sensitive/hold/lock/`.git`/manifest flags roll up at the same time.
5. Collect candidate hints → keep only the outermost candidates (sort by path length + ancestor prefix check) → apply the 9-step guard → sort (category → recycle first → size descending → path).
6. The Python prototype uses `os.scandir` (DirEntry cache) for the same scan; the PS1 uses `DirectoryInfo.GetFileSystemInfos()` and generic collections such as `Dictionary[string,long]`.

### 5.2 Snapshot schema (`schema: 2`) — JSON, atomic write

```json
{
  "schema": 2,
  "platform": "powershell",
  "scanned_at": "2026-12-26T13:05:00+09:00",
  "roots": ["C:\\Users\\demo"],
  "total_bytes": 100117092,
  "total_files": 18152,
  "dirs": {
    "C:\\Users\\demo\\Projects\\app\\node_modules": [123456, 123456, 812, 176672000000000000]
  },
  "findings": [ { "id": "f_ab12cd34", "path": "...", "category": "REBUILDABLE_DEP", "action": "recycle", "size_bytes": 123456, "file_count": 812, "age_hours": 72.0, "reason": "DEP: node_modules (parent manifest confirmed)", "kind": "node_modules", "is_git": false } ],
  "errors": []
}
```

- `dirs[path] = [total_bytes, direct_bytes, file_count, newest_mtime]`
  - The PS snapshot stores `newest_mtime` as .NET `LastWriteTimeUtc.Ticks` (long); the Python snapshot stores epoch seconds. Delta math uses indices 0, 1 and 2 only.
- Location: `%LOCALAPPDATA%\WinSweep\snapshots\snapshot-YYYY-MM-DD.json`, keeping the 30 newest.
  - A same-day rescan reads the previous day's snapshot **before overwriting** (the most recent file other than today's).
  - A compact `last-summary.json` (total, reclaimable, per category) is saved alongside so `Status` does not have to reload a large snapshot.
- Atomic write: temp file → `os.replace` (Python) / write tmp then replace (PS). A crash never leaves half-written JSON.
- **Why JSON and not SQLite**: readable and writable with the standard library only, human-inspectable, and 18k files / 1k folders → 0.12 MB. If querying weeks of history across hundreds of thousands of folders ever becomes necessary, switch to SQLite/JSONL then.

### 5.3 Growth delta — "which folder grew by 5 GB?"

`diff_snapshots(prev, curr)` / `Compare-SweepSnapshots`:

- **`growth`**: computed from the `direct_bytes` delta (bytes of files **directly** in a folder). Using the rolled-up `total` would report the same growth on every ancestor, so growth is attributed only to the **leaf folder** where the file actually landed. (e.g. `.../Desktop/tmp_agent_run_20261226/frames  +80.0 MB (new folder)`)
- **`new_dirs` / `removed_dirs`**: **top-level** folder rollups that appeared or disappeared (parent existed in the previous snapshot, or no parent).
- **`shrunk`**: folders whose direct bytes decreased.
- **`categories`**: change in reclaimable candidate bytes per category (e.g. `SAFE_CACHE` 0 → 1.2 KB).
- **`total_delta_bytes` / `file_delta`**: total change.

### 5.4 Large duplicate file candidates (Python `duplicates` command / `find_large_duplicates`)

- Group files `≥ min_size` (default 100 MB) **by size** → within a size group compare a 16-byte blake2b of the first 64 KiB + last 64 KiB (no full-file reads → fast) → sort by `wasted = size × (count − 1)` descending.
- Limit: size + head/tail sample hash is a candidate finder for large identical files; a full-hash mode is a later option (not present in v0.1).

### 5.5 Orphan cache / worktree detection

- Broken worktree: the `.git` **file** (worktree link) has a `gitdir:` target that does not exist → `ORPHAN_CLONE_CHECK` (review).
- Prunable worktree: only for repositories that have `.git/worktrees`, run `git worktree list --porcelain` and collect paths in `prunable` blocks → `ORPHAN_CLONE_CHECK` (review). (Avoids calling git for every repository.)
- `node_modules`/`target`/`.venv` without a parent manifest → `ORPHAN_DEP_NO_MANIFEST` (review).
- A temp-named folder containing `.git` → `ORPHAN_CLONE_CHECK` (review).

---

## 6. Anti-sprawl prevention rule (`AGENT_CLEANUP_SNIPPET.md`)

- A block of **exactly 12 lines** pasted into `AGENTS.md` (Codex CLI; project root or `~/.codex/AGENTS.md`) and `CLAUDE.md` (Claude Code; project root or `~/.claude/CLAUDE.md`).
- Core rules: (1) temp files only under the repo's `.scratch/<task-id>_<YYYYMMDD>/` (or `%TEMP%\agent_<task-id>\` outside a repo); (2) print the path first, reuse folders, move with `Move-Item -LiteralPath`; (3) no `tmp*`/`output*`/`dump*`/`새 폴더`; (4) `.git/`, `.env*`, lock files, `node_modules/`, `.venv/`, `target/` and Documents are read-only; (5) delete only inside your own scratch folder; (6) delete 20 MB+ artifacts right after verification and report the space; (7) clean partial output before a retry; (8) ask instead of inventing folders; (9) check `git status --short` and `.scratch/` before finishing; (10) keep large outputs outside tracked folders and never commit while `.gitignore` is missing temporary patterns.
- The `.scratch/` namespace in rule 1 lines up with the `STALE_WORKTREE_OR_TMP` reclaim targets of `win-sweep`.

---

## 7. Technology choices — minimal dependencies, measure first

| Option | Install cost | Strengths | Weaknesses | Verdict |
|---|---|---|---|---|
| **Single PowerShell 5.1/7 file** `win-sweep.ps1` | **0** (built into Windows) | direct access to CIM / processes / .NET Recycle Bin / Shell COM; single-file distribution; offline | interpreter overhead on huge trees; large `ConvertTo-Json` is slow in PS 5.1; Windows only | **v0.1 MVP main implementation (now)** |
| **Python stdlib** `cleaner_core.py` | Python 3.10+ required (not installed by default on Windows) | fast `os.scandir` (≈240k files/s measured), cross-platform, unittest verifies the rules, quarantine moves | runtime dependency; no Windows Recycle Bin API (quarantine move only) | **runnable reference implementation, test oracle, CLI** |
| **Rust single binary** (~1–2 MB) | one compiled exe (toolchain for development) | `jwalk`/`rayon` parallel walk, fast serde_json, low memory, good on large NTFS trees | build/maintenance cost; Recycle Bin still delegated to `windows` crate or PS; **premature before measurement** | **v0.3 conditional**: only when a measured hot spot exceeds the budget |

### Verdict: a three-step roadmap

1. **v0.1 (this release)**: `win-sweep.ps1` zero-install MVP + `cleaner_core.py` verification core + `GenCommands` + the 12-line prevention snippet. First real use on Windows: `Status → Scan → Clean (dry-run) → GenCommands → Clean -Apply -Id`.
2. **v0.2 (after measuring on a real laptop)**: profile the real `%USERPROFILE%` scan time and `ConvertTo-Json` snapshot time (`scan_seconds` is already logged). If snapshot serialisation is the bottleneck, replace it with a light line-based snapshot writer. Add a daily automatic Scan (Task Scheduler), confirm the Windows Recycle Bin / Shell fallback works for real, add a manifest restore script for quarantine.
3. **v0.3 (only when a performance trigger is met)**: example triggers — **a scan of 200k+ files taking more than 10 s on a real laptop**, or **a snapshot write taking more than 5 s**. Then port only the **walk + snapshot writer hot path** to a Rust single exe (~1.5 MB, `jwalk`+`rayon`+`serde_json`), prove its JSON/classification output is byte-identical to the `cleaner_core.py` golden tests, and call it from the PS1 as a backend. UI and guards stay in PS1.

---

## 8. Measurements — synthetic "messy laptop" benchmark (Linux sandbox)

Environment: Python 3.12.16, Linux, `/tmp` (tmpfs, warm cache), git 2.47.3, no `pwsh`.
Script: `benchmark_cleaner.py` — 12 projects (30 source files + 900 `node_modules` files + 180 `target` files + 20 `__pycache__` + 78 `.venv` files each), 40 temp junk folders (Desktop/Downloads/Home), 40 Documents folders and 2,500 assorted files, built in a temp folder and removed on exit.

| Metric | Measured |
|---|---|
| Synthetic tree | **18,152 files · 1,014 folders · 100,117,092 B** logical (sparse) |
| Tree build time | 0.27 s |
| **First scan (scan + classification)** | **0.0755 s** → **≈240,569 files/s**, 1,265 MB/s logical (3 runs 0.075–0.076 s) |
| Classification | 92.8 MB reclaimable — `SAFE_CACHE` 12 (720 KB), `REBUILDABLE_DEP` 36 (88.9 MB), `STALE_WORKTREE_OR_TMP` 40 (3.1 MB) |
| Snapshot JSON | 1,015 directories · **0.120 MB** · serialisation 0.6–1.3 ms |
| Change simulation | new junk folder +80 MB, grown `target/debug/newrun` +60 MB, two duplicate 8 MB files |
| Second scan | 0.0748 s |
| **Growth delta** | **0.3 ms** — top growth `.../tmp_agent_run_20261226/frames +80.0 MB (new folder)`, `.../target/debug/newrun +60.0 MB`, new top-level folder `tmp_agent_run_20261226 +80.0 MB`, `big_iso +16.0 MB` |
| Duplicate pass (≥4 MB, head/tail 64 KB hash) | 0.068 s · 1 group (8 MB × 2 → 8 MB wasted) |
| **Peak process RSS** | **31.1 MB** |
| Unit tests | **53 passing** (~0.4 s) |

**Safety behaviour seen in the benchmark**: as soon as `project_03/target` was touched by a new build (+60 MB), the `REBUILDABLE_DEP` total dropped from 88.9 MB to 85.4 MB — that `target` left the reclaimable set through the `RECENTLY_MODIFIED` guard. That is **intended safe behaviour**; the delta report still shows the +60 MB growth.

> **Caveat**: these numbers come from Linux tmpfs with a warm cache; Windows NTFS + Defender + the PowerShell interpreter will be slower (roughly several times). Read them only as "the Python core scan cost scales linearly" and "the single-pass scan is not the bottleneck"; measure the real laptop with `scan_seconds` in v0.2.

---

## 9. Usage

### Windows — PowerShell (zero-install MVP)

```powershell
# 1) Status (no install, no scan)
powershell -NoProfile -ExecutionPolicy Bypass -File .\win-sweep.ps1 -Mode Status

# 2) Memory detail / live watch (Ctrl+C to stop)
powershell -NoProfile -ExecutionPolicy Bypass -File .\win-sweep.ps1 -Mode Memory -Top 15
powershell -NoProfile -ExecutionPolicy Bypass -File .\win-sweep.ps1 -Mode Watch -Interval 2 -DurationSec 60

# 3) Scan + growth delta vs. yesterday (the first day has nothing to compare)
powershell -NoProfile -ExecutionPolicy Bypass -File .\win-sweep.ps1 -Mode Scan -Top 20

# 4) Cleanup dry-run (moves nothing)
powershell -NoProfile -ExecutionPolicy Bypass -File .\win-sweep.ps1 -Mode Clean

# 5) Reviewable PowerShell commands (-WhatIf first) -> human review, then run
powershell -NoProfile -ExecutionPolicy Bypass -File .\win-sweep.ps1 -Mode GenCommands -OutFile .\cleanup_commands.ps1

# 6) Apply for real — Recycle Bin move (one ID at a time or all eligible), or a quarantine folder
powershell -NoProfile -ExecutionPolicy Bypass -File .\win-sweep.ps1 -Mode Clean -Apply -Id f_ab12cd34
powershell -NoProfile -ExecutionPolicy Bypass -File .\win-sweep.ps1 -Mode Clean -Apply
powershell -NoProfile -ExecutionPolicy Bypass -File .\win-sweep.ps1 -Mode Clean -Apply -QuarantineDir D:\WinSweepQuarantine

# 7) Permanent delete (not the default). Requires -Apply -Force plus typing DELETE
powershell -NoProfile -ExecutionPolicy Bypass -File .\win-sweep.ps1 -Mode Clean -Apply -Permanent -Force
```

- The first run is **always `-Mode Status` → `-Mode Scan -Top 20` → `-Mode Clean` (dry-run)**. `-Mode Scan` writes `%LOCALAPPDATA%\WinSweep\snapshots\snapshot-YYYY-MM-DD.json` and `last-summary.json`.
- Narrow the scope with `-Roots "C:\Users\demo\Projects","C:\Users\demo\Desktop"` for speed (the default is the whole `%USERPROFILE%`).
- `-NoGit` is an escape hatch for machines without git (not recommended). `-Category SAFE_CACHE` filters to one category.
- The script is saved as **UTF-8 BOM + CRLF** so comments and strings survive PS 5.1. `GenCommands -OutFile` also writes UTF-8 BOM.

### Cross-platform — Python core (verification, automation, Linux)

```bash
python3 -B -m unittest -v test_cleaner_core.py     # 53 tests
python3 -B benchmark_cleaner.py                    # synthetic benchmark (temp folder auto-removed)
python3 -B cleaner_core.py scan --root ~/Projects --snapshot-dir ~/.win_sweep/snapshots
python3 -B cleaner_core.py clean --root ~/Projects                # dry-run
python3 -B cleaner_core.py clean --root ~/Projects --apply --quarantine-dir /tmp/quarantine
python3 -B cleaner_core.py gen-cmds --root ~/Projects --out cleanup_commands.ps1
python3 -B cleaner_core.py delta --before a.json --after b.json
python3 -B cleaner_core.py memory --file memory.json
python3 -B cleaner_core.py duplicates --root ~/Projects --min-mb 100
```

---

## 10. Verification matrix (what actually ran, and what is unverified)

### Actually run and verified (Linux sandbox)

| Item | Method | Result |
|---|---|---|
| Classification & safety guards | `test_cleaner_core.py` (unittest; real temp files, real git repositories) | **53/53 passing** |
| Dry-run changes nothing | file system before/after; quarantine folder not created | pass |
| Quarantine moves only recyclable items | only node_modules/__pycache__/stray moved; `.env` folder, Documents, fresh, dirty repo, ORPHAN and git repo remain; `manifest.json` has 3 entries | pass |
| Pre-apply re-check | new file added after scan → skipped as `CHANGED_SINCE_SCAN` | pass |
| git guard | real `git init/clone/push` reproduces clean, dirty, unpushed, no-upstream, tracked, index.lock, prunable worktree, broken gitdir | all blocked / ORPHAN review as expected |
| Snapshot & delta | snapshot round-trip, atomic write (0 leftover tmp), 30-file prune, growth/new/shrink/removed/category deltas, leaf direct attribution | pass |
| PowerShell quoting safety | `'` and the four Unicode smart single quotes doubled; `$`/backtick/`"`/`$(...)` round-trip literally; control characters rejected; injection path stays one literal | pass |
| Memory JSON analysis | runaway/WSL/low-memory fixture + normal fixture | pass |
| Large duplicate detection | 3 identical files group, wasted math | pass |
| Synthetic benchmark | 18,152 files scanned in 0.0755 s, RSS 31.1 MB | done |
| PS1 static check | bracket/brace/paren balance (string- and comment-aware tokenizer), 0 smart quotes, UTF-8 BOM + CRLF | pass (**not a parser**) |

### Windows-only — **not executed on Linux (unverified)**

| Unverified item | Reason / note |
|---|---|
| PS1 parsing/execution in PowerShell 5.1/7 at all | no `pwsh` in the sandbox; only structural checks → **syntax/type errors are possible on the first Windows run** |
| `Get-CimInstance Win32_OperatingSystem`, `Win32_PerfRawData_PerfOS_Memory`, `Win32_LogicalDisk` | Windows CIM only |
| `Get-Process` working set/CPU, `Win32_Process` CommandLine | Windows only |
| `Microsoft.VisualBasic.FileIO.FileSystem::DeleteDirectory/DeleteFile(..., SendToRecycleBin)` | Windows .NET only. Whether `Add-Type -AssemblyName Microsoft.VisualBasic` works on PS7 with the Windows Desktop runtime needs a real check |
| `Shell.Application` NameSpace(10).MoveHere fallback | COM/Windows only, last resort |
| `ConvertTo-Json` snapshot write performance/memory on large trees | tens to hundreds of thousands of keys may be slow in PS 5.1 (documented risk) |
| `Read-Host` permanent-delete confirmation, cross-volume `Move-Item` quarantine | Windows interactive/filesystem only |
| Real scan speed on NTFS + Defender | very different from tmpfs |

**Recommended first-run order on Windows**: `-Mode Status` → `-Mode Scan -Roots <small test folder> -Top 20` → `-Mode Memory -Top 10` → `-Mode Clean -Roots <small test folder>` (dry-run) → `-Mode GenCommands -Roots <small test folder>` → widen to `%USERPROFILE%` only if everything is clean. If a line throws, the exception message is the bug report.

---

## 11. Risks, omissions, follow-ups (one or two lines each)

- **Biggest risk**: `win-sweep.ps1` cannot be executed on Linux, so the first PowerShell 5.1/7 run may hit a small syntax/type error (the core logic is covered by the 53 Python tests). Start on a small test folder and avoid `-Permanent` during bring-up.
- **Deliberately conservative / omitted in v0.1**: never delete inside a dirty/unpushed repository or anything modified in the last 24 h, even caches (safety first). No forced process kill, no automatic `wsl --shutdown`, no full-hash duplicate comparison, no general `dist/` or `build/` folders, no Cargo registry cache.

---

## 12. File map (repository root)

| File | Role |
|---|---|
| `README.md` | what it is, safety contract summary, quick start, first-run checklist |
| `docs/ARCHITECTURE.md` | this document — design, safety contract, benchmark, verification matrix |
| `win-sweep.ps1` | Windows PowerShell 5.1/7 single file (Status/Memory/Watch/Scan/Clean/GenCommands, UTF-8 BOM + CRLF, zero external dependencies) |
| `cleaner_core.py` | Python stdlib reference implementation + CLI (scan, classify, guards, snapshot, delta, quarantine, duplicates, memory parser, PS command generator) |
| `test_cleaner_core.py` | 132 unittest cases (real git repositories and real temp files; 53 v0.1 + 53 v0.2 + 26 v0.3) |
| `benchmark_cleaner.py` | builds a synthetic messy laptop → measures scan/delta/duplicates → removes its temp folder |
| `AGENT_CLEANUP_SNIPPET.md` | 12-line prevention rule for Codex `AGENTS.md` / Claude Code `CLAUDE.md` |

---

## 13. v0.2 addendum (2026-12-30) — monitors, DiagOutputDir guard, Windows CI

### 13.1 Windows PowerShell 5.1 first-run finding (fixed)
`@(New-Object 'System.Collections.Generic.List[object]')` throws `System.ArgumentException` in
Windows PowerShell 5.1 (PowerShell/PowerShell#27558). `Get-MemorySnapshot` (`top_processes = @($topList)`)
and `Get-DiskSummary` (`return @($out)`) used that pattern, so `Status`, `Memory` and `Watch` crashed while
`Scan` worked. Rule: create generic lists with `[System.Collections.Generic.List[T]]::new()` and return
`.ToArray()` instead of `@()`.

### 13.2 Guard order — new step 4b (`DiagOutputDir` bypass)
After sensitive-content (4) and before the manual hold (5): if the folder contains an extension-less 0-byte
file (or a file named `DiagOutputDir` / `RdClientAutoTrace`) → `NEVER_TOUCH` `DIAG_BYPASS_SENTINEL`.
The flag rolls up to parents, like `sensitive`, in both `win-sweep.ps1` (`$dirDiagBypass`) and
`cleaner_core.py` (`DirNode.diag_bypass`).

### 13.3 StorageMonitor v2.1 (`-Mode StorageMonitor` / `cleaner_core.py storage-monitor`)
- Read-only sentinel. Policy: Temp threshold 2 GiB, growth warning 0.5 GiB vs previous OK sample, 30-day
  history retention, reparse-point-blocked measurement, `AutoDeleteManagedFiles=false`.
- Targets (20): Temp, Windows Temp, CrashDumps (0.5), WER (0.5), Visual Studio Installer (3), notion-updater (2),
  Spotify\Data (2), Google DriveFS (20 — never delete), Ollama (20), WSL vhdx (30), uv cache (2), pip cache (2),
  Cargo registry (5), npm cache (2), actions-runner (5), LucasChessR (1), Brave cache (5), Codex runtimes (3),
  puccinialin (2), Codex projects (15).
- Measurement `Measure-SafeTree` / `measure_tree_safe`: any reparse point in an ancestor → `REPARSE_BLOCKED`;
  links inside the tree are skipped and counted (`skipped_links`); read errors → `PARTIAL`.
- Alerts: `SIZE_LIMIT`, `RAPID_GROWTH`, `LOW_DISK` (< 100 GiB free), `SCAN_PARTIAL`, `REPARSE_BLOCKED`.
- History: `%LOCALAPPDATA%\WinSweep\monitor\storage-history.jsonl` (one record per pass, pruned to `-RetentionDays 30`),
  `storage-status.json` (latest result).

### 13.4 MemoryMonitor v1.2 (`-Mode MemoryTrend` / `-Mode Orphans`)
- Sample (one per run; the opt-in task runs every 5 minutes): time, boot id (`LastBootUpTime`), RAM
  (`used_percent`, `available_gib`, `physical_gib`), commit, paged/nonpaged pool, standby, CPU, process count,
  top-30 groups (`name, count, private_gib, working_set_gib, handles, threads`) and top-60 process identities
  (`identity = pid|start-time`, so PID reuse never merges two processes).
- JSONL: `%LOCALAPPDATA%\WinSweep\monitor\memory-samples.jsonl`, pruned to `-MemoryRetentionDays 14`.
- Analysis: only the current boot session (baseline per boot); group and process rows with
  `Samples FirstGiB LastGiB DeltaGiB MinGiB MaxGiB FirstCount LastCount`; handle growth ≥ 1000/h and
  thread growth ≥ 100/h alerts (intervals ≥ 3 minutes only); high-memory report for samples ≥ 80 % with the
  peak's top groups and a Mem Reduct note (working-set trim ≠ released commit).
- `Orphans`: process whose parent PID no longer exists; `stockfish*` flagged `HIGH`. Report only —
  `AutoTerminate=false`; the report says so. Windows reuses PIDs, so it is a hint, not proof.

### 13.5 TempDryRun (`-Mode TempDryRun` / `cleaner_core.py temp-dryrun`)
Classifies the top-level entries of the temp root: `CANDIDATE`, `RECENT`, `PROTECTED_DIAG_BYPASS`,
`PROTECTED_HOLD`, `PROTECTED_SENSITIVE`, `ACTIVE_LOCK`, `REPARSE_SKIPPED`; flags Visual Studio
installer extraction folders (`setup.exe`). DRY-RUN only — no delete path exists.

### 13.6 ArchiveVerify (`-Mode ArchiveVerify` / `cleaner_core.py archive-verify`)
Read-only round-trip check of a retired-folder bundle: `SHA256.txt` format + archive SHA-256; ZIP member
SHA-256/bytes against `FileManifest-SHA256.csv` (tar.gz: archive hash + member list); optional `-DriveDir`
copy parity (size + SHA-256 per file). Prints `[PASS]/[FAIL]` checks + `ARCHIVE_VERIFY: PASS|FAIL`; exit code 2 on FAIL.
In PowerShell the zip is hashed entry by entry via `System.IO.Compression.ZipFile`; tar.gz member hashes are
checked by the Python core.

### 13.7 Opt-in background tasks (never auto-registered)
`-InstallTask` (only with `StorageMonitor` or `MemoryTrend`) registers `WinSweep-StorageMonitor` (daily 12:00) or
`WinSweep-MemoryTrend` (every 5 min) running `wscript.exe //B //NoLogo scripts\hidden-run.vbs <Mode> -Quiet`
(`hidden-run.vbs` uses `Shell.Run(cmd, 0, True)` so no console window flashes and the exit code is returned).
Settings: `DisallowStartIfOnBatteries`, `StopIfGoingOnBatteries`, `StartWhenAvailable`, `IgnoreNew`, 15-minute
limit. `-WhatIf` prints the plan; `-UninstallTask` removes the task. Logs: `%LOCALAPPDATA%\WinSweep\monitor`.

### 13.8 Windows CI
`.github/workflows/windows-ci.yml` (source: `scripts/windows-ci.workflow.yml`; the app connection cannot push
workflow files, so the owner creates it once on GitHub web) runs `scripts/ci-windows.ps1` on `windows-latest`:
PowerShell 5.1 version + parse check, every mode in a fresh `powershell.exe` child, the v0.2 modes, the
hidden-run.vbs launcher, `InstallTask -WhatIf`, ArchiveVerify PASS and tampered FAIL, then Python unittest (132)
and py_compile.


## 14. v0.3 addendum (2026-12-31) — AgentSessions (.claude / .codex) + harvested telemetry

### 14.1 `-Mode AgentSessions` (alias `-Mode ClaudeProjects`; `cleaner_core.py agent-sessions`)
- **Dry-run is default.** Deletion happens only with `-Apply` (and not with `-WhatIf`). `-KeepDays` default 7;
  `-ProjectFilter <glob>` (default `*`) filters Claude project folders; `-Providers claude,codex` (default both).
- **Claude** (`%USERPROFILE%\.claude\projects\<project>\`):
  - Candidates: stale `.jsonl` session transcripts (mtime older than `-KeepDays`) and stale cache directories
    (`cache`, `.cache`, `caches`, `__pycache__`, `.tmp`, `tmp`) whose newest mtime is older than `-KeepDays`
    and which contain no protected file.
  - Hard-protected (never candidates): `CLAUDE.md`, `settings*.json`, `memory.md`, any `*memory*.md/json/txt`,
    and files under `memory/` or `memories/`; recent sessions (`< -KeepDays`) are never candidates.
- **Codex** (`%USERPROFILE%\.codex\`):
  - Safe stale targets: `.tmp`, `archived_sessions`, `cache`, `sessions`, `log`, `tmp`. Units (files or dirs)
    are topmost stale units — a stale top-level dir is one candidate; a mixed dir is walked and only stale
    children become candidates.
  - **Report-only (never auto-deleted, even with `-Apply`)**: `.chatgpt-projects` — top subfolders with files,
    bytes/MiB, and latest write time (`report_only_totals` + `report_only` rows).
  - **Hard-protected (never touched/opened/hashed)**: `packages`, `plugins`, `.sandbox-bin`, `.sandbox`,
    `.sandbox-secrets`, `sqlite`, `skills`, `memories`, `memories_v2`, `attachments`, `dictation-history`,
    `auth.json`, `config.toml`, `AGENTS.md`, `instructions.md`, `rules`.
- **Archive verification**: with `-Apply -ArchiveTo <zip>`, every candidate file is archived under
  `claude/...` or `codex/...`; the ZIP is reopened and each member's byte length + SHA-256 is compared against
  the pre-archive source hash. Only when verified does deletion proceed; the archive SHA-256 is reported.
  On verification failure nothing is deleted, `archive.verified=false`, and exit code is 2.
- **Reparse safety**: symlinks/junctions are skipped (never followed, never deleted).
- **Python parity**: `analyze_agent_sessions`, `execute_agent_sessions`, `render_agent_sessions_report`,
  same constants (`CLAUDE_CACHE_DIR_NAMES`, `CODEX_SAFE_TARGETS`, `CODEX_HARD_PROTECTED`), same field names.

### 14.2 Harvested from `LEGACY_MONITORS_BACKUP_20261231.zip`
- **Atomic write `.tmp` leak fix**: `Write-TextFileAtomic` now writes `Path.<guid>.tmp`, replaces with
  `[IO.File]::Replace(tmp, dest, backup)` and deletes both `.tmp` and `.replace-backup` in `finally` — a failed
  Replace (e.g. destination locked) leaves no temp files. `Save-SweepSnapshot` and monitor status/history use it.
  Python `save_snapshot` already cleans its `tempfile` in `finally` (regression test added).
- **Brave Service Worker Cache**: new `StorageMonitor` target `brave_sw_cache` (limit 5.0 GiB) plus
  `Status`/`Scan` highlight `brave_sw_cache` — warns when `> -BraveCacheWarnGiB` (default 5 GiB).
- **VS Temp repeated installer folders**: `Status`/`Scan` highlight `vs_temp` counts top-level `%TEMP%`
  folders containing `setup.exe` (or named `VS`); `repeated=true` and `warn=true` (`REPEATED_EXTRACTION`)
  when 2+ folders exist or total ≥ `-VSTempWarnGiB` (default 0.5 GiB). Stat only; never deletes.
- Python parity: `analyze_storage_highlights`, `render_storage_highlights`, CLI `highlights`.

### 14.3 Tests and CI
- Python: 132 unittest cases (26 new: AgentSessions dry-run/keep-days/filter/hard-protected/auth.json never
  opened/report-only/archive SHA-256/verify-failure/CLI/atomic snapshot cleanup + highlights).
- Windows CI (`scripts/ci-windows.ps1`): AgentSessions fixture (mock `.claude`/`.codex` trees): dry-run text +
  JSON counts, `-KeepDays 60`, `-Providers claude -ProjectFilter *alpha*`, `ClaudeProjects` alias, `-ArchiveTo`
  dry-run no zip, `-Apply -ArchiveTo` SHA-256 verify + deletion, `-Apply` without archive, locked-destination
  atomic-write `.tmp` cleanup, Status/Scan highlights, StorageMonitor Brave SW target.


## 15. v0.7 addendum (2027-01-02) — MemCheck + orphan tmp / stale lock / .git lock diagnostics

### 15.1 `-Mode MemCheck` (READ-ONLY; `cleaner_core.py memcheck`) and `Status`
- Reads Win32_OperatingSystem + Win32_PerfRawData_PerfOS_Memory counters and Win32_Process (Name, ProcessId,
  ParentProcessId, CreationDate, WorkingSetSize, PrivatePageCount, CommandLine). Never writes, moves or kills.
- Output: physical RAM (used/free/total GB and %), Commit/Pagefile MB and %, top 12 processes by working set
  (name, PID, WS MB, private MB, one-line command-line summary capped at 120 chars + `...`).
- Report-only alerts: `[DUPLICATE_WORKER]` when two or more PIDs run the same worker script (`auto_frontier.py`,
  `run_stockfish_todo.py`; command-line basename boundary match) and `[ORPHAN_ENGINE]` for a `stockfish*` process
  whose parent PID is gone. Each alert prints one `Stop-Process -Id <PID>` hint; win-sweep itself never kills.
- Python parity: `analyze_memcheck`, `render_memcheck_report`, `detect_duplicate_workers`,
  `detect_orphan_engines`, `worker_script_name`, `summarize_command_line`. `Status` prints the same block and
  `memcheck` JSON field.

### 15.2 WorkSweep v0.7 rules (dry-run-first; Q454 containment invariants unchanged)
- `ORPHAN_TMP`: old `*.tmp` files under `work` (e.g. `*.engine.json.tmp`, `*.bin.tmp`) become recyclable
  candidates with the same age/age-floor/in-use probe/source-name/Recycle Bin path as other file targets.
- `[REPORT_ONLY: STALE_LOCK]`: `*.lock` / `*.lck` / `*.pid` files whose recorded PID (`{"pid": N}`, `pid=N`,
  bare N, or `name.N.lock`) is dead, or whose mtime is older than 60 min (when no PID is recorded). Report only:
  never candidates, never deleted. Python parity: `classify_stale_lock`, `parse_lock_pid`.
- `[REPORT_ONLY: GIT_LOCK]`: `.git` folders under the WorkRoot are walked read-only for `gc.log`, `gc.pid`,
  `index.lock` and `objects/pack/tmp_*`; every finding carries the safe command `git -c gc.auto=0 pull`.
  Python parity: `detect_git_lock_diagnostics`. `_is_strictly_within()` / `Test-TempPathWithin` root-itself and
  sibling-prefix refusal stay in force for every apply-time guard.
