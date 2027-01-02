<#
.SYNOPSIS
    win-sweep - Windows memory & storage monitor and AI coding-agent sprawl cleaner (single file, no install).

.DESCRIPTION
    Finds the folder sprawl left behind by Codex / Claude Code / Cursor / npm / uv / Cargo,
    classifies it safely, and shows memory, disk and day-over-day folder growth for
    Windows PowerShell 5.1+ / PowerShell 7+. Zero external module dependencies.

    Safety contract (safety-first):
      S1. Dry-run by default. Nothing moves unless -Apply is given.
      S2. Recycle Bin is the default. -Permanent requires -Apply -Force plus typing a confirmation.
      S3. Protected paths (system, documents, .git, AppData\Roaming, ...) are never touched.
      S4. Only allow-listed names (SAFE_CACHE / REBUILDABLE_DEP / STALE_TEMP) become candidates.
      S5. Files modified within 24 hours, fresh lock files (.lock/.pid) and paths used by running processes are blocked.
      S6. git repositories with uncommitted changes or unpushed commits are blocked.
      S7. NEVER_TOUCH and ORPHAN_CLONE_CHECK findings are never moved automatically (manual review only).
      S8. Every decision and action is written to a JSONL audit log. Recycle Bin moves are reversible.

.PARAMETER Mode
    Status (default): memory summary + free disk space + last scan summary
    Memory          : RAM/Commit/top processes/group summary ( -Json for structured output )
    Scan            : one-pass folder size scan + classification + snapshot + growth vs. previous snapshot
    Clean           : dry-run by default. With -Apply, moves to the Recycle Bin (or -QuarantineDir)
    Watch           : refresh memory/disk every -Interval seconds (Ctrl+C to stop)
    GenCommands     : generate reviewable PowerShell commands per finding (-WhatIf first)
    StorageMonitor  : v0.2 read-only StorageMonitor v2.1 (Temp 2 GiB / growth 0.5 GiB / 30-day history / reparse-blocked)
    MemoryTrend     : v0.2 MemoryMonitor v1.2 sample + leak trend (FirstGiB -> LastGiB -> DeltaGiB, 14-day JSONL)
    Orphans         : v0.2 orphan process report (stockfish* HIGH) - report only, never kills
    ArchiveVerify   : v0.2 retired-folder archive round-trip (SHA256.txt / ZIP member sha256 vs manifest / -DriveDir copy)
    TempDryRun      : v0.2 safe Temp cleanup dry-run (classify only; DiagOutputDir bypass files protected)
    WorkSweep       : v0.5 agent/project work folder sweep (work\packages, render cache, test .exe; outputs/ never touched)
    VenvAudit       : v0.6 read-only .venv inventory (MB, Python version, key packages, duplicate-package warnings)
    MemCheck        : v0.7 read-only RAM pressure (RAM/Commit GB %, top 12 with cmdline) + duplicate worker / orphan engine report (never kills)
    AgentSessions   : v0.3 Claude (.claude\projects) + Codex (.codex) session cleanup - DRY-RUN default; -Apply to delete
    ClaudeProjects  : v0.3 alias for -Mode AgentSessions -Providers claude

.PARAMETER Roots
    Scan roots. Defaults to the user profile (%USERPROFILE%).

.PARAMETER Category
    Category filter for Clean / GenCommands (default: every cleanable category).

.PARAMETER Id
    Restrict to specific finding IDs (e.g. f_ab12cd34).

.PARAMETER Apply
    Actually move items in Clean mode. Omit for a dry-run.

.PARAMETER Permanent
    Permanently delete instead of using the Recycle Bin. Requires -Apply -Force and typing DELETE.

.PARAMETER Force
    Explicitly allows -Permanent.

.PARAMETER Json
    Emit the result as JSON.

.PARAMETER NoGit
    Skip git state checks (not recommended; only for machines without git).

.PARAMETER Elevate
    v0.5 opt-in UAC: when the current session is not Administrator, re-launch this script
    as Administrator with Start-Process -Verb RunAs (original arguments forwarded safely,
    -Elevate stripped to prevent a loop). Never elevates unless this switch is given.

.PARAMETER IncludeSystemTemp
    v0.5 opt-in: also sweep exactly the Windows Temp root (%SystemRoot%\Temp). Requires
    Administrator; without it the root is skipped with SKIPPED_REQUIRES_ADMIN and a hint
    to rerun with -Elevate. Every other Windows system path is refused (hard whitelist).
    SoftwareDistribution\Download is never touched (unsafe without stopping the service).

.PARAMETER WorkRoot
    v0.5 WorkSweep root (default C:\Users\kimwo\Documents\Codex). Every `work` folder under it is scanned
    for work\packages, old test *.exe and old render cache files. outputs/output lives nowhere near a candidate.

.PARAMETER WorkMinAgeDays
    v0.5 WorkSweep age guard in days (default 7, clamped to a 1-day floor).

.PARAMETER ProtectSourcePdf
    v0.5 WorkSweep source-name guard, ON by default: source.pdf / original.* / input* / raw* render files
    are never candidates. Disable with -ProtectSourcePdf:$false.

.PARAMETER VenvRoots
    v0.6 VenvAudit roots (default: the user's Documents folder, plus .venvs when it exists). Read-only.

.PARAMETER VenvMaxDepth
    v0.6 VenvAudit folder depth limit below each root (default 4).

.PARAMETER MinAgeHours
    Do not touch candidates modified more recently than this many hours. Default 24.

.PARAMETER LockFreshMinutes
    A lock file (.lock/.lck/.pid) whose mtime is within this many minutes counts as in use. Default 60.

.PARAMETER Top
    Number of top rows to show. Default 15.

.PARAMETER Interval
    Watch refresh interval in seconds. Default 2.

.PARAMETER DurationSec
    Watch duration in seconds. 0 means run until Ctrl+C.

.PARAMETER RunawayMB
    Warning threshold (MB) for a single process or a dev/AI group total. Default 2048.
    Windows 'Memory Compression' is never a runaway; it is shown as informational Kernel Compression.

.PARAMETER WslWarnMB
    vmmemWSL warning threshold (MB). Default 1024.

.PARAMETER WarnFreePercent
    Free RAM LOW_MEMORY alert threshold (%). Default 10.

.PARAMETER WarnUsedPercent
    RAM used warning threshold (%). Default 70. At or above -> status WARN.

.PARAMETER CritUsedPercent
    RAM used critical threshold (%). Default 85. At or above -> status CRITICAL.

.PARAMETER WarnFreeGiB
    Free RAM warning threshold (GiB). Default 8. Below -> status WARN.

.PARAMETER CritFreeGiB
    Free RAM critical threshold (GiB). Default 4. Below -> status CRITICAL.

.PARAMETER SnapshotDir
    Snapshot folder. Default %LOCALAPPDATA%\WinSweep\snapshots.

.PARAMETER AuditDir
    Audit log folder. Default %LOCALAPPDATA%\WinSweep\audit.

.PARAMETER QuarantineDir
    With Clean -Apply, move items to this folder instead of the Recycle Bin (reversible quarantine).

.PARAMETER OutFile
    Output path for the GenCommands script.

.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File .\win-sweep.ps1 -Mode Status

.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File .\win-sweep.ps1 -Mode Scan -Top 20

.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File .\win-sweep.ps1 -Mode Clean

.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File .\win-sweep.ps1 -Mode Clean -Apply -Id f_ab12cd34

.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File .\win-sweep.ps1 -Mode GenCommands -OutFile .\cleanup_commands.ps1

.NOTES
    Uses Windows-only cmdlets (Get-CimInstance, Get-Process, Win32_Process, the Microsoft.VisualBasic
    Recycle Bin API, Shell.Application). It has not been executed on Windows yet; the identical classification
    and guard logic is exercised by cleaner_core.py + test_cleaner_core.py. Run -Mode Scan first on Windows.
#>
#Requires -Version 5.1
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
param(
    [Parameter(Position = 0)]
    [ValidateSet('Status', 'Memory', 'Scan', 'Clean', 'Watch', 'GenCommands', 'StorageMonitor', 'MemoryTrend', 'Orphans', 'ArchiveVerify', 'TempDryRun', 'TempClean', 'Hygiene', 'RepoAudit', 'AgentSessions', 'ClaudeProjects', 'WorkSweep', 'VenvAudit', 'MemCheck')]
    [string]$Mode = 'Status',

    [string[]]$Roots = @($env:USERPROFILE),

    [ValidateSet('SAFE_CACHE', 'REBUILDABLE_DEP', 'STALE_WORKTREE_OR_TMP', 'ORPHAN_CLONE_CHECK')]
    [string[]]$Category = @(),

    [string[]]$Id = @(),

    [switch]$Apply,
    [switch]$Permanent,
    [switch]$Force,
    [switch]$Json,
    [switch]$NoGit,
    [switch]$Elevate,
    [switch]$IncludeSystemTemp,

    [int]$MinAgeHours = 24,
    [int]$LockFreshMinutes = 60,
    [int]$Top = 15,
    [int]$Interval = 2,
    [int]$DurationSec = 0,
    [int]$RunawayMB = 2048,
    [int]$WslWarnMB = 1024,
    [double]$WarnFreePercent = 10,
    [double]$WarnUsedPercent = 70.0,
    [double]$CritUsedPercent = 85.0,
    [double]$WarnFreeGiB = 8.0,
    [double]$CritFreeGiB = 4.0,

    [string]$SnapshotDir = (Join-Path $env:LOCALAPPDATA 'WinSweep\snapshots'),
    [string]$AuditDir = (Join-Path $env:LOCALAPPDATA 'WinSweep\audit'),
    [string]$QuarantineDir = '',
    [string]$OutFile = '',

    [string]$MonitorDir = '',
    [string]$ArchiveDir = '',
    [string]$DriveDir = '',
    [string]$TempRoot = '',
    [double]$TempLimitGiB = 2.0,
    [double]$GrowthLimitGiB = 0.5,
    [int]$RetentionDays = 30,
    [int]$MemoryRetentionDays = 14,
    [double]$LowDiskFreeGiB = 100.0,
    [double]$HighMemoryPercent = 80.0,
    [Alias('TempMinAgeHours')]
    [int]$MinTempAgeHours = 24,
    [string[]]$Providers = @('claude', 'codex'),
    [string]$ProjectFilter = '*',
    [int]$KeepDays = 7,
    [string]$ArchiveTo = '',
    [string]$ClaudeRoot = '',
    [string]$CodexRoot = '',
    [string]$BraveUserData = '',
    [double]$BraveCacheWarnGiB = 5.0,
    [double]$VSTempWarnGiB = 0.5,
    [switch]$Quiet,
    [switch]$InstallTask,
    [switch]$UninstallTask,

    [switch]$EmitScheduledTaskScript,
    [string]$SpotifyPrefsPath = '',
    [string]$DocumentsRoot = '',
    [string[]]$ProtectedRepo = @('K-PoF RnE'),
    [double]$BraveMaxGB = 5.0,
    [double]$VSHygieneGiB = 2.0,
    [string]$WorkRoot = 'C:\Users\kimwo\Documents\Codex',
    [int]$WorkMinAgeDays = 7,
    [switch]$ProtectSourcePdf = $true,
    [string[]]$VenvRoots = @(),
    [int]$VenvMaxDepth = 4
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Q179: snapshot the script-level bound parameters before any function runs. Inside a
# function $PSBoundParameters is that function's own binding (empty for Start-ElevatedSelf),
# so reading it there silently dropped -Mode/-IncludeSystemTemp/-Apply from the -Elevate
# UAC relaunch. Start-ElevatedSelf hands this snapshot to Build-ElevateArgumentList.
$script:ScriptBoundParameters = $PSBoundParameters

# ---------------------------------------------------------------------------
# 0. Constants (same rules as cleaner_core.py)
# ---------------------------------------------------------------------------
$script:SafeCacheNames = @(
    '__pycache__', '.pytest_cache', '.mypy_cache', '.ruff_cache', '.hypothesis',
    '.tox', '.nox', '.pytype', '.parcel-cache', '.turbo', '.sass-cache'
)
$script:DepRules = @{
    'node_modules' = @('package.json', 'package-lock.json', 'pnpm-lock.yaml', 'yarn.lock')
    'target'       = @('cargo.toml', 'pom.xml')
    '.venv'        = @('pyproject.toml', 'requirements.txt', 'setup.py', 'pipfile', 'setup.cfg')
    'venv'         = @('pyproject.toml', 'requirements.txt', 'setup.py', 'pipfile', 'setup.cfg')
    '.next'        = @('package.json')
    '.nuxt'        = @('package.json')
    '.svelte-kit'  = @('package.json')
    '.gradle'      = @('build.gradle', 'build.gradle.kts', 'settings.gradle', 'settings.gradle.kts')
}
$script:GlobalCacheSuffixes = @(
    '/appdata/local/pip/cache',
    '/appdata/local/npm-cache',
    '/appdata/local/pnpm/store',
    '/appdata/local/uv/cache',
    '/appdata/local/yarn/cache'
)
$script:TempDirPattern = '^(?:(?:tmp|temp|scratch|scratchpad|dump|dumps|stray|junk|new[ _-]?folder|새 ?폴더|임시|임시 ?폴더|테스트 ?폴더)(?:[ _-].*)?|(?:agent|codex|claude|cursor|gpt)[_-]?(?:tmp|temp|scratch|sandbox|work|dump)(?:[ _-].*)?|.+[_-](?:tmp|temp|dump|scratch)_?\d*)$'
$script:SensitiveExact = @('.env', '.npmrc', '.pypirc', '.netrc')
$script:SensitiveSuffixes = @('.pem', '.key', '.p12', '.pfx', '.kdbx', '.db', '.sqlite', '.sqlite3', '.duckdb')
$script:SensitivePrefixes = @('id_rsa', 'id_ed25519', 'id_ecdsa')
$script:HoldNames = @('.win_sweep_hold')
$script:DiagBypassNames = @('diagoutputdir', 'rdclientautotrace')
$script:ManifestNames = @(
    'package.json', 'pyproject.toml', 'cargo.toml', 'pom.xml', 'build.gradle',
    'build.gradle.kts', 'go.mod', 'gemfile', 'composer.json', 'setup.py',
    'pipfile', 'setup.cfg', 'package-lock.json', 'pnpm-lock.yaml', 'yarn.lock'
)
$script:LockExact = @('.lock', '.cargo-lock')
$script:LockSuffixes = @('.lock', '.lck', '.pid')
$script:SkipDirNames = @('$recycle.bin', 'system volume information')
$script:SystemTempSuffixes = @('/appdata/local/temp', '/windows/temp')
$script:ProtectedSegments = @(
    'windows', 'program files', 'program files (x86)', 'programdata',
    '$recycle.bin', 'system volume information',
    '.ssh', '.gnupg', '.aws', '.azure', '.kube',
    'documents', '문서', 'pictures', '사진', 'music', '음악', 'videos', '동영상'
)
$script:CategoryOrder = @{
    'SAFE_CACHE' = 0; 'REBUILDABLE_DEP' = 1; 'STALE_WORKTREE_OR_TMP' = 2
    'ORPHAN_CLONE_CHECK' = 3; 'NEVER_TOUCH' = 4
}
$script:AgentClaudeCacheDirNames = @('cache', '.cache', 'caches', '__pycache__', '.tmp', 'tmp')
$script:AgentClaudeMemoryDirs = @('memory', 'memories')
$script:CodexSafeTargets = @('.tmp', 'archived_sessions', 'cache', 'sessions', 'log', 'tmp')
$script:CodexHardProtected = @(
    'packages', 'plugins', '.sandbox-bin', '.sandbox', '.sandbox-secrets', 'sqlite',
    'skills', 'memories', 'memories_v2', 'attachments', 'dictation-history',
    'auth.json', 'config.toml', 'AGENTS.md', 'instructions.md', 'rules'
)

$script:GitAvailable = $null
$script:GitStateCache = @{}
$script:GitTrackedCache = @{}
$script:Utf8NoBom = New-Object -TypeName System.Text.UTF8Encoding -ArgumentList $false
$script:Utf8Bom = New-Object -TypeName System.Text.UTF8Encoding -ArgumentList $true

# ---------------------------------------------------------------------------
# 1. Shared helpers
# ---------------------------------------------------------------------------
function Format-ByteSize {
    param([Parameter(Mandatory = $true)][long]$Bytes)
    if ($Bytes -lt 1024) { return ('{0} B' -f $Bytes) }
    $units = @('KB', 'MB', 'GB', 'TB')
    $value = [double]$Bytes
    $idx = -1
    do {
        $value = $value / 1024.0
        $idx++
    } while ($value -ge 1024.0 -and $idx -lt ($units.Count - 1))
    return ('{0:0.0} {1}' -f $value, $units[$idx])
}

function Get-FullPath {
    param([Parameter(Mandatory = $true)][string]$Path)
    if (-not [System.IO.Path]::IsPathRooted($Path)) {
        $cwd = (Get-Location).ProviderPath
        $Path = [System.IO.Path]::Combine($cwd, $Path)
    }
    $full = [System.IO.Path]::GetFullPath($Path)
    if ($full.Length -gt 3) { $full = $full.TrimEnd('\') }
    return $full
}

function ConvertTo-PsLiteral {
    # PowerShell treats both the ASCII single quote and Unicode typographic single quotes as string
    # delimiters, so each one is doubled to escape it.
    param([Parameter(Mandatory = $true)][AllowEmptyString()][string]$Value)
    if ([string]::IsNullOrEmpty($Value)) {
        throw 'an empty path cannot be quoted as a PowerShell literal.'
    }
    if ($Value -match '[\x00-\x1F\x7F]') {
        throw 'a path containing control characters cannot be used to generate a PowerShell command.'
    }
    $escaped = $Value -replace '([\u2018\u2019\u201A\u201B''])', '$1$1'
    return "'" + $escaped + "'"
}

function Get-SafeComment {
    param([AllowEmptyString()][string]$Text)
    $chars = New-Object 'System.Collections.Generic.List[char]'
    foreach ($ch in $Text.ToCharArray()) {
        if ([int]$ch -lt 32 -or [int]$ch -eq 127) { $chars.Add(' ') } else { $chars.Add($ch) }
    }
    return (-join $chars)
}

function Get-FindingId {
    param([Parameter(Mandatory = $true)][string]$Path)
    $norm = (Get-FullPath $Path).ToLowerInvariant()
    $sha1 = [System.Security.Cryptography.SHA1]::Create()
    try {
        $hash = $sha1.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($norm))
    } finally {
        $sha1.Dispose()
    }
    $hex = ''
    for ($i = 0; $i -lt 4; $i++) { $hex += $hash[$i].ToString('x2') }
    return "f_$hex"
}

function Test-SensitiveFile {
    param([string]$NameLower)
    if ($script:SensitiveExact -contains $NameLower) { return $true }
    if ($NameLower.StartsWith('.env.')) { return $true }
    foreach ($s in $script:SensitiveSuffixes) {
        if ($NameLower.EndsWith($s)) { return $true }
    }
    foreach ($p in $script:SensitivePrefixes) {
        if ($NameLower.StartsWith($p)) { return $true }
    }
    return $false
}

function Test-LockLike {
    param([string]$NameLower)
    if ($script:LockExact -contains $NameLower) { return $true }
    foreach ($s in $script:LockSuffixes) {
        if ($NameLower.EndsWith($s)) { return $true }
    }
    return $false
}

function Test-TempName {
    param([string]$Name)
    return ($Name -match $script:TempDirPattern)
}

function Get-ProtectedReason {
    param([Parameter(Mandatory = $true)][string]$Path)
    $posix = $Path.Replace('\', '/').ToLowerInvariant()
    $segments = @($posix.Split('/') | Where-Object { $_ -ne '' })
    foreach ($seg in $segments) {
        if ($seg -eq '.git') { return 'GIT_METADATA_PATH' }
    }
    foreach ($seg in $segments) {
        if ($script:ProtectedSegments -contains $seg) { return "PROTECTED_PATH: $seg" }
        if ($seg.StartsWith('onedrive')) { return 'PROTECTED_PATH: OneDrive' }
    }
    $n = $segments.Count
    for ($i = 0; $i -lt ($n - 1); $i++) {
        if ($segments[$i] -eq 'appdata' -and $segments[$i + 1] -eq 'roaming') {
            return 'PROTECTED_PATH: AppData\Roaming'
        }
        if ($segments[$i] -eq 'appdata' -and $segments[$i + 1] -eq 'local' -and ($i + 2) -lt $n -and $segments[$i + 2] -eq 'packages') {
            return 'PROTECTED_PATH: AppData\Local\Packages'
        }
    }
    return $null
}

function Test-GlobalCachePath {
    param([string]$Path)
    $posix = $Path.Replace('\', '/').ToLowerInvariant()
    foreach ($suf in $script:GlobalCacheSuffixes) {
        if ($posix.EndsWith($suf)) { return $true }
    }
    return $false
}

function Test-SystemTempRoot {
    # Is this the standard temp root itself (e.g. AppData\Local\Temp, Windows\Temp)?
    param([string]$Path)
    $posix = $Path.Replace('\', '/').ToLowerInvariant().TrimEnd('/')
    foreach ($suf in $script:SystemTempSuffixes) {
        if ($posix.EndsWith($suf)) { return $true }
    }
    return $false
}

function Test-IsReparse {
    param([System.IO.FileSystemInfo]$Entry)
    try {
        return (($Entry.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0)
    } catch {
        return $true
    }
}

# ---------------------------------------------------------------------------
# 2. Git safety guards
# ---------------------------------------------------------------------------
function Test-GitAvailable {
    if ($null -eq $script:GitAvailable) {
        $cmd = Get-Command -Name 'git' -ErrorAction SilentlyContinue
        $script:GitAvailable = ($null -ne $cmd)
    }
    return $script:GitAvailable
}

function Invoke-Git {
    param([string]$Repo, [string[]]$Arguments)
    if (-not (Test-GitAvailable)) {
        return [pscustomobject]@{ Ok = $false; ExitCode = -1; Out = '' }
    }
    $prev = $env:GIT_OPTIONAL_LOCKS
    $env:GIT_OPTIONAL_LOCKS = '0'
    try {
        $raw = & git -C $Repo @Arguments 2>$null
        $code = $LASTEXITCODE
    } catch {
        $raw = @()
        $code = -1
    } finally {
        if ($null -eq $prev) {
            Remove-Item Env:\GIT_OPTIONAL_LOCKS -ErrorAction SilentlyContinue
        } else {
            $env:GIT_OPTIONAL_LOCKS = $prev
        }
    }
    $text = ''
    if ($null -ne $raw) { $text = (@($raw) -join "`n") }
    return [pscustomobject]@{ Ok = ($code -eq 0); ExitCode = $code; Out = $text }
}

function Get-RepoState {
    param([string]$Repo)
    $key = $Repo.ToLowerInvariant()
    if ($script:GitStateCache.ContainsKey($key)) { return $script:GitStateCache[$key] }
    $state = [pscustomobject]@{ Ok = $false; Dirty = $false; Unpushed = $false; Error = '' }
    if (-not (Test-GitAvailable)) {
        $state.Error = 'git executable not found'
        $script:GitStateCache[$key] = $state
        return $state
    }
    $r = Invoke-Git -Repo $Repo -Arguments @('status', '--porcelain')
    if (-not $r.Ok) {
        $state.Error = 'git status failed'
        $script:GitStateCache[$key] = $state
        return $state
    }
    $state.Ok = $true
    if (-not [string]::IsNullOrWhiteSpace($r.Out)) { $state.Dirty = $true }
    $ru = Invoke-Git -Repo $Repo -Arguments @('rev-parse', '--abbrev-ref', '--symbolic-full-name', '@{u}')
    if ($ru.Ok -and -not [string]::IsNullOrWhiteSpace($ru.Out)) {
        $rc = Invoke-Git -Repo $Repo -Arguments @('rev-list', '--count', '@{u}..HEAD')
        if ($rc.Ok) {
            $n = 0
            if ([int]::TryParse($rc.Out.Trim(), [ref]$n)) { $state.Unpushed = ($n -gt 0) } else { $state.Unpushed = $true }
        } else {
            $state.Unpushed = $true
        }
    } else {
        $rc = Invoke-Git -Repo $Repo -Arguments @('rev-list', '--count', 'HEAD')
        if ($rc.Ok) {
            $n = 0
            if ([int]::TryParse($rc.Out.Trim(), [ref]$n)) { $state.Unpushed = ($n -gt 0) } else { $state.Unpushed = $true }
        }
    }
    $script:GitStateCache[$key] = $state
    return $state
}

function Test-GitTracked {
    param([string]$Repo, [string]$Candidate)
    $rel = ''
    if ($Candidate.Length -gt $Repo.Length -and $Candidate.StartsWith($Repo, [System.StringComparison]::OrdinalIgnoreCase)) {
        $rel = $Candidate.Substring($Repo.Length).TrimStart('\').Replace('\', '/')
    }
    if ([string]::IsNullOrEmpty($rel)) { return $false }
    $key = ($Repo + '|' + $rel).ToLowerInvariant()
    if ($script:GitTrackedCache.ContainsKey($key)) { return $script:GitTrackedCache[$key] }
    $r = Invoke-Git -Repo $Repo -Arguments @('ls-files', '--', $rel)
    $val = $null
    if ($r.Ok) { $val = (-not [string]::IsNullOrWhiteSpace($r.Out)) }
    $script:GitTrackedCache[$key] = $val
    return $val
}

function Find-EnclosingRepo {
    param([string]$Path)
    $cur = Get-FullPath $Path
    while ($true) {
        $gitPath = [System.IO.Path]::Combine($cur, '.git')
        if (Test-Path -LiteralPath $gitPath) { return $cur }
        $parent = [System.IO.Path]::GetDirectoryName($cur)
        if ([string]::IsNullOrEmpty($parent) -or $parent -eq $cur) { return $null }
        $cur = $parent
    }
}

function Test-GitDirLinkBroken {
    param([string]$GitFilePath)
    try {
        $raw = Get-Content -LiteralPath $GitFilePath -TotalCount 1 -ErrorAction Stop
    } catch {
        return $true
    }
    if ($null -eq $raw) { return $true }
    $first = ([string]$raw).Trim()
    if (-not $first.StartsWith('gitdir:', [System.StringComparison]::OrdinalIgnoreCase)) { return $true }
    $target = $first.Substring(7).Trim()
    if ([string]::IsNullOrEmpty($target)) { return $true }
    if (-not [System.IO.Path]::IsPathRooted($target)) {
        $target = [System.IO.Path]::Combine([System.IO.Path]::GetDirectoryName($GitFilePath), $target)
    }
    return (-not (Test-Path -LiteralPath $target))
}

function Get-ActiveProcessCommandLines {
    $lines = New-Object 'System.Collections.Generic.List[string]'
    try {
        foreach ($proc in @(Get-CimInstance -ClassName Win32_Process -ErrorAction Stop)) {
            if ($null -ne $proc.CommandLine -and $proc.CommandLine.Length -gt 0) { $lines.Add([string]$proc.CommandLine) }
            if ($null -ne $proc.ExecutablePath -and $proc.ExecutablePath.Length -gt 0) { $lines.Add([string]$proc.ExecutablePath) }
        }
    } catch {
        # Other guards still work even if the process list cannot be read.
    }
    return $lines
}

function Test-PathInUse {
    param([string]$Path, [System.Collections.Generic.List[string]]$CommandLines)
    if ($null -eq $CommandLines) { return $false }
    foreach ($line in $CommandLines) {
        if ($line.IndexOf($Path, [System.StringComparison]::OrdinalIgnoreCase) -ge 0) { return $true }
    }
    return $false
}

# ---------------------------------------------------------------------------
# 2b. v0.5 strict in-use probe (shared by TempDryRun / TempClean / WorkSweep)
#     Default ON, no opt-out. Never force-closes handles, never writes:
#     content, mtime and attributes are left untouched by the probe.
# ---------------------------------------------------------------------------
$script:InUseProbeMaxFiles = 2000

function Get-FileInUseDetail {
    # Exclusive probe: open ReadWrite / FileShare.None, then close immediately.
    # '' means free; anything else (sharing violation, access denied, other) is
    # conservative IN_USE_SKIPPED material.
    param([Parameter(Mandatory = $true)][string]$FilePath)
    $fs = $null
    try {
        $fs = [System.IO.File]::Open($FilePath, [System.IO.FileMode]::Open, [System.IO.FileAccess]::ReadWrite, [System.IO.FileShare]::None)
        return ''
    } catch [System.IO.IOException] {
        $hr = 0
        try { $hr = [int]$_.Exception.HResult } catch { $hr = 0 }
        if ($hr -eq -2147024864 -or $hr -eq -2147024863) { return ('SHARING_VIOLATION 0x{0:X8}' -f $hr) }
        if ($hr -eq -2147024891) { return 'ACCESS_DENIED' }
        return ('PROBE_ERROR 0x{0:X8}' -f $hr)
    } catch [System.UnauthorizedAccessException] {
        return 'ACCESS_DENIED'
    } catch {
        return ('PROBE_ERROR: ' + $_.Exception.Message)
    } finally {
        if ($null -ne $fs) { try { $fs.Dispose() } catch { } }
    }
}

function Get-TempEntryInUseDetail {
    # File: exclusive probe. Folder: every file inside must pass (max 2000 files);
    # one locked/denied/unenumerable file (or too many files) locks the WHOLE folder.
    param([Parameter(Mandatory = $true)][string]$Path, [bool]$IsDir)
    if (-not $IsDir) { return (Get-FileInUseDetail -FilePath $Path) }
    $count = 0
    $stack = [System.Collections.Generic.Stack[string]]::new()
    $stack.Push($Path)
    while ($stack.Count -gt 0) {
        $cur = $stack.Pop()
        $sub = @()
        try { $sub = @([System.IO.DirectoryInfo]::new($cur).GetFileSystemInfos()) }
        catch { return ('ENUMERATION_FAILED: ' + $cur) }
        foreach ($s in $sub) {
            if (Test-IsReparse -Entry $s) { continue }
            if ($s -is [System.IO.DirectoryInfo]) { $stack.Push($s.FullName); continue }
            $count++
            if ($count -gt $script:InUseProbeMaxFiles) { return ('FILE_LIMIT_EXCEEDED: >' + $script:InUseProbeMaxFiles + ' files') }
            $d = Get-FileInUseDetail -FilePath $s.FullName
            if ($d) { return ($d + ': ' + $s.Name) }
        }
    }
    return ''
}

# ---------------------------------------------------------------------------
# 3. Memory monitor
# ---------------------------------------------------------------------------
function Get-MemorySnapshot {
    param([int]$TopN = 15)
    $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
    $totalBytes = [double]$os.TotalVisibleMemorySize * 1KB
    $freeBytes = [double]$os.FreePhysicalMemory * 1KB
    $usedBytes = $totalBytes - $freeBytes
    $usedPercent = 0.0
    if ($totalBytes -gt 0) { $usedPercent = [math]::Round(($usedBytes / $totalBytes) * 100.0, 1) }

    $commitBytes = $null
    $commitLimit = $null
    try {
        $perf = Get-CimInstance -ClassName Win32_PerfRawData_PerfOS_Memory -ErrorAction Stop
        $commitBytes = [double]$perf.CommittedBytes
        $commitLimit = [double]$perf.CommitLimit
    } catch {
        # If the performance counter cannot be read, leave Commit as n/a.
    }

    $all = @(Get-Process -ErrorAction SilentlyContinue)
    $groups = @{}
    foreach ($p in $all) {
        $gname = $p.ProcessName
        $ws = 0.0
        try { $ws = [double]$p.WorkingSet64 } catch { $ws = 0.0 }
        if ($groups.ContainsKey($gname)) { $groups[$gname] = [double]$groups[$gname] + $ws }
        else { $groups[$gname] = $ws }
    }
    $groupsMb = [ordered]@{}
    foreach ($kv in @($groups.GetEnumerator() | Sort-Object Value -Descending | Select-Object -First 25)) {
        $groupsMb[$kv.Key] = [math]::Round([double]$kv.Value / 1MB, 1)
    }

    # PowerShell 5.1: @(New-Object List[object]) throws ArgumentException (PowerShell/PowerShell#27558);
    # construct with ::new() and use ToArray() instead of @().
    $topList = [System.Collections.Generic.List[object]]::new()
    foreach ($p in @($all | Sort-Object WorkingSet64 -Descending | Select-Object -First $TopN)) {
        $ws = 0.0; $priv = 0.0; $cpu = 0.0
        try { $ws = [double]$p.WorkingSet64 } catch { }
        try { $priv = [double]$p.PrivateMemorySize64 } catch { }
        try { if ($null -ne $p.CPU) { $cpu = [double]$p.CPU } } catch { }
        $topList.Add([pscustomobject]@{
            name = $p.ProcessName
            pid = $p.Id
            working_set_mb = [math]::Round($ws / 1MB, 1)
            private_mb = [math]::Round($priv / 1MB, 1)
            cpu_s = [math]::Round($cpu, 1)
        })
    }

    return [pscustomobject]@{
        timestamp = (Get-Date).ToString('o')
        total_mb = [math]::Round($totalBytes / 1MB, 1)
        free_mb = [math]::Round($freeBytes / 1MB, 1)
        used_mb = [math]::Round($usedBytes / 1MB, 1)
        used_percent = $usedPercent
        commit_mb = ($(if ($null -ne $commitBytes) { [math]::Round($commitBytes / 1MB, 1) } else { $null }))
        commit_limit_mb = ($(if ($null -ne $commitLimit) { [math]::Round($commitLimit / 1MB, 1) } else { $null }))
        top_processes = $topList.ToArray()
        groups_mb = $groupsMb
    }
}

function Resolve-MemoryAlerts {
    param([Parameter(Mandatory = $true)]$Snap)
    $alerts = New-Object 'System.Collections.Generic.List[string]'
    $suggestions = New-Object 'System.Collections.Generic.List[string]'
    $usedPct = [double]$Snap.used_percent
    $freePct = 100.0 - $usedPct
    $freeGiB = [double]$Snap.free_mb / 1024.0
    if ($freePct -lt $WarnFreePercent) {
        $alerts.Add(('LOW_MEMORY: free RAM {0:0.0}% (< {1:g}%), {2:0} MB free' -f $freePct, $WarnFreePercent, [double]$Snap.free_mb))
    }
    $kernelCompression = [System.Collections.Generic.List[object]]::new()
    foreach ($p in @($Snap.top_processes)) {
        $ws = [double]$p.working_set_mb
        if ($ws -ge [double]$RunawayMB) {
            $pname = [string]$p.name
            if ($pname.ToLowerInvariant() -eq 'memory compression') {
                # Windows kernel memory compression (huge shared working set, private ~6 MB, CPU 0s)
                # is normal system behaviour: informational Kernel Compression, never RUNAWAY_PROCESS.
                $kernelCompression.Add([pscustomobject]@{
                    category = 'Kernel Compression'
                    name = $pname
                    pid = $p.pid
                    working_set_mb = $ws
                    private_mb = [double]$p.private_mb
                    cpu_s = [double]$p.cpu_s
                })
            } else {
                $alerts.Add(('RUNAWAY_PROCESS: {0} (PID {1}) {2:0} MB' -f $pname, $p.pid, $ws))
            }
        }
    }
    $devSet = @('node', 'python', 'python3', 'cargo', 'rustc', 'codex', 'claude', 'code', 'cursor', 'windsurf')
    $groups = [System.Collections.Generic.List[object]]::new()
    $groupsObj = $Snap.groups_mb
    if ($groupsObj -is [System.Collections.IDictionary]) {
        foreach ($k in @($groupsObj.Keys)) {
            $groups.Add([pscustomobject]@{ name = [string]$k; working_set_mb = [double]$groupsObj[$k] })
        }
    } else {
        foreach ($prop in $groupsObj.PSObject.Properties) {
            $groups.Add([pscustomobject]@{ name = $prop.Name; working_set_mb = [double]$prop.Value })
        }
    }
    $sortedGroups = @($groups | Sort-Object working_set_mb -Descending)
    $wslSeen = $false
    $wslMsg = 'WSL2 memory reclaim: after saving and closing work inside WSL, run wsl --shutdown in PowerShell (never run automatically)'
    $devMsg = 'Large dev/AI process group - close idle sessions/terminals or check PIDs with -Mode Memory -Top 15'
    foreach ($g in $sortedGroups) {
        $nl = ([string]$g.name).ToLowerInvariant()
        if (($nl -eq 'vmmemwsl' -or $nl -eq 'vmmem') -and $g.working_set_mb -ge [double]$WslWarnMB) {
            $wslSeen = $true
            $alerts.Add(('WSL_MEMORY: {0} {1:0} MB' -f $g.name, $g.working_set_mb))
            if (-not $suggestions.Contains($wslMsg)) { $suggestions.Add($wslMsg) }
        } elseif (($devSet -contains $nl) -and $g.working_set_mb -ge [double]$RunawayMB) {
            $alerts.Add(('AI_DEV_GROUP_HIGH: {0} total {1:0} MB' -f $g.name, $g.working_set_mb))
            if (-not $suggestions.Contains($devMsg)) { $suggestions.Add($devMsg) }
        }
    }
    # Threshold-based RAM pressure: CRITICAL only at used >= 85% or free < 4 GiB;
    # WARN at used >= 70% or free < 8 GiB. Other alerts lift OK -> WARN, never to CRITICAL.
    $pressure = 'OK'
    if ($usedPct -ge [double]$CritUsedPercent -or $freeGiB -lt [double]$CritFreeGiB) { $pressure = 'CRITICAL' }
    elseif ($usedPct -ge [double]$WarnUsedPercent -or $freeGiB -lt [double]$WarnFreeGiB) { $pressure = 'WARN' }
    $status = $pressure
    if ($status -eq 'OK' -and $alerts.Count -gt 0) { $status = 'WARN' }
    return [pscustomobject]@{
        status = $status
        pressure = $pressure
        alerts = @($alerts)
        suggestions = @($suggestions)
        kernel_compression = $kernelCompression.ToArray()
        top_groups = $sortedGroups
        wsl_warn = $wslSeen
    }
}

function Get-DiskSummary {
    $out = [System.Collections.Generic.List[object]]::new()
    try {
        $disks = @(Get-CimInstance -ClassName Win32_LogicalDisk -Filter 'DriveType=3' -ErrorAction Stop)
        foreach ($d in $disks) {
            $size = [double]$d.Size
            $free = [double]$d.FreeSpace
            $pct = 0.0
            if ($size -gt 0) { $pct = [math]::Round(($free / $size) * 100.0, 1) }
            $out.Add([pscustomobject]@{
                drive = [string]$d.DeviceID
                size_gb = [math]::Round($size / 1GB, 1)
                free_gb = [math]::Round($free / 1GB, 1)
                free_percent = $pct
            })
        }
    } catch {
        # Continue without disk information.
    }
    return $out.ToArray()
}

function Write-MemoryReport {
    param($Snap, $Analysis, [switch]$AsJson)
    if ($AsJson) {
        $Snap | Add-Member -NotePropertyName analysis -NotePropertyValue $Analysis -Force
        Write-Output ($Snap | ConvertTo-Json -Depth 6)
        return
    }
    $lines = New-Object 'System.Collections.Generic.List[string]'
    $lines.Add(('=== win-sweep Memory [{0}] {1} ===' -f $Analysis.status, $Snap.timestamp))
    $lines.Add(('RAM: used {0:0} MB / {1:0} MB ({2:0.0}%) · free {3:0} MB' -f [double]$Snap.used_mb, [double]$Snap.total_mb, [double]$Snap.used_percent, [double]$Snap.free_mb))
    if ($null -ne $Snap.commit_mb -and $null -ne $Snap.commit_limit_mb) {
        $commitPct = 0.0
        if ([double]$Snap.commit_limit_mb -gt 0) { $commitPct = ([double]$Snap.commit_mb / [double]$Snap.commit_limit_mb) * 100.0 }
        $lines.Add(('Commit: {0:0} / {1:0} MB ({2:0.0}%)' -f [double]$Snap.commit_mb, [double]$Snap.commit_limit_mb, $commitPct))
    }
    $lines.Add('Top processes:')
    foreach ($p in @($Snap.top_processes)) {
        $lines.Add(('  {0,-18} PID {1,-6} {2,8:N0} MB  (private {3:N0} MB, CPU {4:N0}s)' -f $p.name, $p.pid, [double]$p.working_set_mb, [double]$p.private_mb, [double]$p.cpu_s))
    }
    if ($Analysis.top_groups.Count -gt 0) {
        $parts = @($Analysis.top_groups | Select-Object -First 8 | ForEach-Object { '{0} {1:N0} MB' -f $_.name, $_.working_set_mb })
        $lines.Add('Top groups: ' + ($parts -join ', '))
    }
    foreach ($a in @($Analysis.alerts)) { $lines.Add('  ! ' + $a) }
    foreach ($k in @($Analysis.kernel_compression)) {
        $lines.Add(('  i [Kernel Compression] {0} (PID {1}) {2:0} MB working set (private {3:0} MB) - Windows kernel memory compression (informational, not a runaway process)' -f $k.name, $k.pid, [double]$k.working_set_mb, [double]$k.private_mb))
    }
    foreach ($s in @($Analysis.suggestions)) { $lines.Add('  -> ' + $s) }
    if ($Analysis.alerts.Count -eq 0) { $lines.Add('  no issues.') }
    Write-Output ($lines -join "`n")
}

# --- v0.7 MemCheck (READ-ONLY: RAM pressure, duplicate workers, orphan engines) ---

$script:MemCheckTopN = 12
$script:MemCheckCmdMax = 120
$script:WorkerScriptNames = @('auto_frontier.py', 'run_stockfish_todo.py')
$script:MemCheckNote = 'Report only - win-sweep never kills processes. Choose a PID yourself: Stop-Process -Id <PID>'

function Get-CommandLineSummary {
    param([string]$CommandLine, [int]$MaxLen = 120)
    if ([string]::IsNullOrWhiteSpace($CommandLine)) { return '' }
    $one = ($CommandLine -replace '\s+', ' ').Trim()
    if ($one.Length -gt $MaxLen) { $one = $one.Substring(0, $MaxLen) + '...' }
    return $one
}

function Get-WorkerScriptName {
    # Canonical worker script basename found in a command line, else ''. Same
    # boundary rules as cleaner_core.worker_script_name.
    param([string]$CommandLine)
    if ([string]::IsNullOrWhiteSpace($CommandLine)) { return '' }
    $m = [regex]::Match($CommandLine, '(?i)(?:^|[^\w-])(auto_frontier\.py|run_stockfish_todo\.py)(?=$|[^\w.-])')
    if (-not $m.Success) { return '' }
    $hit = $m.Groups[1].Value.ToLowerInvariant()
    foreach ($w in $script:WorkerScriptNames) {
        if (([string]$w).ToLowerInvariant() -eq $hit) { return [string]$w }
    }
    return ''
}

function Get-MemCheckSnapshot {
    # READ-ONLY: physical RAM, commit/pagefile counters and every Win32_Process row
    # (name, PID, PPID, WS MB, private MB, command line, start).
    $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
    $totalBytes = [double]$os.TotalVisibleMemorySize * 1KB
    $freeBytes = [double]$os.FreePhysicalMemory * 1KB
    $usedBytes = $totalBytes - $freeBytes
    $usedPercent = 0.0
    if ($totalBytes -gt 0) { $usedPercent = [math]::Round(($usedBytes / $totalBytes) * 100.0, 1) }
    $commitMb = $null; $commitLimitMb = $null
    try {
        $perf = Get-CimInstance -ClassName Win32_PerfRawData_PerfOS_Memory -ErrorAction Stop
        $commitMb = [math]::Round([double]$perf.CommittedBytes / 1MB, 1)
        $commitLimitMb = [math]::Round([double]$perf.CommitLimit / 1MB, 1)
    } catch { }
    $procs = @(Get-CimInstance -ClassName Win32_Process -Property Name,ProcessId,ParentProcessId,CreationDate,WorkingSetSize,PrivatePageCount,CommandLine -ErrorAction Stop)
    $list = [System.Collections.Generic.List[object]]::new()
    foreach ($p in $procs) {
        $ws = 0.0; $priv = 0.0; $start = ''; $cmd = ''
        try { $ws = [double]$p.WorkingSetSize } catch { $ws = 0.0 }
        try { $priv = [double]$p.PrivatePageCount } catch { $priv = 0.0 }
        try { if ($null -ne $p.CreationDate) { $start = $p.CreationDate.ToUniversalTime().ToString('o') } } catch { $start = '' }
        try { if ($null -ne $p.CommandLine) { $cmd = [string]$p.CommandLine } } catch { $cmd = '' }
        $list.Add([pscustomobject]@{
            name = [string]$p.Name; pid = [int]$p.ProcessId; ppid = [int]$p.ParentProcessId
            working_set_mb = [math]::Round($ws / 1MB, 1); private_mb = [math]::Round($priv / 1MB, 1)
            command_line = $cmd; start = $start
        })
    }
    return [pscustomobject]@{
        timestamp = (Get-Date).ToString('o')
        total_mb = [math]::Round($totalBytes / 1MB, 1); free_mb = [math]::Round($freeBytes / 1MB, 1)
        used_mb = [math]::Round($usedBytes / 1MB, 1); used_percent = $usedPercent
        commit_mb = $commitMb; commit_limit_mb = $commitLimitMb
        processes = $list.ToArray()
    }
}

function Resolve-MemCheck {
    param([Parameter(Mandatory = $true)]$Snap)
    $totalMb = [double]$Snap.total_mb; $freeMb = [double]$Snap.free_mb
    $usedMb = [double]$Snap.used_mb; $usedPct = [double]$Snap.used_percent
    $freeGiB = $freeMb / 1024.0
    $pressure = 'OK'
    if ($usedPct -ge [double]$CritUsedPercent -or $freeGiB -lt [double]$CritFreeGiB) { $pressure = 'CRITICAL' }
    elseif ($usedPct -ge [double]$WarnUsedPercent -or $freeGiB -lt [double]$WarnFreeGiB) { $pressure = 'WARN' }
    $commitPct = $null
    if ($null -ne $Snap.commit_mb -and $null -ne $Snap.commit_limit_mb -and [double]$Snap.commit_limit_mb -gt 0) {
        $commitPct = [math]::Round(([double]$Snap.commit_mb / [double]$Snap.commit_limit_mb) * 100.0, 1)
    }
    $procs = @($Snap.processes)
    $pidSet = @{}
    foreach ($p in $procs) { if ([int]$p.pid -gt 0) { $pidSet[[int]$p.pid] = $true } }
    $workers = @{}
    $orphans = [System.Collections.Generic.List[object]]::new()
    $seenPid = @{}
    foreach ($p in $procs) {
        $procId = [int]$p.pid
        if ($procId -le 0 -or $seenPid.ContainsKey($procId)) { continue }
        $seenPid[$procId] = $true
        $scriptName = Get-WorkerScriptName -CommandLine ([string]$p.command_line)
        if (-not [string]::IsNullOrEmpty($scriptName)) {
            if (-not $workers.ContainsKey($scriptName)) { $workers[$scriptName] = [System.Collections.Generic.List[object]]::new() }
            $workers[$scriptName].Add($p)
        }
        $name = [string]$p.name
        $ppid = [int]$p.ppid
        if ($ppid -gt 0 -and $ppid -ne $procId -and (-not $pidSet.ContainsKey($ppid)) -and $name.ToLowerInvariant().StartsWith('stockfish')) {
            $ws = [double]$p.working_set_mb
            $orphans.Add([pscustomobject]@{
                name = $name; pid = $procId; ppid = $ppid; working_set_mb = $ws; private_mb = [double]$p.private_mb
                start = [string]$p.start; report_only = $true
                alert = ('[ORPHAN_ENGINE] {0} PID {1} (parent {2} gone) {3:0} MB - stop it yourself: Stop-Process -Id {1}' -f $name, $procId, $ppid, $ws)
            })
        }
    }
    $dupList = [System.Collections.Generic.List[object]]::new()
    foreach ($w in $script:WorkerScriptNames) {
        $wn = [string]$w
        if (-not $workers.ContainsKey($wn)) { continue }
        $members = $workers[$wn]
        if ($members.Count -lt 2) { continue }
        $pids = @($members | ForEach-Object { [int]$_.pid } | Sort-Object)
        $wsSum = 0.0
        foreach ($m in $members) { $wsSum += [double]$m.working_set_mb }
        $dupList.Add([pscustomobject]@{
            script = $wn; count = $pids.Count; pids = @($pids); working_set_mb = [math]::Round($wsSum, 1); report_only = $true
            alert = ('[DUPLICATE_WORKER] {0} x{1} PIDs {2} - stop one yourself: Stop-Process -Id {3}' -f $wn, $pids.Count, ($pids -join ', '), $pids[0])
        })
    }
    $orphanSorted = @($orphans.ToArray() | Sort-Object @{ Expression = { [double]$_.working_set_mb }; Descending = $true }, @{ Expression = { [int]$_.pid }; Ascending = $true })
    $alerts = [System.Collections.Generic.List[string]]::new()
    foreach ($d in $dupList.ToArray()) { $alerts.Add([string]$d.alert) }
    foreach ($o in $orphanSorted) { $alerts.Add([string]$o.alert) }
    $topArr = @($procs | Sort-Object @{ Expression = { [double]$_.working_set_mb }; Descending = $true }, @{ Expression = { [int]$_.pid }; Ascending = $true } | Select-Object -First $script:MemCheckTopN)
    $topList = [System.Collections.Generic.List[object]]::new()
    foreach ($p in $topArr) {
        $topList.Add([pscustomobject]@{
            name = [string]$p.name; pid = [int]$p.pid; working_set_mb = [double]$p.working_set_mb
            private_mb = [double]$p.private_mb
            command_line_summary = (Get-CommandLineSummary -CommandLine ([string]$p.command_line) -MaxLen $script:MemCheckCmdMax)
        })
    }
    return [pscustomobject]@{
        mode = 'MemCheck'; read_only = $true; report_only = $true; timestamp = [string]$Snap.timestamp; status = $pressure
        ram = [pscustomobject]@{
            total_gb = [math]::Round($totalMb / 1024.0, 2); used_gb = [math]::Round($usedMb / 1024.0, 2)
            free_gb = [math]::Round($freeMb / 1024.0, 2); used_percent = $usedPct
            total_mb = [math]::Round($totalMb, 1); used_mb = [math]::Round($usedMb, 1); free_mb = [math]::Round($freeMb, 1)
        }
        commit = [pscustomobject]@{ used_mb = $Snap.commit_mb; limit_mb = $Snap.commit_limit_mb; percent = $commitPct }
        top_processes = $topList.ToArray()
        duplicate_workers = $dupList.ToArray(); orphan_engines = $orphanSorted
        alerts = $alerts.ToArray(); note = $script:MemCheckNote
    }
}

function Format-MemCheckReport {
    param([Parameter(Mandatory = $true)]$Result)
    $lines = [System.Collections.Generic.List[string]]::new()
    $ram = $Result.ram; $cm = $Result.commit
    $lines.Add(('=== win-sweep MemCheck [{0}] {1} ===' -f [string]$Result.status, [string]$Result.timestamp))
    $lines.Add(('RAM: used {0:0.00} GB / {1:0.00} GB ({2:0.0}%) · free {3:0.00} GB' -f [double]$ram.used_gb, [double]$ram.total_gb, [double]$ram.used_percent, [double]$ram.free_gb))
    if ($null -ne $cm.used_mb -and $null -ne $cm.limit_mb) {
        $pctTxt = ''
        if ($null -ne $cm.percent) { $pctTxt = (' ({0:0.0}%)' -f [double]$cm.percent) }
        $lines.Add(('Commit/Pagefile: {0:0} / {1:0} MB{2}' -f [double]$cm.used_mb, [double]$cm.limit_mb, $pctTxt))
    }
    $lines.Add('Top 12 memory processes (WS MB / private MB / command line):')
    foreach ($p in @($Result.top_processes)) {
        $lines.Add(('  {0,-22} PID {1,-6} WS {2,8:0} MB · private {3,8:0} MB · {4}' -f [string]$p.name, [int]$p.pid, [double]$p.working_set_mb, [double]$p.private_mb, [string]$p.command_line_summary))
    }
    foreach ($a in @($Result.alerts)) { $lines.Add('  ' + [string]$a) }
    $lines.Add('  ' + [string]$Result.note)
    return ($lines -join "`n")
}

function Invoke-MemCheckMode {
    $snap = Get-MemCheckSnapshot
    $result = Resolve-MemCheck -Snap $snap
    if ($Json) { Write-Output ($result | ConvertTo-Json -Depth 7); return }
    Write-Output (Format-MemCheckReport -Result $result)
}

# ---------------------------------------------------------------------------
# 4. Single-pass storage scanner + classification
# ---------------------------------------------------------------------------
function New-SweepFinding {
    param(
        [string]$Path,
        [string]$Category,
        [string]$Action,
        [string]$Reason,
        [long]$SizeBytes,
        [int]$FileCount,
        [long]$NewestTicks,
        [long]$NowTicks,
        [string]$Kind = '',
        [bool]$IsGit = $false
    )
    $ageHours = 9999.0
    if ($NewestTicks -gt 0) {
        $ageHours = [math]::Round([math]::Max(0.0, ($NowTicks - $NewestTicks) / 36000000000.0), 2)
    }
    if ([string]::IsNullOrEmpty($Kind)) { $Kind = [System.IO.Path]::GetFileName($Path) }
    return [pscustomobject]@{
        id = (Get-FindingId $Path)
        path = $Path
        category = $Category
        action = $Action
        size_bytes = $SizeBytes
        file_count = $FileCount
        newest_ticks = $NewestTicks
        age_hours = $ageHours
        reason = $Reason
        kind = $Kind
        is_git = $IsGit
    }
}

function Resolve-Candidate {
    param(
        [string]$Path,
        [string]$Hint,
        [string[]]$ScanRoots,
        [long]$NowTicks,
        [long]$MinAgeTicks,
        [hashtable]$Maps,
        [System.Collections.Generic.List[string]]$ProcessLines
    )
    $size = [long]$Maps.Total[$Path]
    $files = [int]$Maps.Files[$Path]
    $newest = [long]$Maps.Newest[$Path]
    $leaf = [System.IO.Path]::GetFileName($Path)
    $leafLower = $leaf.ToLowerInvariant()
    $parent = [System.IO.Path]::GetDirectoryName($Path)

    $mk = {
        param($cat, $act, $reason, $isGit = $false)
        New-SweepFinding -Path $Path -Category $cat -Action $act -Reason $reason `
            -SizeBytes $size -FileCount $files -NewestTicks $newest -NowTicks $NowTicks -Kind $leaf -IsGit $isGit
    }

    # 0) the scan root itself is never a target
    foreach ($r in $ScanRoots) {
        if ($Path.Equals($r, [System.StringComparison]::OrdinalIgnoreCase)) {
            return (& $mk 'NEVER_TOUCH' 'keep' 'SCAN_ROOT')
        }
    }
    # 1) protected paths: system, documents, .git, etc.
    $prot = Get-ProtectedReason -Path $Path
    if ($null -ne $prot) { return (& $mk 'NEVER_TOUCH' 'keep' $prot) }
    if (Test-SystemTempRoot -Path $Path) {
        return (& $mk 'NEVER_TOUCH' 'keep' 'SYSTEM_TEMP_ROOT: the standard temp root itself is never a candidate')
    }

    # 2) the candidate itself is a git repository / broken worktree / prunable worktree
    if ($Hint -eq 'GIT_WORKTREE_PRUNABLE') {
        return (& $mk 'ORPHAN_CLONE_CHECK' 'review' 'PRUNABLE_WORKTREE: git worktree prune candidate' $true)
    }
    if ($Maps.GitEntry.Contains($Path)) {
        $gitPath = [System.IO.Path]::Combine($Path, '.git')
        if ((Test-Path -LiteralPath $gitPath -PathType Leaf) -and (Test-GitDirLinkBroken -GitFilePath $gitPath)) {
            return (& $mk 'ORPHAN_CLONE_CHECK' 'review' 'BROKEN_WORKTREE_LINK: .git points at a missing gitdir' $true)
        }
        if ((Test-TempName -Name $leaf) -or $Hint -eq 'TEMP') {
            return (& $mk 'ORPHAN_CLONE_CHECK' 'review' 'TEMP_DIR_IS_GIT_REPO: temp-named folder is a git repository - manual review' $true)
        }
        return (& $mk 'NEVER_TOUCH' 'keep' 'CANDIDATE_IS_GIT_REPO' $true)
    }
    # 3) subtree contains a git repository
    if ($Maps.GitBelow.Contains($Path)) {
        if (Test-TempName -Name $leaf) {
            return (& $mk 'ORPHAN_CLONE_CHECK' 'review' 'CONTAINS_NESTED_GIT_REPO: nested git repository found - manual review' $true)
        }
        return (& $mk 'NEVER_TOUCH' 'keep' 'CONTAINS_GIT_REPO' $true)
    }
    # 4) sensitive files inside (.env, keys, databases)
    if ($Maps.Sensitive.ContainsKey($Path)) {
        return (& $mk 'NEVER_TOUCH' 'keep' ('PROTECTED_CONTENT_INSIDE: ' + $Maps.Sensitive[$Path]))
    }
    # 4b) DiagOutputDir bypass sentinel (extension-less 0-byte file) -> never touch
    if ($Maps.DiagBypass.ContainsKey($Path)) {
        return (& $mk 'NEVER_TOUCH' 'keep' ('DIAG_BYPASS_SENTINEL: ' + $Maps.DiagBypass[$Path] + ' (extension-less 0-byte file protects a diagnostic folder)'))
    }
    # 5) manual hold sentinel
    if ($Maps.Hold.Contains($Path)) {
        return (& $mk 'NEVER_TOUCH' 'keep' 'MANUAL_HOLD: .win_sweep_hold')
    }
    # 6) active lock / running process
    if ($Maps.LockName.ContainsKey($Path)) {
        return (& $mk 'NEVER_TOUCH' 'keep' ('ACTIVE_LOCK: ' + $Maps.LockName[$Path]))
    }
    if (Test-PathInUse -Path $Path -CommandLines $ProcessLines) {
        return (& $mk 'NEVER_TOUCH' 'keep' 'ACTIVE_PROCESS: a running process command line references this path')
    }
    # 7) freshness guard
    if ($newest -gt 0 -and (($NowTicks - $newest) -lt $MinAgeTicks)) {
        $ageH = ($NowTicks - $newest) / 36000000000.0
        return (& $mk 'NEVER_TOUCH' 'keep' ('RECENTLY_MODIFIED: {0:0.0}h < {1:g}h' -f $ageH, $MinAgeHours))
    }
    # 8) enclosing git repository state
    if (-not $NoGit) {
        $repo = Find-EnclosingRepo -Path $Path
        if ($null -ne $repo) {
            $indexLock = [System.IO.Path]::Combine($repo, '.git', 'index.lock')
            if (Test-Path -LiteralPath $indexLock) {
                return (& $mk 'NEVER_TOUCH' 'keep' 'GIT_INDEX_LOCK: git operation in progress' $true)
            }
            $st = Get-RepoState -Repo $repo
            if (-not $st.Ok) { return (& $mk 'NEVER_TOUCH' 'keep' ('GIT_STATUS_UNKNOWN: ' + $st.Error) $true) }
            if ($st.Dirty) { return (& $mk 'NEVER_TOUCH' 'keep' 'GIT_DIRTY: uncommitted changes present' $true) }
            if ($st.Unpushed) { return (& $mk 'NEVER_TOUCH' 'keep' 'GIT_UNPUSHED: unpushed commits present' $true) }
            $tracked = Test-GitTracked -Repo $repo -Candidate $Path
            if ($null -eq $tracked) { return (& $mk 'NEVER_TOUCH' 'keep' 'GIT_LSFILES_FAILED' $true) }
            if ($tracked) { return (& $mk 'NEVER_TOUCH' 'keep' 'TRACKED_IN_GIT: contains files tracked by git' $true) }
        }
    }
    # 9) final classification from the allow-list
    if ($script:SafeCacheNames -contains $leafLower) {
        return (& $mk 'SAFE_CACHE' 'recycle' ('CACHE: ' + $leaf))
    }
    if ($Hint -eq 'GLOBAL_CACHE' -or (Test-GlobalCachePath -Path $Path)) {
        return (& $mk 'SAFE_CACHE' 'recycle' 'GLOBAL_TOOL_CACHE')
    }
    if ($script:DepRules.ContainsKey($leafLower)) {
        $hasManifest = $false
        if ($null -ne $parent -and $Maps.Manifests.ContainsKey($parent)) {
            $mset = $Maps.Manifests[$parent]
            foreach ($req in $script:DepRules[$leafLower]) {
                if ($mset.Contains($req)) { $hasManifest = $true; break }
            }
            if (-not $hasManifest -and ($leafLower -eq '.venv' -or $leafLower -eq 'venv')) {
                foreach ($m in $mset) {
                    if ($m.StartsWith('requirements') -and $m.EndsWith('.txt')) { $hasManifest = $true; break }
                }
            }
        }
        if ($hasManifest) {
            return (& $mk 'REBUILDABLE_DEP' 'recycle' ('DEP: ' + $leaf + ' (parent manifest confirmed)'))
        }
        return (& $mk 'STALE_WORKTREE_OR_TMP' 'review' ('ORPHAN_DEP_NO_MANIFEST: ' + $leaf + ' - no project manifest in the parent'))
    }
    if (Test-TempName -Name $leaf) {
        if ($Maps.ManifestAny.Contains($Path)) {
            return (& $mk 'NEVER_TOUCH' 'keep' 'TEMP_NAME_CONTAINS_PROJECT_FILES: contains a project manifest - may be a real project')
        }
        return (& $mk 'STALE_WORKTREE_OR_TMP' 'recycle' 'STALE_TEMP_DUMP')
    }
    return (& $mk 'NEVER_TOUCH' 'keep' 'UNCLASSIFIED')
}

function Invoke-StorageScan {
    param([string[]]$ScanRoots, [int]$MinAgeH, [int]$LockFreshM, [switch]$SkipGit)

    $startTime = Get-Date
    $nowTicks = [DateTime]::UtcNow.Ticks
    $minAgeTicks = [long]([double]$MinAgeH * 36000000000.0)
    $lockFreshTicks = [long]([double]$LockFreshM * 6000000000.0)

    $dirTotal = New-Object 'System.Collections.Generic.Dictionary[string,long]' ([System.StringComparer]::OrdinalIgnoreCase)
    $dirDirect = New-Object 'System.Collections.Generic.Dictionary[string,long]' ([System.StringComparer]::OrdinalIgnoreCase)
    $dirFiles = New-Object 'System.Collections.Generic.Dictionary[string,int]' ([System.StringComparer]::OrdinalIgnoreCase)
    $dirDirectFiles = New-Object 'System.Collections.Generic.Dictionary[string,int]' ([System.StringComparer]::OrdinalIgnoreCase)
    $dirNewest = New-Object 'System.Collections.Generic.Dictionary[string,long]' ([System.StringComparer]::OrdinalIgnoreCase)
    $dirSensitive = New-Object 'System.Collections.Generic.Dictionary[string,string]' ([System.StringComparer]::OrdinalIgnoreCase)
    $dirDiagBypass = New-Object 'System.Collections.Generic.Dictionary[string,string]' ([System.StringComparer]::OrdinalIgnoreCase)
    $dirLockName = New-Object 'System.Collections.Generic.Dictionary[string,string]' ([System.StringComparer]::OrdinalIgnoreCase)
    $dirLockTicks = New-Object 'System.Collections.Generic.Dictionary[string,long]' ([System.StringComparer]::OrdinalIgnoreCase)
    $dirHold = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    $dirGitEntry = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    $dirGitBelow = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    $dirManifests = New-Object 'System.Collections.Generic.Dictionary[string,object]' ([System.StringComparer]::OrdinalIgnoreCase)
    $dirManifestAny = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    $errors = New-Object 'System.Collections.Generic.List[string]'
    $rootsFull = New-Object 'System.Collections.Generic.List[string]'

    foreach ($r in $ScanRoots) {
        if ([string]::IsNullOrWhiteSpace($r)) { continue }
        try { $rootFull = Get-FullPath $r } catch { $errors.Add("BAD_ROOT: $r"); continue }
        if (-not (Test-Path -LiteralPath $rootFull -PathType Container)) {
            $errors.Add("ROOT_NOT_FOUND: $rootFull")
            continue
        }
        if ($rootsFull.Contains($rootFull)) { continue }
        $rootsFull.Add($rootFull)

        $rootTicks = 0L
        try { $rootTicks = (New-Object System.IO.DirectoryInfo($rootFull)).LastWriteTimeUtc.Ticks } catch { }
        $dirDirect[$rootFull] = 0L
        $dirDirectFiles[$rootFull] = 0
        $dirTotal[$rootFull] = 0L
        $dirFiles[$rootFull] = 0
        $dirNewest[$rootFull] = $rootTicks

        $stack = New-Object 'System.Collections.Generic.Stack[string]'
        $stack.Push('D|' + $rootFull)
        while ($stack.Count -gt 0) {
            $item = $stack.Pop()
            $isVisited = $item.StartsWith('V|')
            $dir = $item.Substring(2)
            if (-not $isVisited) {
                $stack.Push('V|' + $dir)
                $entries = @()
                try {
                    $di = New-Object System.IO.DirectoryInfo($dir)
                    $entries = @($di.GetFileSystemInfos())
                } catch {
                    $errors.Add("READ_ERROR: $dir : $($_.Exception.Message)")
                    $entries = @()
                }
                foreach ($entry in $entries) {
                    if ($entry -is [System.IO.DirectoryInfo]) {
                        if (Test-IsReparse -Entry $entry) { continue }
                        $nl = $entry.Name.ToLowerInvariant()
                        if ($script:SkipDirNames -contains $nl) { continue }
                        if ($nl -eq '.git') { [void]$dirGitEntry.Add($dir) }
                        $child = $entry.FullName
                        if (-not $dirDirect.ContainsKey($child)) {
                            $dirDirect[$child] = 0L
                            $dirDirectFiles[$child] = 0
                            $dirTotal[$child] = 0L
                            $dirFiles[$child] = 0
                            $dirNewest[$child] = $entry.LastWriteTimeUtc.Ticks
                        }
                        $stack.Push('D|' + $child)
                    } elseif ($entry -is [System.IO.FileInfo]) {
                        $nl = $entry.Name.ToLowerInvariant()
                        if ($nl -eq '.git') { [void]$dirGitEntry.Add($dir); continue }
                        $size = 0L
                        $ticks = 0L
                        try {
                            $size = [long]$entry.Length
                            $ticks = $entry.LastWriteTimeUtc.Ticks
                        } catch {
                            continue
                        }
                        $dirDirect[$dir] = $dirDirect[$dir] + $size
                        $dirDirectFiles[$dir] = $dirDirectFiles[$dir] + 1
                        if ($ticks -gt $dirNewest[$dir]) { $dirNewest[$dir] = $ticks }
                        if (Test-SensitiveFile -NameLower $nl) {
                            if (-not $dirSensitive.ContainsKey($dir)) { $dirSensitive[$dir] = $entry.Name }
                        }
                        if (Test-DiagBypassFile -Name $entry.Name -Size $size) {
                            if (-not $dirDiagBypass.ContainsKey($dir)) { $dirDiagBypass[$dir] = $entry.Name }
                        }
                        if ($script:HoldNames -contains $nl) { [void]$dirHold.Add($dir) }
                        if (Test-LockLike -NameLower $nl) {
                            if (($nowTicks - $ticks) -lt $lockFreshTicks) {
                                $prevT = 0L
                                if ($dirLockTicks.ContainsKey($dir)) { $prevT = $dirLockTicks[$dir] }
                                if ($ticks -gt $prevT) {
                                    $dirLockTicks[$dir] = $ticks
                                    $dirLockName[$dir] = $entry.Name
                                }
                            }
                        }
                        if (($script:ManifestNames -contains $nl) -or ($nl.StartsWith('requirements') -and $nl.EndsWith('.txt'))) {
                            if (-not $dirManifests.ContainsKey($dir)) {
                                $dirManifests[$dir] = New-Object 'System.Collections.Generic.HashSet[string]'
                            }
                            [void]$dirManifests[$dir].Add($nl)
                        }
                    }
                }
            } else {
                # finalize rollup
                if ($dirGitEntry.Contains($dir)) { [void]$dirGitBelow.Add($dir) }
                if ($dirManifests.ContainsKey($dir)) { [void]$dirManifestAny.Add($dir) }
                $total = [long]$dirTotal[$dir] + [long]$dirDirect[$dir]
                $fileCount = [int]$dirFiles[$dir] + [int]$dirDirectFiles[$dir]
                $dirTotal[$dir] = $total
                $dirFiles[$dir] = $fileCount
                $parent = [System.IO.Path]::GetDirectoryName($dir)
                if ($null -ne $parent -and $dirDirect.ContainsKey($parent)) {
                    $dirTotal[$parent] = [long]$dirTotal[$parent] + $total
                    $dirFiles[$parent] = [int]$dirFiles[$parent] + $fileCount
                    if ($dirNewest[$dir] -gt $dirNewest[$parent]) { $dirNewest[$parent] = $dirNewest[$dir] }
                    if ($dirSensitive.ContainsKey($dir) -and -not $dirSensitive.ContainsKey($parent)) {
                        $dirSensitive[$parent] = $dirSensitive[$dir]
                    }
                    if ($dirDiagBypass.ContainsKey($dir) -and -not $dirDiagBypass.ContainsKey($parent)) {
                        $dirDiagBypass[$parent] = $dirDiagBypass[$dir]
                    }
                    if ($dirHold.Contains($dir)) { [void]$dirHold.Add($parent) }
                    if ($dirLockTicks.ContainsKey($dir)) {
                        $pt = 0L
                        if ($dirLockTicks.ContainsKey($parent)) { $pt = $dirLockTicks[$parent] }
                        if ($dirLockTicks[$dir] -gt $pt) {
                            $dirLockTicks[$parent] = $dirLockTicks[$dir]
                            $dirLockName[$parent] = $dirLockName[$dir]
                        }
                    }
                    if ($dirGitBelow.Contains($dir)) { [void]$dirGitBelow.Add($parent) }
                    if ($dirManifestAny.Contains($dir)) { [void]$dirManifestAny.Add($parent) }
                }
            }
        }
    }

    # collect candidates (allow-list + broken worktree + prunable worktree)
    $hints = New-Object 'System.Collections.Generic.Dictionary[string,string]' ([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($dir in @($dirDirect.Keys)) {
        $leaf = [System.IO.Path]::GetFileName($dir)
        $leafLower = $leaf.ToLowerInvariant()
        $hint = $null
        if ($script:SafeCacheNames -contains $leafLower) { $hint = 'SAFE_CACHE' }
        elseif (Test-GlobalCachePath -Path $dir) { $hint = 'GLOBAL_CACHE' }
        elseif ($script:DepRules.ContainsKey($leafLower)) { $hint = 'DEP' }
        elseif (Test-TempName -Name $leaf) {
            # AppData\Local\Temp and Windows\Temp roots themselves are never candidates.
            if (-not (Test-SystemTempRoot -Path $dir)) { $hint = 'TEMP' }
        }
        if ($dirGitEntry.Contains($dir)) {
            $gitPath = [System.IO.Path]::Combine($dir, '.git')
            if ((Test-Path -LiteralPath $gitPath -PathType Leaf) -and (Test-GitDirLinkBroken -GitFilePath $gitPath)) {
                $hint = 'GIT_WORKTREE_BROKEN'
            }
        }
        if ($null -ne $hint) { $hints[$dir] = $hint }
    }
    if (-not $SkipGit) {
        foreach ($repo in @($dirGitEntry)) {
            $wtAdmin = [System.IO.Path]::Combine($repo, '.git', 'worktrees')
            if (-not (Test-Path -LiteralPath $wtAdmin -PathType Container)) { continue }
            $wr = Invoke-Git -Repo $repo -Arguments @('worktree', 'list', '--porcelain')
            if (-not $wr.Ok) { continue }
            $blockPath = $null
            $isPrunable = $false
            foreach ($line in ($wr.Out -split "`n")) {
                $t = $line.Trim()
                if ($t -eq '') {
                    if ($isPrunable -and $null -ne $blockPath) {
                        $wtFull = Get-FullPath $blockPath
                        if ($dirDirect.ContainsKey($wtFull) -and -not $hints.ContainsKey($wtFull)) {
                            $hints[$wtFull] = 'GIT_WORKTREE_PRUNABLE'
                        }
                    }
                    $blockPath = $null
                    $isPrunable = $false
                } elseif ($t.StartsWith('worktree ')) {
                    $blockPath = $t.Substring(9).Trim()
                } elseif ($t.StartsWith('prunable')) {
                    $isPrunable = $true
                }
            }
            if ($isPrunable -and $null -ne $blockPath) {
                $wtFull = Get-FullPath $blockPath
                if ($dirDirect.ContainsKey($wtFull) -and -not $hints.ContainsKey($wtFull)) {
                    $hints[$wtFull] = 'GIT_WORKTREE_PRUNABLE'
                }
            }
        }
    }

    # keep only the outermost candidates (shorter path = ancestor first)
    $candidatePaths = @($hints.Keys | Sort-Object { $_.Length })
    $accepted = New-Object 'System.Collections.Generic.List[string]'
    foreach ($p in $candidatePaths) {
        $nested = $false
        foreach ($a in $accepted) {
            if ($p.StartsWith($a + '\', [System.StringComparison]::OrdinalIgnoreCase)) { $nested = $true; break }
        }
        if (-not $nested) { $accepted.Add($p) }
    }

    $processLines = New-Object 'System.Collections.Generic.List[string]'
    if ($accepted.Count -gt 0) { $processLines = Get-ActiveProcessCommandLines }

    $maps = @{
        Total = $dirTotal; Direct = $dirDirect; Files = $dirFiles; Newest = $dirNewest
        Sensitive = $dirSensitive; LockName = $dirLockName; Hold = $dirHold; DiagBypass = $dirDiagBypass
        GitEntry = $dirGitEntry; GitBelow = $dirGitBelow
        Manifests = $dirManifests; ManifestAny = $dirManifestAny
    }

    $findings = [System.Collections.Generic.List[object]]::new()
    $rootsArr = @($rootsFull)
    foreach ($p in $accepted) {
        $f = Resolve-Candidate -Path $p -Hint $hints[$p] -ScanRoots $rootsArr -NowTicks $nowTicks `
            -MinAgeTicks $minAgeTicks -Maps $maps -ProcessLines $processLines
        if ($Category.Count -gt 0 -and ($Category -notcontains $f.category)) { continue }
        $findings.Add($f)
    }

    $sorted = @($findings | Sort-Object `
        @{ Expression = { $script:CategoryOrder[$_.category] }; Ascending = $true }, `
        @{ Expression = { if ($_.action -eq 'recycle') { 0 } else { 1 } }; Ascending = $true }, `
        @{ Expression = { if ($_.action -eq 'recycle') { -1 * [long]$_.size_bytes } else { 0L } }; Ascending = $true }, `
        @{ Expression = { $_.path }; Ascending = $true })

    $totalBytes = 0L
    $totalFiles = 0
    foreach ($r in $rootsArr) {
        if ($dirTotal.ContainsKey($r)) { $totalBytes += [long]$dirTotal[$r] }
        if ($dirFiles.ContainsKey($r)) { $totalFiles += [int]$dirFiles[$r] }
    }

    return [pscustomobject]@{
        Roots = $rootsArr
        TotalBytes = $totalBytes
        TotalFiles = $totalFiles
        Direct = $dirDirect
        Total = $dirTotal
        Files = $dirFiles
        Newest = $dirNewest
        Findings = $sorted
        Errors = @($errors)
        ScanSeconds = ((Get-Date) - $startTime).TotalSeconds
    }
}

# ---------------------------------------------------------------------------
# 5. Snapshot save · delta against the previous snapshot
# ---------------------------------------------------------------------------
function Get-SnapshotFileList {
    param([string]$Dir)
    if (-not (Test-Path -LiteralPath $Dir -PathType Container)) { return @() }
    return @(Get-ChildItem -LiteralPath $Dir -Filter 'snapshot-*.json' -File -ErrorAction SilentlyContinue | Sort-Object Name | Select-Object -ExpandProperty FullName)
}

function Read-PreviousSnapshot {
    param([string]$Dir, [string]$CurrentFile)
    $files = @(Get-SnapshotFileList -Dir $Dir)
    $curFull = $null
    try { $curFull = Get-FullPath $CurrentFile } catch { $curFull = $CurrentFile }
    for ($i = $files.Count - 1; $i -ge 0; $i--) {
        $f = $files[$i]
        if ($f.Equals($curFull, [System.StringComparison]::OrdinalIgnoreCase)) { continue }
        try {
            $data = Get-Content -LiteralPath $f -Raw -ErrorAction Stop | ConvertFrom-Json
            if ($null -ne $data -and $null -ne $data.dirs) { return [pscustomobject]@{ Path = $f; Data = $data } }
        } catch {
            continue
        }
    }
    return $null
}

function ConvertTo-PrevDirHashtable {
    param($DirsObject)
    $ht = New-Object 'System.Collections.Hashtable' ([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($prop in $DirsObject.PSObject.Properties) {
        $ht[$prop.Name] = @($prop.Value)
    }
    return $ht
}

function Compare-SweepSnapshots {
    param($PrevData, $PrevDirs, $Scan, [int]$TopN)

    $currDirect = $Scan.Direct
    $currTotal = $Scan.Total
    $currFiles = $Scan.Files
    $minDelta = 1L

    $growth = [System.Collections.Generic.List[object]]::new()
    $shrunk = [System.Collections.Generic.List[object]]::new()
    foreach ($p in @($currDirect.Keys)) {
        $exists = $PrevDirs.ContainsKey($p)
        $prevDirect = 0L
        $prevTotal = 0L
        if ($exists) {
            $pv = @($PrevDirs[$p])
            $prevTotal = [long]$pv[0]
            $prevDirect = [long]$pv[1]
        }
        $delta = [long]$currDirect[$p] - $prevDirect
        if ($delta -ge $minDelta) {
            $growth.Add([pscustomobject]@{
                path = $p; delta_bytes = $delta; direct_bytes = [long]$currDirect[$p]
                total_bytes = [long]$currTotal[$p]; is_new_dir = (-not $exists)
            })
        } elseif ($delta -le (-1 * $minDelta)) {
            $shrunk.Add([pscustomobject]@{
                path = $p; delta_bytes = $delta; direct_bytes = [long]$currDirect[$p]
                total_bytes = [long]$currTotal[$p]; removed_dir = (-not $exists)
            })
        }
    }

    $newDirs = [System.Collections.Generic.List[object]]::new()
    foreach ($p in @($currDirect.Keys)) {
        if ($PrevDirs.ContainsKey($p)) { continue }
        $parent = [System.IO.Path]::GetDirectoryName($p)
        if (($null -ne $parent -and $PrevDirs.ContainsKey($parent)) -or ($null -eq $parent -or -not $currDirect.ContainsKey($parent))) {
            $newDirs.Add([pscustomobject]@{ path = $p; bytes = [long]$currTotal[$p]; files = [int]$currFiles[$p] })
        }
    }
    $removedDirs = [System.Collections.Generic.List[object]]::new()
    foreach ($p in @($PrevDirs.Keys)) {
        if ($currDirect.ContainsKey($p)) { continue }
        $pv = @($PrevDirs[$p])
        $parent = [System.IO.Path]::GetDirectoryName($p)
        if (($null -ne $parent -and $currDirect.ContainsKey($parent)) -or ($null -eq $parent -or -not $PrevDirs.ContainsKey($parent))) {
            $removedDirs.Add([pscustomobject]@{ path = $p; bytes = [long]$pv[0]; files = [int]$pv[2] })
        }
    }

    $catBefore = @{}
    $catAfter = @{}
    foreach ($f in @($PrevData.findings)) {
        if ($null -eq $f) { continue }
        if ($f.action -eq 'recycle' -or $f.category -eq 'ORPHAN_CLONE_CHECK') {
            $catBefore[$f.category] = [long]$catBefore[$f.category] + [long]$f.size_bytes
        }
    }
    foreach ($f in @($Scan.Findings)) {
        if ($f.action -eq 'recycle' -or $f.category -eq 'ORPHAN_CLONE_CHECK') {
            $catAfter[$f.category] = [long]$catAfter[$f.category] + [long]$f.size_bytes
        }
    }
    $catKeys = @($catBefore.Keys) + @($catAfter.Keys) | Select-Object -Unique | Sort-Object
    $categories = [ordered]@{}
    foreach ($cat in $catKeys) {
        $b = 0L; if ($catBefore.ContainsKey($cat)) { $b = [long]$catBefore[$cat] }
        $a = 0L; if ($catAfter.ContainsKey($cat)) { $a = [long]$catAfter[$cat] }
        $categories[$cat] = [pscustomobject]@{ before = $b; after = $a; delta = ($a - $b) }
    }

    return [pscustomobject]@{
        total_before = [long]$PrevData.total_bytes
        total_after = [long]$Scan.TotalBytes
        total_delta_bytes = [long]$Scan.TotalBytes - [long]$PrevData.total_bytes
        file_delta = [int]$Scan.TotalFiles - [int]$PrevData.total_files
        growth = @($growth | Sort-Object @{ Expression = { $_.delta_bytes }; Descending = $true }, @{ Expression = { $_.path }; Ascending = $true } | Select-Object -First $TopN)
        shrunk = @($shrunk | Sort-Object @{ Expression = { $_.delta_bytes }; Ascending = $true }, @{ Expression = { $_.path }; Ascending = $true } | Select-Object -First $TopN)
        new_dirs = @($newDirs | Sort-Object @{ Expression = { $_.bytes }; Descending = $true }, @{ Expression = { $_.path }; Ascending = $true } | Select-Object -First $TopN)
        removed_dirs = @($removedDirs | Sort-Object @{ Expression = { $_.bytes }; Descending = $true }, @{ Expression = { $_.path }; Ascending = $true } | Select-Object -First $TopN)
        categories = $categories
    }
}

function Save-SweepSnapshot {
    param($Scan)
    if (-not (Test-Path -LiteralPath $SnapshotDir -PathType Container)) {
        [void][System.IO.Directory]::CreateDirectory($SnapshotDir)
    }
    $today = Get-Date -Format 'yyyy-MM-dd'
    $file = [System.IO.Path]::Combine($SnapshotDir, "snapshot-$today.json")

    $dirsObj = New-Object System.Collections.Specialized.OrderedDictionary
    foreach ($p in @($Scan.Direct.Keys)) {
        $dirsObj[$p] = @([long]$Scan.Total[$p], [long]$Scan.Direct[$p], [int]$Scan.Files[$p], [long]$Scan.Newest[$p])
    }
    $snap = [ordered]@{
        schema = 2
        platform = 'powershell'
        scanned_at = (Get-Date).ToString('o')
        scanned_at_utc = [DateTime]::UtcNow.Ticks
        roots = @($Scan.Roots)
        total_bytes = [long]$Scan.TotalBytes
        total_files = [int]$Scan.TotalFiles
        dirs = $dirsObj
        findings = @($Scan.Findings)
        errors = @($Scan.Errors | Select-Object -First 50)
    }
    $json = $snap | ConvertTo-Json -Depth 5 -Compress
    Write-TextFileAtomic -Path $file -Text $json -Encoding $script:Utf8NoBom

    # compact summary for Status mode
    $byCat = @{}
    $reclaim = 0L
    foreach ($f in @($Scan.Findings)) {
        if ($f.action -eq 'recycle') {
            $reclaim += [long]$f.size_bytes
            $byCat[$f.category] = [long]$byCat[$f.category] + [long]$f.size_bytes
        }
    }
    $summary = [ordered]@{
        date = $today
        scanned_at = (Get-Date).ToString('o')
        total_bytes = [long]$Scan.TotalBytes
        total_files = [int]$Scan.TotalFiles
        reclaimable_bytes = $reclaim
        by_category_bytes = $byCat
        findings_count = @($Scan.Findings).Count
    }
    $sumFile = [System.IO.Path]::Combine($SnapshotDir, 'last-summary.json')
    Write-TextFileAtomic -Path $sumFile -Text ($summary | ConvertTo-Json -Depth 4 -Compress) -Encoding $script:Utf8NoBom

    # keep only the 30 newest snapshots
    $all = @(Get-SnapshotFileList -Dir $SnapshotDir)
    if ($all.Count -gt 30) {
        for ($i = 0; $i -lt ($all.Count - 30); $i++) {
            try { Remove-Item -LiteralPath $all[$i] -Force } catch { }
        }
    }
    return $file
}

function Write-ScanReport {
    param($Scan, $Delta, [string]$SnapshotFile, [int]$TopN, $Highlights = $null)
    $lines = New-Object 'System.Collections.Generic.List[string]'
    $lines.Add(('=== win-sweep Scan === roots {0} · total {1} · files {2:N0} · took {3:0.00}s' -f $Scan.Roots.Count, (Format-ByteSize $Scan.TotalBytes), $Scan.TotalFiles, $Scan.ScanSeconds))
    $reclaim = 0L
    $byCat = @{}
    $cntCat = @{}
    foreach ($f in @($Scan.Findings)) {
        $byCat[$f.category] = [long]$byCat[$f.category] + [long]$f.size_bytes
        if ($cntCat.ContainsKey($f.category)) { $cntCat[$f.category] = [int]$cntCat[$f.category] + 1 } else { $cntCat[$f.category] = 1 }
        if ($f.action -eq 'recycle') { $reclaim += [long]$f.size_bytes }
    }
    $lines.Add(('Reclaimable (Recycle Bin candidates): ' + (Format-ByteSize $reclaim)))
    foreach ($cat in @('SAFE_CACHE', 'REBUILDABLE_DEP', 'STALE_WORKTREE_OR_TMP', 'ORPHAN_CLONE_CHECK', 'NEVER_TOUCH')) {
        if ($byCat.ContainsKey($cat)) {
            $lines.Add(('  - {0}: {1} ({2})' -f $cat, (Format-ByteSize ([long]$byCat[$cat])), [int]$cntCat[$cat]))
        }
    }
    $lines.Add('')
    $shown = 0
    foreach ($f in @($Scan.Findings)) {
        if ($shown -ge $TopN) { break }
        $lines.Add(('[{0}] {1} · {2} · {3}' -f $f.action.ToUpper(), $f.category, (Format-ByteSize ([long]$f.size_bytes)), $f.path))
        $lines.Add(('         reason: {0} · files {1} · age {2:0.0}h · id {3}' -f $f.reason, $f.file_count, [double]$f.age_hours, $f.id))
        $shown++
    }
    if (@($Scan.Findings).Count -gt $shown) {
        $lines.Add(('... and {0} more (-Json for all)' -f (@($Scan.Findings).Count - $shown)))
    }
    if (@($Scan.Errors).Count -gt 0) {
        $lines.Add(('{0} read errors (e.g. {1})' -f @($Scan.Errors).Count, $Scan.Errors[0]))
    }
    if ($null -ne $Highlights) {
        foreach ($hl in @(Format-StorageHighlightLines -Highlights $Highlights)) { $lines.Add([string]$hl) }
    }
    if ($null -ne $Delta) {
        $lines.Add('')
        $sign = ''
        if ([long]$Delta.total_delta_bytes -ge 0) { $sign = '+' }
        $lines.Add(('=== win-sweep Storage Delta === {0} -> {1} ({2}{3}, files {4:+0;-0;0})' -f (Format-ByteSize ([long]$Delta.total_before)), (Format-ByteSize ([long]$Delta.total_after)), $sign, (Format-ByteSize ([long]$Delta.total_delta_bytes)), [int]$Delta.file_delta))
        $lines.Add('[Folders that grew - direct files]')
        $growth = @($Delta.growth)
        if ($growth.Count -gt 0) {
            foreach ($g in $growth) {
                $newMark = ''
                if ($g.is_new_dir) { $newMark = ' (new folder)' }
                $lines.Add(('  +{0}  {1}{2}' -f (Format-ByteSize ([long]$g.delta_bytes)), $g.path, $newMark))
            }
        } else { $lines.Add('  (no growth / below threshold)') }
        $lines.Add('[New top-level folders]')
        $newDirs = @($Delta.new_dirs)
        if ($newDirs.Count -gt 0) {
            foreach ($d in $newDirs) {
                $lines.Add(('  +{0}  {1}  ({2:N0} files)' -f (Format-ByteSize ([long]$d.bytes)), $d.path, [int]$d.files))
            }
        } else { $lines.Add('  (none)') }
        if (@($Delta.shrunk).Count -gt 0) {
            $lines.Add('[Folders that shrank]')
            foreach ($s in @($Delta.shrunk)) { $lines.Add(('  {0}  {1}' -f (Format-ByteSize ([long]$s.delta_bytes)), $s.path)) }
        }
    }
    if (-not [string]::IsNullOrEmpty($SnapshotFile)) {
        $lines.Add('')
        $lines.Add('Snapshot saved: ' + $SnapshotFile)
    }
    Write-Output ($lines -join "`n")
}

# ---------------------------------------------------------------------------
# 6. Cleanup execution (dry-run default · Recycle Bin/quarantine · audit log)
# ---------------------------------------------------------------------------
function Write-AuditEntry {
    param([string]$Action, [string]$Path, [string]$Category, [long]$Bytes, [string]$Status, [string]$Reason)
    try {
        if (-not (Test-Path -LiteralPath $AuditDir -PathType Container)) {
            [void][System.IO.Directory]::CreateDirectory($AuditDir)
        }
        $file = [System.IO.Path]::Combine($AuditDir, ('audit-' + (Get-Date -Format 'yyyy-MM-dd') + '.jsonl'))
        $entry = [ordered]@{
            time = (Get-Date).ToString('o')
            action = $Action
            category = $Category
            path = $Path
            bytes = $Bytes
            status = $Status
            reason = $Reason
            user = $env:USERNAME
        }
        $line = ($entry | ConvertTo-Json -Depth 3 -Compress) + "`n"
        [System.IO.File]::AppendAllText($file, $line, $script:Utf8NoBom)
    } catch {
        Write-Warning ("failed to write audit log: " + $_.Exception.Message)
    }
}

function Send-ToRecycleBin {
    param([Parameter(Mandatory = $true)][string]$Path)
    try {
        Add-Type -AssemblyName Microsoft.VisualBasic -ErrorAction Stop
        if (Test-Path -LiteralPath $Path -PathType Container) {
            [Microsoft.VisualBasic.FileIO.FileSystem]::DeleteDirectory(
                $Path,
                [Microsoft.VisualBasic.FileIO.UIOption]::OnlyErrorDialogs,
                [Microsoft.VisualBasic.FileIO.RecycleOption]::SendToRecycleBin)
        } else {
            [Microsoft.VisualBasic.FileIO.FileSystem]::DeleteFile(
                $Path,
                [Microsoft.VisualBasic.FileIO.UIOption]::OnlyErrorDialogs,
                [Microsoft.VisualBasic.FileIO.RecycleOption]::SendToRecycleBin)
        }
        return $true
    } catch {
        # fallback: Shell.Application Recycle Bin (CSIDL_BITBUCKET = 10) (CSIDL_BITBUCKET = 10)
        try {
            $shell = New-Object -ComObject Shell.Application
            $bin = $shell.NameSpace(10)
            if ($null -eq $bin) { throw 'Shell NameSpace(10) is null' }
            $bin.MoveHere($Path)
            if (Test-Path -LiteralPath $Path) { throw 'the path still exists after moving' }
            return $true
        } catch {
            throw ("Recycle Bin move failed: " + $_.Exception.Message)
        }
    }
}

function Get-NewestTicks {
    param([string]$Path)
    $newest = 0L
    try {
        $di = New-Object System.IO.DirectoryInfo($Path)
        if (-not $di.Exists) { return 0L }
        $newest = $di.LastWriteTimeUtc.Ticks
        $stack = New-Object 'System.Collections.Generic.Stack[System.IO.DirectoryInfo]'
        $stack.Push($di)
        while ($stack.Count -gt 0) {
            $cur = $stack.Pop()
            try {
                foreach ($entry in @($cur.GetFileSystemInfos())) {
                    if (Test-IsReparse -Entry $entry) { continue }
                    $t = $entry.LastWriteTimeUtc.Ticks
                    if ($t -gt $newest) { $newest = $t }
                    if ($entry -is [System.IO.DirectoryInfo]) { $stack.Push($entry) }
                }
            } catch { }
        }
    } catch {
        return 0L
    }
    return $newest
}

function Invoke-Clean {
    param($Scan, $Cmdlet)
    $allFindings = @($Scan.Findings)
    $eligible = [System.Collections.Generic.List[object]]::new()
    foreach ($f in $allFindings) {
        if ($f.action -ne 'recycle') { continue }
        if ($Id.Count -gt 0 -and ($Id -notcontains $f.id)) { continue }
        $eligible.Add($f)
    }

    if ($eligible.Count -eq 0) {
        if ($Json) {
            Write-Output ([pscustomobject]@{ dry_run = (-not $Apply); items = @(); planned_bytes = 0L; reclaimed_bytes = 0L } | ConvertTo-Json -Depth 4)
        } else {
            # Never finish silently: state what was scanned and that nothing is reclaimable.
            $scannedBytes = 0L
            try { $scannedBytes = [long]$Scan.TotalBytes } catch { $scannedBytes = 0L }
            $scannedFiles = 0
            try { $scannedFiles = [int]$Scan.TotalFiles } catch { $scannedFiles = 0 }
            Write-Output ('Scanned {0} · files {1:N0} · findings {2}' -f (Format-ByteSize $scannedBytes), $scannedFiles, @($Scan.Findings).Count)
            Write-Output 'No reclaimable candidates (0 B). (-Mode Scan shows the full list)'
            if (-not $Apply) {
                Write-Output 'DRY-RUN - nothing was moved. Planned size: 0 B (0 items)'
            }
        }
        return
    }

    $nowTicks = [DateTime]::UtcNow.Ticks
    $minAgeTicks = [long]([double]$MinAgeHours * 36000000000.0)
    $runDir = $null
    $manifest = [System.Collections.Generic.List[object]]::new()
    $results = [System.Collections.Generic.List[object]]::new()
    $planned = 0L
    $reclaimed = 0L

    if (-not $Apply) {
        foreach ($f in $eligible) {
            $planned += [long]$f.size_bytes
            $results.Add([pscustomobject]@{ id = $f.id; path = $f.path; category = $f.category; status = 'planned'; bytes = [long]$f.size_bytes })
            if (-not $Json) {
                Write-Output ('[DRY-RUN] {0} · {1} · {2}' -f $f.category, (Format-ByteSize ([long]$f.size_bytes)), $f.path)
            }
            Write-AuditEntry -Action 'clean' -Path $f.path -Category $f.category -Bytes ([long]$f.size_bytes) -Status 'planned' -Reason $f.reason
        }
        if ($Json) {
            Write-Output ([pscustomobject]@{ dry_run = $true; items = $results.ToArray(); planned_bytes = $planned; reclaimed_bytes = 0L } | ConvertTo-Json -Depth 5)
        } else {
            Write-Output ''
            Write-Output ('DRY-RUN - nothing was moved. Planned size: ' + (Format-ByteSize $planned) + ' (' + $eligible.Count + ' items)')
            Write-Output 'Apply for real (Recycle Bin): -Apply  · quarantine move: -Apply -QuarantineDir <folder>'
        }
        return
    }

    if (-not [string]::IsNullOrEmpty($QuarantineDir)) {
        try { $qFull = Get-FullPath $QuarantineDir } catch { throw "invalid QuarantineDir: $QuarantineDir" }
        $runDir = [System.IO.Path]::Combine($qFull, (Get-Date -Format 'yyyyMMdd-HHmmss'))
        [void][System.IO.Directory]::CreateDirectory($runDir)
    }

    foreach ($f in $eligible) {
        $rec = [pscustomobject]@{ id = $f.id; path = $f.path; category = $f.category; status = 'pending'; bytes = [long]$f.size_bytes; reason = '' }
        if (-not (Test-Path -LiteralPath $f.path)) {
            $rec.status = 'missing'
            $results.Add($rec)
            continue
        }
        $newest = Get-NewestTicks -Path $f.path
        if ($newest -gt 0 -and (($nowTicks - $newest) -lt $minAgeTicks)) {
            $rec.status = 'skipped'
            $rec.reason = 'CHANGED_SINCE_SCAN'
            $results.Add($rec)
            Write-AuditEntry -Action 'clean' -Path $f.path -Category $f.category -Bytes ([long]$f.size_bytes) -Status 'skipped' -Reason 'CHANGED_SINCE_SCAN'
            continue
        }
        $actionLabel = 'Move to Recycle Bin (' + $f.category + ')'
        if ($Permanent) { $actionLabel = 'Permanent delete (' + $f.category + ')' }
        if (-not $Cmdlet.ShouldProcess($f.path, $actionLabel)) {
            $rec.status = 'whatif'
            $results.Add($rec)
            continue
        }
        try {
            if ($null -ne $runDir) {
                $leaf = [System.IO.Path]::GetFileName($f.path.TrimEnd('\'))
                $dest = [System.IO.Path]::Combine($runDir, $leaf)
                $n = 2
                while (Test-Path -LiteralPath $dest) {
                    $dest = [System.IO.Path]::Combine($runDir, ($leaf + '__' + $n))
                    $n++
                }
                Move-Item -LiteralPath $f.path -Destination $dest -ErrorAction Stop
                $rec | Add-Member -NotePropertyName quarantine_path -NotePropertyValue $dest -Force
                $rec.status = 'quarantined'
                $manifest.Add([pscustomobject]@{ original_path = $f.path; quarantine_path = $dest; category = $f.category; bytes = [long]$f.size_bytes; id = $f.id })
            } elseif ($Permanent) {
                Remove-Item -LiteralPath $f.path -Recurse -Force -ErrorAction Stop
                $rec.status = 'deleted_permanent'
            } else {
                [void](Send-ToRecycleBin -Path $f.path)
                $rec.status = 'recycled'
            }
            $reclaimed += [long]$f.size_bytes
            Write-AuditEntry -Action 'clean' -Path $f.path -Category $f.category -Bytes ([long]$f.size_bytes) -Status $rec.status -Reason $f.reason
        } catch {
            $rec.status = 'failed'
            $rec.reason = $_.Exception.Message
            Write-Warning ("cleanup failed: {0} - {1}" -f $f.path, $_.Exception.Message)
            Write-AuditEntry -Action 'clean' -Path $f.path -Category $f.category -Bytes ([long]$f.size_bytes) -Status 'failed' -Reason $_.Exception.Message
        }
        $results.Add($rec)
    }

    if ($null -ne $runDir) {
        $manifestPath = [System.IO.Path]::Combine($runDir, 'manifest.json')
        [System.IO.File]::WriteAllText($manifestPath, ([pscustomobject]@{ created_at = (Get-Date).ToString('o'); items = $manifest.ToArray() } | ConvertTo-Json -Depth 5), $script:Utf8NoBom)
    }

    if ($Json) {
        Write-Output ([pscustomobject]@{ dry_run = $false; items = $results.ToArray(); planned_bytes = $planned; reclaimed_bytes = $reclaimed; quarantine_run_dir = $runDir } | ConvertTo-Json -Depth 6)
    } else {
        foreach ($r in $results) {
            $suffix = ''
            if (-not [string]::IsNullOrEmpty($r.reason)) { $suffix = ' — ' + $r.reason }
            Write-Output ('[{0}] {1} · {2} · {3}{4}' -f $r.status, $r.category, (Format-ByteSize ([long]$r.bytes)), $r.path, $suffix)
        }
        Write-Output ''
        Write-Output ('Moved: ' + (Format-ByteSize $reclaimed))
        if ($null -ne $runDir) { Write-Output ('Quarantine location: ' + $runDir) }
        Write-Output ('Audit log: ' + $AuditDir)
    }
}

# ---------------------------------------------------------------------------
# 7. Reviewable PowerShell command generator
# ---------------------------------------------------------------------------
function Invoke-GenCommands {
    param($Scan)
    $sb = New-Object System.Text.StringBuilder
    $scriptPathLit = (ConvertTo-PsLiteral $PSCommandPath)
    $all = @($Scan.Findings)
    $cmds = [System.Collections.Generic.List[object]]::new()
    foreach ($f in $all) {
        if ($f.category -eq 'NEVER_TOUCH') { continue }
        if ($Id.Count -gt 0 -and ($Id -notcontains $f.id)) { continue }
        try {
            $q = ConvertTo-PsLiteral $f.path
        } catch {
            [void]$sb.AppendLine('# [SKIPPED] path cannot be quoted safely (contains control characters) - id ' + (Get-SafeComment ([string]$f.id)))
            continue
        }
        $entry = [pscustomobject]@{ Finding = $f; Quote = $q }
        $cmds.Add($entry)
    }

    [void]$sb.AppendLine('# ============================================================')
    [void]$sb.AppendLine('# win-sweep GenCommands - review bundle')
    [void]$sb.AppendLine('# Rule: (1) preview (-WhatIf) first -> (2) move to Recycle Bin after checking')
    [void]$sb.AppendLine('#   (no permanent-delete commands are generated · Recycle Bin / quarantine only)')
    [void]$sb.AppendLine('# Generated at: ' + (Get-Date).ToString('o'))
    [void]$sb.AppendLine('# ============================================================')
    [void]$sb.AppendLine('')

    $idx = 0
    foreach ($entry in $cmds) {
        $idx++
        $f = $entry.Finding
        $q = $entry.Quote
        [void]$sb.AppendLine('')
        [void]$sb.AppendLine(('# [{0}/{1}] {2} · {3} · {4}' -f $idx, $cmds.Count, $f.category, (Format-ByteSize ([long]$f.size_bytes)), (Get-SafeComment $f.path)))
        [void]$sb.AppendLine(('# reason: {0}  (id: {1})' -f (Get-SafeComment $f.reason), $f.id))
        if ($f.action -eq 'recycle') {
            [void]$sb.AppendLine('# preview (nothing is deleted):')
            [void]$sb.AppendLine('Remove-Item -LiteralPath ' + $q + ' -Recurse -Force -WhatIf')
            [void]$sb.AppendLine('# win-sweep preview -> apply (Recycle Bin move + audit log):')
            [void]$sb.AppendLine('# & ' + $scriptPathLit + ' -Mode Clean -Id ' + (ConvertTo-PsLiteral $f.id) + ' -WhatIf')
            [void]$sb.AppendLine('# & ' + $scriptPathLit + ' -Mode Clean -Apply -Id ' + (ConvertTo-PsLiteral $f.id))
            [void]$sb.AppendLine('# direct Recycle Bin move (uncomment after checking the preview above):')
            [void]$sb.AppendLine('# Add-Type -AssemblyName Microsoft.VisualBasic; [Microsoft.VisualBasic.FileIO.FileSystem]::DeleteDirectory(' + $q + ', [Microsoft.VisualBasic.FileIO.UIOption]::OnlyErrorDialogs, [Microsoft.VisualBasic.FileIO.RecycleOption]::SendToRecycleBin)')
        } else {
            [void]$sb.AppendLine('# manual review only (not an automatic cleanup target):')
            [void]$sb.AppendLine('Get-ChildItem -LiteralPath ' + $q + ' -Force | Select-Object -First 20 Name,Length,LastWriteTime')
            if ($f.is_git) {
                [void]$sb.AppendLine('git -C ' + $q + ' status --short')
                [void]$sb.AppendLine('git -C ' + $q + ' log --oneline -5')
                [void]$sb.AppendLine('git -C ' + $q + ' worktree list')
            }
        }
    }
    $text = $sb.ToString()
    if (-not [string]::IsNullOrEmpty($OutFile)) {
        try { $outFull = Get-FullPath $OutFile } catch { throw "invalid OutFile: $OutFile" }
        [System.IO.File]::WriteAllText($outFull, $text, $script:Utf8Bom)
        Write-Output ('PowerShell command bundle saved: ' + $outFull + ' (' + $cmds.Count + ' items, preview first)')
    } else {
        Write-Output $text
    }
}

# ---------------------------------------------------------------------------
# 7b. v0.2 read-only monitors and verifiers
#     StorageMonitor v2.1 · TempDryRun · MemoryMonitor v1.2 (MemoryTrend / Orphans)
#     ArchiveVerify · hidden scheduled-task wrapper (opt-in, never auto-registered)
#     None of these modes deletes, moves, kills or registers anything unless the
#     user explicitly runs -InstallTask / -UninstallTask.
# ---------------------------------------------------------------------------
function Test-DiagBypassFile {
    # DiagOutputDir bypass sentinel: known name, or any extension-less 0-byte file.
    param([string]$Name, [long]$Size)
    if ([string]::IsNullOrWhiteSpace($Name)) { return $false }
    if ($script:DiagBypassNames -contains $Name.ToLowerInvariant()) { return $true }
    if ($Size -eq 0 -and -not $Name.Contains('.')) { return $true }
    return $false
}

function Write-TextFileAtomic {
    # Harvested from LEGACY_MONITORS_BACKUP_20261231 (MemoryMonitor .tmp leak): a failed
    # [IO.File]::Replace must never leave the temp file behind (try/finally cleanup).
    param([string]$Path, [string]$Text, [System.Text.Encoding]$Encoding)
    $dir = [System.IO.Path]::GetDirectoryName($Path)
    if (-not [string]::IsNullOrEmpty($dir) -and -not (Test-Path -LiteralPath $dir -PathType Container)) {
        [void][System.IO.Directory]::CreateDirectory($dir)
    }
    $suffix = [guid]::NewGuid().ToString('N')
    $tmp = $Path + '.' + $suffix + '.tmp'
    $backup = $Path + '.' + $suffix + '.replace-backup'
    try {
        [System.IO.File]::WriteAllText($tmp, $Text, $Encoding)
        if ([System.IO.File]::Exists($Path)) {
            [System.IO.File]::Replace($tmp, $Path, $backup)
            if ([System.IO.File]::Exists($backup)) { [System.IO.File]::Delete($backup) }
        } else {
            [System.IO.File]::Move($tmp, $Path)
        }
    } finally {
        if ([System.IO.File]::Exists($tmp)) {
            try { [System.IO.File]::Delete($tmp) } catch { }
        }
        if ([System.IO.File]::Exists($backup)) {
            try { [System.IO.File]::Delete($backup) } catch { }
        }
    }
}

function Read-JsonlObjects {
    param([string]$Path)
    $list = [System.Collections.Generic.List[object]]::new()
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return ,$list }
    try {
        foreach ($line in @(Get-Content -LiteralPath $Path -Encoding UTF8 -ErrorAction SilentlyContinue)) {
            $s = ([string]$line).Trim()
            if ($s.Length -eq 0) { continue }
            try { $obj = $s | ConvertFrom-Json -ErrorAction Stop; $list.Add($obj) } catch { }
        }
    } catch { }
    return ,$list
}

function ConvertTo-IsoUtc {
    param([datetime]$When)
    return $When.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
}

# --- StorageMonitor v2.1 ---------------------------------------------------

function Get-StorageMonitorTargets {
    $local = $env:LOCALAPPDATA
    $user = $env:USERPROFILE
    $win = $env:SystemRoot
    $pf86 = ${env:ProgramFiles(x86)}
    if ([string]::IsNullOrEmpty($pf86)) { $pf86 = $env:ProgramFiles }
    $defs = @(
        @{ key = 'temp'; name = 'User Temp'; path = $env:TEMP; limit = $TempLimitGiB; note = 'user temp root (2 GiB threshold)' }
        @{ key = 'windows_temp'; name = 'Windows Temp'; path = (Join-Path $win 'Temp'); limit = $TempLimitGiB; note = 'Windows temp root' }
        @{ key = 'crash_dumps'; name = 'CrashDumps'; path = (Join-Path $local 'CrashDumps'); limit = 0.5; note = 'system crash dumps' }
        @{ key = 'wer'; name = 'WER Reports'; path = (Join-Path $local 'Microsoft\Windows\WER'); limit = 0.5; note = 'Windows Error Reporting queue' }
        @{ key = 'visual_studio_installer'; name = 'Visual Studio Installer'; path = (Join-Path $pf86 'Microsoft Visual Studio\Installer'); limit = 3.0; note = 'installer + download cache' }
        @{ key = 'notion_updater'; name = 'notion-updater'; path = (Join-Path $local 'notion-updater'); limit = 2.0; note = 'pending .msix installers pile up here' }
        @{ key = 'spotify_data'; name = 'Spotify Data'; path = (Join-Path $local 'Spotify\Data'); limit = 2.0; note = 'Spotify cache/storage' }
        @{ key = 'google_drivefs'; name = 'Google DriveFS'; path = (Join-Path $local 'Google\DriveFS'); limit = 20.0; note = 'NEVER delete - cache may hold files not yet uploaded' }
        @{ key = 'ollama'; name = 'Ollama'; path = (Join-Path $user '.ollama'); limit = 20.0; note = 'model store (blobs)' }
        @{ key = 'wsl'; name = 'WSL vhdx'; path = (Join-Path $local 'wsl'); limit = 30.0; note = 'ext4.vhdx virtual disks' }
        @{ key = 'uv_cache'; name = 'uv Cache'; path = (Join-Path $local 'uv\cache'); limit = 2.0; note = 'uv package cache' }
        @{ key = 'pip_cache'; name = 'pip Cache'; path = (Join-Path $local 'pip\Cache'); limit = 2.0; note = 'pip wheel cache' }
        @{ key = 'cargo_registry'; name = 'Cargo Registry'; path = (Join-Path $user '.cargo\registry'); limit = 5.0; note = 'crates.io registry cache' }
        @{ key = 'npm_cache'; name = 'npm Cache'; path = (Join-Path $local 'npm-cache'); limit = 2.0; note = 'npm cache' }
        @{ key = 'actions_runner'; name = 'actions-runner'; path = (Join-Path $user 'actions-runner'); limit = 5.0; note = 'self-hosted runner work dirs' }
        @{ key = 'lucas_chess_r'; name = 'LucasChessR'; path = (Join-Path $local 'Programs\LucasChessR'); limit = 1.0; note = 'chess GUI (book db + engines)' }
        @{ key = 'brave_cache'; name = 'Brave Cache'; path = (Join-Path $local 'BraveSoftware\Brave-Browser\User Data\Default\Cache'); limit = 5.0; note = 'Brave HTTP cache' }
        @{ key = 'brave_sw_cache'; name = 'Brave Service Worker Cache'; path = (Join-Path $local 'BraveSoftware\Brave-Browser\User Data\Default\Service Worker\CacheStorage'); limit = 5.0; note = 'Brave service worker CacheStorage (>5 GiB warning)' }
        @{ key = 'codex_runtimes'; name = 'Codex Runtimes'; path = (Join-Path $user '.cache\codex-runtimes'); limit = 3.0; note = 'Codex runtime cache' }
        @{ key = 'puccinialin'; name = 'puccinialin'; path = (Join-Path $local 'puccinialin'); limit = 2.0; note = 'Rust build cache' }
        @{ key = 'codex_projects'; name = 'Codex Projects'; path = (Join-Path $user '.codex\.chatgpt-projects'); limit = 15.0; note = 'Codex project workspaces (review only)' }
    )
    $out = [System.Collections.Generic.List[object]]::new()
    foreach ($d in $defs) {
        if ([string]::IsNullOrWhiteSpace([string]$d.path)) { continue }
        $out.Add([pscustomobject]@{ key = $d.key; name = $d.name; path = [string]$d.path; limit_gib = [double]$d.limit; note = $d.note })
    }
    return ,$out
}

function Measure-SafeTree {
    # Reparse-point-safe folder measurement (StorageMonitor v2.1 policy).
    param([Parameter(Mandatory = $true)][string]$Path)
    $res = [pscustomobject]@{ path = $Path; bytes = [long]0; gib = 0.0; files = 0; dirs = 0; errors = 0; skipped_links = 0; state = 'OK' }
    $full = $Path
    try { $full = [System.IO.Path]::GetFullPath($Path).TrimEnd('\') } catch { $res.state = 'INACCESSIBLE'; $res.errors = 1; return $res }
    $res.path = $full
    $cur = $full
    while (-not [string]::IsNullOrEmpty($cur)) {
        if (Test-Path -LiteralPath $cur) {
            try {
                $item = Get-Item -LiteralPath $cur -Force -ErrorAction Stop
                if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
                    $res.state = 'REPARSE_BLOCKED'
                    $res.skipped_links = 1
                    return $res
                }
            } catch { break }
        }
        $parent = [System.IO.Path]::GetDirectoryName($cur)
        if ([string]::IsNullOrEmpty($parent) -or $parent -eq $cur) { break }
        $cur = $parent
    }
    if (-not (Test-Path -LiteralPath $full)) { $res.state = 'ABSENT'; return $res }
    if (-not (Test-Path -LiteralPath $full -PathType Container)) { $res.state = 'INACCESSIBLE'; $res.errors = 1; return $res }
    $stack = [System.Collections.Generic.Stack[string]]::new()
    $stack.Push($full)
    $bytes = [long]0; $files = 0; $dirs = 0; $errors = 0; $skipped = 0
    while ($stack.Count -gt 0) {
        $curDir = $stack.Pop()
        $dirs++
        $entries = @()
        try {
            $di = [System.IO.DirectoryInfo]::new($curDir)
            $entries = @($di.GetFileSystemInfos())
        } catch { $errors++; continue }
        foreach ($e in $entries) {
            if (Test-IsReparse -Entry $e) { $skipped++; continue }
            if ($e -is [System.IO.DirectoryInfo]) {
                $stack.Push($e.FullName)
            } else {
                try { $bytes += [long]$e.Length; $files++ } catch { $errors++ }
            }
        }
    }
    $res.bytes = $bytes
    $res.files = $files
    $res.dirs = $dirs
    $res.errors = $errors
    $res.skipped_links = $skipped
    $res.gib = [math]::Round(([double]$bytes / 1GB), 4)
    if ($errors -gt 0) { $res.state = 'PARTIAL' }
    return $res
}

function Get-StorageMonitorReportText {
    param($Result)
    $lines = [System.Collections.Generic.List[string]]::new()
    $lines.Add(('=== win-sweep StorageMonitor [{0}] {1} ===  (read-only)' -f $Result.status, $Result.timestamp))
    $freeTxt = ''
    if ($null -ne $Result.free_disk_gib) { $freeTxt = (' · free disk {0:0.0} GiB' -f [double]$Result.free_disk_gib) }
    $lines.Add(('Targets: {0} · total {1:0.000} GiB{2}' -f @($Result.rows).Count, [double]$Result.total_gib, $freeTxt))
    $lines.Add(('  {0,-22} {1,9} {2,6} {3,8} {4,8}  State' -f 'Name', 'GiB', 'Limit', 'Growth', 'Files'))
    foreach ($r in @($Result.rows)) {
        $g = '   n/a'
        if ($null -ne $r.growth_gib) { $g = ('{0:+0.000;-0.000}' -f [double]$r.growth_gib) }
        $lines.Add(('  {0,-22} {1,9:0.000} {2,6:0.0} {3,8} {4,8}  {5}' -f $r.name, [double]$r.gib, [double]$r.limit_gib, $g, [int]$r.files, $r.state))
    }
    foreach ($a in @($Result.alerts)) { $lines.Add(('  ! [{0}] {1}: {2} - {3}' -f $a.severity, $a.type, $a.name, $a.message)) }
    if (@($Result.alerts).Count -eq 0) { $lines.Add('  no issues.') }
    $lines.Add('Note: StorageMonitor is read-only. It never deletes or moves files (AutoDeleteManagedFiles=false).')
    return ($lines -join "`n")
}

function Invoke-StorageMonitor {
    $targets = Get-StorageMonitorTargets
    $historyPath = [System.IO.Path]::Combine($MonitorDir, 'storage-history.jsonl')
    $statusPath = [System.IO.Path]::Combine($MonitorDir, 'storage-status.json')
    $records = Read-JsonlObjects -Path $historyPath
    $prev = @{}
    foreach ($rec in $records) {
        if ($null -eq $rec.rows) { continue }
        foreach ($row in @($rec.rows)) {
            if ($null -eq $row) { continue }
            if ($row.state -eq 'OK' -and $null -ne $row.path) {
                $prev[([string]$row.path).ToLowerInvariant()] = [long]$row.bytes
            }
        }
    }
    $nowUtc = (Get-Date).ToUniversalTime()
    $ts = $nowUtc.ToString('yyyy-MM-ddTHH:mm:ssZ')
    $rows = [System.Collections.Generic.List[object]]::new()
    $alerts = [System.Collections.Generic.List[object]]::new()
    $seen = @{}
    foreach ($t in $targets) {
        $p = $t.path
        try { $p = [System.IO.Path]::GetFullPath($p).TrimEnd('\') } catch { }
        $key = $p.ToLowerInvariant()
        if ($seen.ContainsKey($key)) { continue }
        $seen[$key] = $true
        $m = Measure-SafeTree -Path $p
        $growthRaw = $null
        $growth = $null
        if ($m.state -eq 'OK' -and $prev.ContainsKey($key)) {
            $growthRaw = ([double]$m.bytes - [double]$prev[$key]) / 1GB
            $growth = [math]::Round($growthRaw, 4)
        }
        $row = [pscustomobject]@{
            key = $t.key; name = $t.name; path = $p; bytes = [long]$m.bytes; gib = [double]$m.gib
            files = [int]$m.files; dirs = [int]$m.dirs; errors = [int]$m.errors; skipped_links = [int]$m.skipped_links
            state = $m.state; growth_gib = $growth; limit_gib = [double]$t.limit_gib; note = $t.note
        }
        $rows.Add($row)
        if ($m.state -eq 'REPARSE_BLOCKED') {
            $alerts.Add([pscustomobject]@{ severity = 'WARNING'; name = $t.name; type = 'REPARSE_BLOCKED'; message = ('reparse point blocked: ' + $p) })
        }
        if ($m.state -eq 'PARTIAL') {
            $alerts.Add([pscustomobject]@{ severity = 'INFO'; name = $t.name; type = 'SCAN_PARTIAL'; message = ('access errors: ' + $m.errors) })
        }
        if ([double]$t.limit_gib -gt 0 -and [double]$m.bytes -ge ([double]$t.limit_gib * 1GB)) {
            $alerts.Add([pscustomobject]@{ severity = 'WARNING'; name = $t.name; type = 'SIZE_LIMIT'; message = ('{0:0.000} GiB >= {1:g} GiB' -f [double]$m.gib, [double]$t.limit_gib) })
        }
        if ($null -ne $growthRaw -and $growthRaw -ge $GrowthLimitGiB) {
            $alerts.Add([pscustomobject]@{ severity = 'WARNING'; name = $t.name; type = 'RAPID_GROWTH'; message = ('increased by {0:+0.0000;-0.0000} GiB since the previous sample' -f $growthRaw) })
        }
    }
    $freeGiB = $null
    try { $freeGiB = [math]::Round(([double](Get-PSDrive -Name 'C').Free / 1GB), 3) } catch { $freeGiB = $null }
    if ($null -ne $freeGiB -and $freeGiB -lt $LowDiskFreeGiB) {
        $alerts.Add([pscustomobject]@{ severity = 'WARNING'; name = 'C:'; type = 'LOW_DISK'; message = ('free disk {0:0.0} GiB < {1:g} GiB' -f $freeGiB, $LowDiskFreeGiB) })
    }
    $totalGib = 0.0
    foreach ($r in $rows) { $totalGib += [double]$r.gib }
    $statusLabel = 'OK'
    if ($alerts.Count -gt 0) { $statusLabel = 'WARN' }
    $result = [pscustomobject]@{
        timestamp = $ts
        rows = $rows.ToArray()
        alerts = $alerts.ToArray()
        total_gib = [math]::Round($totalGib, 3)
        free_disk_gib = $freeGiB
        status = $statusLabel
        read_only = $true
    }
    # history: keep RetentionDays (30) and append this sample
    $cutoffUtc = $nowUtc.AddDays(-[double]$RetentionDays)
    $kept = [System.Collections.Generic.List[object]]::new()
    foreach ($rec in $records) {
        $tval = $null
        try { $tval = [datetimeoffset]::Parse([string]$rec.timestamp).UtcDateTime } catch { $tval = $null }
        if ($null -eq $tval -or $tval -ge $cutoffUtc) { $kept.Add($rec) }
    }
    $rowMini = [System.Collections.Generic.List[object]]::new()
    foreach ($r in $rows) {
        $rowMini.Add([pscustomobject]@{ path = $r.path; bytes = [long]$r.bytes; state = $r.state; gib = [double]$r.gib })
    }
    $kept.Add([pscustomobject]@{ timestamp = $ts; rows = $rowMini.ToArray(); alerts = $alerts.ToArray() })
    $lines = [System.Collections.Generic.List[string]]::new()
    foreach ($rec in $kept) { $lines.Add(($rec | ConvertTo-Json -Depth 6 -Compress)) }
    Write-TextFileAtomic -Path $historyPath -Text (($lines -join "`n") + "`n") -Encoding $script:Utf8NoBom
    Write-TextFileAtomic -Path $statusPath -Text ($result | ConvertTo-Json -Depth 6) -Encoding $script:Utf8NoBom

    if ($Json) { Write-Output ($result | ConvertTo-Json -Depth 6); return }
    if ($Quiet) { return }
    Write-Output (Get-StorageMonitorReportText -Result $result)
}

# --- v0.3 AgentSessions (.claude / .codex) + harvested telemetry --------------

function Convert-TicksToIsoUtc {
    param([long]$Ticks)
    if ($Ticks -le 0) { return '' }
    return ([datetime]::new([long]$Ticks)).ToString('yyyy-MM-ddTHH:mm:ssZ')
}

function Measure-AgentTree {
    # Reparse-safe stat-only measurement (never opens file contents).
    param([string]$Path)
    $res = [pscustomobject]@{ path = $Path; exists = $false; bytes = [long]0; files = 0; dirs = 0; newest_ticks = [long]0; state = 'OK'; skipped_links = 0 }
    if ([string]::IsNullOrWhiteSpace($Path)) { $res.state = 'ABSENT'; return $res }
    $full = $Path
    try { $full = [System.IO.Path]::GetFullPath($Path) } catch { $res.state = 'INACCESSIBLE'; return $res }
    $res.path = $full
    if (-not (Test-Path -LiteralPath $full)) { $res.state = 'ABSENT'; return $res }
    $item = $null
    try { $item = Get-Item -LiteralPath $full -Force -ErrorAction Stop } catch { $res.state = 'INACCESSIBLE'; return $res }
    if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
        $res.state = 'REPARSE_BLOCKED'; $res.skipped_links = 1; return $res
    }
    $res.exists = $true
    if (-not $item.PSIsContainer) {
        $res.bytes = [long]$item.Length
        $res.files = 1
        $res.newest_ticks = [long]$item.LastWriteTimeUtc.Ticks
        return $res
    }
    $res.newest_ticks = [long]$item.LastWriteTimeUtc.Ticks
    $stack = [System.Collections.Generic.Stack[string]]::new()
    $stack.Push($full)
    while ($stack.Count -gt 0) {
        $cur = $stack.Pop()
        $res.dirs = [int]$res.dirs + 1
        $entries = @()
        try {
            $di = [System.IO.DirectoryInfo]::new($cur)
            $entries = @($di.GetFileSystemInfos())
        } catch { continue }
        foreach ($e in $entries) {
            if (Test-IsReparse -Entry $e) { $res.skipped_links = [int]$res.skipped_links + 1; continue }
            try {
                $ticks = [long]$e.LastWriteTimeUtc.Ticks
                if ($ticks -gt $res.newest_ticks) { $res.newest_ticks = $ticks }
                if ($e -is [System.IO.DirectoryInfo]) {
                    $stack.Push($e.FullName)
                } else {
                    $res.bytes += [long]$e.Length
                    $res.files = [int]$res.files + 1
                }
            } catch { }
        }
    }
    return $res
}

function Test-AgentClaudeProtected {
    param([string]$Name, [string]$ParentName = '')
    if ([string]::IsNullOrWhiteSpace($Name)) { return $false }
    $nl = $Name.ToLowerInvariant()
    $pl = ''
    if (-not [string]::IsNullOrWhiteSpace($ParentName)) { $pl = $ParentName.ToLowerInvariant() }
    if ($nl -eq 'claude.md' -or $nl -eq 'memory.md') { return $true }
    if ($nl.StartsWith('settings') -and $nl.EndsWith('.json')) { return $true }
    if ($nl.Contains('memory') -and ($nl.EndsWith('.md') -or $nl.EndsWith('.json') -or $nl.EndsWith('.txt'))) { return $true }
    if ($script:AgentClaudeMemoryDirs -contains $pl) { return $true }
    if ($script:AgentClaudeMemoryDirs -contains $nl) { return $true }
    return $false
}

function Test-AgentClaudeTreeHasProtected {
    param([string]$Path)
    $stack = [System.Collections.Generic.Stack[string]]::new()
    $stack.Push($Path)
    while ($stack.Count -gt 0) {
        $cur = $stack.Pop()
        $entries = @()
        try { $entries = @(([System.IO.DirectoryInfo]::new($cur)).GetFileSystemInfos()) } catch { continue }
        $parent = [System.IO.Path]::GetFileName($cur)
        foreach ($e in $entries) {
            if (Test-IsReparse -Entry $e) { continue }
            if (Test-AgentClaudeProtected -Name $e.Name -ParentName $parent) { return $true }
            if ($e -is [System.IO.DirectoryInfo]) { $stack.Push($e.FullName) }
        }
    }
    return $false
}

function Test-AgentCodexHardName {
    param([string]$Name)
    if ([string]::IsNullOrWhiteSpace($Name)) { return $false }
    return ($script:CodexHardProtected -contains $Name.ToLowerInvariant())
}

function Get-AgentArcName {
    param([string]$Provider, [string]$Root, [string]$Path)
    $rel = [System.IO.Path]::GetFileName($Path)
    try {
        $r = [System.IO.Path]::GetFullPath($Root).TrimEnd('\')
        $p = [System.IO.Path]::GetFullPath($Path)
        if ($p.StartsWith($r + '\', [System.StringComparison]::OrdinalIgnoreCase)) {
            $rel = $p.Substring($r.Length).TrimStart('\')
        }
    } catch { }
    $rel = $rel.Replace('\', '/')
    return ($Provider + '/' + $rel)
}

function New-AgentCandidate {
    param([string]$Provider, [string]$Root, [string]$Path, [string]$Kind, [long]$Bytes, [int]$Files, [long]$NewestTicks, [long]$NowTicks, [string]$Bucket, [string]$Reason)
    $norm = ([System.IO.Path]::GetFullPath($Path)).Replace('\', '/').ToLowerInvariant()
    $sha = [System.Security.Cryptography.SHA256]::Create()
    $hashBytes = $null
    try { $hashBytes = $sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($norm)) } finally { $sha.Dispose() }
    $hex = ([System.BitConverter]::ToString($hashBytes)).Replace('-', '').ToLowerInvariant()
    $ageDays = 0.0
    if ($NewestTicks -gt 0) { $ageDays = [math]::Round(([double]($NowTicks - $NewestTicks) / 864000000000.0), 2); if ($ageDays -lt 0) { $ageDays = 0.0 } }
    return [pscustomobject]@{
        id = ('a_' + $hex.Substring(0, 8)); provider = $Provider; bucket = $Bucket; path = [System.IO.Path]::GetFullPath($Path)
        kind = $Kind; bytes = [long]$Bytes; files = [int]$Files
        newest_mtime = (Convert-TicksToIsoUtc -Ticks $NewestTicks); age_days = $ageDays
        action = 'delete'; status = 'planned'; reason = $Reason
        arcname = (Get-AgentArcName -Provider $Provider -Root $Root -Path $Path)
    }
}

function Test-AgentPathWithin {
    param([string]$Path, [string]$Root)
    if ([string]::IsNullOrWhiteSpace($Path) -or [string]::IsNullOrWhiteSpace($Root)) { return $false }
    try {
        $p = [System.IO.Path]::GetFullPath($Path)
        $r = [System.IO.Path]::GetFullPath($Root).TrimEnd('\')
        if ($p.Equals($r, [System.StringComparison]::OrdinalIgnoreCase)) { return $true }
        if ($p.StartsWith($r + '\', [System.StringComparison]::OrdinalIgnoreCase)) { return $true }
    } catch { return $false }
    return $false
}

function Get-StorageHighlights {
    # v0.3 harvested from LEGACY_MONITORS_BACKUP: Brave Service Worker Cache (>5 GiB warn)
    # and VS Temp repeated installer folders (REPEATED_EXTRACTION). Stat only, never deletes.
    $local = $env:LOCALAPPDATA
    $braveUser = $BraveUserData
    if ([string]::IsNullOrWhiteSpace($braveUser)) {
        if (-not [string]::IsNullOrWhiteSpace($local)) { $braveUser = Join-Path $local 'BraveSoftware\Brave-Browser\User Data\Default' }
    }
    $braveCache = ''
    if (-not [string]::IsNullOrWhiteSpace($braveUser)) { $braveCache = Join-Path $braveUser 'Service Worker\CacheStorage' }
    $bm = Measure-AgentTree -Path $braveCache
    $bExists = [bool]$bm.exists
    $bBytes = [long]$bm.bytes
    $bGib = [math]::Round(([double]$bBytes / 1GB), 3)
    $bWarn = $false
    if ($bExists -and ([double]$bBytes -gt ([double]$BraveCacheWarnGiB * 1GB))) { $bWarn = $true }
    $bAlert = ''
    if ($bWarn) { $bAlert = 'SIZE_LIMIT' }
    $braveObj = [pscustomobject]@{
        key = 'brave_sw_cache'; name = 'Brave Service Worker Cache'; path = $braveCache; exists = $bExists
        bytes = $bBytes; gib = $bGib; files = [int]$bm.files; limit_gib = [double]$BraveCacheWarnGiB
        state = $bm.state; warn = $bWarn; alert = $bAlert
    }
    $troot = $TempRoot
    if ([string]::IsNullOrWhiteSpace($troot)) { $troot = $env:TEMP }
    $vsList = [System.Collections.Generic.List[object]]::new()
    if (-not [string]::IsNullOrWhiteSpace($troot) -and (Test-Path -LiteralPath $troot -PathType Container)) {
        $topDirs = @()
        try { $topDirs = @(([System.IO.DirectoryInfo]::new($troot)).GetDirectories()) } catch { $topDirs = @() }
        foreach ($d in $topDirs) {
            if (Test-IsReparse -Entry $d) { continue }
            $isVs = $false
            if ($d.Name.ToLowerInvariant() -eq 'vs') { $isVs = $true }
            else {
                $setup = Join-Path $d.FullName 'setup.exe'
                if ([System.IO.File]::Exists($setup)) {
                    $fi = [System.IO.FileInfo]::new($setup)
                    if (($fi.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -eq 0) { $isVs = $true }
                }
            }
            if (-not $isVs) { continue }
            $vm = Measure-AgentTree -Path $d.FullName
            $vsList.Add([pscustomobject]@{ name = $d.Name; path = $d.FullName; bytes = [long]$vm.bytes; files = [int]$vm.files; newest_mtime = (Convert-TicksToIsoUtc -Ticks ([long]$vm.newest_ticks)) })
        }
    }
    $vsArr = @($vsList.ToArray())
    $vsBytes = [long]0
    foreach ($v in $vsArr) { $vsBytes += [long]$v.bytes }
    $vsGib = [math]::Round(([double]$vsBytes / 1GB), 3)
    $vsRepeated = ($vsArr.Count -ge 2)
    $vsWarn = $false
    if ($vsRepeated -or ([double]$vsBytes -ge ([double]$VSTempWarnGiB * 1GB))) { $vsWarn = $true }
    $vsAlert = ''
    if ($vsWarn) { $vsAlert = 'REPEATED_EXTRACTION' }
    $vsObj = [pscustomobject]@{
        temp_root = $troot; exists = [bool](-not [string]::IsNullOrWhiteSpace($troot) -and (Test-Path -LiteralPath $troot -PathType Container))
        folder_count = $vsArr.Count; bytes = $vsBytes; gib = $vsGib; repeated = $vsRepeated; warn = $vsWarn
        alert = $vsAlert; folders = $vsArr
    }
    return [pscustomobject]@{ brave_sw_cache = $braveObj; vs_temp = $vsObj }
}

function Format-StorageHighlightLines {
    param($Highlights)
    $lines = [System.Collections.Generic.List[string]]::new()
    $b = $Highlights.brave_sw_cache
    if ($b.exists) {
        $btxt = ('Brave Service Worker Cache: {0:0.000} GiB / {1:g} GiB limit' -f [double]$b.gib, [double]$b.limit_gib)
        if ($b.warn) { $btxt += ' [SIZE_LIMIT WARNING: > limit]' } else { $btxt += ' [OK]' }
    } else {
        $btxt = 'Brave Service Worker Cache: not found (0 B)'
    }
    $lines.Add($btxt)
    $v = $Highlights.vs_temp
    if ([int]$v.folder_count -gt 0) {
        $vtxt = ('VS Temp: {0} installer folders, {1:0.000} GiB' -f [int]$v.folder_count, [double]$v.gib)
        if ($v.warn) { $vtxt += ' [REPEATED_EXTRACTION WARNING]' } else { $vtxt += ' [OK]' }
    } else {
        $vtxt = 'VS Temp: no repeated installer folders (0 folders)'
    }
    $lines.Add($vtxt)
    return $lines.ToArray()
}

function Invoke-AgentClaudeScan {
    param([string]$Root, [int]$KeepDays, [string]$ProjectFilter, [datetime]$NowUtc, $ProtectedList)
    $absRoot = ''
    if (-not [string]::IsNullOrWhiteSpace($Root)) { try { $absRoot = [System.IO.Path]::GetFullPath($Root) } catch { $absRoot = $Root } }
    $rootExists = $false
    if ($absRoot -and (Test-Path -LiteralPath $absRoot -PathType Container)) { $rootExists = $true }
    $candList = [System.Collections.Generic.List[object]]::new()
    $projList = [System.Collections.Generic.List[object]]::new()
    $protList = [System.Collections.Generic.List[object]]::new()
    $projectsDir = ''
    if ($absRoot) { $projectsDir = Join-Path $absRoot 'projects' }
    if ($rootExists -and (Test-Path -LiteralPath $projectsDir -PathType Container)) {
        $cutoffTicks = [long]$NowUtc.AddDays(-[double]$KeepDays).Ticks
        $nowTicks = [long]$NowUtc.Ticks
        $projDirs = @()
        try { $projDirs = @(([System.IO.DirectoryInfo]::new($projectsDir)).GetDirectories() | Sort-Object Name) } catch { $projDirs = @() }
        foreach ($pd in $projDirs) {
            if (Test-IsReparse -Entry $pd) { continue }
            if (-not ($pd.Name -like $ProjectFilter)) { continue }
            $m = Measure-AgentTree -Path $pd.FullName
            $stats = [pscustomobject]@{ name = $pd.Name; path = $pd.FullName; bytes = [long]$m.bytes; files = [int]$m.files; newest_mtime = (Convert-TicksToIsoUtc -Ticks ([long]$m.newest_ticks)); transcripts = 0; candidates = 0 }
            $bucket = 'claude:' + $pd.Name
            $stack = [System.Collections.Generic.Stack[string]]::new()
            $stack.Push($pd.FullName)
            while ($stack.Count -gt 0) {
                $cur = $stack.Pop()
                $entries = @()
                try { $entries = @(([System.IO.DirectoryInfo]::new($cur)).GetFileSystemInfos() | Sort-Object Name) } catch { continue }
                $parentName = [System.IO.Path]::GetFileName($cur)
                foreach ($e in $entries) {
                    if (Test-IsReparse -Entry $e) { continue }
                    if ($e -is [System.IO.DirectoryInfo]) {
                        $lowerName = $e.Name.ToLowerInvariant()
                        if ($script:AgentClaudeCacheDirNames -contains $lowerName) {
                            $hasProt = Test-AgentClaudeTreeHasProtected -Path $e.FullName
                            if (-not $hasProt) {
                                $cm = Measure-AgentTree -Path $e.FullName
                                if ($cm.exists -and ([long]$cm.newest_ticks -lt $cutoffTicks)) {
                                    $candList.Add((New-AgentCandidate -Provider 'claude' -Root $absRoot -Path $e.FullName -Kind 'dir' -Bytes ([long]$cm.bytes) -Files ([int]$cm.files) -NewestTicks ([long]$cm.newest_ticks) -NowTicks $nowTicks -Bucket $bucket -Reason 'STALE_CLAUDE_CACHE'))
                                    $stats.candidates = [int]$stats.candidates + 1
                                    continue
                                }
                            }
                            $stack.Push($e.FullName)
                        } else {
                            $stack.Push($e.FullName)
                        }
                    } else {
                        $size = [long]0
                        $mtime = [long]0
                        try { $size = [long]$e.Length; $mtime = [long]$e.LastWriteTimeUtc.Ticks } catch { continue }
                        $lowerName = $e.Name.ToLowerInvariant()
                        if ($lowerName.EndsWith('.jsonl')) { $stats.transcripts = [int]$stats.transcripts + 1 }
                        if (Test-AgentClaudeProtected -Name $e.Name -ParentName $parentName) {
                            $entry = [pscustomobject]@{ provider = 'claude'; path = $e.FullName; name = $e.Name; reason = 'CLAUDE_PROTECTED' }
                            $protList.Add($entry)
                            $ProtectedList.Add($entry)
                            continue
                        }
                        if ($lowerName.EndsWith('.jsonl') -and ([long]$mtime -lt $cutoffTicks)) {
                            $candList.Add((New-AgentCandidate -Provider 'claude' -Root $absRoot -Path $e.FullName -Kind 'file' -Bytes $size -Files 1 -NewestTicks $mtime -NowTicks $nowTicks -Bucket $bucket -Reason 'STALE_CLAUDE_TRANSCRIPT'))
                            $stats.candidates = [int]$stats.candidates + 1
                        }
                    }
                }
            }
            $projList.Add($stats)
        }
    }
    return [pscustomobject]@{
        root = $absRoot; exists = $rootExists; project_count = $projList.Count
        projects = $projList.ToArray(); candidates = $candList.ToArray(); protected = $protList.ToArray()
    }
}

function Invoke-AgentCodexScan {
    param([string]$Root, [int]$KeepDays, [datetime]$NowUtc, $ProtectedList)
    $absRoot = ''
    if (-not [string]::IsNullOrWhiteSpace($Root)) { try { $absRoot = [System.IO.Path]::GetFullPath($Root) } catch { $absRoot = $Root } }
    $rootExists = $false
    if ($absRoot -and (Test-Path -LiteralPath $absRoot -PathType Container)) { $rootExists = $true }
    $candList = [System.Collections.Generic.List[object]]::new()
    $targetList = [System.Collections.Generic.List[object]]::new()
    $protList = [System.Collections.Generic.List[object]]::new()
    $hardList = [System.Collections.Generic.List[object]]::new()
    $reportRows = [System.Collections.Generic.List[object]]::new()
    foreach ($hname in $script:CodexHardProtected) {
        $hp = ''
        if ($absRoot) { $hp = Join-Path $absRoot $hname }
        $present = $false
        if ($hp) { $present = ([System.IO.File]::Exists($hp) -or [System.IO.Directory]::Exists($hp)) }
        $hardList.Add([pscustomobject]@{ name = $hname; path = $hp; present = $present })
    }
    $totals = [pscustomobject]@{ name = '.chatgpt-projects'; path = ''; exists = $false; bytes = [long]0; mib = 0.0; files = 0; rows = 0; latest_mtime = '' }
    if ($rootExists) {
        $cutoffTicks = [long]$NowUtc.AddDays(-[double]$KeepDays).Ticks
        $nowTicks = [long]$NowUtc.Ticks
        foreach ($tname in $script:CodexSafeTargets) {
            $tpath = Join-Path $absRoot $tname
            $tm = Measure-AgentTree -Path $tpath
            $target = [pscustomobject]@{ name = $tname; path = $tpath; exists = [bool]$tm.exists; bytes = [long]$tm.bytes; files = [int]$tm.files; newest_mtime = (Convert-TicksToIsoUtc -Ticks ([long]$tm.newest_ticks)); candidate_count = 0; candidate_bytes = [long]0 }
            if ($tm.exists -and (Test-Path -LiteralPath $tpath -PathType Container)) {
                $stack = [System.Collections.Generic.Stack[string]]::new()
                $stack.Push($tpath)
                while ($stack.Count -gt 0) {
                    $cur = $stack.Pop()
                    $entries = @()
                    try { $entries = @(([System.IO.DirectoryInfo]::new($cur)).GetFileSystemInfos() | Sort-Object Name) } catch { continue }
                    foreach ($e in $entries) {
                        if (Test-IsReparse -Entry $e) { continue }
                        if (Test-AgentCodexHardName -Name $e.Name) {
                            $entry = [pscustomobject]@{ provider = 'codex'; path = $e.FullName; name = $e.Name; reason = 'CODEX_HARD_PROTECTED' }
                            $protList.Add($entry)
                            $ProtectedList.Add($entry)
                            continue
                        }
                        $em = Measure-AgentTree -Path $e.FullName
                        if (-not $em.exists) { continue }
                        if ([long]$em.newest_ticks -lt $cutoffTicks) {
                            $kind = 'file'
                            if ($e -is [System.IO.DirectoryInfo]) { $kind = 'dir' }
                            $cand = New-AgentCandidate -Provider 'codex' -Root $absRoot -Path $e.FullName -Kind $kind -Bytes ([long]$em.bytes) -Files ([int]$em.files) -NewestTicks ([long]$em.newest_ticks) -NowTicks $nowTicks -Bucket ('codex:' + $tname) -Reason 'STALE_CODEX_TARGET'
                            $candList.Add($cand)
                            $target.candidate_count = [int]$target.candidate_count + 1
                            $target.candidate_bytes += [long]$cand.bytes
                        } elseif ($e -is [System.IO.DirectoryInfo]) {
                            $stack.Push($e.FullName)
                        }
                    }
                }
            }
            $targetList.Add($target)
        }
        # REPORT-ONLY: .chatgpt-projects (never auto-deleted)
        $rpath = Join-Path $absRoot '.chatgpt-projects'
        $rm = Measure-AgentTree -Path $rpath
        $totals.path = $rpath
        $totals.exists = [bool]$rm.exists
        $totals.bytes = [long]$rm.bytes
        $totals.mib = [math]::Round(([double]$rm.bytes / 1MB), 2)
        $totals.files = [int]$rm.files
        $totals.latest_mtime = (Convert-TicksToIsoUtc -Ticks ([long]$rm.newest_ticks))
        if ($rm.exists -and (Test-Path -LiteralPath $rpath -PathType Container)) {
            $rowsRaw = @()
            try { $rowsRaw = @(([System.IO.DirectoryInfo]::new($rpath)).GetFileSystemInfos()) } catch { $rowsRaw = @() }
            foreach ($e in $rowsRaw) {
                if (Test-IsReparse -Entry $e) { continue }
                $em = Measure-AgentTree -Path $e.FullName
                if (-not $em.exists) { continue }
                $kind = 'file'
                if ($e -is [System.IO.DirectoryInfo]) { $kind = 'dir' }
                $reportRows.Add([pscustomobject]@{ name = $e.Name; path = $e.FullName; kind = $kind; bytes = [long]$em.bytes; mib = [math]::Round(([double]$em.bytes / 1MB), 2); files = [int]$em.files; latest_mtime = (Convert-TicksToIsoUtc -Ticks ([long]$em.newest_ticks)) })
            }
        }
    }
    $rowsSorted = @($reportRows.ToArray() | Sort-Object -Property bytes -Descending)
    $totals.rows = $rowsSorted.Count
    return [pscustomobject]@{
        root = $absRoot; exists = $rootExists; targets = $targetList.ToArray(); candidates = $candList.ToArray()
        protected = $protList.ToArray(); hard_protected = $hardList.ToArray(); report_only = $rowsSorted
        report_only_totals = $totals
    }
}

function New-AgentArchive {
    param($Candidates, [string]$ArchivePath)
    Add-Type -AssemblyName System.IO.Compression -ErrorAction SilentlyContinue
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $res = [pscustomobject]@{ path = $ArchivePath; created = $false; verified = $false; bytes = [long]0; sha256 = ''; member_count = 0; error = '' }
    $parent = [System.IO.Path]::GetDirectoryName($ArchivePath)
    if (-not [string]::IsNullOrEmpty($parent) -and -not [System.IO.Directory]::Exists($parent)) { [void][System.IO.Directory]::CreateDirectory($parent) }
    if ([System.IO.File]::Exists($ArchivePath)) { [System.IO.File]::Delete($ArchivePath) }
    $files = [System.Collections.Generic.List[object]]::new()
    foreach ($c in @($Candidates)) {
        if ($c.kind -eq 'file') {
            $files.Add([pscustomobject]@{ src = [string]$c.path; arc = [string]$c.arcname })
        } else {
            $baseArc = ([string]$c.arcname).TrimEnd('/')
            $basePath = [string]$c.path
            $stack = [System.Collections.Generic.Stack[string]]::new()
            $stack.Push($basePath)
            while ($stack.Count -gt 0) {
                $cur = $stack.Pop()
                $entries = @()
                try { $entries = @(([System.IO.DirectoryInfo]::new($cur)).GetFileSystemInfos() | Sort-Object Name) } catch { continue }
                foreach ($e in $entries) {
                    if (Test-IsReparse -Entry $e) { continue }
                    if ($e -is [System.IO.DirectoryInfo]) { $stack.Push($e.FullName) }
                    else {
                        $rel = $e.FullName.Substring($basePath.Length).TrimStart('\').Replace('\', '/')
                        $files.Add([pscustomobject]@{ src = $e.FullName; arc = ($baseArc + '/' + $rel) })
                    }
                }
            }
        }
    }
    $expected = @{}
    try {
        $zip = [System.IO.Compression.ZipFile]::Open($ArchivePath, [System.IO.Compression.ZipArchiveMode]::Create)
        try {
            foreach ($f in $files.ToArray()) {
                $h = (Get-FileHash -LiteralPath $f.src -Algorithm SHA256).Hash.ToLowerInvariant()
                $len = (Get-Item -LiteralPath $f.src -Force).Length
                $expected[$f.arc] = [pscustomobject]@{ size = [long]$len; sha256 = $h }
                [void][System.IO.Compression.ZipFileExtensions]::CreateEntryFromFile($zip, $f.src, $f.arc)
            }
        } finally { $zip.Dispose() }
    } catch {
        $res.error = $_.Exception.Message
        return $res
    }
    $res.created = $true
    $res.member_count = $files.Count
    $res.bytes = [long](Get-Item -LiteralPath $ArchivePath).Length
    $res.sha256 = (Get-FileHash -LiteralPath $ArchivePath -Algorithm SHA256).Hash.ToLowerInvariant()
    $verifyOk = $true
    $verifyErr = ''
    try {
        $zipRead = [System.IO.Compression.ZipFile]::OpenRead($ArchivePath)
        try {
            $entryList = $zipRead.Entries
            if ($entryList.Count -ne $files.Count) { $verifyOk = $false; $verifyErr = ('member count mismatch: ' + $entryList.Count + ' vs ' + $files.Count) }
            foreach ($entry in $entryList) {
                if (-not $verifyOk) { break }
                if (-not $expected.ContainsKey($entry.FullName)) { $verifyOk = $false; $verifyErr = ('unexpected member: ' + $entry.FullName); break }
                $exp = $expected[$entry.FullName]
                if ([long]$entry.Length -ne [long]$exp.size) { $verifyOk = $false; $verifyErr = ('size mismatch: ' + $entry.FullName); break }
                $sha = [System.Security.Cryptography.SHA256]::Create()
                $stream = $entry.Open()
                $hashBytes = $null
                try { $hashBytes = $sha.ComputeHash($stream) } finally { $stream.Dispose(); $sha.Dispose() }
                $hex = ([System.BitConverter]::ToString($hashBytes)).Replace('-', '').ToLowerInvariant()
                if ($hex -ne $exp.sha256) { $verifyOk = $false; $verifyErr = ('hash mismatch: ' + $entry.FullName); break }
            }
        } finally { $zipRead.Dispose() }
    } catch {
        $verifyOk = $false
        $verifyErr = $_.Exception.Message
    }
    $res.verified = $verifyOk
    if (-not $verifyOk) { $res.error = $verifyErr }
    return $res
}

function Format-AgentSessionsText {
    param($Result)
    $lines = [System.Collections.Generic.List[string]]::new()
    $label = 'DRY-RUN'
    if ($Result.applied) { $label = 'APPLY' }
    $provTxt = @($Result.providers) -join ','
    $lines.Add(('=== win-sweep AgentSessions ({0}) ===  keepDays {1} · providers {2} · filter {3}' -f $label, [int]$Result.keep_days, $provTxt, [string]$Result.project_filter))
    if ($null -ne $Result.claude) {
        $cl = $Result.claude
        $ccnt = @($cl.candidates).Count
        $cbytes = [long]0
        foreach ($c in @($cl.candidates)) { $cbytes += [long]$c.bytes }
        $tr = 0
        foreach ($p in @($cl.projects)) { $tr += [int]$p.transcripts }
        $lines.Add(('Claude root: {0} · exists {1} · projects {2} · transcripts {3} · candidates {4} ({5})' -f $cl.root, $cl.exists, [int]$cl.project_count, $tr, $ccnt, (Format-ByteSize $cbytes)))
    }
    if ($null -ne $Result.codex) {
        $cx = $Result.codex
        $xcnt = @($cx.candidates).Count
        $xbytes = [long]0
        foreach ($c in @($cx.candidates)) { $xbytes += [long]$c.bytes }
        $tot = $cx.report_only_totals
        $lines.Add(('Codex root: {0} · exists {1} · candidates {2} ({3}) · .chatgpt-projects report-only {4:0.00} MiB ({5} files)' -f $cx.root, $cx.exists, $xcnt, (Format-ByteSize $xbytes), [double]$tot.mib, [int]$tot.files))
    }
    $lines.Add('')
    foreach ($c in @($Result.candidates)) {
        $lines.Add(('  [{0,-8}] {1,-6} · {2,-4} · {3} · {4:0.0}d · {5} · {6}' -f [string]$c.status, [string]$c.provider, [string]$c.kind, (Format-ByteSize ([long]$c.bytes)), [double]$c.age_days, [string]$c.bucket, [string]$c.path))
    }
    if (@($Result.candidates).Count -eq 0) { $lines.Add('  (no stale candidates)') }
    if ($null -ne $Result.codex) {
        $shown = 0
        foreach ($r in @($Result.codex.report_only)) {
            if ($shown -ge 10) { break }
            $lines.Add(('  [report-only] .chatgpt-projects/{0} · {1:0.00} MiB · {2} files · latest {3}' -f [string]$r.name, [double]$r.mib, [int]$r.files, [string]$r.latest_mtime))
            $shown++
        }
        $present = [System.Collections.Generic.List[string]]::new()
        foreach ($h in @($Result.codex.hard_protected)) { if ($h.present) { $present.Add([string]$h.name) } }
        if ($present.Count -gt 0) { $lines.Add('  [hard-protected, never touched] ' + ($present.ToArray() -join ', ')) }
    }
    $shownP = 0
    foreach ($p in @($Result.all_protected)) {
        if ($shownP -ge 20) { break }
        $lines.Add(('  [protected] {0} · {1} ({2}) · {3}' -f [string]$p.provider, [string]$p.name, [string]$p.reason, [string]$p.path))
        $shownP++
    }
    if ($null -ne $Result.archive) {
        $a = $Result.archive
        if ($a.verified) { $lines.Add(('Archive: {0} · {1} · sha256 {2} · verified ({3} members)' -f [string]$a.path, (Format-ByteSize ([long]$a.bytes)), [string]$a.sha256, [int]$a.member_count)) }
        elseif ($a.created -eq $false) { $lines.Add(('Archive: {0} (not created in dry-run)' -f [string]$a.path)) }
        else { $lines.Add(('Archive: {0} · VERIFY FAILED · {1}' -f [string]$a.path, [string]$a.error)) }
    }
    if (-not $Result.applied) {
        $lines.Add(('Summary: {0} candidates ({1}) · report-only {2} files · protected {3} · nothing was deleted (DRY-RUN; pass -Apply to delete)' -f [int]$Result.candidate_count, (Format-ByteSize ([long]$Result.candidate_bytes)), [int]$Result.report_only_files, [int]$Result.protected_count))
    } else {
        $lines.Add(('Summary: deleted {0}/{1} candidates ({2}) · errors {3}' -f [int]$Result.deleted_count, [int]$Result.candidate_count, (Format-ByteSize ([long]$Result.deleted_bytes)), @($Result.errors).Count))
        foreach ($e in @($Result.errors)) { $lines.Add('  ! ' + [string]$e) }
    }
    return ($lines -join "`n")
}

function Get-AgentProvidersNormalized {
    param([string[]]$Values)
    $out = [System.Collections.Generic.List[string]]::new()
    foreach ($v in @($Values)) {
        foreach ($part in ([string]$v).Split(',')) {
            $p = $part.Trim().ToLowerInvariant()
            if (-not $p) { continue }
            if ($p -ne 'claude' -and $p -ne 'codex') { throw ('Unknown provider: ' + $p + ' (supported: claude, codex)') }
            if (-not $out.Contains($p)) { $out.Add($p) }
        }
    }
    if ($out.Count -eq 0) { $out.Add('claude'); $out.Add('codex') }
    return $out.ToArray()
}

function Invoke-AgentSessionsMode {
    $nowUtc = [datetime]::UtcNow
    $providersNorm = @(Get-AgentProvidersNormalized -Values $Providers)
    $userHome = $env:USERPROFILE
    $croot = $ClaudeRoot
    if ([string]::IsNullOrWhiteSpace($croot)) { $croot = Join-Path $userHome '.claude' }
    $xroot = $CodexRoot
    if ([string]::IsNullOrWhiteSpace($xroot)) { $xroot = Join-Path $userHome '.codex' }
    $protectedAll = [System.Collections.Generic.List[object]]::new()
    $claudeInfo = $null
    $codexInfo = $null
    $allCandidates = [System.Collections.Generic.List[object]]::new()
    $isDry = $true
    if ($Apply -and (-not $WhatIfPreference)) { $isDry = $false }
    if ($providersNorm -contains 'claude') {
        $claudeInfo = Invoke-AgentClaudeScan -Root $croot -KeepDays $KeepDays -ProjectFilter $ProjectFilter -NowUtc $nowUtc -ProtectedList $protectedAll
        foreach ($c in @($claudeInfo.candidates)) { $allCandidates.Add($c) }
    }
    if ($providersNorm -contains 'codex') {
        $codexInfo = Invoke-AgentCodexScan -Root $xroot -KeepDays $KeepDays -NowUtc $nowUtc -ProtectedList $protectedAll
        foreach ($c in @($codexInfo.candidates)) { $allCandidates.Add($c) }
    }
    $sortedCandidates = @($allCandidates.ToArray() | Sort-Object -Property @{ Expression = 'bytes'; Descending = $true }, @{ Expression = 'path'; Descending = $false })
    $candBytes = [long]0
    foreach ($c in $sortedCandidates) { $candBytes += [long]$c.bytes }
    $result = [pscustomobject]@{
        mode = 'AgentSessions'; scanned_at = (Convert-TicksToIsoUtc -Ticks ([long]$nowUtc.Ticks)); providers = $providersNorm
        keep_days = [int]$KeepDays; project_filter = $ProjectFilter; read_only = $true; dry_run = $isDry; applied = $false
        claude = $claudeInfo; codex = $codexInfo; candidates = $sortedCandidates; candidate_count = $sortedCandidates.Count
        candidate_bytes = $candBytes; claude_candidate_count = 0; codex_candidate_count = 0
        report_only_count = 0; report_only_bytes = [long]0; report_only_files = 0
        protected_count = $protectedAll.Count; all_protected = $protectedAll.ToArray(); deleted_count = 0; deleted_bytes = [long]0
        errors = @(); archive = $null
        note = 'DRY-RUN only - pass -Apply to delete. Protected, recent and report-only items are never touched.'
    }
    if ($null -ne $claudeInfo) { $result.claude_candidate_count = @($claudeInfo.candidates).Count }
    if ($null -ne $codexInfo) {
        $result.codex_candidate_count = @($codexInfo.candidates).Count
        $result.report_only_count = @($codexInfo.report_only).Count
        $result.report_only_bytes = [long]$codexInfo.report_only_totals.bytes
        $result.report_only_files = [int]$codexInfo.report_only_totals.files
    }
    if ($isDry -and (-not [string]::IsNullOrWhiteSpace($ArchiveTo))) {
        $dryArchivePath = $ArchiveTo
        try { $dryArchivePath = [System.IO.Path]::GetFullPath($ArchiveTo) } catch { $dryArchivePath = $ArchiveTo }
        $result.archive = [pscustomobject]@{ path = $dryArchivePath; created = $false; verified = $false; note = 'DRY-RUN - archive not created' }
    }
    $exitCode = 0
    if (-not $isDry) {
        $errors = [System.Collections.Generic.List[string]]::new()
        $archiveFailed = $false
        if (-not [string]::IsNullOrWhiteSpace($ArchiveTo)) {
            $archivePathFull = $ArchiveTo
            try { $archivePathFull = [System.IO.Path]::GetFullPath($ArchiveTo) } catch { $archivePathFull = $ArchiveTo }
            $arch = New-AgentArchive -Candidates $sortedCandidates -ArchivePath $archivePathFull
            $result.archive = $arch
            if (-not $arch.verified) {
                $archiveFailed = $true
                $errors.Add('ARCHIVE_VERIFY_FAILED: ' + [string]$arch.error)
                $exitCode = 2
            }
        }
        if (-not $archiveFailed) {
            foreach ($c in $sortedCandidates) {
                $root = ''
                if ($c.provider -eq 'claude' -and $null -ne $claudeInfo) { $root = [string]$claudeInfo.root }
                if ($c.provider -eq 'codex' -and $null -ne $codexInfo) { $root = [string]$codexInfo.root }
                $cpath = [string]$c.path
                if (-not (Test-AgentPathWithin -Path $cpath -Root $root)) {
                    $c.status = 'refused'
                    $errors.Add('REFUSED: ' + $cpath)
                    continue
                }
                if (-not (Test-Path -LiteralPath $cpath)) { $c.status = 'missing'; continue }
                try {
                    if ($c.kind -eq 'dir') { Remove-Item -LiteralPath $cpath -Recurse -Force -ErrorAction Stop }
                    else { Remove-Item -LiteralPath $cpath -Force -ErrorAction Stop }
                    $c.status = 'deleted'
                    $result.deleted_count = [int]$result.deleted_count + 1
                    $result.deleted_bytes += [long]$c.bytes
                } catch {
                    $c.status = 'error'
                    $errors.Add($cpath + ': ' + $_.Exception.Message)
                }
            }
            $result.applied = $true
            $result.dry_run = $false
            if (-not [string]::IsNullOrWhiteSpace($ArchiveTo)) { $result.note = 'APPLIED - verified archive created before deletion.' }
            else { $result.note = 'APPLIED - candidate deletion completed.' }
        }
        $result.errors = $errors.ToArray()
    }
    if ($Json) { Write-Output ($result | ConvertTo-Json -Depth 9) }
    else { Write-Output (Format-AgentSessionsText -Result $result) }
    if ($exitCode -ne 0) { exit $exitCode }
}

# --- TempDryRun (safe Temp cleanup dry-run, never deletes) + v0.4 TempClean ---

function Get-TempRootItems {
    # Shared read-only classifier for TempDryRun and TempClean (same guards in both).
    param([string]$RootFull, [double]$MinAgeH, [double]$LockFreshM)
    $nowTicks = [DateTime]::UtcNow.Ticks
    $lockFreshTicks = [long]($LockFreshM * 600000000.0)
    $items = [System.Collections.Generic.List[object]]::new()
    if (-not (Test-Path -LiteralPath $RootFull -PathType Container)) { return ,$items }
    $di = [System.IO.DirectoryInfo]::new($RootFull)
    foreach ($e in @($di.GetFileSystemInfos())) {
        $name = $e.Name
        if (Test-IsReparse -Entry $e) {
            $items.Add([pscustomobject]@{ name = $name; path = $e.FullName; kind = 'file'; bytes = [long]0; files = 0; age_hours = 0.0; class = 'REPARSE_SKIPPED'; vs_installer_extract = $false; root = $RootFull; in_use_detail = ''; reason = '' })
            continue
        }
        $isDir = ($e -is [System.IO.DirectoryInfo])
        $bytes = [long]0
        $files = 0
        $newest = 0L
        try { $newest = $e.LastWriteTimeUtc.Ticks } catch { $newest = 0L }
        if (-not $isDir) {
            try { $bytes = [long]$e.Length } catch { $bytes = 0L }
            $files = 1
        }
        $hasHold = $false
        $hasSensitive = ''
        $hasDiag = $false
        $freshLock = $false
        $setupExe = $false
        $kind = 'file'
        if ($isDir) {
            $kind = 'dir'
            $stack = [System.Collections.Generic.Stack[string]]::new()
            $stack.Push($e.FullName)
            while ($stack.Count -gt 0) {
                $cur = $stack.Pop()
                $sub = @()
                try { $sub = @([System.IO.DirectoryInfo]::new($cur).GetFileSystemInfos()) } catch { continue }
                foreach ($s in $sub) {
                    if (Test-IsReparse -Entry $s) { continue }
                    if ($s -is [System.IO.DirectoryInfo]) { $stack.Push($s.FullName); continue }
                    $len = [long]0
                    $tk = [long]0
                    try { $len = [long]$s.Length; $tk = $s.LastWriteTimeUtc.Ticks } catch { continue }
                    $bytes += $len
                    $files++
                    if ($tk -gt $newest) { $newest = $tk }
                    $nl = $s.Name.ToLowerInvariant()
                    if ($script:HoldNames -contains $nl) { $hasHold = $true }
                    if ([string]::IsNullOrEmpty($hasSensitive) -and (Test-SensitiveFile -NameLower $nl)) { $hasSensitive = $s.Name }
                    if (Test-DiagBypassFile -Name $s.Name -Size $len) { $hasDiag = $true }
                    if ((Test-LockLike -NameLower $nl) -and (($nowTicks - $tk) -lt $lockFreshTicks)) { $freshLock = $true }
                    if ($nl -eq 'setup.exe') { $setupExe = $true }
                }
            }
        } elseif (Test-DiagBypassFile -Name $name -Size $bytes) {
            $hasDiag = $true
        }
        $ageHours = 9999.0
        if ($newest -gt 0) { $ageHours = [math]::Round([math]::Max(0.0, ($nowTicks - $newest) / 36000000000.0), 2) }
        $cls = 'CANDIDATE'
        $inUseDetail = ''
        if ($hasDiag -or ($script:DiagBypassNames -contains $name.ToLowerInvariant())) { $cls = 'PROTECTED_DIAG_BYPASS' }
        elseif ($hasHold) { $cls = 'PROTECTED_HOLD' }
        elseif (-not [string]::IsNullOrEmpty($hasSensitive)) { $cls = 'PROTECTED_SENSITIVE' }
        elseif ($freshLock) { $cls = 'ACTIVE_LOCK' }
        elseif ($ageHours -lt $MinAgeH) { $cls = 'RECENT' }
        else {
            # v0.5 strict IN_USE_SKIPPED: any locked / denied / unenumerable entry skips here.
            $inUseDetail = Get-TempEntryInUseDetail -Path $e.FullName -IsDir $isDir
            if ($inUseDetail) { $cls = 'IN_USE_SKIPPED' }
        }
        $reasonVal = ''
        if ($cls -eq 'IN_USE_SKIPPED') { $reasonVal = 'PROTECTED_IN_USE' }
        $items.Add([pscustomobject]@{
            name = $name; path = $e.FullName; kind = $kind; bytes = [long]$bytes; files = [int]$files
            age_hours = [double]$ageHours; class = $cls; vs_installer_extract = [bool]($isDir -and $setupExe)
            root = $RootFull; in_use_detail = [string]$inUseDetail; reason = $reasonVal
        })
    }
    return ,$items
}

# --- v0.5 admin opt-in (-Elevate) and hard-whitelisted Temp roots ----------

function Get-IsElevated {
    # Test seam: WINSWEEP_SIMULATE_NONADMIN=1 makes CI exercise the non-admin guard.
    if ($env:WINSWEEP_SIMULATE_NONADMIN -eq '1') { return $false }
    try {
        $id = [System.Security.Principal.WindowsIdentity]::GetCurrent()
        $pr = [System.Security.Principal.WindowsPrincipal]::new($id)
        return $pr.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
    } catch { return $false }
}

function Get-SystemTempRootFull {
    $sys = $env:SystemRoot
    if ([string]::IsNullOrWhiteSpace($sys)) { $sys = 'C:\Windows' }
    try { return [System.IO.Path]::GetFullPath((Join-Path $sys 'Temp')).TrimEnd('\') }
    catch { return 'C:\Windows\Temp' }
}

function Test-IsSystemTempRoot {
    param([string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) { return $false }
    try {
        $p = [System.IO.Path]::GetFullPath($Path).TrimEnd('\')
        return $p.Equals((Get-SystemTempRootFull), [System.StringComparison]::OrdinalIgnoreCase)
    } catch { return $false }
}

function Test-HardSystemPath {
    param([string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) { return $false }
    $posix = '/' + $Path.Replace('\', '/').ToLowerInvariant().Trim('/') + '/'
    foreach ($seg in @('windows', 'program files', 'program files (x86)', 'programdata', '$recycle.bin', 'system volume information')) {
        if ($posix.IndexOf('/' + $seg + '/') -ge 0) { return $true }
    }
    return $false
}

function Resolve-TempCleanRoots {
    # Hard whitelist: the user temp root plus - exactly - the Windows Temp root
    # (only with -IncludeSystemTemp and Administrator). System32 and every other
    # Windows system path is refused outright, dry-run included.
    param([string]$PrimaryRoot, [bool]$IncludeSystemTemp, [bool]$IsAdmin, [bool]$IsDry)
    $targets = [System.Collections.Generic.List[string]]::new()
    $pFull = $PrimaryRoot
    try { $pFull = [System.IO.Path]::GetFullPath($PrimaryRoot).TrimEnd('\') } catch { }
    $targets.Add($pFull)
    if ($IncludeSystemTemp) {
        $sysFull = Get-SystemTempRootFull
        $dup = $false
        foreach ($t in $targets) { if ($t.Equals($sysFull, [System.StringComparison]::OrdinalIgnoreCase)) { $dup = $true } }
        if (-not $dup) { $targets.Add($sysFull) }
    }
    $roots = [System.Collections.Generic.List[string]]::new()
    $skipped = [System.Collections.Generic.List[string]]::new()
    foreach ($t in $targets) {
        if (Test-IsSystemTempRoot -Path $t) {
            if (-not $IncludeSystemTemp) { throw ('refusing protected Temp root (pass -IncludeSystemTemp for the Windows Temp root only): ' + $t) }
            if (-not $IsAdmin) { $skipped.Add($t); continue }
            $roots.Add($t); continue
        }
        $prot = Get-ProtectedReason -Path $t
        if ($null -ne $prot) {
            if (Test-HardSystemPath -Path $t) { throw ('refusing protected system path: ' + $t + ' (' + $prot + ')') }
            if (-not $IsDry) { throw ('refusing to clean a protected Temp root: ' + $t + ' (' + $prot + ')') }
        }
        $roots.Add($t)
    }
    return [pscustomobject]@{ roots = @($roots.ToArray()); skipped_requires_admin = @($skipped.ToArray()) }
}

function Format-TempRootsLabel {
    # Header label for TempClean/TempDryRun: "root <path>" for one root and
    # "roots <a>, <b>" when -IncludeSystemTemp adds the Windows Temp root.
    param([string[]]$Roots = @(), [string]$Primary = '')
    $list = [System.Collections.Generic.List[string]]::new()
    foreach ($r in @($Roots)) {
        if (-not [string]::IsNullOrWhiteSpace([string]$r)) { $list.Add([string]$r) }
    }
    if ($list.Count -gt 1) { return ('roots ' + ($list.ToArray() -join ', ')) }
    if ($list.Count -eq 1) { return ('root ' + [string]$list[0]) }
    return ('root ' + [string]$Primary)
}

function Get-TempSysTag {
    # Item suffix for entries that came from the Windows Temp root (-IncludeSystemTemp).
    param([string]$Root)
    if (Test-IsSystemTempRoot -Path $Root) { return ' · [SYS]' }
    return ''
}

function ConvertTo-ProcessArgument {
    # Quote one argument for a Windows command line (CommandLineToArgvW rules).
    param([AllowEmptyString()][string]$Value)
    if ($null -eq $Value -or $Value.Length -eq 0) { return '""' }
    if ($Value -notmatch '[\s"]') { return $Value }
    $escaped = [regex]::Replace($Value, '(\\*)"', '$1$1\"')
    $escaped = [regex]::Replace($escaped, '(\\+)$', '$1$1')
    return ('"' + $escaped + '"')
}

function Build-ElevateArgumentList {
    # Q179: pure helper for the -Elevate UAC relaunch. It takes the *script-level* bound
    # parameters explicitly: inside a function $PSBoundParameters is the function's own
    # (empty) binding, so the old loop dropped -Mode/-IncludeSystemTemp/-Apply and the
    # elevated child opened default -Mode Status.
    # Returns the powershell.exe argument tail (after the executable path). The child is
    # started with -Command "& '<script>' ..." so switch values such as
    # -ProtectSourcePdf:$false survive (powershell -File cannot parse -Switch:$false).
    # -Elevate is stripped so the elevated child never relaunches (no loop).
    param(
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][System.Collections.IDictionary]$BoundParameters,
        [Parameter(Mandatory = $true)][string]$ScriptPath,
        [switch]$KeepOpen
    )
    $keys = [System.Collections.Generic.List[string]]::new()
    foreach ($k in $BoundParameters.Keys) {
        $name = [string]$k
        if ($name -eq 'Elevate') { continue }
        if (-not $keys.Contains($name)) { $keys.Add($name) }
    }
    $ordered = [System.Collections.Generic.List[string]]::new()
    if ($keys.Contains('Mode')) { $ordered.Add('Mode') }
    foreach ($k in @($keys.ToArray() | Sort-Object)) {
        if ($k -ne 'Mode') { $ordered.Add([string]$k) }
    }
    $exprParts = [System.Collections.Generic.List[string]]::new()
    foreach ($key in $ordered) {
        $v = $BoundParameters[$key]
        if ($v -is [System.Management.Automation.SwitchParameter]) {
            if ($v.IsPresent) { $exprParts.Add('-' + $key) }
            else { $exprParts.Add('-' + $key + ':$false') }
            continue
        }
        if ($null -eq $v) { continue }
        if ($v -is [string]) {
            $sv = [string]$v
            $exprParts.Add('-' + $key)
            if ($sv.Length -eq 0) { $exprParts.Add("''") } else { $exprParts.Add((ConvertTo-PsLiteral -Value $sv)) }
            continue
        }
        if ($v -is [System.Collections.IEnumerable]) {
            $vals = [System.Collections.Generic.List[string]]::new()
            foreach ($x in $v) {
                $sx = [string]$x
                if ($sx.Length -eq 0) { $vals.Add("''") } else { $vals.Add((ConvertTo-PsLiteral -Value $sx)) }
            }
            if ($vals.Count -eq 0) { continue }
            $exprParts.Add('-' + $key); $exprParts.Add(($vals.ToArray() -join ','))
            continue
        }
        $text = [System.Convert]::ToString($v, [System.Globalization.CultureInfo]::InvariantCulture)
        if ([string]::IsNullOrWhiteSpace($text)) { continue }
        $exprParts.Add('-' + $key); $exprParts.Add($text)
    }
    $expr = '& ' + (ConvertTo-PsLiteral -Value $ScriptPath)
    foreach ($p in $exprParts.ToArray()) { $expr += (' ' + $p) }
    $hostArgs = '-NoProfile -ExecutionPolicy Bypass'
    if ($KeepOpen) { $hostArgs += ' -NoExit' }
    return ($hostArgs + ' -Command ' + (ConvertTo-ProcessArgument -Value $expr))
}

function Resolve-ElevateWorkingDirectory {
    # Start-Process -Verb RunAs (ShellExecute) otherwise starts the elevated child in
    # C:\Windows\System32, where relative paths in the original arguments would resolve
    # wrongly. Keep the caller's current directory; fall back to the script folder when
    # the current location is missing or a network drive the elevated token cannot see.
    param([Parameter(Mandatory = $true)][string]$ScriptPath)
    $fallback = ''
    try { $fallback = Split-Path -Parent $ScriptPath } catch { $fallback = '' }
    $cwd = ''
    try {
        $loc = Get-Location
        if ($null -ne $loc -and $loc.Provider.Name -eq 'FileSystem') { $cwd = [string]$loc.ProviderPath }
    } catch { $cwd = '' }
    if ([string]::IsNullOrWhiteSpace($cwd)) { return $fallback }
    try {
        if (-not [System.IO.Directory]::Exists($cwd)) { return $fallback }
        $root = [System.IO.Path]::GetPathRoot($cwd)
        if ([string]::IsNullOrWhiteSpace($root) -or $root.StartsWith('\\')) { return $fallback }
        $di = [System.IO.DriveInfo]::new($root)
        if ($di.DriveType -eq [System.IO.DriveType]::Network) { return $fallback }
    } catch { return $fallback }
    return $cwd
}

function Start-ElevatedSelf {
    # Opt-in UAC relaunch (-Elevate only). -Elevate is stripped so the elevated
    # child never loops; -NoExit keeps an interactive window open to read results.
    # Q179: the *script-level* bound-parameter snapshot is passed explicitly.
    $exe = Join-Path $PSHOME 'powershell.exe'
    if ($PSVersionTable.PSEdition -eq 'Core') { $exe = Join-Path $PSHOME 'pwsh.exe' }
    if (-not (Test-Path -LiteralPath $exe)) { $exe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe' }
    $keepOpen = (-not $Quiet.IsPresent) -and (-not $Json.IsPresent)
    $argStr = Build-ElevateArgumentList -BoundParameters $script:ScriptBoundParameters -ScriptPath $PSCommandPath -KeepOpen:$keepOpen
    $workDir = Resolve-ElevateWorkingDirectory -ScriptPath $PSCommandPath
    if ($env:WINSWEEP_ELEVATE_DRY -eq '1') {
        # CI test seam (same style as WINSWEEP_SIMULATE_NONADMIN): build and print the
        # relaunch arguments without showing a UAC prompt or starting a process.
        Write-Output 'ELEVATION_DRY_RUN: no UAC relaunch (WINSWEEP_ELEVATE_DRY=1).'
        Write-Output ('  Audit log: ' + $AuditDir)
        Write-Output ('  workdir: ' + $workDir)
        Write-Output ('  args: ' + $argStr)
        return
    }
    try {
        $sp = @{ FilePath = $exe; Verb = 'RunAs'; ArgumentList = $argStr }
        if (-not [string]::IsNullOrWhiteSpace($workDir)) { $sp['WorkingDirectory'] = $workDir }
        Start-Process @sp | Out-Null
    } catch {
        Write-Output ('ELEVATION_FAILED: ' + $_.Exception.Message)
        exit 1
    }
    Write-Output 'ELEVATION_LAUNCHED: Administrator window requested (opt-in UAC). Accept the UAC prompt to continue.'
    Write-Output ('  Audit log: ' + $AuditDir)
    Write-Output ('  args: ' + $argStr)
}

function Invoke-TempDryRun {
    $isAdmin = Get-IsElevated
    $root = $TempRoot
    if ([string]::IsNullOrWhiteSpace($root)) { $root = $env:TEMP }
    $rootFull = $root
    try { $rootFull = [System.IO.Path]::GetFullPath($root).TrimEnd('\') } catch { }
    $rootPlan = Resolve-TempCleanRoots -PrimaryRoot $root -IncludeSystemTemp ([bool]$IncludeSystemTemp) -IsAdmin $isAdmin -IsDry $true
    $nowUtc = (Get-Date).ToUniversalTime()
    $allItems = [System.Collections.Generic.List[object]]::new()
    foreach ($rf in @($rootPlan.roots)) {
        $part = Get-TempRootItems -RootFull $rf -MinAgeH ([double]$MinTempAgeHours) -LockFreshM 60.0
        foreach ($it in $part) { $allItems.Add($it) }
    }
    $items = $allItems.ToArray()
    $candidates = @($items | Where-Object { $_.class -eq 'CANDIDATE' } | Sort-Object @{ Expression = { $_.bytes }; Descending = $true }, @{ Expression = { $_.name }; Ascending = $true })
    $others = @($items | Where-Object { $_.class -ne 'CANDIDATE' } | Sort-Object @{ Expression = { $_.bytes }; Descending = $true }, @{ Expression = { $_.name }; Ascending = $true })
    $ordered = [System.Collections.Generic.List[object]]::new()
    foreach ($c in $candidates) { $ordered.Add($c) }
    foreach ($o in $others) { $ordered.Add($o) }
    $candBytes = [long]0
    foreach ($c in $candidates) { $candBytes += [long]$c.bytes }
    $protCount = 0
    $inUseCount = 0
    foreach ($o in $others) {
        if (([string]$o.class).StartsWith('PROTECTED') -or ([string]$o.class) -eq 'IN_USE_SKIPPED') { $protCount++ }
        if ([string]$o.class -eq 'IN_USE_SKIPPED') { $inUseCount++ }
    }
    $result = [pscustomobject]@{
        temp_root = $rootFull
        roots = @($rootPlan.roots)
        include_system_temp = [bool]$IncludeSystemTemp
        elevated = [bool]$isAdmin
        skipped_requires_admin = @($rootPlan.skipped_requires_admin)
        min_age_hours = [double]$MinTempAgeHours
        scanned_at = $nowUtc.ToString('yyyy-MM-ddTHH:mm:ssZ')
        items = $ordered.ToArray()
        candidate_count = $candidates.Count
        candidate_bytes = $candBytes
        protected_count = $protCount
        in_use_count = $inUseCount
        read_only = $true
        note = 'DRY-RUN only - TempDryRun never deletes or moves anything.'
    }
    if ($Json) { Write-Output ($result | ConvertTo-Json -Depth 6); return }
    $lines = [System.Collections.Generic.List[string]]::new()
    $rootsLabel = Format-TempRootsLabel -Roots @($result.roots) -Primary $rootFull
    $lines.Add(('=== win-sweep TempDryRun === {0} · entries {1} · candidates {2} ({3}) · protected {4} · in-use {5}' -f $rootsLabel, $ordered.Count, $candidates.Count, (Format-ByteSize $candBytes), $protCount, $inUseCount))
    $lines.Add('DRY-RUN - nothing will be deleted. Classify only; delete manually after review.')
    if (-not $isAdmin) { $lines.Add('note: not running as Administrator - the Windows Temp root needs -Elevate (opt-in UAC) or an Administrator PowerShell.') }
    foreach ($sk in @($result.skipped_requires_admin)) {
        $lines.Add(('  [SKIPPED_REQUIRES_ADMIN] {0} · ADMIN_REQUIRED: rerun with -Elevate (opt-in UAC) or from an Administrator PowerShell' -f [string]$sk))
    }
    foreach ($it in $ordered) {
        $extra = ''
        if ($it.vs_installer_extract) { $extra = ' (VS installer extraction folder)' }
        if ([string]$it.class -eq 'IN_USE_SKIPPED' -and [string]$it.in_use_detail) { $extra += (' · PROTECTED_IN_USE: ' + [string]$it.in_use_detail) }
        $sysTag = Get-TempSysTag -Root ([string]$it.root)
        $lines.Add(('  [{0,-22}] {1} · {2} · age {3:0.0}h · files {4}{5}{6}' -f $it.class, $it.name, (Format-ByteSize ([long]$it.bytes)), [double]$it.age_hours, [int]$it.files, $extra, $sysTag))
    }
    if ($ordered.Count -eq 0) { $lines.Add('  (temp root is empty or missing)') }
    Write-Output ($lines -join "`n")
}

# --- v0.4 TempClean (dry-run default; -Apply recycles safe candidates) ------

function Get-TempCleanTarget {
    param([string]$Name, [bool]$IsDir, [bool]$VsInstallerExtract)
    $nl = $Name.ToLowerInvariant()
    if ($VsInstallerExtract -or ($IsDir -and $nl -eq 'vs')) { return 'VS_INSTALLER' }
    if ($nl.StartsWith('pytest-of-')) { return 'PYTEST_OF' }
    if ($nl.StartsWith('vscode-stable-user-')) { return 'VSCODE_STABLE_USER' }
    if ($nl.StartsWith('pip-') -or $nl.StartsWith('npm-')) { return 'PIP_NPM' }
    if ((-not $IsDir) -and ($nl.EndsWith('.tmp') -or $nl.EndsWith('.node'))) { return 'TMP_NODE' }
    return 'OTHER'
}

function Get-TempExtraProtection {
    param([string]$Name)
    if ($Name -match '(?i)(claude|pickle)') { return 'PROTECTED_AGENT' }
    if ($Name -match '(?i)(^ssh-|^ssh$|ssh-agent)') { return 'PROTECTED_SSH' }
    if ($Name -match '(?i)(\.sock$|^sock|socket)') { return 'PROTECTED_SOCKET' }
    if ($Name -match '(?i)(^|[-_.])(auth|authn|token|credential|credentials|secret|passwd|password|session)([-_.0-9]|$)') { return 'PROTECTED_AUTH' }
    return ''
}

function Test-TempPathWithin {
    param([string]$Path, [string]$Root)
    if ([string]::IsNullOrWhiteSpace($Path) -or [string]::IsNullOrWhiteSpace($Root)) { return $false }
    try {
        $p = [System.IO.Path]::GetFullPath($Path).TrimEnd('\')
        $r = [System.IO.Path]::GetFullPath($Root).TrimEnd('\')
    } catch { return $false }
    if ($p.Equals($r, [System.StringComparison]::OrdinalIgnoreCase)) { return $false }
    return $p.StartsWith(($r + '\'), [System.StringComparison]::OrdinalIgnoreCase)
}

function Invoke-TempClean {
    # WH11: one locked file must never abort the sweep - keep ErrorActionPreference Continue
    # in this function, catch per item, and check $LASTEXITCODE for native calls.
    $ErrorActionPreference = 'Continue'
    $root = $TempRoot
    if ([string]::IsNullOrWhiteSpace($root)) { $root = $env:TEMP }
    $rootFull = $root
    try { $rootFull = [System.IO.Path]::GetFullPath($root).TrimEnd('\') } catch { }
    $requestedAge = [double]$MinTempAgeHours
    $minAgeH = $requestedAge
    $clamped = $false
    if ($minAgeH -lt 1.0) { $minAgeH = 1.0; $clamped = $true }
    $permanentEff = $false
    if ($Permanent) {
        if (-not ($Apply -and $Force)) { throw 'Permanent delete requires both -Apply and -Force. The default is a Recycle Bin move.' }
        if (-not $WhatIfPreference) {
            $answer = Read-Host 'Type DELETE to confirm permanent TempClean deletion'
            if ($answer -cne 'DELETE') { throw 'Permanent delete cancelled.' }
        }
        $permanentEff = $true
    }
    $isDry = $true
    if ($Apply -and (-not $WhatIfPreference)) { $isDry = $false }
    $isAdmin = Get-IsElevated
    $rootPlan = Resolve-TempCleanRoots -PrimaryRoot $root -IncludeSystemTemp ([bool]$IncludeSystemTemp) -IsAdmin $isAdmin -IsDry $isDry
    $nowUtc = [DateTime]::UtcNow
    $cmdLines = $null
    $items = [System.Collections.Generic.List[object]]::new()
    foreach ($rf in @($rootPlan.roots)) {
        $part = Get-TempRootItems -RootFull $rf -MinAgeH $minAgeH -LockFreshM 60.0
        if ($part.Count -gt 0 -and $null -eq $cmdLines) { $cmdLines = Get-ActiveProcessCommandLines }
        foreach ($it in $part) {
            $targetVal = Get-TempCleanTarget -Name ([string]$it.name) -IsDir ([string]$it.kind -eq 'dir') -VsInstallerExtract ([bool]$it.vs_installer_extract)
            $it | Add-Member -NotePropertyName target -NotePropertyValue $targetVal -Force
            $it | Add-Member -NotePropertyName status -NotePropertyValue 'planned' -Force
            if ($it.class -eq 'CANDIDATE') {
                $prot = Get-TempExtraProtection -Name ([string]$it.name)
                if ($prot) { $it.class = $prot }
                elseif (Test-PathInUse -Path ([string]$it.path) -CommandLines $cmdLines) { $it.class = 'ACTIVE_PROCESS' }
            }
            $items.Add($it)
        }
    }
    $prio = @{ 'VS_INSTALLER' = 0; 'PYTEST_OF' = 1; 'VSCODE_STABLE_USER' = 2; 'PIP_NPM' = 3; 'TMP_NODE' = 4; 'OTHER' = 5 }
    $candList = [System.Collections.Generic.List[object]]::new()
    $otherList = [System.Collections.Generic.List[object]]::new()
    foreach ($it in $items) {
        if ($it.class -eq 'CANDIDATE') { $candList.Add($it) } else { $otherList.Add($it) }
    }
    $candArr = @($candList.ToArray() | Sort-Object @{ Expression = { $prio[[string]$_.target] }; Ascending = $true }, @{ Expression = { [long]$_.bytes }; Descending = $true }, @{ Expression = { [string]$_.name }; Ascending = $true })
    $otherArr = @($otherList.ToArray() | Sort-Object @{ Expression = { [long]$_.bytes }; Descending = $true }, @{ Expression = { [string]$_.name }; Ascending = $true })
    $targetRows = [System.Collections.Generic.List[object]]::new()
    foreach ($tn in @('VS_INSTALLER', 'PYTEST_OF', 'VSCODE_STABLE_USER', 'PIP_NPM', 'TMP_NODE', 'OTHER')) {
        $cnt = 0
        $b = [long]0
        foreach ($c in $candArr) { if ([string]$c.target -eq $tn) { $cnt++; $b += [long]$c.bytes } }
        if ($cnt -gt 0) { $targetRows.Add([pscustomobject]@{ target = $tn; count = $cnt; bytes = $b }) }
    }
    $candBytes = [long]0
    foreach ($c in $candArr) { $candBytes += [long]$c.bytes }
    $protCount = 0
    $activeCount = 0
    $inUseCount = 0
    foreach ($o in $otherArr) {
        if (([string]$o.class).StartsWith('PROTECTED') -or ([string]$o.class) -eq 'IN_USE_SKIPPED') { $protCount++ }
        if ([string]$o.class -eq 'ACTIVE_PROCESS') { $activeCount++ }
        if ([string]$o.class -eq 'IN_USE_SKIPPED') { $inUseCount++ }
    }
    $noteTxt = 'DRY-RUN - nothing was moved. Pass -Apply to recycle safe candidates (Recycle Bin default).'
    $result = [pscustomobject]@{
        mode = 'TempClean'; temp_root = $rootFull; roots = @($rootPlan.roots)
        include_system_temp = [bool]$IncludeSystemTemp; elevated = [bool]$isAdmin
        skipped_requires_admin = @($rootPlan.skipped_requires_admin)
        min_age_hours = [double]$minAgeH
        min_age_requested = [double]$requestedAge; min_age_clamped = [bool]$clamped
        scanned_at = $nowUtc.ToString('yyyy-MM-ddTHH:mm:ssZ')
        dry_run = [bool]$isDry; applied = $false; permanent = [bool]$permanentEff
        items = @($candArr + $otherArr); candidates = $candArr; targets = $targetRows.ToArray()
        candidate_count = $candArr.Count; candidate_bytes = $candBytes; protected_count = $protCount
        active_count = $activeCount; in_use_count = $inUseCount
        deleted_count = 0; deleted_bytes = [long]0; locked_count = 0; failed_count = 0
        errors = @(); note = $noteTxt
    }
    if (-not $isDry) {
        $errs = [System.Collections.Generic.List[string]]::new()
        foreach ($c in $candArr) {
            $cpath = [string]$c.path
            if (-not (Test-TempPathWithin -Path $cpath -Root ([string]$c.root))) {
                $c.status = 'refused'
                $errs.Add('REFUSED: ' + $cpath)
                Write-AuditEntry -Action 'tempclean' -Path $cpath -Category ([string]$c.target) -Bytes ([long]$c.bytes) -Status 'refused' -Reason 'OUTSIDE_TEMP_ROOT'
                continue
            }
            if (-not (Test-Path -LiteralPath $cpath)) { $c.status = 'missing'; continue }
            # v0.5: re-probe right before the move - anything that became busy is skipped.
            $reprobe = Get-TempEntryInUseDetail -Path $cpath -IsDir ([string]$c.kind -eq 'dir')
            if ($reprobe) {
                $c.status = 'in_use_skipped'
                $c | Add-Member -NotePropertyName reason -NotePropertyValue 'PROTECTED_IN_USE' -Force
                $c | Add-Member -NotePropertyName in_use_detail -NotePropertyValue $reprobe -Force
                $result.in_use_count = [int]$result.in_use_count + 1
                Write-AuditEntry -Action 'tempclean' -Path $cpath -Category ([string]$c.target) -Bytes ([long]$c.bytes) -Status 'in_use_skipped' -Reason ('PROTECTED_IN_USE: ' + $reprobe)
                continue
            }
            try {
                if ($permanentEff) {
                    Remove-Item -LiteralPath $cpath -Recurse -Force -ErrorAction Stop
                    $c.status = 'deleted_permanent'
                } else {
                    [void](Send-ToRecycleBin -Path $cpath)
                    $c.status = 'recycled'
                }
                $result.deleted_count = [int]$result.deleted_count + 1
                $result.deleted_bytes = [long]$result.deleted_bytes + [long]$c.bytes
                Write-AuditEntry -Action 'tempclean' -Path $cpath -Category ([string]$c.target) -Bytes ([long]$c.bytes) -Status ([string]$c.status) -Reason 'TEMP_CLEAN'
            } catch {
                $msg = $_.Exception.Message
                $statusVal = 'failed'
                if ($msg -match '(?i)(being used|in use|locked|denied|사용 중|액세스)') { $statusVal = 'locked' }
                $c.status = $statusVal
                $c | Add-Member -NotePropertyName reason -NotePropertyValue $msg -Force
                if ($statusVal -eq 'locked') { $result.locked_count = [int]$result.locked_count + 1 } else { $result.failed_count = [int]$result.failed_count + 1 }
                $errs.Add($cpath + ': ' + $msg)
                Write-AuditEntry -Action 'tempclean' -Path $cpath -Category ([string]$c.target) -Bytes ([long]$c.bytes) -Status $statusVal -Reason $msg
            }
        }
        $result.applied = $true
        $result.dry_run = $false
        if ($permanentEff) { $result.note = 'APPLIED - permanent delete of safe candidates.' }
        else { $result.note = 'APPLIED - recycled safe candidates.' }
        $result.errors = $errs.ToArray()
    } else {
        foreach ($c in $candArr) {
            Write-AuditEntry -Action 'tempclean' -Path ([string]$c.path) -Category ([string]$c.target) -Bytes ([long]$c.bytes) -Status 'planned' -Reason 'DRY_RUN'
        }
    }
    if ($Json) { Write-Output ($result | ConvertTo-Json -Depth 8); return }
    $label = 'DRY-RUN'
    if (-not $isDry) { $label = 'APPLY' }
    $lines = [System.Collections.Generic.List[string]]::new()
    $rootsLabel = Format-TempRootsLabel -Roots @($result.roots) -Primary $rootFull
    $lines.Add(('=== win-sweep TempClean ({0}) === {1} · min age {2:0.##}h · entries {3} · candidates {4} ({5}) · protected {6} · in-use {7}' -f $label, $rootsLabel, [double]$result.min_age_hours, @($result.items).Count, $result.candidate_count, (Format-ByteSize ([long]$result.candidate_bytes)), $result.protected_count, [int]$result.in_use_count))
    if ($clamped) { $lines.Add(('note: -TempMinAgeHours clamped to {0:0.##}h (requested {1:0.##}h; floor 1h).' -f [double]$minAgeH, [double]$requestedAge)) }
    if ($isDry) { $lines.Add('DRY-RUN - nothing was moved. Pass -Apply to recycle safe candidates (Recycle Bin default).') }
    if (-not $isAdmin) { $lines.Add('note: not running as Administrator - the Windows Temp root needs -Elevate (opt-in UAC) or an Administrator PowerShell.') }
    foreach ($sk in @($result.skipped_requires_admin)) {
        $lines.Add(('  [SKIPPED_REQUIRES_ADMIN] {0} · ADMIN_REQUIRED: rerun with -Elevate (opt-in UAC) or from an Administrator PowerShell' -f [string]$sk))
    }
    foreach ($it in @($result.items)) {
        $extra = ''
        if ($it.vs_installer_extract) { $extra = ' (VS installer extraction folder)' }
        if ([string]$it.class -eq 'IN_USE_SKIPPED' -and [string]$it.in_use_detail) { $extra += (' · PROTECTED_IN_USE: ' + [string]$it.in_use_detail) }
        $sysTag = Get-TempSysTag -Root ([string]$it.root)
        $lines.Add(('  [{0,-22}] {1} · {2} · age {3:0.0}h · files {4} · target {5}{6}{7}' -f [string]$it.class, [string]$it.name, (Format-ByteSize ([long]$it.bytes)), [double]$it.age_hours, [int]$it.files, [string]$it.target, $extra, $sysTag))
    }
    if (@($result.items).Count -eq 0) { $lines.Add('  (temp root is empty or missing)') }
    if (-not $isDry) {
        $lines.Add(('APPLIED - recycled {0} · {1} · locked {2} · failed {3}' -f [int]$result.deleted_count, (Format-ByteSize ([long]$result.deleted_bytes)), [int]$result.locked_count, [int]$result.failed_count))
    }
    foreach ($e in @($result.errors)) { $lines.Add('  ! ' + [string]$e) }
    $lines.Add('Audit log: ' + $AuditDir)
    Write-Output ($lines -join "`n")
}

# --- v0.5 WorkSweep (agent/project work folders: packages, render cache, test .exe) ---
#     outputs/ and .git-repo source are NEVER touched; IN_USE_SKIPPED default ON.

$script:WorkRenderExts = @('.png', '.jpg', '.jpeg', '.webp', '.bmp', '.gif', '.tif', '.tiff', '.pdf', '.svg')
$script:WorkOutputSegments = @('outputs', 'output')
$script:WorkWalkPrune = @('outputs', 'output', '.git', 'node_modules', '.venv', 'venv', 'target', '__pycache__')
# Work-tree data folders (real assets: work\acquire, work\examples, work\movies) - skipped by the work-tree file walk only,
# so the root walk still descends into a folder with these names to find its work\ folder.
$script:WorkDataDirs = @('acquire', 'examples', 'movies')
$script:WorkDateDirPattern = '^\d{4}-\d{2}-\d{2}$'
$script:WorkSourcePattern = '(?i)(^|[-_. ])(source|original|input|raw|orig)([-_. ]|$)'
$script:WorkHardSystemSegments = @('windows', 'program files', 'program files (x86)', 'programdata', '$recycle.bin', 'system volume information')
# v0.6 VenvAudit + cloud-synced folder warnings (same rules as cleaner_core.py)
$script:VenvKeyPackages = @('chess', 'pytest', 'numpy', 'pandas', 'scipy', 'torch', 'pymupdf', 'fitz', 'PIL', 'requests')
$script:VenvPackageAliases = @{
    'chess' = 'chess'; 'python_chess' = 'chess'; 'python-chess' = 'chess'
    'pytest' = 'pytest'; '_pytest' = 'pytest'
    'numpy' = 'numpy'; 'pandas' = 'pandas'; 'scipy' = 'scipy'; 'torch' = 'torch'
    'pymupdf' = 'pymupdf'; 'fitz' = 'fitz'; 'pil' = 'PIL'; 'pillow' = 'PIL'; 'requests' = 'requests'
}
$script:SyncFolderMarkers = @('documents', '문서', 'onedrive', 'dropbox', 'google drive', '내 드라이브', 'my drive', 'icloud drive')
$script:SyncRiskDirs = @{ '.git' = 'GIT_DIR'; 'target' = 'RUST_TARGET'; 'node_modules' = 'NODE_MODULES'; '.venv' = 'VENV'; 'venv' = 'VENV' }
$script:SyncRiskAdvice = @{
    'GIT_DIR' = 'git history inside a cloud-synced folder - keep the repo on a non-synced path (e.g. C:\Dev)'
    'RUST_TARGET' = 'Rust build cache inside a cloud-synced folder - move the project out (e.g. C:\Dev), then delete it by hand'
    'NODE_MODULES' = 'node dependency tree inside a cloud-synced folder - move the project out (e.g. C:\Dev)'
    'VENV' = 'Python virtualenv inside a cloud-synced folder - reuse one shared venv outside the synced folder'
}
$script:SyncWarnSeverityBytes = 104857600
$script:SyncWarnLimit = 25
# v0.7 WorkSweep: orphan *.tmp candidates + report-only stale locks and .git lock diagnostics
$script:WorkOrphanTmpExt = '.tmp'
$script:GitLockAdvice = 'git -c gc.auto=0 pull'
$script:GitDiagLimit = 25

function Get-WorkPathSegmentsLower {
    param([string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) { return @() }
    return @($Path.Replace('\', '/').ToLowerInvariant().Split('/') | Where-Object { $_ -ne '' })
}

function Test-WorkPathHasOutputs {
    param([string]$Path)
    foreach ($seg in (Get-WorkPathSegmentsLower -Path $Path)) {
        if ($script:WorkOutputSegments -contains $seg) { return $true }
    }
    return $false
}

function Test-WorkSourceName {
    param([string]$Name)
    $stem = [System.IO.Path]::GetFileNameWithoutExtension([string]$Name)
    return ($stem -match $script:WorkSourcePattern)
}

function Test-WorkGitAncestor {
    # True when StartDir or any parent up to Root holds a .git entry (source tree protected).
    param([string]$StartDir, [string]$Root)
    $cur = $StartDir
    try { $cur = [System.IO.Path]::GetFullPath($StartDir).TrimEnd('\') } catch { return $true }
    $stop = $Root
    try { $stop = [System.IO.Path]::GetFullPath($Root).TrimEnd('\') } catch { return $true }
    while ($true) {
        if (Test-Path -LiteralPath (Join-Path $cur '.git')) { return $true }
        if ($cur.Equals($stop, [System.StringComparison]::OrdinalIgnoreCase)) { return $false }
        $parent = [System.IO.Path]::GetDirectoryName($cur)
        if ([string]::IsNullOrEmpty($parent) -or $parent -eq $cur) { return $false }
        $cur = $parent
    }
}

function Measure-WorkDir {
    param([string]$Path)
    $total = [long]0
    $files = 0
    $newest = 0L
    $hasHold = $false
    $err = ''
    try { $newest = [System.IO.DirectoryInfo]::new($Path).LastWriteTimeUtc.Ticks } catch { }
    $stack = [System.Collections.Generic.Stack[string]]::new()
    $stack.Push($Path)
    while ($stack.Count -gt 0) {
        $cur = $stack.Pop()
        $subs = @()
        try { $subs = @([System.IO.DirectoryInfo]::new($cur).GetFileSystemInfos()) }
        catch { $err = 'ENUMERATION_FAILED: ' + $cur; break }
        foreach ($s in $subs) {
            if (Test-IsReparse -Entry $s) { continue }
            if ($s -is [System.IO.DirectoryInfo]) { $stack.Push($s.FullName); continue }
            $len = [long]0
            $tk = [long]0
            try { $len = [long]$s.Length; $tk = $s.LastWriteTimeUtc.Ticks } catch { $err = 'ENUMERATION_FAILED: ' + $s.FullName; break }
            $total += $len
            $files++
            if ($tk -gt $newest) { $newest = $tk }
            if ($script:HoldNames -contains $s.Name.ToLowerInvariant()) { $hasHold = $true }
        }
        if ($err) { break }
    }
    return [pscustomobject]@{ bytes = [long]$total; files = [int]$files; newest_ticks = [long]$newest; has_hold = [bool]$hasHold; error = [string]$err }
}

function Get-WorkFileCount {
    # Count files under a folder; any unreadable folder counts as non-empty.
    param([string]$Path)
    $count = 0
    $stack = [System.Collections.Generic.Stack[string]]::new()
    $stack.Push($Path)
    while ($stack.Count -gt 0) {
        $cur = $stack.Pop()
        $subs = @()
        try { $subs = @([System.IO.DirectoryInfo]::new($cur).GetFileSystemInfos()) }
        catch { return 1 }
        foreach ($e in $subs) {
            if (Test-IsReparse -Entry $e) { continue }
            if ($e -is [System.IO.DirectoryInfo]) { $stack.Push($e.FullName); continue }
            $count++
        }
    }
    return $count
}

# --- v0.6 VenvAudit helpers (READ-ONLY: pyvenv.cfg version, key packages by site-packages name) ---

function Get-VenvKeyPackages {
    param([string]$SitePackages)
    $found = @{}
    if ([string]::IsNullOrWhiteSpace($SitePackages)) { return @() }
    $entries = @()
    try { $entries = @([System.IO.Directory]::GetFileSystemEntries($SitePackages)) } catch { return @() }
    foreach ($p in $entries) {
        $nl = [System.IO.Path]::GetFileName([string]$p).ToLowerInvariant()
        if ($nl.EndsWith('.dist-info') -or $nl.EndsWith('.egg-info')) {
            $dot = $nl.LastIndexOf('.')
            if ($dot -gt 0) { $nl = $nl.Substring(0, $dot) }
            $dash = $nl.IndexOf('-')
            if ($dash -gt 0) { $nl = $nl.Substring(0, $dash) }
        }
        if ($script:VenvPackageAliases.ContainsKey($nl)) { $found[[string]$script:VenvPackageAliases[$nl]] = $true }
    }
    $out = [System.Collections.Generic.List[string]]::new()
    foreach ($k in $script:VenvKeyPackages) { if ($found.ContainsKey([string]$k)) { $out.Add([string]$k) } }
    return $out.ToArray()
}

function Get-VenvPythonVersion {
    param([string]$VenvDir)
    $cfg = Join-Path $VenvDir 'pyvenv.cfg'
    if (-not (Test-Path -LiteralPath $cfg -PathType Leaf)) { return 'unknown' }
    $ver = ''
    $info = ''
    foreach ($line in @(Get-Content -LiteralPath $cfg -ErrorAction SilentlyContinue)) {
        $text = [string]$line
        $ix = $text.IndexOf('=')
        if ($ix -lt 1) { continue }
        $k = $text.Substring(0, $ix).Trim().ToLowerInvariant()
        $v = $text.Substring($ix + 1).Trim()
        if (($k -eq 'version') -and [string]::IsNullOrEmpty($ver)) { $ver = $v }
        elseif (($k -eq 'version_info') -and [string]::IsNullOrEmpty($info)) {
            $parts = @($v -split '\.')
            if ($parts.Count -ge 3) { $info = ($parts[0..2] -join '.') } else { $info = $v }
        }
    }
    if (-not [string]::IsNullOrEmpty($ver)) { return $ver }
    if (-not [string]::IsNullOrEmpty($info)) { return $info }
    return 'unknown'
}

# --- v0.6 cloud-synced folder warnings (WorkSweep / Status; READ-ONLY, never a candidate) ---

function Find-WorkSyncRoot {
    # Returns @{ root; marker } when Path sits inside a cloud-synced folder (Documents, OneDrive,
    # Dropbox, Google Drive, iCloud Drive), else $null. Path string only - nothing is read or written.
    param([string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) { return $null }
    $norm = ([string]$Path).Replace('\', '/')
    $parts = @($norm.Split('/') | Where-Object { $_ -ne '' })
    for ($i = 0; $i -lt $parts.Count; $i++) {
        $seg = [string]$parts[$i]
        $low = $seg.ToLowerInvariant()
        foreach ($m in $script:SyncFolderMarkers) {
            if ($low.Contains([string]$m)) {
                $lead = ''
                if ($norm.StartsWith('/')) { $lead = '/' }
                $root = $lead + (($parts[0..$i]) -join '/')
                return [pscustomobject]@{ root = $root; marker = $seg }
            }
        }
    }
    return $null
}

function Get-WorkSyncWarnings {
    # READ-ONLY: walks a cloud-synced folder for .git / target / node_modules / .venv and measures
    # them. These are REPORT-ONLY warnings - never WorkSweep candidates, never deleted.
    param([string]$SyncRoot, [string]$Marker)
    $out = [System.Collections.Generic.List[object]]::new()
    if ([string]::IsNullOrWhiteSpace($SyncRoot)) { return $out.ToArray() }
    if (-not (Test-Path -LiteralPath $SyncRoot -PathType Container)) { return $out.ToArray() }
    $stack = [System.Collections.Generic.Stack[string]]::new()
    $stack.Push($SyncRoot)
    while ($stack.Count -gt 0) {
        $cur = $stack.Pop()
        $entries = @()
        try { $entries = @([System.IO.DirectoryInfo]::new($cur).GetFileSystemInfos()) } catch { continue }
        foreach ($e in $entries) {
            if (Test-IsReparse -Entry $e) { continue }
            if (-not ($e -is [System.IO.DirectoryInfo])) { continue }
            $nl = $e.Name.ToLowerInvariant()
            if ($script:SkipDirNames -contains $nl) { continue }
            if ($script:SyncRiskDirs.ContainsKey($nl)) {
                $kind = [string]$script:SyncRiskDirs[$nl]
                $m = Measure-WorkDir -Path $e.FullName
                $b = [long]$m.bytes
                $sev = 'INFO'
                if ($b -ge [long]$script:SyncWarnSeverityBytes) { $sev = 'WARN' }
                $rel = $e.FullName
                if ($e.FullName.Length -gt $SyncRoot.Length) { $rel = $e.FullName.Substring($SyncRoot.Length).TrimStart([char[]]@('\', '/')) }
                $out.Add([pscustomobject]@{
                    kind = $kind; path = $e.FullName; rel = $rel; bytes = $b; files = [int]$m.files
                    severity = $sev; sync_root = $SyncRoot; marker = $Marker; action = 'report_only'
                    delete_candidate = $false; advice = [string]$script:SyncRiskAdvice[$kind]
                })
                continue
            }
            $stack.Push($e.FullName)
        }
    }
    $sorted = @($out.ToArray() | Sort-Object @{ Expression = { [long]$_.bytes }; Descending = $true }, @{ Expression = { [string]$_.path }; Ascending = $true })
    if ($sorted.Count -gt $script:SyncWarnLimit) { $sorted = @($sorted[0..($script:SyncWarnLimit - 1)]) }
    return $sorted
}

function Get-LockFilePid {
    # PID recorded in a lock file (content {"pid": N} / pid=N / bare N, or name.N.lock); 0 when none.
    param([string]$Path)
    $text = ''
    try {
        $fs = [System.IO.File]::Open($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
        try {
            $buf = New-Object byte[] 512
            $n = $fs.Read($buf, 0, 512)
            if ($n -gt 0) { $text = [System.Text.Encoding]::UTF8.GetString($buf, 0, $n).Trim() }
        } finally { $fs.Dispose() }
    } catch { $text = '' }
    if (-not [string]::IsNullOrEmpty($text)) {
        $m = [regex]::Match($text, '(?i)"?pid"?\s*[:=]\s*(\d+)')
        if ($m.Success) { $parsed = 0; if ([int]::TryParse($m.Groups[1].Value, [ref]$parsed)) { return $parsed } }
        if ($text -match '^\d{1,10}$') { $parsed2 = 0; if ([int]::TryParse($text, [ref]$parsed2)) { return $parsed2 } }
    }
    $m2 = [regex]::Match([System.IO.Path]::GetFileName($Path), '\.(\d{1,7})\.(?:lock|lck|pid)$', [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
    if ($m2.Success) { $parsed3 = 0; if ([int]::TryParse($m2.Groups[1].Value, [ref]$parsed3)) { return $parsed3 } }
    return 0
}

function Get-StaleLockInfo {
    # REPORT ONLY: stale when the recorded PID is dead (AlivePids supplied) or its mtime is older
    # than FreshMinutes (no PID / no live check). Same rules as cleaner_core.classify_stale_lock.
    param([string]$Path, $AlivePids, [DateTime]$NowUtc, [double]$FreshMinutes = 60.0)
    $ageMin = 0.0
    try { $ageMin = [math]::Max(0.0, ($NowUtc - [System.IO.File]::GetLastWriteTimeUtc($Path)).TotalMinutes) } catch { return $null }
    $lockPid = Get-LockFilePid -Path $Path
    $reason = ''
    if ($lockPid -gt 0 -and $null -ne $AlivePids) {
        if (-not $AlivePids.ContainsKey($lockPid)) { $reason = 'DEAD_PID' } else { return $null }
    } elseif ($ageMin -gt $FreshMinutes) {
        $reason = 'STALE_AGE'
    } else {
        return $null
    }
    return [pscustomobject]@{
        path = $Path; name = [System.IO.Path]::GetFileName($Path); pid = $lockPid
        age_minutes = [math]::Round($ageMin, 1); reason = $reason; action = 'report_only'; delete_candidate = $false
        advice = 'confirm no process owns this lock, then remove it yourself (win-sweep never deletes locks)'
    }
}

function Get-GitDirLockRows {
    param([string]$GitDir)
    $rows = [System.Collections.Generic.List[object]]::new()
    $add = {
        param([string]$Kind, [string]$Path, [string]$Detail)
        $rows.Add([pscustomobject]@{
            kind = $Kind; path = $Path; git_dir = $GitDir; detail = $Detail
            action = 'report_only'; delete_candidate = $false; advice = $script:GitLockAdvice
        })
    }
    $gcLog = Join-Path $GitDir 'gc.log'
    if (Test-Path -LiteralPath $gcLog -PathType Leaf) { & $add 'GC_LOG' $gcLog 'git auto-gc failed earlier (gc.log present)' }
    $gcPid = Join-Path $GitDir 'gc.pid'
    if (Test-Path -LiteralPath $gcPid -PathType Leaf) {
        $gpid = Get-LockFilePid -Path $gcPid
        $detail = 'gc.pid present'
        if ($gpid -gt 0) { $detail = ('gc.pid present (pid {0})' -f $gpid) }
        & $add 'GC_PID' $gcPid $detail
    }
    $idx = Join-Path $GitDir 'index.lock'
    if (Test-Path -LiteralPath $idx -PathType Leaf) {
        $ipid = Get-LockFilePid -Path $idx
        $detail = 'index.lock present'
        if ($ipid -gt 0) { $detail = ('index.lock present (pid {0})' -f $ipid) }
        & $add 'INDEX_LOCK' $idx $detail
    }
    $pack = Join-Path $GitDir 'objects\pack'
    if (Test-Path -LiteralPath $pack -PathType Container) {
        $files = @()
        try { $files = @([System.IO.Directory]::GetFiles($pack)) } catch { $files = @() }
        foreach ($f in ($files | Sort-Object)) {
            if ([System.IO.Path]::GetFileName([string]$f).ToLowerInvariant().StartsWith('tmp_')) {
                & $add 'TMP_PACK' ([string]$f) 'leftover temp pack from an interrupted git gc/pull'
            }
        }
    }
    return $rows.ToArray()
}

function Get-GitLockDiagnostics {
    # READ-ONLY walk for .git dirs under Root: gc.log / gc.pid / index.lock / objects/pack/tmp_*.
    # Every row is report-only and carries the safe command `git -c gc.auto=0 pull`.
    param([string]$Root)
    $out = [System.Collections.Generic.List[object]]::new()
    if ([string]::IsNullOrWhiteSpace($Root) -or (-not (Test-Path -LiteralPath $Root -PathType Container))) { return $out.ToArray() }
    $prune = @('.git', 'node_modules', 'target', '.venv', 'venv', '__pycache__', 'outputs', 'output')
    $stack = [System.Collections.Generic.Stack[string]]::new()
    $stack.Push($Root)
    while ($stack.Count -gt 0 -and $out.Count -lt $script:GitDiagLimit) {
        $cur = $stack.Pop()
        $entries = @()
        try { $entries = @([System.IO.DirectoryInfo]::new($cur).GetFileSystemInfos()) } catch { continue }
        foreach ($e in $entries) {
            if (Test-IsReparse -Entry $e) { continue }
            if (-not ($e -is [System.IO.DirectoryInfo])) { continue }
            $nl = $e.Name.ToLowerInvariant()
            if ($nl -eq '.git') {
                foreach ($row in @(Get-GitDirLockRows -GitDir $e.FullName)) {
                    if ($out.Count -lt $script:GitDiagLimit) { $out.Add($row) }
                }
                continue
            }
            if ($prune -contains $nl) { continue }
            $stack.Push($e.FullName)
        }
    }
    return $out.ToArray()
}

function Invoke-WorkSweep {
    # WH11: one locked file must never abort the sweep - keep ErrorActionPreference Continue
    # in this function, catch per item, and check $LASTEXITCODE for native calls.
    $ErrorActionPreference = 'Continue'
    $requestedAge = [double]$WorkMinAgeDays
    $minAgeD = $requestedAge
    $clamped = $false
    if ($minAgeD -lt 1.0) { $minAgeD = 1.0; $clamped = $true }
    $permanentEff = $false
    if ($Permanent) {
        if (-not ($Apply -and $Force)) { throw 'Permanent delete requires both -Apply and -Force. The default is a Recycle Bin move.' }
        if (-not $WhatIfPreference) {
            $answer = Read-Host 'Type DELETE to confirm permanent WorkSweep deletion'
            if ($answer -cne 'DELETE') { throw 'Permanent delete cancelled.' }
        }
        $permanentEff = $true
    }
    $isDry = $true
    if ($Apply -and (-not $WhatIfPreference)) { $isDry = $false }

    $rootFull = $WorkRoot
    if ([string]::IsNullOrWhiteSpace($rootFull)) { $rootFull = 'C:\Users\kimwo\Documents\Codex' }
    try { $rootFull = [System.IO.Path]::GetFullPath($rootFull).TrimEnd('\') } catch { }
    if (-not (Test-Path -LiteralPath $rootFull -PathType Container)) { throw ('work root not found: ' + $rootFull) }
    if (Test-WorkPathHasOutputs -Path $rootFull) { throw ('refusing WorkSweep root inside outputs: ' + $rootFull) }
    foreach ($seg in (Get-WorkPathSegmentsLower -Path $rootFull)) {
        if ($script:WorkHardSystemSegments -contains $seg) { throw ('refusing protected system path: ' + $rootFull) }
    }
    $protectSrc = [bool]$ProtectSourcePdf
    $nowUtc = [DateTime]::UtcNow
    $nowTicks = $nowUtc.Ticks
    $minAgeTicks = [long]($minAgeD * 864000000000.0)

    $workDirs = [System.Collections.Generic.List[string]]::new()
    $gitProtected = [System.Collections.Generic.List[string]]::new()
    $alivePids = @{}
    foreach ($ap in @(Get-Process -ErrorAction SilentlyContinue)) { $alivePids[[int]$ap.Id] = $true }
    $staleLocks = [System.Collections.Generic.List[object]]::new()
    $staleLockSeen = @{}
    $stack = [System.Collections.Generic.Stack[string]]::new()
    $stack.Push($rootFull)
    while ($stack.Count -gt 0) {
        $cur = $stack.Pop()
        $entries = @()
        try { $entries = @([System.IO.DirectoryInfo]::new($cur).GetFileSystemInfos()) } catch { continue }
        foreach ($e in $entries) {
            if (Test-IsReparse -Entry $e) { continue }
            if (-not ($e -is [System.IO.DirectoryInfo])) {
                if (Test-LockLike -NameLower $e.Name.ToLowerInvariant()) {
                    $lkey = $e.FullName.ToLowerInvariant()
                    if (-not $staleLockSeen.ContainsKey($lkey)) {
                        $sinfo = Get-StaleLockInfo -Path $e.FullName -AlivePids $alivePids -NowUtc $nowUtc -FreshMinutes 60.0
                        if ($null -ne $sinfo) { $staleLockSeen[$lkey] = $true; $staleLocks.Add($sinfo) }
                    }
                }
                continue
            }
            $nl = $e.Name.ToLowerInvariant()
            if ($nl -eq 'work') {
                if (Test-WorkGitAncestor -StartDir $cur -Root $rootFull) { $gitProtected.Add($e.FullName) }
                else { $workDirs.Add($e.FullName) }
                continue
            }
            if ($script:WorkWalkPrune -contains $nl) { continue }
            $stack.Push($e.FullName)
        }
    }
    $workDirsSorted = @($workDirs.ToArray() | Sort-Object)

    $items = [System.Collections.Generic.List[object]]::new()
    foreach ($wd in $workDirsSorted) {
        # 1) work\packages folder candidate
        $wdEntries = @()
        try { $wdEntries = @([System.IO.DirectoryInfo]::new($wd).GetFileSystemInfos()) } catch { $wdEntries = @() }
        foreach ($e in $wdEntries) {
            if (Test-IsReparse -Entry $e) { continue }
            if (-not ($e -is [System.IO.DirectoryInfo])) { continue }
            if ($e.Name.ToLowerInvariant() -ne 'packages') { continue }
            $m = Measure-WorkDir -Path $e.FullName
            $detail = ''
            $cls = 'CANDIDATE'
            if ($m.has_hold) { $cls = 'PROTECTED_HOLD' }
            else {
                $detail = Get-TempEntryInUseDetail -Path $e.FullName -IsDir $true
                if ([string]::IsNullOrEmpty($detail) -and -not [string]::IsNullOrEmpty([string]$m.error)) { $detail = [string]$m.error }
                if (-not [string]::IsNullOrEmpty($detail)) { $cls = 'IN_USE_SKIPPED' }
                elseif ($m.newest_ticks -gt 0 -and (($nowTicks - $m.newest_ticks) -lt $minAgeTicks)) { $cls = 'RECENT' }
                else { $cls = 'CANDIDATE' }
            }
            $ageDays = 9999.0
            if ($m.newest_ticks -gt 0) { $ageDays = [math]::Round([math]::Max(0.0, ($nowTicks - [long]$m.newest_ticks) / 864000000000.0), 2) }
            $reason = ''
            if ($cls -eq 'IN_USE_SKIPPED') { $reason = 'PROTECTED_IN_USE' }
            $rel = $e.FullName
            if ($e.FullName.Length -gt $rootFull.Length) { $rel = $e.FullName.Substring($rootFull.Length).TrimStart('\') }
            $items.Add([pscustomobject]@{
                name = $e.Name; path = $e.FullName; rel = $rel
                kind = 'dir'; target = 'PACKAGES'; bytes = [long]$m.bytes; files = [int]$m.files
                age_days = [double]$ageDays; class = $cls; reason = $reason; in_use_detail = [string]$detail
                work_dir = $wd; root = $rootFull; status = 'planned'
            })
            break
        }
        # 2) individual files under this work tree (packages, outputs/.git, dependency dirs and data dirs skipped)
        $fstack = [System.Collections.Generic.Stack[string]]::new()
        $fstack.Push($wd)
        while ($fstack.Count -gt 0) {
            $cur = $fstack.Pop()
            $fentries = @()
            try { $fentries = @([System.IO.DirectoryInfo]::new($cur).GetFileSystemInfos()) } catch { continue }
            foreach ($e in $fentries) {
                if (Test-IsReparse -Entry $e) { continue }
                if ($e -is [System.IO.DirectoryInfo]) {
                    $nl = $e.Name.ToLowerInvariant()
                    if (($script:WorkWalkPrune -contains $nl) -or ($script:WorkDataDirs -contains $nl)) { continue }
                    if ($cur.Equals($wd, [System.StringComparison]::OrdinalIgnoreCase) -and $nl -eq 'packages') { continue }
                    $fstack.Push($e.FullName)
                    continue
                }
                $nl = $e.Name.ToLowerInvariant()
                if (Test-LockLike -NameLower $nl) {
                    $lkey = $e.FullName.ToLowerInvariant()
                    if (-not $staleLockSeen.ContainsKey($lkey)) {
                        $sinfo = Get-StaleLockInfo -Path $e.FullName -AlivePids $alivePids -NowUtc $nowUtc -FreshMinutes 60.0
                        if ($null -ne $sinfo) { $staleLockSeen[$lkey] = $true; $staleLocks.Add($sinfo) }
                    }
                    continue
                }
                $target = ''
                if ($nl.EndsWith($script:WorkOrphanTmpExt)) { $target = 'ORPHAN_TMP' }
                elseif ($nl.EndsWith('.exe')) { $target = 'TEST_EXE' }
                elseif ($script:WorkRenderExts -contains [System.IO.Path]::GetExtension($nl)) { $target = 'RENDER_CACHE' }
                else { continue }
                $len = [long]0
                $tk = [long]0
                try { $len = [long]$e.Length; $tk = $e.LastWriteTimeUtc.Ticks } catch { continue }
                $ageDays = 9999.0
                if ($tk -gt 0) { $ageDays = [math]::Round([math]::Max(0.0, ($nowTicks - $tk) / 864000000000.0), 2) }
                $cls = 'CANDIDATE'
                $reason = ''
                $detail = ''
                if (($target -eq 'RENDER_CACHE' -or $target -eq 'ORPHAN_TMP') -and $protectSrc -and (Test-WorkSourceName -Name $e.Name)) {
                    $cls = 'PROTECTED_SOURCE'
                    $reason = 'PROTECTED_SOURCE_PDF'
                } else {
                    $detail = Get-TempEntryInUseDetail -Path $e.FullName -IsDir $false
                    if (-not [string]::IsNullOrEmpty($detail)) { $cls = 'IN_USE_SKIPPED'; $reason = 'PROTECTED_IN_USE' }
                    elseif ($tk -gt 0 -and (($nowTicks - $tk) -lt $minAgeTicks)) { $cls = 'RECENT' }
                    else { $cls = 'CANDIDATE' }
                }
                $rel = $e.FullName
                if ($e.FullName.Length -gt $rootFull.Length) { $rel = $e.FullName.Substring($rootFull.Length).TrimStart('\') }
                $items.Add([pscustomobject]@{
                    name = $e.Name; path = $e.FullName; rel = $rel
                    kind = 'file'; target = $target; bytes = [long]$len; files = 1
                    age_days = [double]$ageDays; class = $cls; reason = $reason; in_use_detail = [string]$detail
                    work_dir = $wd; root = $rootFull; status = 'planned'
                })
            }
        }
    }

    # Report-only: empty date folders (YYYY-MM-DD) - never deleted
    $emptyDateDirs = [System.Collections.Generic.List[string]]::new()
    $topEntries = @()
    try { $topEntries = @([System.IO.DirectoryInfo]::new($rootFull).GetFileSystemInfos()) } catch { $topEntries = @() }
    foreach ($e in $topEntries) {
        if (Test-IsReparse -Entry $e) { continue }
        if (-not ($e -is [System.IO.DirectoryInfo])) { continue }
        if ($e.Name -notmatch $script:WorkDateDirPattern) { continue }
        if ((Get-WorkFileCount -Path $e.FullName) -eq 0) { $emptyDateDirs.Add($e.FullName) }
    }
    $emptySorted = @($emptyDateDirs.ToArray() | Sort-Object)
    $gitSorted = @($gitProtected.ToArray() | Sort-Object)

    $prio = @{ 'PACKAGES' = 0; 'TEST_EXE' = 1; 'RENDER_CACHE' = 2; 'ORPHAN_TMP' = 3 }
    $candList = [System.Collections.Generic.List[object]]::new()
    $otherList = [System.Collections.Generic.List[object]]::new()
    foreach ($it in $items) {
        if ($it.class -eq 'CANDIDATE') { $candList.Add($it) } else { $otherList.Add($it) }
    }
    $candArr = @($candList.ToArray() | Sort-Object @{ Expression = { $prio[[string]$_.target] }; Ascending = $true }, @{ Expression = { [long]$_.bytes }; Descending = $true }, @{ Expression = { [string]$_.path }; Ascending = $true })
    $otherArr = @($otherList.ToArray() | Sort-Object @{ Expression = { [long]$_.bytes }; Descending = $true }, @{ Expression = { [string]$_.path }; Ascending = $true })
    $targetRows = [System.Collections.Generic.List[object]]::new()
    foreach ($tn in @('PACKAGES', 'TEST_EXE', 'RENDER_CACHE', 'ORPHAN_TMP')) {
        $cnt = 0
        $b = [long]0
        foreach ($c in $candArr) { if ([string]$c.target -eq $tn) { $cnt++; $b += [long]$c.bytes } }
        if ($cnt -gt 0) { $targetRows.Add([pscustomobject]@{ target = $tn; count = $cnt; bytes = $b }) }
    }
    $candBytes = [long]0
    foreach ($c in $candArr) { $candBytes += [long]$c.bytes }
    $protCount = 0
    $inUseCount = 0
    foreach ($o in $otherArr) {
        if (([string]$o.class).StartsWith('PROTECTED') -or ([string]$o.class) -eq 'IN_USE_SKIPPED') { $protCount++ }
        if ([string]$o.class -eq 'IN_USE_SKIPPED') { $inUseCount++ }
    }
    # v0.6: a WorkRoot inside a cloud-synced folder gets a READ-ONLY SYNC_FOLDER_WARNING list
    # (.git / target / node_modules / .venv under the synced folder). Never a candidate.
    $syncRoot = ''
    $syncMarker = ''
    $syncWarnArr = @()
    $syncInfo = Find-WorkSyncRoot -Path $rootFull
    if ($null -ne $syncInfo) {
        $syncRoot = [string]$syncInfo.root
        $syncMarker = [string]$syncInfo.marker
        $syncWarnArr = @(Get-WorkSyncWarnings -SyncRoot $syncRoot -Marker $syncMarker)
    }
    $syncWarnCount = $syncWarnArr.Count
    $syncWarnBytes = [long]0
    foreach ($sw in $syncWarnArr) { $syncWarnBytes += [long]$sw.bytes }
    $staleLockArr = @($staleLocks.ToArray() | Sort-Object @{ Expression = { [string]$_.path }; Ascending = $true })
    $gitDiagArr = @(Get-GitLockDiagnostics -Root $rootFull)
    $noteTxt = 'DRY-RUN - nothing was moved. Pass -Apply to recycle safe candidates (Recycle Bin default).'
    $result = [pscustomobject]@{
        mode = 'WorkSweep'; work_root = $rootFull
        min_age_days = [double]$minAgeD; min_age_requested = [double]$requestedAge; min_age_clamped = [bool]$clamped
        protect_source_pdf = [bool]$protectSrc
        scanned_at = $nowUtc.ToString('yyyy-MM-ddTHH:mm:ssZ')
        dry_run = [bool]$isDry; applied = $false; permanent = [bool]$permanentEff
        items = @($candArr + $otherArr); candidates = $candArr; targets = $targetRows.ToArray()
        candidate_count = $candArr.Count; candidate_bytes = $candBytes
        protected_count = $protCount; in_use_count = $inUseCount
        git_protected = @($gitSorted); empty_date_folders = @($emptySorted)
        stale_locks = @($staleLockArr); stale_lock_count = $staleLockArr.Count
        git_diagnostics = @($gitDiagArr); git_diagnostic_count = $gitDiagArr.Count
        sync_root = $syncRoot; sync_marker = $syncMarker; sync_warnings = @($syncWarnArr)
        sync_warning_count = [int]$syncWarnCount; sync_warning_bytes = [long]$syncWarnBytes
        deleted_count = 0; deleted_bytes = [long]0; locked_count = 0; failed_count = 0
        errors = @(); note = $noteTxt
    }
    if (-not $isDry) {
        $errs = [System.Collections.Generic.List[string]]::new()
        foreach ($c in $candArr) {
            $cpath = [string]$c.path
            if ((-not (Test-TempPathWithin -Path $cpath -Root $rootFull)) -or (Test-WorkPathHasOutputs -Path $cpath)) {
                $c.status = 'refused'
                $errs.Add('REFUSED: ' + $cpath)
                Write-AuditEntry -Action 'worksweep' -Path $cpath -Category ([string]$c.target) -Bytes ([long]$c.bytes) -Status 'refused' -Reason 'OUTSIDE_WORK_ROOT_OR_OUTPUTS'
                continue
            }
            if (-not (Test-Path -LiteralPath $cpath)) { $c.status = 'missing'; continue }
            $reprobe = Get-TempEntryInUseDetail -Path $cpath -IsDir ([string]$c.kind -eq 'dir')
            if (-not [string]::IsNullOrEmpty($reprobe)) {
                $c.status = 'in_use_skipped'
                $c.reason = 'PROTECTED_IN_USE'
                $c.in_use_detail = $reprobe
                $result.in_use_count = [int]$result.in_use_count + 1
                Write-AuditEntry -Action 'worksweep' -Path $cpath -Category ([string]$c.target) -Bytes ([long]$c.bytes) -Status 'in_use_skipped' -Reason ('PROTECTED_IN_USE: ' + $reprobe)
                continue
            }
            try {
                if ($permanentEff) {
                    Remove-Item -LiteralPath $cpath -Recurse -Force -ErrorAction Stop
                    $c.status = 'deleted_permanent'
                } else {
                    [void](Send-ToRecycleBin -Path $cpath)
                    $c.status = 'recycled'
                }
                $result.deleted_count = [int]$result.deleted_count + 1
                $result.deleted_bytes = [long]$result.deleted_bytes + [long]$c.bytes
                Write-AuditEntry -Action 'worksweep' -Path $cpath -Category ([string]$c.target) -Bytes ([long]$c.bytes) -Status ([string]$c.status) -Reason 'WORK_SWEEP'
            } catch {
                $msg = $_.Exception.Message
                $statusVal = 'failed'
                if ($msg -match '(?i)(being used|in use|locked|denied|사용 중|액세스)') { $statusVal = 'locked' }
                $c.status = $statusVal
                $c | Add-Member -NotePropertyName reason -NotePropertyValue $msg -Force
                if ($statusVal -eq 'locked') { $result.locked_count = [int]$result.locked_count + 1 } else { $result.failed_count = [int]$result.failed_count + 1 }
                $errs.Add($cpath + ': ' + $msg)
                Write-AuditEntry -Action 'worksweep' -Path $cpath -Category ([string]$c.target) -Bytes ([long]$c.bytes) -Status $statusVal -Reason $msg
            }
        }
        $result.applied = $true
        $result.dry_run = $false
        if ($permanentEff) { $result.note = 'APPLIED - permanent delete of safe candidates.' }
        else { $result.note = 'APPLIED - recycled safe candidates.' }
        $result.errors = $errs.ToArray()
    } else {
        foreach ($c in $candArr) {
            Write-AuditEntry -Action 'worksweep' -Path ([string]$c.path) -Category ([string]$c.target) -Bytes ([long]$c.bytes) -Status 'planned' -Reason 'DRY_RUN'
        }
    }
    if ($Json) { Write-Output ($result | ConvertTo-Json -Depth 8); return }
    $label = 'DRY-RUN'
    if (-not $isDry) { $label = 'APPLY' }
    $lines = [System.Collections.Generic.List[string]]::new()
    $lines.Add(('=== win-sweep WorkSweep ({0}) === root {1} · min age {2:0.##}d · entries {3} · candidates {4} ({5}) · protected {6} · in-use {7}' -f $label, $result.work_root, [double]$result.min_age_days, @($result.items).Count, $result.candidate_count, (Format-ByteSize ([long]$result.candidate_bytes)), $result.protected_count, [int]$result.in_use_count))
    if ($clamped) { $lines.Add(('note: -WorkMinAgeDays clamped to {0:0.##}d (requested {1:0.##}d; floor 1d).' -f [double]$minAgeD, [double]$requestedAge)) }
    if ($isDry) { $lines.Add('DRY-RUN - nothing was moved. Pass -Apply to recycle safe candidates (Recycle Bin default).') }
    $psText = 'OFF'
    if ($protectSrc) { $psText = 'ON' }
    $lines.Add(('ProtectSourcePdf: {0} (source/original/input/raw names are never candidates)' -f $psText))
    foreach ($it in @($result.items)) {
        $extra = ''
        if ([string]$it.class -eq 'IN_USE_SKIPPED' -and [string]$it.in_use_detail) { $extra += (' · PROTECTED_IN_USE: ' + [string]$it.in_use_detail) }
        $lines.Add(('  [{0,-22}] {1} · {2} · age {3:0.0}d · target {4}{5}' -f [string]$it.class, [string]$it.rel, (Format-ByteSize ([long]$it.bytes)), [double]$it.age_days, [string]$it.target, $extra))
    }
    if (@($result.items).Count -eq 0) { $lines.Add('  (no WorkSweep targets found)') }
    foreach ($gp in @($result.git_protected)) { $lines.Add(('  [REPORT_ONLY: PROTECTED_GIT_REPO] {0} - work folder under a .git root is never touched' -f [string]$gp)) }
    foreach ($ed in @($result.empty_date_folders)) { $lines.Add(('  [REPORT_ONLY: EMPTY_DATE_DIR] {0} - empty date folder (nothing deleted)' -f [string]$ed)) }
    foreach ($sl in @($result.stale_locks)) {
        $lines.Add(('  [REPORT_ONLY: STALE_LOCK] {0} · pid {1} · {2} · age {3:0.0}m - {4}' -f [string]$sl.name, [string]$sl.pid, [string]$sl.reason, [double]$sl.age_minutes, [string]$sl.advice))
    }
    foreach ($gd in @($result.git_diagnostics)) {
        $lines.Add(('  [REPORT_ONLY: GIT_LOCK] {0} · {1} - {2} · safe: {3}' -f [string]$gd.kind, [string]$gd.path, [string]$gd.detail, [string]$gd.advice))
    }
    if (-not [string]::IsNullOrEmpty([string]$result.sync_root)) {
        $lines.Add(('  [SYNC_FOLDER] {0} ({1}) is cloud-synced - {2} build cache dir(s) {3} (REPORT ONLY, never deleted)' -f [string]$result.sync_root, [string]$result.sync_marker, [int]$result.sync_warning_count, (Format-ByteSize ([long]$result.sync_warning_bytes))))
        foreach ($sw in @($result.sync_warnings)) {
            $lines.Add(('  [REPORT_ONLY: SYNC_FOLDER_WARNING] {0} · {1} · {2} · {3} - {4}' -f [string]$sw.rel, (Format-ByteSize ([long]$sw.bytes)), [string]$sw.kind, [string]$sw.severity, [string]$sw.advice))
        }
    }
    if (-not $isDry) { $lines.Add(('APPLIED - recycled {0} · {1} · locked {2} · failed {3}' -f [int]$result.deleted_count, (Format-ByteSize ([long]$result.deleted_bytes)), [int]$result.locked_count, [int]$result.failed_count)) }
    foreach ($e in @($result.errors)) { $lines.Add('  ! ' + [string]$e) }
    $lines.Add('Audit log: ' + $AuditDir)
    Write-Output ($lines -join "`n")
}

# --- v0.6 VenvAudit (read-only .venv inventory: MB, Python version, key packages) ---

function Invoke-VenvAudit {
    # READ-ONLY: never creates, moves or deletes. Mirrors cleaner_core.analyze_venv_audit.
    $ErrorActionPreference = 'Continue'
    $maxD = [int]$VenvMaxDepth
    if ($maxD -lt 0) { $maxD = 0 }
    $roots = [System.Collections.Generic.List[string]]::new()
    foreach ($r in @($VenvRoots)) {
        $rt = [string]$r
        if (-not [string]::IsNullOrWhiteSpace($rt)) { $roots.Add([System.IO.Path]::GetFullPath($rt)) }
    }
    if ($roots.Count -eq 0) {
        $roots.Add((Join-Path $env:USERPROFILE 'Documents'))
        $extraVenvs = Join-Path $env:USERPROFILE '.venvs'
        if (Test-Path -LiteralPath $extraVenvs -PathType Container) { $roots.Add($extraVenvs) }
    }
    $venvs = [System.Collections.Generic.List[object]]::new()
    $errors = [System.Collections.Generic.List[string]]::new()
    $seen = @{}
    foreach ($root in $roots.ToArray()) {
        if (-not (Test-Path -LiteralPath $root -PathType Container)) { $errors.Add('ROOT_NOT_FOUND: ' + $root); continue }
        $stack = [System.Collections.Generic.Stack[object]]::new()
        $stack.Push([pscustomobject]@{ path = $root; depth = 0 })
        while ($stack.Count -gt 0) {
            $cur = $stack.Pop()
            $curPath = [string]$cur.path
            $pyPath = ''
            foreach ($rel in @('Scripts\python.exe', 'bin\python', 'bin\python3')) {
                $candPy = Join-Path $curPath $rel
                if (Test-Path -LiteralPath $candPy -PathType Leaf) { $pyPath = $candPy; break }
            }
            $isVenv = (-not [string]::IsNullOrEmpty($pyPath)) -or (Test-Path -LiteralPath (Join-Path $curPath 'pyvenv.cfg') -PathType Leaf)
            if ($isVenv) {
                $key = $curPath.ToLowerInvariant()
                if (-not $seen.ContainsKey($key)) {
                    $seen[$key] = $true
                    $m = Measure-WorkDir -Path $curPath
                    $sp = ''
                    $winSp = Join-Path $curPath 'Lib\site-packages'
                    if (Test-Path -LiteralPath $winSp -PathType Container) { $sp = $winSp }
                    else {
                        $libDir = Join-Path $curPath 'lib'
                        if (Test-Path -LiteralPath $libDir -PathType Container) {
                            $lds = @()
                            try { $lds = @([System.IO.Directory]::GetDirectories($libDir)) } catch { $lds = @() }
                            foreach ($ld in $lds) {
                                $candSp = Join-Path $ld 'site-packages'
                                if (Test-Path -LiteralPath $candSp -PathType Container) { $sp = $candSp; break }
                            }
                        }
                    }
                    $pkgs = @(Get-VenvKeyPackages -SitePackages $sp)
                    $b = [long]$m.bytes
                    $venvs.Add([pscustomobject]@{
                        path = $curPath; name = [System.IO.Path]::GetFileName($curPath); python = $pyPath
                        python_version = (Get-VenvPythonVersion -VenvDir $curPath); packages = @($pkgs)
                        bytes = $b; mb = [math]::Round(($b / 1048576.0), 1); files = [int]$m.files
                        site_packages = (-not [string]::IsNullOrEmpty($sp))
                    })
                }
                continue
            }
            if ([int]$cur.depth -ge $maxD) { continue }
            $subs = @()
            try { $subs = @([System.IO.DirectoryInfo]::new($curPath).GetFileSystemInfos()) } catch { continue }
            foreach ($e in $subs) {
                if (Test-IsReparse -Entry $e) { continue }
                if (-not ($e -is [System.IO.DirectoryInfo])) { continue }
                if ($script:SkipDirNames -contains $e.Name.ToLowerInvariant()) { continue }
                $stack.Push([pscustomobject]@{ path = $e.FullName; depth = ([int]$cur.depth + 1) })
            }
        }
    }
    $sorted = @($venvs.ToArray() | Sort-Object @{ Expression = { [long]$_.bytes }; Descending = $true }, @{ Expression = { [string]$_.path }; Ascending = $true })
    $total = [long]0
    foreach ($v in $sorted) { $total += [long]$v.bytes }
    $dupMap = @{}
    foreach ($v in $sorted) {
        foreach ($pk in @($v.packages)) {
            $kn = [string]$pk
            if (-not $dupMap.ContainsKey($kn)) { $dupMap[$kn] = [System.Collections.Generic.List[string]]::new() }
            $dupMap[$kn].Add([string]$v.path)
        }
    }
    $dups = [System.Collections.Generic.List[object]]::new()
    foreach ($k in $script:VenvKeyPackages) {
        $kd = [string]$k
        if ($dupMap.ContainsKey($kd) -and $dupMap[$kd].Count -gt 1) {
            $dups.Add([pscustomobject]@{ package = $kd; count = $dupMap[$kd].Count; venvs = @($dupMap[$kd].ToArray()) })
        }
    }
    $warnings = [System.Collections.Generic.List[string]]::new()
    if ($sorted.Count -gt 1) { $warnings.Add(('{0} virtualenvs total {1:0.0} MB - one shared venv can serve several repos (nothing is deleted here)' -f $sorted.Count, ($total / 1048576.0))) }
    foreach ($d in $dups.ToArray()) { $warnings.Add(('DUPLICATE {0}: installed in {1} venvs - reuse one copy instead' -f [string]$d.package, [int]$d.count)) }
    $result = [pscustomobject]@{
        mode = 'VenvAudit'; read_only = $true; roots = @($roots.ToArray()); max_depth = $maxD
        venvs = @($sorted); count = $sorted.Count; total_bytes = $total; total_mb = [math]::Round(($total / 1048576.0), 1)
        duplicates = $dups.ToArray(); warnings = $warnings.ToArray(); errors = $errors.ToArray()
    }
    if ($Json) { Write-Output ($result | ConvertTo-Json -Depth 6); return }
    $lines = [System.Collections.Generic.List[string]]::new()
    $lines.Add(('=== win-sweep VenvAudit (READ-ONLY) === roots {0} · venvs {1} · total {2:0.0} MB · max depth {3}' -f $roots.Count, $result.count, [double]$result.total_mb, $maxD))
    foreach ($v in $sorted) {
        $pkgText = (@($v.packages) -join ',')
        if ([string]::IsNullOrEmpty($pkgText)) { $pkgText = '-' }
        $lines.Add(('  {0,8:0.0} MB  py {1,-8}  {2}  {3}' -f [double]$v.mb, [string]$v.python_version, $pkgText, [string]$v.path))
    }
    if ($sorted.Count -eq 0) { $lines.Add('  (no virtualenv found under these roots)') }
    foreach ($w in $warnings.ToArray()) { $lines.Add('  ! ' + [string]$w) }
    foreach ($e in $errors.ToArray()) { $lines.Add('  ! ' + [string]$e) }
    $lines.Add('READ-ONLY - nothing was created, moved or deleted.')
    Write-Output ($lines -join "`n")
}

# --- v0.4 Hygiene (recurrence prevention: Spotify prefs, Brave Cache, VS Temp) ---

function Get-HygieneSpotify {
    param([string]$PrefsPath)
    $sp = [pscustomobject]@{
        path = $PrefsPath; exists = $false; current = ''; target = '512'; ok = $false; changed = $false
        backup_path = ''; action = 'none'; note = '2026 Spotify clients may ignore storage.size - treat the change as advisory.'
    }
    if ([string]::IsNullOrWhiteSpace($PrefsPath)) { return $sp }
    if (-not (Test-Path -LiteralPath $PrefsPath -PathType Leaf)) { return $sp }
    $sp.exists = $true
    $text = ''
    try { $text = [System.IO.File]::ReadAllText($PrefsPath) } catch { $text = '' }
    $m = [regex]::Match($text, '(?m)^\s*storage\.size\s*=\s*(\S*)\s*$')
    if ($m.Success) { $sp.current = $m.Groups[1].Value }
    if ($sp.current -eq '512') { $sp.ok = $true; $sp.action = 'none' }
    else { $sp.action = 'set_storage_size_512' }
    return $sp
}

function Set-HygieneSpotifyPrefs {
    param([string]$PrefsPath)
    $text = [System.IO.File]::ReadAllText($PrefsPath)
    $backup = $PrefsPath + '.bak'
    [System.IO.File]::WriteAllText($backup, $text, $script:Utf8NoBom)
    $pattern = '(?m)^\s*storage\.size\s*=\s*\S*\s*$'
    if ([regex]::IsMatch($text, $pattern)) {
        $newText = [regex]::Replace($text, $pattern, 'storage.size=512')
    } else {
        $sep = ''
        if (($text.Length -gt 0) -and (-not $text.EndsWith("`n"))) { $sep = "`n" }
        $newText = $text + $sep + "storage.size=512`n"
    }
    Write-TextFileAtomic -Path $PrefsPath -Text $newText -Encoding $script:Utf8NoBom
    return $backup
}

function Get-HygieneBraveCache {
    param([string]$BraveUser, [double]$MaxGB, [bool]$Running)
    $rels = @('Service Worker\CacheStorage', 'Code Cache', 'GPUCache', 'Cache\Cache_Data')
    $dirs = [System.Collections.Generic.List[object]]::new()
    $total = [long]0
    foreach ($rel in $rels) {
        $full = ''
        if (-not [string]::IsNullOrWhiteSpace($BraveUser)) { $full = Join-Path $BraveUser $rel }
        $m = Measure-AgentTree -Path $full
        $b = [long]$m.bytes
        $total += $b
        $dirs.Add([pscustomobject]@{ name = $rel; path = $full; exists = [bool]$m.exists; bytes = $b; files = [int]$m.files })
    }
    $limitBytes = [double]$MaxGB * 1GB
    $warn = $false
    if (($total -gt 0) -and ([double]$total -gt $limitBytes)) { $warn = $true }
    $guidance = ''
    if ($warn -and $Running) { $guidance = 'Brave is running: quit Brave yourself (menu > Exit) before clearing cache; win-sweep never kills processes.' }
    elseif ($warn) { $guidance = 'Brave is not running: clear cache in Brave Settings > Privacy > Clear browsing data (Cached images and files) or remove only the listed cache folders.' }
    $alert = ''
    if ($warn) { $alert = 'SIZE_LIMIT' }
    return [pscustomobject]@{
        path = $BraveUser; exists = [bool]($total -gt 0); total_bytes = $total
        total_gb = [math]::Round(([double]$total / 1GB), 4); limit_gb = [double]$MaxGB
        warn = $warn; running = [bool]$Running; dirs = $dirs.ToArray()
        untouched = @('Login Data', 'Cookies', 'Bookmarks', 'Extensions', 'Local State')
        guidance = $guidance; alert = $alert
    }
}

function Get-HygieneVSTemp {
    param([string]$TempRootPath, [double]$LimitGiB)
    $folders = [System.Collections.Generic.List[object]]::new()
    if (-not [string]::IsNullOrWhiteSpace($TempRootPath) -and (Test-Path -LiteralPath $TempRootPath -PathType Container)) {
        $topDirs = @()
        try { $topDirs = @(([System.IO.DirectoryInfo]::new($TempRootPath)).GetDirectories()) } catch { $topDirs = @() }
        foreach ($d in $topDirs) {
            if (Test-IsReparse -Entry $d) { continue }
            $isVs = $false
            if ($d.Name.ToLowerInvariant() -eq 'vs') { $isVs = $true }
            else {
                $setup = Join-Path $d.FullName 'setup.exe'
                if ([System.IO.File]::Exists($setup)) {
                    $fi = [System.IO.FileInfo]::new($setup)
                    if (($fi.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -eq 0) { $isVs = $true }
                }
            }
            if (-not $isVs) { continue }
            $vm = Measure-AgentTree -Path $d.FullName
            $folders.Add([pscustomobject]@{ name = $d.Name; path = $d.FullName; bytes = [long]$vm.bytes; files = [int]$vm.files })
        }
    }
    $arr = @($folders.ToArray() | Sort-Object @{ Expression = 'bytes'; Descending = $true }, @{ Expression = 'name'; Ascending = $true })
    $vsBytes = [long]0
    foreach ($f in $arr) { $vsBytes += [long]$f.bytes }
    $warn = $false
    if (($vsBytes -gt 0) -and ([double]$vsBytes -gt ([double]$LimitGiB * 1GB))) { $warn = $true }
    $cause = ''
    $rec = ''
    if ($warn) {
        $cause = 'Visual Studio installer (setup.exe / vs_installer) extracts its payload into %TEMP% on each update or repair; interrupted runs leave several extraction folders behind.'
        $rec = 'Run: powershell -NoProfile -ExecutionPolicy Bypass -File .\win-sweep.ps1 -Mode TempClean -Apply  (Recycle Bin default), or let the Visual Studio Installer finish and reboot.'
    }
    $alert = ''
    if ($warn) { $alert = 'REPEATED_EXTRACTION' }
    return [pscustomobject]@{
        temp_root = $TempRootPath; folder_count = $arr.Count; bytes = $vsBytes
        gib = [math]::Round(([double]$vsBytes / 1GB), 4); limit_gib = [double]$LimitGiB
        repeated = [bool]($arr.Count -ge 2); warn = $warn; alert = $alert
        folders = $arr; cause = $cause; recommendation = $rec
    }
}

function Get-HygieneScheduledTaskScript {
    # Text only. win-sweep never registers this task - the owner pastes the schtasks line.
    $lines = @(
        '# win-sweep v0.4 opt-in scheduled task script - NOT registered automatically.',
        '# Review it, then register it yourself with the schtasks line below (never by win-sweep):',
        '#   schtasks /Create /TN "WinSweep-Hygiene" /SC WEEKLY /D SUN /ST 12:00 /TR "wscript.exe //B //NoLogo \"<repo>\scripts\hidden-run.vbs\" TempClean -Apply -Quiet" /F',
        '# Remove with: schtasks /Delete /TN "WinSweep-Hygiene" /F',
        '$ErrorActionPreference = "Continue"',
        '$exe = Join-Path $env:SystemRoot "System32\WindowsPowerShell\v1.0\powershell.exe"',
        '$here = Split-Path -Parent $MyInvocation.MyCommand.Path',
        '$script = Join-Path $here "win-sweep.ps1"',
        '& $exe -NoProfile -ExecutionPolicy Bypass -File $script -Mode TempClean -Apply -Quiet',
        '$code = $LASTEXITCODE',
        '& $exe -NoProfile -ExecutionPolicy Bypass -File $script -Mode Hygiene -Quiet',
        'if ($LASTEXITCODE -ne 0 -and $code -eq 0) { $code = $LASTEXITCODE }',
        'exit $code'
    )
    return ($lines -join "`n")
}

function Invoke-Hygiene {
    # WH11: keep ErrorActionPreference Continue here and catch per section.
    $ErrorActionPreference = 'Continue'
    $isDry = $true
    if ($Apply -and (-not $WhatIfPreference)) { $isDry = $false }
    $prefs = $SpotifyPrefsPath
    if ([string]::IsNullOrWhiteSpace($prefs)) {
        $appdata = $env:APPDATA
        if (-not [string]::IsNullOrWhiteSpace($appdata)) { $prefs = Join-Path $appdata 'Spotify\prefs' }
    }
    $spFull = $prefs
    if (-not [string]::IsNullOrWhiteSpace($prefs)) { try { $spFull = [System.IO.Path]::GetFullPath($prefs) } catch { $spFull = $prefs } }
    $spotify = Get-HygieneSpotify -PrefsPath $spFull
    $braveUser = $BraveUserData
    if ([string]::IsNullOrWhiteSpace($braveUser)) {
        $local = $env:LOCALAPPDATA
        if (-not [string]::IsNullOrWhiteSpace($local)) { $braveUser = Join-Path $local 'BraveSoftware\Brave-Browser\User Data\Default' }
    }
    $braveRunning = $false
    try {
        $bp = @(Get-Process -Name 'brave' -ErrorAction SilentlyContinue)
        if ($bp.Count -gt 0) { $braveRunning = $true }
    } catch { $braveRunning = $false }
    $brave = Get-HygieneBraveCache -BraveUser $braveUser -MaxGB ([double]$BraveMaxGB) -Running $braveRunning
    $troot = $TempRoot
    if ([string]::IsNullOrWhiteSpace($troot)) { $troot = $env:TEMP }
    $vs = Get-HygieneVSTemp -TempRootPath $troot -LimitGiB ([double]$VSHygieneGiB)
    $sched = ''
    if ($EmitScheduledTaskScript) { $sched = Get-HygieneScheduledTaskScript }
    $errs = [System.Collections.Generic.List[string]]::new()
    $applied = $false
    if (-not $isDry) {
        $applied = $true
        if ($spotify.exists -and (-not $spotify.ok)) {
            try {
                $bak = Set-HygieneSpotifyPrefs -PrefsPath ([string]$spotify.path)
                $spotify.backup_path = $bak
                $spotify.changed = $true
                $spotify.current = '512'
                $spotify.ok = $true
                $spotify.action = 'applied'
                Write-AuditEntry -Action 'hygiene' -Path ([string]$spotify.path) -Category 'spotify_prefs' -Bytes ([long]0) -Status 'applied' -Reason 'storage.size=512 (bak created)'
            } catch {
                $spotify.action = 'error'
                $errs.Add('spotify prefs: ' + $_.Exception.Message)
                Write-AuditEntry -Action 'hygiene' -Path ([string]$spotify.path) -Category 'spotify_prefs' -Bytes ([long]0) -Status 'failed' -Reason $_.Exception.Message
            }
        }
    } else {
        Write-AuditEntry -Action 'hygiene' -Path ([string]$spotify.path) -Category 'spotify_prefs' -Bytes ([long]0) -Status 'planned' -Reason ([string]$spotify.action)
    }
    $noteTxt = 'DRY-RUN - pass -Apply to set Spotify storage.size=512 after a .bak backup. Brave and VS Temp stay report-only.'
    if ($applied) { $noteTxt = 'APPLIED - Spotify prefs updated after .bak backup (Brave and VS Temp stay report-only).' }
    $result = [pscustomobject]@{
        mode = 'Hygiene'; scanned_at = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
        dry_run = [bool]$isDry; applied = [bool]$applied; read_only = $true
        spotify = $spotify; brave = $brave; vs_temp = $vs
        scheduled_task_script = $sched; errors = $errs.ToArray(); note = $noteTxt
    }
    if ($Json) { Write-Output ($result | ConvertTo-Json -Depth 8); return }
    $label = 'DRY-RUN'
    if ($applied) { $label = 'APPLY' }
    $lines = [System.Collections.Generic.List[string]]::new()
    $lines.Add(('=== win-sweep Hygiene ({0}) ===' -f $label))
    if ($spotify.exists) {
        $state = 'CURRENT ' + [string]$spotify.current + ' -> target 512'
        if ($spotify.current -eq '') { $state = 'CURRENT (missing) -> target 512' }
        if ($spotify.ok) { $state = 'OK (512)' }
        $lines.Add(('Spotify prefs: {0} · {1} · action {2}' -f [string]$spotify.path, $state, [string]$spotify.action))
        if ($spotify.changed) { $lines.Add('  backup: ' + [string]$spotify.backup_path) }
        $lines.Add('  note: ' + [string]$spotify.note)
    } else {
        $spPathTxt = '-'
        if (-not [string]::IsNullOrEmpty([string]$spotify.path)) { $spPathTxt = [string]$spotify.path }
        $lines.Add(('Spotify prefs: not found ({0}) - nothing to check' -f $spPathTxt))
    }
    $b = $brave
    if ($b.exists) {
        $st = 'OK'
        if ($b.warn) { $st = 'SIZE_LIMIT WARNING' }
        $runTxt = 'no'
        if ($b.running) { $runTxt = 'yes' }
        $lines.Add(('Brave Cache: {0:0.000} GB / {1:g} GB limit [{2}] · running Brave: {3}' -f [double]$b.total_gb, [double]$b.limit_gb, $st, $runTxt))
        foreach ($d in @($b.dirs)) {
            $suffix = ''
            if (-not $d.exists) { $suffix = ' (absent)' }
            $lines.Add(('  - {0}: {1} · files {2}{3}' -f [string]$d.name, (Format-ByteSize ([long]$d.bytes)), [int]$d.files, $suffix))
        }
        if (-not [string]::IsNullOrEmpty([string]$b.guidance)) { $lines.Add('  guidance: ' + [string]$b.guidance) }
        $lines.Add('  untouched: ' + (@($b.untouched) -join ', '))
    } else {
        $bpTxt = '-'
        if (-not [string]::IsNullOrEmpty([string]$b.path)) { $bpTxt = [string]$b.path }
        $lines.Add(('Brave Cache: not found ({0})' -f $bpTxt))
    }
    $v = $vs
    $vst = 'OK'
    if ($v.warn) { $vst = 'REPEATED_EXTRACTION SIZE_LIMIT WARNING' }
    $lines.Add(('VS Temp: {0} installer folders · {1:0.000} GiB / {2:g} GiB threshold [{3}]' -f [int]$v.folder_count, [double]$v.gib, [double]$v.limit_gib, $vst))
    if ($v.warn) {
        $lines.Add('  cause: ' + [string]$v.cause)
        $lines.Add('  recommendation: ' + [string]$v.recommendation)
    }
    $lines.Add('Scheduled task script: NOT registered - pass -EmitScheduledTaskScript to print the opt-in script (registration is always manual).')
    if (-not [string]::IsNullOrEmpty($sched)) {
        $lines.Add('--- opt-in scheduled task script (review, then register yourself) ---')
        $lines.Add($sched)
    }
    foreach ($e in @($result.errors)) { $lines.Add('  ! ' + [string]$e) }
    $lines.Add('Audit log: ' + $AuditDir)
    Write-Output ($lines -join "`n")
}

# --- v0.4 RepoAudit (Documents duplicate candidates / protected repos - REPORT ONLY) ---

function Get-RepoBaseName {
    param([string]$Name)
    $n = ([string]$Name).Trim().ToLowerInvariant()
    $pattern = '[-_ ](main|master|lab|dev|backup|copy|old|new|work|test|beta|alpha|v[0-9]+)$'
    $guard = 0
    while (($guard -lt 8) -and ($n.Length -gt 0)) {
        $guard++
        $trimmed = [regex]::Replace($n, $pattern, '')
        if ($trimmed -eq $n) { break }
        $n = $trimmed
    }
    return $n
}

function Get-NormalizedRemote {
    param([string]$Url)
    $u = ([string]$Url).Trim().ToLowerInvariant().TrimEnd('/')
    if ($u.EndsWith('.git')) { $u = $u.Substring(0, $u.Length - 4) }
    return $u
}

function Invoke-RepoAudit {
    # REPORT-ONLY: never deletes, moves or modifies anything. WH11: Continue + per-call capture.
    $ErrorActionPreference = 'Continue'
    $docs = $DocumentsRoot
    if ([string]::IsNullOrWhiteSpace($docs)) { $docs = [Environment]::GetFolderPath('MyDocuments') }
    $docsFull = $docs
    try { $docsFull = [System.IO.Path]::GetFullPath($docs).TrimEnd('\') } catch { }
    $protList = @()
    foreach ($p in @($ProtectedRepo)) { if (-not [string]::IsNullOrWhiteSpace($p)) { $protList += $p.Trim() } }
    $entries = [System.Collections.Generic.List[object]]::new()
    if (-not [string]::IsNullOrWhiteSpace($docsFull) -and (Test-Path -LiteralPath $docsFull -PathType Container)) {
        $dirs = @()
        try { $dirs = @(([System.IO.DirectoryInfo]::new($docsFull)).GetDirectories() | Sort-Object -Property Name) } catch { $dirs = @() }
        foreach ($d in $dirs) {
            if (Test-IsReparse -Entry $d) { continue }
            $isGit = $false
            $origin = ''
            if (Test-Path -LiteralPath (Join-Path $d.FullName '.git')) {
                $isGit = $true
                $r = Invoke-Git -Repo $d.FullName -Arguments @('remote', 'get-url', 'origin')
                if ($r.Ok) { $origin = $r.Out.Trim() }
            }
            $prot = $false
            foreach ($p in $protList) { if ($d.Name.Trim().ToLowerInvariant() -eq $p.ToLowerInvariant()) { $prot = $true } }
            $baseName = Get-RepoBaseName -Name ([string]$d.Name)
            $entries.Add([pscustomobject]@{ name = $d.Name; path = $d.FullName; is_git = $isGit; origin = $origin; protected = $prot; base = $baseName })
        }
    }
    $rows = [System.Collections.Generic.List[object]]::new()
    foreach ($en in $entries) {
        $rows.Add([pscustomobject]@{
            name = [string]$en.name; base = [string]$en.base
            origin_key = (Get-NormalizedRemote -Url ([string]$en.origin)); protected = [bool]$en.protected
        })
    }
    $groups = [System.Collections.Generic.List[object]]::new()
    $dupNames = @{}
    $nameGroups = @($rows.ToArray() | Group-Object -Property base | Sort-Object -Property Name)
    foreach ($grp in $nameGroups) {
        if ([int]$grp.Count -lt 2) { continue }
        $members = @()
        $protMembers = @()
        foreach ($row in @($grp.Group)) {
            $members += [string]$row.name
            if ($row.protected) { $protMembers += [string]$row.name }
            $dupNames[[string]$row.name] = $true
        }
        $groups.Add([pscustomobject]@{ kind = 'SIMILAR_NAME'; key = [string]$grp.Name; members = $members; protected_members = $protMembers; recommendation = 'REPORT-ONLY: review manually; protected main projects are never touched.' })
    }
    $originRows = @($rows.ToArray() | Where-Object { -not [string]::IsNullOrEmpty([string]$_.origin_key) })
    $remoteGroups = @($originRows | Group-Object -Property origin_key | Sort-Object -Property Name)
    foreach ($grp in $remoteGroups) {
        if ([int]$grp.Count -lt 2) { continue }
        $members = @()
        $protMembers = @()
        foreach ($row in @($grp.Group)) {
            $members += [string]$row.name
            if ($row.protected) { $protMembers += [string]$row.name }
            $dupNames[[string]$row.name] = $true
        }
        $groups.Add([pscustomobject]@{ kind = 'SAME_REMOTE'; key = [string]$grp.Name; members = $members; protected_members = $protMembers; recommendation = 'REPORT-ONLY: same git origin; keep one working copy and archive the other yourself.' })
    }
    $result = [pscustomobject]@{
        mode = 'RepoAudit'; read_only = $true; documents_root = $docsFull
        scanned_at = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
        protected_repos = $protList; entries = $entries.ToArray(); groups = $groups.ToArray()
        group_count = $groups.Count; duplicate_candidate_count = $dupNames.Count
        note = 'REPORT-ONLY - RepoAudit never deletes, moves or modifies anything.'
    }
    if ($Json) { Write-Output ($result | ConvertTo-Json -Depth 8); return }
    $lines = [System.Collections.Generic.List[string]]::new()
    $protTxt = '-'
    if ($protList.Count -gt 0) { $protTxt = ($protList -join ', ') }
    $lines.Add(('=== win-sweep RepoAudit === root {0} · folders {1} · duplicate groups {2} · protected {3}' -f $docsFull, @($result.entries).Count, $result.group_count, $protTxt))
    foreach ($en in @($result.entries)) {
        $flags = @()
        if ($en.is_git) { $flags += 'git' }
        if ($en.protected) { $flags += 'PROTECTED' }
        if ($en.origin) { $flags += ('origin ' + [string]$en.origin) }
        $extra = ''
        if ($flags.Count -gt 0) { $extra = ' (' + ($flags -join ' · ') + ')' }
        $lines.Add(('  - {0}{1}' -f [string]$en.name, $extra))
    }
    $lines.Add('Duplicate candidates (report only):')
    if ($groups.Count -eq 0) { $lines.Add('  (none)') }
    foreach ($g in @($result.groups)) {
        $prot = ''
        if (@($g.protected_members).Count -gt 0) { $prot = ' · protected: ' + (@($g.protected_members) -join ', ') }
        $lines.Add(('  [{0}] {1} → {2}{3}' -f [string]$g.kind, [string]$g.key, (@($g.members) -join ', '), $prot))
    }
    $lines.Add('REPORT-ONLY - nothing was deleted or moved.')
    Write-Output ($lines -join "`n")
}

# --- MemoryMonitor v1.2: MemoryTrend + Orphans -----------------------------

function Get-MemoryDetailSample {
    $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
    $bootId = ''
    try { $bootId = $os.LastBootUpTime.ToUniversalTime().ToString('o') } catch { $bootId = '' }
    $totalMb = [double]$os.TotalVisibleMemorySize / 1024.0
    $availableMb = [double]$os.FreePhysicalMemory / 1024.0
    $commitGb = $null; $commitLimitGb = $null; $commitPct = $null
    $paged = 0.0; $nonpaged = 0.0; $standby = 0.0
    $mem = $null
    try { $mem = Get-CimInstance -ClassName Win32_PerfFormattedData_PerfOS_Memory -ErrorAction Stop } catch { $mem = $null }
    if ($null -ne $mem) {
        try { if ($null -ne $mem.AvailableMBytes) { $availableMb = [double]$mem.AvailableMBytes } } catch { }
        try { $commitGb = [math]::Round([double]$mem.CommittedBytes / 1GB, 4) } catch { }
        try { $commitLimitGb = [math]::Round([double]$mem.CommitLimit / 1GB, 4) } catch { }
        try { if ([double]$mem.CommitLimit -gt 0) { $commitPct = [math]::Round(100.0 * [double]$mem.CommittedBytes / [double]$mem.CommitLimit, 2) } } catch { }
        try { $paged = [math]::Round([double]$mem.PoolPagedBytes / 1GB, 4) } catch { }
        try { $nonpaged = [math]::Round([double]$mem.PoolNonpagedBytes / 1GB, 4) } catch { }
        try { $standby = [math]::Round(([double]$mem.StandbyCacheCoreBytes + [double]$mem.StandbyCacheNormalPriorityBytes + [double]$mem.StandbyCacheReserveBytes) / 1GB, 4) } catch { }
    }
    $cpuPct = 0.0
    try {
        $cpu = Get-CimInstance -ClassName Win32_PerfFormattedData_PerfOS_Processor -ErrorAction Stop | Where-Object { $_.Name -eq '_Total' } | Select-Object -First 1
        if ($null -ne $cpu) { $cpuPct = [double]$cpu.PercentProcessorTime }
    } catch { }
    $usedPercent = 0.0
    if ($totalMb -gt 0) { $usedPercent = [math]::Round(100.0 * (1.0 - ($availableMb / $totalMb)), 1) }

    $procs = @(Get-CimInstance -ClassName Win32_Process -Property Name,ProcessId,ParentProcessId,CreationDate,PrivatePageCount,WorkingSetSize,HandleCount,ThreadCount -ErrorAction Stop)
    $groupMap = @{}
    $procList = [System.Collections.Generic.List[object]]::new()
    $keyNames = @('brave', 'codex', 'explorer', 'dwm', 'shellexperiencehost', 'googledrivefs', 'vmmem', 'vmmemwsl', 'crossdeviceservice', 'widgetboard')
    foreach ($p in $procs) {
        $pname = [string]$p.Name
        $nl = $pname.ToLowerInvariant()
        if ($nl.EndsWith('.exe')) { $nl = $nl.Substring(0, $nl.Length - 4) }
        $priv = 0.0; $ws = 0.0; $handles = 0; $threads = 0
        try { $priv = [double]$p.PrivatePageCount } catch { }
        try { $ws = [double]$p.WorkingSetSize } catch { }
        try { $handles = [int]$p.HandleCount } catch { }
        try { $threads = [int]$p.ThreadCount } catch { }
        if ($groupMap.ContainsKey($nl)) {
            $g = $groupMap[$nl]
            $g.count = [int]$g.count + 1
            $g.private_bytes = [double]$g.private_bytes + $priv
            $g.working_set_bytes = [double]$g.working_set_bytes + $ws
            $g.handles = [int]$g.handles + $handles
            $g.threads = [int]$g.threads + $threads
        } else {
            $groupMap[$nl] = [pscustomobject]@{ name = $nl; count = 1; private_bytes = $priv; working_set_bytes = $ws; handles = $handles; threads = $threads }
        }
        $keep = $false
        if ($priv -ge (100 * 1MB)) { $keep = $true }
        if ($keyNames -contains $nl) { $keep = $true }
        if ($nl.StartsWith('stockfish')) { $keep = $true }
        if ($keep) {
            $startIso = ''
            try { if ($null -ne $p.CreationDate) { $startIso = $p.CreationDate.ToUniversalTime().ToString('o') } } catch { }
            $ident = ('{0}|{1}' -f [int]$p.ProcessId, $startIso)
            $procList.Add([pscustomobject]@{
                identity = $ident; pid = [int]$p.ProcessId; ppid = [int]$p.ParentProcessId; start = $startIso
                name = $nl; private_gib = [math]::Round($priv / 1GB, 4); working_set_gib = [math]::Round($ws / 1GB, 4)
                handles = $handles; threads = $threads
            })
        }
    }
    $groups = [System.Collections.Generic.List[object]]::new()
    foreach ($kv in $groupMap.Values) {
        $groups.Add([pscustomobject]@{
            name = $kv.name; count = [int]$kv.count
            private_gib = [math]::Round([double]$kv.private_bytes / 1GB, 4)
            working_set_gib = [math]::Round([double]$kv.working_set_bytes / 1GB, 4)
            handles = [int]$kv.handles; threads = [int]$kv.threads
        })
    }
    $groupsArr = @($groups | Sort-Object @{ Expression = { $_.private_gib }; Descending = $true }, @{ Expression = { $_.name }; Ascending = $true } | Select-Object -First 30)
    $procArr = @($procList | Sort-Object @{ Expression = { $_.private_gib }; Descending = $true }, @{ Expression = { $_.identity }; Ascending = $true } | Select-Object -First 60)
    return [pscustomobject]@{
        time = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
        boot_id = $bootId
        used_percent = $usedPercent
        available_gib = [math]::Round($availableMb / 1024.0, 4)
        physical_gib = [math]::Round($totalMb / 1024.0, 4)
        commit_gib = $commitGb
        commit_limit_gib = $commitLimitGb
        commit_percent = $commitPct
        paged_gib = $paged
        nonpaged_gib = $nonpaged
        standby_gib = $standby
        cpu_percent = $cpuPct
        process_count = $procs.Count
        groups = $groupsArr
        processes = $procArr
    }
}

function Get-MemoryTrendRows {
    # $Samples: boot-session samples in time order; $Field: 'groups' or 'processes'
    param($Samples, [string]$Field)
    $acc = [ordered]@{}
    foreach ($s in $Samples) {
        $items = $s.$Field
        if ($null -eq $items) { continue }
        foreach ($it in @($items)) {
            if ($null -eq $it) { continue }
            if ($Field -eq 'processes') { $key = [string]$it.identity } else { $key = ([string]$it.name).ToLowerInvariant() }
            if (-not $acc.Contains($key)) { $acc[$key] = [System.Collections.Generic.List[object]]::new() }
            $acc[$key].Add([pscustomobject]@{ sample = $s; item = $it })
        }
    }
    $rows = [System.Collections.Generic.List[object]]::new()
    $alerts = [System.Collections.Generic.List[object]]::new()
    foreach ($key in @($acc.Keys)) {
        $seq = $acc[$key]
        if ($seq.Count -lt 2) { continue }
        $first = $seq[0]
        $last = $seq[$seq.Count - 1]
        $fg = [double]$first.item.private_gib
        $lg = [double]$last.item.private_gib
        $minG = $fg; $maxG = $fg
        foreach ($x in $seq) {
            $v = [double]$x.item.private_gib
            if ($v -lt $minG) { $minG = $v }
            if ($v -gt $maxG) { $maxG = $v }
        }
        $firstCount = 1
        $lastCount = 1
        if ($Field -eq 'groups') { $firstCount = [int]$first.item.count; $lastCount = [int]$last.item.count }
        $row = [pscustomobject]@{
            name = $key
            samples = $seq.Count
            first_gib = [math]::Round($fg, 4)
            last_gib = [math]::Round($lg, 4)
            delta_gib = [math]::Round($lg - $fg, 4)
            min_gib = [math]::Round($minG, 4)
            max_gib = [math]::Round($maxG, 4)
            first_count = $firstCount
            last_count = $lastCount
        }
        if ($Field -eq 'processes') {
            $row | Add-Member -NotePropertyName identity -NotePropertyValue $key
            $row | Add-Member -NotePropertyName pid -NotePropertyValue $last.item.pid
            $row | Add-Member -NotePropertyName start -NotePropertyValue ([string]$last.item.start)
        }
        $rows.Add($row)
        if ($Field -eq 'groups') {
            $t1 = $null; $t2 = $null
            try { $t1 = [datetimeoffset]::Parse([string]$first.sample.time).UtcDateTime } catch { $t1 = $null }
            try { $t2 = [datetimeoffset]::Parse([string]$last.sample.time).UtcDateTime } catch { $t2 = $null }
            if ($null -ne $t1 -and $null -ne $t2) {
                $hours = ($t2 - $t1).TotalHours
                if ($hours -ge 0.05) {
                    $dh = [int]$last.item.handles - [int]$first.item.handles
                    $dt = [int]$last.item.threads - [int]$first.item.threads
                    if (($dh / $hours) -ge 1000.0) {
                        $alerts.Add([pscustomobject]@{ type = 'HANDLE_GROWTH'; name = $key; message = ('+{0} handles over {1:0.00}h ({2:0}/h >= 1000/h)' -f $dh, $hours, ($dh / $hours)) })
                    }
                    if (($dt / $hours) -ge 100.0) {
                        $alerts.Add([pscustomobject]@{ type = 'THREAD_GROWTH'; name = $key; message = ('+{0} threads over {1:0.00}h ({2:0}/h >= 100/h)' -f $dt, $hours, ($dt / $hours)) })
                    }
                }
            }
        }
    }
    $sorted = @($rows | Sort-Object @{ Expression = { $_.delta_gib }; Descending = $true }, @{ Expression = { $_.last_gib }; Descending = $true }, @{ Expression = { $_.name }; Ascending = $true })
    return [pscustomobject]@{ rows = $sorted; alerts = $alerts.ToArray() }
}

function Invoke-MemoryTrend {
    $samplesPath = [System.IO.Path]::Combine($MonitorDir, 'memory-samples.jsonl')
    $statusPath = [System.IO.Path]::Combine($MonitorDir, 'memory-status.json')
    $sample = Get-MemoryDetailSample
    $records = Read-JsonlObjects -Path $samplesPath
    $cutoffUtc = (Get-Date).ToUniversalTime().AddDays(-[double]$MemoryRetentionDays)
    $kept = [System.Collections.Generic.List[object]]::new()
    foreach ($rec in $records) {
        $tval = $null
        try { $tval = [datetimeoffset]::Parse([string]$rec.time).UtcDateTime } catch { $tval = $null }
        if ($null -eq $tval -or $tval -ge $cutoffUtc) { $kept.Add($rec) }
    }
    $kept.Add($sample)
    $lines = [System.Collections.Generic.List[string]]::new()
    foreach ($rec in $kept) { $lines.Add(($rec | ConvertTo-Json -Depth 7 -Compress)) }
    Write-TextFileAtomic -Path $samplesPath -Text (($lines -join "`n") + "`n") -Encoding $script:Utf8NoBom

    # boot-session baseline: only samples of the same boot as the newest sample
    $session = [System.Collections.Generic.List[object]]::new()
    foreach ($rec in $kept) {
        if ([string]$rec.boot_id -eq [string]$sample.boot_id) { $session.Add($rec) }
    }
    $groupRes = Get-MemoryTrendRows -Samples $session -Field 'groups'
    $procRes = Get-MemoryTrendRows -Samples $session -Field 'processes'
    $procTop = @($procRes.rows | Select-Object -First 20)

    # high-memory (>= HighMemoryPercent) cause report
    $hiCount = 0
    $peak = $null
    foreach ($s in $session) {
        $u = [double]$s.used_percent
        if ($u -ge $HighMemoryPercent) { $hiCount++ }
        if ($null -eq $peak -or $u -gt [double]$peak.used_percent) { $peak = $s }
    }
    $peakGroups = [System.Collections.Generic.List[object]]::new()
    if ($null -ne $peak -and $null -ne $peak.groups) {
        foreach ($g in @($peak.groups | Select-Object -First 5)) {
            $peakGroups.Add([pscustomobject]@{ name = $g.name; private_gib = [double]$g.private_gib; count = [int]$g.count })
        }
    }
    $hiPct = 0.0
    if ($session.Count -gt 0) { $hiPct = [math]::Round(100.0 * $hiCount / $session.Count, 2) }
    $peakPct = 0.0
    $peakTime = $null
    if ($null -ne $peak) { $peakPct = [double]$peak.used_percent; $peakTime = $peak.time }
    $highMemory = [pscustomobject]@{
        threshold_percent = [double]$HighMemoryPercent
        count = $hiCount
        percent_of_samples = $hiPct
        peak_time = $peakTime
        peak_used_percent = $peakPct
        peak_top_groups = $peakGroups.ToArray()
    }
    $allAlerts = [System.Collections.Generic.List[object]]::new()
    foreach ($a in @($groupRes.alerts)) { $allAlerts.Add($a) }
    $analysis = [pscustomobject]@{
        boot_id = $sample.boot_id
        sample_count = $session.Count
        first_time = $(if ($session.Count -gt 0) { $session[0].time } else { $null })
        last_time = $(if ($session.Count -gt 0) { $session[$session.Count - 1].time } else { $null })
        last_used_percent = [double]$sample.used_percent
        last_commit_percent = $(if ($null -ne $sample.commit_percent) { [double]$sample.commit_percent } else { 0.0 })
        groups = $groupRes.rows
        processes = $procTop
        alerts = $allAlerts.ToArray()
        high_memory = $highMemory
        read_only = $true
    }
    $status = [pscustomobject]@{
        time = $sample.time; boot_id = $sample.boot_id; status = 'OK'; sample_count = $session.Count
        used_percent = [double]$sample.used_percent; commit_percent = $sample.commit_percent
        process_count = [int]$sample.process_count; alerts = $allAlerts.Count
    }
    Write-TextFileAtomic -Path $statusPath -Text ($status | ConvertTo-Json -Depth 4) -Encoding $script:Utf8NoBom

    if ($Json) {
        $payload = [pscustomobject]@{
            sample = [pscustomobject]@{ added = 1; boot_id = $sample.boot_id; time = $sample.time; used_percent = [double]$sample.used_percent; process_count = [int]$sample.process_count }
            analysis = $analysis
        }
        Write-Output ($payload | ConvertTo-Json -Depth 7)
        return
    }
    if ($Quiet) { return }

    $out = [System.Collections.Generic.List[string]]::new()
    $bootShort = ([string]$sample.boot_id)
    if ($bootShort.Length -gt 19) { $bootShort = $bootShort.Substring(0, 19) }
    $out.Add(('=== win-sweep MemoryTrend [boot {0}] samples {1} · {2} -> {3} ===' -f $bootShort, $session.Count, $analysis.first_time, $analysis.last_time))
    $out.Add(('RAM: last {0:0.0}% · commit {1:0.0}% · samples >= {2:0}%: {3} ({4:0.0}%)' -f [double]$sample.used_percent, [double]$analysis.last_commit_percent, [double]$HighMemoryPercent, $hiCount, $hiPct))
    $out.Add('')
    $out.Add('===== GROUP MEMORY TREND (current boot session) =====')
    $out.Add(('{0,-18} {1,7} {2,9} {3,9} {4,9} {5,8} {6,8} {7,10} {8,9}' -f 'Name', 'Samples', 'FirstGiB', 'LastGiB', 'DeltaGiB', 'MinGiB', 'MaxGiB', 'FirstCount', 'LastCount'))
    foreach ($g in $groupRes.rows) {
        $out.Add(('{0,-18} {1,7} {2,9:0.0000} {3,9:0.0000} {4,9:+0.0000;-0.0000} {5,8:0.0000} {6,8:0.0000} {7,10} {8,9}' -f $g.name, $g.samples, $g.first_gib, $g.last_gib, $g.delta_gib, $g.min_gib, $g.max_gib, $g.first_count, $g.last_count))
    }
    if (@($groupRes.rows).Count -eq 0) { $out.Add('  (no group has two samples in this boot session yet)') }
    if ($procTop.Count -gt 0) {
        $out.Add('')
        $out.Add('===== PROCESS IDENTITY TREND (pid + start time) =====')
        foreach ($p in $procTop) {
            $out.Add(('  {0,-16} pid {1,6} samples {2,3}  {3:0.000} -> {4:0.000} GiB ({5:+0.000;-0.000})' -f $p.name, $p.pid, $p.samples, $p.first_gib, $p.last_gib, $p.delta_gib))
        }
    }
    if ($allAlerts.Count -gt 0) {
        $out.Add('')
        foreach ($a in $allAlerts) { $out.Add(('  ! {0}: {1} - {2}' -f $a.type, $a.name, $a.message)) }
    }
    if ($peakGroups.Count -gt 0) {
        $out.Add('')
        $out.Add(('===== HIGH-MEMORY CAUSE (peak {0:0.0}% at {1}) =====' -f $peakPct, $peakTime))
        foreach ($g in $peakGroups) { $out.Add(('  {0,-18} private {1:0.00} GiB  ({2} procs)' -f $g.name, $g.private_gib, $g.count)) }
    }
    if ($hiCount -gt 0) { $out.Add('  -> Mem Reduct trims working sets; commit and private bytes stay. Fix the process group above, not the counter.') }
    if ($session.Count -lt 2) { $out.Add('  -> Only one sample in this boot session - trend needs at least two samples (5-minute cadence recommended).') }
    $out.Add('Read-only: no process is terminated and no memory is forcibly cleaned.')
    Write-Output ($out -join "`n")
}

function Invoke-Orphans {
    $procs = @(Get-CimInstance -ClassName Win32_Process -Property Name,ProcessId,ParentProcessId,CreationDate,PrivatePageCount -ErrorAction Stop)
    $pidSet = @{}
    foreach ($p in $procs) { $pidSet[[int]$p.ProcessId] = $true }
    $orphans = [System.Collections.Generic.List[object]]::new()
    $stockfish = [System.Collections.Generic.List[object]]::new()
    foreach ($p in $procs) {
        $procId = [int]$p.ProcessId
        $ppid = [int]$p.ParentProcessId
        if ($ppid -le 0 -or $ppid -eq $procId) { continue }
        if ($pidSet.ContainsKey($ppid)) { continue }
        $name = [string]$p.Name
        $priv = 0.0
        try { $priv = [double]$p.PrivatePageCount } catch { $priv = 0.0 }
        $prio = 'NORMAL'
        if ($name.ToLowerInvariant().StartsWith('stockfish')) { $prio = 'HIGH' }
        $start = ''
        try { if ($null -ne $p.CreationDate) { $start = $p.CreationDate.ToUniversalTime().ToString('o') } } catch { }
        $row = [pscustomobject]@{ pid = $procId; ppid = $ppid; name = $name; start = $start; private_mib = [math]::Round($priv / 1MB, 1); priority = $prio }
        $orphans.Add($row)
        if ($prio -eq 'HIGH') { $stockfish.Add($row) }
    }
    $sortedOrphans = @($orphans | Sort-Object @{ Expression = { if ($_.priority -eq 'HIGH') { 0 } else { 1 } }; Ascending = $true }, @{ Expression = { $_.private_mib }; Descending = $true }, @{ Expression = { $_.pid }; Ascending = $true })
    $result = [pscustomobject]@{
        processes_scanned = $procs.Count
        orphans = $sortedOrphans
        stockfish_flagged = $stockfish.ToArray()
        report_only = $true
        note = 'Report only - no process is terminated. Windows reuses PIDs; confirm start times before acting.'
    }
    if ($Json) { Write-Output ($result | ConvertTo-Json -Depth 5); return }
    $lines = [System.Collections.Generic.List[string]]::new()
    $lines.Add(('=== win-sweep Orphans (report only) === scanned {0} processes · orphans {1} · stockfish flagged {2}' -f $procs.Count, $sortedOrphans.Count, $stockfish.Count))
    foreach ($o in $sortedOrphans) {
        $lines.Add(('  [{0}] {1} pid {2} (dead parent {3}) · private {4:0.0} MiB · started {5}' -f $o.priority, $o.name, $o.pid, $o.ppid, [double]$o.private_mib, $o.start))
    }
    if ($sortedOrphans.Count -eq 0) { $lines.Add('  no orphan processes found.') }
    $lines.Add('Report only: win-sweep never kills processes (AutoTerminate=false). Close them yourself if you agree.')
    Write-Output ($lines -join "`n")
}

# --- ArchiveVerify (Drive ZIP/SHA-256 round-trip, read-only) ----------------

function Invoke-ArchiveVerify {
    $checks = [System.Collections.Generic.List[object]]::new()
    $addCheck = {
        param([string]$Name, $Ok, [string]$Detail)
        $st = 'INFO'
        if ($null -ne $Ok) { if ([bool]$Ok) { $st = 'PASS' } else { $st = 'FAIL' } }
        $checks.Add([pscustomobject]@{ name = $Name; status = $st; detail = $Detail })
    }
    $bundle = $ArchiveDir
    if (-not [string]::IsNullOrWhiteSpace($bundle)) { try { $bundle = Get-FullPath $bundle } catch { } }
    if ([string]::IsNullOrWhiteSpace($bundle) -or -not (Test-Path -LiteralPath $bundle -PathType Container)) {
        & $addCheck 'BUNDLE' $false ('bundle directory not found: ' + $bundle)
        return [pscustomobject]@{ ok = $false; bundle = $bundle; drive_dir = $null; checks = $checks.ToArray(); summary = 'ARCHIVE_VERIFY: FAIL'; files_verified = 0; drive_ok = $null; read_only = $true }
    }

    $archives = @(Get-ChildItem -LiteralPath $bundle -File -ErrorAction SilentlyContinue | Where-Object { $_.Extension -eq '.zip' -or $_.Name.ToLowerInvariant().EndsWith('.tar.gz') } | Sort-Object Name)
    $archiveNames = @($archives | ForEach-Object { $_.Name })
    & $addCheck 'ARCHIVE_PRESENT' ($archives.Count -ge 1) ($(if ($archiveNames.Count -gt 0) { $archiveNames -join ', ' } else { 'no *.zip / *.tar.gz archive in bundle' }))

    $shaTxt = [System.IO.Path]::Combine($bundle, 'SHA256.txt')
    $manifestCsv = [System.IO.Path]::Combine($bundle, 'FileManifest-SHA256.csv')
    $hasSha = Test-Path -LiteralPath $shaTxt -PathType Leaf
    $hasManifest = Test-Path -LiteralPath $manifestCsv -PathType Leaf
    & $addCheck 'SHA256.txt' $hasSha ('SHA256.txt present' )
    & $addCheck 'FileManifest-SHA256.csv' $hasManifest ('manifest present')
    $archivedPathsTxt = [System.IO.Path]::Combine($bundle, 'ArchivedPaths.txt')
    if (Test-Path -LiteralPath $archivedPathsTxt -PathType Leaf) { & $addCheck 'ArchivedPaths.txt' $true 'present' }
    else { & $addCheck 'ArchivedPaths.txt' $null 'optional file missing' }

    $expected = @{}
    if ($hasSha) {
        $badLines = [System.Collections.Generic.List[string]]::new()
        foreach ($line in @(Get-Content -LiteralPath $shaTxt -Encoding UTF8 -ErrorAction SilentlyContinue)) {
            $s = ([string]$line).Trim()
            if ($s.Length -eq 0) { continue }
            $parts = ($s -replace '\*', ' ') -split '\s+', 2
            if ($parts.Count -eq 2 -and $parts[0] -match '^[0-9A-Fa-f]{64}$') {
                $expected[$parts[1].Trim()] = $parts[0].ToUpperInvariant()
            } else {
                $badLines.Add($s)
            }
        }
        & $addCheck 'SHA256_TXT_FORMAT' ($badLines.Count -eq 0) ($(if ($badLines.Count -eq 0) { "every line is '<64-hex>  <filename>'" } else { 'malformed lines: ' + (($badLines | Select-Object -First 2) -join ' | ') }))
        $listedMissing = @($expected.Keys | Where-Object { -not (Test-Path -LiteralPath ([System.IO.Path]::Combine($bundle, $_)) -PathType Leaf) })
        & $addCheck 'SHA256_TXT_FILES' ($listedMissing.Count -eq 0) ($(if ($listedMissing.Count -eq 0) { 'all listed files exist' } else { 'listed but missing: ' + (($listedMissing | Select-Object -First 3) -join ', ') }))
    }

    $manifest = @()
    if ($hasManifest) {
        $manifestRaw = @(Get-Content -LiteralPath $manifestCsv -Encoding UTF8 -ErrorAction SilentlyContinue)
        if ($manifestRaw.Count -gt 0) {
            $parsed = @($manifestRaw | ConvertFrom-Csv)
            $manifest = @($parsed | Where-Object { $null -ne $_ -and -not [string]::IsNullOrWhiteSpace([string]$_.RelativePath) })
        }
    }
    $manifestFiles = @{}
    foreach ($m in $manifest) {
        $kind = [string]$m.Kind
        if ($kind.ToLowerInvariant() -eq 'directory') { continue }
        $rel = ([string]$m.RelativePath).Trim().Replace('\', '/')
        $manifestFiles[$rel] = $m
    }

    $filesVerified = 0
    Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction SilentlyContinue
    foreach ($arc in $archives) {
        $base = $arc.Name
        $actualHash = ''
        try { $actualHash = (Get-FileHash -LiteralPath $arc.FullName -Algorithm SHA256).Hash.ToUpperInvariant() } catch { $actualHash = '' }
        $wantHash = $null
        if ($expected.ContainsKey($base)) { $wantHash = [string]$expected[$base] }
        $arcOk = ($null -ne $wantHash -and $wantHash -eq $actualHash)
        & $addCheck ('ARCHIVE_SHA256[' + $base + ']') $arcOk ('sha256 ' + $actualHash + $(if ($null -ne $wantHash) { ' vs SHA256.txt ' + $wantHash } else { ' (not listed in SHA256.txt)' }))

        $memberHash = @{}
        $memberSize = @{}
        if ($base.ToLowerInvariant().EndsWith('.zip')) {
            try {
                $zip = [System.IO.Compression.ZipFile]::OpenRead($arc.FullName)
            } catch {
                & $addCheck ('ZIP_OPEN[' + $base + ']') $false ('cannot open zip: ' + $_.Exception.Message)
                $zip = $null
            }
            if ($null -ne $zip) {
                try {
                    $entryCount = 0
                    foreach ($en in $zip.Entries) {
                        if ([string]::IsNullOrEmpty($en.Name)) { continue }   # directory entry
                        $rel = $en.FullName.Replace('\', '/')
                        $entryCount++
                        $stream = $en.Open()
                        try {
                            $sha = [System.Security.Cryptography.SHA256]::Create()
                            try {
                                $hashBytes = $sha.ComputeHash($stream)
                                $hex = ([System.BitConverter]::ToString($hashBytes) -replace '-', '')
                            } finally { $sha.Dispose() }
                        } finally { $stream.Dispose() }
                        $memberHash[$rel] = $hex
                        $memberSize[$rel] = [long]$en.Length
                    }
                    & $addCheck ('ZIP_OPEN[' + $base + ']') $true ('zip opened; ' + $entryCount + ' file entries hashed')
                } catch {
                    & $addCheck ('ZIP_OPEN[' + $base + ']') $false ('zip read failed: ' + $_.Exception.Message)
                } finally {
                    $zip.Dispose()
                }
            }
            if ($hasManifest -and $memberHash.Count -gt 0) {
                $missing = [System.Collections.Generic.List[string]]::new()
                $mismatched = [System.Collections.Generic.List[string]]::new()
                $sizeBad = [System.Collections.Generic.List[string]]::new()
                foreach ($rel in @($manifestFiles.Keys)) {
                    if (-not $memberHash.ContainsKey($rel)) { $missing.Add($rel); continue }
                    $m = $manifestFiles[$rel]
                    $mSha = ([string]$m.SHA256).Trim().ToUpperInvariant()
                    if (-not [string]::IsNullOrEmpty($mSha) -and $memberHash[$rel] -ne $mSha) { $mismatched.Add($rel) }
                    $mBytes = 0L
                    try { $mBytes = [long]$m.Bytes } catch { $mBytes = 0L }
                    if ($mBytes -gt 0 -and $memberSize[$rel] -ne $mBytes) { $sizeBad.Add($rel) }
                }
                $extra = [System.Collections.Generic.List[string]]::new()
                foreach ($rel in @($memberHash.Keys)) { if (-not $manifestFiles.ContainsKey($rel)) { $extra.Add($rel) } }
                & $addCheck ('MANIFEST_FILES[' + $base + ']') ($missing.Count -eq 0) ('{0} manifest files, missing {1}{2}' -f $manifestFiles.Count, $missing.Count, $(if ($missing.Count -gt 0) { ': ' + (($missing | Select-Object -First 3) -join ', ') } else { '' }))
                & $addCheck ('SHA256_ROUNDTRIP[' + $base + ']') ($mismatched.Count -eq 0) ('mismatched {0}{1}' -f $mismatched.Count, $(if ($mismatched.Count -gt 0) { ': ' + (($mismatched | Select-Object -First 3) -join ', ') } else { ' (every file hash matches the manifest)' }))
                & $addCheck ('BYTES_ROUNDTRIP[' + $base + ']') ($sizeBad.Count -eq 0) ('size mismatches {0}' -f $sizeBad.Count)
                & $addCheck ('MANIFEST_EXTRA[' + $base + ']') ($extra.Count -eq 0) ('extra members not in manifest: {0}' -f $extra.Count)
                $filesVerified += ($manifestFiles.Count - $missing.Count)
            }
        } else {
            $tarCmd = Get-Command -Name 'tar.exe' -ErrorAction SilentlyContinue
            if ($null -ne $tarCmd) {
                $names = @(& tar.exe -tzf $arc.FullName 2>$null)
                & $addCheck ('TAR_MEMBERS[' + $base + ']') $null ('{0} entries listed (tar.gz: archive hash verified; member hashes are checked by cleaner_core.py archive-verify)' -f $names.Count)
            } else {
                & $addCheck ('TAR_MEMBERS[' + $base + ']') $null 'tar.exe unavailable - tar.gz archive hash only'
            }
        }
    }

    $driveOk = $null
    if (-not [string]::IsNullOrWhiteSpace($DriveDir)) {
        $drive = $DriveDir
        try { $drive = Get-FullPath $drive } catch { }
        if (-not (Test-Path -LiteralPath $drive -PathType Container)) {
            $driveOk = $false
            & $addCheck 'DRIVE_COPY' $false ('drive directory not found: ' + $drive)
        } else {
            $mismatches = [System.Collections.Generic.List[string]]::new()
            $compared = 0
            $bundleLen = $bundle.TrimEnd('\').Length
            foreach ($f in @(Get-ChildItem -LiteralPath $bundle -Recurse -File -Force -ErrorAction SilentlyContinue)) {
                $rel = $f.FullName.Substring($bundleLen + 1).Replace('\', '/')
                $other = [System.IO.Path]::Combine($drive, $rel.Replace('/', '\'))
                if (-not (Test-Path -LiteralPath $other -PathType Leaf)) { $mismatches.Add('missing in drive: ' + $rel); continue }
                $otherItem = Get-Item -LiteralPath $other -Force
                if ([long]$otherItem.Length -ne [long]$f.Length) { $mismatches.Add('size mismatch: ' + $rel); continue }
                $h1 = (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256).Hash
                $h2 = (Get-FileHash -LiteralPath $other -Algorithm SHA256).Hash
                if ($h1 -ne $h2) { $mismatches.Add('hash mismatch: ' + $rel); continue }
                $compared++
            }
            $driveOk = ($mismatches.Count -eq 0)
            & $addCheck 'DRIVE_COPY' $driveOk ('{0} files identical{1}' -f $compared, $(if ($mismatches.Count -gt 0) { '; ' + $mismatches.Count + ' problems: ' + (($mismatches | Select-Object -First 3) -join ', ') } else { ' in ' + $drive }))
        }
    }

    $ok = $true
    foreach ($c in $checks) { if ($c.status -eq 'FAIL') { $ok = $false } }
    $result = [pscustomobject]@{
        ok = $ok
        bundle = $bundle
        drive_dir = $(if ([string]::IsNullOrWhiteSpace($DriveDir)) { $null } else { $DriveDir })
        checks = $checks.ToArray()
        summary = $(if ($ok) { 'ARCHIVE_VERIFY: PASS' } else { 'ARCHIVE_VERIFY: FAIL' })
        files_verified = $filesVerified
        drive_ok = $driveOk
        read_only = $true
    }
    return $result
}

function Get-ArchiveVerifyReportText {
    param($Result)
    $lines = [System.Collections.Generic.List[string]]::new()
    $lines.Add(('=== win-sweep ArchiveVerify (read-only) === ' + [string]$Result.bundle))
    foreach ($c in @($Result.checks)) { $lines.Add(('[{0}] {1} · {2}' -f $c.status, $c.name, $c.detail)) }
    $lines.Add(('Files verified inside archives: {0}' -f $Result.files_verified))
    if ($null -ne $Result.drive_ok) { $lines.Add(('DRIVE_COPY: ' + $(if ($Result.drive_ok) { 'PASS' } else { 'FAIL' }))) }
    $lines.Add([string]$Result.summary)
    $lines.Add('No files were modified or deleted (read-only).')
    return ($lines -join "`n")
}

# --- hidden scheduled-task wrapper (opt-in only, never auto-registered) -----

function Get-WinSweepTaskPlan {
    param([string]$TaskName, [string]$ModeName, [string]$Trigger)
    $scriptPath = $PSCommandPath
    $rootDir = Split-Path -Parent $scriptPath
    $vbs = [System.IO.Path]::Combine($rootDir, 'scripts\hidden-run.vbs')
    $wscript = [System.IO.Path]::Combine($env:SystemRoot, 'System32\wscript.exe')
    $arguments = ('//B //NoLogo "{0}" {1} -Quiet' -f $vbs, $ModeName)
    $schtasks = ('schtasks /Create /TN "{0}" /TR "{1} {2}" /SC {3} /F' -f $TaskName, $wscript, $arguments, $Trigger)
    return [pscustomobject]@{
        TaskName = $TaskName; Mode = $ModeName; Trigger = $Trigger
        WScript = $wscript; Arguments = $arguments; Launcher = $vbs
        Schtasks = $schtasks; LogDir = $MonitorDir
    }
}

function Show-WinSweepTaskPlan {
    param($Plan, [string]$TriggerText, [string]$UninstallLine)
    Write-Output ('Task plan (opt-in; nothing is registered unless you run -InstallTask without -WhatIf):')
    Write-Output ('  TaskName : ' + $Plan.TaskName)
    Write-Output ('  Trigger  : ' + $TriggerText)
    Write-Output ('  Action   : wscript.exe ' + $Plan.Arguments + '   (hidden - scripts\hidden-run.vbs)')
    Write-Output ('  Settings : DisallowStartIfOnBatteries, StopIfGoingOnBatteries, StartWhenAvailable, WakeToRun=false, MultipleInstances=IgnoreNew, ExecutionTimeLimit=PT15M')
    Write-Output ('  Logs     : ' + $Plan.LogDir)
    Write-Output ('  schtasks : ' + $Plan.Schtasks)
    Write-Output ('  Uninstall: ' + $UninstallLine)
}

function Install-WinSweepTask {
    param([string]$TaskName, [string]$ModeName, [string]$TriggerText, [string]$ScheduleKind)
    $plan = Get-WinSweepTaskPlan -TaskName $TaskName -ModeName $ModeName -Trigger $ScheduleKind
    $uninstallLine = ('powershell -NoProfile -ExecutionPolicy Bypass -File .\win-sweep.ps1 -Mode ' + $ModeName + ' -UninstallTask   (or: schtasks /Delete /TN "' + $TaskName + '" /F)')
    if ($WhatIfPreference) {
        Show-WinSweepTaskPlan -Plan $plan -TriggerText $TriggerText -UninstallLine $uninstallLine
        return
    }
    if (-not (Test-Path -LiteralPath $plan.Launcher -PathType Leaf)) {
        throw ('hidden launcher not found: ' + $plan.Launcher)
    }
    $action = New-ScheduledTaskAction -Execute $plan.WScript -Argument $plan.Arguments -WorkingDirectory (Split-Path -Parent $PSCommandPath)
    if ($ScheduleKind -eq 'MINUTE5') {
        $trigger = New-ScheduledTaskTrigger -Once -At ((Get-Date).AddMinutes(1)) -RepetitionInterval (New-TimeSpan -Minutes 5)
    } else {
        $trigger = New-ScheduledTaskTrigger -Daily -At '12:00'
    }
    $settings = New-ScheduledTaskSettingsSet -DisallowStartIfOnBatteries -StopIfGoingOnBatteries -StartWhenAvailable -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Minutes 15)
    $principal = New-ScheduledTaskPrincipal -UserId $env:USERNAME -LogonType Interactive -RunLevel Limited
    Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Settings $settings -Principal $principal -Force | Out-Null
    Write-Output ('Registered scheduled task: ' + $TaskName + ' (' + $TriggerText + ')')
    Write-Output ('  Action   : wscript.exe ' + $plan.Arguments)
    Write-Output ('  Logs     : ' + $plan.LogDir)
    Write-Output ('  Uninstall: ' + $uninstallLine)
}

function Uninstall-WinSweepTask {
    param([string]$TaskName, [string]$ModeName)
    $removed = $false
    try {
        Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction Stop
        $removed = $true
    } catch {
        $removed = $false
    }
    if ($removed) { Write-Output ('Removed scheduled task: ' + $TaskName) }
    else { Write-Output ('No scheduled task named ' + $TaskName + ' found (nothing to remove).') }
    Write-Output ('Uninstall line: schtasks /Delete /TN "' + $TaskName + '" /F')
}

function Invoke-StorageMonitorMode {
    if ($UninstallTask) { Uninstall-WinSweepTask -TaskName 'WinSweep-StorageMonitor' -ModeName 'StorageMonitor'; return }
    if ($InstallTask) { Install-WinSweepTask -TaskName 'WinSweep-StorageMonitor' -ModeName 'StorageMonitor' -TriggerText 'daily 12:00' -ScheduleKind 'DAILY'; return }
    Invoke-StorageMonitor
}

function Invoke-MemoryTrendMode {
    if ($UninstallTask) { Uninstall-WinSweepTask -TaskName 'WinSweep-MemoryTrend' -ModeName 'MemoryTrend'; return }
    if ($InstallTask) { Install-WinSweepTask -TaskName 'WinSweep-MemoryTrend' -ModeName 'MemoryTrend' -TriggerText 'every 5 minutes' -ScheduleKind 'MINUTE5'; return }
    Invoke-MemoryTrend
}

function Invoke-ArchiveVerifyMode {
    if ([string]::IsNullOrWhiteSpace($ArchiveDir)) { throw '-Mode ArchiveVerify requires -ArchiveDir <bundle folder>.' }
    $res = Invoke-ArchiveVerify
    if ($Json) { Write-Output ($res | ConvertTo-Json -Depth 5) }
    else { Write-Output (Get-ArchiveVerifyReportText -Result $res) }
    if (-not $res.ok) { exit 2 }
}


# ---------------------------------------------------------------------------
# 8. Mode dispatch
# ---------------------------------------------------------------------------
function Invoke-StatusMode {
    $snap = Get-MemorySnapshot -TopN 5
    $analysis = Resolve-MemoryAlerts -Snap $snap
    $mc = Resolve-MemCheck -Snap (Get-MemCheckSnapshot)
    $disks = @(Get-DiskSummary)
    $highlights = Get-StorageHighlights
    $syncFolder = Find-WorkSyncRoot -Path $WorkRoot
    $syncFolderNote = ''
    if ($null -ne $syncFolder) {
        $syncFolderNote = ('WorkRoot {0} is inside cloud-synced folder {1} ({2}) - .git / target / node_modules / .venv there sync to the cloud; -Mode WorkSweep lists them (report only)' -f $WorkRoot, [string]$syncFolder.root, [string]$syncFolder.marker)
    }
    $last = $null
    $sumFile = [System.IO.Path]::Combine($SnapshotDir, 'last-summary.json')
    if (Test-Path -LiteralPath $sumFile -PathType Leaf) {
        try { $last = Get-Content -LiteralPath $sumFile -Raw -ErrorAction Stop | ConvertFrom-Json } catch { $last = $null }
    }
    if ($Json) {
        $payload = [pscustomobject]@{
            timestamp = (Get-Date).ToString('o')
            memory = $snap
            analysis = $analysis
            memcheck = $mc
            disks = $disks
            highlights = $highlights
            sync_folder = $syncFolder
            sync_folder_note = $syncFolderNote
            last_scan = $last
        }
        Write-Output ($payload | ConvertTo-Json -Depth 7)
        return
    }
    $lines = New-Object 'System.Collections.Generic.List[string]'
    $lines.Add(('=== win-sweep Status [{0}] ===' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss')))
    $memLine = ('Memory: used {0:0} GB / {1:0} GB ({2:0.0}%) · free {3:0} MB' -f ([double]$snap.used_mb / 1024.0), ([double]$snap.total_mb / 1024.0), [double]$snap.used_percent, [double]$snap.free_mb)
    if ($null -ne $snap.commit_mb -and $null -ne $snap.commit_limit_mb -and [double]$snap.commit_limit_mb -gt 0) {
        $memLine += (' · commit {0:0.0}%' -f (([double]$snap.commit_mb / [double]$snap.commit_limit_mb) * 100.0))
    }
    $lines.Add($memLine + ('  [{0}]' -f $analysis.status))
    $lines.Add('Top 12 memory processes (WS MB / private MB / command line):')
    foreach ($mp in @($mc.top_processes)) {
        $lines.Add(('  {0,-22} PID {1,-6} WS {2,8:0} MB · private {3,8:0} MB · {4}' -f [string]$mp.name, [int]$mp.pid, [double]$mp.working_set_mb, [double]$mp.private_mb, [string]$mp.command_line_summary))
    }
    foreach ($ma in @($mc.alerts)) { $lines.Add('  ' + [string]$ma) }
    foreach ($a in @($analysis.alerts)) { $lines.Add('  ! ' + $a) }
    foreach ($k in @($analysis.kernel_compression)) {
        $lines.Add(('  i [Kernel Compression] {0} (PID {1}) {2:0} MB working set (private {3:0} MB) - Windows kernel memory compression (informational, not a runaway process)' -f $k.name, $k.pid, [double]$k.working_set_mb, [double]$k.private_mb))
    }
    foreach ($s in @($analysis.suggestions)) { $lines.Add('  -> ' + $s) }
    $lines.Add('  ' + [string]$mc.note)
    foreach ($d in $disks) {
        $lines.Add(('Disk {0}: free {1:0.0} GB / {2:0.0} GB ({3:0.0}%)' -f $d.drive, [double]$d.free_gb, [double]$d.size_gb, [double]$d.free_percent))
    }
    foreach ($hl in @(Format-StorageHighlightLines -Highlights $highlights)) { $lines.Add([string]$hl) }
    if (-not [string]::IsNullOrEmpty($syncFolderNote)) { $lines.Add('  i [SYNC_FOLDER] ' + $syncFolderNote) }
    if ($null -ne $last) {
        $lines.Add(('Last scan: {0} · total {1} · reclaimable {2} ({3} findings)' -f $last.date, (Format-ByteSize ([long]$last.total_bytes)), (Format-ByteSize ([long]$last.reclaimable_bytes)), [int]$last.findings_count))
    } else {
        $lines.Add('No previous scan - run -Mode Scan first.')
    }
    $lines.Add('Tip: -Mode Scan (growth) · -Mode Clean (dry-run) · -Mode Memory -Top 15 (process detail) · -Mode Watch')
    Write-Output ($lines -join "`n")
}

function Invoke-MemoryMode {
    $snap = Get-MemorySnapshot -TopN $Top
    $analysis = Resolve-MemoryAlerts -Snap $snap
    Write-MemoryReport -Snap $snap -Analysis $analysis -AsJson:$Json
}

function Invoke-ScanMode {
    $scan = Invoke-StorageScan -ScanRoots $Roots -MinAgeH $MinAgeHours -LockFreshM $LockFreshMinutes -SkipGit:$NoGit
    $today = Get-Date -Format 'yyyy-MM-dd'
    $snapFile = [System.IO.Path]::Combine($SnapshotDir, "snapshot-$today.json")
    $prev = $null
    $delta = $null
    # read the previous snapshot before overwriting today's file.
    $prev = Read-PreviousSnapshot -Dir $SnapshotDir -CurrentFile $snapFile
    if ($null -ne $prev) {
        try {
            $prevDirs = ConvertTo-PrevDirHashtable -DirsObject $prev.Data.dirs
            $delta = Compare-SweepSnapshots -PrevData $prev.Data -PrevDirs $prevDirs -Scan $scan -TopN $Top
        } catch {
            Write-Warning ('previous snapshot comparison failed (ignored): ' + $_.Exception.Message)
            $delta = $null
        }
    }
    $saved = Save-SweepSnapshot -Scan $scan
    $highlights = Get-StorageHighlights
    if ($Json) {
        $summaryFindings = @($scan.Findings)
        $payload = [pscustomobject]@{
            snapshot_path = $saved
            delta = $delta
            highlights = $highlights
            scan = [pscustomobject]@{
                scanned_at = (Get-Date).ToString('o')
                roots = @($scan.Roots)
                total_bytes = [long]$scan.TotalBytes
                total_files = [int]$scan.TotalFiles
                scan_seconds = [math]::Round([double]$scan.ScanSeconds, 3)
                findings = $summaryFindings
                errors = @($scan.Errors)
            }
        }
        Write-Output ($payload | ConvertTo-Json -Depth 8 -Compress)
        return
    }
    Write-ScanReport -Scan $scan -Delta $delta -SnapshotFile $saved -TopN $Top -Highlights $highlights
}

function Invoke-CleanMode {
    if ($Permanent -and -not [string]::IsNullOrEmpty($QuarantineDir)) {
        throw '-Permanent and -QuarantineDir cannot be combined.'
    }
    if ($Permanent) {
        if (-not ($Apply -and $Force)) {
            throw 'Permanent delete requires both -Apply and -Force. The default is a Recycle Bin move.'
        }
        if (-not $WhatIfPreference) {
            $answer = Read-Host "Type DELETE to confirm permanent deletion"
            if ($answer -cne 'DELETE') { throw 'Permanent delete cancelled.' }
        }
    }
    if (-not $Json) {
        if ($Apply) {
            Write-Output ('=== win-sweep Clean (APPLY) === scanning {0} root(s)...' -f @($Roots).Count)
        } else {
            Write-Output ('=== win-sweep Clean (DRY-RUN) === scanning {0} root(s)... nothing will be moved.' -f @($Roots).Count)
        }
    }
    $scan = Invoke-StorageScan -ScanRoots $Roots -MinAgeH $MinAgeHours -LockFreshM $LockFreshMinutes -SkipGit:$NoGit
    Invoke-Clean -Scan $scan -Cmdlet $PSCmdlet
}

function Invoke-GenCommandsMode {
    $scan = Invoke-StorageScan -ScanRoots $Roots -MinAgeH $MinAgeHours -LockFreshM $LockFreshMinutes -SkipGit:$NoGit
    Invoke-GenCommands -Scan $scan
}

function Invoke-WatchMode {
    $start = Get-Date
    try {
        while ($true) {
            $snap = Get-MemorySnapshot -TopN 5
            $analysis = Resolve-MemoryAlerts -Snap $snap
            $disks = @(Get-DiskSummary)
            if ($Json) {
                $payload = [pscustomobject]@{ timestamp = (Get-Date).ToString('o'); memory = $snap; analysis = $analysis; disks = $disks }
                Write-Output ($payload | ConvertTo-Json -Depth 6 -Compress)
            } else {
                $cLine = 'n/a'
                if ($null -ne $snap.commit_mb -and $null -ne $snap.commit_limit_mb) {
                    $cLine = ('{0:0.0}/{1:0.0} GB' -f ([double]$snap.commit_mb / 1024.0), ([double]$snap.commit_limit_mb / 1024.0))
                }
                $topNames = @($snap.top_processes | Select-Object -First 3 | ForEach-Object { '{0} {1:0} MB' -f $_.name, [double]$_.working_set_mb }) -join ', '
                $diskPart = ''
                if ($disks.Count -gt 0) { $diskPart = (' | {0} free {1:0.0} GB' -f $disks[0].drive, [double]$disks[0].free_gb) }
                Write-Output ('[{0}] RAM {1:0.0}% (free {2:0.0} GB) | Commit {3} | Top: {4}{5}' -f (Get-Date -Format 'HH:mm:ss'), [double]$snap.used_percent, ([double]$snap.free_mb / 1024.0), $cLine, $topNames, $diskPart)
                foreach ($a in @($analysis.alerts)) { Write-Output ('  ! ' + $a) }
                foreach ($s in @($analysis.suggestions)) { Write-Output ('  -> ' + $s) }
            }
            if ($DurationSec -gt 0 -and ((Get-Date) - $start).TotalSeconds -ge $DurationSec) { break }
            Start-Sleep -Seconds $Interval
        }
    } catch [System.Management.Automation.PipelineStoppedException] {
        # Ctrl+C
    }
}

# ---------------------------------------------------------------------------
# 9. Entry point
# ---------------------------------------------------------------------------
$SnapshotDir = Get-FullPath $SnapshotDir
$AuditDir = Get-FullPath $AuditDir
if (-not [string]::IsNullOrEmpty($QuarantineDir)) { $QuarantineDir = Get-FullPath $QuarantineDir }
if ([string]::IsNullOrWhiteSpace($MonitorDir)) { $MonitorDir = Join-Path $env:LOCALAPPDATA 'WinSweep\monitor' }
$MonitorDir = Get-FullPath $MonitorDir
if (-not [string]::IsNullOrWhiteSpace($ArchiveDir)) { $ArchiveDir = Get-FullPath $ArchiveDir }

# v0.5 opt-in UAC: only an explicit -Elevate relaunches; never automatic.
if ($Elevate) {
    if (-not (Get-IsElevated)) {
        Start-ElevatedSelf
        exit 0
    }
}

switch ($Mode) {
    'Status'      { Invoke-StatusMode }
    'Memory'      { Invoke-MemoryMode }
    'Scan'        { Invoke-ScanMode }
    'Clean'       { Invoke-CleanMode }
    'Watch'       { Invoke-WatchMode }
    'GenCommands' { Invoke-GenCommandsMode }
    'StorageMonitor' { Invoke-StorageMonitorMode }
    'MemoryTrend'    { Invoke-MemoryTrendMode }
    'Orphans'        { Invoke-Orphans }
    'ArchiveVerify'  { Invoke-ArchiveVerifyMode }
    'TempDryRun'     { Invoke-TempDryRun }
    'TempClean'      { Invoke-TempClean }
    'WorkSweep'      { Invoke-WorkSweep }
    'VenvAudit'      { Invoke-VenvAudit }
    'MemCheck'       { Invoke-MemCheckMode }
    'Hygiene'        { Invoke-Hygiene }
    'RepoAudit'      { Invoke-RepoAudit }
    'AgentSessions'  { Invoke-AgentSessionsMode }
    'ClaudeProjects' { $Providers = @('claude'); Invoke-AgentSessionsMode }
}
