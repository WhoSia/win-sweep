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

.PARAMETER WslWarnMB
    vmmemWSL warning threshold (MB). Default 1024.

.PARAMETER WarnFreePercent
    Free RAM warning threshold (%). Default 10.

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
    [ValidateSet('Status', 'Memory', 'Scan', 'Clean', 'Watch', 'GenCommands')]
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

    [int]$MinAgeHours = 24,
    [int]$LockFreshMinutes = 60,
    [int]$Top = 15,
    [int]$Interval = 2,
    [int]$DurationSec = 0,
    [int]$RunawayMB = 2048,
    [int]$WslWarnMB = 1024,
    [double]$WarnFreePercent = 10,

    [string]$SnapshotDir = (Join-Path $env:LOCALAPPDATA 'WinSweep\snapshots'),
    [string]$AuditDir = (Join-Path $env:LOCALAPPDATA 'WinSweep\audit'),
    [string]$QuarantineDir = '',
    [string]$OutFile = ''
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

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
    if ($freePct -lt $WarnFreePercent) {
        $alerts.Add(('LOW_MEMORY: free RAM {0:0.0}% (< {1:g}%), {2:0} MB free' -f $freePct, $WarnFreePercent, [double]$Snap.free_mb))
    }
    foreach ($p in @($Snap.top_processes)) {
        $ws = [double]$p.working_set_mb
        if ($ws -ge [double]$RunawayMB) {
            $alerts.Add(('RUNAWAY_PROCESS: {0} (PID {1}) {2:0} MB' -f $p.name, $p.pid, $ws))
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
    $status = 'OK'
    if ($alerts.Count -gt 0) {
        $hasRunaway = @($alerts | Where-Object { $_ -like 'RUNAWAY*' }).Count -gt 0
        if ($freePct -lt ($WarnFreePercent / 2.0) -or $hasRunaway) { $status = 'CRITICAL' } else { $status = 'WARN' }
    }
    return [pscustomobject]@{
        status = $status
        alerts = @($alerts)
        suggestions = @($suggestions)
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
        $lines.Add(('Commit: {0:0} / {1:0} MB' -f [double]$Snap.commit_mb, [double]$Snap.commit_limit_mb))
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
    foreach ($s in @($Analysis.suggestions)) { $lines.Add('  -> ' + $s) }
    if ($Analysis.alerts.Count -eq 0) { $lines.Add('  no issues.') }
    Write-Output ($lines -join "`n")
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
        Sensitive = $dirSensitive; LockName = $dirLockName; Hold = $dirHold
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
    $tmp = $file + '.tmp'
    [System.IO.File]::WriteAllText($tmp, $json, $script:Utf8NoBom)
    if (Test-Path -LiteralPath $file) { Remove-Item -LiteralPath $file -Force }
    Move-Item -LiteralPath $tmp -Destination $file -Force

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
    [System.IO.File]::WriteAllText($sumFile, ($summary | ConvertTo-Json -Depth 4 -Compress), $script:Utf8NoBom)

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
    param($Scan, $Delta, [string]$SnapshotFile, [int]$TopN)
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
            Write-Output 'No reclaimable candidates (0 B). Nothing was moved. (-Mode Scan shows the full list)'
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
# 8. Mode dispatch
# ---------------------------------------------------------------------------
function Invoke-StatusMode {
    $snap = Get-MemorySnapshot -TopN 5
    $analysis = Resolve-MemoryAlerts -Snap $snap
    $disks = @(Get-DiskSummary)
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
            disks = $disks
            last_scan = $last
        }
        Write-Output ($payload | ConvertTo-Json -Depth 7)
        return
    }
    $lines = New-Object 'System.Collections.Generic.List[string]'
    $lines.Add(('=== win-sweep Status [{0}] ===' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss')))
    $lines.Add(('Memory: used {0:0} GB / {1:0} GB ({2:0.0}%) · free {3:0} MB  [{4}]' -f ([double]$snap.used_mb / 1024.0), ([double]$snap.total_mb / 1024.0), [double]$snap.used_percent, [double]$snap.free_mb, $analysis.status))
    $topParts = @($snap.top_processes | Select-Object -First 4 | ForEach-Object { '{0} {1:0} MB' -f $_.name, [double]$_.working_set_mb })
    if ($topParts.Count -gt 0) { $lines.Add('  Top processes: ' + ($topParts -join ', ')) }
    foreach ($a in @($analysis.alerts)) { $lines.Add('  ! ' + $a) }
    foreach ($s in @($analysis.suggestions)) { $lines.Add('  -> ' + $s) }
    foreach ($d in $disks) {
        $lines.Add(('Disk {0}: free {1:0.0} GB / {2:0.0} GB ({3:0.0}%)' -f $d.drive, [double]$d.free_gb, [double]$d.size_gb, [double]$d.free_percent))
    }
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
    if ($Json) {
        $summaryFindings = @($scan.Findings)
        $payload = [pscustomobject]@{
            snapshot_path = $saved
            delta = $delta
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
    Write-ScanReport -Scan $scan -Delta $delta -SnapshotFile $saved -TopN $Top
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

switch ($Mode) {
    'Status'      { Invoke-StatusMode }
    'Memory'      { Invoke-MemoryMode }
    'Scan'        { Invoke-ScanMode }
    'Clean'       { Invoke-CleanMode }
    'Watch'       { Invoke-WatchMode }
    'GenCommands' { Invoke-GenCommandsMode }
}
