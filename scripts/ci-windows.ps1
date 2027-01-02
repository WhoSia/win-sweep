# =============================================================================
# win-sweep - Windows CI driver (Windows PowerShell 5.1, windows-latest)
# Called by .github/workflows/windows-ci.yml (and runnable by hand):
#   powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\ci-windows.ps1
# Every stage prints STAGE_PASS / STAGE_FAIL; exit code 1 if any stage failed.
# ASCII-only on purpose: Windows PowerShell 5.1 reads BOM-less .ps1 as ANSI.
# =============================================================================

$ErrorActionPreference = 'Stop'
$ScriptDir = $PSScriptRoot
$RepoDir = Split-Path -Parent $ScriptDir
Set-Location -LiteralPath $RepoDir

$script:Failures = 0
$script:Passes = 0

function Invoke-Stage {
    param(
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)][scriptblock]$Body
    )
    Write-Host "::group::$Name"
    try {
        & $Body
        $script:Passes++
        Write-Host "STAGE_PASS: $Name"
    } catch {
        $script:Failures++
        Write-Host "STAGE_FAIL: $Name"
        Write-Host "  message : $($_.Exception.Message)"
        Write-Host "  position: $($_.InvocationInfo.PositionMessage)"
        Write-Host "  stack   : $($_.ScriptStackTrace)"
        Write-Host "  error   : $($_ | Out-String)"
    } finally {
        Write-Host "::endgroup::"
    }
}

function Invoke-NativeCapture {
    # Runs a native command and captures stdout+stderr as text. Windows PowerShell 5.1
    # turns ordinary stderr lines (e.g. unittest '... ok') into NativeCommandError
    # records under $ErrorActionPreference = 'Stop', so relax it locally and always
    # rely on $LASTEXITCODE for success/failure.
    param(
        [Parameter(Mandatory = $true)][string]$Exe,
        [string[]]$Arguments = @()
    )
    $prev = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $out = & $Exe @Arguments 2>&1
        $code = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $prev
    }
    $text = (@($out) | ForEach-Object { "$_" }) -join "`n"
    return [pscustomobject]@{ ExitCode = $code; Text = $text }
}

function Invoke-WinSweep {
    # Runs win-sweep.ps1 in a fresh Windows PowerShell 5.1 process, prints stdout
    # and throws when the exit code is non-zero. Returns the combined text.
    param([string[]]$Arguments = @())
    $exe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $script = Join-Path $RepoDir 'win-sweep.ps1'
    $r = Invoke-NativeCapture -Exe $exe -Arguments (@('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $script) + $Arguments)
    Write-Host $r.Text
    if ($r.ExitCode -ne 0) {
        throw ("win-sweep.ps1 " + ($Arguments -join ' ') + " exited with code $($r.ExitCode)")
    }
    return $r.Text
}

function Assert-Contains {
    param([string]$Text, [string]$Needle)
    if ($Text -notmatch [regex]::Escape($Needle)) {
        throw ("expected output to contain '{0}'" -f $Needle)
    }
}

function Get-WinSweepFunctionScriptBlocks {
    # AST-extracts named function definitions from win-sweep.ps1 and returns them as
    # script blocks. Dot-source them (". $sb") in the stage scope to unit-test pure
    # helpers without running the script entry point.
    param([Parameter(Mandatory = $true)][string[]]$Names)
    $parseTokens = $null
    $parseErrors = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $RepoDir 'win-sweep.ps1'), [ref]$parseTokens, [ref]$parseErrors)
    if ($parseErrors -and @($parseErrors).Count -gt 0) { throw 'win-sweep.ps1 parse errors while extracting helper functions' }
    $defs = @($ast.FindAll({ param($n) ($n -is [System.Management.Automation.Language.FunctionDefinitionAst]) -and ($Names -contains $n.Name) }, $true))
    if ($defs.Count -ne @($Names).Count) { throw ("expected {0} helper definition(s) ({1}), found {2}" -f @($Names).Count, ($Names -join ','), $defs.Count) }
    $blocks = [System.Collections.Generic.List[object]]::new()
    foreach ($d in $defs) { $blocks.Add([scriptblock]::Create($d.Extent.Text)) }
    return $blocks.ToArray()
}

function Invoke-ProcessStartInfo {
    # Runs a native command from one raw command-line string (the way Start-Process
    # passes -ArgumentList) and returns exit code + text. Used to verify the -Elevate
    # relaunch argument string in a child without showing a UAC prompt.
    param(
        [Parameter(Mandatory = $true)][string]$Exe,
        [Parameter(Mandatory = $true)][string]$Arguments
    )
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $Exe
    $psi.Arguments = $Arguments
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.CreateNoWindow = $true
    $proc = [System.Diagnostics.Process]::Start($psi)
    $outText = $proc.StandardOutput.ReadToEnd()
    $errText = $proc.StandardError.ReadToEnd()
    $proc.WaitForExit()
    return [pscustomobject]@{ ExitCode = $proc.ExitCode; Text = $outText; ErrorText = $errText }
}

function Get-DryElevateArgsLine {
    # Pulls the "  args: ..." line printed by the WINSWEEP_ELEVATE_DRY=1 seam.
    param([string]$Text)
    $argsLine = ''
    foreach ($ln in ($Text -split "`n")) {
        if ($ln -match '^\s*args:\s*(.+)$') { $argsLine = $Matches[1].Trim() }
    }
    return $argsLine
}

function New-Fixture {
    # Small aged fixture tree under RUNNER_TEMP: a node_modules with manifest,
    # a __pycache__, a tmp_* folder and a DiagOutputDir bypass 0-byte file.
    $fx = Join-Path $env:RUNNER_TEMP 'winsweep-fixture'
    if (Test-Path -LiteralPath $fx) { Remove-Item -LiteralPath $fx -Recurse -Force }
    New-Item -ItemType Directory -Force -Path (Join-Path $fx 'proj\node_modules\pkg') | Out-Null
    New-Item -ItemType Directory -Force -Path (Join-Path $fx 'cache\__pycache__') | Out-Null
    New-Item -ItemType Directory -Force -Path (Join-Path $fx 'tmp_old') | Out-Null
    New-Item -ItemType Directory -Force -Path (Join-Path $fx 'diag') | Out-Null
    Set-Content -LiteralPath (Join-Path $fx 'proj\package.json') -Value '{"name":"fixture"}' -Encoding Ascii
    Set-Content -LiteralPath (Join-Path $fx 'proj\node_modules\pkg\index.js') -Value 'module.exports = 1;' -Encoding Ascii
    Set-Content -LiteralPath (Join-Path $fx 'cache\__pycache__\a.pyc') -Value 'pyc' -Encoding Ascii
    Set-Content -LiteralPath (Join-Path $fx 'tmp_old\data.txt') -Value 'old scratch' -Encoding Ascii
    # 0-byte, extension-less bypass sentinel (must stay NEVER_TOUCH)
    $sentinel = Join-Path $fx 'diag\DiagOutputDir'
    [System.IO.File]::WriteAllBytes($sentinel, [byte[]]@())
    $when = (Get-Date).AddDays(-3)
    Get-ChildItem -LiteralPath $fx -Recurse -Force | ForEach-Object {
        $_.LastWriteTime = $when
        $_.CreationTime = $when
    }
    (Get-Item -LiteralPath $fx).LastWriteTime = $when
    return $fx
}

function Set-FixtureOld {
    param([string]$Path, [int]$DaysAgo = 30)
    $when = (Get-Date).AddDays(-1 * $DaysAgo)
    Get-Item -LiteralPath $Path -Force | ForEach-Object {
        $_.LastWriteTime = $when
        $_.CreationTime = $when
    }
}

$stateDir = Join-Path $env:RUNNER_TEMP 'winsweep-state'
if (Test-Path -LiteralPath $stateDir) { Remove-Item -LiteralPath $stateDir -Recurse -Force }
$snapDir = Join-Path $stateDir 'snapshots'
$auditDir = Join-Path $stateDir 'audit'
$monitorDir = Join-Path $stateDir 'monitor'
$archiveDir = Join-Path $stateDir 'archive-bundle'
$driveCopyDir = Join-Path $stateDir 'drive-copy'
$tempFixture = Join-Path $stateDir 'temp-fixture'
$claudeHome = Join-Path $stateDir 'agent-claude'
$codexHome = Join-Path $stateDir 'agent-codex'
New-Item -ItemType Directory -Force -Path $stateDir | Out-Null

# -----------------------------------------------------------------------------
# 0. Runtime identity
# -----------------------------------------------------------------------------
Invoke-Stage -Name 'Confirm Windows PowerShell 5.1' -Body {
    $v = $PSVersionTable.PSVersion
    Write-Host ("Driver PSVersion: {0}.{1}.{2}" -f $v.Major, $v.Minor, $v.Build)
    if ($v.Major -ne 5 -or $v.Minor -ne 1) {
        throw "Driver must run on Windows PowerShell 5.1 (got $v)"
    }
    $exe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $child = (& $exe -NoProfile -Command '$PSVersionTable.PSVersion.ToString()' 2>&1 | Out-String).Trim()
    Write-Host "Child PSVersion: $child"
    if ($child -notmatch '^5\.1\.') { throw "Child powershell.exe is not 5.1: $child" }
    # Parse-only check: syntax errors surface here before any mode runs.
    $tokens = $null
    $errors = $null
    [void][System.Management.Automation.Language.Parser]::ParseFile((Join-Path $RepoDir 'win-sweep.ps1'), [ref]$tokens, [ref]$errors)
    if ($errors -and $errors.Count -gt 0) {
        foreach ($e in $errors) { Write-Host ("PARSE_ERROR: {0} (line {1})" -f $e.Message, $e.Extent.StartLineNumber) }
        throw "win-sweep.ps1 has $($errors.Count) parse error(s)"
    }
    Write-Host 'win-sweep.ps1 parse: OK'
}

# -----------------------------------------------------------------------------
# 1. Core modes (v0.1 regression gate)
# -----------------------------------------------------------------------------
Invoke-Stage -Name 'Status' -Body {
    $t = Invoke-WinSweep -Arguments @('-Mode', 'Status', '-SnapshotDir', $snapDir, '-AuditDir', $auditDir)
    Assert-Contains $t 'win-sweep Status'
    Assert-Contains $t 'Memory:'
    Assert-Contains $t 'Disk'
}

Invoke-Stage -Name 'Memory' -Body {
    $t = Invoke-WinSweep -Arguments @('-Mode', 'Memory', '-Top', '10')
    Assert-Contains $t 'win-sweep Memory'
    Assert-Contains $t 'RAM:'
    Assert-Contains $t 'Top processes:'
}

Invoke-Stage -Name 'Memory -Json' -Body {
    $t = Invoke-WinSweep -Arguments @('-Mode', 'Memory', '-Top', '5', '-Json')
    $obj = $t | ConvertFrom-Json
    if ($null -eq $obj.total_mb -or [double]$obj.total_mb -le 0) { throw 'Memory -Json returned no total_mb' }
    if ($null -eq $obj.analysis) { throw 'Memory -Json returned no analysis' }
    Write-Host ("total_mb={0} used_percent={1} status={2}" -f $obj.total_mb, $obj.used_percent, $obj.analysis.status)
}

$fixture = $null
Invoke-Stage -Name 'Build fixture (aged 3 days)' -Body {
    $global:fixture = New-Fixture
    Write-Host "fixture: $global:fixture"
}
$fx = Join-Path $env:RUNNER_TEMP 'winsweep-fixture'

Invoke-Stage -Name 'Scan (fixture)' -Body {
    $t = Invoke-WinSweep -Arguments @('-Mode', 'Scan', '-Roots', $fx, '-SnapshotDir', $snapDir, '-AuditDir', $auditDir, '-Top', '20')
    Assert-Contains $t 'win-sweep Scan'
    Assert-Contains $t 'Reclaimable'
    Assert-Contains $t 'Snapshot saved:'
}

Invoke-Stage -Name 'Scan second pass (delta)' -Body {
    $t = Invoke-WinSweep -Arguments @('-Mode', 'Scan', '-Roots', $fx, '-SnapshotDir', $snapDir, '-AuditDir', $auditDir, '-Top', '20')
    Assert-Contains $t 'win-sweep Scan'
}

Invoke-Stage -Name 'Clean dry-run (fixture)' -Body {
    $t = Invoke-WinSweep -Arguments @('-Mode', 'Clean', '-Roots', $fx, '-SnapshotDir', $snapDir, '-AuditDir', $auditDir)
    Assert-Contains $t 'DRY-RUN - nothing was moved'
    Assert-Contains $t 'Planned size:'
    # Nothing may be moved by a dry-run
    if (-not (Test-Path -LiteralPath (Join-Path $fx 'tmp_old'))) { throw 'dry-run removed tmp_old' }
    if (-not (Test-Path -LiteralPath (Join-Path $fx 'diag\DiagOutputDir'))) { throw 'dry-run removed DiagOutputDir sentinel' }
}

Invoke-Stage -Name 'GenCommands (fixture)' -Body {
    $bundle = Join-Path $stateDir 'cleanup_commands.ps1'
    $t = Invoke-WinSweep -Arguments @('-Mode', 'GenCommands', '-Roots', $fx, '-SnapshotDir', $snapDir, '-AuditDir', $auditDir, '-OutFile', $bundle)
    Assert-Contains $t 'PowerShell command bundle saved:'
    if (-not (Test-Path -LiteralPath $bundle)) { throw 'GenCommands wrote no bundle' }
    $body = Get-Content -LiteralPath $bundle -Raw
    if ($body -notmatch 'GenCommands - review bundle') { throw 'bundle header missing' }
}

Invoke-Stage -Name 'Clean empty-result message (no candidates)' -Body {
    $emptyRoot = Join-Path $stateDir 'empty-root'
    New-Item -ItemType Directory -Force -Path $emptyRoot | Out-Null
    (Get-Item -LiteralPath $emptyRoot).LastWriteTime = (Get-Date).AddDays(-3)
    $t = Invoke-WinSweep -Arguments @('-Mode', 'Clean', '-Roots', $emptyRoot, '-SnapshotDir', $snapDir, '-AuditDir', $auditDir)
    Assert-Contains $t 'No reclaimable candidates'
}

Invoke-Stage -Name 'Watch (-DurationSec 2)' -Body {
    $t = Invoke-WinSweep -Arguments @('-Mode', 'Watch', '-Interval', '1', '-DurationSec', '2')
    Assert-Contains $t 'RAM'
    Assert-Contains $t 'Commit'
}

# -----------------------------------------------------------------------------
# 2. v0.2 modes
# -----------------------------------------------------------------------------
Invoke-Stage -Name 'StorageMonitor' -Body {
    $t = Invoke-WinSweep -Arguments @('-Mode', 'StorageMonitor', '-MonitorDir', $monitorDir, '-Json')
    $obj = $t | ConvertFrom-Json
    if ($null -eq $obj.rows -or @($obj.rows).Count -lt 5) { throw 'StorageMonitor returned too few rows' }
    $braveRow = @($obj.rows | Where-Object { $_.name -eq 'Brave Service Worker Cache' })
    if ($braveRow.Count -lt 1) { throw 'Brave Service Worker Cache target missing from StorageMonitor' }
    Write-Host ("storage rows={0} alerts={1} free_disk_gib={2}" -f @($obj.rows).Count, @($obj.alerts).Count, $obj.free_disk_gib)
}

Invoke-Stage -Name 'StorageMonitor (text)' -Body {
    $t = Invoke-WinSweep -Arguments @('-Mode', 'StorageMonitor', '-MonitorDir', $monitorDir)
    Assert-Contains $t 'win-sweep StorageMonitor'
    Assert-Contains $t 'Temp'
}

Invoke-Stage -Name 'TempDryRun (fixture)' -Body {
    New-Item -ItemType Directory -Force -Path (Join-Path $tempFixture 'old_installer_dir') | Out-Null
    New-Item -ItemType Directory -Force -Path (Join-Path $tempFixture 'DiagOutputDir') | Out-Null
    Set-Content -LiteralPath (Join-Path $tempFixture 'old_installer_dir\setup.exe') -Value 'x' -Encoding Ascii
    Set-Content -LiteralPath (Join-Path $tempFixture 'fresh.tmp') -Value 'fresh' -Encoding Ascii
    [System.IO.File]::WriteAllBytes((Join-Path $tempFixture 'DiagOutputDir\RdClientAutoTrace'), [byte[]]@())
    $old = (Get-Date).AddDays(-5)
    Get-ChildItem -LiteralPath (Join-Path $tempFixture 'old_installer_dir') -Recurse -Force | ForEach-Object { $_.LastWriteTime = $old }
    (Get-Item -LiteralPath (Join-Path $tempFixture 'old_installer_dir')).LastWriteTime = $old
    (Get-Item -LiteralPath (Join-Path $tempFixture 'DiagOutputDir')).LastWriteTime = $old
    $t = Invoke-WinSweep -Arguments @('-Mode', 'TempDryRun', '-TempRoot', $tempFixture, '-MinTempAgeHours', '24')
    Assert-Contains $t 'win-sweep TempDryRun'
    Assert-Contains $t 'DRY-RUN'
    Assert-Contains $t 'PROTECTED_DIAG_BYPASS'
    Assert-Contains $t 'old_installer_dir'
    if (-not (Test-Path -LiteralPath (Join-Path $tempFixture 'old_installer_dir'))) { throw 'TempDryRun deleted a folder' }
}

Invoke-Stage -Name 'MemoryTrend (sample 1)' -Body {
    $t = Invoke-WinSweep -Arguments @('-Mode', 'MemoryTrend', '-MonitorDir', $monitorDir, '-Json')
    $obj = $t | ConvertFrom-Json
    if ($null -eq $obj.sample.Added -or [int]$obj.sample.Added -ne 1) { throw 'MemoryTrend did not add a sample' }
    if ([double]$obj.sample.used_percent -le 0) { throw 'MemoryTrend sample has no used_percent' }
    Write-Host ("sample boot={0} used={1}% processes={2}" -f $obj.sample.boot_id, $obj.sample.used_percent, $obj.sample.process_count)
}

Invoke-Stage -Name 'MemoryTrend (sample 2 + trend text)' -Body {
    Start-Sleep -Seconds 2
    $t = Invoke-WinSweep -Arguments @('-Mode', 'MemoryTrend', '-MonitorDir', $monitorDir)
    Assert-Contains $t 'win-sweep MemoryTrend'
    Assert-Contains $t 'FirstGiB'
    Assert-Contains $t 'DeltaGiB'
}

Invoke-Stage -Name 'Orphans' -Body {
    $t = Invoke-WinSweep -Arguments @('-Mode', 'Orphans', '-Json')
    $obj = $t | ConvertFrom-Json
    if ($null -eq $obj.processes_scanned) { throw 'Orphans returned no processes_scanned' }
    Write-Host ("processes_scanned={0} orphans={1} stockfish={2}" -f $obj.processes_scanned, @($obj.orphans).Count, @($obj.stockfish_flagged).Count)
    $t2 = Invoke-WinSweep -Arguments @('-Mode', 'Orphans')
    Assert-Contains $t2 'win-sweep Orphans'
    Assert-Contains $t2 'report only'
}

Invoke-Stage -Name 'MemCheck (read-only text + JSON) + Status MemCheck block' -Body {
    $t = Invoke-WinSweep -Arguments @('-Mode', 'MemCheck')
    Assert-Contains $t 'win-sweep MemCheck ['
    Assert-Contains $t 'RAM: used '
    Assert-Contains $t 'Commit/Pagefile:'
    Assert-Contains $t 'Top 12 memory processes'
    Assert-Contains $t 'Report only - win-sweep never kills processes'
    $j = Invoke-WinSweep -Arguments @('-Mode', 'MemCheck', '-Json')
    $obj = $j | ConvertFrom-Json
    if ([string]$obj.mode -ne 'MemCheck' -or $obj.read_only -ne $true -or $obj.report_only -ne $true) { throw 'MemCheck mode flags wrong' }
    if ([double]$obj.ram.total_gb -le 0 -or [double]$obj.ram.used_gb -lt 0) { throw 'MemCheck ram fields wrong' }
    $top = @($obj.top_processes)
    if ($top.Count -lt 1 -or $top.Count -gt 12) { throw ("MemCheck top_processes count wrong: " + $top.Count) }
    if ($null -eq $top[0].command_line_summary) { throw 'MemCheck top process missing command_line_summary' }
    foreach ($field in @('duplicate_workers', 'orphan_engines', 'alerts', 'commit')) {
        if (@($obj.PSObject.Properties.Name) -notcontains $field) { throw ('MemCheck JSON missing ' + $field) }
    }
    $t3 = Invoke-WinSweep -Arguments @('-Mode', 'Status', '-SnapshotDir', $snapDir, '-AuditDir', $auditDir)
    Assert-Contains $t3 'Top 12 memory processes'
    Assert-Contains $t3 'Stop-Process -Id <PID>'
    Write-Host ("memcheck status={0} top={1} dup={2} orphan={3}" -f $obj.status, $top.Count, @($obj.duplicate_workers).Count, @($obj.orphan_engines).Count)
}

Invoke-Stage -Name 'MemCheck helper matcher (worker script boundaries, cmdline summary)' -Body {
    $blocks = Get-WinSweepFunctionScriptBlocks -Names @('Get-WorkerScriptName', 'Get-CommandLineSummary')
    . $blocks[0]
    . $blocks[1]
    $script:WorkerScriptNames = @('auto_frontier.py', 'run_stockfish_todo.py')
    if ((Get-WorkerScriptName -CommandLine 'python C:\w\auto_frontier.py --wave 7') -ne 'auto_frontier.py') { throw 'worker matcher missed path form' }
    if ((Get-WorkerScriptName -CommandLine 'python run_stockfish_todo.py') -ne 'run_stockfish_todo.py') { throw 'worker matcher missed bare form' }
    if ((Get-WorkerScriptName -CommandLine 'python my_auto_frontier.py') -ne '') { throw 'worker matcher matched sub-name' }
    if ((Get-WorkerScriptName -CommandLine 'python auto_frontier.py.bak') -ne '') { throw 'worker matcher matched .bak suffix' }
    $sum = Get-CommandLineSummary -CommandLine ('python ' + ('x' * 200)) -MaxLen 120
    if ($sum.Length -ne 123 -or (-not $sum.EndsWith('...'))) { throw ('cmdline summary truncation wrong: ' + $sum.Length) }
}

Invoke-Stage -Name 'hidden-run.vbs launch (Orphans, hidden, exit code)' -Body {
    $cscript = Join-Path $env:SystemRoot 'System32\cscript.exe'
    $vbs = Join-Path $RepoDir 'scripts\hidden-run.vbs'
    if (-not (Test-Path -LiteralPath $vbs -PathType Leaf)) { throw 'scripts/hidden-run.vbs missing' }
    $proc = Start-Process -FilePath $cscript -ArgumentList @('//nologo', '//B', ('"' + $vbs + '"'), 'Orphans') -Wait -PassThru -NoNewWindow
    Write-Host ("hidden-run.vbs exit code = " + $proc.ExitCode)
    if ($proc.ExitCode -ne 0) { throw ("hidden-run.vbs exited with " + $proc.ExitCode) }
}

Invoke-Stage -Name 'InstallTask -WhatIf (no task registered)' -Body {
    $t = Invoke-WinSweep -Arguments @('-Mode', 'StorageMonitor', '-MonitorDir', $monitorDir, '-InstallTask', '-WhatIf')
    Assert-Contains $t 'WinSweep-StorageMonitor'
    Assert-Contains $t 'Uninstall'
}

Invoke-Stage -Name 'ArchiveVerify (ZIP/SHA-256 round-trip)' -Body {
    # Build a small archive bundle: 2 files + manifest + SHA256.txt, copied to a fake Drive dir
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $srcDir = Join-Path $stateDir 'archive-src'
    New-Item -ItemType Directory -Force -Path (Join-Path $srcDir 'a') | Out-Null
    Set-Content -LiteralPath (Join-Path $srcDir 'a\one.txt') -Value 'alpha' -Encoding Ascii
    Set-Content -LiteralPath (Join-Path $srcDir 'two.txt') -Value 'bravo' -Encoding Ascii
    New-Item -ItemType Directory -Force -Path $archiveDir | Out-Null
    $zipPath = Join-Path $archiveDir 'Retired_Workspace_test.zip'
    if (Test-Path -LiteralPath $zipPath) { Remove-Item -LiteralPath $zipPath -Force }
    [System.IO.Compression.ZipFile]::CreateFromDirectory($srcDir, $zipPath)
    $rows = @()
    foreach ($rel in @('a/one.txt', 'two.txt')) {
        $full = Join-Path $srcDir ($rel.Replace('/', '\'))
        $fi = Get-Item -LiteralPath $full
        $hash = (Get-FileHash -LiteralPath $full -Algorithm SHA256).Hash
        $kind = 'File'
        $rows += ('{0},{1},{2},{3}' -f $rel, $kind, $fi.Length, $hash)
    }
    $manifest = Join-Path $archiveDir 'FileManifest-SHA256.csv'
    Set-Content -LiteralPath $manifest -Value (@('RelativePath,Kind,Bytes,SHA256') + $rows) -Encoding Ascii
    $zipHash = (Get-FileHash -LiteralPath $zipPath -Algorithm SHA256).Hash
    Set-Content -LiteralPath (Join-Path $archiveDir 'SHA256.txt') -Value ("{0}  Retired_Workspace_test.zip" -f $zipHash) -Encoding Ascii
    Set-Content -LiteralPath (Join-Path $archiveDir 'ArchivedPaths.txt') -Value @('a', 'two.txt') -Encoding Ascii
    Set-Content -LiteralPath (Join-Path $archiveDir 'README.txt') -Value 'test bundle' -Encoding Ascii
    if (Test-Path -LiteralPath $driveCopyDir) { Remove-Item -LiteralPath $driveCopyDir -Recurse -Force }
    Copy-Item -LiteralPath $archiveDir -Destination $driveCopyDir -Recurse -Force
    $t = Invoke-WinSweep -Arguments @('-Mode', 'ArchiveVerify', '-ArchiveDir', $archiveDir, '-DriveDir', $driveCopyDir)
    Assert-Contains $t 'ARCHIVE_VERIFY: PASS'
    Assert-Contains $t 'DRIVE_COPY: PASS'
    $t2 = Invoke-WinSweep -Arguments @('-Mode', 'ArchiveVerify', '-ArchiveDir', $archiveDir, '-DriveDir', $driveCopyDir, '-Json')
    $obj = $t2 | ConvertFrom-Json
    if (-not $obj.ok) { throw 'ArchiveVerify -Json reported not ok' }
}

Invoke-Stage -Name 'ArchiveVerify detects tampering' -Body {
    $tamper = Join-Path $stateDir 'archive-tampered'
    if (Test-Path -LiteralPath $tamper) { Remove-Item -LiteralPath $tamper -Recurse -Force }
    Copy-Item -LiteralPath $archiveDir -Destination $tamper -Recurse -Force
    Add-Content -LiteralPath (Join-Path $tamper 'SHA256.txt') -Value 'tampered' -Encoding Ascii
    $psExe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $r = Invoke-NativeCapture -Exe $psExe -Arguments @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', (Join-Path $RepoDir 'win-sweep.ps1'), '-Mode', 'ArchiveVerify', '-ArchiveDir', $tamper)
    Write-Host $r.Text
    if ($r.Text -notmatch 'ARCHIVE_VERIFY: FAIL') { throw 'ArchiveVerify did not flag the tampered bundle' }
    if ($r.ExitCode -eq 0) { throw 'ArchiveVerify should exit non-zero on FAIL' }
}

# -----------------------------------------------------------------------------
# 2b. v0.3 AgentSessions + harvested telemetry (Brave SW cache / VS Temp / atomic .tmp)
# -----------------------------------------------------------------------------
Invoke-Stage -Name 'Build AgentSessions fixture' -Body {
    foreach ($p in @($claudeHome, $codexHome)) {
        if (Test-Path -LiteralPath $p) { Remove-Item -LiteralPath $p -Recurse -Force }
    }
    $ascii = [System.Text.Encoding]::ASCII
    # Claude projects (alpha + beta)
    $pa = Join-Path $claudeHome 'projects\proj-alpha'
    New-Item -ItemType Directory -Force -Path (Join-Path $pa 'memory') | Out-Null
    New-Item -ItemType Directory -Force -Path (Join-Path $pa 'cache') | Out-Null
    New-Item -ItemType Directory -Force -Path (Join-Path $claudeHome 'projects\proj-beta') | Out-Null
    [System.IO.File]::WriteAllText((Join-Path $pa 'old-session.jsonl'), '{"old":1}', $ascii)
    [System.IO.File]::WriteAllText((Join-Path $pa 'recent-session.jsonl'), '{"recent":1}', $ascii)
    [System.IO.File]::WriteAllText((Join-Path $pa 'CLAUDE.md'), 'rules', $ascii)
    [System.IO.File]::WriteAllText((Join-Path $pa 'settings.json'), '{}', $ascii)
    [System.IO.File]::WriteAllText((Join-Path $pa 'memory\notes.md'), 'mem', $ascii)
    [System.IO.File]::WriteAllText((Join-Path $pa 'cache\old.tmp'), 'cache', $ascii)
    [System.IO.File]::WriteAllText((Join-Path $claudeHome 'projects\proj-beta\old-session.jsonl'), '{"beta":1}', $ascii)
    foreach ($rel in @('projects\proj-alpha\old-session.jsonl', 'projects\proj-alpha\CLAUDE.md',
                       'projects\proj-alpha\settings.json', 'projects\proj-alpha\memory\notes.md',
                       'projects\proj-alpha\memory', 'projects\proj-alpha\cache\old.tmp',
                       'projects\proj-alpha\cache', 'projects\proj-beta\old-session.jsonl')) {
        Set-FixtureOld -Path (Join-Path $claudeHome $rel) -DaysAgo 30
    }
    # Codex safe stale targets
    foreach ($d in @('.tmp', 'archived_sessions', 'cache', 'sessions\2025', 'sessions\2026', 'log', 'tmp', '.chatgpt-projects\bigproj', 'skills', 'memories', 'rules')) {
        New-Item -ItemType Directory -Force -Path (Join-Path $codexHome $d) | Out-Null
    }
    [System.IO.File]::WriteAllText((Join-Path $codexHome '.tmp\old.bin'), ('t' * 50), $ascii)
    [System.IO.File]::WriteAllText((Join-Path $codexHome 'archived_sessions\old.jsonl'), ('a' * 60), $ascii)
    [System.IO.File]::WriteAllText((Join-Path $codexHome 'cache\old.dat'), ('c' * 70), $ascii)
    [System.IO.File]::WriteAllText((Join-Path $codexHome 'sessions\2025\old-rollout.jsonl'), ('s' * 80), $ascii)
    [System.IO.File]::WriteAllText((Join-Path $codexHome 'sessions\2026\recent-rollout.jsonl'), ('r' * 10), $ascii)
    [System.IO.File]::WriteAllText((Join-Path $codexHome 'log\old.log'), ('l' * 20), $ascii)
    [System.IO.File]::WriteAllText((Join-Path $codexHome 'tmp\old.tmp'), ('p' * 30), $ascii)
    [System.IO.File]::WriteAllText((Join-Path $codexHome '.chatgpt-projects\bigproj\data.bin'), ('d' * 2048), $ascii)
    # Hard-protected files (old mtimes so age never saves them)
    [System.IO.File]::WriteAllText((Join-Path $codexHome 'auth.json'), '{"token":"SECRET-AUTH-TOKEN-DO-NOT-TOUCH"}', $ascii)
    [System.IO.File]::WriteAllText((Join-Path $codexHome 'config.toml'), "model = 'x'", $ascii)
    [System.IO.File]::WriteAllText((Join-Path $codexHome 'AGENTS.md'), 'rules', $ascii)
    [System.IO.File]::WriteAllText((Join-Path $codexHome 'skills\s.md'), 'skill', $ascii)
    [System.IO.File]::WriteAllText((Join-Path $codexHome 'memories\m.md'), 'mem', $ascii)
    [System.IO.File]::WriteAllText((Join-Path $codexHome 'rules\r.md'), 'rule', $ascii)
    foreach ($rel in @('.tmp\old.bin', 'archived_sessions\old.jsonl', 'cache\old.dat',
                       'sessions\2025\old-rollout.jsonl', 'sessions\2025', 'log\old.log', 'tmp\old.tmp',
                       '.chatgpt-projects\bigproj\data.bin', '.chatgpt-projects\bigproj',
                       'auth.json', 'config.toml', 'AGENTS.md', 'skills\s.md', 'memories\m.md', 'rules\r.md')) {
        Set-FixtureOld -Path (Join-Path $codexHome $rel) -DaysAgo 30
    }
}

Invoke-Stage -Name 'AgentSessions dry-run (text, nothing deleted)' -Body {
    $t = Invoke-WinSweep -Arguments @('-Mode', 'AgentSessions', '-ClaudeRoot', $claudeHome, '-CodexRoot', $codexHome, '-SnapshotDir', $snapDir, '-AuditDir', $auditDir)
    Assert-Contains $t 'win-sweep AgentSessions (DRY-RUN)'
    Assert-Contains $t 'old-session.jsonl'
    Assert-Contains $t 'report-only'
    Assert-Contains $t 'auth.json'
    if ($t -match 'SECRET-AUTH-TOKEN') { throw 'auth.json content appeared in AgentSessions output' }
    foreach ($p in @((Join-Path $claudeHome 'projects\proj-alpha\old-session.jsonl'), (Join-Path $codexHome '.tmp\old.bin'))) {
        if (-not (Test-Path -LiteralPath $p)) { throw ("dry-run deleted " + $p) }
    }
}

Invoke-Stage -Name 'AgentSessions dry-run (-Json counts, guards)' -Body {
    $t = Invoke-WinSweep -Arguments @('-Mode', 'AgentSessions', '-ClaudeRoot', $claudeHome, '-CodexRoot', $codexHome, '-SnapshotDir', $snapDir, '-AuditDir', $auditDir, '-Json')
    $obj = $t | ConvertFrom-Json
    if ([int]$obj.candidate_count -ne 9) { throw ("expected 9 candidates, got " + $obj.candidate_count) }
    if ([int]$obj.claude_candidate_count -ne 3) { throw ("expected 3 claude candidates, got " + $obj.claude_candidate_count) }
    if ([int]$obj.codex_candidate_count -ne 6) { throw ("expected 6 codex candidates, got " + $obj.codex_candidate_count) }
    if ($obj.dry_run -ne $true -or $obj.applied -eq $true) { throw 'expected dry-run JSON flags' }
    $paths = @($obj.candidates | ForEach-Object { [string]$_.path })
    foreach ($p in $paths) {
        if ($p -match 'CLAUDE\.md|settings\.json|recent-session|auth\.json|chatgpt-projects') {
            throw ("protected/recent/report-only path in candidates: " + $p)
        }
    }
    $tot = $obj.codex.report_only_totals
    if ([int]$tot.files -lt 1 -or [int]$tot.bytes -lt 2048) { throw '.chatgpt-projects report-only totals missing' }
    $big = @($obj.codex.report_only | Where-Object { $_.name -eq 'bigproj' })
    if ($big.Count -lt 1) { throw 'bigproj report-only row missing' }
    $hp = @($obj.codex.hard_protected | Where-Object { $_.name -eq 'auth.json' -and $_.present -eq $true })
    if ($hp.Count -lt 1) { throw 'auth.json hard-protected entry missing' }
    Write-Host ("candidates={0} bytes={1} claude={2} codex={3}" -f $obj.candidate_count, $obj.candidate_bytes, $obj.claude_candidate_count, $obj.codex_candidate_count)
}

Invoke-Stage -Name 'AgentSessions -KeepDays 60 keeps 30-day sessions' -Body {
    $t = Invoke-WinSweep -Arguments @('-Mode', 'AgentSessions', '-ClaudeRoot', $claudeHome, '-CodexRoot', $codexHome, '-KeepDays', '60', '-Json')
    $obj = $t | ConvertFrom-Json
    if ([int]$obj.candidate_count -ne 0) { throw ("expected 0 candidates at KeepDays 60, got " + $obj.candidate_count) }
}

Invoke-Stage -Name 'AgentSessions -Providers/-ProjectFilter' -Body {
    $t = Invoke-WinSweep -Arguments @('-Mode', 'AgentSessions', '-ClaudeRoot', $claudeHome, '-CodexRoot', $codexHome, '-Providers', 'claude', '-ProjectFilter', '*alpha*', '-Json')
    $obj = $t | ConvertFrom-Json
    if ([int]$obj.candidate_count -ne 2) { throw ("expected 2 alpha claude candidates, got " + $obj.candidate_count) }
    if (@($obj.providers) -notcontains 'claude') { throw 'providers missing claude' }
    foreach ($p in @($obj.candidates | ForEach-Object { [string]$_.path })) {
        if ($p -notmatch 'proj-alpha') { throw ("filter leaked path: " + $p) }
    }
    if ($null -ne $obj.codex) { throw 'Providers claude should not include codex' }
}

Invoke-Stage -Name 'AgentSessions ClaudeProjects alias' -Body {
    $t = Invoke-WinSweep -Arguments @('-Mode', 'ClaudeProjects', '-ClaudeRoot', $claudeHome, '-CodexRoot', $codexHome, '-Json')
    $obj = $t | ConvertFrom-Json
    if ([int]$obj.candidate_count -ne 3) { throw ("expected 3 claude candidates via alias, got " + $obj.candidate_count) }
    if ($null -ne $obj.codex) { throw 'ClaudeProjects alias should not scan codex' }
}

Invoke-Stage -Name 'AgentSessions -ArchiveTo dry-run creates no zip' -Body {
    $z = Join-Path $stateDir 'agent-dryrun.zip'
    if (Test-Path -LiteralPath $z) { Remove-Item -LiteralPath $z -Force }
    $t = Invoke-WinSweep -Arguments @('-Mode', 'AgentSessions', '-ClaudeRoot', $claudeHome, '-CodexRoot', $codexHome, '-ArchiveTo', $z, '-Json')
    $obj = $t | ConvertFrom-Json
    if (Test-Path -LiteralPath $z) { throw 'dry-run created the archive' }
    if ([int]$obj.deleted_count -ne 0) { throw 'dry-run reported deletions' }
    if ($obj.archive.verified -eq $true) { throw 'dry-run archive should not be verified/created' }
}

Invoke-Stage -Name 'AgentSessions -Apply -ArchiveTo (SHA-256 verify, then delete)' -Body {
    $z = Join-Path $stateDir 'agent-archive.zip'
    if (Test-Path -LiteralPath $z) { Remove-Item -LiteralPath $z -Force }
    $t = Invoke-WinSweep -Arguments @('-Mode', 'AgentSessions', '-ClaudeRoot', $claudeHome, '-CodexRoot', $codexHome, '-Apply', '-ArchiveTo', $z, '-Json')
    $obj = $t | ConvertFrom-Json
    if ($obj.applied -ne $true) { throw 'apply JSON not applied' }
    if ($obj.archive.verified -ne $true) { throw 'archive not verified' }
    if ([int]$obj.deleted_count -ne 9) { throw ("expected deleted 9, got " + $obj.deleted_count) }
    $zipHash = (Get-FileHash -LiteralPath $z -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($zipHash -ne ([string]$obj.archive.sha256).ToLowerInvariant()) { throw 'zip sha256 mismatch' }
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $zip = [System.IO.Compression.ZipFile]::OpenRead($z)
    try {
        $names = @($zip.Entries | ForEach-Object { $_.FullName })
        if ($names.Count -ne [int]$obj.archive.member_count) { throw 'zip member count mismatch' }
        if ($names -notcontains 'claude/projects/proj-alpha/old-session.jsonl') { throw 'claude member missing in zip' }
        if ($names -notcontains 'codex/sessions/2025/old-rollout.jsonl') { throw 'codex member missing in zip' }
    } finally { $zip.Dispose() }
    foreach ($p in @((Join-Path $claudeHome 'projects\proj-alpha\old-session.jsonl'),
                     (Join-Path $claudeHome 'projects\proj-alpha\cache'),
                     (Join-Path $claudeHome 'projects\proj-beta\old-session.jsonl'),
                     (Join-Path $codexHome '.tmp\old.bin'),
                     (Join-Path $codexHome 'archived_sessions\old.jsonl'),
                     (Join-Path $codexHome 'cache\old.dat'),
                     (Join-Path $codexHome 'sessions\2025'),
                     (Join-Path $codexHome 'log\old.log'),
                     (Join-Path $codexHome 'tmp\old.tmp'))) {
        if (Test-Path -LiteralPath $p) { throw ("candidate still exists after apply: " + $p) }
    }
    foreach ($p in @((Join-Path $claudeHome 'projects\proj-alpha\recent-session.jsonl'),
                     (Join-Path $claudeHome 'projects\proj-alpha\CLAUDE.md'),
                     (Join-Path $claudeHome 'projects\proj-alpha\settings.json'),
                     (Join-Path $claudeHome 'projects\proj-alpha\memory\notes.md'),
                     (Join-Path $codexHome 'sessions\2026\recent-rollout.jsonl'),
                     (Join-Path $codexHome 'auth.json'),
                     (Join-Path $codexHome 'config.toml'),
                     (Join-Path $codexHome '.chatgpt-projects\bigproj\data.bin'))) {
        if (-not (Test-Path -LiteralPath $p)) { throw ("protected item disappeared: " + $p) }
    }
    if ((Get-Content -LiteralPath (Join-Path $codexHome 'auth.json') -Raw) -notmatch 'SECRET-AUTH-TOKEN') { throw 'auth.json was modified' }
}

Invoke-Stage -Name 'AgentSessions -Apply without archive (second fixture)' -Body {
    $h2 = Join-Path $stateDir 'agent-small'
    if (Test-Path -LiteralPath $h2) { Remove-Item -LiteralPath $h2 -Recurse -Force }
    $c2 = Join-Path $h2 'claude\projects\p1'
    $x2 = Join-Path $h2 'codex\.tmp'
    New-Item -ItemType Directory -Force -Path $c2 | Out-Null
    New-Item -ItemType Directory -Force -Path $x2 | Out-Null
    $ascii = [System.Text.Encoding]::ASCII
    [System.IO.File]::WriteAllText((Join-Path $c2 'gone.jsonl'), 'g', $ascii)
    [System.IO.File]::WriteAllText((Join-Path $c2 'keep.jsonl'), 'k', $ascii)
    [System.IO.File]::WriteAllText((Join-Path $x2 'gone.bin'), 'b', $ascii)
    Set-FixtureOld -Path (Join-Path $c2 'gone.jsonl') -DaysAgo 30
    Set-FixtureOld -Path (Join-Path $x2 'gone.bin') -DaysAgo 30
    $t = Invoke-WinSweep -Arguments @('-Mode', 'AgentSessions', '-ClaudeRoot', (Join-Path $h2 'claude'), '-CodexRoot', (Join-Path $h2 'codex'), '-Apply', '-Json')
    $obj = $t | ConvertFrom-Json
    if ([int]$obj.deleted_count -ne 2) { throw ("expected deleted 2, got " + $obj.deleted_count) }
    if ($null -ne $obj.archive) { throw 'archive should be null without -ArchiveTo' }
    if (Test-Path -LiteralPath (Join-Path $c2 'gone.jsonl')) { throw 'stale claude jsonl not deleted' }
    if (Test-Path -LiteralPath (Join-Path $x2 'gone.bin')) { throw 'stale codex tmp not deleted' }
    if (-not (Test-Path -LiteralPath (Join-Path $c2 'keep.jsonl'))) { throw 'recent claude jsonl was deleted' }
}

Invoke-Stage -Name 'Atomic write leaves no .tmp when Replace fails' -Body {
    $statusPath = Join-Path $monitorDir 'storage-status.json'
    if (-not (Test-Path -LiteralPath $statusPath)) { throw 'storage-status.json missing (StorageMonitor stage must run first)' }
    $fs = [System.IO.File]::Open($statusPath, [System.IO.FileMode]::Open, [System.IO.FileAccess]::ReadWrite, [System.IO.FileShare]::None)
    try {
        $psExe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
        $r = Invoke-NativeCapture -Exe $psExe -Arguments @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', (Join-Path $RepoDir 'win-sweep.ps1'), '-Mode', 'StorageMonitor', '-MonitorDir', $monitorDir, '-Json')
        Write-Host ("locked Replace exit code = " + $r.ExitCode)
        if ($r.ExitCode -eq 0) { throw 'StorageMonitor unexpectedly succeeded while status file was locked' }
        $tmps = @(Get-ChildItem -LiteralPath $monitorDir -Filter '*.tmp' -Force -ErrorAction SilentlyContinue)
        if ($tmps.Count -gt 0) { throw ("leaked .tmp files: " + (($tmps | ForEach-Object { $_.Name }) -join ', ')) }
        $backs = @(Get-ChildItem -LiteralPath $monitorDir -Filter '*.replace-backup' -Force -ErrorAction SilentlyContinue)
        if ($backs.Count -gt 0) { throw ("leaked backup files: " + (($backs | ForEach-Object { $_.Name }) -join ', ')) }
    } finally { $fs.Dispose() }
}

Invoke-Stage -Name 'Status highlights (Brave Service Worker Cache + VS Temp)' -Body {
    $braveUser = Join-Path $stateDir 'brave-user-default'
    $bsw = Join-Path $braveUser 'Service Worker\CacheStorage'
    New-Item -ItemType Directory -Force -Path $bsw | Out-Null
    $ascii = [System.Text.Encoding]::ASCII
    [System.IO.File]::WriteAllText((Join-Path $bsw 'big.bin'), ('b' * 4096), $ascii)
    $vsFixture = Join-Path $stateDir 'vs-temp-fixture'
    foreach ($d in @('vs-inst1', 'vs-inst2')) {
        New-Item -ItemType Directory -Force -Path (Join-Path $vsFixture $d) | Out-Null
        [System.IO.File]::WriteAllText((Join-Path $vsFixture ($d + '\setup.exe')), 'x', $ascii)
    }
    $t = Invoke-WinSweep -Arguments @('-Mode', 'Status', '-SnapshotDir', $snapDir, '-AuditDir', $auditDir, '-BraveUserData', $braveUser, '-BraveCacheWarnGiB', '0.000001', '-TempRoot', $vsFixture, '-Json')
    $obj = $t | ConvertFrom-Json
    if ($obj.highlights.brave_sw_cache.warn -ne $true) { throw 'Brave SW cache warn not set' }
    if ([long]$obj.highlights.brave_sw_cache.bytes -lt 4096) { throw 'Brave SW cache bytes missing' }
    if ($obj.highlights.vs_temp.repeated -ne $true) { throw 'VS temp repeated not detected' }
    if ([int]$obj.highlights.vs_temp.folder_count -ne 2) { throw 'VS temp folder_count expected 2' }
    $t2 = Invoke-WinSweep -Arguments @('-Mode', 'Status', '-SnapshotDir', $snapDir, '-AuditDir', $auditDir, '-BraveUserData', $braveUser, '-BraveCacheWarnGiB', '0.000001', '-TempRoot', $vsFixture)
    Assert-Contains $t2 'Brave Service Worker Cache'
    Assert-Contains $t2 'VS Temp: 2 installer folders'
    Assert-Contains $t2 'REPEATED_EXTRACTION'
}

Invoke-Stage -Name 'Scan highlights (Brave Service Worker Cache + VS Temp)' -Body {
    $braveUser = Join-Path $stateDir 'brave-user-default'
    $vsFixture = Join-Path $stateDir 'vs-temp-fixture'
    $t = Invoke-WinSweep -Arguments @('-Mode', 'Scan', '-Roots', $fx, '-SnapshotDir', $snapDir, '-AuditDir', $auditDir, '-Top', '5', '-BraveUserData', $braveUser, '-BraveCacheWarnGiB', '0.000001', '-TempRoot', $vsFixture)
    Assert-Contains $t 'win-sweep Scan'
    Assert-Contains $t 'Brave Service Worker Cache'
    Assert-Contains $t 'REPEATED_EXTRACTION'
    $t2 = Invoke-WinSweep -Arguments @('-Mode', 'Scan', '-Roots', $fx, '-SnapshotDir', $snapDir, '-AuditDir', $auditDir, '-Top', '5', '-BraveUserData', $braveUser, '-BraveCacheWarnGiB', '0.000001', '-TempRoot', $vsFixture, '-Json')
    $obj = $t2 | ConvertFrom-Json
    if ($obj.highlights.brave_sw_cache.warn -ne $true) { throw 'Scan JSON Brave warn missing' }
    if ($obj.highlights.vs_temp.repeated -ne $true) { throw 'Scan JSON VS temp repeated missing' }
}

# -----------------------------------------------------------------------------
# 2c. v0.4 TempClean (dry-run default, Recycle Bin apply, extra Temp guards)
# -----------------------------------------------------------------------------
Invoke-Stage -Name 'Build TempClean fixture' -Body {
    $tc = Join-Path $stateDir 'tempclean-fixture'
    if (Test-Path -LiteralPath $tc) { Remove-Item -LiteralPath $tc -Recurse -Force }
    $ascii = [System.Text.Encoding]::ASCII
    $dirs = @('vs_extract_1', 'pytest-of-runner\pytest-0', 'vscode-stable-user-x64', 'pip-build-abc',
              'npm-cache-xyz', 'old_misc', 'claude-temp-dir', 'pickle-cache', 'ssh-abc123',
              'DiagOutputDir', 'hold_dir', 'secret_dir')
    foreach ($d in $dirs) { New-Item -ItemType Directory -Force -Path (Join-Path $tc $d) | Out-Null }
    [System.IO.File]::WriteAllText((Join-Path $tc 'vs_extract_1\setup.exe'), 'x', $ascii)
    [System.IO.File]::WriteAllText((Join-Path $tc 'vs_extract_1\payload.msi'), ('p' * 200), $ascii)
    [System.IO.File]::WriteAllText((Join-Path $tc 'pytest-of-runner\pytest-0\test.bin'), ('t' * 50), $ascii)
    [System.IO.File]::WriteAllText((Join-Path $tc 'vscode-stable-user-x64\data.bin'), ('v' * 60), $ascii)
    [System.IO.File]::WriteAllText((Join-Path $tc 'pip-build-abc\wheel.whl'), ('w' * 70), $ascii)
    [System.IO.File]::WriteAllText((Join-Path $tc 'npm-cache-xyz\pkg.tgz'), ('n' * 80), $ascii)
    [System.IO.File]::WriteAllText((Join-Path $tc 'old_misc\x.bin'), ('m' * 30), $ascii)
    [System.IO.File]::WriteAllText((Join-Path $tc 'claude-temp-dir\x.bin'), 'c', $ascii)
    [System.IO.File]::WriteAllText((Join-Path $tc 'pickle-cache\x.bin'), 'k', $ascii)
    [System.IO.File]::WriteAllText((Join-Path $tc 'ssh-abc123\agent.sock'), 's', $ascii)
    [System.IO.File]::WriteAllText((Join-Path $tc 'DiagOutputDir\RdClientAutoTrace'), '', $ascii)
    [System.IO.File]::WriteAllText((Join-Path $tc 'hold_dir\.win_sweep_hold'), '', $ascii)
    [System.IO.File]::WriteAllText((Join-Path $tc 'secret_dir\.env'), 'SECRET=1', $ascii)
    [System.IO.File]::WriteAllText((Join-Path $tc 'leftover.tmp'), ('a' * 10), $ascii)
    [System.IO.File]::WriteAllText((Join-Path $tc 'addon.node'), ('b' * 20), $ascii)
    [System.IO.File]::WriteAllText((Join-Path $tc 'active.sock'), 'o', $ascii)
    [System.IO.File]::WriteAllText((Join-Path $tc 'auth-token.tmp'), 'q', $ascii)
    [System.IO.File]::WriteAllText((Join-Path $tc 'fresh.tmp'), 'f', $ascii)
    Get-ChildItem -LiteralPath $tc -Recurse -Force | ForEach-Object {
        $_.LastWriteTime = (Get-Date).AddDays(-5)
        $_.CreationTime = (Get-Date).AddDays(-5)
    }
    (Get-Item -LiteralPath $tc).LastWriteTime = (Get-Date).AddDays(-5)
    (Get-Item -LiteralPath (Join-Path $tc 'fresh.tmp')).LastWriteTime = (Get-Date)
    Write-Host "tempclean fixture: $tc"
}

Invoke-Stage -Name 'TempClean dry-run (-Json counts, guards)' -Body {
    $tc = Join-Path $stateDir 'tempclean-fixture'
    $t = Invoke-WinSweep -Arguments @('-Mode', 'TempClean', '-TempRoot', $tc, '-AuditDir', $auditDir, '-Json')
    $obj = $t | ConvertFrom-Json
    if ([int]$obj.candidate_count -ne 8) { throw ("expected 8 TempClean candidates, got " + $obj.candidate_count) }
    if ($obj.dry_run -ne $true -or $obj.applied -eq $true) { throw 'TempClean dry-run flags wrong' }
    if ([double]$obj.min_age_hours -ne 24) { throw ("expected min_age_hours 24, got " + $obj.min_age_hours) }
    $byName = @{}
    foreach ($it in @($obj.items)) { $byName[[string]$it.name] = $it }
    if ($byName['claude-temp-dir'].class -ne 'PROTECTED_AGENT') { throw 'claude-temp-dir not PROTECTED_AGENT' }
    if ($byName['pickle-cache'].class -ne 'PROTECTED_AGENT') { throw 'pickle-cache not PROTECTED_AGENT' }
    if ($byName['ssh-abc123'].class -ne 'PROTECTED_SSH') { throw 'ssh-abc123 not PROTECTED_SSH' }
    if ($byName['active.sock'].class -ne 'PROTECTED_SOCKET') { throw 'active.sock not PROTECTED_SOCKET' }
    if ($byName['auth-token.tmp'].class -ne 'PROTECTED_AUTH') { throw 'auth-token.tmp not PROTECTED_AUTH' }
    if ($byName['DiagOutputDir'].class -ne 'PROTECTED_DIAG_BYPASS') { throw 'DiagOutputDir not PROTECTED_DIAG_BYPASS' }
    if ($byName['fresh.tmp'].class -ne 'RECENT') { throw 'fresh.tmp not RECENT' }
    if ($byName['vs_extract_1'].target -ne 'VS_INSTALLER') { throw 'vs_extract_1 target wrong' }
    if ($byName['leftover.tmp'].target -ne 'TMP_NODE') { throw 'leftover.tmp target wrong' }
    $first = @($obj.candidates)[0]
    if ([string]$first.target -ne 'VS_INSTALLER') { throw ('first candidate target should be VS_INSTALLER, got ' + $first.target) }
    foreach ($p in @($obj.candidates | ForEach-Object { [string]$_.path })) {
        if ($p -match 'claude-temp-dir|pickle-cache|DiagOutputDir|hold_dir|secret_dir|fresh\.tmp|active\.sock|auth-token') {
            throw ("protected item leaked into candidates: " + $p)
        }
    }
    if (-not (Test-Path -LiteralPath (Join-Path $tc 'vs_extract_1'))) { throw 'dry-run deleted vs_extract_1' }
    Write-Host ("tempclean candidates={0} bytes={1} protected={2}" -f $obj.candidate_count, $obj.candidate_bytes, $obj.protected_count)
}

Invoke-Stage -Name 'TempClean -TempMinAgeHours floor (1h)' -Body {
    $tc = Join-Path $stateDir 'tempclean-fixture'
    $t = Invoke-WinSweep -Arguments @('-Mode', 'TempClean', '-TempRoot', $tc, '-TempMinAgeHours', '0', '-Json')
    $obj = $t | ConvertFrom-Json
    if ([double]$obj.min_age_hours -ne 1) { throw ("expected min_age_hours 1, got " + $obj.min_age_hours) }
    if ($obj.min_age_clamped -ne $true) { throw 'min_age_clamped should be true' }
}

Invoke-Stage -Name 'TempClean dry-run (text)' -Body {
    $tc = Join-Path $stateDir 'tempclean-fixture'
    $t = Invoke-WinSweep -Arguments @('-Mode', 'TempClean', '-TempRoot', $tc, '-AuditDir', $auditDir)
    Assert-Contains $t 'win-sweep TempClean (DRY-RUN)'
    Assert-Contains $t 'DRY-RUN - nothing was moved'
    Assert-Contains $t 'VS_INSTALLER'
    Assert-Contains $t 'PROTECTED_AGENT'
    Assert-Contains $t 'target TMP_NODE'
    if (-not (Test-Path -LiteralPath (Join-Path $tc 'old_misc'))) { throw 'TempClean dry-run deleted old_misc' }
}

Invoke-Stage -Name 'TempClean -Permanent requires -Apply -Force' -Body {
    $psExe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $r = Invoke-NativeCapture -Exe $psExe -Arguments @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', (Join-Path $RepoDir 'win-sweep.ps1'), '-Mode', 'TempClean', '-TempRoot', (Join-Path $stateDir 'tempclean-fixture'), '-Permanent')
    if ($r.ExitCode -eq 0) { throw 'TempClean -Permanent without -Apply -Force should fail' }
    if ($r.Text -notmatch 'Permanent delete requires both -Apply and -Force') { throw 'permanent guard message missing' }
}

Invoke-Stage -Name 'TempClean -Apply (Recycle Bin, protected kept)' -Body {
    $tc = Join-Path $stateDir 'tempclean-fixture'
    $t = Invoke-WinSweep -Arguments @('-Mode', 'TempClean', '-TempRoot', $tc, '-AuditDir', $auditDir, '-Apply', '-Json')
    $obj = $t | ConvertFrom-Json
    if ($obj.applied -ne $true) { throw 'TempClean apply JSON not applied' }
    if ([int]$obj.deleted_count -ne 8) { throw ("expected deleted 8, got " + $obj.deleted_count) }
    if ([int]$obj.locked_count -ne 0 -or [int]$obj.failed_count -ne 0) { throw ("locked/failed not zero: " + $obj.locked_count + '/' + $obj.failed_count) }
    foreach ($n in @('vs_extract_1', 'pytest-of-runner', 'vscode-stable-user-x64', 'pip-build-abc', 'npm-cache-xyz', 'leftover.tmp', 'addon.node', 'old_misc')) {
        if (Test-Path -LiteralPath (Join-Path $tc $n)) { throw ("candidate still exists after apply: " + $n) }
    }
    foreach ($n in @('claude-temp-dir', 'pickle-cache', 'ssh-abc123', 'active.sock', 'auth-token.tmp', 'DiagOutputDir', 'hold_dir', 'secret_dir', 'fresh.tmp')) {
        if (-not (Test-Path -LiteralPath (Join-Path $tc $n))) { throw ("protected item disappeared: " + $n) }
    }
    $audit = Join-Path $auditDir ('audit-' + (Get-Date -Format 'yyyy-MM-dd') + '.jsonl')
    if (-not (Test-Path -LiteralPath $audit)) { throw 'audit jsonl missing after TempClean' }
    $auditText = Get-Content -LiteralPath $audit -Raw
    if ($auditText -notmatch '"action":"tempclean"') { throw 'tempclean audit entry missing' }
}

Invoke-Stage -Name 'TempClean -Apply second pass (nothing left)' -Body {
    $tc = Join-Path $stateDir 'tempclean-fixture'
    $t = Invoke-WinSweep -Arguments @('-Mode', 'TempClean', '-TempRoot', $tc, '-AuditDir', $auditDir, '-Apply', '-Json')
    $obj = $t | ConvertFrom-Json
    if ([int]$obj.candidate_count -ne 0) { throw ("expected 0 candidates after apply, got " + $obj.candidate_count) }
    if ([int]$obj.deleted_count -ne 0) { throw 'second apply deleted something' }
}

# -----------------------------------------------------------------------------
# 2c2. v0.5 strict IN_USE_SKIPPED probe + -Elevate / -IncludeSystemTemp guards
# -----------------------------------------------------------------------------
Invoke-Stage -Name 'TempClean v0.5 IN_USE_SKIPPED file lock (TempDryRun + Apply)' -Body {
    $lk = Join-Path $stateDir 'tempclean-inuse-file'
    if (Test-Path -LiteralPath $lk) { Remove-Item -LiteralPath $lk -Recurse -Force }
    New-Item -ItemType Directory -Force -Path $lk | Out-Null
    $ascii = [System.Text.Encoding]::ASCII
    [System.IO.File]::WriteAllText((Join-Path $lk 'locked.tmp'), ('L' * 50), $ascii)
    [System.IO.File]::WriteAllText((Join-Path $lk 'free.tmp'), ('F' * 50), $ascii)
    Get-ChildItem -LiteralPath $lk -Recurse -Force | ForEach-Object {
        $_.LastWriteTime = (Get-Date).AddDays(-5)
        $_.CreationTime = (Get-Date).AddDays(-5)
    }
    (Get-Item -LiteralPath $lk).LastWriteTime = (Get-Date).AddDays(-5)
    $lockedPath = Join-Path $lk 'locked.tmp'
    $fs = [System.IO.File]::Open($lockedPath, [System.IO.FileMode]::Open, [System.IO.FileAccess]::ReadWrite, [System.IO.FileShare]::None)
    try {
        $t = Invoke-WinSweep -Arguments @('-Mode', 'TempDryRun', '-TempRoot', $lk, '-Json')
        $dry = $t | ConvertFrom-Json
        if ([int]$dry.in_use_count -ne 1) { throw ("TempDryRun expected in_use_count 1, got " + $dry.in_use_count) }
        $dryByName = @{}
        foreach ($it in @($dry.items)) { $dryByName[[string]$it.name] = $it }
        if ([string]$dryByName['locked.tmp'].class -ne 'IN_USE_SKIPPED') { throw ('TempDryRun locked.tmp class should be IN_USE_SKIPPED, got ' + $dryByName['locked.tmp'].class) }
        $t = Invoke-WinSweep -Arguments @('-Mode', 'TempClean', '-TempRoot', $lk, '-AuditDir', $auditDir, '-Apply', '-Json')
    } finally { $fs.Dispose() }
    $obj = $t | ConvertFrom-Json
    if ([int]$obj.in_use_count -ne 1) { throw ("expected in_use_count 1, got " + $obj.in_use_count) }
    if ([int]$obj.candidate_count -ne 1) { throw ("expected candidate_count 1, got " + $obj.candidate_count) }
    if ([int]$obj.deleted_count -ne 1) { throw ("expected deleted_count 1, got " + $obj.deleted_count) }
    $byName = @{}
    foreach ($it in @($obj.items)) { $byName[[string]$it.name] = $it }
    if ([string]$byName['locked.tmp'].class -ne 'IN_USE_SKIPPED') { throw ('locked.tmp class should be IN_USE_SKIPPED, got ' + $byName['locked.tmp'].class) }
    if ([string]$byName['locked.tmp'].reason -ne 'PROTECTED_IN_USE') { throw 'locked.tmp reason should be PROTECTED_IN_USE' }
    if (-not (Test-Path -LiteralPath $lockedPath)) { throw 'locked.tmp disappeared' }
    if ((Get-Content -LiteralPath $lockedPath -Raw) -notmatch 'LLLL') { throw 'locked.tmp content changed' }
    if (Test-Path -LiteralPath (Join-Path $lk 'free.tmp')) { throw 'free.tmp was not recycled' }
}

Invoke-Stage -Name 'TempClean v0.5 IN_USE_SKIPPED whole folder (one locked child)' -Body {
    $lk = Join-Path $stateDir 'tempclean-inuse-folder'
    if (Test-Path -LiteralPath $lk) { Remove-Item -LiteralPath $lk -Recurse -Force }
    New-Item -ItemType Directory -Force -Path (Join-Path $lk 'old_pkg') | Out-Null
    $ascii = [System.Text.Encoding]::ASCII
    [System.IO.File]::WriteAllText((Join-Path $lk 'old_pkg\a.bin'), ('A' * 40), $ascii)
    [System.IO.File]::WriteAllText((Join-Path $lk 'old_pkg\locked.bin'), ('B' * 40), $ascii)
    [System.IO.File]::WriteAllText((Join-Path $lk 'other.tmp'), ('O' * 20), $ascii)
    Get-ChildItem -LiteralPath $lk -Recurse -Force | ForEach-Object {
        $_.LastWriteTime = (Get-Date).AddDays(-5)
        $_.CreationTime = (Get-Date).AddDays(-5)
    }
    (Get-Item -LiteralPath $lk).LastWriteTime = (Get-Date).AddDays(-5)
    $lockedPath = Join-Path $lk 'old_pkg\locked.bin'
    $fs = [System.IO.File]::Open($lockedPath, [System.IO.FileMode]::Open, [System.IO.FileAccess]::ReadWrite, [System.IO.FileShare]::None)
    try {
        $t = Invoke-WinSweep -Arguments @('-Mode', 'TempClean', '-TempRoot', $lk, '-AuditDir', $auditDir, '-Apply', '-Json')
    } finally { $fs.Dispose() }
    $obj = $t | ConvertFrom-Json
    if ([int]$obj.in_use_count -ne 1) { throw ("expected in_use_count 1, got " + $obj.in_use_count) }
    if ([int]$obj.candidate_count -ne 1) { throw ("expected candidate_count 1, got " + $obj.candidate_count) }
    if ([int]$obj.deleted_count -ne 1) { throw ("expected deleted_count 1, got " + $obj.deleted_count) }
    $byName = @{}
    foreach ($it in @($obj.items)) { $byName[[string]$it.name] = $it }
    if ([string]$byName['old_pkg'].class -ne 'IN_USE_SKIPPED') { throw ('old_pkg class should be IN_USE_SKIPPED, got ' + $byName['old_pkg'].class) }
    if (-not (Test-Path -LiteralPath (Join-Path $lk 'old_pkg\a.bin'))) { throw 'whole folder was not kept: a.bin missing' }
    if (-not (Test-Path -LiteralPath $lockedPath)) { throw 'whole folder was not kept: locked.bin missing' }
    if (Test-Path -LiteralPath (Join-Path $lk 'other.tmp')) { throw 'other.tmp was not recycled' }
}

Invoke-Stage -Name 'TempClean v0.5 -IncludeSystemTemp non-admin skipped_requires_admin' -Body {
    $tc = Join-Path $stateDir 'tempclean-sysadmin-fixture'
    if (Test-Path -LiteralPath $tc) { Remove-Item -LiteralPath $tc -Recurse -Force }
    New-Item -ItemType Directory -Force -Path (Join-Path $tc 'old_misc') | Out-Null
    $ascii = [System.Text.Encoding]::ASCII
    [System.IO.File]::WriteAllText((Join-Path $tc 'old_misc\x.bin'), ('M' * 30), $ascii)
    Get-ChildItem -LiteralPath $tc -Recurse -Force | ForEach-Object {
        $_.LastWriteTime = (Get-Date).AddDays(-5)
        $_.CreationTime = (Get-Date).AddDays(-5)
    }
    (Get-Item -LiteralPath $tc).LastWriteTime = (Get-Date).AddDays(-5)
    $prev = $env:WINSWEEP_SIMULATE_NONADMIN
    $env:WINSWEEP_SIMULATE_NONADMIN = '1'
    try {
        $t = Invoke-WinSweep -Arguments @('-Mode', 'TempClean', '-TempRoot', $tc, '-IncludeSystemTemp', '-AuditDir', $auditDir, '-Json')
        $obj = $t | ConvertFrom-Json
        if ($obj.elevated -ne $false) { throw 'elevated should be false in non-admin simulation' }
        if ($obj.include_system_temp -ne $true) { throw 'include_system_temp should be true' }
        $sk = @($obj.skipped_requires_admin)
        if ($sk.Count -ne 1) { throw ("expected 1 skipped_requires_admin root, got " + $sk.Count) }
        if ([string]$sk[0] -notmatch '\\Temp$') { throw ('skipped root should be the Windows Temp root: ' + $sk[0]) }
        if ($obj.dry_run -ne $true) { throw 'non-admin IncludeSystemTemp should stay dry-run' }
        if ([int]$obj.candidate_count -lt 1) { throw 'fixture candidate missing while system temp is skipped' }
        $t2 = Invoke-WinSweep -Arguments @('-Mode', 'TempClean', '-TempRoot', $tc, '-IncludeSystemTemp', '-AuditDir', $auditDir)
        Assert-Contains $t2 'SKIPPED_REQUIRES_ADMIN'
        Assert-Contains $t2 '-Elevate'
    } finally {
        if ($null -eq $prev) { Remove-Item Env:WINSWEEP_SIMULATE_NONADMIN -ErrorAction SilentlyContinue }
        else { $env:WINSWEEP_SIMULATE_NONADMIN = $prev }
    }
}

Invoke-Stage -Name 'TempClean v0.5 hard whitelist (System32 refused, Windows Temp opt-in only)' -Body {
    $psExe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $script = Join-Path $RepoDir 'win-sweep.ps1'
    $sys32 = Join-Path $env:SystemRoot 'System32'
    $r1 = Invoke-NativeCapture -Exe $psExe -Arguments @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $script, '-Mode', 'TempClean', '-TempRoot', $sys32, '-Json')
    Write-Host $r1.Text
    if ($r1.ExitCode -eq 0) { throw 'TempClean allowed System32 as a root' }
    if ($r1.Text -notmatch 'refusing protected system path') { throw 'System32 refusal message missing' }
    $sysTemp = Join-Path $env:SystemRoot 'Temp'
    $r2 = Invoke-NativeCapture -Exe $psExe -Arguments @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $script, '-Mode', 'TempClean', '-TempRoot', $sysTemp, '-Json')
    Write-Host $r2.Text
    if ($r2.ExitCode -eq 0) { throw 'Windows Temp allowed without -IncludeSystemTemp' }
    if ($r2.Text -notmatch 'IncludeSystemTemp') { throw 'Windows Temp opt-in refusal message missing' }
}

Invoke-Stage -Name 'TempClean v0.5 -Elevate on Administrator session (no relaunch)' -Body {
    $isAdmin = (New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    if (-not $isAdmin) { Write-Host 'runner is not Administrator - skipping the -Elevate admin-path assertion'; return }
    $tc = Join-Path $stateDir 'tempclean-elevate-fixture'
    if (Test-Path -LiteralPath $tc) { Remove-Item -LiteralPath $tc -Recurse -Force }
    New-Item -ItemType Directory -Force -Path (Join-Path $tc 'old_misc') | Out-Null
    $ascii = [System.Text.Encoding]::ASCII
    [System.IO.File]::WriteAllText((Join-Path $tc 'old_misc\x.bin'), ('E' * 30), $ascii)
    Get-ChildItem -LiteralPath $tc -Recurse -Force | ForEach-Object {
        $_.LastWriteTime = (Get-Date).AddDays(-5)
        $_.CreationTime = (Get-Date).AddDays(-5)
    }
    (Get-Item -LiteralPath $tc).LastWriteTime = (Get-Date).AddDays(-5)
    $t = Invoke-WinSweep -Arguments @('-Mode', 'TempClean', '-TempRoot', $tc, '-Elevate', '-AuditDir', $auditDir, '-Json')
    $obj = $t | ConvertFrom-Json
    if ($obj.elevated -ne $true) { throw '-Elevate should report elevated=true on an Administrator session' }
    if ([int]$obj.candidate_count -lt 1) { throw 'elevate fixture candidate missing' }
}

# -----------------------------------------------------------------------------
# 2c2b. Q179 -Elevate arg builder + script-scope $PSBoundParameters regression
#       + TempClean/TempDryRun roots label and [SYS] tag (steering UX item)
# -----------------------------------------------------------------------------
Invoke-Stage -Name 'Elevate arg builder (Q179: bound params kept, -Elevate stripped, switch-colon)' -Body {
    $defs = @(Get-WinSweepFunctionScriptBlocks -Names @('ConvertTo-PsLiteral', 'ConvertTo-ProcessArgument', 'Build-ElevateArgumentList'))
    foreach ($sb in $defs) { . $sb }
    $sp = 'C:\Tools\win sweep\win-sweep.ps1'
    $swOn = [System.Management.Automation.SwitchParameter]::new($true)
    $swOff = [System.Management.Automation.SwitchParameter]::new($false)
    $p1 = @{ Mode = 'TempClean'; Elevate = $swOn; IncludeSystemTemp = $swOn; Apply = $swOn; Json = $swOn }
    $a1 = Build-ElevateArgumentList -BoundParameters $p1 -ScriptPath $sp
    Write-Host ("args1: " + $a1)
    Assert-Contains $a1 '-NoProfile'
    Assert-Contains $a1 '-ExecutionPolicy Bypass'
    Assert-Contains $a1 '-Command "'
    Assert-Contains $a1 ("& '" + $sp + "'")
    Assert-Contains $a1 "-Mode 'TempClean'"
    Assert-Contains $a1 '-IncludeSystemTemp'
    Assert-Contains $a1 '-Apply'
    Assert-Contains $a1 '-Json'
    if ($a1 -match '-Elevate') { throw ('relaunch args must not contain -Elevate: ' + $a1) }
    if ($a1 -match '-NoExit') { throw ('non-interactive (-Json) run must not add -NoExit: ' + $a1) }
    if ($a1 -match ' -File ') { throw ('relaunch must use -Command, not -File: ' + $a1) }

    $p2 = @{ Mode = 'WorkSweep'; Elevate = $swOn; ProtectSourcePdf = $swOff; WorkRoot = 'C:\My Work\Codex' }
    $a2 = Build-ElevateArgumentList -BoundParameters $p2 -ScriptPath $sp -KeepOpen
    Write-Host ("args2: " + $a2)
    Assert-Contains $a2 '-NoExit'
    Assert-Contains $a2 "-Mode 'WorkSweep'"
    Assert-Contains $a2 '-ProtectSourcePdf:$false'
    Assert-Contains $a2 ("-WorkRoot 'C:\My Work\Codex'")
    if ($a2 -match '-Elevate') { throw ('relaunch args must not contain -Elevate: ' + $a2) }

    $p3 = @{ Mode = 'Scan'; Elevate = $swOn; Roots = @('C:\a b', 'C:\c'); MinAgeHours = 24 }
    $a3 = Build-ElevateArgumentList -BoundParameters $p3 -ScriptPath 'C:\win-sweep.ps1'
    Assert-Contains $a3 ("-Roots 'C:\a b','C:\c'")
    Assert-Contains $a3 '-MinAgeHours 24'
    if ($a3 -match '-Elevate') { throw ('relaunch args must not contain -Elevate: ' + $a3) }

    $p4 = @{ Elevate = $swOn }
    $a4 = Build-ElevateArgumentList -BoundParameters $p4 -ScriptPath 'C:\win-sweep.ps1'
    if ($a4 -match '-Mode') { throw ('only -Elevate bound: child should keep the default Mode: ' + $a4) }
    if ($a4 -match '-Elevate') { throw ('relaunch args must not contain -Elevate: ' + $a4) }
    Assert-Contains $a4 ("& 'C:\win-sweep.ps1'")
}

Invoke-Stage -Name 'Temp roots label + [SYS] tag helpers (roots for 2 roots, [SYS] for Windows Temp)' -Body {
    $defs = @(Get-WinSweepFunctionScriptBlocks -Names @('Get-SystemTempRootFull', 'Test-IsSystemTempRoot', 'Format-TempRootsLabel', 'Get-TempSysTag'))
    foreach ($sb in $defs) { . $sb }
    $userTemp = 'C:\Users\runner\AppData\Local\Temp'
    $sysTemp = Join-Path $env:SystemRoot 'Temp'
    $l1 = Format-TempRootsLabel -Roots @($userTemp) -Primary $userTemp
    if ($l1 -ne ('root ' + $userTemp)) { throw ('single root label wrong: ' + $l1) }
    $l2 = Format-TempRootsLabel -Roots @($userTemp, $sysTemp) -Primary $userTemp
    if ($l2 -ne ('roots ' + $userTemp + ', ' + $sysTemp)) { throw ('two root label wrong: ' + $l2) }
    $l0 = Format-TempRootsLabel -Roots @() -Primary $sysTemp
    if ($l0 -ne ('root ' + $sysTemp)) { throw ('fallback root label wrong: ' + $l0) }
    $tSys = Get-TempSysTag -Root $sysTemp
    if ($tSys -notmatch '^ .*\[SYS\]$') { throw ('system temp item should carry [SYS]: ' + $tSys) }
    $tUser = Get-TempSysTag -Root $userTemp
    if ($tUser -ne '') { throw ('user temp item must not carry [SYS]: ' + $tUser) }
}

Invoke-Stage -Name 'Elevate non-admin simulation (Q179: script-scope $PSBoundParameters forwarded, workdir kept)' -Body {
    $prevNon = $env:WINSWEEP_SIMULATE_NONADMIN
    $prevDry = $env:WINSWEEP_ELEVATE_DRY
    $env:WINSWEEP_SIMULATE_NONADMIN = '1'
    $env:WINSWEEP_ELEVATE_DRY = '1'
    try {
        # -Apply is present on purpose: the dry seam returns before any mode runs, so
        # nothing is cleaned, and the test proves -Apply reaches the relaunch args.
        $t = Invoke-WinSweep -Arguments @('-Mode', 'TempClean', '-Elevate', '-IncludeSystemTemp', '-Apply', '-Json', '-AuditDir', $auditDir)
    } finally {
        if ($null -eq $prevNon) { Remove-Item Env:WINSWEEP_SIMULATE_NONADMIN -ErrorAction SilentlyContinue } else { $env:WINSWEEP_SIMULATE_NONADMIN = $prevNon }
        if ($null -eq $prevDry) { Remove-Item Env:WINSWEEP_ELEVATE_DRY -ErrorAction SilentlyContinue } else { $env:WINSWEEP_ELEVATE_DRY = $prevDry }
    }
    Assert-Contains $t 'ELEVATION_DRY_RUN'
    if ($t -match 'ELEVATION_LAUNCHED') { throw 'WINSWEEP_ELEVATE_DRY must not launch Start-Process' }
    $argsLine = Get-DryElevateArgsLine -Text $t
    Write-Host ("relaunch args: " + $argsLine)
    if ([string]::IsNullOrEmpty($argsLine)) { throw 'elevation dry-run printed no args line' }
    Assert-Contains $argsLine "-Mode 'TempClean'"
    Assert-Contains $argsLine '-IncludeSystemTemp'
    Assert-Contains $argsLine '-Apply'
    Assert-Contains $argsLine '-Json'
    Assert-Contains $argsLine ("-AuditDir '" + $auditDir + "'")
    if ($argsLine -match '-Elevate') { throw ('-Elevate leaked into the relaunch args: ' + $argsLine) }
    if ($argsLine -match '-NoExit') { throw ('-Json relaunch must not add -NoExit: ' + $argsLine) }
    $workLine = ''
    foreach ($ln in ($t -split "`n")) {
        if ($ln -match '^\s*workdir:\s*(.+)$') { $workLine = $Matches[1].Trim() }
    }
    if ([string]::IsNullOrEmpty($workLine)) { throw 'elevation dry-run printed no workdir line' }
    if ($workLine -match '(?i)\\system32$') { throw ('relaunch workdir fell back to System32: ' + $workLine) }
    if ($workLine.TrimEnd('\') -ine $RepoDir.TrimEnd('\')) { throw ('relaunch workdir should be the caller directory: ' + $workLine + ' (expected ' + $RepoDir + ')') }
}

Invoke-Stage -Name 'Elevate relaunch round-trip (Q179: child binds -Mode TempClean and -TempRoot after -Command)' -Body {
    $psExe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $fx = Join-Path $stateDir 'elevate-args-fixture'
    if (Test-Path -LiteralPath $fx) { Remove-Item -LiteralPath $fx -Recurse -Force }
    New-Item -ItemType Directory -Force -Path (Join-Path $fx 'old_misc') | Out-Null
    $ascii = [System.Text.Encoding]::ASCII
    [System.IO.File]::WriteAllText((Join-Path $fx 'old_misc\x.bin'), ('X' * 30), $ascii)
    Get-ChildItem -LiteralPath $fx -Recurse -Force | ForEach-Object {
        $_.LastWriteTime = (Get-Date).AddDays(-5)
        $_.CreationTime = (Get-Date).AddDays(-5)
    }
    (Get-Item -LiteralPath $fx).LastWriteTime = (Get-Date).AddDays(-5)
    $prevNon = $env:WINSWEEP_SIMULATE_NONADMIN
    $prevDry = $env:WINSWEEP_ELEVATE_DRY
    $env:WINSWEEP_SIMULATE_NONADMIN = '1'
    $env:WINSWEEP_ELEVATE_DRY = '1'
    try {
        $t = Invoke-WinSweep -Arguments @('-Mode', 'TempClean', '-Elevate', '-TempRoot', $fx, '-AuditDir', $auditDir, '-Json')
    } finally {
        if ($null -eq $prevNon) { Remove-Item Env:WINSWEEP_SIMULATE_NONADMIN -ErrorAction SilentlyContinue } else { $env:WINSWEEP_SIMULATE_NONADMIN = $prevNon }
        if ($null -eq $prevDry) { Remove-Item Env:WINSWEEP_ELEVATE_DRY -ErrorAction SilentlyContinue } else { $env:WINSWEEP_ELEVATE_DRY = $prevDry }
    }
    $argsLine = Get-DryElevateArgsLine -Text $t
    if ([string]::IsNullOrEmpty($argsLine)) { throw 'elevation dry-run printed no args line' }
    Write-Host ("relaunch args: " + $argsLine)
    Assert-Contains $argsLine "-Mode 'TempClean'"
    Assert-Contains $argsLine ("-TempRoot '" + $fx + "'")
    $r = Invoke-ProcessStartInfo -Exe $psExe -Arguments $argsLine
    if ($r.ExitCode -ne 0) { throw ("relaunch child exited " + $r.ExitCode + ": " + $r.ErrorText) }
    $obj = $r.Text | ConvertFrom-Json
    if ([string]$obj.mode -ne 'TempClean') { throw ('relaunch child ran the wrong mode: ' + $obj.mode) }
    if ([string]$obj.temp_root -ne $fx) { throw ('relaunch child temp_root mismatch: ' + $obj.temp_root) }
    if ($obj.dry_run -ne $true) { throw 'relaunch child should stay a dry run' }
    if ([int]$obj.candidate_count -lt 1) { throw 'relaunch child saw no candidate' }
    if (-not (Test-Path -LiteralPath (Join-Path $fx 'old_misc\x.bin'))) { throw 'relaunch child removed fixture content' }
}

Invoke-Stage -Name 'TempClean -IncludeSystemTemp admin header (roots label + [SYS] tag)' -Body {
    $isAdmin = (New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    if (-not $isAdmin) { Write-Host 'runner is not Administrator - skipping the -IncludeSystemTemp header assertion'; return }
    $tc = Join-Path $stateDir 'tempclean-syshdr-fixture'
    if (Test-Path -LiteralPath $tc) { Remove-Item -LiteralPath $tc -Recurse -Force }
    New-Item -ItemType Directory -Force -Path (Join-Path $tc 'old_misc') | Out-Null
    $ascii = [System.Text.Encoding]::ASCII
    [System.IO.File]::WriteAllText((Join-Path $tc 'old_misc\x.bin'), ('H' * 30), $ascii)
    Get-ChildItem -LiteralPath $tc -Recurse -Force | ForEach-Object {
        $_.LastWriteTime = (Get-Date).AddDays(-5)
        $_.CreationTime = (Get-Date).AddDays(-5)
    }
    (Get-Item -LiteralPath $tc).LastWriteTime = (Get-Date).AddDays(-5)
    $sysTemp = Join-Path $env:SystemRoot 'Temp'
    $probe = Join-Path $sysTemp ('winsweep-ci-sysprobe-' + [Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Force -Path $probe | Out-Null
    [System.IO.File]::WriteAllText((Join-Path $probe 'sys-probe.tmp'), ('S' * 40), $ascii)
    (Get-Item -LiteralPath $probe).LastWriteTime = (Get-Date).AddDays(-5)
    (Get-Item -LiteralPath (Join-Path $probe 'sys-probe.tmp')).LastWriteTime = (Get-Date).AddDays(-5)
    try {
        $t = Invoke-WinSweep -Arguments @('-Mode', 'TempClean', '-TempRoot', $tc, '-IncludeSystemTemp', '-AuditDir', $auditDir)
    } finally {
        if (Test-Path -LiteralPath $probe) { Remove-Item -LiteralPath $probe -Recurse -Force }
    }
    $hdr = @($t -split "`n" | Where-Object { $_ -match 'win-sweep TempClean \(DRY-RUN\) ===' })
    if ($hdr.Count -ne 1) { throw 'TempClean header line missing' }
    if ($hdr[0] -notmatch [regex]::Escape('roots ' + $tc + ', ' + $sysTemp)) { throw ('header should list both roots: ' + $hdr[0]) }
    $probeName = Split-Path -Leaf $probe
    $hit = @($t -split "`n" | Where-Object { $_ -match [regex]::Escape($probeName) })
    if ($hit.Count -lt 1) { throw ('Windows Temp probe item missing from tempclean output: ' + $probeName) }
    if ($hit[0] -notmatch '\[SYS\]') { throw ('Windows Temp item should carry the [SYS] tag: ' + $hit[0]) }
}

# -----------------------------------------------------------------------------
# 2c3. v0.5 WorkSweep (work\packages, render cache, test .exe; outputs/.git/IN_USE protected)
# -----------------------------------------------------------------------------
Invoke-Stage -Name 'Build WorkSweep fixture' -Body {
    $ws = Join-Path $stateDir 'worksweep-fixture'
    if (Test-Path -LiteralPath $ws) { Remove-Item -LiteralPath $ws -Recurse -Force }
    $proj = Join-Path $ws '2026-11-13\physics-paper'
    $w = Join-Path $proj 'work'
    New-Item -ItemType Directory -Force -Path (Join-Path $w 'packages\pkg') | Out-Null
    New-Item -ItemType Directory -Force -Path (Join-Path $w 'readability-check') | Out-Null
    New-Item -ItemType Directory -Force -Path (Join-Path $proj 'outputs') | Out-Null
    New-Item -ItemType Directory -Force -Path (Join-Path $w 'outputs') | Out-Null
    $ascii = [System.Text.Encoding]::ASCII
    [System.IO.File]::WriteAllText((Join-Path $w 'packages\pkg\a.dll'), ('d' * 300), $ascii)
    [System.IO.File]::WriteAllText((Join-Path $w 'source.pdf'), ('s' * 200), $ascii)
    [System.IO.File]::WriteAllText((Join-Path $w 'question_render.pdf'), ('p' * 120), $ascii)
    [System.IO.File]::WriteAllText((Join-Path $w 'packed_01.png'), ('i' * 80), $ascii)
    [System.IO.File]::WriteAllText((Join-Path $w 'locked_render.png'), ('l' * 90), $ascii)
    New-Item -ItemType Directory -Force -Path (Join-Path $w 'node_modules\dep') | Out-Null
    [System.IO.File]::WriteAllText((Join-Path $w 'node_modules\dep\logo.png'), ('z' * 40), $ascii)
    [System.IO.File]::WriteAllText((Join-Path $w 'readability-check\1392.exe'), ('e' * 60), $ascii)
    [System.IO.File]::WriteAllText((Join-Path $w 'work-check.exe'), ('e' * 50), $ascii)
    [System.IO.File]::WriteAllText((Join-Path $w 'fresh-check.exe'), ('f' * 20), $ascii)
    [System.IO.File]::WriteAllText((Join-Path $w 'notes.txt'), ('n' * 10), $ascii)
    New-Item -ItemType Directory -Force -Path (Join-Path $w 'acquire') | Out-Null
    New-Item -ItemType Directory -Force -Path (Join-Path $w 'examples\movies') | Out-Null
    [System.IO.File]::WriteAllText((Join-Path $w 'acquire\a09.pdf'), ('a' * 60), $ascii)
    [System.IO.File]::WriteAllText((Join-Path $w 'examples\movies\clip.tif'), ('t' * 60), $ascii)
    [System.IO.File]::WriteAllText((Join-Path $proj 'outputs\result.docx'), ('o' * 400), $ascii)
    [System.IO.File]::WriteAllText((Join-Path $w 'outputs\keep.png'), ('k' * 70), $ascii)
    $gp = Join-Path $ws '2026-08-31\git-proj'
    New-Item -ItemType Directory -Force -Path (Join-Path $gp '.git') | Out-Null
    New-Item -ItemType Directory -Force -Path (Join-Path $gp 'work\packages') | Out-Null
    [System.IO.File]::WriteAllText((Join-Path $gp '.git\HEAD'), 'ref: refs/heads/main', $ascii)
    [System.IO.File]::WriteAllText((Join-Path $gp 'work\packages\x.dll'), ('g' * 90), $ascii)
    [System.IO.File]::WriteAllText((Join-Path $gp 'work\old-render.png'), ('r' * 30), $ascii)
    $proj2 = Join-Path $ws '2026-09-19\docx-task'
    New-Item -ItemType Directory -Force -Path (Join-Path $proj2 'work\packages') | Out-Null
    [System.IO.File]::WriteAllText((Join-Path $proj2 'work\packages\locked.dll'), ('L' * 100), $ascii)
    [System.IO.File]::WriteAllText((Join-Path $proj2 'work\packages\other.dll'), ('O' * 100), $ascii)
    New-Item -ItemType Directory -Force -Path (Join-Path $ws '2026-12-15') | Out-Null
    Get-ChildItem -LiteralPath $ws -Recurse -Force | ForEach-Object {
        $_.LastWriteTime = (Get-Date).AddDays(-10)
        $_.CreationTime = (Get-Date).AddDays(-10)
    }
    (Get-Item -LiteralPath $ws).LastWriteTime = (Get-Date).AddDays(-10)
    (Get-Item -LiteralPath (Join-Path $w 'fresh-check.exe')).LastWriteTime = (Get-Date)
    Write-Host "worksweep fixture: $ws"
}

Invoke-Stage -Name 'WorkSweep dry-run (-Json protections, IN_USE_SKIPPED)' -Body {
    $ws = Join-Path $stateDir 'worksweep-fixture'
    $w = Join-Path $ws '2026-11-13\physics-paper\work'
    $lockedFile = Join-Path $w 'locked_render.png'
    $lockedPkg = Join-Path $ws '2026-09-19\docx-task\work\packages\locked.dll'
    $fs1 = [System.IO.File]::Open($lockedFile, [System.IO.FileMode]::Open, [System.IO.FileAccess]::ReadWrite, [System.IO.FileShare]::None)
    $fs2 = [System.IO.File]::Open($lockedPkg, [System.IO.FileMode]::Open, [System.IO.FileAccess]::ReadWrite, [System.IO.FileShare]::None)
    try {
        $t = Invoke-WinSweep -Arguments @('-Mode', 'WorkSweep', '-WorkRoot', $ws, '-AuditDir', $auditDir, '-Json')
        $dry = $t | ConvertFrom-Json
        if ($dry.dry_run -ne $true -or $dry.applied -eq $true) { throw 'WorkSweep dry-run flags wrong' }
        if ([int]$dry.candidate_count -ne 5) { throw ("expected 5 WorkSweep candidates, got " + $dry.candidate_count) }
        if ([int]$dry.in_use_count -ne 2) { throw ("expected in_use_count 2, got " + $dry.in_use_count) }
        if ([int]$dry.protected_count -ne 3) { throw ("expected protected_count 3, got " + $dry.protected_count) }
        $byName = @{}
        foreach ($it in @($dry.items)) { $byName[[string]$it.name] = $it }
        if ([string]$byName['source.pdf'].class -ne 'PROTECTED_SOURCE') { throw 'source.pdf should be PROTECTED_SOURCE' }
        if ([string]$byName['source.pdf'].reason -ne 'PROTECTED_SOURCE_PDF') { throw 'source.pdf reason wrong' }
        if ([string]$byName['fresh-check.exe'].class -ne 'RECENT') { throw 'fresh-check.exe should be RECENT' }
        if ([string]$byName['locked_render.png'].class -ne 'IN_USE_SKIPPED') { throw 'locked_render.png should be IN_USE_SKIPPED' }
        if ([string]$byName['locked_render.png'].reason -ne 'PROTECTED_IN_USE') { throw 'locked_render.png reason wrong' }
        if ([string]$byName['question_render.pdf'].target -ne 'RENDER_CACHE') { throw 'question_render.pdf target wrong' }
        if ([string]$byName['1392.exe'].target -ne 'TEST_EXE') { throw '1392.exe target wrong' }
        $pkg1 = @($dry.items | Where-Object { $_.path -like '*physics-paper\work\packages' })
        if ($pkg1.Count -ne 1 -or [string]$pkg1[0].class -ne 'CANDIDATE' -or [string]$pkg1[0].target -ne 'PACKAGES') { throw 'physics-paper work\packages should be a PACKAGES candidate' }
        $pkg2 = @($dry.items | Where-Object { $_.path -like '*docx-task\work\packages' })
        if ($pkg2.Count -ne 1 -or [string]$pkg2[0].class -ne 'IN_USE_SKIPPED') { throw 'docx-task work\packages should be IN_USE_SKIPPED (whole folder)' }
        foreach ($it in @($dry.items)) {
            if ([string]$it.path -match '\\outputs\\') { throw ('outputs leaked into WorkSweep items: ' + $it.path) }
            if ([string]$it.path -match 'git-proj') { throw ('git repo work leaked into WorkSweep items: ' + $it.path) }
            if ([string]$it.path -match '\\node_modules\\') { throw ('dependency dir leaked into WorkSweep items: ' + $it.path) }
            if ([string]$it.path -match '\\acquire\\|\\examples\\|\\movies\\') { throw ('data dir leaked into WorkSweep items: ' + $it.path) }
        }
        if (@($dry.git_protected).Count -ne 1) { throw ("expected 1 git_protected work dir, got " + @($dry.git_protected).Count) }
        if (@($dry.git_protected)[0] -notmatch 'git-proj\\work$') { throw 'git_protected path wrong' }
        if (@($dry.empty_date_folders).Count -ne 1) { throw 'expected 1 empty date folder reported' }
        if (@($dry.empty_date_folders)[0] -notmatch '2026-12-15$') { throw 'empty date folder path wrong' }
        if ([string](@($dry.targets)[0].target) -ne 'PACKAGES') { throw 'WorkSweep target order should start with PACKAGES' }
        if (-not (Test-Path -LiteralPath (Join-Path $w 'packages'))) { throw 'dry-run deleted work\packages' }
        if (-not (Test-Path -LiteralPath (Join-Path $ws '2026-11-13\physics-paper\outputs\result.docx'))) { throw 'dry-run touched outputs' }
        $t2 = Invoke-WinSweep -Arguments @('-Mode', 'WorkSweep', '-WorkRoot', $ws, '-AuditDir', $auditDir)
        Assert-Contains $t2 'win-sweep WorkSweep (DRY-RUN)'
        Assert-Contains $t2 'PROTECTED_SOURCE'
        Assert-Contains $t2 'IN_USE_SKIPPED'
        Assert-Contains $t2 'PROTECTED_IN_USE'
        Assert-Contains $t2 'ProtectSourcePdf: ON'
        Assert-Contains $t2 'REPORT_ONLY: PROTECTED_GIT_REPO'
        Assert-Contains $t2 'REPORT_ONLY: EMPTY_DATE_DIR'
    } finally { $fs1.Dispose(); $fs2.Dispose() }
}

Invoke-Stage -Name 'WorkSweep guards (1-day floor, outputs/system root refused, ProtectSourcePdf off)' -Body {
    $ws = Join-Path $stateDir 'worksweep-fixture'
    $t = Invoke-WinSweep -Arguments @('-Mode', 'WorkSweep', '-WorkRoot', $ws, '-WorkMinAgeDays', '0', '-AuditDir', $auditDir, '-Json')
    $obj = $t | ConvertFrom-Json
    if ([double]$obj.min_age_days -ne 1) { throw ("expected min_age_days 1, got " + $obj.min_age_days) }
    if ($obj.min_age_clamped -ne $true) { throw 'min_age_clamped should be true' }
    $psExe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $script = Join-Path $RepoDir 'win-sweep.ps1'
    # -File cannot parse -Switch:$false - use -Command for the switch-colon form.
    $offCmd = "& '" + $script.Replace("'", "''") + "' -Mode WorkSweep -WorkRoot '" + $ws.Replace("'", "''") + "' -ProtectSourcePdf:`$false -AuditDir '" + $auditDir.Replace("'", "''") + "' -Json"
    $rOff = Invoke-NativeCapture -Exe $psExe -Arguments @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-Command', $offCmd)
    if ($rOff.ExitCode -ne 0) { throw ("ProtectSourcePdf:`$false run failed (" + $rOff.ExitCode + "): " + $rOff.Text) }
    $t2 = $rOff.Text
    $obj2 = $t2 | ConvertFrom-Json
    $src = @($obj2.items | Where-Object { $_.name -eq 'source.pdf' })
    if ($src.Count -ne 1 -or [string]$src[0].class -ne 'CANDIDATE') { throw 'ProtectSourcePdf:$false should make source.pdf a candidate' }
    if ([int]$obj2.candidate_count -ne 8) { throw ("expected 8 candidates with ProtectSourcePdf off, got " + $obj2.candidate_count) }
    $outRoot = Join-Path $ws '2026-11-13\physics-paper\outputs'
    $r1 = Invoke-NativeCapture -Exe $psExe -Arguments @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $script, '-Mode', 'WorkSweep', '-WorkRoot', $outRoot, '-Json')
    Write-Host $r1.Text
    if ($r1.ExitCode -eq 0) { throw 'WorkSweep allowed an outputs folder as root' }
    if ($r1.Text -notmatch 'refusing WorkSweep root inside outputs') { throw 'outputs root refusal message missing' }
    $r2 = Invoke-NativeCapture -Exe $psExe -Arguments @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $script, '-Mode', 'WorkSweep', '-WorkRoot', (Join-Path $env:SystemRoot 'System32'), '-Json')
    Write-Host $r2.Text
    if ($r2.ExitCode -eq 0) { throw 'WorkSweep allowed System32 as root' }
    if ($r2.Text -notmatch 'refusing protected system path') { throw 'system root refusal message missing' }
    $r3 = Invoke-NativeCapture -Exe $psExe -Arguments @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $script, '-Mode', 'WorkSweep', '-WorkRoot', $ws, '-Permanent')
    if ($r3.ExitCode -eq 0) { throw 'WorkSweep -Permanent without -Apply -Force should fail' }
    if ($r3.Text -notmatch 'Permanent delete requires both -Apply and -Force') { throw 'WorkSweep permanent guard message missing' }
}

Invoke-Stage -Name 'WorkSweep -Apply (Recycle Bin; outputs, source.pdf, IN_USE survive)' -Body {
    $ws = Join-Path $stateDir 'worksweep-fixture'
    $w = Join-Path $ws '2026-11-13\physics-paper\work'
    $lockedFile = Join-Path $w 'locked_render.png'
    $lockedPkg = Join-Path $ws '2026-09-19\docx-task\work\packages\locked.dll'
    $fs1 = [System.IO.File]::Open($lockedFile, [System.IO.FileMode]::Open, [System.IO.FileAccess]::ReadWrite, [System.IO.FileShare]::None)
    $fs2 = [System.IO.File]::Open($lockedPkg, [System.IO.FileMode]::Open, [System.IO.FileAccess]::ReadWrite, [System.IO.FileShare]::None)
    try {
        $t = Invoke-WinSweep -Arguments @('-Mode', 'WorkSweep', '-WorkRoot', $ws, '-AuditDir', $auditDir, '-Apply', '-Json')
    } finally { $fs1.Dispose(); $fs2.Dispose() }
    $obj = $t | ConvertFrom-Json
    if ($obj.applied -ne $true) { throw 'WorkSweep apply JSON not applied' }
    if ([int]$obj.deleted_count -ne 5) { throw ("expected deleted_count 5, got " + $obj.deleted_count) }
    if ([int]$obj.in_use_count -ne 2) { throw ("expected in_use_count 2, got " + $obj.in_use_count) }
    if ([int]$obj.locked_count -ne 0 -or [int]$obj.failed_count -ne 0) { throw ("locked/failed not zero: " + $obj.locked_count + '/' + $obj.failed_count) }
    foreach ($rel in @('work\packages', 'work\question_render.pdf', 'work\packed_01.png',
                       'work\readability-check\1392.exe', 'work\work-check.exe')) {
        if (Test-Path -LiteralPath (Join-Path $ws ('2026-11-13\physics-paper\' + $rel))) { throw ("candidate still exists after apply: " + $rel) }
    }
    foreach ($rel in @('2026-11-13\physics-paper\outputs\result.docx', '2026-11-13\physics-paper\work\source.pdf',
                       '2026-11-13\physics-paper\work\locked_render.png', '2026-11-13\physics-paper\work\fresh-check.exe',
                       '2026-11-13\physics-paper\work\acquire\a09.pdf', '2026-11-13\physics-paper\work\examples\movies\clip.tif', '2026-11-13\physics-paper\work\notes.txt', '2026-11-13\physics-paper\work\outputs\keep.png',
                       '2026-09-19\docx-task\work\packages\locked.dll', '2026-09-19\docx-task\work\packages\other.dll',
                       '2026-08-31\git-proj\work\packages\x.dll', '2026-08-31\git-proj\work\old-render.png',
                       '2026-12-15')) {
        if (-not (Test-Path -LiteralPath (Join-Path $ws $rel))) { throw ("protected item disappeared: " + $rel) }
    }
    $audit = Join-Path $auditDir ('audit-' + (Get-Date -Format 'yyyy-MM-dd') + '.jsonl')
    if (-not (Test-Path -LiteralPath $audit)) { throw 'audit jsonl missing after WorkSweep' }
    $auditText = Get-Content -LiteralPath $audit -Raw
    if ($auditText -notmatch '"action":"worksweep"') { throw 'worksweep audit entry missing' }
}

Invoke-Stage -Name 'Elevate relaunch round-trip (Q179: -ProtectSourcePdf:$false via -Command)' -Body {
    $psExe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $script = Join-Path $RepoDir 'win-sweep.ps1'
    $ws = Join-Path $stateDir 'worksweep-fixture'
    $prevNon = $env:WINSWEEP_SIMULATE_NONADMIN
    $prevDry = $env:WINSWEEP_ELEVATE_DRY
    $env:WINSWEEP_SIMULATE_NONADMIN = '1'
    $env:WINSWEEP_ELEVATE_DRY = '1'
    try {
        # -File cannot parse -Switch:$false, so the non-admin parent call uses -Command too.
        $cmd = "& '" + $script.Replace("'", "''") + "' -Mode WorkSweep -Elevate -ProtectSourcePdf:`$false -WorkRoot '" + $ws.Replace("'", "''") + "' -AuditDir '" + $auditDir.Replace("'", "''") + "' -Json"
        $r0 = Invoke-NativeCapture -Exe $psExe -Arguments @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-Command', $cmd)
    } finally {
        if ($null -eq $prevNon) { Remove-Item Env:WINSWEEP_SIMULATE_NONADMIN -ErrorAction SilentlyContinue } else { $env:WINSWEEP_SIMULATE_NONADMIN = $prevNon }
        if ($null -eq $prevDry) { Remove-Item Env:WINSWEEP_ELEVATE_DRY -ErrorAction SilentlyContinue } else { $env:WINSWEEP_ELEVATE_DRY = $prevDry }
    }
    if ($r0.ExitCode -ne 0) { throw ("elevate dry run failed (" + $r0.ExitCode + "): " + $r0.Text) }
    $argsLine = Get-DryElevateArgsLine -Text $r0.Text
    Write-Host ("relaunch args: " + $argsLine)
    if ([string]::IsNullOrEmpty($argsLine)) { throw 'elevation dry-run printed no args line' }
    Assert-Contains $argsLine "-Mode 'WorkSweep'"
    Assert-Contains $argsLine '-ProtectSourcePdf:$false'
    Assert-Contains $argsLine ("-WorkRoot '" + $ws + "'")
    if ($argsLine -match '-Elevate') { throw ('-Elevate leaked into the relaunch args: ' + $argsLine) }
    $r = Invoke-ProcessStartInfo -Exe $psExe -Arguments $argsLine
    if ($r.ExitCode -ne 0) { throw ("relaunch child exited " + $r.ExitCode + ": " + $r.ErrorText) }
    $obj = $r.Text | ConvertFrom-Json
    if ([string]$obj.mode -ne 'WorkSweep') { throw ('relaunch child ran the wrong mode: ' + $obj.mode) }
    if ($obj.protect_source_pdf -ne $false) { throw 'relaunch child did not receive -ProtectSourcePdf:$false' }
    if ([string]$obj.work_root -ne $ws) { throw ('relaunch child work_root mismatch: ' + $obj.work_root) }
}

# -----------------------------------------------------------------------------
# 2d. v0.4 Hygiene (Spotify prefs .bak+512, Brave Cache dirs, VS Temp cause)
# -----------------------------------------------------------------------------
Invoke-Stage -Name 'Build Hygiene fixture' -Body {
    $sp = Join-Path $stateDir 'spotify-prefs'
    [System.IO.File]::WriteAllText($sp, "volume=5`nstorage.size=0`n", [System.Text.Encoding]::UTF8)
    $braveH = Join-Path $stateDir 'brave-hygiene'
    if (Test-Path -LiteralPath $braveH) { Remove-Item -LiteralPath $braveH -Recurse -Force }
    $ascii = [System.Text.Encoding]::ASCII
    foreach ($rel in @('Service Worker\CacheStorage', 'Code Cache', 'GPUCache', 'Cache\Cache_Data')) {
        New-Item -ItemType Directory -Force -Path (Join-Path $braveH $rel) | Out-Null
        [System.IO.File]::WriteAllText((Join-Path $braveH ($rel + '\f.bin')), ('x' * 1000), $ascii)
    }
    [System.IO.File]::WriteAllText((Join-Path $braveH 'Login Data'), 'logins', $ascii)
    $vsH = Join-Path $stateDir 'vs-hygiene'
    if (Test-Path -LiteralPath $vsH) { Remove-Item -LiteralPath $vsH -Recurse -Force }
    foreach ($d in @('inst1', 'inst2')) {
        New-Item -ItemType Directory -Force -Path (Join-Path $vsH $d) | Out-Null
        [System.IO.File]::WriteAllText((Join-Path $vsH ($d + '\setup.exe')), ('x' * 100), $ascii)
    }
    Write-Host "hygiene fixtures: $sp $braveH $vsH"
}

Invoke-Stage -Name 'Hygiene dry-run (-Json)' -Body {
    $sp = Join-Path $stateDir 'spotify-prefs'
    $braveH = Join-Path $stateDir 'brave-hygiene'
    $vsH = Join-Path $stateDir 'vs-hygiene'
    $t = Invoke-WinSweep -Arguments @('-Mode', 'Hygiene', '-SpotifyPrefsPath', $sp, '-BraveUserData', $braveH,
        '-TempRoot', $vsH, '-BraveMaxGB', '0.000001', '-VSHygieneGiB', '0.0000001', '-AuditDir', $auditDir, '-Json')
    $obj = $t | ConvertFrom-Json
    if ($obj.dry_run -ne $true -or $obj.applied -eq $true) { throw 'Hygiene dry-run flags wrong' }
    if ($obj.spotify.exists -ne $true -or $obj.spotify.ok -ne $false) { throw 'spotify prefs state wrong' }
    if ([string]$obj.spotify.current -ne '0') { throw ("spotify current expected 0, got " + $obj.spotify.current) }
    if ([string]$obj.spotify.action -ne 'set_storage_size_512') { throw 'spotify action wrong' }
    if ($obj.spotify.changed -eq $true) { throw 'dry-run must not change spotify prefs' }
    if ([long]$obj.brave.total_bytes -ne 4000) { throw ("brave total_bytes expected 4000, got " + $obj.brave.total_bytes) }
    if ($obj.brave.warn -ne $true) { throw 'brave warn missing' }
    if (@($obj.brave.dirs).Count -ne 4) { throw 'brave cache dirs expected 4' }
    if ([int]$obj.vs_temp.folder_count -ne 2) { throw 'vs_temp folder_count expected 2' }
    if ($obj.vs_temp.warn -ne $true -or $obj.vs_temp.repeated -ne $true) { throw 'vs_temp warn/repeated missing' }
    if ([string]$obj.vs_temp.cause -notmatch 'Visual Studio installer') { throw 'vs_temp cause missing' }
    if ([string]$obj.vs_temp.recommendation -notmatch 'TempClean -Apply') { throw 'vs_temp recommendation missing' }
    $body = [System.IO.File]::ReadAllText($sp)
    if ($body -notmatch 'storage\.size=0') { throw 'dry-run modified spotify prefs' }
    if (Test-Path -LiteralPath ($sp + '.bak')) { throw 'dry-run created prefs .bak' }
    Write-Host ("hygiene brave_bytes={0} vs_folders={1}" -f $obj.brave.total_bytes, $obj.vs_temp.folder_count)
}

Invoke-Stage -Name 'Hygiene dry-run (text)' -Body {
    $sp = Join-Path $stateDir 'spotify-prefs'
    $braveH = Join-Path $stateDir 'brave-hygiene'
    $vsH = Join-Path $stateDir 'vs-hygiene'
    $t = Invoke-WinSweep -Arguments @('-Mode', 'Hygiene', '-SpotifyPrefsPath', $sp, '-BraveUserData', $braveH,
        '-TempRoot', $vsH, '-BraveMaxGB', '0.000001', '-VSHygieneGiB', '0.0000001')
    Assert-Contains $t 'win-sweep Hygiene (DRY-RUN)'
    Assert-Contains $t 'Spotify prefs'
    Assert-Contains $t 'Brave Cache'
    Assert-Contains $t 'SIZE_LIMIT WARNING'
    Assert-Contains $t 'VS Temp: 2 installer folders'
    Assert-Contains $t 'recommendation:'
    Assert-Contains $t 'NOT registered'
}

Invoke-Stage -Name 'Hygiene -Apply (backup .bak then storage.size=512)' -Body {
    $sp = Join-Path $stateDir 'spotify-prefs'
    $braveH = Join-Path $stateDir 'brave-hygiene'
    $vsH = Join-Path $stateDir 'vs-hygiene'
    $t = Invoke-WinSweep -Arguments @('-Mode', 'Hygiene', '-SpotifyPrefsPath', $sp, '-BraveUserData', $braveH,
        '-TempRoot', $vsH, '-BraveMaxGB', '0.000001', '-VSHygieneGiB', '0.0000001', '-Apply', '-Json')
    $obj = $t | ConvertFrom-Json
    if ($obj.applied -ne $true) { throw 'Hygiene apply not applied' }
    if ($obj.spotify.changed -ne $true -or $obj.spotify.ok -ne $true) { throw 'spotify not updated' }
    if ([string]$obj.spotify.current -ne '512') { throw 'spotify current not 512' }
    if ([string]$obj.spotify.backup_path -notmatch '\.bak$') { throw 'spotify backup_path missing' }
    $body = [System.IO.File]::ReadAllText($sp)
    if ($body -notmatch 'storage\.size=512') { throw 'storage.size=512 not written' }
    if ($body -notmatch 'volume=5') { throw 'unrelated prefs line lost' }
    $bak = [System.IO.File]::ReadAllText($sp + '.bak')
    if ($bak -notmatch 'storage\.size=0') { throw '.bak does not hold the original prefs' }
    if ([System.IO.File]::ReadAllText((Join-Path $braveH 'Login Data')) -ne 'logins') { throw 'brave Login Data touched' }
    if (-not (Test-Path -LiteralPath (Join-Path $braveH 'Service Worker\CacheStorage\f.bin'))) { throw 'brave cache removed by Hygiene' }
    if (-not (Test-Path -LiteralPath (Join-Path $vsH 'inst1\setup.exe'))) { throw 'vs temp removed by Hygiene' }
    $auditFile = Join-Path $auditDir ('audit-' + (Get-Date -Format 'yyyy-MM-dd') + '.jsonl')
    $auditText = Get-Content -LiteralPath $auditFile -Raw
    if ($auditText -notmatch '"action":"hygiene"') { throw 'hygiene audit entry missing' }
    $t2 = Invoke-WinSweep -Arguments @('-Mode', 'Hygiene', '-SpotifyPrefsPath', $sp, '-BraveUserData', $braveH,
        '-TempRoot', $vsH, '-AuditDir', $auditDir)
    Assert-Contains $t2 'OK (512)'
}

Invoke-Stage -Name 'Hygiene -EmitScheduledTaskScript (text only, nothing registered)' -Body {
    $sp = Join-Path $stateDir 'spotify-prefs'
    $braveH = Join-Path $stateDir 'brave-hygiene'
    $vsH = Join-Path $stateDir 'vs-hygiene'
    $t = Invoke-WinSweep -Arguments @('-Mode', 'Hygiene', '-SpotifyPrefsPath', $sp, '-BraveUserData', $braveH,
        '-TempRoot', $vsH, '-EmitScheduledTaskScript', '-Json')
    $obj = $t | ConvertFrom-Json
    $scr = [string]$obj.scheduled_task_script
    if ($scr -notmatch 'NOT registered automatically') { throw 'scheduled script header missing' }
    if ($scr -notmatch 'schtasks /Create') { throw 'schtasks line missing from emitted script' }
    if ($scr -notmatch 'TempClean -Apply') { throw 'TempClean -Apply missing from emitted script' }
    if ($scr -notmatch '-Mode Hygiene') { throw 'Hygiene step missing from emitted script' }
    if ($scr -match 'Register-ScheduledTask') { throw 'emitted script must not register a task' }
    $q = Invoke-NativeCapture -Exe 'schtasks' -Arguments @('/Query', '/TN', 'WinSweep-Hygiene')
    Write-Host ("schtasks query exit code = " + $q.ExitCode)
    if ($q.ExitCode -eq 0) { throw 'WinSweep-Hygiene scheduled task was unexpectedly registered' }
}

# -----------------------------------------------------------------------------
# 2e. v0.4 RepoAudit (Documents duplicate candidates / protected repos, report only)
# -----------------------------------------------------------------------------
Invoke-Stage -Name 'Build RepoAudit fixture' -Body {
    $docsFx = Join-Path $stateDir 'docs-fixture'
    if (Test-Path -LiteralPath $docsFx) { Remove-Item -LiteralPath $docsFx -Recurse -Force }
    New-Item -ItemType Directory -Force -Path $docsFx | Out-Null
    $plain = @('OCR-Forge', 'OCR-Forge-Lab', 'Notes')
    foreach ($n in $plain) { New-Item -ItemType Directory -Force -Path (Join-Path $docsFx $n) | Out-Null }
    $remotes = @{
        'K-PoF RnE'    = 'https://github.com/x/kpof.git'
        'MCP-Hub'      = 'https://github.com/x/mcp-hub.git'
        'MCP-Hub-main' = 'https://github.com/x/mcp-hub.git'
    }
    foreach ($n in @($remotes.Keys)) {
        $p = Join-Path $docsFx $n
        New-Item -ItemType Directory -Force -Path $p | Out-Null
        $r = Invoke-NativeCapture -Exe 'git' -Arguments @('init', '-q', $p)
        if ($r.ExitCode -ne 0) { throw ("git init failed for " + $n + ": " + $r.Text) }
        $r2 = Invoke-NativeCapture -Exe 'git' -Arguments @('-C', $p, 'remote', 'add', 'origin', [string]$remotes[$n])
        if ($r2.ExitCode -ne 0) { throw ("git remote add failed for " + $n + ": " + $r2.Text) }
    }
    Write-Host "repoaudit fixture: $docsFx"
}

Invoke-Stage -Name 'RepoAudit (-Json, report only)' -Body {
    $docsFx = Join-Path $stateDir 'docs-fixture'
    $t = Invoke-WinSweep -Arguments @('-Mode', 'RepoAudit', '-DocumentsRoot', $docsFx, '-ProtectedRepo', 'K-PoF RnE', '-Json')
    $obj = $t | ConvertFrom-Json
    if ($obj.read_only -ne $true) { throw 'RepoAudit read_only flag missing' }
    if (@($obj.entries).Count -ne 6) { throw ("expected 6 RepoAudit entries, got " + @($obj.entries).Count) }
    $byName = @{}
    foreach ($en in @($obj.entries)) { $byName[[string]$en.name] = $en }
    if ($byName['K-PoF RnE'].protected -ne $true) { throw 'K-PoF RnE not flagged protected' }
    if ($byName['K-PoF RnE'].is_git -ne $true) { throw 'K-PoF RnE is_git missing' }
    if ([string]$byName['K-PoF RnE'].origin -ne 'https://github.com/x/kpof.git') { throw ('K-PoF RnE origin wrong: ' + $byName['K-PoF RnE'].origin) }
    if ($byName['Notes'].protected -eq $true) { throw 'Notes wrongly flagged protected' }
    if ([int]$obj.group_count -lt 3) { throw ("expected at least 3 duplicate groups, got " + $obj.group_count) }
    $keys = @()
    foreach ($g in @($obj.groups)) { $keys += ([string]$g.kind + '|' + [string]$g.key) }
    if ($keys -notcontains 'SIMILAR_NAME|mcp-hub') { throw 'SIMILAR_NAME mcp-hub group missing' }
    if ($keys -notcontains 'SIMILAR_NAME|ocr-forge') { throw 'SIMILAR_NAME ocr-forge group missing' }
    if ($keys -notcontains 'SAME_REMOTE|https://github.com/x/mcp-hub') { throw 'SAME_REMOTE mcp-hub group missing' }
    if ([int]$obj.duplicate_candidate_count -ne 4) { throw ("expected 4 duplicate candidates, got " + $obj.duplicate_candidate_count) }
    $t2 = Invoke-WinSweep -Arguments @('-Mode', 'RepoAudit', '-DocumentsRoot', $docsFx, '-Json')
    $obj2 = $t2 | ConvertFrom-Json
    if (@($obj2.protected_repos) -notcontains 'K-PoF RnE') { throw 'default protected repo K-PoF RnE missing' }
    foreach ($n in @('K-PoF RnE', 'MCP-Hub', 'MCP-Hub-main', 'OCR-Forge', 'OCR-Forge-Lab', 'Notes')) {
        if (-not (Test-Path -LiteralPath (Join-Path $docsFx $n))) { throw ("RepoAudit removed " + $n) }
    }
    Write-Host ("repoaudit groups={0} dup={1}" -f $obj.group_count, $obj.duplicate_candidate_count)
}

Invoke-Stage -Name 'RepoAudit (text)' -Body {
    $docsFx = Join-Path $stateDir 'docs-fixture'
    $t = Invoke-WinSweep -Arguments @('-Mode', 'RepoAudit', '-DocumentsRoot', $docsFx, '-ProtectedRepo', 'K-PoF RnE')
    Assert-Contains $t 'win-sweep RepoAudit'
    Assert-Contains $t 'Duplicate candidates (report only):'
    Assert-Contains $t '[SIMILAR_NAME] mcp-hub'
    Assert-Contains $t '[SAME_REMOTE] https://github.com/x/mcp-hub'
    Assert-Contains $t 'PROTECTED'
    Assert-Contains $t 'REPORT-ONLY - nothing was deleted or moved.'
}

# -----------------------------------------------------------------------------
# 2f. v0.6 VenvAudit (read-only .venv inventory) + SYNC_FOLDER_WARNING (report only)
# -----------------------------------------------------------------------------
Invoke-Stage -Name 'Build VenvAudit fixture' -Body {
    $venvFx = Join-Path $stateDir 'venv-fixture'
    if (Test-Path -LiteralPath $venvFx) { Remove-Item -LiteralPath $venvFx -Recurse -Force }
    $ascii = [System.Text.Encoding]::ASCII
    $a = Join-Path $venvFx 'projA\.venv'
    New-Item -ItemType Directory -Force -Path (Join-Path $a 'Scripts') | Out-Null
    [System.IO.File]::WriteAllBytes((Join-Path $a 'Scripts\python.exe'), (New-Object byte[] 512))
    [System.IO.File]::WriteAllText((Join-Path $a 'pyvenv.cfg'), "home = C:\Python312`nversion = 3.12.10`n", $ascii)
    New-Item -ItemType Directory -Force -Path (Join-Path $a 'Lib\site-packages\numpy-2.0.0.dist-info') | Out-Null
    New-Item -ItemType Directory -Force -Path (Join-Path $a 'Lib\site-packages\chess') | Out-Null
    [System.IO.File]::WriteAllText((Join-Path $a 'Lib\site-packages\numpy-2.0.0.dist-info\METADATA'), ('n' * 100), $ascii)
    [System.IO.File]::WriteAllText((Join-Path $a 'Lib\site-packages\chess\__init__.py'), ('c' * 50), $ascii)
    $b = Join-Path $venvFx 'projB\.venv'
    New-Item -ItemType Directory -Force -Path (Join-Path $b 'Scripts') | Out-Null
    [System.IO.File]::WriteAllBytes((Join-Path $b 'Scripts\python.exe'), (New-Object byte[] 256))
    [System.IO.File]::WriteAllText((Join-Path $b 'pyvenv.cfg'), "home = C:\Python311`nversion_info = 3.11.9.final.0`n", $ascii)
    New-Item -ItemType Directory -Force -Path (Join-Path $b 'Lib\site-packages\python_chess-1.11.2.dist-info') | Out-Null
    New-Item -ItemType Directory -Force -Path (Join-Path $b 'Lib\site-packages\PIL') | Out-Null
    [System.IO.File]::WriteAllText((Join-Path $b 'Lib\site-packages\python_chess-1.11.2.dist-info\METADATA'), ('c' * 100), $ascii)
    [System.IO.File]::WriteAllText((Join-Path $b 'Lib\site-packages\PIL\__init__.py'), ('p' * 100), $ascii)
    Write-Host "venvaudit fixture: $venvFx"
}

Invoke-Stage -Name 'VenvAudit (-Json, read-only)' -Body {
    $venvFx = Join-Path $stateDir 'venv-fixture'
    $t = Invoke-WinSweep -Arguments @('-Mode', 'VenvAudit', '-VenvRoots', $venvFx, '-Json')
    $obj = $t | ConvertFrom-Json
    if ([string]$obj.mode -ne 'VenvAudit' -or $obj.read_only -ne $true) { throw 'VenvAudit mode/read_only wrong' }
    if ([int]$obj.count -ne 2) { throw ("expected 2 venvs, got " + $obj.count) }
    $a = @($obj.venvs | Where-Object { [string]$_.python_version -eq '3.12.10' })[0]
    $b = @($obj.venvs | Where-Object { [string]$_.python_version -eq '3.11.9' })[0]
    if ($null -eq $a -or $null -eq $b) { throw 'pyvenv.cfg versions wrong (expected 3.12.10 and 3.11.9)' }
    if (@($a.packages) -notcontains 'numpy' -or @($a.packages) -notcontains 'chess') { throw ('projA packages wrong: ' + (@($a.packages) -join ',')) }
    if (@($b.packages) -notcontains 'chess' -or @($b.packages) -notcontains 'PIL') { throw ('projB packages wrong: ' + (@($b.packages) -join ',')) }
    if ([long]$obj.total_bytes -le 0 -or [long]$obj.total_bytes -ne ([long]$a.bytes + [long]$b.bytes)) { throw 'total_bytes wrong' }
    $dup = @($obj.duplicates | Where-Object { [string]$_.package -eq 'chess' })
    if ($dup.Count -ne 1 -or [int]$dup[0].count -ne 2) { throw 'duplicate chess warning missing' }
    if (-not (Test-Path -LiteralPath (Join-Path $venvFx 'projA\.venv\Scripts\python.exe'))) { throw 'VenvAudit touched a venv' }
    Write-Host ("venvaudit count={0} total_bytes={1} duplicates={2}" -f $obj.count, $obj.total_bytes, @($obj.duplicates).Count)
}

Invoke-Stage -Name 'VenvAudit (text)' -Body {
    $venvFx = Join-Path $stateDir 'venv-fixture'
    $t = Invoke-WinSweep -Arguments @('-Mode', 'VenvAudit', '-VenvRoots', $venvFx)
    Assert-Contains $t 'win-sweep VenvAudit (READ-ONLY)'
    Assert-Contains $t 'READ-ONLY - nothing was created, moved or deleted.'
    Assert-Contains $t 'py 3.12.10'
    Assert-Contains $t 'DUPLICATE chess: installed in 2 venvs'
}

Invoke-Stage -Name 'Build sync-folder fixture' -Body {
    $syncDocs = Join-Path $stateDir 'Documents'
    if (Test-Path -LiteralPath $syncDocs) { Remove-Item -LiteralPath $syncDocs -Recurse -Force }
    $ascii = [System.Text.Encoding]::ASCII
    $proj = Join-Path $syncDocs 'PolyWDL_DATA\PolyWDL'
    New-Item -ItemType Directory -Force -Path (Join-Path $proj 'target\release') | Out-Null
    [System.IO.File]::WriteAllBytes((Join-Path $proj 'target\release\polywdl.exe'), (New-Object byte[] 5000))
    New-Item -ItemType Directory -Force -Path (Join-Path $proj '.git') | Out-Null
    [System.IO.File]::WriteAllText((Join-Path $proj '.git\HEAD'), 'ref: refs/heads/main', $ascii)
    New-Item -ItemType Directory -Force -Path (Join-Path $syncDocs 'webapp\node_modules\pkg') | Out-Null
    [System.IO.File]::WriteAllText((Join-Path $syncDocs 'webapp\node_modules\pkg\index.js'), ('n' * 300), $ascii)
    $w = Join-Path $syncDocs 'Codex\2026-11-13\physics-paper\work'
    New-Item -ItemType Directory -Force -Path $w | Out-Null
    [System.IO.File]::WriteAllText((Join-Path $w 'old_render.png'), ('i' * 80), $ascii)
    Write-Host "sync fixture: $syncDocs"
}

Invoke-Stage -Name 'WorkSweep sync-folder warnings + Status note (report only)' -Body {
    $syncDocs = Join-Path $stateDir 'Documents'
    $wr = Join-Path $syncDocs 'Codex'
    $t = Invoke-WinSweep -Arguments @('-Mode', 'WorkSweep', '-WorkRoot', $wr, '-AuditDir', $auditDir, '-Json')
    $obj = $t | ConvertFrom-Json
    if ([string]$obj.sync_root -notmatch 'Documents$') { throw ('sync_root wrong: ' + [string]$obj.sync_root) }
    if ([int]$obj.sync_warning_count -ne 3) { throw ('sync warnings expected 3, got ' + $obj.sync_warning_count) }
    foreach ($w in @($obj.sync_warnings)) {
        if ([string]$w.action -ne 'report_only' -or $w.delete_candidate -eq $true) { throw ('sync warning must be report_only: ' + [string]$w.path) }
        if ([string]$w.severity -ne 'INFO') { throw ('small fixture dir must be INFO: ' + [string]$w.path) }
    }
    $kinds = @($obj.sync_warnings | ForEach-Object { [string]$_.kind })
    foreach ($k in @('RUST_TARGET', 'GIT_DIR', 'NODE_MODULES')) { if ($kinds -notcontains $k) { throw ('missing sync warning kind ' + $k) } }
    foreach ($it in @($obj.items)) {
        if ([string]$it.path -match '\\target\\|\\node_modules\\|\\\.git\\') { throw ('sync cache leaked into items: ' + [string]$it.path) }
    }
    if (-not (Test-Path -LiteralPath (Join-Path $syncDocs 'PolyWDL_DATA\PolyWDL\target\release\polywdl.exe'))) { throw 'sync warning touched target' }
    $t2 = Invoke-WinSweep -Arguments @('-Mode', 'WorkSweep', '-WorkRoot', $wr, '-AuditDir', $auditDir)
    Assert-Contains $t2 '[SYNC_FOLDER]'
    Assert-Contains $t2 '[REPORT_ONLY: SYNC_FOLDER_WARNING]'
    Assert-Contains $t2 'RUST_TARGET'
    $t3 = Invoke-WinSweep -Arguments @('-Mode', 'Status', '-WorkRoot', $wr, '-SnapshotDir', $snapDir, '-AuditDir', $auditDir)
    Assert-Contains $t3 '[SYNC_FOLDER]'
    Assert-Contains $t3 'cloud-synced folder'
}

Invoke-Stage -Name 'Build WorkSweep v0.7 fixture (orphan tmp, stale locks, .git locks)' -Body {
    $ws7 = Join-Path $stateDir 'worksweep-v07-fixture'
    if (Test-Path -LiteralPath $ws7) { Remove-Item -LiteralPath $ws7 -Recurse -Force }
    $proj = Join-Path $ws7 '2027-01-02\poly'
    $w = Join-Path $proj 'work'
    New-Item -ItemType Directory -Force -Path $w | Out-Null
    $ascii = [System.Text.Encoding]::ASCII
    [System.IO.File]::WriteAllText((Join-Path $w 'best.engine.json.tmp'), ('t' * 120), $ascii)
    [System.IO.File]::WriteAllText((Join-Path $w 'net.bin.tmp'), ('t' * 80), $ascii)
    [System.IO.File]::WriteAllText((Join-Path $w 'source.pdf.tmp'), ('t' * 50), $ascii)
    [System.IO.File]::WriteAllText((Join-Path $w 'fresh.tmp'), ('t' * 10), $ascii)
    [System.IO.File]::WriteAllText((Join-Path $w 'notes.txt'), 'n', $ascii)
    [System.IO.File]::WriteAllText((Join-Path $w '.run.7777.lock'), '', $ascii)
    [System.IO.File]::WriteAllText((Join-Path $w 'live.lock'), ('{"pid": ' + $PID + '}'), $ascii)
    [System.IO.File]::WriteAllText((Join-Path $proj '.auto_frontier.lock'), '{"pid": 999999}', $ascii)
    $repoGit = Join-Path $ws7 '2027-01-02\repo\.git'
    New-Item -ItemType Directory -Force -Path $repoGit | Out-Null
    [System.IO.File]::WriteAllText((Join-Path $repoGit 'gc.log'), 'gc failed', $ascii)
    [System.IO.File]::WriteAllText((Join-Path $repoGit 'index.lock'), '999998', $ascii)
    Get-ChildItem -LiteralPath $ws7 -Recurse -Force | ForEach-Object {
        $_.LastWriteTime = (Get-Date).AddDays(-10)
        $_.CreationTime = (Get-Date).AddDays(-10)
    }
    (Get-Item -LiteralPath $w).LastWriteTime = (Get-Date).AddDays(-10)
    (Get-Item -LiteralPath (Join-Path $w 'fresh.tmp')).LastWriteTime = (Get-Date)
    Write-Host "worksweep v0.7 fixture: $ws7"
}

Invoke-Stage -Name 'WorkSweep v0.7 dry-run (ORPHAN_TMP candidates, stale/git lock report only)' -Body {
    $ws7 = Join-Path $stateDir 'worksweep-v07-fixture'
    $t = Invoke-WinSweep -Arguments @('-Mode', 'WorkSweep', '-WorkRoot', $ws7, '-AuditDir', $auditDir, '-Json')
    $obj = $t | ConvertFrom-Json
    if ([int]$obj.candidate_count -ne 2) { throw ("expected 2 ORPHAN_TMP candidates, got " + $obj.candidate_count) }
    foreach ($n in @('best.engine.json.tmp', 'net.bin.tmp')) {
        $hit = @($obj.candidates | Where-Object { [string]$_.name -eq $n })[0]
        if ($null -eq $hit -or [string]$hit.target -ne 'ORPHAN_TMP') { throw ('expected ORPHAN_TMP candidate ' + $n) }
    }
    if ([int]$obj.stale_lock_count -ne 2) { throw ("expected 2 stale locks, got " + $obj.stale_lock_count) }
    foreach ($sl in @($obj.stale_locks)) {
        if ([string]$sl.reason -ne 'DEAD_PID' -or [string]$sl.action -ne 'report_only' -or $sl.delete_candidate -eq $true) { throw ('stale lock fields wrong: ' + [string]$sl.path) }
        if ([string]$sl.name -eq 'live.lock') { throw 'live PID lock must not be reported stale' }
    }
    $gits = @($obj.git_diagnostics)
    if ([int]$obj.git_diagnostic_count -ne 2 -or $gits.Count -ne 2) { throw ("expected 2 git diagnostics, got " + $obj.git_diagnostic_count) }
    foreach ($gd in $gits) {
        if ([string]$gd.advice -ne 'git -c gc.auto=0 pull' -or [string]$gd.action -ne 'report_only') { throw ('git diagnostic fields wrong: ' + [string]$gd.path) }
    }
    foreach ($it in @($obj.items)) {
        if ([string]$it.name -match '\.(lock|lck|pid)$') { throw ('lock leaked into items: ' + [string]$it.path) }
    }
    $t2 = Invoke-WinSweep -Arguments @('-Mode', 'WorkSweep', '-WorkRoot', $ws7, '-AuditDir', $auditDir)
    Assert-Contains $t2 '[REPORT_ONLY: STALE_LOCK]'
    Assert-Contains $t2 '[REPORT_ONLY: GIT_LOCK]'
    Assert-Contains $t2 'git -c gc.auto=0 pull'
    Assert-Contains $t2 'target ORPHAN_TMP'
}

Invoke-Stage -Name 'WorkSweep v0.7 -Apply recycles only ORPHAN_TMP (locks/source survive)' -Body {
    $ws7 = Join-Path $stateDir 'worksweep-v07-fixture'
    $proj = Join-Path $ws7 '2027-01-02\poly'
    $w = Join-Path $proj 'work'
    $t = Invoke-WinSweep -Arguments @('-Mode', 'WorkSweep', '-WorkRoot', $ws7, '-AuditDir', $auditDir, '-Apply', '-Json')
    $obj = $t | ConvertFrom-Json
    if ([int]$obj.deleted_count -ne 2 -or $obj.applied -ne $true) { throw ("expected 2 recycled ORPHAN_TMP items, got " + $obj.deleted_count) }
    if (Test-Path -LiteralPath (Join-Path $w 'best.engine.json.tmp')) { throw 'ORPHAN_TMP candidate was not recycled' }
    foreach ($keep in @('source.pdf.tmp', 'fresh.tmp', '.run.7777.lock', 'live.lock')) {
        if (-not (Test-Path -LiteralPath (Join-Path $w $keep))) { throw ('apply touched protected/lock file: ' + $keep) }
    }
    if (-not (Test-Path -LiteralPath (Join-Path $proj '.auto_frontier.lock'))) { throw 'apply touched .auto_frontier.lock' }
    if (-not (Test-Path -LiteralPath (Join-Path $ws7 '2027-01-02\repo\.git\gc.log'))) { throw 'apply touched .git/gc.log' }
}

# -----------------------------------------------------------------------------
# 3. Python reference core
# -----------------------------------------------------------------------------
Invoke-Stage -Name 'Python unit tests (test_cleaner_core.py)' -Body {
    $r = Invoke-NativeCapture -Exe 'python' -Arguments @('-B', '-m', 'unittest', '-v', 'test_cleaner_core.py')
    Write-Host $r.Text
    if ($r.ExitCode -ne 0) { throw "python unittest exited with $($r.ExitCode)" }
    if ($r.Text -notmatch '(?m)^OK\s*$') { throw 'python unittest did not print OK' }
}

Invoke-Stage -Name 'Python syntax check (py_compile)' -Body {
    $r = Invoke-NativeCapture -Exe 'python' -Arguments @('-B', '-m', 'py_compile', 'cleaner_core.py', 'benchmark_cleaner.py', 'test_cleaner_core.py')
    if ($r.Text) { Write-Host $r.Text }
    if ($r.ExitCode -ne 0) { throw "py_compile exited with $($r.ExitCode)" }
}

# -----------------------------------------------------------------------------
# Summary
# -----------------------------------------------------------------------------
Write-Host ''
Write-Host ("===== WINDOWS CI SUMMARY: {0} passed, {1} failed =====" -f $script:Passes, $script:Failures)
if ($script:Failures -gt 0) {
    Write-Host 'WINDOWS_CI: FAIL'
    exit 1
}
Write-Host 'WINDOWS_CI: PASS'
exit 0
