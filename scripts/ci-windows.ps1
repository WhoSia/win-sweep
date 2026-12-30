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

$stateDir = Join-Path $env:RUNNER_TEMP 'winsweep-state'
if (Test-Path -LiteralPath $stateDir) { Remove-Item -LiteralPath $stateDir -Recurse -Force }
$snapDir = Join-Path $stateDir 'snapshots'
$auditDir = Join-Path $stateDir 'audit'
$monitorDir = Join-Path $stateDir 'monitor'
$archiveDir = Join-Path $stateDir 'archive-bundle'
$driveCopyDir = Join-Path $stateDir 'drive-copy'
$tempFixture = Join-Path $stateDir 'temp-fixture'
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
