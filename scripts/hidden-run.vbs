' =============================================================================
' win-sweep - hidden background launcher (no console window, no typing steal)
' -----------------------------------------------------------------------------
' WHY: Windows PowerShell's -WindowStyle Hidden still flashes a console window
'      for a moment (PowerShell/PowerShell#3028), which steals focus from typing.
'      wscript.exe creates no console at all; Shell.Run(cmd, 0, True) waits and
'      passes the exit code back to Task Scheduler.
'
' USAGE (you run it yourself - nothing registers this automatically):
'   wscript.exe //B //NoLogo "<repo>\scripts\hidden-run.vbs" MemoryTrend -Quiet
'   wscript.exe //B //NoLogo "<repo>\scripts\hidden-run.vbs" StorageMonitor -Quiet
'
' The launcher is transparent: it runs the win-sweep.ps1 in the parent folder
' with the given -Mode and arguments, synchronously, hidden, and exits with
' the same exit code. Uninstall a scheduled task with:
'   schtasks /Delete /TN "WinSweep-MemoryTrend" /F
'   schtasks /Delete /TN "WinSweep-StorageMonitor" /F
' =============================================================================
Option Explicit

Dim shell, fso, here, root, script, ps, mode, extra, i, cmd, rc
Set shell = CreateObject("WScript.Shell")
Set fso = CreateObject("Scripting.FileSystemObject")

If WScript.Arguments.Count < 1 Then
  WScript.Quit 64
End If

mode = WScript.Arguments(0)
extra = ""
For i = 1 To WScript.Arguments.Count - 1
  extra = extra & " " & QuoteArg(WScript.Arguments(i))
Next

here = fso.GetParentFolderName(WScript.ScriptFullName)
root = fso.GetParentFolderName(here)
script = fso.BuildPath(root, "win-sweep.ps1")
If Not fso.FileExists(script) Then
  WScript.Quit 66
End If

ps = shell.ExpandEnvironmentStrings("%SystemRoot%") & "\System32\WindowsPowerShell\v1.0\powershell.exe"
cmd = Chr(34) & ps & Chr(34) & " -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File " _
    & Chr(34) & script & Chr(34) & " -Mode " & mode & extra

rc = shell.Run(cmd, 0, True)
WScript.Quit rc

Function QuoteArg(s)
  QuoteArg = Chr(34) & Replace(s, Chr(34), "") & Chr(34)
End Function
