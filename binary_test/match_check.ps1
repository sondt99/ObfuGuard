# SPDX-License-Identifier: MIT
# Copyright (c) 2025 Thai Son Dinh (sondt)
<#
.SYNOPSIS
    The behavioural oracle, without Python.

.DESCRIPTION
    match_check.py needs a Python that a stock Windows image does not have, so
    the one check only Windows can perform -- does the obfuscated program still
    behave like the original -- could not be run on a bare machine. That gap
    matters most for output built on Linux: the Linux job can verify the
    STRUCTURE of what it emits and has no way at all to run it.

    Same oracle as match_check.py: exit code, stdout and stderr, compared byte
    for byte, over every input in the program's inputs\ directory or the shared
    input file. A missing variant is skipped, not failed.

.PARAMETER Root
    A directory of <name>\ folders, each holding <name>.exe and optionally
    <name>.cff.exe / <name>.junk.exe.

.PARAMETER SharedInput
    stdin for programs with no inputs\ directory of their own.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File match_check.ps1 -Root C:\corpus `
        -SharedInput C:\corpus\input.txt
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$Root,
    [string]$SharedInput = "",
    [string]$ReportPath = "",
    [int]$TimeoutSeconds = 10
)

$ErrorActionPreference = "Stop"

# Programs whose stdout legitimately varies between runs. Kept in step with
# match_check.py's list of the same name.
$Nondeterministic = @("flip_coin", "roll_dice", "random_color")

function Invoke-Capture {
    param([string]$Exe, [string]$InputFile, [string]$WorkDir)

    $out = [System.IO.Path]::GetTempFileName()
    $err = [System.IO.Path]::GetTempFileName()
    $stdin = $InputFile
    if (-not $stdin -or -not (Test-Path $stdin)) {
        # Start-Process has no "empty stdin"; an empty file is the closest
        # thing, and it matters: a program blocked on a read that never
        # arrives would otherwise be reported as a timeout.
        $stdin = [System.IO.Path]::GetTempFileName()
    }

    $proc = Start-Process -FilePath $Exe -WorkingDirectory $WorkDir `
        -RedirectStandardInput $stdin -RedirectStandardOutput $out `
        -RedirectStandardError $err -NoNewWindow -PassThru

    if (-not $proc.WaitForExit($TimeoutSeconds * 1000)) {
        # Kill it and make sure it is actually gone.
        #
        # This used to be `try { $proc.Kill() } catch { }` and nothing else. A
        # binary that hung inside an exception unwind survived it, kept its own
        # file open, and the NEXT run could not even unpack: "Cannot remove
        # item exception_nested.cff.exe: Access to the path is denied". One
        # timeout thus cost two runs, and the second failure looked like a
        # packaging problem rather than the hang it actually was.
        try { $proc.Kill() } catch { }
        if (-not $proc.WaitForExit(5000)) {
            # /T as well: a child process holds the handle just as well as the
            # parent does.
            try { & taskkill /T /F /PID $proc.Id 2>&1 | Out-Null } catch { }
            [void]$proc.WaitForExit(5000)
        }
        Remove-Item $out, $err -Force -ErrorAction SilentlyContinue
        return @{ TimedOut = $true; Code = $null; Out = @(); Err = @() }
    }
    # WaitForExit(ms) can return before the redirected handles are flushed;
    # the parameterless form waits for that too.
    $proc.WaitForExit()

    $result = @{
        TimedOut = $false
        Code     = $proc.ExitCode
        Out      = [System.IO.File]::ReadAllBytes($out)
        Err      = [System.IO.File]::ReadAllBytes($err)
    }
    Remove-Item $out, $err -Force -ErrorAction SilentlyContinue
    return $result
}

function Format-Exit {
    param($Code)
    if ($null -eq $Code) { return "timeout" }
    $unsigned = [uint32]($Code -band 0xFFFFFFFF)
    $named = @{
        0xC0000005 = "ACCESS_VIOLATION";    0xC0000006 = "IN_PAGE_ERROR"
        0xC000001D = "ILLEGAL_INSTRUCTION"; 0xC0000025 = "NONCONTINUABLE_EXCEPTION"
        0xC0000026 = "INVALID_DISPOSITION"; 0xC000008C = "ARRAY_BOUNDS_EXCEEDED"
        0xC0000094 = "INTEGER_DIVIDE_BY_ZERO"; 0xC0000096 = "PRIVILEGED_INSTRUCTION"
        0xC00000FD = "STACK_OVERFLOW";      0xC0000374 = "HEAP_CORRUPTION"
        0xC0000409 = "STACK_BUFFER_OVERRUN"; 0xC0000417 = "INVALID_CRT_PARAMETER"
    }
    if ($named.ContainsKey([int]$unsigned)) {
        return ("{0} (0x{1:X8} {2})" -f $Code, $unsigned, $named[[int]$unsigned])
    }
    return "$Code"
}

function Compare-Bytes {
    param([byte[]]$A, [byte[]]$B)
    if ($A.Length -ne $B.Length) { return $false }
    for ($i = 0; $i -lt $A.Length; $i++) {
        if ($A[$i] -ne $B[$i]) { return $false }
    }
    return $true
}

$lines = New-Object System.Collections.ArrayList
function Say { param([string]$Text) [void]$lines.Add($Text); Write-Host $Text }

$match = 0; $mismatch = 0; $skipped = 0; $crashed = 0
$programs = Get-ChildItem -Path $Root -Directory | Sort-Object Name

foreach ($dir in $programs) {
    $name = $dir.Name
    $original = Join-Path $dir.FullName "$name.exe"
    if (-not (Test-Path $original)) { continue }
    if ($Nondeterministic -contains $name) {
        Say "  skip  $name (output varies between runs by design)"
        $skipped++
        continue
    }

    $inputsDir = Join-Path $dir.FullName "inputs"
    if (Test-Path $inputsDir) {
        $inputs = Get-ChildItem -Path $inputsDir -Filter *.txt | Sort-Object Name |
            ForEach-Object { $_.FullName }
    } else {
        $inputs = @($SharedInput)
    }

    foreach ($inputFile in $inputs) {
        $label = if ($inputFile) { Split-Path $inputFile -Leaf } else { "(no input)" }
        $base = Invoke-Capture -Exe $original -InputFile $inputFile -WorkDir $dir.FullName
        if ($base.TimedOut) {
            Say "  SKIP  $name [$label]: the ORIGINAL timed out; nothing to compare against"
            $skipped++
            continue
        }

        foreach ($suffix in @("cff", "junk")) {
            $variant = Join-Path $dir.FullName "$name.$suffix.exe"
            if (-not (Test-Path $variant)) { $skipped++; continue }

            $got = Invoke-Capture -Exe $variant -InputFile $inputFile -WorkDir $dir.FullName
            if ($got.TimedOut) {
                Say "  FAIL  $name.$suffix [$label]: timed out after $TimeoutSeconds s"
                $mismatch++
                continue
            }
            $why = @()
            if ($got.Code -ne $base.Code) {
                $why += ("exit {0} vs {1}" -f (Format-Exit $got.Code), (Format-Exit $base.Code))
                if ((Format-Exit $got.Code) -match "0x") { $crashed++ }
            }
            if (-not (Compare-Bytes $got.Out $base.Out)) {
                $why += ("stdout differs ({0} vs {1} bytes)" -f $got.Out.Length, $base.Out.Length)
            }
            if (-not (Compare-Bytes $got.Err $base.Err)) {
                $why += ("stderr differs ({0} vs {1} bytes)" -f $got.Err.Length, $base.Err.Length)
            }
            if ($why.Count -gt 0) {
                Say ("  FAIL  {0}.{1} [{2}]: {3}" -f $name, $suffix, $label, ($why -join "; "))
                $mismatch++
            } else {
                $match++
            }
        }
    }
}

Say ""
Say "[+] Match    : $match"
Say "[!] Mismatch : $mismatch"
Say "[-] Skipped  : $skipped"
if ($crashed -gt 0) { Say "[x] Crashes  : $crashed" }

if ($ReportPath) {
    $lines | Set-Content -Path $ReportPath -Encoding UTF8
}
if ($mismatch -gt 0) { exit 1 }
if ($match -eq 0) {
    Say "nothing was compared; that is not a pass"
    exit 1
}
exit 0
