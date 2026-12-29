# SPDX-License-Identifier: MIT
# Copyright (c) 2025 Thai Son Dinh (sondt)
<#
.SYNOPSIS
    Build binary_test/generated/<name>/<name>.cpp, in parallel.

.DESCRIPTION
    Two hundred programs at three to five seconds each is a quarter of an hour
    serially, which is why this does not reuse build_tests.ps1: that one builds
    the hand-written corpus one at a time, and seventy-four small programs
    never made it worth parallelising.

    Each build is independent -- separate directory, separate .obj, separate
    .pdb -- so the only thing to get right is not letting two of them share an
    intermediate file, which is why each runs with its own working directory.

    Run this with pwsh, not powershell. ForEach-Object -Parallel is PowerShell
    7; under Windows PowerShell 5.1 the call cannot be bound and the script
    dies with "parameter set cannot be resolved using the specified named
    parameters" after announcing how many programs it is about to build.
#>
[CmdletBinding()]
param(
    [int]$Parallel = 0,                 # 0 = one per logical processor
    [string[]]$Only = @(),
    [switch]$Clean
)

$ErrorActionPreference = "Stop"
$root = Join-Path (Split-Path -Parent $MyInvocation.MyCommand.Path) "generated"
if (-not (Test-Path $root)) { throw "no generated corpus at $root -- run generate_corpus.py" }

function Initialize-MsvcEnvironment {
    if (Get-Command cl.exe -ErrorAction SilentlyContinue) { return }
    $vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
    if (-not (Test-Path $vswhere)) { throw "cl.exe not found and vswhere is missing." }
    $installPath = & $vswhere -latest -products * `
        -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
    $vcvars = Join-Path $installPath 'VC\Auxiliary\Build\vcvars64.bat'
    & cmd.exe /c "`"$vcvars`" >nul 2>&1 && set" | ForEach-Object {
        if ($_ -match '^([^=]+)=(.*)$') { Set-Item -Path ("Env:" + $matches[1]) -Value $matches[2] }
    }
    if (-not (Get-Command cl.exe -ErrorAction SilentlyContinue)) { throw 'Failed to initialise MSVC.' }
}
Initialize-MsvcEnvironment

$dirs = Get-ChildItem $root -Directory | Where-Object {
    Test-Path (Join-Path $_.FullName ("{0}.cpp" -f $_.Name))
}
if ($Only.Count -gt 0) { $dirs = $dirs | Where-Object { $Only -contains $_.Name } }
if (-not $dirs) { Write-Host "nothing to build"; exit 0 }

if ($Clean) {
    foreach ($d in $dirs) {
        Get-ChildItem -Path (Join-Path $d.FullName '*') -Include '*.exe','*.pdb','*.obj','*.ilk' -File `
            -ErrorAction SilentlyContinue | Remove-Item -Force -ErrorAction SilentlyContinue
    }
}

if ($Parallel -le 0) { $Parallel = [Environment]::ProcessorCount }
Write-Host ("Building {0} program(s), {1} at a time." -f $dirs.Count, $Parallel)

$started = Get-Date
$results = $dirs | ForEach-Object -ThrottleLimit $Parallel -Parallel {
    $d = $_
    $name = $d.Name
    $exe = Join-Path $d.FullName "$name.exe"
    $out = & cl.exe /nologo /std:c++20 /EHsc /O2 /Zi /W3 `
        /Fe:$exe /Fd:(Join-Path $d.FullName "$name.pdb") /Fo:(Join-Path $d.FullName "$name.obj") `
        (Join-Path $d.FullName "$name.cpp") /link /DEBUG /OPT:REF /OPT:ICF 2>&1
    $ok = ($LASTEXITCODE -eq 0) -and (Test-Path $exe)
    Get-ChildItem -Path (Join-Path $d.FullName '*') -Include '*.obj','*.ilk' -File `
        -ErrorAction SilentlyContinue | Remove-Item -Force -ErrorAction SilentlyContinue
    [pscustomobject]@{ Name = $name; Ok = $ok; Output = ($out | Out-String) }
}

$failed = @($results | Where-Object { -not $_.Ok })
foreach ($f in $failed) {
    Write-Host "[FAIL] $($f.Name)"
    ($f.Output -split "`n" | Select-Object -First 6) | ForEach-Object { Write-Host "    $_" }
}
Write-Host ("Built {0} of {1} in {2:n0}s." -f ($results.Count - $failed.Count), $results.Count,
            ((Get-Date) - $started).TotalSeconds)
if ($failed.Count -gt 0) { exit 1 }
exit 0
