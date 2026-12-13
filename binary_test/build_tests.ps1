# SPDX-License-Identifier: MIT
# Copyright (c) 2025 Thai Son Dinh (sondt)
#
# Builds every binary_test/<name>/<name>.cpp into <name>.exe plus a matching
# .pdb. ObfuGuard needs the PDB for function discovery, so /Zi and /DEBUG are
# mandatory here even in a release build.
#
# Run from a "x64 Native Tools Command Prompt for VS 2022" (so cl.exe is on
# PATH), or let the script locate MSVC through vswhere:
#
#     powershell -ExecutionPolicy Bypass -File build_tests.ps1
#     powershell -ExecutionPolicy Bypass -File build_tests.ps1 -Only exception_throw

[CmdletBinding()]
param(
    # Build only these test names (default: all).
    [string[]]$Only = @(),
    # Remove previously produced .exe/.pdb/.obj first.
    [switch]$Clean
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $MyInvocation.MyCommand.Path

function Initialize-MsvcEnvironment {
    if (Get-Command cl.exe -ErrorAction SilentlyContinue) { return }

    $vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
    if (-not (Test-Path $vswhere)) {
        throw "cl.exe not found and vswhere is missing. Run this from a 'x64 Native Tools Command Prompt for VS 2022'."
    }

    $installPath = & $vswhere -latest -products * `
        -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 `
        -property installationPath
    if (-not $installPath) { throw 'No Visual Studio installation with the C++ toolset was found.' }

    $vcvars = Join-Path $installPath 'VC\Auxiliary\Build\vcvars64.bat'
    if (-not (Test-Path $vcvars)) { throw "vcvars64.bat not found under $installPath" }

    # Import the toolchain environment into this PowerShell session.
    & cmd.exe /c "`"$vcvars`" >nul 2>&1 && set" | ForEach-Object {
        if ($_ -match '^([^=]+)=(.*)$') {
            Set-Item -Path ("Env:" + $matches[1]) -Value $matches[2]
        }
    }

    if (-not (Get-Command cl.exe -ErrorAction SilentlyContinue)) {
        throw 'Failed to initialise the MSVC environment.'
    }
}

Initialize-MsvcEnvironment

# crash_addr.exe is a diagnostic, not a test target: it runs a binary as a
# debuggee and prints where it faulted. An exit code says a binary crashed;
# this says at which RVA, which is the difference between "it is broken" and
# "it is broken here". Built with the toolchain already set up above.
$crashSrc = Join-Path $root 'crash_addr.cpp'
if (Test-Path $crashSrc) {
    Push-Location $root
    try {
        & cl.exe /nologo /std:c++20 /EHsc /O2 /W4 /Fe:crash_addr.exe /Fo:crash_addr.obj `
            $crashSrc /link /SUBSYSTEM:CONSOLE | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "cl.exe exited with $LASTEXITCODE building crash_addr.cpp" }
        Write-Host '[build] crash_addr (fault locator)'
    }
    finally {
        Remove-Item -Path (Join-Path $root 'crash_addr.obj') -Force -ErrorAction SilentlyContinue
        Pop-Location
    }
}

$sources = Get-ChildItem -Path $root -Directory | ForEach-Object {
    $cpp = Join-Path $_.FullName ("{0}.cpp" -f $_.Name)
    if (Test-Path $cpp) { [pscustomobject]@{ Name = $_.Name; Dir = $_.FullName; Source = $cpp } }
}

if ($Only.Count -gt 0) {
    $sources = $sources | Where-Object { $Only -contains $_.Name }
}

if (-not $sources) {
    Write-Host 'No <name>/<name>.cpp sources found.'
    exit 0
}

$built = 0
$failed = @()

foreach ($s in $sources) {
    if ($Clean) {
        # -Include is only honoured when -Path carries a wildcard (or with -Recurse).
        # Without the trailing '*' this matched nothing and -Clean was a silent no-op,
        # so a stale .exe survived a failed rebuild and got tested instead.
        Get-ChildItem -Path (Join-Path $s.Dir '*') -Include '*.exe', '*.pdb', '*.obj', '*.ilk' -File -ErrorAction SilentlyContinue |
            Remove-Item -Force -ErrorAction SilentlyContinue
    }

    Write-Host "[build] $($s.Name)"
    Push-Location $s.Dir
    try {
        # /Zi + /DEBUG: ObfuGuard discovers functions through the PDB.
        # /O2 keeps the codegen representative of a real release binary.
        #
        # Captured rather than piped to Out-Null. Discarding the compiler's
        # output costs nothing while every program builds and everything when
        # one stops: a failure reported as "cl.exe exited with 2" names neither
        # the file, the line, nor the diagnostic, and the only way to find out
        # was to add this and push again.
        $output = & cl.exe /nologo /std:c++20 /EHsc /O2 /Zi /W4 `
            /Fe:"$($s.Name).exe" /Fd:"$($s.Name).pdb" `
            "$($s.Source)" /link /DEBUG /OPT:REF /OPT:ICF 2>&1

        if ($LASTEXITCODE -ne 0) {
            $output | ForEach-Object { Write-Host "    $_" }
            throw "cl.exe exited with $LASTEXITCODE"
        }
        if (-not (Test-Path "$($s.Name).exe")) { throw 'no .exe produced' }
        if (-not (Test-Path "$($s.Name).pdb")) { throw 'no .pdb produced (ObfuGuard needs it)' }
        $built++
    }
    catch {
        Write-Warning "  $($s.Name): $_"
        $failed += $s.Name
    }
    finally {
        Get-ChildItem -Path (Join-Path $s.Dir '*') -Include '*.obj', '*.ilk' -File -ErrorAction SilentlyContinue |
            Remove-Item -Force -ErrorAction SilentlyContinue
        Pop-Location
    }
}

Write-Host ''
Write-Host "Built $built test program(s)."
if ($failed.Count -gt 0) {
    Write-Host "Failed: $($failed -join ', ')"
    exit 1
}
exit 0
