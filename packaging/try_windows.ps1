# SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)
# try_windows.ps1 <directory with the archive and SHA256SUMS.txt> <a console PE> [an ELF]: what somebody who has just downloaded the Windows archive does
param([string]$Files, [string]$Pe, [string]$Elf = "")
$ErrorActionPreference = "Stop"
$Files = (Resolve-Path $Files).Path; $Pe = (Resolve-Path $Pe).Path
foreach ($line in Get-Content "$Files/SHA256SUMS.txt") {
    $want, $name = $line -split "\s+", 2
    if (-not (Test-Path "$Files/$name")) { continue }
    if ((Get-FileHash "$Files/$name" -Algorithm SHA256).Hash -ne $want) { throw "$name is not what SHA256SUMS.txt says" }
    "${name}: OK"
}
$work = Join-Path ([IO.Path]::GetTempPath()) ("og-" + [Guid]::NewGuid().ToString("N")); New-Item -ItemType Directory $work | Out-Null
Expand-Archive (Get-Item "$Files/ObfuGuard-*-win-x64.zip").FullName $work
$tool = (Get-ChildItem $work -Recurse -Filter ObfuGuard.exe).FullName
foreach ($need in "LICENSE", "THIRD-PARTY-NOTICES.txt", "README.md", "blacklist_default.txt") {
    if (-not (Test-Path (Join-Path (Split-Path $tool) $need))) { throw "$need is not in the archive" }
}
$env:PATH = "$env:SystemRoot\System32;$env:SystemRoot"
& $tool --version
if ($LASTEXITCODE -ne 0) { throw "the tool does not start: $LASTEXITCODE" }

# A build machine has Microsoft's C++ runtime in System32, so a tool that starts here can still be missing it elsewhere. What was loaded from outside the archive has to be a part of Windows.
$start = New-Object Diagnostics.ProcessStartInfo $tool
$start.UseShellExecute = $false; $start.RedirectStandardInput = $true; $start.RedirectStandardOutput = $true
$running = [Diagnostics.Process]::Start($start)
Start-Sleep -Seconds 2
$loaded = @($running.Modules | ForEach-Object { $_.FileName })
$running.Kill()
$inside = @($loaded | Where-Object { $_.StartsWith((Split-Path $tool), [StringComparison]::OrdinalIgnoreCase) })
$foreign = @($loaded | Where-Object { $inside -notcontains $_ -and (Get-Item $_).VersionInfo.ProductName -notmatch "Windows.*Operating System" })
if ($foreign) { throw "loaded from outside the archive: $foreign" }
"$($loaded.Count) modules loaded, $($inside.Count) of them out of the archive and the others part of Windows"

function Answer([string]$exe) { $ErrorActionPreference = "Continue"; $said = & $exe 2>&1 | Out-String; "$LASTEXITCODE`n$said" }
Copy-Item $Pe "$work/t.exe"
$before = Answer "$work/t.exe"
if ($before.Trim().Length -lt 8) { throw "the program says nothing, so there is nothing to compare" }
foreach ($mode in "cff", "junk", "obfuscate") {
    $env:OBFUGUARD_SEED = "5"
    $log = & $tool "--$mode" "$work/t.exe"
    if ($LASTEXITCODE -ne 0) { throw "--$mode failed: $log" }
    $log | Select-String "Successfully (control|injected)" | ForEach-Object { "--${mode}: $($_.Line.Trim())" }
    $out = "$work/t.$($mode -replace 'obfuscate', 'obf').exe"
    if ((Answer $out) -cne $before) { throw "--$mode changed what the program says" }
}
"$((Get-FileHash "$work/t.obf.exe" -Algorithm SHA256).Hash.ToLower())  t.obf.exe"
if ($Elf) {
    # An ELF cannot run here. The Linux trial runs the same one, and prints the same sum when both hosts write the same bytes.
    Copy-Item $Elf "$work/self"
    & $tool --obfuscate "$work/self" | Select-String "(Flattened|Relocated) \d+ of \d+" | ForEach-Object { $_.Matches[0].Value }
    if (-not (Test-Path "$work/self_obf")) { throw "no ELF came out" }
    "$((Get-FileHash "$work/self_obf" -Algorithm SHA256).Hash.ToLower())  self_obf"
}
"every output says what the original says"
