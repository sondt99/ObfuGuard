# SPDX-License-Identifier: MIT
# Copyright (c) 2025 Thai Son Dinh (sondt)
<#
.SYNOPSIS
    Open each game's real window and prove it is still drawing after obfuscation.

.DESCRIPTION
    The games pick their mode from isatty(stdin), so every gate that redirects
    stdin takes the deterministic self-test branch and play_windowed() is never
    executed. That branch is the interesting one: CreateWindowExW, a message
    loop, and StretchDIBits straight onto the window DC every frame. A binary
    whose code has been moved can pass every structural check and still fail to
    put a picture on screen.

    Per binary this opens the window, finds it by its registered class (NOT by
    MainWindowHandle -- these are console programs, and that handle is the
    console's), posts keys at it, grabs the client area off the window's own DC
    four times, and requires:

      * the window exists, with the class and title the source names
      * more than one colour in it -- a window that drew nothing is flat
      * a frame that changes between grabs -- a frozen frame is a hang that draws
      * WM_CLOSE honoured, process exits 0

    Grabbing off the window DC rather than the screen is deliberate: on a
    headless VM the monitor reads back black, and a blanked monitor and a dead
    renderer look identical through CopyFromScreen.

.PARAMETER Root
    A directory of <name>\ folders holding <name>.exe and optionally
    <name>.cff.exe / <name>.junk.exe.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File window_check.ps1 -Root C:\corpus
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$Root,
    [string]$ShotDir = "",
    [string]$ReportPath = "",
    [int]$WindowTimeoutSeconds = 15,
    # A machine with no interactive desktop cannot show a window at all. Off by
    # default: a gate that quietly passes when it could not run is not a gate.
    [switch]$SkipWithoutDesktop
)

$ErrorActionPreference = "Stop"

Add-Type -AssemblyName System.Drawing
# -ReferencedAssemblies: Measure() takes a System.Drawing.Bitmap, and without it
# Add-Type compiles against an assembly set that has no such type.
Add-Type -ReferencedAssemblies System.Drawing -TypeDefinition @"
using System; using System.Runtime.InteropServices; using System.Text;
public class OGWin {
  public delegate bool EnumProc(IntPtr h, IntPtr p);
  [DllImport("user32.dll")] public static extern bool EnumWindows(EnumProc cb, IntPtr p);
  [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr h, out uint pid);
  [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern int GetClassName(IntPtr h, StringBuilder s, int n);
  [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern int GetWindowText(IntPtr h, StringBuilder s, int n);
  [DllImport("user32.dll")] public static extern bool GetClientRect(IntPtr h, out RECT r);
  [DllImport("user32.dll")] public static extern bool PostMessage(IntPtr h, uint m, IntPtr w, IntPtr l);
  [DllImport("user32.dll")] public static extern IntPtr GetDC(IntPtr h);
  [DllImport("user32.dll")] public static extern int ReleaseDC(IntPtr h, IntPtr dc);
  [DllImport("user32.dll")] public static extern IntPtr SendMessage(IntPtr h, uint m, IntPtr w, IntPtr l);
  [DllImport("user32.dll")] public static extern bool SetCursorPos(int x, int y);
  [DllImport("gdi32.dll")] public static extern IntPtr CreateCompatibleDC(IntPtr dc);
  [DllImport("gdi32.dll")] public static extern IntPtr CreateCompatibleBitmap(IntPtr dc, int w, int h);
  [DllImport("gdi32.dll")] public static extern IntPtr SelectObject(IntPtr dc, IntPtr o);
  [DllImport("gdi32.dll")] public static extern bool BitBlt(IntPtr d, int x, int y, int w, int h, IntPtr s, int sx, int sy, uint rop);
  [DllImport("gdi32.dll")] public static extern bool DeleteObject(IntPtr o);
  [DllImport("gdi32.dll")] public static extern bool DeleteDC(IntPtr dc);
  [StructLayout(LayoutKind.Sequential)] public struct RECT { public int L, T, R, B; }

  public static IntPtr FindByClass(uint wantPid, string wantClass) {
    IntPtr found = IntPtr.Zero;
    EnumWindows(delegate(IntPtr h, IntPtr ignored) {
      uint pid; GetWindowThreadProcessId(h, out pid);
      if (pid != wantPid) return true;
      StringBuilder sb = new StringBuilder(256); GetClassName(h, sb, sb.Capacity);
      if (sb.ToString() == wantClass) { found = h; return false; }
      return true;
    }, IntPtr.Zero);
    return found;
  }
  public static string TitleOf(IntPtr h) {
    StringBuilder sb = new StringBuilder(512); GetWindowText(h, sb, sb.Capacity); return sb.ToString();
  }

  // One pass over the whole frame: a 64-bit hash of every pixel, and how many
  // distinct colours it holds. Sampling a sparse grid instead -- which is what
  // this did first -- measures the snake's five cells with about twenty sample
  // points, so "did anything move" came down to a count that landed anywhere
  // between 10 and 85 run to run. A hash over the frame flips on one pixel.
  public static long[] Measure(System.Drawing.Bitmap bmp) {
    var rect = new System.Drawing.Rectangle(0, 0, bmp.Width, bmp.Height);
    var data = bmp.LockBits(rect, System.Drawing.Imaging.ImageLockMode.ReadOnly,
                            System.Drawing.Imaging.PixelFormat.Format32bppRgb);
    int count = bmp.Width * bmp.Height;
    int[] pixels = new int[count];
    try {
      for (int y = 0; y < bmp.Height; y++)
        Marshal.Copy(IntPtr.Add(data.Scan0, y * data.Stride), pixels, y * bmp.Width, bmp.Width);
    } finally { bmp.UnlockBits(data); }
    ulong hash = 14695981039346656037UL;
    var seen = new System.Collections.Generic.HashSet<int>();
    for (int i = 0; i < count; i++) {
      int px = pixels[i] & 0xFFFFFF;
      hash = (hash ^ (uint)px) * 1099511628211UL;
      if (seen.Count < 4096) seen.Add(px);
    }
    return new long[] { unchecked((long)hash), seen.Count };
  }
}
"@

# Class names and the keys to steer each game with, from the sources.
$Games = @(
    @{ Name = 'game_raycast'; Class = 'ObfuGuardRaycastWindow';
       Keys = @(0x57, 0x57, 0x57, 0x41, 0x41, 0x57, 0x57, 0x44) },      # W W W A A W W D
    @{ Name = 'game_snake';   Class = 'ObfuGuardSnakeWindow';
       Keys = @(0x44, 0x53, 0x41, 0x57, 0x44) },                        # D S A W D
    @{ Name = 'game_tetris';  Class = 'ObfuGuardTetrisWindow';
       Keys = @(0x25, 0x20, 0x27, 0x5A, 0x20, 0x5A) }                   # left space right Z space Z
)

$MinColours = 3
$MinChangingFrames = 1      # at least one grab must differ from the first
$Grabs = 4

$lines = New-Object System.Collections.ArrayList
function Say { param([string]$Text) [void]$lines.Add($Text); Write-Host $Text }

function Wake {
    # A blanked monitor does not stop the window DC grab, but it does stop the
    # compositor from scheduling paints on some configurations. Cheap insurance.
    try {
        powercfg /change monitor-timeout-ac 0 2>&1 | Out-Null
        [void][OGWin]::SendMessage([IntPtr](-1), 0x0112, [IntPtr]0xF170, [IntPtr](-1))  # SC_MONITORPOWER on
        [void][OGWin]::SetCursorPos(320, 240)
    } catch { }
}

function Grab {
    param([IntPtr]$Hwnd, [int]$W, [int]$H)
    $src = [OGWin]::GetDC($Hwnd)
    if ($src -eq [IntPtr]::Zero) { return $null }
    $mem = [OGWin]::CreateCompatibleDC($src)
    $bm = [OGWin]::CreateCompatibleBitmap($src, $W, $H)
    $old = [OGWin]::SelectObject($mem, $bm)
    [void][OGWin]::BitBlt($mem, 0, 0, $W, $H, $src, 0, 0, 0x00CC0020)   # SRCCOPY
    $img = [System.Drawing.Image]::FromHbitmap($bm)
    [void][OGWin]::SelectObject($mem, $old)
    [void][OGWin]::DeleteObject($bm)
    [void][OGWin]::DeleteDC($mem)
    [void][OGWin]::ReleaseDC($Hwnd, $src)
    return $img
}

Wake
if ($ShotDir) { New-Item -ItemType Directory -Force -Path $ShotDir | Out-Null }

$ok = 0; $bad = 0; $skipped = 0

# Phase one: redirected stdin must NOT open a window.
#
# This is here because it caught a real hang. stdin_is_tty() used _isatty(),
# which on Windows answers "is this a character device" -- and NUL is one. So
# `game.exe < NUL`, the ordinary way to say "no input" and what `< /dev/null`
# becomes on this platform, took the interactive branch, opened a window and
# waited forever for a keystroke nothing could send. Every harness here pipes
# from a FILE, so every harness here missed it.
foreach ($game in $Games) {
    foreach ($variant in '', '.cff', '.junk') {
        $tag = "$($game.Name)$variant"
        $exe = Join-Path $Root ("{0}\{0}{1}.exe" -f $game.Name, $variant)
        if (-not (Test-Path $exe)) { continue }
        $out = [System.IO.Path]::GetTempFileName()
        try {
        # Through cmd, because the point is the NUL *device*. Start-Process's
        # -RedirectStandardInput takes a path and throws on 'NUL'; handing the
        # child a closed pipe instead would test the case that already worked
        # and miss the one that hung.
        #
        # ProcessStartInfo rather than Start-Process -ArgumentList, which
        # re-quotes anything containing a space and turns the command line into
        # something cmd cannot parse -- the first version of this reported every
        # binary as failing, for that reason rather than the one it was looking
        # for. /s makes cmd strip the outer quotes and take the rest verbatim.
        $psi = New-Object System.Diagnostics.ProcessStartInfo
        $psi.FileName = 'cmd.exe'
        $psi.Arguments = '/d /s /c ""{0}" < NUL > "{1}""' -f $exe, $out
        $psi.UseShellExecute = $false
        $psi.CreateNoWindow = $true
        $proc = [System.Diagnostics.Process]::Start($psi)
        if (-not $proc.WaitForExit(30000)) {
            # The variant's process name is the file stem, so game_tetris.cff.exe
            # runs as "game_tetris.cff". Looking it up under $game.Name finds
            # nothing and reports "it never finished" for a binary that is in
            # fact sitting there with a window open.
            $procName = [System.IO.Path]::GetFileNameWithoutExtension($exe)
            $child = @(Get-Process -Name $procName -ErrorAction SilentlyContinue)
            $cls = [IntPtr]::Zero
            foreach ($c in $child) {
                $h = [OGWin]::FindByClass([uint32]$c.Id, $game.Class)
                if ($h -ne [IntPtr]::Zero) { $cls = $h }
            }
            # $ErrorActionPreference is Stop for this script, and in Windows
            # PowerShell a native command writing to stderr raises a TERMINATING
            # error under it. taskkill does that routinely, so without this the
            # gate died after reporting its first finding and never printed a
            # summary -- a gate that stops at the first failure hides the rest.
            try {
                $saved = $ErrorActionPreference
                $ErrorActionPreference = 'Continue'
                & taskkill /T /F /PID $proc.Id 2>&1 | Out-Null
            } catch { } finally { $ErrorActionPreference = $saved }
            $child | Stop-Process -Force -ErrorAction SilentlyContinue
            $detail = if ($cls -ne [IntPtr]::Zero) { "it opened a window" } else { "it never finished" }
            Say "  FAIL  $tag : stdin from NUL -- $detail instead of running the self-test"
            $bad++
        } else {
            # The parameterless WaitForExit as well: WaitForExit(ms) can return
            # before the exit code and the redirected handles are settled, and
            # an empty exit code in the message is how that looked.
            $proc.WaitForExit()
            if ($proc.ExitCode -ne 0) {
                Say ("  FAIL  {0}: stdin from NUL -- exit {1}" -f $tag, $proc.ExitCode)
                $bad++
            } elseif (-not (Select-String -Path $out -Pattern '^rolling' -Quiet)) {
                Say "  FAIL  $tag : stdin from NUL -- no self-test output"
                $bad++
            } else {
                $ok++
            }
        }
        }
        catch {
            # One binary's mishap must not end the phase. A gate that stops at
            # its first finding hides every finding after it, which is how this
            # reported one failure out of three.
            Say ("  FAIL  {0}: stdin from NUL -- the check itself failed: {1}" -f $tag, $_.Exception.Message)
            $bad++
        }
        Remove-Item $out -Force -ErrorAction SilentlyContinue
    }
}
if ($bad -eq 0) { Say "  ok    redirected stdin reaches the deterministic branch, no window" }

# Phase two: the window must open, and must keep drawing.
#
# The UNOBFUSCATED binary is the control. A machine with no desktop to composite
# on -- a headless VM with the monitor asleep, a CI runner in session 0 -- reads
# every window back flat, and a flat window is exactly what a dead renderer
# looks like. So the original goes first: if IT cannot be measured here, this
# machine cannot answer the question for any of the three, and saying so is
# honest where failing them is not. If the original draws and a variant does
# not, that is the finding this gate exists for.
$blind = @{}
foreach ($game in $Games) {
    foreach ($variant in '', '.cff', '.junk') {
        $tag = "$($game.Name)$variant"
        $exe = Join-Path $Root ("{0}\{0}{1}.exe" -f $game.Name, $variant)
        if (-not (Test-Path $exe)) { $skipped++; continue }
        if ($blind[$game.Name]) { $skipped++; continue }

        $proc = Start-Process -FilePath $exe -ArgumentList '--play' -PassThru
        $hwnd = [IntPtr]::Zero
        for ($i = 0; $i -lt ($WindowTimeoutSeconds * 10); $i++) {
            Start-Sleep -Milliseconds 100
            if ($proc.HasExited) { break }
            $hwnd = [OGWin]::FindByClass([uint32]$proc.Id, $game.Class)
            if ($hwnd -ne [IntPtr]::Zero) { break }
        }
        if ($hwnd -eq [IntPtr]::Zero) {
            $why = if ($proc.HasExited) { "the process exited with $($proc.ExitCode) before showing one" }
                   else { "no window of class $($game.Class) after $WindowTimeoutSeconds s" }
            if (-not $proc.HasExited) { $proc.Kill() }
            if ($SkipWithoutDesktop) {
                Say "  skip  $tag : $why"
                $skipped++
            } else {
                Say "  FAIL  $tag : $why"
                $bad++
            }
            continue
        }

        $title = [OGWin]::TitleOf($hwnd)
        $rect = New-Object OGWin+RECT
        [void][OGWin]::GetClientRect($hwnd, [ref]$rect)
        $w = $rect.R; $h = $rect.B
        Start-Sleep -Milliseconds 800

        $hashes = @(); $colours = @()
        for ($n = 0; $n -lt $Grabs; $n++) {
            foreach ($vk in $game.Keys) {
                [void][OGWin]::PostMessage($hwnd, 0x0100, [IntPtr]$vk, [IntPtr]0)   # WM_KEYDOWN
                Start-Sleep -Milliseconds 40
                [void][OGWin]::PostMessage($hwnd, 0x0101, [IntPtr]$vk, [IntPtr]0)   # WM_KEYUP
                Start-Sleep -Milliseconds 40
            }
            Start-Sleep -Milliseconds 350
            $bmp = Grab $hwnd $w $h
            if (-not $bmp) { continue }
            $m = [OGWin]::Measure($bmp)
            $hashes += $m[0]
            $colours += [int]$m[1]
            if ($ShotDir -and $n -eq ($Grabs - 1)) {
                $bmp.Save((Join-Path $ShotDir "$tag.png"), [System.Drawing.Imaging.ImageFormat]::Png)
            }
            $bmp.Dispose()
        }

        $changing = 0
        if ($hashes.Count -ge 2) {
            foreach ($hh in $hashes[1..($hashes.Count - 1)]) { if ($hh -ne $hashes[0]) { $changing++ } }
        }

        [void][OGWin]::PostMessage($hwnd, 0x0010, [IntPtr]::Zero, [IntPtr]::Zero)   # WM_CLOSE
        $exited = $proc.WaitForExit(15000)
        $code = if ($exited) { $proc.ExitCode } else { $proc.Kill(); $null }

        # Split the verdict: what the PICTURE says, which a machine with no
        # desktop cannot be trusted on, and what the PROCESS did, which it can.
        $picture = @()
        if ($hashes.Count -lt 2) { $picture += "could not read the window DC" }
        elseif (($colours | Measure-Object -Maximum).Maximum -lt $MinColours) {
            $picture += ("flat window: at most {0} colour(s)" -f ($colours | Measure-Object -Maximum).Maximum)
        }
        if ($changing -lt $MinChangingFrames) { $picture += "every frame is identical to the first: the picture is frozen" }

        $why = @()
        if ($w -le 0 -or $h -le 0) { $why += "client area is ${w}x${h}" }
        if ($null -eq $code) { $why += "did not exit within 15 s of WM_CLOSE" }
        elseif ($code -ne 0) { $why += "exit $code after WM_CLOSE" }
        if (-not $title) { $why += "the window has no title" }

        if ($variant -eq '' -and $picture.Count -gt 0 -and $why.Count -eq 0) {
            $blind[$game.Name] = $true
            Say ("  skip  {0}: the UNOBFUSCATED window reads back as '{1}' here, so this machine cannot tell a dead renderer from a desktop that never composites. Drawing checks skipped for all three." -f $game.Name, ($picture -join "; "))
            $skipped++
            continue
        }
        $why += $picture

        if ($why.Count -gt 0) {
            Say ("  FAIL  {0}: {1}" -f $tag, ($why -join "; "))
            $bad++
        } else {
            Say ("  ok    {0,-20} {1}x{2} colours={3} frames-differing={4}/{5} exit=0 '{6}'" -f
                 $tag, $w, $h, ($colours -join '/'), $changing, ($hashes.Count - 1), $title)
            $ok++
        }
    }
}

Say ""
Say "[+] Checks passed   : $ok"
Say "[!] Failing         : $bad"
Say "[-] Skipped         : $skipped"
if ($ReportPath) { $lines | Set-Content -Path $ReportPath -Encoding UTF8 }
if ($bad -gt 0) { exit 1 }
if ($ok -eq 0) {
    Say "no window was opened at all; that is not a pass"
    exit 1
}
exit 0
