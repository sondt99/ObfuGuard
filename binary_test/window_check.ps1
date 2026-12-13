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
      * pixels that change between grabs -- a frozen frame is a hang that draws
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
Add-Type @"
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
$MinMovingPixels = 20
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

function Sample {
    param($Bitmap, [int]$W, [int]$H)
    $pixels = New-Object System.Collections.ArrayList
    for ($y = 2; $y -lt $H - 2; $y += 9) {
        for ($x = 2; $x -lt $W - 2; $x += 9) { [void]$pixels.Add($Bitmap.GetPixel($x, $y).ToArgb()) }
    }
    return $pixels
}

Wake
if ($ShotDir) { New-Item -ItemType Directory -Force -Path $ShotDir | Out-Null }

$ok = 0; $bad = 0; $skipped = 0
foreach ($game in $Games) {
    foreach ($variant in '', '.cff', '.junk') {
        $tag = "$($game.Name)$variant"
        $exe = Join-Path $Root ("{0}\{0}{1}.exe" -f $game.Name, $variant)
        if (-not (Test-Path $exe)) { $skipped++; continue }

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

        $series = @(); $colours = @()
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
            $series += ,(Sample $bmp $w $h)
            $colours += ($series[-1] | Sort-Object -Unique).Count
            if ($ShotDir -and $n -eq ($Grabs - 1)) {
                $bmp.Save((Join-Path $ShotDir "$tag.png"), [System.Drawing.Imaging.ImageFormat]::Png)
            }
            $bmp.Dispose()
        }

        $moving = 0
        if ($series.Count -ge 2) {
            for ($i = 0; $i -lt $series[0].Count; $i++) {
                foreach ($s in $series[1..($series.Count - 1)]) {
                    if ($s[$i] -ne $series[0][$i]) { $moving++; break }
                }
            }
        }

        [void][OGWin]::PostMessage($hwnd, 0x0010, [IntPtr]::Zero, [IntPtr]::Zero)   # WM_CLOSE
        $exited = $proc.WaitForExit(15000)
        $code = if ($exited) { $proc.ExitCode } else { $proc.Kill(); $null }

        $why = @()
        if ($w -le 0 -or $h -le 0) { $why += "client area is ${w}x${h}" }
        if ($series.Count -lt 2) { $why += "could not read the window DC" }
        elseif (($colours | Measure-Object -Maximum).Maximum -lt $MinColours) {
            $why += ("flat window: at most {0} colour(s)" -f ($colours | Measure-Object -Maximum).Maximum)
        }
        if ($moving -lt $MinMovingPixels) { $why += "only $moving sampled pixels ever changed: the picture is frozen" }
        if ($null -eq $code) { $why += "did not exit within 15 s of WM_CLOSE" }
        elseif ($code -ne 0) { $why += "exit $code after WM_CLOSE" }
        if (-not $title) { $why += "the window has no title" }

        if ($why.Count -gt 0) {
            Say ("  FAIL  {0}: {1}" -f $tag, ($why -join "; "))
            $bad++
        } else {
            Say ("  ok    {0,-20} {1}x{2} colours={3} moving={4}/{5} exit=0 '{6}'" -f
                 $tag, $w, $h, ($colours -join '/'), $moving, $series[0].Count, $title)
            $ok++
        }
    }
}

Say ""
Say "[+] Windows drawing : $ok"
Say "[!] Failing         : $bad"
Say "[-] Skipped         : $skipped"
if ($ReportPath) { $lines | Set-Content -Path $ReportPath -Encoding UTF8 }
if ($bad -gt 0) { exit 1 }
if ($ok -eq 0) {
    Say "no window was opened at all; that is not a pass"
    exit 1
}
exit 0
