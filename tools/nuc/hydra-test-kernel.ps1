# Puts a Hydra TEST kernel onto the Hydra USB stick, or takes it away again (wave 14, Group I).
#
# The stick keeps everything it has; only two things change on its EFI partition:
#   \EFI\BOOT\BOOTX64.EFI   the kernel the NUC starts: replaced by the kit's test kernel
#                           (the original is kept next to it as BOOTX64.ORG)
#   \hydra\options.txt      the start words: the kit's test words are added
#                           (the original is kept as options.org)
# and \hydra\test-kernel.txt notes what was put there. -Restore puts the originals back.
# Nothing else on the stick is touched (the Hydra system on it, its logs, its settings).
#
# Use: right-click "hydra-test-kernel.cmd" (put the test kernel on) or
# "hydra-test-restore.cmd" (take it off) > "Run as administrator".
# For developers: -Kit DIR takes BOOTX64.EFI, test-words.txt and kit.txt from DIR
# (default: this script's folder). -TestRoot DIR works on a folder instead of the stick (tests),
# -NoPause does not wait for Enter at the end.
param([switch]$Restore, [string]$Kit = $PSScriptRoot, [string]$TestRoot, [switch]$NoPause)
$ErrorActionPreference = 'Stop'

$EspType  = '{c12a7328-f81f-11d2-ba4b-00a0c93ec93b}'
$PoolType = '{7685a0b8-df41-47eb-af4f-02ce6fb01879}'

function Say([string]$s) { Write-Host $s }
function Stop-Here([string]$s) {
    Write-Host ""
    Write-Host "STOPPED: $s" -ForegroundColor Red
    Write-Host "Nothing more was changed. Please send a photo or a copy of this window."
    Read-Host "Press Enter to close" | Out-Null
    exit 1
}

if (-not $Restore) {
    foreach ($f in 'BOOTX64.EFI', 'test-words.txt') {
        if (-not (Test-Path (Join-Path $Kit $f))) { Stop-Here "The kit file '$f' is missing next to this script ($Kit)." }
    }
}

if ($TestRoot) {
    $root = (Resolve-Path $TestRoot).Path
    $how = 'test'
} else {
$me = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Stop-Here "This needs administrator rights: right-click the .cmd file > 'Run as administrator'."
}

# The Hydra stick: a USB disk whose partition 1 is a small EFI partition and partition 2 a
# Hydra pool partition (the same test as read-hydra-logs.ps1, and only USB disks)
$found = @()
foreach ($d in Get-Disk) {
    if ($d.PartitionStyle -ne 'GPT' -or $d.BusType -ne 'USB') { continue }
    $parts = @(Get-Partition -DiskNumber $d.Number -ErrorAction SilentlyContinue)
    $p1 = $parts | Where-Object { $_.PartitionNumber -eq 1 }
    $p2 = $parts | Where-Object { $_.PartitionNumber -eq 2 }
    if ($p1 -and $p2 -and $p1.GptType -eq $EspType -and $p2.GptType -eq $PoolType -and $p1.Size -le 1GB) {
        $found += [pscustomobject]@{ Disk = $d; Esp = $p1 }
    }
}
if ($found.Count -eq 0) { Stop-Here "No Hydra USB stick found. Plug it in (close Rufus if it is open) and run this again." }
if ($found.Count -gt 1) { Stop-Here "More than one Hydra USB stick is plugged in. Unplug all but one and run this again." }
$disk = $found[0].Disk; $esp = $found[0].Esp
Say ("Hydra stick: disk {0} ({1}, {2} GB), EFI partition {3} MB" -f $disk.Number, $disk.FriendlyName, [math]::Round($disk.Size / 1GB), [math]::Round($esp.Size / 1MB))

# Give the EFI partition a drive letter for a moment (Windows does not by itself)
$used = @([System.IO.DriveInfo]::GetDrives() | ForEach-Object { $_.Name.Substring(0, 1).ToUpper() })
$letter = @('Z','Y','X','W','V','U','T','S','R','Q','P','O','N','M','L','K','J','I','H') | Where-Object { $used -notcontains $_ } | Select-Object -First 1
if (-not $letter) { Stop-Here "No free drive letter." }
$root = "${letter}:\"
$how = $null
try {
    Add-PartitionAccessPath -DiskNumber $disk.Number -PartitionNumber $esp.PartitionNumber -AccessPath $root -ErrorAction Stop
    $how = 'partition'
} catch {
    $vol = @($esp.AccessPaths | Where-Object { $_ -like '\\?\Volume*' }) | Select-Object -First 1
    if ($vol) {
        & mountvol.exe "${letter}:" $vol | Out-Null
        if ($LASTEXITCODE -eq 0) { $how = 'mountvol' }
    }
}
for ($i = 0; $i -lt 20 -and $how -and -not (Test-Path $root); $i++) { Start-Sleep -Milliseconds 250 }
if (-not $how -or -not (Test-Path $root)) { Stop-Here "Windows would not open the stick's EFI partition." }
}

function Unmount {
    if ($how -eq 'test') { return }
    try { Write-VolumeCache -DriveLetter $letter -ErrorAction SilentlyContinue } catch {}
    if ($how -eq 'partition') {
        try { Remove-PartitionAccessPath -DiskNumber $disk.Number -PartitionNumber $esp.PartitionNumber -AccessPath $root -ErrorAction Stop } catch { & mountvol.exe "${letter}:" /D | Out-Null }
    } elseif ($how -eq 'mountvol') {
        & mountvol.exe "${letter}:" /D | Out-Null
    }
}

function Same-File([string]$a, [string]$b) {
    (Get-FileHash -Algorithm SHA256 $a).Hash -eq (Get-FileHash -Algorithm SHA256 $b).Hash
}

$kernel  = Join-Path $root 'EFI\BOOT\BOOTX64.EFI'
$orig    = Join-Path $root 'EFI\BOOT\BOOTX64.ORG'
$opts    = Join-Path $root 'hydra\options.txt'
$optsOrg = Join-Path $root 'hydra\options.org'
$optsNone = Join-Path $root 'hydra\options.none'
$note    = Join-Path $root 'hydra\test-kernel.txt'
$failed = $null
try {
    if (-not (Test-Path $kernel) -or -not (Test-Path (Join-Path $root 'hydra'))) { throw "This EFI partition has no Hydra kernel (\EFI\BOOT\BOOTX64.EFI, \hydra)." }
    if ($Restore) {
        if (Test-Path $orig) {
            Copy-Item -Force $orig $kernel
            if (-not (Same-File $orig $kernel)) { throw "The original kernel could not be copied back (it is still there as BOOTX64.ORG)." }
            Remove-Item -Force $orig
            Say "The original Hydra kernel is back."
        } else {
            Say "No test kernel was on the stick (nothing to take away)."
        }
        if (Test-Path $optsOrg) { Copy-Item -Force $optsOrg $opts; Remove-Item -Force $optsOrg }
        elseif (Test-Path $optsNone) { if (Test-Path $opts) { Remove-Item -Force $opts }; Remove-Item -Force $optsNone }
        if (Test-Path $note) { Remove-Item -Force $note }
        Say "The start words are as before."
    } else {
        # Keep the originals once (a second kit replaces only the test kernel and words)
        if (-not (Test-Path $orig)) {
            Copy-Item $kernel $orig
            if (-not (Same-File $kernel $orig)) { throw "Could not keep a copy of the original kernel." }
        }
        if (-not (Test-Path $optsOrg) -and -not (Test-Path $optsNone)) {
            if (Test-Path $opts) { Copy-Item $opts $optsOrg } else { Set-Content -Path $optsNone -Value 'there was no options.txt' -Encoding ASCII }
        }
        Copy-Item -Force (Join-Path $Kit 'BOOTX64.EFI') $kernel
        if (-not (Same-File (Join-Path $Kit 'BOOTX64.EFI') $kernel)) { throw "The test kernel was not copied correctly." }
        $base = if (Test-Path $optsOrg) { [IO.File]::ReadAllText($optsOrg) } else { '' }
        if ($base -and -not $base.EndsWith("`n")) { $base += "`r`n" }
        $words = [IO.File]::ReadAllText((Join-Path $Kit 'test-words.txt'))
        [IO.File]::WriteAllText($opts, $base + "# --- added for a test run (hydra-test-kernel; taken away by hydra-test-restore)`r`n" + $words)
        $kitNote = if (Test-Path (Join-Path $Kit 'kit.txt')) { [IO.File]::ReadAllText((Join-Path $Kit 'kit.txt')) } else { '' }
        [IO.File]::WriteAllText($note, "Test kernel put on " + (Get-Date -Format 'yyyy-MM-dd HH:mm') + "`r`n" + $kitNote)
        Say "The test kernel is on the stick (the original is kept)."
        Say "Start words added: $($words.Trim() -replace '\s+', ' ')"
    }
} catch {
    $failed = $_.Exception.Message
} finally {
    Unmount
}
if ($failed) { Stop-Here "$failed (Running hydra-test-restore.cmd puts the original kernel back.)" }
Say ""
Write-Host "Done. You can unplug the stick now ('Safely remove' first)." -ForegroundColor Green
Read-Host "Press Enter to close" | Out-Null
