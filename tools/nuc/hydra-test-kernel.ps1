# Puts a Hydra TEST kernel onto the Hydra USB stick, or takes it away again (wave 14, Group I).
#
# The stick keeps everything it has; only two things change on its EFI partition:
#   \EFI\BOOT\BOOTX64.EFI   the kernel the NUC starts: replaced by the kit's test kernel
#                           (the original is kept next to it as BOOTX64.ORG)
#   \hydra\options.txt      the start words: the kit's test words are added
#                           (the original is kept as options.org)
# and \hydra\test-kernel.txt notes what was put there, with the original kernel's SHA256.
# A kit with a folder "bin" also adds its files (test programs) to the partition's
# \hydra\test folder (Hydra reads them from there at start and never stores them in its pool);
# they are noted ("added: ...") and -Restore deletes them again (a file of that name the stick
# already had is never replaced).
# -Restore puts the originals back. Every kernel copy goes to a .tmp file first, is checked
# by its SHA256 and only then renamed into place; BOOTX64.ORG is checked against the recorded
# hash before it is trusted or put back.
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
    if (-not $NoPause) { Read-Host "Press Enter to close" | Out-Null }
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

function Hash-Of([string]$f) { (Get-FileHash -Algorithm SHA256 -LiteralPath $f).Hash }

# Copies $src to $dst without ever leaving a half-written $dst: the bytes go to $dst.tmp first,
# its SHA256 is checked against $want (the source's hash unless given), and only then is it
# renamed into place. A copy cut short leaves at most a stray .tmp file, which the next run
# overwrites. Returns the hash.
function Copy-Checked([string]$src, [string]$dst, [string]$want) {
    if (-not $want) { $want = Hash-Of $src }
    $tmp = "$dst.tmp"
    Copy-Item -Force -LiteralPath $src -Destination $tmp
    if ((Hash-Of $tmp) -ne $want) { Remove-Item -Force -LiteralPath $tmp -ErrorAction SilentlyContinue; throw "Copying $(Split-Path -Leaf $src) failed (the copy is not the same)." }
    Move-Item -Force -LiteralPath $tmp -Destination $dst
    if ((Hash-Of $dst) -ne $want) { throw "Copying $(Split-Path -Leaf $src) failed (the copy changed after it was put in place)." }
    $want
}

# The files an earlier kit added (lines "added: hydra\test\NAME" in test-kernel.txt)
function Added-Files {
    if (-not (Test-Path -LiteralPath $note)) { return @() }
    # (only files directly in hydra\test, never . or ..: review of 14-R)
    $out = @()
    foreach ($l in [IO.File]::ReadAllLines($note)) {
        if ($l -match '^added: hydra\\test\\([^\\/:*?"<>|]+)\s*$') {
            $n = $Matches[1].Trim()
            if ($n -ne '' -and $n -notmatch '^\.+$') { $out += "hydra\test\$n" }
        }
    }
    @($out)
}

# The original kernel's SHA256, as written into test-kernel.txt when BOOTX64.ORG was made
function Recorded-Hash {
    if (-not (Test-Path -LiteralPath $note)) { return $null }
    foreach ($l in [IO.File]::ReadAllLines($note)) {
        if ($l -match '^original-sha256: ([0-9A-Fa-f]{64})\s*$') { return $Matches[1].ToUpper() }
    }
    $null
}

# A PE file is whole when it is at least as long as the end of its last section's raw data
# (only for a BOOTX64.ORG kept by an older version of this script, which recorded no hash)
function Pe-Whole([string]$f) {
    $b = [IO.File]::ReadAllBytes($f)
    if ($b.Length -lt 0x40 -or $b[0] -ne 0x4D -or $b[1] -ne 0x5A) { return $false }
    $pe = [BitConverter]::ToInt32($b, 0x3C)
    if ($pe -lt 0 -or $pe + 24 -gt $b.Length -or [BitConverter]::ToUInt32($b, $pe) -ne 0x4550) { return $false }
    $n = [BitConverter]::ToUInt16($b, $pe + 6); $opt = [BitConverter]::ToUInt16($b, $pe + 20)
    $sec = $pe + 24 + $opt
    if ($n -eq 0 -or $sec + 40 * $n -gt $b.Length) { return $false }
    $end = 0
    for ($i = 0; $i -lt $n; $i++) {
        $o = $sec + 40 * $i
        $e = [int64][BitConverter]::ToUInt32($b, $o + 16) + [BitConverter]::ToUInt32($b, $o + 20)
        if ($e -gt $end) { $end = $e }
    }
    $b.Length -ge $end
}

# Is BOOTX64.ORG the untouched original? Checked against the recorded hash before it is trusted
function Check-Orig {
    $want = Recorded-Hash
    if ($want) {
        if ((Hash-Of $orig) -ne $want) { throw "The kept original kernel (BOOTX64.ORG) is damaged: it is not the file that was kept. The kernel on the stick was not changed; please report this." }
        return $want
    }
    if (-not (Pe-Whole $orig)) { throw "The kept original kernel (BOOTX64.ORG) is damaged (cut short) and no record of it exists. The kernel on the stick was not changed; please report this." }
    Hash-Of $orig
}

$kernel  = Join-Path $root 'EFI\BOOT\BOOTX64.EFI'
$orig    = Join-Path $root 'EFI\BOOT\BOOTX64.ORG'
$opts    = Join-Path $root 'hydra\options.txt'
$optsOrg = Join-Path $root 'hydra\options.org'
$optsNone = Join-Path $root 'hydra\options.none'
$note    = Join-Path $root 'hydra\test-kernel.txt'
$marker  = '# --- added for a test run (hydra-test-kernel; taken away by hydra-test-restore)'
$failed = $null
try {
    if (-not (Test-Path $kernel) -or -not (Test-Path (Join-Path $root 'hydra'))) { throw "This EFI partition has no Hydra kernel (\EFI\BOOT\BOOTX64.EFI, \hydra)." }
    if ($Restore) {
        if (Test-Path $orig) {
            $h = Check-Orig
            [void](Copy-Checked $orig $kernel $h)
            Remove-Item -Force $orig
            Say "The original Hydra kernel is back."
        } else {
            Say "No test kernel was on the stick (nothing to take away)."
        }
        if (Test-Path $optsOrg) { [void](Copy-Checked $optsOrg $opts); Remove-Item -Force $optsOrg }
        elseif (Test-Path $optsNone) { if (Test-Path $opts) { Remove-Item -Force $opts }; Remove-Item -Force $optsNone }
        elseif (Test-Path $opts) {
            # No copy of the old words was kept: take away only the block this script added
            $t = [IO.File]::ReadAllText($opts)
            $i = $t.IndexOf($marker)
            if ($i -ge 0) { [IO.File]::WriteAllText($opts, $t.Substring(0, $i)) }
        }
        foreach ($a in (Added-Files)) {
            $f = Join-Path $root $a
            if (Test-Path -LiteralPath $f) { Remove-Item -Force -LiteralPath $f; Say "Removed the test program $a." }
        }
        $tdir = Join-Path $root 'hydra\test'
        if ((Test-Path -LiteralPath $tdir) -and @(Get-ChildItem -Force -LiteralPath $tdir).Count -eq 0) { Remove-Item -Force -LiteralPath $tdir }
        if (Test-Path $note) { Remove-Item -Force $note }
        Say "The start words are as before."
    } else {
        # Keep the originals once (a second kit replaces only the test kernel and words)
        # (its hash goes into test-kernel.txt at once, before the kernel is replaced)
        if (Test-Path $orig) {
            $origHash = Check-Orig
        } else {
            $origHash = Copy-Checked $kernel $orig
            [IO.File]::WriteAllText($note, "original-sha256: $origHash`r`n")
        }
        if (-not (Test-Path $optsOrg) -and -not (Test-Path $optsNone)) {
            if (Test-Path $opts) { Copy-Item $opts $optsOrg } else { Set-Content -Path $optsNone -Value 'there was no options.txt' -Encoding ASCII }
        }
        # The kit's test programs (checked before anything else changes)
        $before = @(Added-Files)
        $added = @($before)
        $kbin = Join-Path $Kit 'bin'
        $progs = if (Test-Path $kbin) { @(Get-ChildItem -File -LiteralPath $kbin) } else { @() }
        foreach ($p in $progs) {
            $a = "hydra\test\$($p.Name)"
            if ((Test-Path -LiteralPath (Join-Path $root $a)) -and ($before -notcontains $a)) { throw "The stick already has a file $a; it was left alone." }
        }
        [void](Copy-Checked (Join-Path $Kit 'BOOTX64.EFI') $kernel)
        if ($progs.Count -gt 0 -and -not (Test-Path (Join-Path $root 'hydra\test'))) { New-Item -ItemType Directory -Path (Join-Path $root 'hydra\test') | Out-Null }
        foreach ($p in $progs) {
            $a = "hydra\test\$($p.Name)"
            if ($added -notcontains $a) { $added += $a; [IO.File]::AppendAllText($note, "added: $a`r`n") }
            [void](Copy-Checked $p.FullName (Join-Path $root $a))
            Say "Test program added: $a"
        }
        $base = if (Test-Path $optsOrg) { [IO.File]::ReadAllText($optsOrg) } else { '' }
        if ($base -and -not $base.EndsWith("`n")) { $base += "`r`n" }
        $words = [IO.File]::ReadAllText((Join-Path $Kit 'test-words.txt'))
        [IO.File]::WriteAllText($opts, $base + $marker + "`r`n" + $words)
        $kitNote = if (Test-Path (Join-Path $Kit 'kit.txt')) { [IO.File]::ReadAllText((Join-Path $Kit 'kit.txt')) } else { '' }
        $addedText = ($added | ForEach-Object { "added: $_`r`n" }) -join ''
        [IO.File]::WriteAllText($note, "original-sha256: $origHash`r`n" + $addedText + "Test kernel put on " + (Get-Date -Format 'yyyy-MM-dd HH:mm') + "`r`n" + $kitNote)
        Say "The test kernel is on the stick (the original is kept)."
        Say "Start words added: $($words.Trim() -replace '\s+', ' ')"
    }
} catch {
    $failed = $_.Exception.Message
} finally {
    Unmount
}
if ($failed) { if ($failed -notlike '*BOOTX64.ORG*') { $failed += ' (Running hydra-test-restore.cmd puts the original kernel back.)' }; Stop-Here $failed }
Say ""
Write-Host "Done. You can unplug the stick now ('Safely remove' first)." -ForegroundColor Green
if (-not $NoPause) { Read-Host "Press Enter to close" | Out-Null }
