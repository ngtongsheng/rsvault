#Requires -Version 7.5
<#
.SYNOPSIS
Opens, in Windows Sandbox, the disk of a vault that macOS changed: hashes, extra files, chkdsk, times, and one write.

.DESCRIPTION
Exports the vault to a raw image under %TEMP%, attaches a copy of it in Windows Sandbox, compares every file with the hash
list, runs chkdsk without repair, writes and deletes a file, then imports the written disk into a new vault and runs
'info' on it. Needs no elevation on this PC: the disk is attached by the sandbox's own administrator. Exits 0 only when
every hash matches, chkdsk passes both times and the new vault gives back the written disk. The vault is not changed.
The password is the dummy one of the spike fixtures.
#>
param(
    [Parameter(Mandatory)][string]$Vault,
    [Parameter(Mandatory)][string]$HashList,
    [int]$TimeoutSeconds = 600
)

$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = $OutputEncoding = [Text.UTF8Encoding]::new($false)
$password = 'spike-dummy-password'

# The VM and window processes mark a running sandbox. Only one can run, and one this script did not start must not be closed.
$vmProcess = 'vmmemWindowsSandbox'
$windowProcesses = 'WindowsSandboxRemoteSession', 'WindowsSandboxClient'
if (Get-Process -Name (@($vmProcess) + $windowProcesses) -ErrorAction SilentlyContinue) {
    throw 'a Windows Sandbox is already running; close it and run again'
}

function Get-SandboxId {
    if (-not (Get-Command wsb.exe -ErrorAction SilentlyContinue)) { return }
    (wsb.exe list --raw | ConvertFrom-Json).WindowsSandboxEnvironments.Id
}

function Test-VmExit([int]$Seconds) {
    $deadline = (Get-Date).AddSeconds($Seconds)
    while (Get-Process -Name $vmProcess -ErrorAction SilentlyContinue) {
        if ((Get-Date) -ge $deadline) { return $false }
        Start-Sleep -Seconds 2
    }
    return $true
}

$spike = Split-Path -Parent $PSScriptRoot
cargo build --release --locked --quiet --manifest-path (Join-Path $spike 'Cargo.toml')
if ($LASTEXITCODE -ne 0) { throw 'cargo build failed' }
$tool = Join-Path $spike 'target\release\shared-vault.exe'

function Invoke-SharedVault([string[]]$Arguments) {
    $output = $password | & $tool @Arguments
    if ($LASTEXITCODE -ne 0) { throw "shared-vault $($Arguments[0]) exit $LASTEXITCODE" }
    $output
}

$work = Join-Path $env:TEMP ('shared-vault-read-back-' + [Guid]::NewGuid().ToString('N'))
$share = Join-Path $work 'share'
New-Item -ItemType Directory -Path $share | Out-Null
# A copy, as the tool opens a vault for writing.
Copy-Item -LiteralPath $Vault -Destination (Join-Path $work 'vault.rsv')
Copy-Item -LiteralPath $HashList -Destination (Join-Path $share 'files.sha256')
Invoke-SharedVault export, (Join-Path $work 'vault.rsv'), (Join-Path $share 'disk.img')

# ASCII only: non-ASCII names come from the hash list, read as UTF-8.
# result.json is renamed into place so the host never reads a half-written file.
# The guest shuts itself down: killing the host processes instead leaves the VM running.
Set-Content -LiteralPath (Join-Path $share 'guest.ps1') -Encoding ASCII -Value @'
$ErrorActionPreference = 'Stop'
$share = 'C:\spike'
function Send-Result($Result) {
    $Result | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath "$share\result.tmp" -Encoding UTF8
    Rename-Item -LiteralPath "$share\result.tmp" -NewName 'result.json'
    shutdown.exe /s /t 5
}
trap { Send-Result @{ error = "$_ at line $($_.InvocationInfo.ScriptLineNumber)" }; exit 1 }

$vhd = "$env:TEMP\shared.vhd"
function Invoke-DiskPart([string[]]$Commands) {
    $script = "$env:TEMP\diskpart.txt"
    Set-Content -LiteralPath $script -Encoding ASCII -Value $Commands
    $output = diskpart.exe /s $script
    if ($LASTEXITCODE -ne 0) { throw "diskpart exit $($LASTEXITCODE): $output" }
}

# A fixed VHD is the raw disk followed by a footer: make one of the same size and put the image over its disk part.
$image = [IO.File]::ReadAllBytes("$share\disk.img")
if ($image.Length % 1MB) { throw "image length $($image.Length) is not a whole number of MiB" }
Invoke-DiskPart "create vdisk file=""$vhd"" maximum=$($image.Length / 1MB) type=fixed"
if ((Get-Item -LiteralPath $vhd).Length -ne $image.Length + 512) { throw 'unexpected VHD length' }
$stream = [IO.File]::OpenWrite($vhd)
$stream.Write($image, 0, $image.Length)
$stream.Close()
Invoke-DiskPart "select vdisk file=""$vhd""", 'attach vdisk'

$deadline = (Get-Date).AddSeconds(60)
do {
    Start-Sleep -Seconds 1
    $drive = [IO.DriveInfo]::GetDrives() | Where-Object { $_.IsReady -and $_.VolumeLabel -eq 'shared' }
    if ((Get-Date) -ge $deadline) { throw 'the volume "shared" got no drive letter' }
} until ($drive)
$root = $drive.RootDirectory.FullName
$format = $drive.DriveFormat
$letter = $root.TrimEnd('\')

function Get-Check {
    $output = @(chkdsk.exe $letter | Where-Object { "$_".Trim() })
    @{ exit = $LASTEXITCODE; lines = @($output | ForEach-Object { "$_" }) }
}
function Get-Sha256([string]$Path) { (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant() }
function Get-Utc([datetime]$Time) { $Time.ToString('yyyy-MM-ddTHH:mm:ssZ') }

# Before anything is read or written, so the verdict is about the volume as macOS left it.
$dirty = "$(fsutil.exe dirty query $letter)"
$before = Get-Check

$items = @(Get-ChildItem -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue -ErrorVariable unread)
$listed = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
$files = foreach ($line in [IO.File]::ReadAllLines("$share\files.sha256", [Text.Encoding]::UTF8)) {
    if (-not $line) { continue }
    $expected, $name = $line -split '  ', 2
    $name = $name -replace '^\./', ''
    # By ordinal comparison: a name stored with other code points (decomposed accents) is not the same name to Windows.
    $found = $items | Where-Object { [string]::Equals($_.FullName.Substring($root.Length).Replace('\', '/'), $name, 'Ordinal') }
    $parts = $name -split '/'
    for ($i = 1; $i -le $parts.Count; $i++) { [void]$listed.Add(($parts[0..($i - 1)] -join '/')) }
    if (-not $found) {
        @{ name = $name; status = 'MISSING' }
        continue
    }
    @{
        name     = $name
        status   = $(if ((Get-Sha256 $found.FullName) -eq $expected) { 'ok' } else { 'MISMATCH' })
        modified = Get-Utc $found.LastWriteTimeUtc
        created  = Get-Utc $found.CreationTimeUtc
    }
}

$others = @(foreach ($item in $items) {
    $name = $item.FullName.Substring($root.Length).Replace('\', '/')
    if (-not $listed.Contains($name)) {
        @{ name = $name; attributes = "$($item.Attributes)"; length = $(if ($item.PSIsContainer) { $null } else { $item.Length }) }
    }
})

$kept = "$($root)from-windows.txt"
[IO.File]::WriteAllText($kept, "written by Windows after the Mac`n")
$keptHash = Get-Sha256 $kept
$gone = "$($root)to-delete.txt"
[IO.File]::WriteAllText($gone, "deleted at once`n")
Remove-Item -LiteralPath $gone
if (Test-Path -LiteralPath $gone) { throw 'the deleted file is still there' }
$writtenAt = Get-Utc (Get-Item -LiteralPath $kept).LastWriteTimeUtc
$after = Get-Check

Invoke-DiskPart "select vdisk file=""$vhd""", 'detach vdisk'
$bytes = [IO.File]::ReadAllBytes($vhd)
$back = [IO.File]::Create("$share\back.img")
$back.Write($bytes, 0, $image.Length)
$back.Close()

$os = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
Send-Result @{
    windows    = "$($os.EditionID) build $($os.CurrentBuild).$($os.UBR)"
    filesystem = $format
    utcOffset  = "$([TimeZoneInfo]::Local.GetUtcOffset((Get-Date)))"
    dirty      = $dirty
    before     = $before
    after      = $after
    files      = @($files)
    others     = $others
    unread     = @($unread | ForEach-Object { "$($_.TargetObject)" })
    writtenAt  = $writtenAt
}
'@

$config = Join-Path $work 'spike.wsb'
Set-Content -LiteralPath $config -Encoding UTF8 -Value @"
<Configuration>
  <vGPU>Disable</vGPU>
  <Networking>Disable</Networking>
  <MappedFolders>
    <MappedFolder>
      <HostFolder>$([Security.SecurityElement]::Escape($share))</HostFolder>
      <SandboxFolder>C:\spike</SandboxFolder>
      <ReadOnly>false</ReadOnly>
    </MappedFolder>
  </MappedFolders>
  <LogonCommand>
    <Command>powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\spike\guest.ps1</Command>
  </LogonCommand>
</Configuration>
"@

$resultPath = Join-Path $share 'result.json'
$ours = @()
try {
    Start-Process -FilePath (Join-Path $env:SystemRoot 'System32\WindowsSandbox.exe') -ArgumentList "`"$config`""
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    $startBy = (Get-Date).AddSeconds(120)
    $started = $false
    while (-not (Test-Path -LiteralPath $resultPath)) {
        # Started right after another one closed, a sandbox can stay at an error window without a VM.
        $started = $started -or [bool](Get-Process -Name $vmProcess -ErrorAction SilentlyContinue)
        if ($started -and -not $ours) { $ours = @(Get-SandboxId) }
        if (-not $started -and (Get-Date) -ge $startBy) { throw 'the sandbox VM did not start; wait a minute and run again' }
        if ((Get-Date) -ge $deadline) { throw "no result from the sandbox after $TimeoutSeconds seconds" }
        Start-Sleep -Seconds 2
    }
    $result = Get-Content -LiteralPath $resultPath -Raw -Encoding UTF8 | ConvertFrom-Json -DateKind String
} finally {
    # A guest that never reported has not shut down. Only the sandbox seen when this run's VM appeared is stopped.
    if (-not (Test-VmExit 60)) {
        foreach ($id in @(Get-SandboxId) | Where-Object { $_ -in $ours }) { wsb.exe stop --id $id }
    }
    # The window processes do not say whose they are, so they are left alone while another sandbox is listed.
    if (-not @(Get-SandboxId)) {
        if (-not (Test-VmExit 30)) { Write-Warning 'the sandbox VM is still running; close it or reboot' }
        Get-Process -Name $windowProcesses -ErrorAction SilentlyContinue | Stop-Process -Force
    }
}

if ($result.error) { throw "the sandbox run failed: $($result.error)" }

"Windows $($result.windows), $($result.filesystem), UTC offset $($result.utcOffset)"
$result.dirty
"--- chkdsk before writing: exit $($result.before.exit)"
$result.before.lines
'--- files of the hash list (times in UTC)'
$result.files | ForEach-Object { "$($_.status)  modified $($_.modified)  created $($_.created)  $($_.name)" }
"--- other entries on the volume: $(@($result.others).Count)"
$result.others | ForEach-Object { "$($_.name)  [$($_.attributes)] $($_.length)" }
$result.unread | ForEach-Object { "not readable: $_" }
"--- from-windows.txt written $($result.writtenAt); to-delete.txt written and deleted"
"--- chkdsk after writing: exit $($result.after.exit)"
$result.after.lines

'--- new vault from the written disk'
$back = Join-Path $share 'back.img'
$newVault = Join-Path $work 'back.rsv'
Invoke-SharedVault import, '--dense', $back, $newVault
Invoke-SharedVault info, $newVault
Invoke-SharedVault export, $newVault, (Join-Path $work 'again.img')
$same = (Get-FileHash -LiteralPath $back).Hash -eq (Get-FileHash -LiteralPath (Join-Path $work 'again.img')).Hash
"new vault exports the written disk byte for byte: $same"

$matched = @($result.files | Where-Object status -EQ 'ok').Count
$total = @($result.files).Count
"--- hashes: $matched of $total match"
if (-not $total -or $matched -ne $total -or $result.before.exit -ne 0 -or $result.after.exit -ne 0 -or -not $same) {
    Write-Host "FAILED; work folder kept: $work"
    exit 1
}
Remove-Item -LiteralPath $work -Recurse -Force
