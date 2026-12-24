<#
.SYNOPSIS
Makes, in Windows Sandbox, a 32 MiB raw disk image that Windows partitioned (MBR), formatted (exFAT) and filled.

.DESCRIPTION
Leaves windows-made.img and windows-made.sha256 (the SHA-256 of every file written) in a new folder under %TEMP% and
prints that folder's path. Needs no elevation on this PC: the disk is attached by the sandbox's own administrator.
#>
param([int]$TimeoutSeconds = 600)

$ErrorActionPreference = 'Stop'

# The VM and window processes mark a running sandbox. Only one can run, and one this script did not start must not be closed.
$vmProcess = 'vmmemWindowsSandbox'
$windowProcesses = 'WindowsSandboxRemoteSession', 'WindowsSandboxClient'
if (Get-Process -Name (@($vmProcess) + $windowProcesses) -ErrorAction SilentlyContinue) {
    throw 'a Windows Sandbox is already running; close it and run again'
}

function Test-VmExit([int]$Seconds) {
    $deadline = (Get-Date).AddSeconds($Seconds)
    while (Get-Process -Name $vmProcess -ErrorAction SilentlyContinue) {
        if ((Get-Date) -ge $deadline) { return $false }
        Start-Sleep -Seconds 2
    }
    return $true
}

$work = Join-Path $env:TEMP ('shared-vault-exfat-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $work | Out-Null

# ASCII only: the non-ASCII file names are built from code points.
# result.txt is renamed into place so the host never reads a half-written file.
# The guest shuts itself down: killing the host processes instead leaves the VM running.
Set-Content -LiteralPath (Join-Path $work 'guest.ps1') -Encoding ASCII -Value @'
$ErrorActionPreference = 'Stop'
$share = 'C:\spike'
function Send-Result([string]$Text) {
    Set-Content -LiteralPath "$share\result.tmp" -Value $Text
    Rename-Item -LiteralPath "$share\result.tmp" -NewName 'result.txt'
    shutdown.exe /s /t 5
}
trap { Send-Result "error=$_"; exit 1 }

$vhd = "$env:TEMP\shared.vhd"
$size = 32MB
function Invoke-DiskPart([string[]]$Commands) {
    $script = "$env:TEMP\diskpart.txt"
    Set-Content -LiteralPath $script -Encoding ASCII -Value (@("select vdisk file=`"$vhd`"") + $Commands)
    $output = diskpart.exe /s $script
    if ($LASTEXITCODE -ne 0) { throw "diskpart exit $($LASTEXITCODE): $output" }
}

Set-Content -LiteralPath "$env:TEMP\create.txt" -Encoding ASCII -Value "create vdisk file=`"$vhd`" maximum=32 type=fixed"
$output = diskpart.exe /s "$env:TEMP\create.txt"
if ($LASTEXITCODE -ne 0) { throw "diskpart create exit $($LASTEXITCODE): $output" }
Invoke-DiskPart 'attach vdisk', 'convert mbr', 'create partition primary id=07', 'format fs=exfat label=shared quick',
    'assign letter=S'

$accented = "caf$([char]0xE9) d$([char]0xE9)j$([char]0xE0) vu.txt"
$chinese = "$([char]0x4E2D)$([char]0x6587)$([char]0x6587)$([char]0x4EF6).txt"
$texts = [ordered]@{
    'hello.txt'                    = 'written by Windows'
    $accented                      = 'a name with accents'
    $chinese                       = 'a name with Chinese characters'
    'folder\inner\deepest\leaf.txt' = 'in nested folders'
}
New-Item -ItemType Directory -Path 'S:\folder\inner\deepest' | Out-Null
foreach ($name in $texts.Keys) { [IO.File]::WriteAllText("S:\$name", "$($texts[$name])`n") }

# 5 MiB: 320 blocks of 16 KiB, each a numbered marker and then zeros, so the packed vault stays small.
$stream = [IO.File]::Create('S:\pattern.bin')
for ($i = 0; $i -lt 320; $i++) {
    $block = New-Object byte[] 16KB
    [void][Text.Encoding]::ASCII.GetBytes("spike marker block $i`n", 0, "spike marker block $i`n".Length, $block, 0)
    $stream.Write($block, 0, $block.Length)
}
$stream.Close()

$lines = foreach ($name in @($texts.Keys) + 'pattern.bin') {
    $hash = (Get-FileHash -LiteralPath "S:\$name" -Algorithm SHA256).Hash.ToLowerInvariant()
    "$hash  $($name.Replace('\', '/'))"
}
Invoke-DiskPart 'detach vdisk'

# A fixed VHD is the raw disk followed by a 512-byte footer.
$bytes = [IO.File]::ReadAllBytes($vhd)
if ($bytes.Length -ne $size + 512) { throw "unexpected VHD length $($bytes.Length)" }
$image = [IO.File]::Create("$share\windows-made.img")
$image.Write($bytes, 0, $size)
$image.Close()
# UTF-8 without a BOM and with LF, as `shasum -c` on macOS expects.
[IO.File]::WriteAllText("$share\windows-made.sha256", ($lines -join "`n") + "`n", (New-Object Text.UTF8Encoding $false))
Send-Result 'ok'
'@

$config = Join-Path $work 'spike.wsb'
Set-Content -LiteralPath $config -Encoding UTF8 -Value @"
<Configuration>
  <vGPU>Disable</vGPU>
  <Networking>Disable</Networking>
  <MappedFolders>
    <MappedFolder>
      <HostFolder>$([Security.SecurityElement]::Escape($work))</HostFolder>
      <SandboxFolder>C:\spike</SandboxFolder>
      <ReadOnly>false</ReadOnly>
    </MappedFolder>
  </MappedFolders>
  <LogonCommand>
    <Command>powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\spike\guest.ps1</Command>
  </LogonCommand>
</Configuration>
"@

$resultPath = Join-Path $work 'result.txt'
try {
    Start-Process -FilePath (Join-Path $env:SystemRoot 'System32\WindowsSandbox.exe') -ArgumentList "`"$config`""
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    while (-not (Test-Path -LiteralPath $resultPath)) {
        if ((Get-Date) -ge $deadline) { throw "no result from the sandbox after $TimeoutSeconds seconds" }
        Start-Sleep -Seconds 2
    }
    $result = Get-Content -LiteralPath $resultPath -Raw
} finally {
    # None ran before the start above, so every one found now belongs to this run.
    # A guest that never reported has not shut down; ask the sandbox CLI to stop it.
    if (-not (Test-VmExit 60) -and (Get-Command wsb.exe -ErrorAction SilentlyContinue)) {
        foreach ($sandbox in (wsb.exe list --raw | ConvertFrom-Json).WindowsSandboxEnvironments) {
            wsb.exe stop --id $sandbox.Id
        }
    }
    if (-not (Test-VmExit 30)) { Write-Warning 'the sandbox VM is still running; close it or reboot' }
    Get-Process -Name $windowProcesses -ErrorAction SilentlyContinue | Stop-Process -Force
}

if ($result.Trim() -ne 'ok') { throw "the sandbox run failed: $result" }
Write-Output $work
