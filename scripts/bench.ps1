# Times a 4 GiB copy into and out of a 10 GiB vault against the same copy in a plain temp folder.
# Needs the MSI-installed service. Run from a normal PowerShell window: see docs/bench-owner.md.
$ErrorActionPreference = 'Stop'

$repo = Split-Path -Parent $PSScriptRoot
$exe = Join-Path $env:ProgramFiles 'rsvault\rsvault.exe'
$name = 'bench02'
$vaultSize = '10G'
$fileMiB = 4096
$needFreeGiB = 30
$chunk = 4MB
$work = Join-Path $env:TEMP 'rsvault-bench'
$mount = Join-Path $env:TEMP 'rsvault-bench-mnt'
$vault = Join-Path $work 'bench.rsv'
$source = Join-Path $work 'source.bin'
$plainCopy = Join-Path $work 'plain.bin'
$readBack = Join-Path $work 'read-back.bin'
$vaultCopy = Join-Path $mount 'bench.bin'
$registry = Join-Path $env:APPDATA 'rsvault\vaults.toml'
$registryBackup = Join-Path $work 'vaults.toml.before'
$results = New-Object System.Collections.Generic.List[string]

function Step([string]$Text) { Write-Host ('[{0:HH:mm:ss}] {1}' -f (Get-Date), $Text) }

function Invoke-Rsvault {
  $ErrorActionPreference = 'Continue'
  Step "rsvault $args"
  'dummy' | & $exe @args 2>&1 | ForEach-Object { Write-Host "$_" }
  if ($LASTEXITCODE -ne 0) { throw "rsvault $args failed with exit $LASTEXITCODE" }
}

# The MSI owns the service. Only members of "rsvault Users" with a fresh sign-in can reach it.
function Assert-InstalledService {
  $service = Get-Service rsvault -ErrorAction SilentlyContinue
  if (-not $service -or $service.Status -ne 'Running' -or -not (Test-Path -LiteralPath $exe)) {
    throw ('the rsvault service must be running and ' + $exe + ' must exist: install the MSI (see docs/msi-install-owner.md), ' +
      'then sign out and in again so your account is in the "rsvault Users" group')
  }
}

function New-RandomFile([string]$Path, [int]$MiB) {
  $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
  $buffer = New-Object byte[] $chunk
  $out = [IO.File]::Create($Path)
  try {
    for ($done = 0L; $done -lt $MiB * 1MB; $done += $chunk) {
      $rng.GetBytes($buffer)
      $out.Write($buffer, 0, $chunk)
    }
    $out.Flush($true)
  } finally { $out.Dispose(); $rng.Dispose() }
}

# create only calls set_len, so NTFS would zero-fill the vault file in the middle of a timed write.
function Complete-Preallocation([string]$Path) {
  $file = [IO.File]::Open($Path, 'Open', 'ReadWrite')
  try {
    $file.Position = $file.Length - 1
    $file.WriteByte(0)
    $file.Flush($true)
  } finally { $file.Dispose() }
}

function Read-IntoCache([string]$Path) {
  $in = [IO.File]::OpenRead($Path)
  try { $in.CopyTo([IO.Stream]::Null, $chunk) } finally { $in.Dispose() }
}

# Opening a file with FILE_FLAG_NO_BUFFERING makes NTFS flush and purge its cached pages.
function Clear-FileCache([string]$Path) {
  $noBuffering = [Enum]::ToObject([IO.FileOptions], 0x20000000)
  [IO.FileStream]::new($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite, 4096, $noBuffering).Dispose()
}

# Timed up to and including the flush to disk, so the write cache does not count as throughput.
function Measure-Copy([string]$Label, [string]$From, [string]$To) {
  Step "timing: $Label"
  $timer = [Diagnostics.Stopwatch]::StartNew()
  $in = [IO.File]::OpenRead($From)
  try {
    $out = [IO.File]::Create($To)
    try {
      $in.CopyTo($out, $chunk)
      $out.Flush($true)
      $bytes = $out.Length
    } finally { $out.Dispose() }
  } finally { $in.Dispose() }
  $seconds = $timer.Elapsed.TotalSeconds
  $line = 'RESULT {0}: {1:F1} MiB/s ({2} MiB in {3:F1} s)' -f $Label, ($bytes / 1MB / $seconds), ($bytes / 1MB), $seconds
  $results.Add($line)
  Write-Host $line
}

Start-Transcript -Path (Join-Path $env:TEMP 'rsvault-bench-owner.log') -Force | Out-Null
try {
  $admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
  if ($admin) { throw 'this shell is elevated; open a normal PowerShell window' }
  Assert-InstalledService
  # The service listens only while a vault is on.
  if (Get-NetTCPConnection -State Listen -OwningProcess (Get-CimInstance Win32_Service -Filter "Name='rsvault'").ProcessId -ErrorAction SilentlyContinue) {
    throw 'a vault is on; turn it off, then run again'
  }
  foreach ($path in $work, $mount) {
    if (Test-Path -LiteralPath $path) { throw "$path exists from an earlier run; see Cleanup in docs/bench-owner.md" }
  }
  $freeGiB = [math]::Floor((New-Object IO.DriveInfo([IO.Path]::GetPathRoot($env:TEMP))).AvailableFreeSpace / 1GB)
  if ($freeGiB -lt $needFreeGiB) { throw "only $freeGiB GiB free on the temp drive; $needFreeGiB GiB needed" }
  Step ('cpu: {0}; ram: {1} GiB; free: {2} GiB; repo commit: {3}; installed exe built: {4:yyyy-MM-dd HH:mm}' -f
    (Get-CimInstance Win32_Processor).Name,
    [math]::Round((Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory / 1GB), $freeGiB,
    (& git -C $repo rev-parse --short HEAD), (Get-Item -LiteralPath $exe).LastWriteTime)

  $mayBeOn = $false
  New-Item -ItemType Directory -Path $work | Out-Null
  $hadRegistry = Test-Path -LiteralPath $registry
  if ($hadRegistry) { Copy-Item -LiteralPath $registry -Destination $registryBackup }
  try {
    Invoke-Rsvault create $name --size $vaultSize --path $vault --mount $mount --password-stdin
    Step 'allocating the whole vault file'
    Complete-Preallocation $vault
    $mayBeOn = $true
    Invoke-Rsvault on $name --password-stdin

    Step "generating a $fileMiB MiB random file"
    New-RandomFile $source $fileMiB
    Read-IntoCache $source
    Measure-Copy 'plain write' $source $plainCopy
    Read-IntoCache $source
    Measure-Copy 'encrypted write' $source $vaultCopy

    Invoke-Rsvault off $name
    $mayBeOn = $false
    Clear-FileCache $plainCopy
    Measure-Copy 'plain read' $plainCopy $readBack
    Remove-Item -LiteralPath $readBack
    Clear-FileCache $vault
    $mayBeOn = $true
    Invoke-Rsvault on $name --password-stdin
    Measure-Copy 'encrypted read' $vaultCopy $readBack

    Step 'comparing the file read back from the vault with the source'
    if ((Get-FileHash -LiteralPath $readBack).Hash -ne (Get-FileHash -LiteralPath $source).Hash) {
      throw 'the file read back from the vault differs from the source'
    }
    $results.Add('RESULT integrity: sha256 matches')
  } finally {
    if ($mayBeOn) {
      try { Invoke-Rsvault off $name; $mayBeOn = $false } catch { Write-Host "off failed: $_" }
    }
    if ($mayBeOn) {
      Write-Host "The vault may still be mounted, so nothing was deleted. Follow Cleanup in docs/bench-owner.md."
    } else {
      Step 'deleting the vault and test files'
      if ($hadRegistry) {
        Copy-Item -LiteralPath $registryBackup -Destination $registry -Force
      } elseif (Test-Path -LiteralPath $registry) {
        Remove-Item -LiteralPath $registry
      }
      # Not recursive: this can only remove an empty folder.
      if (Test-Path -LiteralPath $mount) { [IO.Directory]::Delete($mount) }
      Remove-Item -LiteralPath $work -Recurse
    }
  }
  Write-Host ''
  $results | ForEach-Object { Write-Host $_ }
  Step 'done'
} catch {
  Write-Host "FAILED: $_"
  Write-Host $_.ScriptStackTrace
  throw
} finally {
  Stop-Transcript | Out-Null
  Write-Host "log: $(Join-Path $env:TEMP 'rsvault-bench-owner.log')"
}
