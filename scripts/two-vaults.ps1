# Two vaults on at once on the real iSCSI initiator: each serves its own file, off of one leaves the other
# readable, both off cleanly with no 127.0.0.1 portal left. Needs the MSI-installed service. Run from a normal
# PowerShell window: see docs/two-vaults-owner.md.
$ErrorActionPreference = 'Stop'

$repo = Split-Path -Parent $PSScriptRoot
$exe = Join-Path $env:ProgramFiles 'rsvault\rsvault.exe'
$names = 'two-a', 'two-b'
$vaultSize = '32M'
$probeMiB = 8
$chunk = 1MB
$work = Join-Path $env:TEMP 'rsvault-two'
$mounts = @{ 'two-a' = Join-Path $env:TEMP 'rsvault-two-a-mnt'; 'two-b' = Join-Path $env:TEMP 'rsvault-two-b-mnt' }
$source = @{ 'two-a' = Join-Path $work 'source-a.bin'; 'two-b' = Join-Path $work 'source-b.bin' }
$registry = Join-Path $env:APPDATA 'rsvault\vaults.toml'
$registryBackup = Join-Path $work 'vaults.toml.before'
$logPath = Join-Path $env:TEMP 'rsvault-two-vaults-owner.log'
$results = New-Object System.Collections.Generic.List[string]
$mayBeOn = New-Object System.Collections.Generic.HashSet[string]

function Step([string]$Text) { Write-Host ('[{0:HH:mm:ss}] {1}' -f (Get-Date), $Text) }

function Add-Result([string]$Line) {
  $results.Add($Line)
  Write-Host $Line
}

# Echoes each line as it arrives and also returns the lines, so callers can check the reply.
function Invoke-Rsvault {
  $ErrorActionPreference = 'Continue'
  Step "rsvault $args"
  'dummy' | & $exe @args 2>&1 | ForEach-Object { $line = "$_"; Write-Host $line; $line }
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

function Copy-ToVault([string]$From, [string]$To) {
  $in = [IO.File]::OpenRead($From)
  try {
    $out = [IO.File]::Create($To)
    try { $in.CopyTo($out, $chunk); $out.Flush($true) } finally { $out.Dispose() }
  } finally { $in.Dispose() }
}

function Assert-VaultHash([string]$Label, [string]$Name) {
  $probe = Join-Path $mounts[$Name] 'probe.bin'
  $expected = (Get-FileHash -LiteralPath $source[$Name]).Hash
  $actual = (Get-FileHash -LiteralPath $probe).Hash
  if ($actual -ne $expected) { throw "$Label : the file in $Name differs from its source" }
  Add-Result "RESULT hash $Label : $Name matches"
}

# Get-IscsiTargetPortal needs admin; run the read-only check in an elevated helper and bring the ports back.
function Get-LoopbackPortalPorts {
  $out = Join-Path $env:TEMP 'rsvault-portal-check.txt'
  Remove-Item -LiteralPath $out -ErrorAction SilentlyContinue
  $inner = "`$ErrorActionPreference = 'Stop'; " +
    "`$p = @(Get-IscsiTargetPortal | Where-Object { `$_.TargetPortalAddress -eq '127.0.0.1' } | " +
    "ForEach-Object { [string]`$_.TargetPortalPortNumber }); " +
    "Set-Content -LiteralPath '$out' -Value (`$p -join ',')"
  $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($inner))
  $proc = Start-Process powershell -Verb RunAs -Wait -PassThru -ArgumentList `
    '-NoProfile', '-ExecutionPolicy', 'Bypass', '-EncodedCommand', $encoded
  if ($proc.ExitCode -ne 0) { throw "elevated portal check failed with exit $($proc.ExitCode)" }
  $text = ''
  if (Test-Path -LiteralPath $out) {
    $text = (Get-Content -Raw -LiteralPath $out).Trim()
    Remove-Item -LiteralPath $out -ErrorAction SilentlyContinue
  }
  if ($text) { return @($text -split ',') }
  return @()
}

function Start-Vault([string]$Name) {
  [void]$mayBeOn.Add($Name)
  [void](Invoke-Rsvault on $Name --password-stdin)
}

function Stop-Vault([string]$Name) {
  $reply = Invoke-Rsvault off $Name
  [void]$mayBeOn.Remove($Name)
  return $reply
}

Start-Transcript -Path $logPath -Force | Out-Null
try {
  $admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
  if ($admin) { throw 'this shell is elevated; open a normal PowerShell window' }
  Assert-InstalledService
  # The service listens only while a vault is on.
  if (Get-NetTCPConnection -State Listen -OwningProcess (Get-CimInstance Win32_Service -Filter "Name='rsvault'").ProcessId -ErrorAction SilentlyContinue) {
    throw 'a vault is on; turn it off, then run again'
  }
  foreach ($path in @($work) + @($mounts.Values)) {
    if (Test-Path -LiteralPath $path) { throw "$path exists from an earlier run; see Cleanup in docs/two-vaults-owner.md" }
  }
  Step ('cpu: {0}; repo commit: {1}; installed exe built: {2:yyyy-MM-dd HH:mm}' -f (Get-CimInstance Win32_Processor).Name,
    (& git -C $repo rev-parse --short HEAD), (Get-Item -LiteralPath $exe).LastWriteTime)

  New-Item -ItemType Directory -Path $work | Out-Null
  $hadRegistry = Test-Path -LiteralPath $registry
  if ($hadRegistry) { Copy-Item -LiteralPath $registry -Destination $registryBackup }
  try {
    foreach ($name in $names) {
      [void](Invoke-Rsvault create $name --size $vaultSize --quick --path (Join-Path $work "$name.rsv") --mount $mounts[$name] --password-stdin)
      New-RandomFile $source[$name] $probeMiB
    }

    # Mounting with the service holding the folder handle is what these two commands exercise.
    foreach ($name in $names) { Start-Vault $name }
    Add-Result 'RESULT both vaults on: mounting worked with the folder handle held'

    foreach ($name in $names) { Copy-ToVault $source[$name] (Join-Path $mounts[$name] 'probe.bin') }
    foreach ($name in $names) { Assert-VaultHash 'both on' $name }

    $status = Invoke-Rsvault status
    $onCount = @($status | Where-Object { $_ -match '^\s+state\s+on$' }).Count
    if ($onCount -ne 2) { throw "status shows $onCount vaults on, expected 2" }
    Add-Result 'RESULT status: both vaults on'

    [void](Stop-Vault 'two-b')
    Assert-VaultHash 'after off two-b' 'two-a'

    $reply = Stop-Vault 'two-b'
    if (-not ($reply -match 'not on')) { throw "second off of two-b did not say not on: $reply" }
    Add-Result 'RESULT second off two-b: not on'
    Assert-VaultHash 'after second off two-b' 'two-a'

    [void](Stop-Vault 'two-a')
    Start-Vault 'two-a'
    Assert-VaultHash 'after on again' 'two-a'
    [void](Stop-Vault 'two-a')

    $ports = @(Get-LoopbackPortalPorts)
    if ($ports.Count -ne 0) { throw ('127.0.0.1 portals left: ' + ($ports -join ', ')) }
    Add-Result 'RESULT portals left: 0'
  } finally {
    foreach ($name in @($mayBeOn)) {
      try { [void](Stop-Vault $name) } catch { Write-Host "off $name failed: $_" }
    }
    if ($mayBeOn.Count -gt 0) {
      Write-Host 'A vault may still be mounted, so nothing was deleted. Follow Cleanup in docs/two-vaults-owner.md.'
    } else {
      Step 'deleting the vaults and test files'
      if ($hadRegistry) {
        Copy-Item -LiteralPath $registryBackup -Destination $registry -Force
      } elseif (Test-Path -LiteralPath $registry) {
        Remove-Item -LiteralPath $registry
      }
      foreach ($mount in $mounts.Values) {
        # Not recursive: this can only remove an empty folder.
        if (Test-Path -LiteralPath $mount) { [IO.Directory]::Delete($mount) }
      }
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
  Write-Host "log: $logPath"
}
