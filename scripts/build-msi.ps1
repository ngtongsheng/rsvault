# Builds target/wix/rsvault-<version>-x86_64.msi with cargo-wix and the pinned WiX v3 toolset.
# Run from normal PowerShell (no elevation): powershell -NoProfile -ExecutionPolicy Bypass -File scripts/build-msi.ps1
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$RepoRoot = Split-Path -Parent $PSScriptRoot
Set-Location -LiteralPath $RepoRoot

$WixDir = Join-Path $env:LOCALAPPDATA 'rsvault-tools\wix3'
foreach ($tool in 'candle.exe', 'light.exe') {
  $path = Join-Path $WixDir $tool
  if (-not (Test-Path -LiteralPath $path)) {
    throw "WiX tool not found at $path; run scripts/install-wix.ps1 first"
  }
}

# cargo is on PATH on CI and in the user's cargo bin; fall back to mise for a plain shell.
function Get-CargoCommand {
  if (Get-Command cargo -ErrorAction SilentlyContinue) {
    return @{ Exe = 'cargo'; Prefix = @() }
  }
  if (Get-Command mise -ErrorAction SilentlyContinue) {
    return @{ Exe = 'mise'; Prefix = @('exec', '--', 'cargo') }
  }
  throw 'cargo not found on PATH and mise is not installed'
}

$manifest = Get-Content -LiteralPath (Join-Path $RepoRoot 'Cargo.toml') -Raw
if ($manifest -notmatch '(?m)^version\s*=\s*"([^"]+)"') {
  throw 'cannot read package version from Cargo.toml'
}
$Version = $Matches[1]
$ExpectedMsi = Join-Path $RepoRoot "target\wix\rsvault-$Version-x86_64.msi"

$env:WIX = $WixDir
$env:PATH = "$WixDir;$env:PATH"

$cargo = Get-CargoCommand
$ErrorActionPreference = 'Continue'
& $cargo.Exe @($cargo.Prefix) wix --bin-path $WixDir --nocapture 2>&1 | ForEach-Object { Write-Host "$_" }
if ($LASTEXITCODE -ne 0) {
  throw "cargo wix failed with exit $LASTEXITCODE"
}
$ErrorActionPreference = 'Stop'

if (-not (Test-Path -LiteralPath $ExpectedMsi)) {
  throw "expected MSI not found: $ExpectedMsi"
}
# A VC++ runtime import stops the service starting on a Windows without the redistributable.
foreach ($name in 'rsvault.exe', 'rsvault-gui.exe') {
  $Exe = Join-Path $RepoRoot "target\release\$name"
  $exeText = [System.Text.Encoding]::ASCII.GetString([System.IO.File]::ReadAllBytes($Exe))
  if ($exeText -match 'VCRUNTIME140') {
    throw "$Exe imports VCRUNTIME140; the CRT must be linked statically (.cargo/config.toml)"
  }
}
$item = Get-Item -LiteralPath $ExpectedMsi
Write-Host "Built $($item.FullName) ($($item.Length) bytes)"
