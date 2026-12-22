# Installs the pinned WiX v3 toolset and cargo-wix into the user profile without elevation.
# Safe to rerun: skips anything already at the pinned version. Used locally and on windows-latest.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$CargoWixVersion = '0.3.9'
$WixVersion = '3.14.1'
$WixUrl = 'https://github.com/wixtoolset/wix3/releases/download/wix3141rtm/wix314-binaries.zip'
$WixSha256 = '6AC824E1642D6F7277D0ED7EA09411A508F6116BA6FAE0AA5F2C7DAA2FF43D31'
$ToolsDir = Join-Path $env:LOCALAPPDATA 'rsvault-tools'
$WixDir = Join-Path $ToolsDir 'wix3'
$WixZip = Join-Path $ToolsDir 'wix314-binaries.zip'

# cargo is on PATH on CI and in this machine's cargo bin; fall back to mise for a plain shell.
function Get-CargoCommand {
  if (Get-Command cargo -ErrorAction SilentlyContinue) {
    return @{ Exe = 'cargo'; Prefix = @() }
  }
  if (Get-Command mise -ErrorAction SilentlyContinue) {
    return @{ Exe = 'mise'; Prefix = @('exec', '--', 'cargo') }
  }
  throw 'cargo not found on PATH and mise is not installed'
}

function Get-CargoWixVersion {
  $cargo = Get-CargoCommand
  $ErrorActionPreference = 'Continue'
  $out = & $cargo.Exe @($cargo.Prefix) wix --version 2>&1
  if ($LASTEXITCODE -ne 0) { return $null }
  $text = ($out | ForEach-Object { "$_" }) -join ' '
  if ($text -match '(\d+\.\d+\.\d+)') { return $Matches[1] }
  return $null
}

function Test-WixInstalled {
  $candle = Join-Path $WixDir 'candle.exe'
  $light = Join-Path $WixDir 'light.exe'
  if (-not ((Test-Path -LiteralPath $candle) -and (Test-Path -LiteralPath $light))) { return $false }
  $candleVersion = (Get-Item -LiteralPath $candle).VersionInfo.FileVersion
  $lightVersion = (Get-Item -LiteralPath $light).VersionInfo.FileVersion
  return ($candleVersion -like "$WixVersion.*") -and ($lightVersion -like "$WixVersion.*")
}

if (-not (Test-WixInstalled)) {
  Write-Host "Downloading WiX $WixVersion from $WixUrl"
  New-Item -ItemType Directory -Force -Path $ToolsDir | Out-Null
  [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
  Invoke-WebRequest -Uri $WixUrl -OutFile $WixZip -UseBasicParsing
  $hash = (Get-FileHash -LiteralPath $WixZip -Algorithm SHA256).Hash
  if ($hash -ne $WixSha256) {
    Remove-Item -LiteralPath $WixZip -Force
    throw "WiX archive SHA256 mismatch: expected $WixSha256, got $hash"
  }
  if (Test-Path -LiteralPath $WixDir) { Remove-Item -LiteralPath $WixDir -Recurse -Force }
  Expand-Archive -LiteralPath $WixZip -DestinationPath $WixDir -Force
  Remove-Item -LiteralPath $WixZip -Force
  if (-not (Test-WixInstalled)) {
    throw "WiX $WixVersion did not unpack with candle.exe and light.exe under $WixDir"
  }
}

$installedCargoWix = Get-CargoWixVersion
if ($installedCargoWix -ne $CargoWixVersion) {
  Write-Host "Installing cargo-wix $CargoWixVersion"
  $cargo = Get-CargoCommand
  $ErrorActionPreference = 'Continue'
  & $cargo.Exe @($cargo.Prefix) install cargo-wix --version $CargoWixVersion --locked --force 2>&1 |
    ForEach-Object { Write-Host "$_" }
  if ($LASTEXITCODE -ne 0) { throw "cargo install cargo-wix failed with exit $LASTEXITCODE" }
  $ErrorActionPreference = 'Stop'
  $installedCargoWix = Get-CargoWixVersion
  if ($installedCargoWix -ne $CargoWixVersion) {
    throw "cargo-wix version mismatch: expected $CargoWixVersion, got $installedCargoWix"
  }
}

$candleVersion = (Get-Item -LiteralPath (Join-Path $WixDir 'candle.exe')).VersionInfo.FileVersion
Write-Host "cargo-wix $installedCargoWix"
Write-Host "WiX $WixVersion (candle.exe $candleVersion)"
Write-Host "WiX bin dir: $WixDir"
Write-Host "Use it with: cargo wix --bin-path `"$WixDir`" (or set the WIX environment variable to that dir)"
