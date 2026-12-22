# Fills the winget installer manifest from a release's SHA256SUMS and writes the copy to -OutDir.
# The template in packaging/winget keeps the zero placeholder; the filled copy is never committed.
# Usage: powershell -NoProfile -ExecutionPolicy Bypass -File scripts/winget-manifest.ps1 -Sha256Sums dist/SHA256SUMS
param(
  [Parameter(Mandatory)][string]$Sha256Sums,
  [string]$OutDir = 'target\winget'
)
$ErrorActionPreference = 'Stop'

$RepoRoot = Split-Path -Parent $PSScriptRoot
$Source = Join-Path $RepoRoot 'packaging\winget'
$Installer = Join-Path $Source 'ngtongsheng.rsvault.installer.yaml'

$text = Get-Content -LiteralPath $Installer -Raw
if ($text -notmatch '(?m)^\s*InstallerUrl:\s*(\S+)') {
  throw 'InstallerUrl not found in the installer manifest'
}
$msi = ($Matches[1] -split '/')[-1]

$hash = $null
foreach ($line in Get-Content -LiteralPath $Sha256Sums) {
  if ($line -match '^(\S+)\s+\*?(.+)$' -and $Matches[2] -eq $msi) { $hash = $Matches[1] }
}
if (-not $hash) { throw "$msi not found in $Sha256Sums" }
if ($hash -notmatch '^[0-9a-fA-F]{64}$') { throw "hash for $msi is not 64 hex characters" }
if ($hash -match '^0+$') { throw "hash for $msi is all zeros" }

$filled = $text -replace '(?m)^(\s*InstallerSha256:\s*)"[0-9a-fA-F]{64}"', ('${1}"' + $hash.ToUpperInvariant() + '"')
if ($filled -eq $text) { throw 'InstallerSha256 line not found in the installer manifest' }

New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
Get-ChildItem -LiteralPath $Source -Filter *.yaml | Copy-Item -Destination $OutDir -Force
[System.IO.File]::WriteAllText((Join-Path (Resolve-Path -LiteralPath $OutDir) (Split-Path -Leaf $Installer)), $filled)
(Resolve-Path -LiteralPath $OutDir).Path
