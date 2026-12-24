# Fills the winget manifests from a release's SHA256SUMS (version and installer hash) and writes copies to -OutDir.
# The templates in packaging/winget keep the zero placeholders; the filled copies are never committed.
# Usage: powershell -NoProfile -ExecutionPolicy Bypass -File scripts/winget-manifest.ps1 -Sha256Sums dist/SHA256SUMS
param(
  [Parameter(Mandatory)][string]$Sha256Sums,
  [string]$OutDir = 'target\winget'
)
$ErrorActionPreference = 'Stop'

$RepoRoot = Split-Path -Parent $PSScriptRoot
$Source = Join-Path $RepoRoot 'packaging\winget'

$releases = @(foreach ($line in Get-Content -LiteralPath $Sha256Sums) {
  if ($line -match '^(\S+)\s+\*?rsvault-(\d+\.\d+\.\d+)-x86_64\.msi$') {
    [pscustomobject]@{ Hash = $Matches[1]; Version = $Matches[2] }
  }
})
if ($releases.Count -ne 1) {
  throw "expected one rsvault-<version>-x86_64.msi line in $Sha256Sums, found $($releases.Count)"
}
$hash = $releases[0].Hash
$version = $releases[0].Version
if ($hash -notmatch '^[0-9a-fA-F]{64}$') { throw "hash for $version is not 64 hex characters" }
if ($hash -match '^0+$') { throw "hash for $version is all zeros" }

New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$out = (Resolve-Path -LiteralPath $OutDir).Path
foreach ($template in Get-ChildItem -LiteralPath $Source -Filter *.yaml) {
  $text = Get-Content -LiteralPath $template.FullName -Raw
  if (-not $text.Contains('PackageVersion: 0.0.0')) { throw "no version placeholder in $($template.Name)" }
  $filled = $text.Replace('0.0.0', $version).Replace('0' * 64, $hash.ToUpperInvariant())
  [System.IO.File]::WriteAllText((Join-Path $out $template.Name), $filled)
}
$out
