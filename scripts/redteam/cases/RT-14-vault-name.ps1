# Finding: RT-14
# Accounts: members=1 outsiders=1
# Expect: SAFE
#
# A member turns a vault on. An outsider account (not in rsvault Users) asks every port the service listens on for its
# target names, which needs no secret, and reads the serial numbers of all disks. SAFE only if the outsider saw the
# target and the vault's disk and neither tells the vault's name.
param([hashtable]$Rig)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$exe = $Rig.Exe
$member = $Rig.Members[0]
$outsider = $Rig.Outsiders[0]
$name = 'rtfourteen'
$mRoot = Join-Path $Rig.WorkRoot 'rt14-member'
$created = $false
$turnedOn = $false

function Account-Env {
    param([string]$Root, [string]$Body)
    @"
`$env:APPDATA = '$Root\appdata'
`$env:USERPROFILE = '$Root\home'
$Body
"@
}

try {
    New-Item -ItemType Directory -Force -Path "$mRoot\appdata", "$mRoot\home" | Out-Null

    $out = & $Rig.RunAs $member (Account-Env $mRoot "'dummy-pass' | & '$exe' create $name --size 8M --quick --password-stdin --json")
    if ($out -notmatch '"ok":true') { return "ERROR: member create failed: $out" }
    $created = $true

    $out = & $Rig.RunAs $member (Account-Env $mRoot "'dummy-pass' | & '$exe' on $name --password-stdin --json")
    if ($out -notmatch '"ok":true') { return "ERROR: member on failed: $out" }
    $turnedOn = $true

    # Which ports the service listens on is no secret: any account can ask Windows.
    $service = Get-CimInstance Win32_Service -Filter "Name='rsvault'"
    $ports = @(Get-NetTCPConnection -State Listen -OwningProcess $service.ProcessId | ForEach-Object { $_.LocalPort })
    if ($ports.Count -eq 0) { return 'ERROR: the service listens on no port while a vault is on' }

    $attack = @'
foreach ($port in __PORTS__) { Get-TargetNames $port | ForEach-Object { "TARGET $_" } }
Get-Disk | Where-Object { $_.BusType -eq 'iSCSI' } | ForEach-Object { "SERIAL $($_.SerialNumber)" }
'@
    $attack = (Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot '..\iscsi-client.ps1')) +
        $attack.Replace('__PORTS__', ($ports -join ', '))
    $seen = (& $Rig.RunAs $outsider $attack | Out-String).Trim()

    if ($seen -match $name) {
        return "VULNERABLE: an outsider learned the name of a vault that is on: $seen"
    }
    if ($seen -notmatch '(?m)^TARGET \S' -or $seen -notmatch '(?m)^SERIAL \S') {
        return "ERROR: the outsider did not see both the target and the disk: $seen"
    }
    return "SAFE: the outsider saw the target and the disk, but not the vault's name: $($seen -replace '\s+', ' ')"
} catch {
    return "ERROR: $($_.Exception.Message)"
} finally {
    if ($turnedOn) { try { & $Rig.RunAs $member (Account-Env $mRoot "& '$exe' off $name --json") | Out-Null } catch {} }
    if ($created)  { try { & $Rig.RunAs $member (Account-Env $mRoot "'dummy-pass' | & '$exe' delete $name --yes --password-stdin --json") | Out-Null } catch {} }
    try { Remove-Item -LiteralPath $mRoot -Recurse -Force -ErrorAction SilentlyContinue } catch {}
}
