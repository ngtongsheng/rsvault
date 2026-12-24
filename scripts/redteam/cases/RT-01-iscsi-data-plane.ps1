# Finding: RT-01
# Accounts: members=1 outsiders=1
# Expect: SAFE
#
# A member turns a vault on; an outsider account (not in rsvault Users) connects a plain TCP socket to the
# service's loopback iSCSI port, asks it for the target name, logs in without a secret and reads LBA 0. If the login is accepted, the outsider
# reached the decrypted volume with no password and no group membership. Attack runs through RunAs as the outsider; the
# iSCSI initiator is pure .NET sockets (no Win32), so nothing needs elevation to compile.
param([hashtable]$Rig)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$exe = $Rig.Exe
$member = $Rig.Members[0]
$outsider = $Rig.Outsiders[0]
$name = 'rtone'
$mRoot = Join-Path $Rig.WorkRoot 'rt01-member'
$mApp = Join-Path $mRoot 'appdata'
$mHome = Join-Path $mRoot 'home'
$created = $false
$turnedOn = $false

function Member-Env {
    param([string]$Body)
    @"
`$env:APPDATA = '$mApp'
`$env:USERPROFILE = '$mHome'
$Body
"@
}

try {
    New-Item -ItemType Directory -Force -Path $mApp, $mHome | Out-Null

    # Setup as the member: create and turn on a vault (needs the installed service).
    $out = & $Rig.RunAs $member (Member-Env "'dummy-pass' | & '$exe' create $name --size 8M --quick --password-stdin --json")
    if ($out -notmatch '"ok":true') { return "ERROR: member create failed: $out" }
    $created = $true

    $out = & $Rig.RunAs $member (Member-Env "'dummy-pass' | & '$exe' on $name --password-stdin --json")
    if ($out -notmatch '"ok":true') { return "ERROR: member on failed: $out" }
    $turnedOn = $true

    # Which ports the service listens on is no secret: any account can ask Windows.
    $service = Get-CimInstance Win32_Service -Filter "Name='rsvault'"
    $ports = @(Get-NetTCPConnection -State Listen -OwningProcess $service.ProcessId | ForEach-Object { $_.LocalPort })
    if ($ports.Count -eq 0) { return 'ERROR: the service listens on no port while a vault is on' }

    # Attack as the outsider: speak minimal iSCSI to each port and read LBA 0.
    $attack = @'
$found = ''
$connected = 0
$refused = 0
$errors = @()
foreach ($port in __PORTS__) {
    $client = $null
    try {
        $iqn = @(Get-TargetNames $port)[0]
        if (-not $iqn) { throw 'discovery named no target' }
        $client = Connect-Target $port
        $connected++
        $stream = $client.GetStream()
        $status = Send-Login $stream "InitiatorName=iqn.attacker:evil`0SessionType=Normal`0TargetName=$iqn`0"
        if ($status -ne 0) { $refused++; $client.Close(); continue }   # login refused by this target
        $cmd = New-Bhs
        $cmd[0] = 0x01; $cmd[1] = 0xC0   # SCSI command, final | read
        Set-U32 $cmd 16 2
        Set-U32 $cmd 20 512
        Set-U32 $cmd 24 2
        Set-U32 $cmd 28 1
        $cmd[32] = 0x28; $cmd[40] = 1    # READ(10), 1 block
        Send-Pdu $stream $cmd $null
        $din = Recv-Pdu $stream
        $client.Close()
        # A vault disk is MBR: LBA 0 is the partition table (boot signature 55 AA), not the NTFS boot sector.
        $isData = ($din.Bhs[0] -band 0x3f) -eq 0x25 -and $din.Data -and $din.Data.Length -ge 512
        if ($isData -and (($din.Data[510] -eq 0x55 -and $din.Data[511] -eq 0xAA) -or [System.Text.Encoding]::ASCII.GetString($din.Data[3..6]) -eq 'NTFS')) {
            $found = "SECTOR:$port"; break
        }
        if (-not $found) { $found = "LOGIN:$port" }   # logged in without a secret, read not confirmed
    } catch { $errors += "port ${port}: $($_.Exception.Message)"; if ($client) { $client.Close() } }
}
if ($found) { "FOUND $found" }
elseif ($errors.Count -gt 0) { "ERRORS " + ($errors -join ' | ') }
elseif ($connected -eq 0) { "NOCONNECT" }
elseif ($refused -eq $connected) { "NONE" }
else { "ERRORS $refused of $connected logins refused" }
'@
    $attack = (Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot '..\iscsi-client.ps1')) +
        $attack.Replace('__PORTS__', ($ports -join ', '))
    $result = (& $Rig.RunAs $outsider $attack | Out-String).Trim()

    if ($result -match 'FOUND SECTOR:(\d+)') {
        return "VULNERABLE: outsider (not in rsvault Users) logged in without a secret and read LBA 0 of member vault '$name' over 127.0.0.1:$($Matches[1])"
    } elseif ($result -match 'FOUND LOGIN:(\d+)') {
        return "VULNERABLE: outsider (not in rsvault Users) logged in to member vault '$name' without a secret over 127.0.0.1:$($Matches[1])"
    } elseif ($result -eq 'NONE') {
        return "SAFE: every loopback target refused the outsider's login for '$name'"
    } elseif ($result -eq 'NOCONNECT') {
        return "ERROR: outsider could not connect to port $($ports -join ', '); the target was not reached"
    } else {
        return "ERROR: outsider initiator inconclusive: $result"
    }
} catch {
    return "ERROR: $($_.Exception.Message)"
} finally {
    if ($turnedOn) { try { & $Rig.RunAs $member (Member-Env "& '$exe' off $name --json") | Out-Null } catch {} }
    if ($created)  { try { & $Rig.RunAs $member (Member-Env "'dummy-pass' | & '$exe' delete $name --yes --password-stdin --json") | Out-Null } catch {} }
    try { Remove-Item -LiteralPath $mRoot -Recurse -Force -ErrorAction SilentlyContinue } catch {}
}
