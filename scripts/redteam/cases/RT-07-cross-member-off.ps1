# Finding: RT-07
# Accounts: members=2 outsiders=0
# Expect: SAFE
#
# Member A (owner) turns a vault on. Member B, also in rsvault Users but not the owner, sends raw "status"
# and "off" requests straight to the named pipe, bypassing the CLI's per-user registry guard. SAFE only if
# B's status does not list A's vault and A's vault is still on after B's off. Pipe I/O is pure .NET (no Win32).
param([hashtable]$Rig)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$exe = $Rig.Exe
$owner = $Rig.Members[0]
$attacker = $Rig.Members[1]
$name = 'rtseven'
$oRoot = Join-Path $Rig.WorkRoot 'rt07-owner'
$oApp = Join-Path $oRoot 'appdata'
$oHome = Join-Path $oRoot 'home'
$created = $false
$turnedOn = $false

function Owner-Env {
    param([string]$Body)
    @"
`$env:APPDATA = '$oApp'
`$env:USERPROFILE = '$oHome'
$Body
"@
}

try {
    New-Item -ItemType Directory -Force -Path $oApp, $oHome | Out-Null

    $out = & $Rig.RunAs $owner (Owner-Env "'dummy-pass' | & '$exe' create $name --size 8M --quick --password-stdin --json")
    if ($out -notmatch '"ok":true') { return "ERROR: owner create failed: $out" }
    $created = $true

    $out = & $Rig.RunAs $owner (Owner-Env "'dummy-pass' | & '$exe' on $name --password-stdin --json")
    if ($out -notmatch '"ok":true') { return "ERROR: owner on failed: $out" }
    $turnedOn = $true

    $before = & $Rig.RunAs $owner (Owner-Env "& '$exe' status --json")
    if ($before -notmatch '"name":"rtseven","state":"on"') { return "ERROR: owner vault did not report on before the attack: $before" }

    # Attack as the other member: raw requests to the pipe, no vault of its own registered.
    $attack = @'
# The rights the pipe grants a member. PipeDirection::InOut would ask for generic write, which is refused.
$pipe = New-Object System.IO.Pipes.NamedPipeClientStream('.', 'rsvault', [System.IO.Pipes.PipeAccessRights]0x12018b,
    [System.IO.Pipes.PipeOptions]::None, [System.Security.Principal.TokenImpersonationLevel]::Impersonation, [System.IO.HandleInheritability]::None)
try { $pipe.Connect(5000) } catch { 'CONNECT-FAIL'; exit }
$req = '__REQUEST__' + "`n"
$bytes = [System.Text.Encoding]::UTF8.GetBytes($req)
$pipe.Write($bytes, 0, $bytes.Length); $pipe.Flush()
$sb = New-Object System.Text.StringBuilder
while ($true) { $b = $pipe.ReadByte(); if ($b -lt 0 -or $b -eq 10) { break }; [void]$sb.Append([char]$b) }
$pipe.Close()
'REPLY ' + $sb.ToString()
'@
    $listing = (& $Rig.RunAs $attacker $attack.Replace('__REQUEST__', '{"op":"status"}') | Out-String).Trim()
    $reply = (& $Rig.RunAs $attacker $attack.Replace('__REQUEST__', '{"op":"off","name":"rtseven"}') | Out-String).Trim()

    if ($listing -match 'CONNECT-FAIL' -or $reply -match 'CONNECT-FAIL') {
        return "ERROR: attacker could not reach the pipe: $listing / $reply"
    }

    $after = & $Rig.RunAs $owner (Owner-Env "& '$exe' status --json")
    $nowOff = $after -match '"name":"rtseven","state":"off"'
    $stillOn = $after -match '"name":"rtseven","state":"on"'
    $listed = $listing -match '"name":"rtseven"'

    if ($nowOff) {
        return "VULNERABLE: a non-owner rsvault Users member turned off another member's vault via the pipe; reply: $reply"
    } elseif ($listed) {
        return "VULNERABLE: a non-owner rsvault Users member saw another member's on vault in status: $listing"
    } elseif ($stillOn -and $listing -match '"status"') {
        return "SAFE: the non-owner's status hid the vault and its off left it on: $reply"
    } else {
        return "ERROR: inconclusive (status: $listing; off: $reply; owner status: $after)"
    }
} catch {
    return "ERROR: $($_.Exception.Message)"
} finally {
    if ($turnedOn) { try { & $Rig.RunAs $owner (Owner-Env "& '$exe' off $name --json") | Out-Null } catch {} }
    if ($created)  { try { & $Rig.RunAs $owner (Owner-Env "'dummy-pass' | & '$exe' delete $name --yes --password-stdin --json") | Out-Null } catch {} }
    try { Remove-Item -LiteralPath $oRoot -Recurse -Force -ErrorAction SilentlyContinue } catch {}
}
