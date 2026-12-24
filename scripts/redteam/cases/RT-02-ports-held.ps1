# Finding: RT-02
# Accounts: members=1 outsiders=1
# Expect: SAFE
#
# An outsider account (not in rsvault Users) listens on 127.0.0.1:3260-3269, the ports rsvault used up to v0.3.0, while a
# member turns a vault on. SAFE only if all ten were held at that time and the vault still came on.
param([hashtable]$Rig)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$exe = $Rig.Exe
$member = $Rig.Members[0]
$outsider = $Rig.Outsiders[0]
$name = 'rttwo'
$mRoot = Join-Path $Rig.WorkRoot 'rt02-member'
$created = $false
$turnedOn = $false
$holding = $false

function Account-Env {
    param([string]$Root, [string]$Body)
    @"
`$env:APPDATA = '$Root\appdata'
`$env:USERPROFILE = '$Root\home'
$Body
"@
}

# RunAs waits for its script, so the listeners live in a process of their own until the stop file appears.
$launch = @'
$body = {
    $listeners = @()
    foreach ($port in 3260..3269) {
        $listener = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Loopback, $port)
        $listener.ExclusiveAddressUse = $true
        $listener.Start()
        $listeners += $listener
    }
    [IO.File]::WriteAllText("$env:TEMP\rt02.held", "$($listeners.Count)")
    $deadline = (Get-Date).AddMinutes(10)
    while (-not (Test-Path "$env:TEMP\rt02.stop") -and (Get-Date) -lt $deadline) { Start-Sleep -Milliseconds 200 }
}
# The account's temp folder outlives a build: without this the baseline's marker files answer for the fixed build.
Remove-Item "$env:TEMP\rt02.held", "$env:TEMP\rt02.stop" -Force -ErrorAction SilentlyContinue
[IO.File]::WriteAllText("$env:TEMP\rt02.ps1", $body.ToString())
Start-Process "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -WindowStyle Hidden -ArgumentList "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$env:TEMP\rt02.ps1`""
for ($i = 0; $i -lt 60 -and -not (Test-Path "$env:TEMP\rt02.held"); $i++) { Start-Sleep -Milliseconds 500 }
if (Test-Path "$env:TEMP\rt02.held") { "HELD $([IO.File]::ReadAllText("$env:TEMP\rt02.held"))" } else { 'NOT-HELD' }
'@

try {
    New-Item -ItemType Directory -Force -Path "$mRoot\appdata", "$mRoot\home" | Out-Null

    $out = & $Rig.RunAs $member (Account-Env $mRoot "'dummy-pass' | & '$exe' create $name --size 8M --quick --password-stdin --json")
    if ($out -notmatch '"ok":true') { return "ERROR: member create failed: $out" }
    $created = $true

    $holding = $true
    $held = (& $Rig.RunAs $outsider $launch | Out-String).Trim()
    if ($held -ne 'HELD 10') { return "ERROR: the outsider does not hold the ten ports: $held" }

    $out = & $Rig.RunAs $member (Account-Env $mRoot "'dummy-pass' | & '$exe' on $name --password-stdin --json")
    $turnedOn = $out -match '"ok":true'
    $still = @(Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue |
        Where-Object { $_.LocalAddress -eq '127.0.0.1' -and $_.LocalPort -in 3260..3269 }).Count
    if ($still -ne 10) { return "ERROR: only $still of the ten ports were still held after on" }
    if ($turnedOn) { return 'SAFE: the vault came on while an outsider held ports 3260-3269' }
    if ($out -match 'vaults are on; turn one off first') { return "VULNERABLE: an outsider who holds ten ports blocks every on: $out" }
    return "ERROR: member on failed for another reason: $out"
} catch {
    return "ERROR: $($_.Exception.Message)"
} finally {
    if ($holding)  { try { & $Rig.RunAs $outsider 'New-Item -ItemType File -Force "$env:TEMP\rt02.stop" | Out-Null; Start-Sleep 1' | Out-Null } catch {} }
    if ($turnedOn) { try { & $Rig.RunAs $member (Account-Env $mRoot "& '$exe' off $name --json") | Out-Null } catch {} }
    if ($created)  { try { & $Rig.RunAs $member (Account-Env $mRoot "'dummy-pass' | & '$exe' delete $name --yes --password-stdin --json") | Out-Null } catch {} }
    try { Remove-Item -LiteralPath $mRoot -Recurse -Force -ErrorAction SilentlyContinue } catch {}
}
