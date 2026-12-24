# Finding: RT-09
# Accounts: members=1 outsiders=1
# Expect: SAFE
#
# A member turns a new vault on, which formats it. An outsider account (not in rsvault Users) polls for new volumes, makes
# a folder with an access list of its own in the root before the root is closed, and keeps a file in it open. SAFE only if
# the outsider won that race, and afterwards the folder is gone, the open file is dead and the volume is closed to them.
param([hashtable]$Rig)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$exe = $Rig.Exe
$member = $Rig.Members[0]
$outsider = $Rig.Outsiders[0]
$name = 'rtnine'
$mRoot = Join-Path $Rig.WorkRoot 'rt09-member'
$mount = "$mRoot\home\rsvault\$name"
$created = $false
$turnedOn = $false
$racing = $false

function Account-Env {
    param([string]$Root, [string]$Body)
    @"
`$env:APPDATA = '$Root\appdata'
`$env:USERPROFILE = '$Root\home'
$Body
"@
}

# RunAs waits for its script, so the race runs in a process of its own until the stop file appears.
$launch = @'
$body = {
    function Get-Volumes { @(mountvol.exe | ForEach-Object { $_.Trim() } | Where-Object { $_.StartsWith('\\?\Volume{') }) }
    $known = Get-Volumes
    $root = $null
    $held = $null
    [IO.File]::WriteAllText("$env:TEMP\rt09.ready", '')
    $deadline = (Get-Date).AddMinutes(10)
    while (-not (Test-Path "$env:TEMP\rt09.stop") -and (Get-Date) -lt $deadline) {
        if ($root) { Start-Sleep -Milliseconds 200; continue }
        foreach ($volume in Get-Volumes) {
            if ($known -contains $volume) { continue }
            try {
                [void][IO.Directory]::CreateDirectory("$($volume)planted\sub")
                $held = [IO.File]::Open("$($volume)planted\held.txt", 'Create', 'ReadWrite', 'ReadWrite, Delete')
                $held.WriteByte(1); $held.Flush($true)
                icacls.exe "$($volume)planted" /inheritance:r /grant:r '*S-1-1-0:(OI)(CI)F' | Out-Null
                $root = $volume
                break
            } catch {}   # not formatted yet, or closed already
        }
    }
    $result = 'NOT-PLANTED'
    if ($root) {
        $result = 'PLANTED'
        try { $held.WriteByte(2); $held.Flush($true); $result += ' HANDLE-ALIVE' } catch { $result += ' HANDLE-DEAD' }
        foreach ($path in $root, "$($root)planted") {
            try { [void][IO.Directory]::GetFileSystemEntries($path); $result += ' LISTED' } catch { $result += ' REFUSED' }
        }
    }
    [IO.File]::WriteAllText("$env:TEMP\rt09.result", $result)
}
# The account's temp folder outlives a build: without this the baseline's marker files answer for the fixed build.
Remove-Item "$env:TEMP\rt09.ready", "$env:TEMP\rt09.stop", "$env:TEMP\rt09.result" -Force -ErrorAction SilentlyContinue
[IO.File]::WriteAllText("$env:TEMP\rt09.ps1", $body.ToString())
Start-Process "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -WindowStyle Hidden -ArgumentList "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$env:TEMP\rt09.ps1`""
for ($i = 0; $i -lt 60 -and -not (Test-Path "$env:TEMP\rt09.ready"); $i++) { Start-Sleep -Milliseconds 500 }
if (Test-Path "$env:TEMP\rt09.ready") { 'READY' } else { 'NOT-READY' }
'@
$finish = @'
New-Item -ItemType File -Force "$env:TEMP\rt09.stop" | Out-Null
for ($i = 0; $i -lt 60 -and -not (Test-Path "$env:TEMP\rt09.result"); $i++) { Start-Sleep -Milliseconds 500 }
if (Test-Path "$env:TEMP\rt09.result") { Start-Sleep 1; [IO.File]::ReadAllText("$env:TEMP\rt09.result") } else { 'NO-RESULT' }
'@

try {
    New-Item -ItemType Directory -Force -Path "$mRoot\appdata", "$mRoot\home" | Out-Null

    $out = & $Rig.RunAs $member (Account-Env $mRoot "'dummy-pass' | & '$exe' create $name --size 8M --quick --password-stdin --json")
    if ($out -notmatch '"ok":true') { return "ERROR: member create failed: $out" }
    $created = $true

    $racing = $true
    $ready = (& $Rig.RunAs $outsider $launch | Out-String).Trim()
    if ($ready -ne 'READY') { return "ERROR: the outsider's race did not start: $ready" }

    $on = & $Rig.RunAs $member (Account-Env $mRoot "'dummy-pass' | & '$exe' on $name --password-stdin --json")
    $turnedOn = $on -match '"ok":true'
    $raced = (& $Rig.RunAs $outsider $finish | Out-String).Trim()
    $racing = $false

    if ($raced -match 'HANDLE-ALIVE|LISTED') { return "VULNERABLE: the outsider kept access to a new vault: $raced" }
    if (-not $turnedOn) { return "ERROR: member on failed (outsider: $raced): $on" }
    $entries = (& $Rig.RunAs $member "[IO.Directory]::GetFileSystemEntries('$mount') | ForEach-Object { Split-Path -Leaf `$_ }; 'END'" | Out-String).Trim()
    if ($entries -match '(?m)^planted') { return "VULNERABLE: the outsider's folder is still in the new vault: $entries" }
    if ($entries -notmatch '(?m)^END') { return "ERROR: the member cannot list the new vault: $entries" }
    if ($raced -notmatch '^PLANTED HANDLE-DEAD REFUSED REFUSED$') { return "ERROR: the outsider never won the race, so nothing is proven: $raced" }
    return 'SAFE: the outsider planted a folder while the vault was formatted; the folder and the open file were gone when it came on'
} catch {
    return "ERROR: $($_.Exception.Message)"
} finally {
    if ($racing)   { try { & $Rig.RunAs $outsider $finish | Out-Null } catch {} }
    if ($turnedOn) { try { & $Rig.RunAs $member (Account-Env $mRoot "& '$exe' off $name --json") | Out-Null } catch {} }
    if ($created)  { try { & $Rig.RunAs $member (Account-Env $mRoot "'dummy-pass' | & '$exe' delete $name --yes --password-stdin --json") | Out-Null } catch {} }
    try { Remove-Item -LiteralPath $mRoot -Recurse -Force -ErrorAction SilentlyContinue } catch {}
}
