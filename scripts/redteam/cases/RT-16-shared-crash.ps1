# Finding: RT-16
# Accounts: members=1 outsiders=1
# Expect: SAFE
#
# The service is killed while it has changed Windows' setting for new volumes. SAFE only if the setting is back once the
# service runs again, and the vault then turns on, closed.
param([hashtable]$Rig)
. (Join-Path $PSScriptRoot 'shared-vault.ps1') -Rig $Rig

$name = 'rtsharedcrash'
$mount = Get-Mount $name
function Get-Setting { return Get-ItemProperty $storageKey | Select-Object Hotplug* | ConvertTo-Json -Compress }
try {
    $before = Get-Setting
    New-SharedVault $name 'shared-blank.rsv.gz'
    Start-Background $owner 'crash' "`$env:APPDATA = '$app'; `$env:USERPROFILE = '$homeDir'; 'dummy-pass' | & '$exe' on $name --password-stdin --json 2>&1"
    $service = (Get-CimInstance Win32_Service -Filter "Name='vvault'").ProcessId
    $deadline = (Get-Date).AddSeconds(60)
    while ((Get-Setting) -eq $before) { if ((Get-Date) -ge $deadline) { return 'ERROR: the service never changed the setting' } }
    Stop-Process -Id $service -Force
    $left = Get-Setting
    [void](Receive-Background $owner 'crash')
    Wait-For 'the service ends' { (Get-CimInstance Win32_Service -Filter "Name='vvault'").ProcessId -ne $service }
    Start-Service vvault
    Wait-For 'the service runs' { [IO.Directory]::GetFiles('\\.\pipe\') -contains '\\.\pipe\vvault' }
    Wait-For 'the setting is back' { (Get-Setting) -eq $before } 20
    if ($left -eq $before) { return 'ERROR: the service was killed too late, so nothing is proven' }
    Invoke-Vault "on $name --password-stdin"
    if (-not (Test-Closed (Get-VaultVolume $mount))) { return 'VULNERABLE: the volume is not closed after the crash' }
    return 'SAFE: the service was killed with its setting in place; the next start put back what was there before'
} catch {
    return "ERROR: $($_.Exception.Message)"
} finally {
    Remove-Vaults $name
}
