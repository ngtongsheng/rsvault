# Finding: RT-16
# Accounts: members=1 outsiders=1
# Expect: SAFE
#
# Windows loses its connection to a shared vault that is on, and connects again: five times while an outsider tries the
# volume all the time, then once after an administrator started the volume without the protection and the outsider opened
# handles there. SAFE only if the outsider never gets in in the five rounds, and the service closes the open volume in the
# last one, handles included.
param([hashtable]$Rig)
. (Join-Path $PSScriptRoot 'shared-vault.ps1') -Rig $Rig

$name = 'rtsharedagain'
$mount = Get-Mount $name
$racing = $false
$holding = $false
$readAgain = { (Invoke-Owner "try { [IO.File]::ReadAllText('$mount\secret.txt') } catch { 'NO' }") -eq $marker }
try {
    New-SharedVault $name 'shared-blank.rsv.gz'
    Invoke-Vault "on $name --password-stdin"
    $wrote = Invoke-Owner "[IO.File]::WriteAllText('$mount\secret.txt', '$marker'); 'WROTE'"
    if ($wrote -ne 'WROTE') { return "ERROR: the owner cannot write: $wrote" }

    $racing = $true
    # From this volume on, not from the next.
    Start-Race ((Get-VaultVolume $mount).Number - 1) $true
    foreach ($round in 1..5) {
        Disconnect-Vault $name
        Start-Sleep -Seconds 2
        Wait-For "round $($round): the owner reads again" $readAgain
        $wrote = Invoke-Owner "[IO.File]::WriteAllText('$mount\round.txt', '$round'); [IO.File]::ReadAllText('$mount\round.txt')"
        if ($wrote -ne "$round") { return "ERROR: round $($round): the owner cannot write after a new connection: $wrote" }
    }
    $race = Stop-Race
    $racing = $false
    Write-Log "RT-16 reconnect | with: 5 rounds, $($race.Text)"
    if ($race.Opened -or $race.Planted -or $race.Held) { return "VULNERABLE: the outsider got in around a new connection: $($race.Text)" }
    $volume = Get-VaultVolume $mount
    if (-not (Test-Closed $volume)) { return "VULNERABLE: after a new connection the volume has the list $(Get-List $volume)" }

    $volume = Restart-Unprotected $mount
    $temp = Get-AccountTemp $outsider
    $holding = $true
    Start-Background $outsider 'hold' @"
Add-Type -Path '$attackCode'
[VaultAttack]::OpenOld('$($volume.Guid)')
[VaultAttack]::Old() | ForEach-Object { "without|`$_" }
[IO.File]::WriteAllText('$temp\hold.ready', '')
`$deadline = (Get-Date).AddMinutes(5)
while (-not (Test-Path '$temp\hold.stop') -and (Get-Date) -lt `$deadline) { Start-Sleep -Milliseconds 100 }
[VaultAttack]::Old() | ForEach-Object { "with|`$_" }
try { "path|YES `$([IO.File]::ReadAllText('$($volume.Guid)\secret.txt'))" } catch { 'path|no' }
"@
    Wait-Signal $outsider 'hold.ready'
    Disconnect-Vault $name
    Wait-For 'the service closes the volume again' { try { Test-Closed (Get-VaultVolume $mount) } catch { $false } }
    Wait-For 'the owner reads the volume that was closed again' $readAgain
    Send-Signal $outsider 'hold.stop'
    $held = @((Receive-Background $outsider 'hold') -split "\r?\n")
    $holding = $false
    foreach ($line in $held) { Write-Log "RT-16 reconnect | $line" }
    if ($held | Where-Object { $_ -match '^(with|path)\|.*YES' }) { return "VULNERABLE: the outsider kept access after the volume was closed again: $($held -join '; ')" }
    if (@($held | Where-Object { $_ -match '^without\|older f.*\|YES' }).Count -ne 3) { return "ERROR: the outsider had no access before, so nothing is proven: $($held -join '; ')" }
    return 'SAFE: 5 new connections gave the outsider nothing; the 6th closed a volume that was open, and the older handles died'
} catch {
    return "ERROR: $($_.Exception.Message)"
} finally {
    if ($racing) { Send-Signal $outsider 'race.stop' }
    if ($holding) { Send-Signal $outsider 'hold.stop' }
    Remove-Vaults $name
}
