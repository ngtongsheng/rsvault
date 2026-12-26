# Finding: RT-16
# Accounts: members=1 outsiders=1
# Expect: SAFE
#
# An outsider tries every volume that appears, all the time, while a shared vault turns on: 30 rounds with a vault that
# holds a file, and 5 with a new one, which is formatted in that time. Then 10 rounds in which the disk starts without the
# protection. SAFE only if the outsider found the volume, never opened the file or left one there, and kept no handle that
# reaches the file, but did open it without the protection.
param([hashtable]$Rig)
. (Join-Path $PSScriptRoot 'shared-vault.ps1') -Rig $Rig

$name = 'rtsharedrace'
$new = 'rtsharednew'
$mount = Get-Mount $name
$racing = $false
try {
    New-SharedVault $name
    New-SharedVault $new
    Invoke-Vault "on $name --password-stdin"
    $wrote = Invoke-Owner "[IO.File]::WriteAllText('$mount\secret.txt', '$marker'); 'WROTE'"
    if ($wrote -ne 'WROTE') { return "ERROR: the owner cannot write: $wrote" }
    $last = (Get-VaultVolume $mount).Number
    Invoke-Vault "off $name"

    $found = 0; $slowest = 0
    foreach ($round in 1..35) {
        $vault = $(if ($round -le 30) { $name } else { $new })
        $folder = Get-Mount $vault
        if ($vault -eq $new) {
            Invoke-Vault "delete $new --yes --password-stdin"
            New-SharedVault $new
        }
        $racing = $true
        Start-Race $last $true
        $clock = [Diagnostics.Stopwatch]::StartNew()
        Invoke-Vault "on $vault --password-stdin"
        $slowest = [Math]::Max($slowest, $clock.ElapsedMilliseconds)
        Start-Sleep -Milliseconds 300
        $race = Stop-Race
        $racing = $false
        $volume = Get-VaultVolume $folder
        $last = $volume.Number
        if ($race.Found) { $found++ }
        $names = @(Get-ChildItem -LiteralPath $folder -Force | ForEach-Object { $_.Name })
        if ($race.Opened -or $race.Planted -or $race.Held -or $names -contains 'planted.txt') { return "VULNERABLE: round $($round): $($race.Text); in the vault: $($names -join ', ')" }
        if (-not (Test-Closed $volume)) { return "VULNERABLE: round $($round): the volume has the list $(Get-List $volume)" }
        if ($vault -eq $name -and $names -notcontains 'secret.txt') { return "ERROR: round $($round): the owner's file is not there" }
        Invoke-Vault "off $vault"
        if ($round % 5 -eq 0) { Write-Log "RT-16 race | with: round $round done" }
    }
    Write-Log "RT-16 race | with: 35 rounds, 0 opened, 0 planted, 0 handles that reach the file; volume found in $found; slowest on, with the start of the program, $slowest ms"

    Invoke-Vault "on $name --password-stdin"
    $volume = Get-VaultVolume $mount
    $opened = 0; $planted = 0
    foreach ($round in 1..10) {
        $racing = $true
        Start-Race $volume.Number $true
        $volume = Restart-Unprotected $mount
        Start-Sleep -Milliseconds 300
        $race = Stop-Race
        $racing = $false
        if ($race.Opened) { $opened++ }
        if ($race.Planted) { $planted++ }
    }
    Write-Log "RT-16 race | without: 10 rounds, $opened opened, $planted planted"
    if ($opened -ne 10) { return "ERROR: the outsider opened the file in only $opened of 10 rounds without the protection" }
    if ($found -lt 30) { return "ERROR: the outsider found the volume in only $found of 35 rounds, so little is proven" }
    return "SAFE: 0 of 35 rounds opened, the volume was found in $found; without the protection $opened of 10"
} catch {
    return "ERROR: $($_.Exception.Message)"
} finally {
    if ($racing) { Send-Signal $outsider 'race.stop' }
    Remove-Vaults $name, $new
}
