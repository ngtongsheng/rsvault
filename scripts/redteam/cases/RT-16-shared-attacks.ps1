# Finding: RT-16
# Accounts: members=2 outsiders=1
# Expect: SAFE
#
# Another member and an outsider try every path to a shared vault that is on: read, write, list, change notifications, raw
# volume and disk. Then the same on the volume without the protection, where the paths must work. SAFE only if nothing but
# the disk's existence shows, and the owner can use the vault.
param([hashtable]$Rig)
. (Join-Path $PSScriptRoot 'shared-vault.ps1') -Rig $Rig

$name = 'rtsharedattack'
$mount = Get-Mount $name
try {
    New-SharedVault $name 'shared-blank.rsv.gz'
    Invoke-Vault "on $name --password-stdin"
    $use = Invoke-Owner @"
[IO.File]::WriteAllText('$mount\secret.txt', '$marker')
[IO.File]::WriteAllText('$mount\mine.txt', 'x'); [IO.File]::Move('$mount\mine.txt', '$mount\renamed.txt'); [IO.File]::Delete('$mount\renamed.txt')
[void][IO.Directory]::CreateDirectory('$mount\folder'); [IO.Directory]::Delete('$mount\folder')
[IO.File]::ReadAllText('$mount\secret.txt'); @([IO.Directory]::GetFileSystemEntries('$mount') | Where-Object { `$_ -like '*secret.txt' }).Count
"@
    if ($use -notmatch "^$marker\s+1$") { return "ERROR: the owner cannot use the vault: $use" }

    $volume = Get-VaultVolume $mount
    if (-not (Test-Closed $volume)) { return "VULNERABLE: the volume has the list $(Get-List $volume)" }
    $letter = Select-FreeDriveLetter (Get-UsedDriveLetters)
    Add-PartitionAccessPath -DiskNumber $volume.Disk -PartitionNumber $volume.Partition -AccessPath "$($letter):\"
    $with = @{}
    foreach ($account in $Rig.Members[1], $outsider) { $with[$account.UserName] = Invoke-Attacks $account $volume $letter }
    $intruder = Test-Path -LiteralPath "$mount\intruder.txt"

    $volume = Restart-Unprotected $mount
    $without = Invoke-Attacks $outsider $volume $letter
    $succeeded = @()
    foreach ($account in $with.Keys) { $succeeded += Select-Succeeded $with[$account] }
    for ($i = 0; $i -lt $without.Count; $i++) {
        $attack, $plain = $without[$i] -split '\|'
        $closed = @($with.Values | ForEach-Object { ($_[$i] -split '\|')[1] } | Select-Object -Unique) -join ' / '
        Write-Log "RT-16 attack | $attack | without: $plain | with: $closed"
    }
    if ($succeeded -or $intruder) { return "VULNERABLE: an account other than the owner got in: $($succeeded -join '; ') intruder.txt=$intruder" }
    # A wrong path fails too, so each path has to work without the protection, and be refused with it.
    $paths = @($without | Where-Object { $_ -match ': (read|write|list)\|' -and $_ -notmatch '^raw ' }) + @($without | Where-Object { $_ -match '^change' })
    if ($paths.Count -ne 19 -or ($paths | Where-Object { $_ -notmatch '\|YES' })) { return "ERROR: an attack fails without the protection too: $(($paths | Where-Object { $_ -notmatch '\|YES' }) -join '; ')" }
    $other = @($with.Values | ForEach-Object { $_ } | Where-Object { $_ -notmatch '^raw disk: no data' -and $_ -notmatch '\|no \(error 5\)$' })
    if ($other) { return "ERROR: an attack failed for another reason than access denied: $($other -join '; ')" }
    $again = Invoke-Owner "[IO.File]::ReadAllText('$mount\secret.txt')"
    if ($again -ne $marker) { return "ERROR: the owner lost access to their own vault: $again" }
    return "SAFE: 25 attacks by another member and by an outsider got access denied; without the protection $($paths.Count) of $($paths.Count) paths worked"
} catch {
    return "ERROR: $($_.Exception.Message)"
} finally {
    Remove-Vaults $name
}
