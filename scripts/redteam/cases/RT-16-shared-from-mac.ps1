# Finding: RT-16
# Accounts: members=1 outsiders=1
# Expect: SAFE
#
# A vault that was made and filled on a Mac turns on, next to an NTFS vault. SAFE only if the owner reads every file with
# the same hash, the outsider reads none until the protection is gone, both vaults keep what is written over an off and on,
# and Windows' setting for new volumes is as before.
param([hashtable]$Rig)
. (Join-Path $PSScriptRoot 'shared-vault.ps1') -Rig $Rig

$name = 'rtsharedmac'
$ntfs = 'rtsharedntfs'
$mount = Get-Mount $name
$ntfsMount = Get-Mount $ntfs
try {
    $before = Get-Setting
    New-SharedVault $name 'mac-shared.rsv.gz'
    Invoke-Vault "create $ntfs --size 8M --quick --password-stdin"
    Invoke-Vault "on $ntfs --password-stdin"
    $list = Get-List (Get-VaultVolume $ntfsMount)
    Invoke-Vault "on $name --password-stdin"
    $systems = @($mount, $ntfsMount | ForEach-Object { (Get-Volume -Path "$((Get-VaultVolume $_).Guid)\").FileSystem }) -join ' and '
    if ($systems -ne 'exFAT and NTFS') { return "ERROR: the vaults are $systems" }

    $hashList = Join-Path $Rig.WorkRoot 'mac-shared.sha256'
    Copy-Item -LiteralPath (Join-Path $fixtures 'mac-shared.sha256') -Destination $hashList -Force
    $compare = @"
foreach (`$line in [IO.File]::ReadAllLines('$hashList')) {
    `$hash, `$file = `$line -split '  ', 2
    `$path = '$mount\' + `$file.Replace('/', '\')
    if ((Get-FileHash -LiteralPath `$path -Algorithm SHA256).Hash -eq `$hash) { 'SAME' } else { "OTHER `$path" }
}
"@
    $hashes = (Invoke-Owner $compare) -replace '\s+', ' '
    if ($hashes -ne 'SAME SAME SAME SAME') { return "ERROR: files from the Mac: $hashes" }
    $wrote = Invoke-Owner "foreach (`$folder in '$mount', '$ntfsMount') { [IO.File]::WriteAllText(`"`$folder\written.txt`", 'on Windows') }; 'WROTE'"
    if ($wrote -ne 'WROTE') { return "ERROR: the owner cannot write: $wrote" }
    # Windows can use the shared volume's registry key again for the NTFS volume.
    foreach ($vault in $name, $ntfs) { Invoke-Vault "off $vault" }
    Invoke-Vault "on $ntfs --password-stdin"
    if ((Get-List (Get-VaultVolume $ntfsMount)) -ne $list) { return "VULNERABLE: after a shared vault the NTFS volume has the list $(Get-List (Get-VaultVolume $ntfsMount)), and had $list" }
    Invoke-Vault "on $name --password-stdin"
    $kept = (Invoke-Owner "foreach (`$folder in '$mount', '$ntfsMount') { [IO.File]::ReadAllText(`"`$folder\written.txt`") }`n$compare") -replace '\s+', ' '
    if ($kept -ne 'on Windows on Windows SAME SAME SAME SAME') { return "ERROR: after off and on: $kept" }
    if ((Get-Setting) -ne $before) { return "ERROR: the setting for new volumes is $(Get-Setting), and was $before" }

    $spy = "foreach (`$folder in '$((Get-VaultVolume $mount).Guid)', '$((Get-VaultVolume $ntfsMount).Guid)') { foreach (`$file in 'hello.txt', 'written.txt') { try { [void][IO.File]::ReadAllText(`"`$folder\`$file`"); 'YES' } catch [UnauthorizedAccessException] { 'DENIED' } catch { 'NONE' } } }"
    $closed = (& $Rig.RunAs $outsider $spy) -replace '\s+', ' '
    [void](Restart-Unprotected $mount)
    $open = (& $Rig.RunAs $outsider $spy) -replace '\s+', ' '
    Write-Log "RT-16 from the Mac | outsider reads 2 files of the shared and 2 of the NTFS vault | without: $open | with: $closed"
    if ($closed -match 'YES') { return "VULNERABLE: the outsider read a file: $closed" }
    if ($closed -notmatch '^DENIED DENIED ' -or $open -notmatch '^YES YES ') { return "ERROR: inconclusive: with $closed, without $open" }
    return 'SAFE: 4 of 4 files from the Mac are the same, also after off and on; an NTFS vault worked next to it; the outsider was denied'
} catch {
    return "ERROR: $($_.Exception.Message)"
} finally {
    Remove-Vaults $name, $ntfs
}
