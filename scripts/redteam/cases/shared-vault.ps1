# Shared by the RT-16 cases; not a case itself. RT-16: exFAT keeps no access lists, so the service has to close the volume
# of a shared vault to other accounts by itself. Every case also attacks a volume without that protection: an
# administrator takes the vault's disk offline and online, and it comes back as Windows starts any volume.
param([hashtable]$Rig)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$exe = $Rig.Exe
$owner = $Rig.Members[0]
$outsider = $Rig.Outsiders[0]
$root = Join-Path $Rig.WorkRoot 'rt16'
$app = Join-Path $root 'appdata'
$homeDir = Join-Path $root 'home'
$fixtures = Join-Path (Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $PSScriptRoot))) 'tests\fixtures'
$attackCode = Join-Path $Rig.WorkRoot 'shared-attack.cs'
$storageKey = 'HKLM:\SYSTEM\CurrentControlSet\Control\Storage'
$marker = 'secret of the owner'

New-Item -ItemType Directory -Force -Path $app, $homeDir | Out-Null
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'shared-attack.cs') -Destination $attackCode -Force
if (-not ('VaultNative' -as [type])) { Add-Type -Path $attackCode }

function Wait-For([string]$What, [scriptblock]$Condition, [int]$Seconds = 60) {
    $deadline = (Get-Date).AddSeconds($Seconds)
    while (-not (& $Condition)) {
        if ((Get-Date) -ge $deadline) { throw "timeout: $What" }
        Start-Sleep -Milliseconds 100
    }
}

function Invoke-Owner([string]$Body) {
    return (& $Rig.RunAs $owner "`$env:APPDATA = '$app'`n`$env:USERPROFILE = '$homeDir'`n$Body" | Out-String).Trim()
}

function Invoke-Vault([string]$Arguments) {
    $out = Invoke-Owner "'dummy-pass' | & '$exe' $Arguments --json"
    if ($out -notmatch '"ok":true') { throw "vvault $($Arguments): $out" }
}

function Get-Mount([string]$Name) { return "$homeDir\vvault\$Name" }

# Puts a fixture made on a Mac in the place of the vault's file.
function Set-VaultFile([string]$Name, [string]$Fixture) {
    $from = New-Object IO.Compression.GZipStream([IO.File]::OpenRead((Join-Path $fixtures $Fixture)), [IO.Compression.CompressionMode]::Decompress)
    $to = [IO.File]::Open("$homeDir\vvault\$Name.rsv", 'Open', 'Write')
    try { $to.SetLength(0); $from.CopyTo($to) } finally { $to.Close(); $from.Close() }
}

function New-SharedVault([string]$Name, [string]$Fixture) {
    Invoke-Vault "create $Name --size 32M --shared --quick --password-stdin"
    if ($Fixture) { Set-VaultFile $Name $Fixture }
}

# Leaves nothing on, also after a failure.
function Remove-Vaults([string[]]$Names) {
    foreach ($name in $Names) {
        try { Invoke-Vault "off $name" } catch {}
        try { Invoke-Vault "delete $name --yes --password-stdin" } catch {}
    }
    try { Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue } catch {}
}

# Every name of the volume that is mounted at the folder. The names with a number change when the disk restarts.
function Get-VaultVolume([string]$Mount) {
    $partition = Get-Partition | Where-Object { $_.AccessPaths -contains "$Mount\" } | Select-Object -First 1
    if (-not $partition) { throw "no partition is mounted at $Mount" }
    $guid = ($partition.AccessPaths | Where-Object { $_ -like '\\?\Volume*' } | Select-Object -First 1).TrimEnd('\')
    $name = "Harddisk$($partition.DiskNumber)Partition$($partition.PartitionNumber)"
    $device = [VaultNative]::DosDevice($name)[0]
    # Windows keeps the keys of volumes that are gone; only one of them is this device.
    $interface = Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Enum\STORAGE\Volume' | ForEach-Object {
        "STORAGE#Volume#$($_.PSChildName)#{53f5630d-b6bf-11d0-94f2-00a0c91efb8b}"
    } | Where-Object { try { [VaultNative]::DosDevice($_)[0] -eq $device } catch { $false } } | Select-Object -First 1
    if (-not $interface) { throw 'the volume has no interface path' }
    return [pscustomobject]@{
        Guid = $guid; Disk = [int]$partition.DiskNumber; Partition = [int]$partition.PartitionNumber; Mount = $Mount
        Device = "\\?\GLOBALROOT$device"; Number = [long]($device -replace '^.*HarddiskVolume', '')
        Dos = "\\?\$name"; Interface = "\\?\$interface"
    }
}

# What the service changes while a shared vault turns on: the setting for new volumes, and the mark in a volume's key.
function Get-Setting {
    $marks = @(Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Enum\STORAGE\Volume' | Where-Object { $_.GetValue('DeviceCharacteristics') } | ForEach-Object { $_.PSChildName })
    return "$(Get-ItemProperty $storageKey | Select-Object Hotplug* | ConvertTo-Json -Compress) marks: $($marks -join ',')"
}

function Get-List($Volume) { return [IO.File]::GetAccessControl($Volume.Guid).Sddl }

function Test-Closed($Volume) {
    $sid = (New-Object Security.Principal.NTAccount($env:COMPUTERNAME, $owner.UserName)).Translate([Security.Principal.SecurityIdentifier]).Value
    return (Get-List $Volume) -eq "O:BAG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1301bf;;;$sid)"
}

# The volume without the protection. Returns its new names.
function Restart-Unprotected([string]$Mount) {
    $before = Get-VaultVolume $Mount
    Set-Disk -Number $before.Disk -IsOffline $true
    # As the service does: Windows can miss the new volume if the disk comes back before the old one is gone.
    Wait-For 'the end of the volume' { -not [IO.Directory]::Exists("$($before.Guid)\") }
    Set-Disk -Number $before.Disk -IsOffline $false
    try { Wait-For 'the volume after a restart of its disk' { [IO.Directory]::Exists("$($before.Guid)\") } }
    catch {
        Write-Log "disk: $(Get-Disk -Number $before.Disk | Format-List Number, OperationalStatus, IsOffline, PartitionStyle | Out-String)"
        Write-Log "partitions: $(Get-Partition -DiskNumber $before.Disk -ErrorAction SilentlyContinue | Format-List PartitionNumber, IsOffline, AccessPaths | Out-String)"
        Write-Log "volumes: $(Get-Volume | Format-Table UniqueId, FileSystemType, OperationalStatus | Out-String)"
        throw
    }
    return Get-VaultVolume $Mount
}

# What an account gets on every path to the volume. Returns "attack|result" lines.
function Invoke-Attacks([pscredential]$Account, $Volume, [string]$Letter) {
    $roots = [ordered]@{
        'mount folder' = "$($Volume.Mount)\"; 'drive letter' = "$($Letter):\"; 'volume GUID path' = "$($Volume.Guid)\"
        'GLOBALROOT path' = "$($Volume.Device)\"; 'HarddiskNPartition1 path' = "$($Volume.Dos)\"; 'interface path' = "$($Volume.Interface)\"
    }
    $list = ($roots.Keys | ForEach-Object { "'$_=$($roots[$_])'" }) -join ', '
    $handle = [VaultNative]::Open("$($Volume.Guid)\secret.txt", 0x80, $false)
    $id = [VaultNative]::FileId($handle)
    $handle.Close()
    [VaultWriter]::Start("$($Volume.Guid)\changes.txt")
    try { $out = & $Rig.RunAs $Account "Add-Type -Path '$attackCode'`n[VaultAttack]::All(@($list), '$($Volume.Guid)', '\\.\PhysicalDrive$($Volume.Disk)', $id)" }
    finally { [VaultWriter]::Stop() }
    $lines = @($out -split "\r?\n" | Where-Object { $_ })
    if ($lines.Count -ne 26 -or ($lines | Where-Object { $_ -notmatch '\|(YES|no)' })) { throw "attacks did not run: $out" }
    return $lines
}

# The attacks that must fail and did not.
function Select-Succeeded([string[]]$Lines) {
    # Tells that the disk exists and how large it is, and no more.
    return @($Lines | Where-Object { $_ -match '\|YES' -and $_ -notmatch '^raw disk: no data access\|' })
}

function Get-AccountTemp([pscredential]$Account) { return Join-Path $Rig.WorkRoot "acct\$($Account.UserName)\temp" }

# RunAs waits for its script, so this starts one that goes on. Its output is in <tag>.result at the end.
function Start-Background([pscredential]$Account, [string]$Tag, [string]$Body) {
    $temp = Get-AccountTemp $Account
    New-Item -ItemType Directory -Force -Path $temp | Out-Null
    Remove-Item "$temp\$Tag.*" -Force -ErrorAction SilentlyContinue
    $script = "`$out = try { & {`n$Body`n} | Out-String } catch { `"BACKGROUND-ERROR `$(`$_.Exception.Message)`" }`n" +
        "[IO.File]::WriteAllText('$temp\$Tag.part', `$out); [IO.File]::Move('$temp\$Tag.part', '$temp\$Tag.result')"
    [IO.File]::WriteAllText("$temp\$Tag.ps1", $script, (New-Object Text.UTF8Encoding($true)))
    $started = & $Rig.RunAs $Account "Start-Process `"`$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe`" -WindowStyle Hidden -ArgumentList '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$temp\$Tag.ps1`"'"
    if ($started) { throw "$Tag did not start: $started" }
}

function Wait-Signal([pscredential]$Account, [string]$Name, [int]$Seconds = 60) {
    $temp = Get-AccountTemp $Account
    $tag = $Name -replace '\..*$', ''
    Wait-For "$Name of $($Account.UserName)" { (Test-Path "$temp\$Name") -or (Test-Path "$temp\$tag.result") } $Seconds
    if (-not (Test-Path "$temp\$Name")) { throw "$tag ended early: $([IO.File]::ReadAllText("$temp\$tag.result"))" }
}

function Send-Signal([pscredential]$Account, [string]$Name) { New-Item -ItemType File -Force -Path (Join-Path (Get-AccountTemp $Account) $Name) | Out-Null }

function Receive-Background([pscredential]$Account, [string]$Tag) {
    Wait-Signal $Account "$Tag.result" 120
    # Moved there by another process, so give it a moment.
    Start-Sleep -Milliseconds 100
    $text = [IO.File]::ReadAllText((Join-Path (Get-AccountTemp $Account) "$Tag.result")).Trim()
    if ($text -match 'BACKGROUND-ERROR') { throw "$($Tag): $text" }
    return $text
}

# The outsider tries every volume that appears after number $Last, until Stop-Race.
function Start-Race([long]$Last, [bool]$Plant) {
    $temp = Get-AccountTemp $outsider
    Start-Background $outsider 'race' "Add-Type -Path '$attackCode'`n[VaultAttack]::Race(`$$Plant, '$temp\race.stop', '$temp\race.ready', $Last)"
    Wait-Signal $outsider 'race.ready'
}

function Stop-Race {
    Send-Signal $outsider 'race.stop'
    $text = Receive-Background $outsider 'race'
    if ($text -notmatch '^FILE-(CLOSED|OPENED).* volumes=(\d+) .*held-reads=(\d+)$') { throw "race: $text" }
    return [pscustomobject]@{ Opened = $Matches[1] -eq 'OPENED'; Found = [int]$Matches[2] -gt 0; Held = [int]$Matches[3]; Planted = $text -match ' PLANTED'; Text = $text }
}

# Ends the initiator's connection to the vault and waits until it has a new one.
function Disconnect-Vault([string]$Name) {
    # The target's name is random, so by the disk.
    $connection = Get-Disk -Number (Get-VaultVolume (Get-Mount $Name)).Disk | Get-IscsiSession | Get-IscsiConnection | Select-Object -First 1
    if (-not $connection) { throw "no connection to $Name" }
    $port = [int]$connection.TargetPortNumber
    $find = { @(Get-NetTCPConnection -RemoteAddress 127.0.0.1 -RemotePort $port -State Established -ErrorAction SilentlyContinue | ForEach-Object { [int]$_.LocalPort }) }
    $old = @(& $find)
    foreach ($local in $old) { [VaultNative]::Drop($local, $port) }
    Wait-For "a new connection to $Name" { @(& $find | Where-Object { $old -notcontains $_ }).Count -gt 0 }
}
