# Temporary: can this machine mount a vault over iSCSI, and does closing an exFAT volume work on such a disk?
$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'
$version = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
"windows $($version.CurrentBuild).$($version.UBR) $($version.EditionID)"
Set-Service MSiSCSI -StartupType Manual
Start-Service MSiSCSI
"MSiSCSI: $((Get-Service MSiSCSI).Status)"
$msi = (Get-ChildItem target\wix\*.msi)[0].FullName
$install = Start-Process msiexec.exe -ArgumentList '/i', "`"$msi`"", '/qn', '/l*v', "$env:TEMP\install.log" -Wait -PassThru
"install: $($install.ExitCode), service: $((Get-Service vvault).Status)"
$exe = "$env:ProgramFiles\vvault\vvault.exe"
'dummy-pass' | & $exe create probe --size 64M --quick --password-stdin --json
$clock = [Diagnostics.Stopwatch]::StartNew()
'dummy-pass' | & $exe on probe --password-stdin --json
"on: exit $LASTEXITCODE after $($clock.ElapsedMilliseconds) ms"
& $exe status --json
Get-Disk | Format-List Number, FriendlyName, BusType, OperationalStatus, PartitionStyle, Size, Path | Out-String
Get-Content "$env:ProgramFiles\vvault\service\service.log"
$disk = Get-Disk | Where-Object BusType -eq 'iSCSI' | Select-Object -First 1
if (-not $disk) { 'PROBE: no iSCSI disk'; exit 1 }
'PROBE: iSCSI disk mounted'

New-Item -ItemType Directory -Force C:\probe | Out-Null
Set-Content C:\probe\system.ps1 -Encoding ASCII -Value @'
param([int]$Disk)
$ProgressPreference = 'SilentlyContinue'
function Say($text) { Add-Content C:\probe\out.txt -Value ($text | Out-String).TrimEnd() }
trap { Say "error: $_ at line $($_.InvocationInfo.ScriptLineNumber)"; continue }
$enum = 'HKLM:\SYSTEM\CurrentControlSet\Enum\STORAGE\Volume'
$control = 'HKLM:\SYSTEM\CurrentControlSet\Control\Storage'
function Partition { Get-Partition -DiskNumber $Disk | Where-Object Type -eq 'IFS' }
function Guid { (Partition).AccessPaths | Where-Object { $_ -like '\\?\Volume*' } | Select-Object -First 1 }
function Sddl($path) { try { [IO.File]::GetAccessControl($path).Sddl } catch { "failed: $($_.Exception.GetBaseException().Message)" } }
function Present($key) { try { $s = New-Object IO.FileStream("\\?\STORAGE#Volume#$key#{53f5630d-b6bf-11d0-94f2-00a0c91efb8b}", 'Open', 'Read', 'ReadWrite'); $s.Close(); 'opens' } catch { $_.Exception.GetBaseException().Message } }
Say (whoami)
Say "control: $((Get-Item $control).Property -join ',')"
foreach ($key in (Get-ChildItem $enum).PSChildName) { Say "key $key : $(Present $key); values $((Get-Item -LiteralPath "$enum\$key").Property -join ',')" }
$guid = Guid
Say "paths: $((Partition).AccessPaths -join ' ')  offset $((Partition).Offset)"
Say "device list by GUID path: $(Sddl $guid.TrimEnd('\'))"
Say "icacls: $(icacls.exe $guid.TrimEnd('\') 2>&1)"
Say "mapping: $(Get-CimInstance Win32_PnPEntity -Filter "PNPClass='Volume'" | ForEach-Object { $_.DeviceID + ' ' + (($_ | Invoke-CimMethod -MethodName GetDeviceProperties -Arguments @{ devicePropertyKeys = @('DEVPKEY_Device_PDOName') }).deviceProperties.Data) + ';' })"
Get-Partition -DiskNumber $Disk | Get-Volume | Format-Volume -FileSystem exFAT -NewFileSystemLabel probe -Confirm:$false | Out-Null
[IO.File]::WriteAllText("$(Guid)secret.txt", 'secret of the owner')
Say "formatted: $((Get-Partition -DiskNumber $Disk | Get-Volume).FileSystem)"
Say 'READY-OPEN'
while (-not (Test-Path C:\probe\go)) { Start-Sleep -Milliseconds 200 }
$key = @((Get-ChildItem $enum).PSChildName | Where-Object { $_ -like ('*#{0:x16}' -f (Partition).Offset) -and (Present $_) -eq 'opens' })
Say "our key(s): $($key -join ' ')"
$sddl = 'O:BAG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1301bf;;;S-1-5-21-1-2-3-1001)'
$d = New-Object Security.AccessControl.RawSecurityDescriptor $sddl
$bytes = New-Object byte[] $d.BinaryLength
$d.GetBinaryForm($bytes, 0)
Say "descriptor: $([BitConverter]::ToString($bytes) -replace '-')"
foreach ($round in 1..5) {
    $clock = [Diagnostics.Stopwatch]::StartNew()
    $key = @((Get-ChildItem $enum).PSChildName | Where-Object { $_ -like ('*#{0:x16}' -f 65536) -and (Present $_) -eq 'opens' })[0]
    if ($round -gt 1) { New-ItemProperty -LiteralPath "$enum\$key" -Name DeviceCharacteristics -PropertyType DWord -Value 0 -Force | Out-Null; Set-Disk -Number $Disk -IsOffline $true; Set-Disk -Number $Disk -IsOffline $false; Say "round $round reopened: $(Sddl (Guid).TrimEnd('\'))" }
    New-ItemProperty -LiteralPath "$enum\$key" -Name DeviceCharacteristics -PropertyType DWord -Value 0x40000 -Force | Out-Null
    Set-Disk -Number $Disk -IsOffline $true
    Say "round $round offline: value $((Get-ItemProperty -LiteralPath "$enum\$key").DeviceCharacteristics) $(Present $key)"
    New-ItemProperty -LiteralPath $control -Name HotplugSecurityDescriptor -PropertyType Binary -Value $bytes -Force | Out-Null
    Set-Disk -Number $Disk -IsOffline $false
    foreach ($try in 1..50) { if (Guid) { break }; Start-Sleep -Milliseconds 100 }
    Remove-ItemProperty -LiteralPath $control -Name HotplugSecurityDescriptor
    Say "round $round online after $($clock.ElapsedMilliseconds) ms: $(Sddl (Guid).TrimEnd('\')) | $(Get-Partition -DiskNumber $Disk | ForEach-Object { $_.AccessPaths -join ' ' }) | session $((Get-IscsiSession).IsConnected)"
}
Say "content: $([IO.File]::ReadAllText("$(Guid)secret.txt"))"
Say 'READY-CLOSED'
'@
Set-Content C:\probe\outsider.ps1 -Encoding ASCII -Value @'
param([string]$Out)
$lines = foreach ($v in @(mountvol.exe | ForEach-Object { $_.Trim() } | Where-Object { $_.StartsWith('\\?\Volume{') })) {
    try { "$v read: $([IO.File]::ReadAllText("$($v)secret.txt"))" } catch { "$v $($_.Exception.GetBaseException().Message)" }
}
Set-Content $Out -Value $lines
'@
$password = ConvertTo-SecureString 'Dummy-Pw0rd!77' -AsPlainText -Force
New-LocalUser probeout -Password $password | Out-Null
Add-LocalGroupMember -SID S-1-5-32-545 -Member probeout
New-Item -ItemType Directory C:\probe\outsider | Out-Null
icacls.exe C:\probe\outsider /grant 'probeout:(OI)(CI)M' | Out-Null
$credential = New-Object Management.Automation.PSCredential 'probeout', $password
function Outsider($name) {
    $p = Start-Process powershell.exe -Credential $credential -WorkingDirectory C:\probe -PassThru -Wait -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File C:\probe\outsider.ps1 -Out C:\probe\outsider\$name.txt"
    "outsider ${name}: exit $($p.ExitCode)"
    Get-Content "C:\probe\outsider\$name.txt"
}
function Wait-For($text) { foreach ($i in 1..240) { if ((Test-Path C:\probe\out.txt) -and (Select-String -Path C:\probe\out.txt -Pattern $text -Quiet)) { return }; Start-Sleep 1 }; "no $text" }
schtasks.exe /create /tn probe /ru SYSTEM /sc once /st 00:00 /f /tr "powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\probe\system.ps1 -Disk $($disk.Number)" | Out-Null
schtasks.exe /run /tn probe | Out-Null
Wait-For 'READY-OPEN'
Outsider open
New-Item C:\probe\go -ItemType File | Out-Null
Wait-For 'READY-CLOSED'
Outsider closed
Get-Content C:\probe\out.txt
& $exe off probe --json
exit 0
