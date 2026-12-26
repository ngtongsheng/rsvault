# Temporary, like the workflow that runs it: starts run-elevated.ps1 and shows its log as it grows. If the log does not
# grow for a while, the run hangs: then this saves what the service and Windows are doing, ends the service, and fails.
# It never waits for the run itself or for a question to Windows without a limit, so that the evidence gets out even if
# they never end.
param(
    [Parameter(Mandatory)][string]$Msi,
    # A folder that is made here.
    [Parameter(Mandatory)][string]$Evidence,
    # The longest silence of a run that works is one command as another account, which ends after 4 minutes.
    [int]$QuietMinutes = 6,
    [int]$TotalMinutes = 28
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$log = Join-Path $env:TEMP 'vvault-redteam.log'
$service = Join-Path $env:ProgramFiles 'vvault\service'
$powershell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$symbols = Join-Path (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)) 'target\release'
[void](New-Item -ItemType Directory -Force -Path $Evidence)
Remove-Item -LiteralPath $log -Force -ErrorAction SilentlyContinue

function Read-Log([long]$From) {
    if (-not (Test-Path -LiteralPath $log)) { return '' }
    $file = [IO.File]::Open($log, 'Open', 'Read', 'ReadWrite')
    try {
        [void]$file.Seek($From, 'Begin')
        $reader = New-Object IO.StreamReader($file)
        return $reader.ReadToEnd()
    } finally { $file.Close() }
}

# Runs a command line with a limit and keeps what it prints. One that does not answer is left alone: that is evidence too.
function Save-Output([string]$Name, [int]$Seconds, [string]$CommandLine) {
    $to = Join-Path $Evidence "$Name.txt"
    $batch = Join-Path $Evidence "$Name.cmd"
    [IO.File]::WriteAllText($batch, "@($CommandLine) > `"$to`" 2>&1`r`n")
    $process = Start-Process $env:ComSpec -ArgumentList '/c', "`"$batch`"" -WindowStyle Hidden -PassThru
    if ($process.WaitForExit($Seconds * 1000)) { Write-Host "evidence: $Name" }
    else { Write-Host "evidence: $Name DID NOT ANSWER in $Seconds s" }
}

function Save-Question([string]$Name, [int]$Seconds, [string]$Script) {
    $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes("`$ProgressPreference = 'SilentlyContinue'; $Script"))
    Save-Output $Name $Seconds "`"$powershell`" -NoProfile -NonInteractive -EncodedCommand $encoded"
}

function Save-Evidence {
    foreach ($file in $log, "$service\service.log", "$service\service.log.1") { Copy-Item -LiteralPath $file -Destination $Evidence -ErrorAction SilentlyContinue }
    # Nothing here asks WMI, which may be what hangs.
    Save-Output 'services' 20 'sc queryex vvault & sc queryex msiscsi & sc queryex vds & sc queryex winmgmt'
    Save-Question 'processes' 60 "Get-Process | Sort-Object StartTime | Format-Table Id, Name, StartTime, CPU, Path -AutoSize | Out-String -Width 220; Get-Process vvault, reg, fsutil, msiexec, icacls -ErrorAction SilentlyContinue | ForEach-Object { `$p = `$_; `$p.Threads | Select-Object @{n='Process';e={`"`$(`$p.Name) `$(`$p.Id)`"}}, Id, ThreadState, WaitReason, StartTime } | Format-Table -AutoSize"
    $debugger = Join-Path ${env:ProgramFiles(x86)} 'Windows Kits\10\Debuggers\x64\cdb.exe'
    if (Test-Path -LiteralPath $debugger) {
        # Without stopping them.
        foreach ($process in Get-Process vvault, WmiPrvSE, msiexec -ErrorAction SilentlyContinue) {
            Save-Output "stacks-$($process.Name)-$($process.Id)" 90 "`"$debugger`" -pv -y `"$symbols`" -p $($process.Id) -c `"~*k 60; q`""
        }
    } else { Write-Host 'evidence: no debugger here' }
    Save-Output 'connections' 20 'netstat -ano -p TCP'
    Save-Output 'settings' 20 'reg query HKLM\SYSTEM\CurrentControlSet\Control\Storage & reg query HKLM\SYSTEM\CurrentControlSet\Services\mountmgr'
    Save-Output 'events' 30 'wevtutil qe System /c:150 /rd:true /f:text'
    Save-Question 'command-lines' 60 'Get-CimInstance Win32_Process | Format-List ProcessId, ParentProcessId, CreationDate, CommandLine'
    Save-Question 'disks' 60 'Get-Disk | Format-Table Number, FriendlyName, SerialNumber, OperationalStatus, IsOffline, PartitionStyle -AutoSize; Get-Partition | Format-List DiskNumber, PartitionNumber, AccessPaths; Get-Volume | Format-List UniqueId, FileSystemType, HealthStatus, Size; Get-IscsiSession | Format-List'
}

$run = Start-Process $powershell -WindowStyle Hidden -PassThru -ArgumentList '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$(Join-Path $PSScriptRoot 'run-elevated.ps1')`"", '-BaselineMsi', "`"$Msi`"", '-FixedMsi', "`"$Msi`""
# Without this the exit code is not there later.
[void]$run.Handle
$shown = 0L
function Show-Progress {
    $new = Read-Log $script:shown
    if (-not $new) { return $false }
    Write-Host $new.TrimEnd()
    $script:shown += [Text.Encoding]::UTF8.GetByteCount($new)
    return $true
}
$total = [Diagnostics.Stopwatch]::StartNew()
$quiet = [Diagnostics.Stopwatch]::StartNew()
while (-not $run.WaitForExit(5000)) {
    if (Show-Progress) { $quiet.Restart() }
    if ($quiet.Elapsed.TotalMinutes -lt $QuietMinutes -and $total.Elapsed.TotalMinutes -lt $TotalMinutes) { continue }
    Write-Host "HANGS: no progress for $([int]$quiet.Elapsed.TotalSeconds) s, $([int]$total.Elapsed.TotalSeconds) s after the start"
    Save-Evidence
    # Does it wait for the service, or for Windows?
    Save-Output 'end-of-service' 60 'taskkill /F /IM vvault.exe'
    if ($run.WaitForExit(90000)) { Write-Host 'the run ended once the service was gone' }
    elseif (Show-Progress) { Write-Host 'the run went on once the service was gone' }
    else { Write-Host 'the run hangs without the service too' }
    Save-Output 'services-after' 20 'sc queryex vvault & tasklist'
    Save-Output 'end-of-run' 60 "taskkill /T /F /PID $($run.Id)"
    exit 1
}
[void](Show-Progress)
Write-Host "the run ended with $($run.ExitCode) after $([int]$total.Elapsed.TotalSeconds) s"
if ($run.ExitCode -ne 0) { Save-Evidence }
exit $run.ExitCode
