# Installs an MSI in a throwaway Windows Sandbox and passes only if msiexec exits 0 and the service runs.
# The sandbox is a clean Windows, so it catches runtime dependencies that a developer machine hides.
param(
    [Parameter(Mandatory)][string]$Msi,
    [int]$TimeoutSeconds = 600
)

$ErrorActionPreference = 'Stop'
$Msi = (Resolve-Path -LiteralPath $Msi).ProviderPath

# The VM and window processes mark a running sandbox. WindowsSandboxServer can linger with none running.
$vmProcess = 'vmmemWindowsSandbox'
$windowProcesses = 'WindowsSandboxRemoteSession', 'WindowsSandboxClient'
# Only one sandbox can run, and one this script did not start must not be closed.
if (Get-Process -Name (@($vmProcess) + $windowProcesses) -ErrorAction SilentlyContinue) {
    throw 'a Windows Sandbox is already running; close it and run again'
}

function Test-VmExit([int]$Seconds) {
    $deadline = (Get-Date).AddSeconds($Seconds)
    while (Get-Process -Name $vmProcess -ErrorAction SilentlyContinue) {
        if ((Get-Date) -ge $deadline) { return $false }
        Start-Sleep -Seconds 2
    }
    return $true
}

$work = Join-Path $env:TEMP ('rsvault-sandbox-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $work | Out-Null
Copy-Item -LiteralPath $Msi -Destination (Join-Path $work 'package.msi')

# msiexec runs from the sandbox's own disk: the installer service may not reach the mapped folder.
# result.txt is renamed into place so the host never reads a half-written file.
# The guest shuts itself down: killing the host processes instead leaves the VM running.
Set-Content -LiteralPath (Join-Path $work 'inner.ps1') -Encoding ASCII -Value @'
$ErrorActionPreference = 'Stop'
$share = 'C:\rsvault-test'
trap { "error=$_" | Set-Content "$share\result.txt"; shutdown.exe /s /t 5; exit 1 }
Copy-Item "$share\package.msi" "$env:TEMP\package.msi"
$msiexec = Start-Process msiexec.exe -Wait -PassThru -ArgumentList "/i `"$env:TEMP\package.msi`" /qn /l*v `"$env:TEMP\install.log`""
$service = Get-Service -Name rsvault -ErrorAction SilentlyContinue
$state = if ($service) { $service.Status } else { 'missing' }
Copy-Item "$env:TEMP\install.log" "$share\install.log"
@(
    "msiexec_exit=$($msiexec.ExitCode)"
    "service=$state"
    "vcruntime140=$(Test-Path "$env:SystemRoot\System32\vcruntime140.dll")"
) | Set-Content "$share\result.tmp"
Rename-Item "$share\result.tmp" 'result.txt'
shutdown.exe /s /t 5
'@

$config = Join-Path $work 'test.wsb'
Set-Content -LiteralPath $config -Encoding UTF8 -Value @"
<Configuration>
  <MappedFolders>
    <MappedFolder>
      <HostFolder>$([Security.SecurityElement]::Escape($work))</HostFolder>
      <SandboxFolder>C:\rsvault-test</SandboxFolder>
      <ReadOnly>false</ReadOnly>
    </MappedFolder>
  </MappedFolders>
  <LogonCommand>
    <Command>powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\rsvault-test\inner.ps1</Command>
  </LogonCommand>
</Configuration>
"@

Write-Host "sandbox work folder: $work"
$resultPath = Join-Path $work 'result.txt'
try {
    Start-Process -FilePath (Join-Path $env:SystemRoot 'System32\WindowsSandbox.exe') -ArgumentList "`"$config`""
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    while (-not (Test-Path -LiteralPath $resultPath)) {
        if ((Get-Date) -ge $deadline) { throw "no result from the sandbox after $TimeoutSeconds seconds" }
        Start-Sleep -Seconds 2
    }
    $result = @(Get-Content -LiteralPath $resultPath)
} finally {
    # None ran before the start above, so every one found now belongs to this run.
    # A guest that never reported has not shut down; ask the sandbox CLI to stop it.
    if (-not (Test-VmExit 60) -and (Get-Command wsb.exe -ErrorAction SilentlyContinue)) {
        foreach ($sandbox in (wsb.exe list --raw | ConvertFrom-Json).WindowsSandboxEnvironments) {
            wsb.exe stop --id $sandbox.Id
        }
    }
    if (-not (Test-VmExit 30)) { Write-Warning 'the sandbox VM is still running; close it or reboot' }
    Get-Process -Name $windowProcesses -ErrorAction SilentlyContinue | Stop-Process -Force
}

$result | Write-Host
if ($result -contains 'msiexec_exit=0' -and $result -contains 'service=Running') {
    Write-Host 'PASS'
    exit 0
}
Write-Host "FAIL: see $(Join-Path $work 'install.log')"
exit 1
