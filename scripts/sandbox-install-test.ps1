# Installs an MSI in a throwaway Windows Sandbox and passes only if msiexec exits 0, the service runs and, in the
# same logon session, `rsvault` found on the machine PATH reaches it. A failed mount on `on` is reported, not fatal.
# The Start menu shortcut "Vault" must open a window that is still running after 10 s, with the virtual GPU off, and
# the uninstall must remove both. The folder with the service's log must be closed to all but SYSTEM and Administrators,
# hold a log once the service has turned a request down, and go with the uninstall.
# The sandbox is a clean Windows, so it catches runtime dependencies that a developer machine hides.
# -StandardUser launches the install and the `rsvault` steps as a new non-admin user, as a user who is not yet elevated
# does: actions that need admin but run as the caller then fail.
param(
    [Parameter(Mandatory)][string]$Msi,
    [switch]$StandardUser,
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
# test.ps1 is what the launching user does; inner.ps1 runs it as the sandbox admin or as a standard user.
# result.txt is renamed into place so the host never reads a half-written file.
# The guest shuts itself down: killing the host processes instead leaves the VM running.
Set-Content -LiteralPath (Join-Path $work 'test.ps1') -Encoding ASCII -Value @'
param([Parameter(Mandatory)][string]$Run, [string]$WaitFor)
$ErrorActionPreference = 'Stop'
trap { "error=$_" | Set-Content "$Run\result.tmp"; exit 1 }
# Another user's process can inherit the admin's TEMP, which it cannot write to.
$env:TEMP = $Run
$env:TMP = $Run
while ($WaitFor -and -not (Test-Path -LiteralPath $WaitFor)) { Start-Sleep -Seconds 1 }
$msiexec = Start-Process msiexec.exe -Wait -PassThru -ArgumentList "/i `"$env:TEMP\package.msi`" /qn /l*v `"$env:TEMP\install.log`""
$service = Get-Service -Name rsvault -ErrorAction SilentlyContinue
$state = if ($service) { $service.Status } else { 'missing' }

# This process started before the install, as a user's open session would: take only the new machine PATH.
# Its sign-in token cannot show the new group, so only the direct grant lets it through.
$env:Path = [Environment]::GetEnvironmentVariable('Path', 'Machine')
$vaultDir = "$env:TEMP\rsvault-try"
New-Item -ItemType Directory -Path $vaultDir | Out-Null
$env:APPDATA = $vaultDir
$env:USERPROFILE = $vaultDir

function Invoke-Rsvault([string]$Step, [string[]]$Arguments, [string]$Password) {
    # Windows PowerShell turns a native command's stderr into a terminating error under 'Stop'.
    $ErrorActionPreference = 'Continue'
    if (-not (Get-Command rsvault -CommandType Application -ErrorAction SilentlyContinue)) {
        return "$($Step)_exit=not_on_path"
    }
    $output = if ($Password) { $Password | & rsvault @Arguments 2>&1 } else { & rsvault @Arguments 2>&1 }
    "$($Step)_exit=$LASTEXITCODE"
    "$($Step)_output=$(@($output | ForEach-Object { "$_" }) -join ' ')"
}

$steps = @(
    Invoke-Rsvault status 'status', '--json'
    Invoke-Rsvault create 'create', 'try', '--size', '8M', '--quick', '--path', "$vaultDir\try.rsv", '--mount',
        "$vaultDir\try", '--password-stdin', '--json' 'dummy'
    # Without a registered vault, status answers from the registry alone; with one it asks the service.
    Invoke-Rsvault reach 'status', '--json'
    Invoke-Rsvault on 'on', 'try', '--password-stdin', '--json' 'dummy'
    Invoke-Rsvault off 'off', 'try', '--json'
)

# An admin reads the access list back; a standard user must not get in at all.
$private = Join-Path $env:ProgramFiles 'rsvault\service'
$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$closed = if ($admin) {
    $sections = [Security.AccessControl.AccessControlSections]::Access
    $sddl = [IO.Directory]::GetAccessControl($private, $sections).GetSecurityDescriptorSddlForm($sections)
    $sddl -match '^D:P(AI)?\(A;OICI;FA;;;SY\)\(A;OICI;FA;;;BA\)$' -and (Test-Path -LiteralPath "$private\service.log")
} else {
    try { [void][IO.Directory]::GetFileSystemEntries($private); $false } catch [UnauthorizedAccessException] { $true }
}
$steps += "service_folder_closed=$closed"
$steps += "public_log=$(Test-Path -LiteralPath (Join-Path $env:ProgramFiles 'rsvault\service.log'))"

$shortcut = Join-Path ([Environment]::GetFolderPath('CommonPrograms')) 'Vault.lnk'
$gui = Join-Path $env:ProgramFiles 'rsvault\rsvault-gui.exe'
$target = if (Test-Path -LiteralPath $shortcut) {
    (New-Object -ComObject WScript.Shell).CreateShortcut($shortcut).TargetPath
}
$steps += "shortcut_target=$($target -eq $gui)"
if (Test-Path -LiteralPath $gui) {
    # The window has no console: a redirected stderr is the only place it can say why it did not start.
    $window = Start-Process -FilePath $gui -PassThru -RedirectStandardError "$Run\gui.err"
    $null = $window.Handle
    Start-Sleep -Seconds 10
    if ($window.HasExited) {
        $steps += "gui=exited $($window.ExitCode)"
    } else {
        $steps += 'gui=running'
        Stop-Process -Id $window.Id
        $window.WaitForExit()
    }
    $steps += "gui_error=$(Get-Content -LiteralPath "$Run\gui.err")"
}

$msiexecRemove = Start-Process msiexec.exe -Wait -PassThru -ArgumentList "/x `"$Run\package.msi`" /qn /l*v `"$Run\uninstall.log`""
$steps += "uninstall_exit=$($msiexecRemove.ExitCode)"
$steps += "uninstall_left=$(@($gui, $shortcut, $private | Where-Object { Test-Path -LiteralPath $_ }) -join ' ')"
@(
    "launcher_admin=$admin"
    "msiexec_exit=$($msiexec.ExitCode)"
    "service=$state"
    "vcruntime140=$(Test-Path "$env:SystemRoot\System32\vcruntime140.dll")"
    "VerifiedAndReputablePolicyState=$((Get-ItemProperty HKLM:\SYSTEM\CurrentControlSet\Control\CI\Policy).VerifiedAndReputablePolicyState)"
    $steps
) | Set-Content "$Run\result.tmp"
'@

Set-Content -LiteralPath (Join-Path $work 'inner.ps1') -Encoding ASCII -Value @'
param([switch]$StandardUser)
$ErrorActionPreference = 'Stop'
$share = 'C:\rsvault-test'
trap { "error=$_" | Set-Content "$share\result.txt"; shutdown.exe /s /t 5; exit 1 }
$run = if ($StandardUser) { 'C:\rsvault-run' } else { $env:TEMP }
if ($StandardUser) {
    New-Item -ItemType Directory -Path $run | Out-Null
    icacls.exe $run /grant '*S-1-5-32-545:(OI)(CI)M' | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "icacls exit $LASTEXITCODE" }
}
# Smart App Control blocks the unsigned rsvault.exe: off in this sandbox only, to match a target PC that has it off.
reg.exe add HKLM\SYSTEM\CurrentControlSet\Control\CI\Policy /v VerifiedAndReputablePolicyState /t REG_DWORD /d 0 /f |
    Out-Null
if ($LASTEXITCODE -ne 0) { throw "reg add CI policy exit $LASTEXITCODE" }
CiTool.exe --refresh --json | Out-Null
if ($LASTEXITCODE -ne 0) { throw "CiTool exit $LASTEXITCODE" }
Copy-Item "$share\package.msi" "$run\package.msi"
Copy-Item "$share\test.ps1" "$run\test.ps1"

if ($StandardUser) {
    # A throwaway account in a throwaway sandbox.
    $name = 'standard'
    $password = 'Dummy-Pw0rd!'
    net.exe user $name $password /add | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "net user exit $LASTEXITCODE" }
    $credential = New-Object System.Management.Automation.PSCredential($name,
        (ConvertTo-SecureString $password -AsPlainText -Force))
    $sid = (New-Object System.Security.Principal.NTAccount($name)).Translate(
        [System.Security.Principal.SecurityIdentifier]).Value
    $user = Start-Process powershell.exe -Credential $credential -LoadUserProfile -WorkingDirectory $run -PassThru `
        -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File $run\test.ps1 -Run $run -WaitFor $run\go"
    # AlwaysInstallElevated stands in for the UAC prompt: immediate custom actions still run as the user, deferred
    # ones as SYSTEM. It needs the machine value and the user's, whose hive is loaded only while the user runs.
    foreach ($hive in 'HKLM', "HKU\$sid") {
        reg.exe add "$hive\SOFTWARE\Policies\Microsoft\Windows\Installer" /v AlwaysInstallElevated /t REG_DWORD /d 1 /f |
            Out-Null
        if ($LASTEXITCODE -ne 0) { throw "reg add $hive exit $LASTEXITCODE" }
    }
    New-Item -ItemType File -Path "$run\go" | Out-Null
    $user.WaitForExit()
} else {
    & "$run\test.ps1" -Run $run
}

foreach ($log in 'install.log', 'uninstall.log') {
    if (Test-Path -LiteralPath "$run\$log") { Copy-Item "$run\$log" "$share\$log" }
}
Copy-Item "$run\result.tmp" "$share\result.tmp"
Rename-Item "$share\result.tmp" 'result.txt'
shutdown.exe /s /t 5
'@

$config = Join-Path $work 'test.wsb'
Set-Content -LiteralPath $config -Encoding UTF8 -Value @"
<Configuration>
  <vGPU>Disable</vGPU>
  <MappedFolders>
    <MappedFolder>
      <HostFolder>$([Security.SecurityElement]::Escape($work))</HostFolder>
      <SandboxFolder>C:\rsvault-test</SandboxFolder>
      <ReadOnly>false</ReadOnly>
    </MappedFolder>
  </MappedFolders>
  <LogonCommand>
    <Command>powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\rsvault-test\inner.ps1$(if ($StandardUser) { ' -StandardUser' })</Command>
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
$installed = $result -contains 'msiexec_exit=0' -and $result -contains 'service=Running'
# `status` exits 0 even when the service is out of reach, so the vault must read `off`, not `unknown`.
$reached = $result -contains 'status_exit=0' -and $result -contains 'create_exit=0' -and
    [bool]($result -match '^reach_output=.*"state":"off"')
$mounted = $result -contains 'on_exit=0' -and $result -contains 'off_exit=0'
# The sandbox may lack what the iSCSI mount needs. Every other `on` failure has another exit code or text.
$mountUnsupported = $result -contains 'on_exit=1' -and
    [bool]($result -match '^on_output=.*(MSiSCSI|iSCSI|MSFT_|WMI|no disk appeared)')
$window = $result -contains 'shortcut_target=True' -and $result -contains 'gui=running'
$private = $result -contains 'service_folder_closed=True' -and $result -contains 'public_log=False'
$removed = $result -contains 'uninstall_exit=0' -and $result -contains 'uninstall_left='
if ($installed -and $reached -and ($mounted -or $mountUnsupported) -and $window -and $private -and $removed) {
    if ($mountUnsupported) { Write-Warning 'the sandbox could not mount the vault; on and off are not proven' }
    Write-Host 'PASS'
    exit 0
}
Write-Host "FAIL: see the logs in $work"
exit 1
