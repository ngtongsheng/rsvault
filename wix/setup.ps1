# Install-time tasks the MSI runs as SYSTEM (deferred custom actions):
# install: create the vvault Users group if absent, add the installing user, restrict allowed-user to both and grant
# both in the service command line, make the folder for the service's own files, have the service start again after a crash, and remove what rsvault left. Without -UserSid (a repair, or an install run as SYSTEM) only the group is granted.
# uninstall: make sure the service and its folder are gone and remove the vvault Users group.
# The CA's PowerShell is 32-bit (SystemFolder is SysWOW64 in the x64 package), so use .NET SID classes and
# net.exe instead of the 64-bit-only LocalAccounts cmdlets.
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('install', 'uninstall')]
    [string]$Mode,
    [string]$UserSid = ''
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$GroupName = 'vvault Users'
$MarkerName = 'allowed-user'
$ServiceName = 'vvault'
$PrivateFolder = Join-Path $PSScriptRoot 'service'
# The product's name up to v0.3.1.
$OldGroupName = 'rsvault Users'
# This PowerShell is 32-bit, where ProgramFiles is the x86 folder.
$OldFolder = Join-Path $env:ProgramW6432 'rsvault'
$SidPattern = '^S-1-\d{1,10}(?:-\d{1,10}){1,15}$'
$NetExe = Join-Path $env:SystemRoot 'System32\net.exe'

function Assert-Sid {
    param([string]$Value, [string]$Name)
    if ($Value -notmatch $SidPattern) {
        throw "$Name is not a valid SID: '$Value'"
    }
}

function Get-AccountName {
    param([string]$Sid)
    try {
        $identifier = New-Object System.Security.Principal.SecurityIdentifier($Sid)
        return $identifier.Translate([System.Security.Principal.NTAccount]).Value
    } catch {
        return $null
    }
}

# $null when the group does not exist. The computer name keeps a domain group of the same name out.
function Get-LocalGroupSid {
    param([string]$Name)
    $account = New-Object System.Security.Principal.NTAccount("$env:COMPUTERNAME\$Name")
    try {
        return $account.Translate([System.Security.Principal.SecurityIdentifier]).Value
    } catch [System.Security.Principal.IdentityNotMappedException] {
        return $null
    }
}

function New-VaultGroup {
    $createOutput = & $NetExe localgroup $GroupName /add 2>&1
    if ($LASTEXITCODE -ne 0) {
        throw "net localgroup failed creating '${GroupName}': $($createOutput -join ' ')"
    }
    $sid = Get-LocalGroupSid -Name $GroupName
    if (-not $sid) {
        throw "local group '$GroupName' was not created"
    }
    return $sid
}

function Remove-LocalGroupIfPresent {
    param([string]$Name)
    if (Get-LocalGroupSid -Name $Name) {
        $deleteOutput = & $NetExe localgroup $Name /delete 2>&1
        if ($LASTEXITCODE -ne 0) {
            throw "net localgroup failed removing '${Name}': $($deleteOutput -join ' ')"
        }
    }
}

function Get-LocalGroupNames {
    param([string]$Name)
    $output = & $NetExe localgroup $Name 2>&1
    if ($LASTEXITCODE -ne 0) {
        return @()
    }
    return @($output | ForEach-Object { "$_" })
}

function Install-Vvault {
    if ($UserSid) {
        Assert-Sid -Value $UserSid -Name 'installing user SID'
    }

    $marker = Join-Path $PSScriptRoot $MarkerName
    if (-not (Test-Path -LiteralPath $marker -PathType Leaf)) {
        throw "marker file $marker is missing"
    }

    $groupSid = Get-LocalGroupSid -Name $GroupName
    if (-not $groupSid) {
        $groupSid = New-VaultGroup
    }
    Assert-Sid -Value $groupSid -Name 'group SID'

    if ($UserSid) {
        Add-InstallingUser
    }
    Set-MarkerAccess -Path $marker -GroupSid $groupSid
    Set-PrivateFolder
    Set-ServiceCommandLine -GroupSid $groupSid
    Set-ServiceRestart
    Remove-RsvaultLeftovers
}

# The upgrade has removed the rsvault product by now, but an uninstall that is part of an upgrade skips its own
# clean-up: it keeps the group and the service's files, which vvault does not use. Other files in the folder stay.
function Remove-RsvaultLeftovers {
    Remove-LocalGroupIfPresent -Name $OldGroupName
    foreach ($name in 'service', 'service.log') {
        $path = Join-Path $OldFolder $name
        if (Test-Path -LiteralPath $path) {
            Remove-Item -LiteralPath $path -Recurse -Force
        }
    }
    if ((Test-Path -LiteralPath $OldFolder) -and -not (Get-ChildItem -LiteralPath $OldFolder -Force)) {
        Remove-Item -LiteralPath $OldFolder -Force
    }
}

function Add-InstallingUser {
    $account = Get-AccountName -Sid $UserSid
    if (-not $account) {
        throw "cannot resolve the installing user SID $UserSid"
    }
    $leaf = ($account -split '\\')[-1]
    $names = Get-LocalGroupNames -Name $GroupName
    $already = $false
    foreach ($line in $names) {
        $trimmed = $line.Trim()
        if ($trimmed -ieq $leaf -or $trimmed -ieq $account) {
            $already = $true
            break
        }
    }
    if (-not $already) {
        $addOutput = & $NetExe localgroup $GroupName $account /add 2>&1
        if ($LASTEXITCODE -ne 0) {
            throw "net localgroup failed adding ${account}: $($addOutput -join ' ')"
        }
    }
}

# Replaces the whole access list in one step, so no entry of an earlier installing user survives.
function Set-MarkerAccess {
    param([string]$Path, [string]$GroupSid)
    $sddl = "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;$GroupSid)"
    if ($UserSid) {
        $sddl += "(A;;FR;;;$UserSid)"
    }
    $security = New-Object System.Security.AccessControl.FileSecurity
    $security.SetSecurityDescriptorSddlForm($sddl, [System.Security.AccessControl.AccessControlSections]::Access)
    [System.IO.File]::SetAccessControl($Path, $security)
}

# The log and the portal list, for SYSTEM and Administrators only. Created with its access list in one step; a folder that
# is there already gets the same list again.
function Set-PrivateFolder {
    $security = New-Object System.Security.AccessControl.DirectorySecurity
    $security.SetSecurityDescriptorSddlForm('D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)', [System.Security.AccessControl.AccessControlSections]::Access)
    if (Test-Path -LiteralPath $PrivateFolder -PathType Container) {
        [System.IO.Directory]::SetAccessControl($PrivateFolder, $security)
    } else {
        [void][System.IO.Directory]::CreateDirectory($PrivateFolder, $security)
    }
    Remove-PublicLog
}

# Up to v0.3.0 the log was in the install folder, where every account can read it.
function Remove-PublicLog {
    $logFile = Join-Path $PSScriptRoot 'service.log'
    if (Test-Path -LiteralPath $logFile) {
        Remove-Item -LiteralPath $logFile -Force
    }
}

# Through the service manager, which starts the service from its cached configuration, not from the registry.
function Set-ServiceCommandLine {
    param([string]$GroupSid)
    $commandLine = "`"$(Join-Path $PSScriptRoot 'vvault.exe')`" service --group-sid $GroupSid"
    if ($UserSid) {
        $commandLine += " --user-sid $UserSid"
    }
    $service = Get-CimInstance -ClassName Win32_Service -Filter "Name='$ServiceName'"
    if (-not $service) {
        throw "service $ServiceName is not installed"
    }
    $result = Invoke-CimMethod -InputObject $service -MethodName Change -Arguments @{ PathName = $commandLine }
    if ($result.ReturnValue -ne 0) {
        throw "cannot set the $ServiceName command line: Win32_Service.Change returned $($result.ReturnValue)"
    }
}

# After a crash it starts again and puts back the settings of Windows that it had changed.
function Set-ServiceRestart {
    $sc = Join-Path $env:SystemRoot 'System32\sc.exe'
    $output = & $sc failure $ServiceName reset= 86400 actions= restart/10000
    if ($LASTEXITCODE -ne 0) {
        throw "sc failure ${ServiceName}: $($output -join ' ')"
    }
}

function Uninstall-Vvault {
    $service = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
    if ($service) {
        Stop-Service -Name $ServiceName -Force -ErrorAction SilentlyContinue
        $sc = Join-Path $env:SystemRoot 'System32\sc.exe'
        & $sc delete $ServiceName | Out-Null
    }
    Remove-PublicLog
    if (Test-Path -LiteralPath $PrivateFolder) {
        Remove-Item -LiteralPath $PrivateFolder -Recurse -Force
    }
    Remove-LocalGroupIfPresent -Name $GroupName
}

switch ($Mode) {
    'install' { Install-Vvault }
    'uninstall' { Uninstall-Vvault }
}
