# Install-time tasks the MSI runs as SYSTEM (deferred custom actions):
# install: verify the rsvault Users group and SID, add the installing user, restrict allowed-user to both. Without
# -UserSid (a repair, or an install run as SYSTEM) only the group is granted.
# uninstall: make sure the service and its log are gone and remove the rsvault Users group.
# The CA's PowerShell is 32-bit (SystemFolder is SysWOW64 in the x64 package), so use .NET SID classes and
# net.exe instead of the 64-bit-only LocalAccounts cmdlets.
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('install', 'uninstall')]
    [string]$Mode,
    [string]$GroupSid = '',
    [string]$UserSid = ''
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$GroupName = 'rsvault Users'
$MarkerName = 'allowed-user'
$ServiceName = 'rsvault'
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

function Get-LocalGroupNames {
    param([string]$Name)
    $output = & $NetExe localgroup $Name 2>&1
    if ($LASTEXITCODE -ne 0) {
        return @()
    }
    return @($output | ForEach-Object { "$_" })
}

function Install-Rsvault {
    Assert-Sid -Value $GroupSid -Name 'group SID'
    if ($UserSid) {
        Assert-Sid -Value $UserSid -Name 'installing user SID'
    }

    $marker = Join-Path $PSScriptRoot $MarkerName
    if (-not (Test-Path -LiteralPath $marker -PathType Leaf)) {
        throw "marker file $marker is missing"
    }

    if ((Get-LocalGroupNames -Name $GroupName).Count -eq 0) {
        throw "local group '$GroupName' was not created"
    }
    try {
        $actualSid = (New-Object System.Security.Principal.NTAccount($GroupName)).Translate(
            [System.Security.Principal.SecurityIdentifier]).Value
    } catch {
        throw "cannot resolve local group '$GroupName': $($_.Exception.Message)"
    }
    if ($actualSid -ne $GroupSid) {
        throw "local group '$GroupName' has SID $actualSid, expected $GroupSid"
    }

    if ($UserSid) {
        Add-InstallingUser
    }
    Set-MarkerAccess -Path $marker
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
    param([string]$Path)
    $sddl = "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;$GroupSid)"
    if ($UserSid) {
        $sddl += "(A;;FR;;;$UserSid)"
    }
    $security = New-Object System.Security.AccessControl.FileSecurity
    $security.SetSecurityDescriptorSddlForm($sddl, [System.Security.AccessControl.AccessControlSections]::Access)
    [System.IO.File]::SetAccessControl($Path, $security)
}

function Uninstall-Rsvault {
    $service = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
    if ($service) {
        Stop-Service -Name $ServiceName -Force -ErrorAction SilentlyContinue
        $sc = Join-Path $env:SystemRoot 'System32\sc.exe'
        & $sc delete $ServiceName | Out-Null
    }
    $logFile = Join-Path $PSScriptRoot 'service.log'
    if (Test-Path -LiteralPath $logFile) {
        Remove-Item -LiteralPath $logFile -Force
    }
    if ((Get-LocalGroupNames -Name $GroupName).Count -gt 0) {
        $deleteOutput = & $NetExe localgroup $GroupName /delete 2>&1
        if ($LASTEXITCODE -ne 0) {
            throw "net localgroup failed removing '${GroupName}': $($deleteOutput -join ' ')"
        }
    }
}

switch ($Mode) {
    'install' { Install-Rsvault }
    'uninstall' { Uninstall-Rsvault }
}
