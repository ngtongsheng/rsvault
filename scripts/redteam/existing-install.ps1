# Dot-sourced by run-elevated.ps1. The vvault that was installed before a run: whether it may be removed, what is
# remembered about it, and putting the baseline build back. Uses $GroupName, Write-Log and Install-Build of the runner.
# The vault list and the vault files are never read or changed.

function Get-VvaultProductCodes([string]$DisplayName = 'vvault') {
    $keys = @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall')
    $codes = @()
    foreach ($key in $keys) {
        if (-not (Test-Path -LiteralPath $key)) { continue }
        foreach ($item in Get-ChildItem -LiteralPath $key) {
            if ($item.PSChildName -notmatch '^\{[0-9A-Fa-f-]{36}\}$') { continue }
            $name = (Get-ItemProperty -LiteralPath $item.PSPath -ErrorAction SilentlyContinue).DisplayName
            if ($name -eq $DisplayName) { $codes += $item.PSChildName }
        }
    }
    return $codes
}

# An iSCSI session or a disk of vvault: each means that a vault is on. Errors stop the caller.
function Get-VaultsOn {
    $found = @()
    $initiator = Get-Service -Name 'MSiSCSI' -ErrorAction SilentlyContinue
    if ($initiator -and $initiator.Status -eq 'Running') {
        $found += @(Get-IscsiSession -ErrorAction Stop | Where-Object { $_.TargetNodeAddress -like 'iqn.2026-12.local.vvault:*' } |
            ForEach-Object { 'iSCSI session' })
    }
    $found += @(Get-Disk -ErrorAction Stop | Where-Object { $_.BusType -eq 'iSCSI' -and $_.FriendlyName -like 'VVAULT*' } |
        ForEach-Object { "disk $($_.Number)" })
    return $found
}

# $true: an install to remove for the run and put back after it. $false: none. Throws when the run must not start.
function Test-ExistingInstall {
    param([string[]]$ProductCodes, [bool]$ServiceExists, [bool]$GroupExists, [string[]]$VaultsOn, [bool]$BaselinePresent, [bool]$WindowOpen, [bool]$OldInstalled)
    # Installing a test build would remove it (same UpgradeCode), and the run cannot put it back.
    if ($OldInstalled) { throw 'rsvault 0.3.1 is installed; install vvault over it or uninstall it, then rerun' }
    if (-not $ProductCodes) {
        if ($ServiceExists) { throw 'service vvault exists but no installed program named vvault; this run only removes an MSI install' }
        if ($GroupExists) { throw "group $GroupName exists without an install; remove it, then rerun" }
        return $false
    }
    if ($VaultsOn) { throw "turn every vault off first ($($VaultsOn -join ', '))" }
    if ($WindowOpen) { throw 'close the Vault window first' }
    if (-not $BaselinePresent) { throw 'vvault is installed and the baseline MSI to put back is missing' }
    return $true
}

function Save-RestoreState([string]$Path, [bool]$Restore, [string]$Baseline, [string[]]$Members) {
    $state = @{ restore = $Restore; baseline = $Baseline; members = @($Members | Where-Object { $_ }) }
    [IO.File]::WriteAllText($Path, (ConvertTo-Json -InputObject $state), (New-Object Text.UTF8Encoding($false)))
}

# $null when no run left one behind.
function Read-RestoreState([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path)) { return $null }
    $state = Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json
    $members = @($state.members | Where-Object { $_ })
    if ($state.restore -isnot [bool] -or -not $state.baseline -or @($members | Where-Object { $_ -notmatch '^S-1(-\d+)+$' })) {
        throw "$Path is damaged; install the released vvault by hand, then delete the file"
    }
    return [pscustomobject]@{ Restore = $state.restore; Baseline = [string]$state.baseline; Members = [string[]]$members }
}

function Get-GroupMemberSids {
    return @(Get-LocalGroupMember -Name $GroupName | ForEach-Object { $_.SID.Value })
}

function Select-MissingMembers([string[]]$Wanted, [string[]]$Present) {
    return @($Wanted | Where-Object { $_ -and $Present -notcontains $_ })
}

function Uninstall-Products {
    foreach ($code in Get-VvaultProductCodes) {
        $logFile = Join-Path $env:TEMP 'vvault-redteam-existing-uninstall.log'
        $exit = Invoke-Msiexec @('/x', $code, '/qn', '/l*v', ('"' + $logFile + '"'))
        if ($exit -ne 0) { throw "uninstall of $code failed with exit $exit; see $logFile" }
        Write-Log "uninstalled the installed vvault ($code)"
    }
    Wait-InstallGone 'installed'
}

# Installs the baseline build in place of whatever is there and gives the group its members back.
function Restore-Install($State) {
    if (-not (Test-Path -LiteralPath $State.Baseline -PathType Leaf)) { throw "MSI not found: $($State.Baseline)" }
    if (@(Get-VvaultProductCodes).Count -gt 0) {
        $on = @(Get-VaultsOn)
        if ($on) { throw "turn every vault off first ($($on -join ', '))" }
        Uninstall-Products
    }
    Install-Build $State.Baseline 'restore'
    $script:InstallAttempted = $false
    $lost = @()
    foreach ($sid in Select-MissingMembers $State.Members (Get-GroupMemberSids)) {
        try { Add-LocalGroupMember -Group $GroupName -Member $sid -ErrorAction Stop } catch { $lost += "$sid ($($_.Exception.Message))" }
    }
    if ($lost) { throw "vvault is installed again, but these could not be added back to $($GroupName): $($lost -join '; ')" }
    Write-Log "restored: the baseline build is installed, its service runs, $($State.Members.Count) group member(s) checked"
}
