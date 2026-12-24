# Dot-sourced by run-elevated.ps1. Normal use with the installed build, as a member: the smoke test (two vaults on at
# once) and vaults made by the baseline build that the fixed build must still open. Uses $Exe and Format-Output.

function Select-FreeDriveLetter([string[]]$Used) {
    foreach ($code in [int][char]'Z'..[int][char]'D') {
        $letter = [string][char]$code
        # V: is never touched.
        if ($letter -ne 'V' -and $Used -notcontains $letter) { return $letter }
    }
    throw 'no free drive letter'
}

function Get-UsedDriveLetters {
    $used = @([IO.DriveInfo]::GetDrives() | ForEach-Object { $_.Name.Substring(0, 1) })
    if (Test-Path 'HKCU:\Network') { $used += @(Get-ChildItem 'HKCU:\Network' | ForEach-Object { $_.PSChildName.ToUpper() }) }
    return $used
}

function Get-VaultEnvironment([string]$Dir) {
    return "`$env:APPDATA = '$Dir\appdata'; `$env:USERPROFILE = '$Dir\home'; New-Item -ItemType Directory -Force -Path `$env:APPDATA, `$env:USERPROFILE | Out-Null"
}

# Runs the steps as the member until one does not print what it must. $null, or "<step>: <output>".
function Invoke-VaultSteps([pscredential]$Member, [scriptblock]$RunAs, [string]$Environment, [object[]]$Steps) {
    foreach ($step in $Steps) {
        $out = & $RunAs $Member ($Environment + "`n" + $step.Script)
        if ($out -notmatch [regex]::Escape($step.Expect)) { return "$($step.Name): $(Format-Output $out)" }
    }
    return $null
}

# The command lines of one test vault. $Vault: Name, Target (create's --mount or --drive part), Root (where it shows).
function Get-VaultSteps([hashtable]$Vault, [string]$Dir) {
    $name = $Vault.Name
    $pw = "'dummy-pass' | & '$Exe'"
    # Not Join-Path: it refuses a drive letter that is not there yet.
    $file = [IO.Path]::Combine($Vault.Root, "$name.txt")
    return @{
        Create = @{ Name = "$name create"; Script = "$pw create $name --size 8M --quick --path '$Dir\$name.rsv' $($Vault.Target) --password-stdin --json"; Expect = '"ok":true' }
        On = @{ Name = "$name on"; Script = "$pw on $name --password-stdin --json"; Expect = '"ok":true' }
        Write = @{ Name = "$name write"; Script = "[IO.File]::WriteAllText('$file', '$name-one'); 'WROTE'"; Expect = 'WROTE' }
        Read = @{ Name = "$name read"; Script = "[IO.File]::ReadAllText('$file')"; Expect = "$name-one" }
        StatusOn = @{ Name = "$name status on"; Script = "& '$Exe' status --json"; Expect = "`"name`":`"$name`",`"state`":`"on`"" }
        Off = @{ Name = "$name off"; Script = "& '$Exe' off $name --json"; Expect = '"ok":true' }
        StatusOff = @{ Name = "$name status off"; Script = "& '$Exe' status --json"; Expect = "`"name`":`"$name`",`"state`":`"off`"" }
        Delete = @{ Name = "$name delete"; Script = "$pw delete $name --yes --password-stdin --json"; Expect = '"ok":true' }
    }
}

function Invoke-SmokeTest([pscredential]$Member, [string]$WorkRoot, [scriptblock]$RunAs) {
    $dir = Join-Path $WorkRoot 'smoke'
    $environment = Get-VaultEnvironment $dir
    $vaults = @('smoke', 'smoketwo') | ForEach-Object {
        $mount = Join-Path $dir "mnt-$_"
        New-Item -ItemType Directory -Force -Path $mount | Out-Null
        Get-VaultSteps @{ Name = $_; Target = "--mount '$mount'"; Root = $mount } $dir
    }
    $one, $two = $vaults
    # Both are on from the second "on" to the first "off".
    $steps = @(
        $one.Create, $two.Create, $one.On, $two.On, $one.Write, $two.Write, $one.Read, $two.Read, $one.StatusOn, $two.StatusOn,
        $one.Off, $two.Read, $two.Off, $one.StatusOff, $two.StatusOff, $one.On, $one.Read, $one.Off, $one.Delete, $two.Delete
    )
    $failed = Invoke-VaultSteps $Member $RunAs $environment $steps
    if (-not $failed) { return 'PASS two vaults on at once: create, on, write+read, status, off, on again, re-read, off, delete' }
    # Leave nothing mounted: best-effort off and delete before reporting.
    foreach ($tail in $one.Off, $two.Off, $one.Delete, $two.Delete) {
        try { [void](& $RunAs $Member ($environment + "`n" + $tail.Script)) } catch { Write-Log "smoke cleanup step failed: $($_.Exception.Message)" }
    }
    return "FAIL $failed"
}

# 'Create' with the baseline build makes each vault, writes a file and turns it off; 'Open' with the fixed build reads it
# back. One vault shows as a folder, one as a drive letter.
function Invoke-OldVaultTest([ValidateSet('Create', 'Open')][string]$Phase, [pscredential]$Member, [string]$WorkRoot, [scriptblock]$RunAs, [string]$Letter) {
    $dir = Join-Path $WorkRoot 'oldvault'
    $mount = Join-Path $dir 'mnt'
    New-Item -ItemType Directory -Force -Path $mount | Out-Null
    $environment = Get-VaultEnvironment $dir
    $failures = @()
    foreach ($vault in @{ Name = 'oldfolder'; Target = "--mount '$mount'"; Root = $mount }, @{ Name = 'oldletter'; Target = "--drive $Letter"; Root = "$($Letter):\" }) {
        $v = Get-VaultSteps $vault $dir
        if ($Phase -eq 'Create') { $steps = @($v.Create, $v.On, $v.Write, $v.Read, $v.Off, $v.StatusOff) }
        else { $steps = @($v.On, $v.Read, $v.Off, $v.StatusOff, $v.Delete) }
        $failed = Invoke-VaultSteps $Member $RunAs $environment $steps
        if ($failed) {
            $failures += $failed
            try { [void](& $RunAs $Member ($environment + "`n" + $v.Off.Script)) } catch { Write-Log "old vault cleanup step failed: $($_.Exception.Message)" }
        }
    }
    if ($failures) { return "FAIL $($failures -join ' | ')" }
    if ($Phase -eq 'Create') { return "PASS made as a folder and as drive $($Letter):, written, off" }
    return "PASS the baseline's vaults opened as a folder and as drive $($Letter):, read back, off"
}
