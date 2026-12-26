# Elevated red-team run for vvault. Owner starts this in an elevated Windows PowerShell 5.1 window; see docs/redteam.md
# (## Elevated run). For each build (baseline, then fixed) it installs the MSI, creates throwaway local accounts, runs every
# scripts/redteam/cases/RT-*.ps1 and uninstalls. The baseline must show VULNERABLE; the fixed build must match each case's
# "# Expect:" header, pass a member smoke test and open vaults that the baseline made. A vvault that was installed before
# the run is removed for it (only with every vault off) and the baseline MSI is installed again at the end.
# Log: %TEMP%\vvault-redteam.log (new each run), last line "done" on success.
#   -SelfTest  needs no elevation: parses cases, checks headers, compiles their C#, exercises the RunAs plumbing and the
#              decisions about an existing install.
#   -Cleanup   removes what a run that did not finish left: vvrt-* accounts, vvault-redteam-* folders, the test build,
#              and installs the baseline MSI if there was an install before that run.
param(
    [string]$BaselineMsi = 'target\redteam\baseline.msi',
    [string]$FixedMsi = '',
    [switch]$SelfTest,
    [switch]$Cleanup
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$RepoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$CasesDir = Join-Path $PSScriptRoot 'cases'
. (Join-Path $PSScriptRoot 'existing-install.ps1')
. (Join-Path $PSScriptRoot 'vault-tests.ps1')

function Get-PackageMsi([string]$CargoToml) {
    if ($CargoToml -notmatch '(?m)^version\s*=\s*"([^"]+)"') { throw 'cannot read the package version from Cargo.toml' }
    return "target\wix\vvault-$($Matches[1])-x86_64.msi"
}

if (-not $FixedMsi) { $FixedMsi = Get-PackageMsi (Get-Content -LiteralPath (Join-Path $RepoRoot 'Cargo.toml') -Raw) }
foreach ($name in 'BaselineMsi', 'FixedMsi') {
    $value = Get-Variable -Name $name -ValueOnly
    if (-not [IO.Path]::IsPathRooted($value)) { $value = Join-Path $RepoRoot $value }
    Set-Variable -Name $name -Value ([IO.Path]::GetFullPath($value))
}

$InstallDir = Join-Path $env:ProgramFiles 'vvault'
$Exe = Join-Path $InstallDir 'vvault.exe'
$GroupName = 'vvault Users'
$AccountPrefix = 'vvrt-'
$TempBase = Join-Path $env:SystemRoot 'Temp'
$WorkRootPrefix = 'vvault-redteam-'
$UsersSid = 'S-1-5-32-545'
if ($SelfTest) { $LogName = 'vvault-redteam-selftest.log' }
elseif ($Cleanup) { $LogName = 'vvault-redteam-cleanup.log' }
else { $LogName = 'vvault-redteam.log' }
$LogPath = Join-Path $env:TEMP $LogName
# Next to the log: says that a run is under way and what it has to put back.
$RestorePath = Join-Path $env:TEMP 'vvault-redteam-restore.json'

# What this run created, so the finally block removes exactly that.
$script:CreatedAccounts = @()
$script:WorkRoot = $null
$script:InstallAttempted = $false

function Write-Log([string]$Text) {
    $line = '[{0:yyyy-MM-dd HH:mm:ss}] {1}' -f (Get-Date), $Text
    Write-Host $line
    # Not Add-Content, which fails while somebody reads the log.
    $bytes = [Text.Encoding]::UTF8.GetBytes("$line`r`n")
    $file = [IO.File]::Open($LogPath, 'Append', 'Write', 'ReadWrite')
    try { $file.Write($bytes, 0, $bytes.Length) } finally { $file.Close() }
}

function Wait-Until {
    param([scriptblock]$Condition, [int]$Seconds = 30)
    $deadline = (Get-Date).AddSeconds($Seconds)
    while ($true) {
        if (& $Condition) { return $true }
        if ((Get-Date) -ge $deadline) { return $false }
        Start-Sleep -Milliseconds 500
    }
}

function Test-Elevated {
    $principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function New-RandomPassword {
    $rng = New-Object Security.Cryptography.RNGCryptoServiceProvider
    $bytes = New-Object byte[] 24
    $rng.GetBytes($bytes)
    $alphabet = 'abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789'
    $chars = $bytes | ForEach-Object { $alphabet[$_ % $alphabet.Length] }
    # Fixed suffix guarantees the complexity rules (upper, lower, digit, symbol) whatever the random part holds.
    return (-join $chars) + 'aZ3!'
}

# ---- cases -------------------------------------------------------------------------------------------------------

function Get-CaseInfo([string]$Path) {
    $head = @(Get-Content -LiteralPath $Path -TotalCount 12)
    $finding = $null; $expect = $null; $members = $null; $outsiders = $null
    foreach ($line in $head) {
        if ($line -match '^#\s*Finding:\s*(RT-\d+)\s*$') { $finding = $Matches[1] }
        elseif ($line -match '^#\s*Accounts:\s*members=(\d+)\s+outsiders=(\d+)\s*$') { $members = [int]$Matches[1]; $outsiders = [int]$Matches[2] }
        elseif ($line -match '^#\s*Expect:\s*(SAFE|VULNERABLE)\s*$') { $expect = $Matches[1] }
    }
    $problems = @()
    $leaf = Split-Path -Leaf $Path
    if (-not $finding) { $problems += 'missing "# Finding: RT-NN" header' }
    elseif (-not $leaf.StartsWith($finding + '-', [StringComparison]::Ordinal)) { $problems += "Finding $finding does not match the file name" }
    if ($null -eq $members) { $problems += 'missing "# Accounts: members=<n> outsiders=<n>" header' }
    if (-not $expect) { $problems += 'missing "# Expect: SAFE|VULNERABLE" header' }
    return [pscustomobject]@{
        Path = $Path; Name = $finding; Expect = $expect; Members = $members; Outsiders = $outsiders; Problems = $problems
    }
}

function Get-Cases {
    return @(Get-ChildItem -LiteralPath $CasesDir -Filter 'RT-*.ps1' -File | Sort-Object Name | ForEach-Object { Get-CaseInfo $_.FullName })
}

function Resolve-StringValue($Ast, $Scope) {
    if ($Ast -is [Management.Automation.Language.StringConstantExpressionAst]) { return $Ast.Value }
    if ($Ast -is [Management.Automation.Language.VariableExpressionAst]) {
        $assign = $Scope.FindAll({
            param($n)
            $n -is [Management.Automation.Language.AssignmentStatementAst] -and
            $n.Left -is [Management.Automation.Language.VariableExpressionAst] -and
            $n.Left.VariablePath.UserPath -eq $Ast.VariablePath.UserPath
        }, $true) | Select-Object -First 1
        if ($assign) {
            $right = $assign.Right
            if ($right -is [Management.Automation.Language.CommandExpressionAst]) { $right = $right.Expression }
            if ($right -is [Management.Automation.Language.StringConstantExpressionAst]) { return $right.Value }
        }
    }
    return $null
}

# Compiles every Add-Type in a script, including those inside string literals the case sends to RunAs.
function Test-AddTypeCompiles($Ast, [string]$Label) {
    $count = 0
    $commands = $Ast.FindAll({ param($n) $n -is [Management.Automation.Language.CommandAst] -and $n.GetCommandName() -eq 'Add-Type' }, $true)
    foreach ($command in $commands) {
        $elements = @($command.CommandElements)
        for ($i = 0; $i -lt $elements.Count; $i++) {
            $element = $elements[$i]
            if ($element -isnot [Management.Automation.Language.CommandParameterAst]) { continue }
            if ($element.ParameterName -notin 'TypeDefinition', 'MemberDefinition') { continue }
            $valueAst = $element.Argument
            if (-not $valueAst -and ($i + 1) -lt $elements.Count) { $valueAst = $elements[$i + 1] }
            $code = Resolve-StringValue $valueAst $Ast
            if (-not $code) { throw "$($Label): cannot resolve the C# passed to Add-Type -$($element.ParameterName)" }
            if ($element.ParameterName -eq 'TypeDefinition') {
                Add-Type -TypeDefinition $code -ErrorAction Stop
            } else {
                Add-Type -Namespace 'RedteamSelfTest' -Name ('M' + [Guid]::NewGuid().ToString('N')) -MemberDefinition $code -ErrorAction Stop
            }
            $count++
        }
    }
    $strings = $Ast.FindAll({ param($n) $n -is [Management.Automation.Language.StringConstantExpressionAst] -and $n.Value -match 'Add-Type' -and $n.Value.Length -gt 20 }, $true)
    foreach ($string in $strings) {
        $tokens = $null; $errors = $null
        $inner = [Management.Automation.Language.Parser]::ParseInput($string.Value, [ref]$tokens, [ref]$errors)
        if ($errors.Count -gt 0) { throw "$($Label): embedded script does not parse: $($errors[0].Message)" }
        $count += Test-AddTypeCompiles $inner $Label
    }
    return $count
}

# ---- running as another account ---------------------------------------------------------------------------------

# Runs a script as $Credential ($null: the current account) and returns its stdout. The script goes to a file because
# CreateProcessWithLogonW caps the command line at 1024 characters. No profile is loaded; APPDATA, USERPROFILE, TEMP
# and TMP point at a per-account folder inside the work root.
function Invoke-AsAccount {
    param($Credential, [string]$ScriptText, [string]$WorkRoot, [int]$TimeoutSeconds = 240)
    $tag = 'self'
    if ($null -ne $Credential) { $tag = $Credential.UserName }
    $acct = Join-Path $WorkRoot "acct\$tag"
    $scriptDir = Join-Path $WorkRoot 'scripts'
    $dirs = @{ appdata = (Join-Path $acct 'appdata'); local = (Join-Path $acct 'local'); temp = (Join-Path $acct 'temp') }
    foreach ($dir in @($dirs.Values) + $scriptDir) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }
    $scriptPath = Join-Path $scriptDir ([Guid]::NewGuid().ToString('N') + '.ps1')
    [IO.File]::WriteAllText($scriptPath, "`$ProgressPreference = 'SilentlyContinue'`r`n" + $ScriptText, (New-Object Text.UTF8Encoding($true)))

    $psi = New-Object Diagnostics.ProcessStartInfo
    $psi.FileName = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $psi.Arguments = '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + $scriptPath + '"'
    $psi.WorkingDirectory = $WorkRoot
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardInput = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    if ($null -ne $Credential) {
        $psi.UserName = $Credential.UserName
        $psi.Domain = '.'
        $psi.Password = $Credential.Password
        $psi.LoadUserProfile = $false
    }
    $psi.EnvironmentVariables['APPDATA'] = $dirs.appdata
    $psi.EnvironmentVariables['LOCALAPPDATA'] = $dirs.local
    $psi.EnvironmentVariables['USERPROFILE'] = $acct
    $psi.EnvironmentVariables['TEMP'] = $dirs.temp
    $psi.EnvironmentVariables['TMP'] = $dirs.temp

    $proc = New-Object Diagnostics.Process
    $proc.StartInfo = $psi
    [void]$proc.Start()
    $proc.StandardInput.Close()
    $outTask = $proc.StandardOutput.ReadToEndAsync()
    $errTask = $proc.StandardError.ReadToEndAsync()
    if (-not $proc.WaitForExit($TimeoutSeconds * 1000)) {
        & taskkill.exe /T /F /PID $proc.Id | Out-Null
        return "RUNAS-TIMEOUT after $($TimeoutSeconds)s"
    }
    $proc.WaitForExit()
    $text = $outTask.Result.TrimEnd()
    $stderr = $errTask.Result.Trim()
    if ($proc.ExitCode -ne 0 -or $stderr) {
        if ($stderr.Length -gt 400) { $stderr = $stderr.Substring(0, 400) }
        $text = ($text + "`n[exit $($proc.ExitCode)] $stderr").Trim()
    }
    return $text
}

function New-RunAs([string]$WorkRoot) {
    return { param($Credential, $ScriptText) Invoke-AsAccount -Credential $Credential -ScriptText $ScriptText -WorkRoot $WorkRoot }.GetNewClosure()
}

# ---- self test ---------------------------------------------------------------------------------------------------

function Invoke-SelfTest {
    $failures = @()
    if ($PSVersionTable.PSVersion.Major -ne 5) { $failures += "needs Windows PowerShell 5.1, running $($PSVersionTable.PSVersion)" }
    if (-not [Environment]::Is64BitProcess) { $failures += 'needs 64-bit PowerShell' }

    $cases = Get-Cases
    if ($cases.Count -eq 0) { Write-Log 'selftest: no cases found; only the smoke test will run' }
    foreach ($case in $cases) {
        $leaf = Split-Path -Leaf $case.Path
        $tokens = $null; $errors = $null
        $ast = [Management.Automation.Language.Parser]::ParseFile($case.Path, [ref]$tokens, [ref]$errors)
        if ($errors.Count -gt 0) { $failures += "$leaf does not parse: $($errors[0].Message)"; continue }
        $params = @()
        if ($ast.ParamBlock) { $params = @($ast.ParamBlock.Parameters | ForEach-Object { $_.Name.VariablePath.UserPath }) }
        if ($params -notcontains 'Rig') { $failures += "$leaf has no param([hashtable]`$Rig)" }
        foreach ($problem in $case.Problems) { $failures += "$($leaf): $problem" }
        try {
            $compiled = Test-AddTypeCompiles $ast $leaf
            Write-Log "selftest: $leaf parses, headers ok ($($case.Name) members=$($case.Members) outsiders=$($case.Outsiders) expect=$($case.Expect)), $compiled C# block(s) compiled"
        } catch {
            $failures += "$leaf C# does not compile: $($_.Exception.Message)"
        }
    }

    # What the cases share. The accounts compile the C# themselves.
    foreach ($file in Get-ChildItem -LiteralPath $CasesDir -File | Where-Object { $_.Name -notlike 'RT-*' }) {
        try {
            if ($file.Extension -eq '.cs') { Add-Type -Path $file.FullName -ErrorAction Stop }
            else {
                $tokens = $null; $errors = $null
                [void][Management.Automation.Language.Parser]::ParseFile($file.FullName, [ref]$tokens, [ref]$errors)
                if ($errors.Count -gt 0) { throw $errors[0].Message }
            }
            Write-Log "selftest: $($file.Name) ok"
        } catch {
            $failures += "$($file.Name): $($_.Exception.Message)"
        }
    }

    $root = Join-Path $env:TEMP ($WorkRootPrefix + 'selftest-' + [Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $root | Out-Null
    try {
        $runAs = New-RunAs $root
        $out = & $runAs $null ('$env:APPDATA; $env:USERPROFILE; $env:TEMP; "marker-" + (1+2)')
        $lines = @($out -split "\r?\n")
        $expected = @((Join-Path $root 'acct\self\appdata'), (Join-Path $root 'acct\self'), (Join-Path $root 'acct\self\temp'), 'marker-3')
        if (($lines -join '|') -ne ($expected -join '|')) { $failures += "RunAs plumbing returned: $out" } else { Write-Log 'selftest: RunAs plumbing ok (stdout, per-account env)' }
        $bad = & $runAs $null 'exit 7'
        if ($bad -notmatch '\[exit 7\]') { $failures += "RunAs did not report a non-zero exit: $bad" }
    } catch {
        $failures += "RunAs plumbing threw: $($_.Exception.Message)"
    } finally {
        Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue
    }

    $password = New-RandomPassword
    if ($password.Length -lt 24 -or $password -cnotmatch '[a-z]' -or $password -cnotmatch '[A-Z]' -or $password -notmatch '\d' -or $password -notmatch '[^a-zA-Z0-9]') {
        $failures += 'random password fails the complexity shape'
    }

    $failures += @(Test-RunnerDecisions)

    foreach ($failure in $failures) { Write-Log "selftest FAILED: $failure" }
    if ($failures.Count -eq 0) { Write-Log 'selftest: all checks passed'; return 0 }
    return 1
}

# The decisions about an existing install and about drive letters, on made-up machine states.
function Test-RunnerDecisions {
    $failures = @()
    $present = @{ ProductCodes = @('{00000000-0000-0000-0000-000000000000}'); ServiceExists = $true; GroupExists = $true; VaultsOn = @(); BaselinePresent = $true; WindowOpen = $false }
    $absent = @{ ProductCodes = @(); ServiceExists = $false; GroupExists = $false; VaultsOn = @(); BaselinePresent = $true; WindowOpen = $false }
    $states = @(
        @{ Name = 'install present'; Base = $present; Change = @{}; Want = 'True' },
        @{ Name = 'no install'; Base = $absent; Change = @{}; Want = 'False' },
        @{ Name = 'old install'; Base = $absent; Change = @{ OldInstalled = $true }; Want = 'rsvault 0.3.1 is installed' },
        @{ Name = 'vault on'; Base = $present; Change = @{ VaultsOn = @('iSCSI session') }; Want = 'turn every vault off first' },
        @{ Name = 'missing baseline'; Base = $present; Change = @{ BaselinePresent = $false }; Want = 'baseline MSI to put back is missing' },
        @{ Name = 'window open'; Base = $present; Change = @{ WindowOpen = $true }; Want = 'close the Vault window' },
        @{ Name = 'service without install'; Base = $absent; Change = @{ ServiceExists = $true }; Want = 'only removes an MSI install' },
        @{ Name = 'group without install'; Base = $absent; Change = @{ GroupExists = $true }; Want = 'exists without an install' }
    )
    foreach ($state in $states) {
        $arguments = $state.Base.Clone()
        foreach ($key in $state.Change.Keys) { $arguments[$key] = $state.Change[$key] }
        try { $got = [string](Test-ExistingInstall @arguments) } catch { $got = $_.Exception.Message }
        if ($got -notlike "*$($state.Want)*") { $failures += "existing install, $($state.Name): $got" }
    }

    $file = Join-Path $env:TEMP ($WorkRootPrefix + 'selftest-' + [Guid]::NewGuid().ToString('N') + '.json')
    try {
        if ($null -ne (Read-RestoreState $file)) { $failures += 'restore state: a missing file did not read as none' }
        foreach ($members in @(@(), @('S-1-5-21-1-2-3-1001'), @('S-1-5-21-1-2-3-1001', 'S-1-5-21-1-2-3-1002'))) {
            Save-RestoreState $file $true 'C:\x\baseline.msi' $members
            $read = Read-RestoreState $file
            if (-not $read.Restore -or $read.Baseline -ne 'C:\x\baseline.msi' -or ($read.Members -join ',') -ne ($members -join ',')) {
                $failures += "restore state: $($members.Count) member(s) did not read back"
            }
        }
        [IO.File]::WriteAllText($file, '{"restore":true,"baseline":"b.msi","members":["Administrators"]}')
        try { [void](Read-RestoreState $file); $failures += 'restore state: a damaged file was accepted' } catch {}
    } finally {
        Remove-Item -LiteralPath $file -Force -ErrorAction SilentlyContinue
    }
    if ((@(Select-MissingMembers @('a', 'b') @('b')) -join ',') -ne 'a') { $failures += 'restore: wrong members to add back' }

    if ((Select-FreeDriveLetter @('C', 'Z')) -ne 'Y') { $failures += 'drive letter: did not skip a used one' }
    if ((Select-FreeDriveLetter @('Z', 'Y', 'X', 'W')) -ne 'U') { $failures += 'drive letter: did not skip V' }
    if ((Get-PackageMsi "[package]`nversion = `"9.8.7`"`n") -ne 'target\wix\vvault-9.8.7-x86_64.msi') { $failures += 'fixed MSI default: wrong path' }
    try { [void](Get-VaultSteps @{ Name = 'v'; Target = ''; Root = "$(Select-FreeDriveLetter (Get-UsedDriveLetters)):\" } $env:TEMP) }
    catch { $failures += "vault steps for a drive that is not there yet: $($_.Exception.Message)" }
    if (-not $failures) { Write-Log 'selftest: existing install, restore state, drive letter and default MSI checks ok' }
    return $failures
}

# ---- machine state -----------------------------------------------------------------------------------------------

function Invoke-Msiexec([string[]]$Arguments) {
    $proc = Start-Process -FilePath (Join-Path $env:SystemRoot 'System32\msiexec.exe') -ArgumentList $Arguments -Wait -PassThru
    return $proc.ExitCode
}

function Install-Build([string]$Msi, [string]$Label) {
    $logFile = Join-Path $env:TEMP "vvault-redteam-$Label-install.log"
    Remove-Item -LiteralPath $logFile -Force -ErrorAction SilentlyContinue
    $script:InstallAttempted = $true
    $exit = Invoke-Msiexec @('/i', ('"' + $Msi + '"'), '/qn', '/l*v', ('"' + $logFile + '"'))
    if ($exit -ne 0) { throw "$Label MSI install failed with exit $exit; see $logFile" }
    $ready = Wait-Until -Seconds 45 -Condition {
        $svc = Get-Service -Name 'vvault' -ErrorAction SilentlyContinue
        $svc -and $svc.Status -eq 'Running' -and ([IO.Directory]::GetFiles('\\.\pipe\') -contains '\\.\pipe\vvault')
    }
    if (-not $ready) { throw "$Label build: service vvault is not running with its pipe 45 s after install" }
    if (-not (Get-LocalGroup -Name $GroupName -ErrorAction SilentlyContinue)) { throw "$Label build: group $GroupName was not created" }
    Write-Log "installed $Label build"
}

function Uninstall-Build([string]$Msi, [string]$Label) {
    $logFile = Join-Path $env:TEMP "vvault-redteam-$Label-uninstall.log"
    Remove-Item -LiteralPath $logFile -Force -ErrorAction SilentlyContinue
    $exit = Invoke-Msiexec @('/x', ('"' + $Msi + '"'), '/qn', '/l*v', ('"' + $logFile + '"'))
    if ($exit -ne 0) { throw "$Label MSI uninstall failed with exit $exit; see $logFile" }
    $script:InstallAttempted = $false
    Wait-InstallGone "$Label build"
    Write-Log "uninstalled $Label build"
}

function Wait-InstallGone([string]$Label) {
    $gone = Wait-Until -Seconds 45 -Condition {
        -not (Get-Service -Name 'vvault' -ErrorAction SilentlyContinue) -and
        -not (Get-LocalGroup -Name $GroupName -ErrorAction SilentlyContinue) -and
        -not (Test-Path -LiteralPath $InstallDir)
    }
    if (-not $gone) { throw "$($Label): service, group or install folder still present after uninstall" }
}

function New-TestAccounts([int]$Members, [int]$Outsiders) {
    $users = Get-LocalGroup -SID $UsersSid
    $made = @()
    for ($i = 1; $i -le ($Members + $Outsiders); $i++) {
        $name = "$AccountPrefix$i"
        $secure = ConvertTo-SecureString (New-RandomPassword) -AsPlainText -Force
        New-LocalUser -Name $name -Password $secure -PasswordNeverExpires -UserMayNotChangePassword -AccountNeverExpires -Description 'vvault red-team test account' | Out-Null
        $script:CreatedAccounts += $name
        Add-LocalGroupMember -Group $users -Member $name
        $made += New-Object Management.Automation.PSCredential($name, $secure)
    }
    return $made
}

function New-WorkRoot([string[]]$AccountNames) {
    $root = Join-Path $TempBase ($WorkRootPrefix + [Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $root | Out-Null
    $script:WorkRoot = $root
    $icacls = @($root, '/inheritance:r', '/grant:r', '*S-1-5-18:(OI)(CI)F', '/grant:r', '*S-1-5-32-544:(OI)(CI)F')
    foreach ($name in $AccountNames) { $icacls += '/grant:r'; $icacls += "$($name):(OI)(CI)M" }
    & icacls.exe @icacls | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "icacls failed on $root with exit $LASTEXITCODE" }
    return $root
}

function Set-MemberGroup([pscredential[]]$Members) {
    foreach ($member in $Members) { Add-LocalGroupMember -Group $GroupName -Member $member.UserName }
    $names = @(Get-LocalGroupMember -Name $GroupName | ForEach-Object { $_.Name })
    foreach ($member in $Members) {
        if (-not ($names | Where-Object { $_ -like "*\$($member.UserName)" })) { throw "$($member.UserName) is not in $GroupName after add" }
    }
}

# Turns off any vault still on, per member and per case app-data folder; best effort, the work root removal verifies.
function Stop-LeftoverVaults([pscredential[]]$Members, [string]$WorkRoot) {
    if (-not $Members -or -not $WorkRoot -or -not (Test-Path -LiteralPath $Exe) -or -not (Get-Service -Name 'vvault' -ErrorAction SilentlyContinue)) { return }
    $runAs = New-RunAs $WorkRoot
    $appDirs = @(Get-ChildItem -LiteralPath $WorkRoot -Directory -Recurse -Filter 'appdata' -ErrorAction SilentlyContinue)
    foreach ($member in $Members) {
        foreach ($appDir in $appDirs) {
            $homeDir = Join-Path $appDir.Parent.FullName 'home'
            if (-not (Test-Path -LiteralPath $homeDir)) { $homeDir = $appDir.Parent.FullName }
            $script = @"
`$env:APPDATA = '$($appDir.FullName)'
`$env:USERPROFILE = '$homeDir'
`$s = & '$Exe' status --json | ConvertFrom-Json
foreach (`$v in `$s.vaults) { if (`$v.state -eq 'on') { & '$Exe' off `$v.name --json | Out-Null; 'OFF ' + `$v.name } }
"@
            try {
                $out = & $runAs $member $script
                if ($out -match 'OFF ') { Write-Log "cleanup: turned off leftover vault(s) for $($member.UserName): $($out -replace '\s+', ' ')" }
            } catch { Write-Log "cleanup: vault off failed for $($member.UserName): $($_.Exception.Message)" }
        }
    }
}

function Remove-TestAccounts([string[]]$Names) {
    foreach ($name in $Names) {
        $user = Get-LocalUser -Name $name -ErrorAction SilentlyContinue
        if (-not $user) { continue }
        $sid = $user.SID.Value
        Remove-LocalUser -Name $name -ErrorAction SilentlyContinue
        $accountProfile = Get-CimInstance Win32_UserProfile -Filter "SID='$sid'" -ErrorAction SilentlyContinue
        if ($accountProfile) { Remove-CimInstance -InputObject $accountProfile -ErrorAction SilentlyContinue }
    }
}

function Remove-WorkRoot([string]$Root) {
    $full = [IO.Path]::GetFullPath($Root)
    if (-not (Test-Path -LiteralPath $full)) { return }
    $leaf = Split-Path -Leaf $full
    $parent = [IO.Path]::GetFullPath((Split-Path -Parent $full)).TrimEnd('\')
    if (-not $leaf.StartsWith($WorkRootPrefix, [StringComparison]::Ordinal) -or $parent -ne ([IO.Path]::GetFullPath($TempBase)).TrimEnd('\')) {
        Write-Log "cleanup: refusing to remove $full"
        return
    }
    # A mounted vault is a reparse point; recursing into it would delete vault contents.
    $reparse = @(Get-ChildItem -LiteralPath $full -Recurse -Force -ErrorAction SilentlyContinue | Where-Object { $_.Attributes -band [IO.FileAttributes]::ReparsePoint })
    if ($reparse.Count -gt 0) {
        Write-Log "cleanup: $full holds a mount point ($($reparse[0].FullName)); left in place"
        return
    }
    for ($i = 0; $i -lt 10 -and (Test-Path -LiteralPath $full); $i++) {
        try { Remove-Item -LiteralPath $full -Recurse -Force -ErrorAction Stop } catch { Start-Sleep -Milliseconds 700 }
    }
}

# $KeepInstall: a vvault is installed on purpose, so only accounts and folders are leftovers.
function Get-LeftoverProblems([bool]$KeepInstall) {
    $problems = @()
    if (-not $KeepInstall) {
        if (Get-Service -Name 'vvault' -ErrorAction SilentlyContinue) { $problems += 'service vvault still exists' }
        if (Get-LocalGroup -Name $GroupName -ErrorAction SilentlyContinue) { $problems += "group $GroupName still exists" }
        if (Test-Path -LiteralPath $InstallDir) { $problems += "$InstallDir still exists" }
    }
    foreach ($user in @(Get-LocalUser -Name "$AccountPrefix*" -ErrorAction SilentlyContinue)) { $problems += "account $($user.Name) still exists" }
    foreach ($dir in @(Get-ChildItem -LiteralPath $TempBase -Directory -Filter "$WorkRootPrefix*" -ErrorAction SilentlyContinue)) { $problems += "folder $($dir.FullName) still exists" }
    foreach ($dir in @(Get-ChildItem -LiteralPath (Split-Path -Parent $env:USERPROFILE) -Directory -Filter "$AccountPrefix*" -ErrorAction SilentlyContinue)) { $problems += "profile folder $($dir.FullName) still exists" }
    return $problems
}

# Removes only what a run creates. -Cleanup ($Leftovers) also finds what an earlier run left and resets the vvrt-*
# passwords to get credentials for turning vaults off. The installed vvault is removed there only if $Restore says that
# a run was under way: without that record it is not the run's.
function Invoke-RunCleanup([pscredential[]]$Members, [bool]$Leftovers, $Restore) {
    $roots = @()
    if ($script:WorkRoot) { $roots += $script:WorkRoot }
    if ($Leftovers) {
        $roots += @(Get-ChildItem -LiteralPath $TempBase -Directory -Filter "$WorkRootPrefix*" -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName })
        $Members = @()
        foreach ($user in @(Get-LocalUser -Name "$AccountPrefix*" -ErrorAction SilentlyContinue)) {
            $password = ConvertTo-SecureString (New-RandomPassword) -AsPlainText -Force
            Set-LocalUser -Name $user.Name -Password $password
            $Members += New-Object Management.Automation.PSCredential($user.Name, $password)
            if ($script:CreatedAccounts -notcontains $user.Name) { $script:CreatedAccounts += $user.Name }
        }
    }
    foreach ($root in ($roots | Select-Object -Unique)) {
        try { Stop-LeftoverVaults $Members $root } catch { Write-Log "cleanup: vault shutdown failed: $($_.Exception.Message)" }
    }
    $remove = $script:InstallAttempted
    if ($Leftovers -and $Restore -and @(Get-VvaultProductCodes).Count -gt 0) {
        $on = @(Get-VaultsOn)
        if ($on) { throw "turn every vault off first ($($on -join ', ')); a restart turns off all of them" }
        $remove = $true
    }
    if ($remove) {
        try { Uninstall-Products; $script:InstallAttempted = $false } catch { Write-Log "cleanup: $($_.Exception.Message)" }
    }
    Remove-TestAccounts $script:CreatedAccounts
    foreach ($root in ($roots | Select-Object -Unique)) { Remove-WorkRoot $root }
    $keep = $Leftovers -and -not $Restore
    if ($keep -and @(Get-VvaultProductCodes).Count -gt 0) { Write-Log 'cleanup: no run was under way, so the installed vvault is left alone' }
    $problems = @(Get-LeftoverProblems $keep)
    foreach ($problem in $problems) { Write-Log "cleanup: $problem" }
    if ($problems.Count -eq 0) { Write-Log 'cleanup verified: what the run created is gone' }
    return $problems
}

# Puts the install back if the run removed one, then drops the record. The record stays if that fails.
function Complete-Restore($State) {
    if (-not $State) { return }
    if ($State.Restore) { Restore-Install $State }
    elseif (@(Get-VvaultProductCodes).Count -gt 0) { throw 'the test build is still installed; rerun with -Cleanup' }
    Remove-Item -LiteralPath $RestorePath -Force
}

# ---- run ---------------------------------------------------------------------------------------------------------

function Test-Preflight([object[]]$Cases) {
    if (-not (Test-Elevated)) { throw 'this shell is not elevated; right-click PowerShell, Run as administrator' }
    if ($PSVersionTable.PSVersion.Major -ne 5 -or -not [Environment]::Is64BitProcess) { throw 'run this from 64-bit Windows PowerShell 5.1' }
    foreach ($msi in $BaselineMsi, $FixedMsi) {
        if (-not (Test-Path -LiteralPath $msi -PathType Leaf)) { throw "MSI not found: $msi" }
    }
    foreach ($case in $Cases) {
        if ($case.Problems.Count -gt 0) { throw "$(Split-Path -Leaf $case.Path): $($case.Problems -join '; ')" }
    }
    if (Test-Path -LiteralPath $RestorePath) { throw "an earlier run did not finish ($RestorePath); rerun with -Cleanup" }
    $old = @(Get-LocalUser -Name "$AccountPrefix*" -ErrorAction SilentlyContinue)
    if ($old.Count -gt 0) { throw "account $($old[0].Name) already exists; rerun with -Cleanup to remove vvrt-* accounts" }
    $leftover = @(Get-ChildItem -LiteralPath $TempBase -Directory -Filter "$WorkRootPrefix*" -ErrorAction SilentlyContinue)
    if ($leftover.Count -gt 0) { throw "folder $($leftover[0].FullName) exists from an earlier run; rerun with -Cleanup" }
    $seclogon = Get-Service -Name 'seclogon' -ErrorAction SilentlyContinue
    if (-not $seclogon -or $seclogon.StartType -eq 'Disabled') { throw 'the Secondary Logon service (seclogon) is disabled; RunAs needs it' }
    return Get-ExistingInstall
}

function Get-ExistingInstall {
    $codes = @(Get-VvaultProductCodes)
    $vaultsOn = @()
    if ($codes) { $vaultsOn = @(Get-VaultsOn) }
    return Test-ExistingInstall -ProductCodes $codes -VaultsOn $vaultsOn `
        -OldInstalled ([bool](Get-VvaultProductCodes 'rsvault')) `
        -ServiceExists ([bool](Get-Service -Name 'vvault' -ErrorAction SilentlyContinue)) `
        -GroupExists ([bool](Get-LocalGroup -Name $GroupName -ErrorAction SilentlyContinue)) `
        -BaselinePresent (Test-Path -LiteralPath $BaselineMsi -PathType Leaf) `
        -WindowOpen ([bool](Get-Process -Name 'vvault-gui' -ErrorAction SilentlyContinue))
}

function Format-Output($Value) {
    $text = (($Value | Out-String) -replace '\s+', ' ').Trim()
    if ($text.Length -gt 700) { $text = $text.Substring(0, 700) + '...' }
    return $text
}

function Invoke-Case($Case, [hashtable]$Rig) {
    try {
        $returned = @(& $Case.Path -Rig $Rig)
        if ($returned.Count -eq 0) { return 'ERROR: case returned nothing' }
        return Format-Output $returned[-1]
    } catch {
        return Format-Output "ERROR: $($_.Exception.Message)"
    }
}

function Invoke-Build([string]$Label, [string]$Msi, [object[]]$Cases, [pscredential[]]$Members, [pscredential[]]$Outsiders, [string]$WorkRoot, [string]$Letter) {
    Install-Build $Msi $Label
    Set-MemberGroup $Members
    $runAs = New-RunAs $WorkRoot
    $results = @()
    foreach ($case in $Cases) {
        $rig = @{
            Exe = $Exe; InstallDir = $InstallDir; WorkRoot = $WorkRoot
            Members = @($Members | Select-Object -First $case.Members)
            Outsiders = @($Outsiders | Select-Object -First $case.Outsiders)
            RunAs = $runAs
        }
        Write-Log "case $Label $(Split-Path -Leaf $case.Path)"
        $out = Invoke-Case $case $rig
        Write-Log "RESULT $Label $($case.Name) $out"
        # The uninstall removes it.
        if ($out -match '^ERROR') {
            Get-Content -LiteralPath (Join-Path $InstallDir 'service\service.log') -Tail 40 -ErrorAction SilentlyContinue |
                ForEach-Object { Write-Log "service.log: $_" }
        }
        $results += [pscustomobject]@{ Name = $case.Name; Expect = $case.Expect; Output = $out }
    }
    $smoke = $null
    $phase = 'Create'
    if ($Label -eq 'fixed') {
        $phase = 'Open'
        $smoke = Invoke-SmokeTest $Members[0] $WorkRoot $runAs
        Write-Log "RESULT fixed smoke $smoke"
    }
    $old = Invoke-OldVaultTest $phase $Members[0] $WorkRoot $runAs $Letter
    Write-Log "RESULT $Label oldvault $old"
    Stop-LeftoverVaults $Members $WorkRoot
    Uninstall-Build $Msi $Label
    return [pscustomobject]@{ Results = $results; Smoke = $smoke; OldVault = $old }
}

function Invoke-Run {
    $failures = @()
    $members = @(); $outsiders = @()
    $cleanupOk = $true
    $preflightPassed = $false
    $restore = $null
    try {
        $cases = Get-Cases
        $installed = Test-Preflight $cases
        $preflightPassed = $true
        $sids = @()
        if ($installed) {
            $sids = @(Get-GroupMemberSids)
            # A last look before anything changes: a vault may have been turned on since the preflight.
            [void](Get-ExistingInstall)
        }
        Save-RestoreState $RestorePath $installed $BaselineMsi $sids
        $restore = Read-RestoreState $RestorePath
        if ($installed) {
            Write-Log "run: removing the installed vvault for the test; $($sids.Count) group member(s) noted"
            Uninstall-Products
        }
        $letter = Select-FreeDriveLetter (Get-UsedDriveLetters)
        $memberCount = 1
        $outsiderCount = 0
        foreach ($case in $cases) {
            $memberCount = [Math]::Max($memberCount, $case.Members)
            $outsiderCount = [Math]::Max($outsiderCount, $case.Outsiders)
        }
        Write-Log "run: $($cases.Count) case(s); accounts members=$memberCount outsiders=$outsiderCount; baseline=$BaselineMsi fixed=$FixedMsi"
        $all = @(New-TestAccounts $memberCount $outsiderCount)
        $members = @($all | Select-Object -First $memberCount)
        $outsiders = @($all | Select-Object -Skip $memberCount)
        $workRoot = New-WorkRoot @($all | ForEach-Object { $_.UserName })

        $baseline = Invoke-Build 'baseline' $BaselineMsi $cases $members $outsiders $workRoot $letter
        if ($baseline.OldVault -notmatch '^PASS') { $failures += "old vault (baseline): $($baseline.OldVault)" }
        foreach ($result in $baseline.Results) {
            if ($result.Output -notmatch '^VULNERABLE:') {
                Write-Log "UNCONFIRMED $($result.Name) baseline did not show VULNERABLE: live attack not reproduced"
            }
        }

        $fixed = Invoke-Build 'fixed' $FixedMsi $cases $members $outsiders $workRoot $letter
        foreach ($result in $fixed.Results) {
            if ($result.Output -notmatch ('^' + $result.Expect + ':')) { $failures += "$($result.Name) expected $($result.Expect), got: $($result.Output)" }
        }
        if ($fixed.Smoke -notmatch '^PASS') { $failures += "smoke test: $($fixed.Smoke)" }
        if ($fixed.OldVault -notmatch '^PASS') { $failures += "old vault: $($fixed.OldVault)" }
    } catch {
        $failures += "run aborted: $($_.Exception.Message)"
    } finally {
        # Without the record nothing was changed yet.
        if ($preflightPassed -and $restore) {
            try {
                $problems = @(Invoke-RunCleanup $members $false $restore)
                if ($problems.Count -gt 0) { $cleanupOk = $false; $failures += "cleanup not verified: $($problems -join '; ')" }
            } catch {
                $cleanupOk = $false
                $failures += "cleanup threw: $($_.Exception.Message)"
            }
            try { Complete-Restore $restore } catch {
                $cleanupOk = $false
                $failures += "restore failed: $($_.Exception.Message)"
            }
        }
    }
    if ($failures.Count -eq 0 -and $cleanupOk) { Write-Log 'done'; return 0 }
    Write-Log ('FAILED: ' + ($failures -join ' | '))
    return 1
}

function Invoke-CleanupMode {
    if (-not (Test-Elevated)) { throw 'this shell is not elevated; right-click PowerShell, Run as administrator' }
    $restore = Read-RestoreState $RestorePath
    if ($restore -and $restore.Restore -and -not (Test-Path -LiteralPath $restore.Baseline -PathType Leaf)) { throw "MSI not found: $($restore.Baseline)" }
    $problems = @(Invoke-RunCleanup @() $true $restore)
    Complete-Restore $restore
    if ($problems.Count -eq 0) { Write-Log 'done'; return 0 }
    Write-Log ('FAILED: cleanup not verified: ' + ($problems -join '; '))
    return 1
}

Remove-Item -LiteralPath $LogPath -Force -ErrorAction SilentlyContinue
Write-Log "vvault red-team runner; log $LogPath"
try {
    if ($SelfTest) { $code = Invoke-SelfTest }
    elseif ($Cleanup) { $code = Invoke-CleanupMode }
    else { $code = Invoke-Run }
} catch {
    Write-Log "FAILED: $($_.Exception.Message)"
    $code = 1
}
exit $code
