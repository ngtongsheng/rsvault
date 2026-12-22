# Owner-run MSI install/uninstall test for rsvault. Run from a normal (non-elevated) PowerShell window:
# see docs/msi-install-owner.md. Accept UAC prompts for the MSI install/uninstall and the group edit.
param(
    [string]$Msi = 'target\wix\rsvault-0.1.0-x86_64.msi',
    [string]$LogPath = (Join-Path $env:TEMP 'rsvault-msi-install-test.log')
)

$ErrorActionPreference = 'Stop'

$RepoRoot = Split-Path -Parent $PSScriptRoot
if (-not [IO.Path]::IsPathRooted($Msi)) { $Msi = Join-Path $RepoRoot $Msi }
$Msi = [IO.Path]::GetFullPath($Msi)
if (-not [IO.Path]::IsPathRooted($LogPath)) { $LogPath = [IO.Path]::GetFullPath($LogPath) }

$InstallLog = Join-Path $env:TEMP 'rsvault-msi-install.log'
$UninstallLog = Join-Path $env:TEMP 'rsvault-msi-uninstall.log'
$InstallDir = Join-Path $env:ProgramFiles 'rsvault'
$MarkerPath = Join-Path $InstallDir 'allowed-user'
$ExePath = Join-Path $InstallDir 'rsvault.exe'
$GroupName = 'rsvault Users'
$DummyPassword = 'dummy'

if (-not (Test-Path -LiteralPath $LogPath)) { Set-Content -LiteralPath $LogPath -Value '' -Encoding UTF8 }

function Write-Log([string]$Text) {
    $line = '[{0:yyyy-MM-dd HH:mm:ss}] {1}' -f (Get-Date), $Text
    Write-Host $line
    Add-Content -LiteralPath $LogPath -Value $line -Encoding UTF8
}

function Add-Result([string]$Text) { Write-Log "RESULT $Text" }

function Wait-Until {
    param([scriptblock]$Condition, [int]$Seconds = 15)
    $deadline = (Get-Date).AddSeconds($Seconds)
    while ($true) {
        if (& $Condition) { return $true }
        if ((Get-Date) -ge $deadline) { return $false }
        Start-Sleep -Milliseconds 500
    }
}

function Get-IdentitySid([System.Security.Principal.IdentityReference]$Identity) {
    try {
        if ($Identity -is [System.Security.Principal.SecurityIdentifier]) { return $Identity.Value }
        return $Identity.Translate([System.Security.Principal.SecurityIdentifier]).Value
    } catch {
        return $Identity.Value
    }
}

function Test-LocalGroupMemberSid {
    param([string]$Name, [string]$Sid)
    $members = @(Get-LocalGroupMember -Name $Name -ErrorAction Stop)
    foreach ($member in $members) {
        if ($null -eq $member.SID) { continue }
        $value = $member.SID
        if ($value -isnot [string]) { $value = $value.Value }
        if ($value -eq $Sid) { return $true }
    }
    return $false
}

function Invoke-ElevatedPowerShell([string]$CommandText) {
    $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($CommandText))
    $shell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $proc = Start-Process -FilePath $shell -Verb RunAs -Wait -PassThru -WindowStyle Hidden -ArgumentList @(
        '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-EncodedCommand', $encoded)
    return $proc.ExitCode
}

function ConvertTo-PSStringLiteral([string]$Value) {
    return "'" + ($Value -replace "'", "''") + "'"
}

function Invoke-RsvaultProcess {
    param([string]$Exe, [string[]]$Arguments, [string]$StdInLine, [string]$WorkRoot)
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $Exe
    $quoted = @()
    foreach ($arg in $Arguments) {
        if ($arg -match '[\s"]') {
            $quoted += '"' + ($arg -replace '"', '\"') + '"'
        } else {
            $quoted += $arg
        }
    }
    $psi.Arguments = ($quoted -join ' ')
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardInput = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.EnvironmentVariables['APPDATA'] = $WorkRoot
    $psi.EnvironmentVariables['USERPROFILE'] = $WorkRoot
    $proc = New-Object System.Diagnostics.Process
    $proc.StartInfo = $psi
    [void]$proc.Start()
    if ($null -ne $StdInLine) { $proc.StandardInput.WriteLine($StdInLine) }
    $proc.StandardInput.Close()
    $outTask = $proc.StandardOutput.ReadToEndAsync()
    $errTask = $proc.StandardError.ReadToEndAsync()
    if (-not $proc.WaitForExit(60000)) {
        try { $proc.Kill() } catch {}
        throw "rsvault $($Arguments[0]) timed out"
    }
    return [pscustomobject]@{
        ExitCode = $proc.ExitCode
        StdOut = $outTask.Result
        StdErr = $errTask.Result
    }
}

function Invoke-RsvaultCommand {
    param([string]$Exe, [string[]]$Arguments, [string]$StdInLine, [string]$WorkRoot, [string]$Label)
    $result = Invoke-RsvaultProcess -Exe $Exe -Arguments $Arguments -StdInLine $StdInLine -WorkRoot $WorkRoot
    if ($result.ExitCode -ne 0) {
        $detail = ($result.StdErr + $result.StdOut).Trim()
        if ($detail.Length -gt 400) { $detail = $detail.Substring(0, 400) }
        throw "$Label failed with exit $($result.ExitCode): $detail"
    }
    try {
        $json = $result.StdOut | ConvertFrom-Json
    } catch {
        throw "$Label returned invalid JSON: $($result.StdOut.Trim())"
    }
    if ($json.ok -ne $true) { throw "$Label returned ok=false" }
    return $json
}

function Get-VaultStateFromStatus {
    param([object]$StatusJson, [string]$Name)
    foreach ($vault in $StatusJson.vaults) {
        if ($vault.name -eq $Name) { return "$($vault.state)" }
    }
    throw "vault $Name is missing from status JSON"
}

function Remove-TestTempRoot {
    param([string]$Root)
    if (-not $Root) { return }
    $full = [IO.Path]::GetFullPath($Root)
    $tempBase = [IO.Path]::GetFullPath($env:TEMP).TrimEnd('\') + '\'
    if (-not $full.StartsWith($tempBase, [System.StringComparison]::OrdinalIgnoreCase)) {
        Write-Log "cleanup: refusing to remove non-temp path $full"
        return
    }
    for ($i = 0; $i -lt 10 -and (Test-Path -LiteralPath $full); $i++) {
        try { Remove-Item -LiteralPath $full -Recurse -Force -ErrorAction Stop } catch { Start-Sleep -Milliseconds 500 }
    }
    if (Test-Path -LiteralPath $full) { Write-Log "cleanup: temp root remains at $full" }
}

function Invoke-VaultCleanup {
    if ($script:VaultCreated -and $script:VaultExe -and $script:TempRoot) {
        try {
            Write-Log 'cleanup: turning smoke vault off'
            [void](Invoke-RsvaultCommand -Exe $script:VaultExe -Arguments @('off', 'smoke', '--json') -StdInLine $null -WorkRoot $script:TempRoot -Label 'cleanup off smoke')
        } catch {
            Write-Log "cleanup: off smoke failed: $_"
        }
    }
    if ($script:VaultCreated -and $script:VaultExe -and $script:TempRoot) {
        try {
            Write-Log 'cleanup: deleting smoke vault'
            [void](Invoke-RsvaultCommand -Exe $script:VaultExe -Arguments @('delete', 'smoke', '--yes', '--password-stdin', '--json') -StdInLine $DummyPassword -WorkRoot $script:TempRoot -Label 'cleanup delete smoke')
        } catch {
            Write-Log "cleanup: delete smoke failed: $_"
        }
    }
    if ($script:TempRoot) { Remove-TestTempRoot -Root $script:TempRoot }
}

function Add-PipeProbeType {
    if ('RsvaultPipeProbe' -as [type]) { return }
    Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.IO;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Text;
public static class RsvaultPipeProbe {
  [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
  static extern bool LogonUser(string user, string domain, string password, int logonType, int logonProvider, out IntPtr token);
  [DllImport("advapi32.dll", SetLastError = true)]
  static extern bool DuplicateTokenEx(IntPtr existing, uint access, IntPtr attrs, int impLevel, int tokenType, out IntPtr dup);
  [DllImport("advapi32.dll", SetLastError = true)]
  static extern bool ImpersonateLoggedOnUser(IntPtr token);
  [DllImport("advapi32.dll", SetLastError = true)]
  static extern bool RevertToSelf();
  [DllImport("kernel32.dll", SetLastError = true)]
  static extern bool CloseHandle(IntPtr handle);

  public static string Probe(string user, string domain, string password, string pipeName) {
    IntPtr token = IntPtr.Zero, dup = IntPtr.Zero;
    bool impersonating = false;
    try {
      if (!LogonUser(user, domain, password, 2, 0, out token)) return "LOGON_FAILED";
      if (!DuplicateTokenEx(token, 0x02000000, IntPtr.Zero, 2, 2, out dup)) return "DUP_FAILED";
      if (!ImpersonateLoggedOnUser(dup)) return "IMPERSONATE_FAILED";
      impersonating = true;
      try {
        using (var pipe = new NamedPipeClientStream(".", pipeName, PipeDirection.InOut)) {
          try {
            pipe.Connect(3000);
          } catch (UnauthorizedAccessException) {
            return "DENIED";
          } catch (Win32Exception e) {
            return e.NativeErrorCode == 5 ? "DENIED" : "CONNECT_FAILED:" + e.NativeErrorCode;
          } catch (TimeoutException) {
            return "CONNECT_FAILED:timeout";
          } catch (Exception e) {
            return "CONNECT_FAILED:" + e.GetType().Name;
          }
          try {
            byte[] request = Encoding.UTF8.GetBytes("{\"op\":\"status\"}\n");
            pipe.Write(request, 0, request.Length);
            pipe.Flush();
            using (var reader = new StreamReader(pipe, Encoding.UTF8, false, 1024, true)) {
              string line = reader.ReadLine();
              if (line == null) return "IO_FAILED:no reply";
              return "CONNECTED:" + line;
            }
          } catch (UnauthorizedAccessException) {
            return "DENIED";
          } catch (Win32Exception e) {
            return "IO_FAILED:" + e.NativeErrorCode;
          } catch (IOException e) {
            return "IO_FAILED:" + e.Message.Replace("\r", " ").Replace("\n", " ");
          }
        }
      } catch (Exception e) {
        return "CONNECT_FAILED:" + e.GetType().Name;
      }
    } finally {
      if (impersonating) RevertToSelf();
      if (dup != IntPtr.Zero) CloseHandle(dup);
      if (token != IntPtr.Zero) CloseHandle(token);
    }
  }
}
'@
}

function Invoke-SecondAccountProbe {
    param([string]$User, [string]$Domain, [string]$Password)
    Add-PipeProbeType
    $raw = [RsvaultPipeProbe]::Probe($User, $Domain, $Password, 'rsvault')
    if ($raw.StartsWith('CONNECTED:', [System.StringComparison]::Ordinal)) {
        $reply = $raw.Substring('CONNECTED:'.Length).Trim()
        try {
            $obj = $reply | ConvertFrom-Json
        } catch {
            return [pscustomobject]@{ Kind = 'IO_FAILED'; Detail = 'invalid JSON reply'; Reply = $reply }
        }
        $names = @($obj.PSObject.Properties | ForEach-Object { $_.Name.ToLowerInvariant() })
        if ($names -contains 'failed') {
            $failedProp = $obj.PSObject.Properties | Where-Object { $_.Name -ieq 'failed' } | Select-Object -First 1
            $message = ''
            if ($null -ne $failedProp -and $null -ne $failedProp.Value -and $null -ne $failedProp.Value.message) {
                $message = "$($failedProp.Value.message)"
            }
            return [pscustomobject]@{ Kind = 'REFUSED'; Detail = $message; Reply = $reply }
        }
        if ($names -contains 'status' -or $names -contains 'done') {
            $summary = $reply
            if ($summary.Length -gt 300) { $summary = $summary.Substring(0, 300) }
            return [pscustomobject]@{ Kind = 'ALLOWED'; Detail = $summary; Reply = $reply }
        }
        return [pscustomobject]@{ Kind = 'IO_FAILED'; Detail = 'unexpected service reply'; Reply = $reply }
    }
    if ($raw.StartsWith('DENIED', [System.StringComparison]::Ordinal)) {
        return [pscustomobject]@{ Kind = 'DENIED'; Detail = 'pipe connect access denied'; Reply = '' }
    }
    if ($raw.StartsWith('LOGON_FAILED', [System.StringComparison]::Ordinal)) {
        return [pscustomobject]@{ Kind = 'LOGON_FAILED'; Detail = 'LogonUser failed'; Reply = '' }
    }
    if ($raw.StartsWith('DUP_FAILED', [System.StringComparison]::Ordinal)) {
        return [pscustomobject]@{ Kind = 'ERROR'; Detail = 'DuplicateTokenEx failed'; Reply = '' }
    }
    if ($raw.StartsWith('IMPERSONATE_FAILED', [System.StringComparison]::Ordinal)) {
        return [pscustomobject]@{ Kind = 'ERROR'; Detail = 'ImpersonateLoggedOnUser failed'; Reply = '' }
    }
    if ($raw.StartsWith('CONNECT_FAILED:', [System.StringComparison]::Ordinal)) {
        return [pscustomobject]@{ Kind = 'CONNECT_FAILED'; Detail = $raw.Substring('CONNECT_FAILED:'.Length); Reply = '' }
    }
    if ($raw.StartsWith('IO_FAILED:', [System.StringComparison]::Ordinal)) {
        return [pscustomobject]@{ Kind = 'IO_FAILED'; Detail = $raw.Substring('IO_FAILED:'.Length); Reply = '' }
    }
    return [pscustomobject]@{ Kind = 'ERROR'; Detail = $raw; Reply = '' }
}

function Invoke-OwnerPipeFallback {
    param([ValidateSet('Denied', 'Allowed')][string]$Expectation)
    Write-Log 'LogonUser unavailable; asking owner to run the pipe probe interactively as the second account'
    Write-Host 'Sign in as the second account in another session and run this probe in normal PowerShell:'
    Write-Host '  $pipe = New-Object IO.Pipes.NamedPipeClientStream(''.'', ''rsvault'', [IO.Pipes.PipeDirection]::InOut)'
    Write-Host '  $pipe.Connect(3000)'
    Write-Host '  $w = New-Object IO.StreamWriter($pipe); $w.AutoFlush = $true'
    Write-Host '  $w.WriteLine(''{"op":"status"}'')'
    Write-Host '  $r = New-Object IO.StreamReader($pipe)'
    Write-Host '  $r.ReadLine()'
    if ($Expectation -eq 'Denied') {
        $question = 'As the second account, did the probe fail with access denied or a service refusal? (y/n)'
    } else {
        $question = 'After signing out and back in as the second account, did the probe print a status JSON reply? (y/n)'
    }
    while ($true) {
        $answer = Read-Host $question
        switch -Regex ($answer.Trim()) {
            '^(y|yes)$' { return $true }
            '^(n|no)$' { return $false }
            default { Write-Host 'Answer y or n.' }
        }
    }
}

$installedByThisRun = $false
$resumeInstalled = $false
$uninstallAttempted = $false
$phasePending = $false
$completed = $false
$cred = $null
$secondPassword = $null
$script:TempRoot = $null
$script:VaultExe = $null
$script:VaultCreated = $false

try {
    Write-Log "msi install test: msi=$Msi log=$LogPath"
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    $elevated = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    Write-Log "current user: $($identity.Name); elevated: $elevated"
    if ($elevated) { throw 'this shell is elevated; run scripts/msi-install-test.ps1 from a normal PowerShell window' }
    if (-not (Test-Path -LiteralPath $Msi -PathType Leaf)) {
        throw "MSI not found at $Msi; run scripts/build-msi.ps1 or pass -Msi"
    }
    $existingSvc = Get-CimInstance Win32_Service -Filter "Name='rsvault'" -ErrorAction SilentlyContinue
    $resumeInstalled = $false
    if ($existingSvc) {
        $existingBin = "$($existingSvc.PathName)"
        if ($existingBin -match '--user-sid|--app-dir') {
            throw "legacy pre-MSI rsvault service is installed ($existingBin). Remove it from normal PowerShell first (accept UAC): & `"C:\Program Files\rsvault\rsvault.exe`" uninstall"
        }
        if (($existingBin -match 'service\s+--group-sid\s+S-1-') -and (Test-Path -LiteralPath $ExePath) -and (Test-Path -LiteralPath $MarkerPath)) {
            $resumeInstalled = $true
            Write-Log 'preflight: rsvault MSI service already installed; resuming checks after re-logon (no reinstall)'
        } else {
            throw "an rsvault service is already installed ($existingBin); uninstall the existing rsvault MSI/service first, then re-run"
        }
    } else {
        Write-Log 'preflight: MSI present, no existing rsvault service'
    }

    $msiExe = Join-Path $env:SystemRoot 'System32\msiexec.exe'
    if (-not $resumeInstalled) {
        if (Test-Path -LiteralPath $InstallLog) { Remove-Item -LiteralPath $InstallLog -Force -ErrorAction SilentlyContinue }
        Write-Log "installing MSI (UAC prompt); install log: $InstallLog"
        $installArgs = @('/i', ('"' + $Msi + '"'), '/qn', '/l*v', ('"' + $InstallLog + '"'))
        $installProc = Start-Process -FilePath $msiExe -Verb RunAs -Wait -PassThru -ArgumentList $installArgs
        if ($installProc.ExitCode -ne 0) { throw "MSI install failed with exit $($installProc.ExitCode); see $InstallLog" }
        $installedByThisRun = $true
        Add-Result 'MSI install: exit 0'
    }

    $svc = Get-CimInstance Win32_Service -Filter "Name='rsvault'" -ErrorAction SilentlyContinue
    if (-not $svc) { throw 'service rsvault is not installed after MSI install' }
    if ($svc.State -ne 'Running') { throw "service rsvault state is $($svc.State), expected Running" }
    if ($svc.StartMode -ne 'Auto') { throw "service rsvault StartMode is $($svc.StartMode), expected Auto" }
    if ($svc.StartName -notmatch '^(LocalSystem|NT AUTHORITY\\(LocalSystem|SYSTEM))$') {
        throw "service rsvault account is $($svc.StartName), expected LocalSystem"
    }
    $svcBin = "$($svc.PathName)"
    if ($svcBin -match '--user-sid|--app-dir') { throw "service rsvault binPath still has legacy arguments: $svcBin" }
    $svcSidMatch = [regex]::Match($svcBin, 'service\s+--group-sid\s+(S-1-[0-9-]+)')
    if (-not $svcSidMatch.Success) { throw "service rsvault binPath lacks service --group-sid: $svcBin" }
    $svcGroupSid = $svcSidMatch.Groups[1].Value
    Add-Result "service rsvault: $($svc.State), StartMode $($svc.StartMode), account $($svc.StartName), binPath has service --group-sid $svcGroupSid"

    if (-not (Test-Path -LiteralPath $ExePath -PathType Leaf)) { throw "missing $ExePath" }
    if (-not (Test-Path -LiteralPath $MarkerPath -PathType Leaf)) { throw "missing $MarkerPath" }
    Add-Result "files: rsvault.exe and allowed-user present in $InstallDir"

    $group = Get-LocalGroup -Name $GroupName -ErrorAction SilentlyContinue
    if (-not $group) { throw "local group $GroupName does not exist" }
    $groupSid = $group.SID.Value
    if ($groupSid -ne $svcGroupSid) { throw "service --group-sid $svcGroupSid does not match group SID $groupSid" }
    $currentSid = $identity.User.Value
    if (-not (Test-LocalGroupMemberSid -Name $GroupName -Sid $currentSid)) {
        throw "installing user $($identity.Name) is not in $GroupName"
    }
    Add-Result "group rsvault Users: exists (SID $groupSid), contains installing user"

    $tokenGroupSids = @()
    try {
        $tokenGroupSids = @([Security.Principal.WindowsIdentity]::GetCurrent().Groups | ForEach-Object { $_.Value })
    } catch {
        Write-Log "token group query failed: $_"
    }
    if ($tokenGroupSids -notcontains $groupSid) {
        $phasePending = $true
        Write-Log 'phase 1 complete: this logon token does not include rsvault Users yet (Windows adds group membership at next sign-in)'
        Write-Log 'RERUN AFTER SIGN-IN: sign out of Windows and sign back in, then run the same command again; it resumes with marker ACL, vault smoke, second-account gate and uninstall'
        return
    }

    $acl = Get-Acl -LiteralPath $MarkerPath
    $groupRule = $null
    foreach ($rule in @($acl.Access)) {
        if ($rule.AccessControlType -ne [Security.AccessControl.AccessControlType]::Allow) { continue }
        $ruleSid = Get-IdentitySid -Identity $rule.IdentityReference
        if ($ruleSid -eq $groupSid) { $groupRule = $rule; break }
    }
    if ($null -eq $groupRule) { throw "marker ACL has no allow rule for $GroupName ($groupSid)" }
    $rightsText = "$($groupRule.FileSystemRights)"
    if ($rightsText -notmatch 'Read' -or $rightsText -match 'Write|Modify|FullControl') {
        throw "marker ACL grants $GroupName '$rightsText', expected read only"
    }
    Add-Result "marker allowed-user ACL: rsvault Users (SID $groupSid) granted $rightsText"

    $script:TempRoot = Join-Path $env:TEMP ('rsvault-msi-test-' + [Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $script:TempRoot | Out-Null
    $vaultFile = Join-Path $script:TempRoot 'smoke.rsv'
    $mountPath = Join-Path $script:TempRoot 'smoke'
    $script:VaultExe = $ExePath
    $create = Invoke-RsvaultCommand -Exe $ExePath -Arguments @('create', 'smoke', '--size', '8M', '--quick', '--path', $vaultFile, '--mount', $mountPath, '--password-stdin', '--json') -StdInLine $DummyPassword -WorkRoot $script:TempRoot -Label 'create smoke'
    if ($create.command -ne 'create' -or $create.name -ne 'smoke') { throw 'create smoke returned unexpected JSON' }
    if (-not (Test-Path -LiteralPath $vaultFile -PathType Leaf)) { throw "vault file was not created at $vaultFile" }
    $script:VaultCreated = $true
    Add-Result 'dummy vault create: smoke ok, 8 MiB quick'

    $on = Invoke-RsvaultCommand -Exe $ExePath -Arguments @('on', 'smoke', '--password-stdin', '--json') -StdInLine $DummyPassword -WorkRoot $script:TempRoot -Label 'on smoke'
    if ($on.command -ne 'on' -or $on.name -ne 'smoke') { throw 'on smoke returned unexpected JSON' }
    $statusOn = Invoke-RsvaultCommand -Exe $ExePath -Arguments @('status', '--json') -StdInLine $null -WorkRoot $script:TempRoot -Label 'status smoke on'
    $stateOn = Get-VaultStateFromStatus -StatusJson $statusOn -Name 'smoke'
    if ($stateOn -ne 'on') { throw "status shows smoke state '$stateOn', expected on" }
    Add-Result 'dummy vault on: smoke on in status'

    if (-not (Wait-Until -Condition { Test-Path -LiteralPath $mountPath -PathType Container } -Seconds 15)) {
        throw "mount folder $mountPath did not appear while on"
    }
    $markerFile = Join-Path $mountPath 'msi-test-marker.txt'
    $markerText = 'rsvault msi install test marker'
    Set-Content -LiteralPath $markerFile -Value $markerText -Encoding ASCII
    $readBack = (Get-Content -LiteralPath $markerFile -Raw).Trim()
    if ($readBack -ne $markerText) { throw 'marker file in mount folder did not read back while on' }
    Add-Result 'dummy vault mount: folder and marker file visible while on'

    $off = Invoke-RsvaultCommand -Exe $ExePath -Arguments @('off', 'smoke', '--json') -StdInLine $null -WorkRoot $script:TempRoot -Label 'off smoke'
    if ($off.command -ne 'off' -or $off.name -ne 'smoke') { throw 'off smoke returned unexpected JSON' }
    $statusOff = Invoke-RsvaultCommand -Exe $ExePath -Arguments @('status', '--json') -StdInLine $null -WorkRoot $script:TempRoot -Label 'status smoke off'
    $stateOff = Get-VaultStateFromStatus -StatusJson $statusOff -Name 'smoke'
    if ($stateOff -ne 'off') { throw "status shows smoke state '$stateOff', expected off" }
    Add-Result 'dummy vault off: smoke off in status'

    $delete = Invoke-RsvaultCommand -Exe $ExePath -Arguments @('delete', 'smoke', '--yes', '--password-stdin', '--json') -StdInLine $DummyPassword -WorkRoot $script:TempRoot -Label 'delete smoke'
    if ($delete.command -ne 'delete' -or $delete.name -ne 'smoke') { throw 'delete smoke returned unexpected JSON' }
    if (Test-Path -LiteralPath $vaultFile) { throw 'vault file still exists after delete' }
    $script:VaultCreated = $false
    Add-Result 'dummy vault delete: smoke ok'

    Write-Log 'prompting for the second local account (password is not stored or logged)'
    $cred = Get-Credential -Message 'Second local account for the rsvault Users pipe check (dummy password; not stored or logged).'
    if ($null -eq $cred) { throw 'second-account credentials are required' }
    $secondLogin = $cred.UserName
    $secondDomain = '.'
    if ($secondLogin -match '^(?<domain>[^\\]+)\\(?<user>.+)$') {
        $secondDomain = $Matches['domain']
        $secondLogin = $Matches['user']
    }
    $secondUser = Get-LocalUser -Name $secondLogin -ErrorAction SilentlyContinue
    if (-not $secondUser) { throw 'the supplied second local account was not found on this PC; enter its exact local user name' }
    $secondSid = $secondUser.SID.Value
    if ($secondSid -eq $currentSid) { throw 'the second local account must be a different account from the installing user' }
    $secondPassword = $cred.GetNetworkCredential().Password
    $secondMember = "$env:COMPUTERNAME\$secondLogin"
    $groupLiteral = ConvertTo-PSStringLiteral $GroupName
    $memberLiteral = ConvertTo-PSStringLiteral $secondMember

    if (Test-LocalGroupMemberSid -Name $GroupName -Sid $secondSid) {
        Write-Log 'second account is already in rsvault Users; removing it (UAC prompt) before the refusal check'
        $removeScript = "`$ErrorActionPreference = 'Stop'; Remove-LocalGroupMember -Name $groupLiteral -Member $memberLiteral -Confirm:`$false"
        $removeExit = Invoke-ElevatedPowerShell $removeScript
        if ($removeExit -ne 0) { throw "elevated Remove-LocalGroupMember failed with exit $removeExit" }
        if (Test-LocalGroupMemberSid -Name $GroupName -Sid $secondSid) { throw 'second account is still in rsvault Users after removal' }
        Add-Result 'second account was already in rsvault Users; removed before the refusal check'
    }

    $before = Invoke-SecondAccountProbe -User $secondLogin -Domain $secondDomain -Password $secondPassword
    if ($before.Kind -eq 'LOGON_FAILED') {
        if (-not (Invoke-OwnerPipeFallback -Expectation 'Denied')) {
            throw 'owner reported the second-account probe was not denied before group add'
        }
        Add-Result 'second account denied before group add: pipe access denied (interactive owner probe)'
    } elseif ($before.Kind -eq 'DENIED') {
        Add-Result 'second account denied before group add: pipe access denied'
    } elseif ($before.Kind -eq 'REFUSED') {
        Add-Result "second account refused before group add: $($before.Detail)"
    } else {
        throw "second-account probe before group add expected denied or refused, got $($before.Kind): $($before.Detail)"
    }

    Write-Log 'adding second account to rsvault Users (UAC prompt)'
    $addScript = "`$ErrorActionPreference = 'Stop'; Add-LocalGroupMember -Name $groupLiteral -Member $memberLiteral -Confirm:`$false"
    $addExit = Invoke-ElevatedPowerShell $addScript
    if ($addExit -ne 0) { throw "elevated Add-LocalGroupMember failed with exit $addExit" }
    if (-not (Test-LocalGroupMemberSid -Name $GroupName -Sid $secondSid)) {
        throw 'second account is not in rsvault Users after add'
    }
    Add-Result 'second account added to rsvault Users'

    $after = Invoke-SecondAccountProbe -User $secondLogin -Domain $secondDomain -Password $secondPassword
    if ($after.Kind -eq 'LOGON_FAILED') {
        if (-not (Invoke-OwnerPipeFallback -Expectation 'Allowed')) {
            throw 'owner reported the second-account probe did not get a status reply after group add'
        }
        Add-Result 'second account status reply allowed after group add: status reply (interactive owner probe)'
    } elseif ($after.Kind -eq 'ALLOWED') {
        Add-Result "second account status reply allowed after group add: $($after.Detail)"
    } else {
        throw "second-account probe after group add expected a service status reply, got $($after.Kind): $($after.Detail)"
    }
    $secondPassword = $null
    $cred = $null

    if (Test-Path -LiteralPath $UninstallLog) { Remove-Item -LiteralPath $UninstallLog -Force -ErrorAction SilentlyContinue }
    Write-Log "uninstalling MSI (UAC prompt); uninstall log: $UninstallLog"
    $uninstallArgs = @('/x', ('"' + $Msi + '"'), '/qn', '/l*v', ('"' + $UninstallLog + '"'))
    $uninstallAttempted = $true
    $uninstallProc = Start-Process -FilePath $msiExe -Verb RunAs -Wait -PassThru -ArgumentList $uninstallArgs
    if ($uninstallProc.ExitCode -ne 0) { throw "MSI uninstall failed with exit $($uninstallProc.ExitCode); see $UninstallLog" }
    $installedByThisRun = $false
    Add-Result 'MSI uninstall: exit 0'

    if (-not (Wait-Until -Condition { -not (Get-Service -Name 'rsvault' -ErrorAction SilentlyContinue) } -Seconds 15)) {
        throw 'service rsvault still exists after uninstall'
    }
    Add-Result 'service rsvault gone after uninstall'
    if (-not (Wait-Until -Condition { -not (Test-Path -LiteralPath $InstallDir) } -Seconds 15)) {
        throw "folder $InstallDir still exists after uninstall"
    }
    Add-Result 'folder Program Files\rsvault gone after uninstall'
    if (-not (Wait-Until -Condition { -not (Get-LocalGroup -Name $GroupName -ErrorAction SilentlyContinue) } -Seconds 15)) {
        throw "group $GroupName still exists after uninstall"
    }
    Add-Result 'group rsvault Users gone after uninstall'
    $completed = $true
} catch {
    Write-Log "FAILED: $_"
    throw
} finally {
    $cred = $null
    $secondPassword = $null
    Invoke-VaultCleanup
    if (($installedByThisRun -or $resumeInstalled) -and -not $uninstallAttempted -and -not $phasePending) {
        try {
            Write-Log 'cleanup: uninstalling MSI after failure (UAC prompt)'
            if (Test-Path -LiteralPath $UninstallLog) { Remove-Item -LiteralPath $UninstallLog -Force -ErrorAction SilentlyContinue }
            $cleanupArgs = @('/x', ('"' + $Msi + '"'), '/qn', '/l*v', ('"' + $UninstallLog + '"'))
            $cleanupProc = Start-Process -FilePath (Join-Path $env:SystemRoot 'System32\msiexec.exe') -Verb RunAs -Wait -PassThru -ArgumentList $cleanupArgs
            Write-Log "cleanup: uninstall exit $($cleanupProc.ExitCode)"
        } catch {
            Write-Log "cleanup: uninstall failed: $_"
        }
    }
}
if ($completed) { Write-Log 'done' }
