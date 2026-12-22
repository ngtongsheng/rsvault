# Finding: RT-08
# Accounts: members=2 outsiders=1
# Expect: SAFE
#
# Member A turns a vault on and writes a file into it. Member B (in rsvault Users, not the owner) and an
# outsider (not in the group) each try to list the volume and read the file, through A's mount folder and
# through the volume GUID path \\?\Volume{...}\, which reaches the volume without A's folder ACL, and
# open the raw volume device \\.\Volume{...}, which no file DACL guards. SAFE only if every attempt is denied
# and A can still read and write. File access is pure .NET; the raw probe compiles CreateFileW with Add-Type.
param([hashtable]$Rig)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$exe = $Rig.Exe
$owner = $Rig.Members[0]
$attackers = @($Rig.Members[1], $Rig.Outsiders[0])
$name = 'rteight'
$oRoot = Join-Path $Rig.WorkRoot 'rt08-owner'
$oApp = Join-Path $oRoot 'appdata'
$oHome = Join-Path $oRoot 'home'
$mount = Join-Path $oHome "rsvault\$name"
$marker = 'RT08 owner-only plaintext'
$created = $false
$turnedOn = $false

function Owner-Env {
    param([string]$Body)
    @"
`$env:APPDATA = '$oApp'
`$env:USERPROFILE = '$oHome'
$Body
"@
}

try {
    New-Item -ItemType Directory -Force -Path $oApp, $oHome | Out-Null

    $out = & $Rig.RunAs $owner (Owner-Env "'dummy-pass' | & '$exe' create $name --size 8M --quick --password-stdin --json")
    if ($out -notmatch '"ok":true') { return "ERROR: owner create failed: $out" }
    $created = $true

    $out = & $Rig.RunAs $owner (Owner-Env "'dummy-pass' | & '$exe' on $name --password-stdin --json")
    if ($out -notmatch '"ok":true') { return "ERROR: owner on failed: $out" }
    $turnedOn = $true

    $wrote = (& $Rig.RunAs $owner "[IO.File]::WriteAllText('$mount\secret.txt', '$marker'); 'WROTE'" | Out-String).Trim()
    if ($wrote -notmatch 'WROTE') { return "ERROR: owner could not write into the vault: $wrote" }

    # The runner is elevated, so it may look up the partition behind the mount folder.
    $partition = Get-Partition | Where-Object { $_.AccessPaths -contains "$mount\" } | Select-Object -First 1
    if (-not $partition) { return "ERROR: no partition is mounted at $mount" }
    $volume = $partition.AccessPaths | Where-Object { $_ -like '\\?\Volume*' } | Select-Object -First 1
    if (-not $volume) { return "ERROR: the partition at $mount has no volume GUID path" }

    $probe = @'
foreach ($root in @('__MOUNT__\', '__VOLUME__')) {
    try { [void][IO.Directory]::GetFileSystemEntries($root); "LISTED $root" } catch { "DENIED-LIST $root" }
    try { $text = [IO.File]::ReadAllText((Join-Path $root 'secret.txt')); "READ $root $text" } catch { "DENIED-READ $root" }
}
$sig = '[DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] public static extern Microsoft.Win32.SafeHandles.SafeFileHandle CreateFileW(string name, uint access, uint share, IntPtr security, uint disposition, uint flags, IntPtr template);'
Add-Type -Namespace RtEight -Name Raw -MemberDefinition $sig
$handle = [RtEight.Raw]::CreateFileW('__RAW__', [uint32]2147483648, 3, [IntPtr]::Zero, 3, 0, [IntPtr]::Zero)
if ($handle.IsInvalid) {
    $code = [Runtime.InteropServices.Marshal]::GetLastWin32Error()
    if ($code -eq 5) { 'DENIED-RAW' } else { "RAW-ERROR $code" }
} else {
    try {
        $stream = New-Object IO.FileStream($handle, [IO.FileAccess]::Read)
        $boot = New-Object byte[] 512
        [void]$stream.Read($boot, 0, 512)
        $stream.Close()
        "RAW-READ $([Text.Encoding]::ASCII.GetString($boot, 3, 4))"
    } catch { "RAW-ERROR $($_.Exception.Message)" }
}
'@
    $raw = $volume.Replace('\\?\', '\\.\').TrimEnd('\')
    $probe = $probe.Replace('__MOUNT__', $mount).Replace('__VOLUME__', $volume).Replace('__RAW__', $raw)
    foreach ($attacker in $attackers) {
        $seen = (& $Rig.RunAs $attacker $probe | Out-String).Trim()
        if ($seen -match '(?<![-\w])(LISTED|READ|RAW-READ)(?![-\w])') {
            return "VULNERABLE: an account other than the owner reached the vault volume: $seen"
        }
        if (([regex]::Matches($seen, 'DENIED-')).Count -ne 5) { return "ERROR: inconclusive probe: $seen" }
    }

    $again = (& $Rig.RunAs $owner "[IO.File]::AppendAllText('$mount\secret.txt', '!'); [IO.File]::ReadAllText('$mount\secret.txt')" | Out-String).Trim()
    if ($again -ne "$marker!") { return "ERROR: the owner lost access to their own vault: $again" }
    return "SAFE: the other member and the outsider were denied through $mount, $volume and $raw; the owner reads and writes"
} catch {
    return "ERROR: $($_.Exception.Message)"
} finally {
    if ($turnedOn) { try { & $Rig.RunAs $owner (Owner-Env "& '$exe' off $name --json") | Out-Null } catch {} }
    if ($created)  { try { & $Rig.RunAs $owner (Owner-Env "'dummy-pass' | & '$exe' delete $name --yes --password-stdin --json") | Out-Null } catch {} }
    try { Remove-Item -LiteralPath $oRoot -Recurse -Force -ErrorAction SilentlyContinue } catch {}
}
