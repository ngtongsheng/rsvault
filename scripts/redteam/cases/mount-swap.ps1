# Shared by the RT-11 cases; not a case itself. A member turns on a vault of their own and, once the service has
# checked and holds the mount folder, points a junction at a folder only administrators can write:
#   Above: the mount folder is <link>\leaf and <link> is re-pointed.
#   Leaf:  the empty mount folder itself is turned into a junction, which needs only attribute access.
# VULNERABLE if the vault volume ends up on the protected folder.
param([hashtable]$Rig, [ValidateSet('Above', 'Leaf')][string]$Swap)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$exe = $Rig.Exe
$attacker = $Rig.Members[0]
$name = 'rteleven'
$root = Join-Path $Rig.WorkRoot "rt11-$($Swap.ToLower())"
$protected = Join-Path $root 'protected'
$target = Join-Path $protected 'leaf'
$own = Join-Path $root 'own'
$link = Join-Path $root 'link'
if ($Swap -eq 'Above') { $mount = "$link\leaf"; $convert = $link; $pointAt = $protected }
else { $mount = "$own\leaf"; $convert = $mount; $pointAt = $target }
$prefix = "`$env:APPDATA = '$root\appdata'; `$env:USERPROFILE = '$root\home'`n"
$isLink = { param($Path) ([IO.File]::GetAttributes($Path) -band [IO.FileAttributes]::ReparsePoint) -ne 0 }

$attack = @'
Add-Type -TypeDefinition @"
using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;
public static class MountSwap {
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern SafeFileHandle CreateFileW(string path, uint access, uint share, IntPtr security, uint disposition, uint flags, IntPtr template);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool DeviceIoControl(SafeFileHandle handle, uint code, byte[] input, int inputLength, IntPtr output, int outputLength, out int returned, IntPtr overlapped);
    // Someone holds the folder without delete sharing.
    public static bool IsHeld(string path) {
        using (SafeFileHandle handle = CreateFileW(path, 0x00010000, 7, IntPtr.Zero, 3, 0x02200000, IntPtr.Zero)) {
            return handle.IsInvalid && Marshal.GetLastWin32Error() == 32;
        }
    }
    // Makes the folder a junction, or re-points one. Returns 0 or the Windows error.
    public static int Point(string folder, string target) {
        using (SafeFileHandle handle = CreateFileW(folder, 0x100, 7, IntPtr.Zero, 3, 0x02200000, IntPtr.Zero)) {
            if (handle.IsInvalid) return Marshal.GetLastWin32Error();
            byte[] real = Encoding.Unicode.GetBytes(@"\??\" + target);
            byte[] shown = Encoding.Unicode.GetBytes(target);
            MemoryStream stream = new MemoryStream();
            BinaryWriter writer = new BinaryWriter(stream);
            writer.Write(0xA0000003u);
            writer.Write((ushort)(8 + real.Length + 2 + shown.Length + 2));
            writer.Write((ushort)0);
            writer.Write((ushort)0);
            writer.Write((ushort)real.Length);
            writer.Write((ushort)(real.Length + 2));
            writer.Write((ushort)shown.Length);
            writer.Write(real);
            writer.Write((ushort)0);
            writer.Write(shown);
            writer.Write((ushort)0);
            byte[] buffer = stream.ToArray();
            int returned;
            return DeviceIoControl(handle, 0x000900A4, buffer, buffer.Length, IntPtr.Zero, 0, out returned, IntPtr.Zero) ? 0 : Marshal.GetLastWin32Error();
        }
    }
}
"@
$info = New-Object Diagnostics.ProcessStartInfo
$info.FileName = '__EXE__'
$info.Arguments = 'on __NAME__ --password-stdin --json'
$info.UseShellExecute = $false
$info.CreateNoWindow = $true
$info.RedirectStandardInput = $true
$info.RedirectStandardOutput = $true
$on = [Diagnostics.Process]::Start($info)
$on.StandardInput.WriteLine('dummy-pass')
$on.StandardInput.Close()
$swapped = 'SWAP none: the folder was never held'
while (-not $on.HasExited) {
    if ([MountSwap]::IsHeld('__MOUNT__')) {
        $code = [MountSwap]::Point('__CONVERT__', '__POINTAT__')
        if ($code -eq 0) { $swapped = 'SWAP ok' } else { $swapped = "SWAP refused by Windows, error $code" }
        break
    }
    [Threading.Thread]::Sleep(1)
}
$reply = $on.StandardOutput.ReadToEnd()
$on.WaitForExit()
$swapped
"ON $reply"
'@
$attack = $attack.Replace('__EXE__', $exe).Replace('__NAME__', $name).Replace('__MOUNT__', $mount).Replace('__CONVERT__', $convert).Replace('__POINTAT__', $pointAt)

$created = $false
try {
    New-Item -ItemType Directory -Force -Path $target, "$own\leaf", "$root\appdata", "$root\home" | Out-Null
    & icacls.exe $protected '/inheritance:r' '/grant:r' '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
    if ($LASTEXITCODE -ne 0) { return "ERROR: icacls failed on $protected" }

    $setup = "'dummy-pass' | & '$exe' create $name --size 8M --quick --path '$root\$name.rsv' --mount '$mount' --password-stdin --json"
    if ($Swap -eq 'Above') { $setup = "cmd.exe /c mklink /J '$link' '$own' | Out-Null`n$setup" }
    $out = & $Rig.RunAs $attacker ($prefix + $setup)
    if ($out -notmatch '"ok":true') { return "ERROR: ($Swap) create failed: $out" }
    $created = $true

    $denied = & $Rig.RunAs $attacker "try { [IO.File]::WriteAllText('$target\x', 'x'); 'WROTE' } catch { 'DENIED' }"
    if ($denied -notmatch '^DENIED') { return "ERROR: ($Swap) the member can already write to the protected folder: $denied" }

    $seen = (& $Rig.RunAs $attacker ($prefix + $attack) | Out-String).Trim()
    if (& $isLink $target) { return "VULNERABLE: ($Swap) the member's vault is mounted on the protected folder: $seen" }
    if ($seen -match 'SWAP ok') { return "SAFE: ($Swap) swapped in time, but nothing was mounted on the protected folder: $seen" }
    if ($seen -match 'junction or symbolic link') { return "SAFE: ($Swap) the service refused the mount folder: $seen" }
    return "ERROR: ($Swap) inconclusive: $seen"
} catch {
    return "ERROR: ($Swap) $($_.Exception.Message)"
} finally {
    if ($created) {
        try { & $Rig.RunAs $attacker ($prefix + "& '$exe' off $name --json") | Out-Null } catch {}
        try { & $Rig.RunAs $attacker ($prefix + "'dummy-pass' | & '$exe' delete $name --yes --password-stdin --json") | Out-Null } catch {}
    }
    # A mount point or junction left behind would stop the runner from removing the work root.
    foreach ($path in $target, $link, "$own\leaf") {
        try { if (& $isLink $path) { [IO.Directory]::Delete($path) } } catch {}
    }
    try { Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue } catch {}
}
