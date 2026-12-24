<#
.SYNOPSIS
Tests, in Windows Sandbox, whether an exFAT volume that is on can be closed to every account but its owner, SYSTEM and
Administrators.

.DESCRIPTION
Makes a 32 MiB exFAT disk in the sandbox and attacks it from a second standard account: without protection, with only an
access list on the volume device, and with the protection that works. Prints one line per attack with the outcomes, then
the owner's checks and the attach races. Takes 5 to 10 minutes and needs no elevation on this PC. The findings are in
privacy-result.md.
#>
param([int]$TimeoutSeconds = 1500)

$ErrorActionPreference = 'Stop'

# The VM and window processes mark a running sandbox. Only one can run, and one this script did not start must not be closed.
$vmProcess = 'vmmemWindowsSandbox'
$windowProcesses = 'WindowsSandboxRemoteSession', 'WindowsSandboxClient'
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

$work = Join-Path $env:TEMP ('shared-vault-privacy-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $work | Out-Null

# Win32 calls for all three accounts. C# 5: the sandbox compiles it with Windows PowerShell.
Set-Content -LiteralPath (Join-Path $work 'spike.cs') -Encoding ASCII -Value @'
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using Microsoft.Win32.SafeHandles;

public static class Native
{
    public const uint GenericRead = 0x80000000, GenericWrite = 0x40000000, ReadControl = 0x20000, WriteDac = 0x40000;
    // List (or read data), traverse, read attributes, synchronize.
    public const uint Directory = 0x1000A1;
    // The same without read data: what a standard account gets on a volume device by default.
    public const uint VolumeTraverse = 0x1000A0;
    const uint ShareAll = 7, BackupSemantics = 0x02000000;

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern SafeFileHandle CreateFileW(string name, uint access, uint share, IntPtr security, uint disposition, uint flags, IntPtr template);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool ReadFile(SafeFileHandle handle, byte[] buffer, int length, out int done, IntPtr overlapped);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool WriteFile(SafeFileHandle handle, byte[] buffer, int length, out int done, IntPtr overlapped);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool SetFilePointerEx(SafeFileHandle handle, long distance, IntPtr position, uint method);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool GetFileInformationByHandle(SafeFileHandle handle, [Out] uint[] information);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool GetFileInformationByHandleEx(SafeFileHandle handle, int kind, byte[] buffer, int length);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern SafeFileHandle OpenFileById(SafeFileHandle hint, long[] descriptor, uint access, uint share, IntPtr security, uint flags);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool ReadDirectoryChangesW(SafeFileHandle handle, byte[] buffer, int length, bool tree, uint filter, out int done, IntPtr overlapped, IntPtr routine);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool CancelIoEx(SafeFileHandle handle, IntPtr overlapped);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern int QueryDosDeviceW(string name, [Out] char[] target, int length);
    [DllImport("advapi32.dll", SetLastError = true)]
    static extern bool GetKernelObjectSecurity(SafeFileHandle handle, uint what, byte[] descriptor, int length, out int needed);
    [DllImport("advapi32.dll", SetLastError = true)]
    static extern bool SetKernelObjectSecurity(SafeFileHandle handle, uint what, byte[] descriptor);

    [StructLayout(LayoutKind.Sequential)]
    struct UnicodeString { public ushort Length, MaximumLength; public IntPtr Buffer; }
    [StructLayout(LayoutKind.Sequential)]
    struct ObjectAttributes { public int Length; public IntPtr Root; public IntPtr Name; public uint Attributes; public IntPtr Security, Quality; }
    [DllImport("ntdll.dll")]
    static extern int NtCreateFile(out SafeFileHandle handle, uint access, ref ObjectAttributes attributes, [Out] IntPtr[] status, IntPtr size,
        uint fileAttributes, uint share, uint disposition, uint options, IntPtr ea, uint eaLength);
    [DllImport("ntdll.dll")]
    static extern int RtlNtStatusToDosError(int status);

    [StructLayout(LayoutKind.Sequential)]
    struct StorageType { public uint Device; public Guid Vendor; }
    [DllImport("virtdisk.dll", CharSet = CharSet.Unicode)]
    static extern int OpenVirtualDisk(ref StorageType type, string path, uint access, uint flags, IntPtr parameters, out SafeFileHandle handle);
    [DllImport("virtdisk.dll")]
    static extern int AttachVirtualDisk(SafeFileHandle handle, IntPtr security, uint flags, uint providerFlags, IntPtr parameters, IntPtr overlapped);
    [DllImport("virtdisk.dll", CharSet = CharSet.Unicode)]
    static extern int GetVirtualDiskPhysicalPath(SafeFileHandle handle, ref int bytes, StringBuilder path);

    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool DeviceIoControl(SafeFileHandle handle, uint code, byte[] input, int inputLength, byte[] output, int outputLength, out int done, IntPtr overlapped);

    static void Check(bool ok) { if (!ok) throw new Win32Exception(Marshal.GetLastWin32Error()); }
    static void CheckCode(int code) { if (code != 0) throw new Win32Exception(code); }

    public static SafeFileHandle Open(string path, uint access, bool create)
    {
        SafeFileHandle handle = CreateFileW(path, access, ShareAll, IntPtr.Zero, create ? 2u : 3u, BackupSemantics, IntPtr.Zero);
        Check(!handle.IsInvalid);
        return handle;
    }

    public static byte[] Read(SafeFileHandle handle, int length) { return ReadAt(handle, 0, length); }

    public static byte[] ReadAt(SafeFileHandle handle, long offset, int length)
    {
        Check(SetFilePointerEx(handle, offset, IntPtr.Zero, 0));
        byte[] buffer = new byte[length];
        int done;
        Check(ReadFile(handle, buffer, length, out done, IntPtr.Zero));
        Array.Resize(ref buffer, done);
        return buffer;
    }

    public static void Write(SafeFileHandle handle, byte[] bytes) { WriteAt(handle, 0, bytes); }

    public static void WriteAt(SafeFileHandle handle, long offset, byte[] bytes)
    {
        Check(SetFilePointerEx(handle, offset, IntPtr.Zero, 0));
        int done;
        Check(WriteFile(handle, bytes, bytes.Length, out done, IntPtr.Zero));
    }

    public static long FileId(SafeFileHandle handle)
    {
        uint[] information = new uint[13];
        Check(GetFileInformationByHandle(handle, information));
        return ((long)information[11] << 32) | information[12];
    }

    public static SafeFileHandle OpenId(SafeFileHandle hint, long id)
    {
        // FILE_ID_DESCRIPTOR: size 24, type 0 (a 64-bit ID), the ID, padding.
        SafeFileHandle handle = OpenFileById(hint, new long[] { 24, id, 0 }, GenericRead, ShareAll, IntPtr.Zero, 0);
        Check(!handle.IsInvalid);
        return handle;
    }

    public static SafeFileHandle OpenRelative(SafeFileHandle root, string name)
    {
        IntPtr text = Marshal.StringToHGlobalUni(name);
        IntPtr unicode = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(UnicodeString)));
        try
        {
            UnicodeString value = new UnicodeString();
            value.Length = value.MaximumLength = (ushort)(name.Length * 2);
            value.Buffer = text;
            Marshal.StructureToPtr(value, unicode, false);
            ObjectAttributes attributes = new ObjectAttributes();
            attributes.Length = Marshal.SizeOf(typeof(ObjectAttributes));
            attributes.Root = root.DangerousGetHandle();
            attributes.Name = unicode;
            attributes.Attributes = 0x40;
            SafeFileHandle handle;
            // Open existing, synchronous, not a directory.
            int status = NtCreateFile(out handle, GenericRead | 0x100000, ref attributes, new IntPtr[2], IntPtr.Zero, 0, ShareAll, 1, 0x60, IntPtr.Zero, 0);
            if (status != 0) throw new Win32Exception(RtlNtStatusToDosError(status));
            return handle;
        }
        finally { Marshal.FreeHGlobal(unicode); Marshal.FreeHGlobal(text); }
    }

    public static int List(SafeFileHandle directory)
    {
        byte[] buffer = new byte[65536];
        Check(GetFileInformationByHandleEx(directory, 11, buffer, buffer.Length));
        int count = 1;
        for (int at = 0, next; (next = BitConverter.ToInt32(buffer, at)) != 0; at += next) count++;
        return count;
    }

    public static string WaitForChange(SafeFileHandle directory)
    {
        byte[] buffer = new byte[4096];
        int error = -1;
        Thread thread = new Thread(delegate()
        {
            int done;
            error = ReadDirectoryChangesW(directory, buffer, buffer.Length, true, 0x1F, out done, IntPtr.Zero, IntPtr.Zero) ? 0 : Marshal.GetLastWin32Error();
        });
        thread.IsBackground = true;
        thread.Start();
        if (!thread.Join(10000)) { CancelIoEx(directory, IntPtr.Zero); throw new TimeoutException("nothing in 10 s"); }
        CheckCode(error);
        return Encoding.Unicode.GetString(buffer, 12, BitConverter.ToInt32(buffer, 8));
    }

    // Empty when the name does not exist. A null name lists every name.
    public static string[] DosDevice(string name)
    {
        char[] target = new char[1 << 20];
        int length = QueryDosDeviceW(name, target, target.Length);
        return new string(target, 0, length).Split(new char[] { '\0' }, StringSplitOptions.RemoveEmptyEntries);
    }

    public static string GetSddl(string device)
    {
        using (SafeFileHandle handle = Open(device, ReadControl, false))
        {
            byte[] descriptor = new byte[4096];
            int needed;
            Check(GetKernelObjectSecurity(handle, 7, descriptor, descriptor.Length, out needed));
            return new System.Security.AccessControl.RawSecurityDescriptor(descriptor, 0).GetSddlForm(System.Security.AccessControl.AccessControlSections.All);
        }
    }

    public static void SetSddl(string device, string sddl)
    {
        System.Security.AccessControl.RawSecurityDescriptor parsed = new System.Security.AccessControl.RawSecurityDescriptor(sddl);
        byte[] descriptor = new byte[parsed.BinaryLength];
        parsed.GetBinaryForm(descriptor, 0);
        using (SafeFileHandle handle = Open(device, WriteDac, false)) Check(SetKernelObjectSecurity(handle, 4, descriptor));
    }

    // The disk stays attached until the returned handle is closed.
    public static SafeFileHandle Attach(string path, out int disk)
    {
        StorageType type = new StorageType();
        type.Device = 2;
        type.Vendor = new Guid("EC984AEC-A0F9-47e9-901F-71415A66345B");
        SafeFileHandle handle;
        CheckCode(OpenVirtualDisk(ref type, path, 0x3F0000, 0, IntPtr.Zero, out handle));
        // Without a drive letter.
        CheckCode(AttachVirtualDisk(handle, IntPtr.Zero, 2, 0, IntPtr.Zero, IntPtr.Zero));
        StringBuilder name = new StringBuilder(260);
        int bytes = 520;
        CheckCode(GetVirtualDiskPhysicalPath(handle, ref bytes, name));
        disk = int.Parse(name.ToString().Substring(@"\\.\PhysicalDrive".Length));
        return handle;
    }

    // IOCTL_DISK_SET_DISK_ATTRIBUTES, not kept over a restart.
    public static void SetOffline(int disk, bool offline)
    {
        byte[] request = new byte[40];
        request[0] = 40;
        request[8] = offline ? (byte)1 : (byte)0;
        request[16] = 1;
        int done;
        using (SafeFileHandle handle = Open(@"\\.\PhysicalDrive" + disk, GenericRead | GenericWrite, false))
            Check(DeviceIoControl(handle, 0x7C0F4, request, request.Length, null, 0, out done, IntPtr.Zero));
    }

    public static string WaitForVolume(int disk)
    {
        Stopwatch clock = Stopwatch.StartNew();
        while (clock.ElapsedMilliseconds < 30000)
        {
            string[] target = DosDevice("Harddisk" + disk + "Partition1");
            if (target.Length > 0) return target[0];
        }
        throw new TimeoutException("the volume did not appear");
    }
}

// What the outsider does. Every method returns "YES ..." when the attack worked and "no ..." when it did not.
public static class Attack
{
    const string Marker = "secret of the owner";
    static readonly List<SafeFileHandle> none = new List<SafeFileHandle>();
    static SafeFileHandle oldFile, oldDirectory, oldNotify, oldVolume;

    static string Try(Func<string> attack)
    {
        try { return "YES" + attack(); }
        catch (Win32Exception e) { return "no (error " + e.NativeErrorCode + ")"; }
        catch (TimeoutException e) { return "no (" + e.Message + ")"; }
    }

    static string ReadMarker(SafeFileHandle handle)
    {
        using (handle)
        {
            if (Encoding.ASCII.GetString(Native.Read(handle, 512)).StartsWith(Marker)) return "";
            throw new TimeoutException("other content");
        }
    }

    public static string Path(string root)
    {
        return "read " + Try(delegate { return ReadMarker(Native.Open(root + "secret.txt", Native.GenericRead, false)); })
            + ", write " + Try(delegate
            {
                using (SafeFileHandle handle = Native.Open(root + "intruder.txt", Native.GenericWrite, true)) Native.Write(handle, new byte[] { 65 });
                return "";
            });
    }

    public static string Raw(string device)
    {
        return "read " + Try(delegate { using (SafeFileHandle h = Native.Open(device, Native.GenericRead, false)) Native.Read(h, 512); return ""; })
            + ", write access " + Try(delegate { Native.Open(device, Native.GenericRead | Native.GenericWrite, false).Close(); return ""; })
            + ", open without data access " + Try(delegate { Native.Open(device, 0, false).Close(); return ""; });
    }

    public static string ById(string volume, long id)
    {
        return "hint root folder " + Try(delegate { using (SafeFileHandle h = Native.Open(volume + "\\", 0x80, false)) return ReadMarker(Native.OpenId(h, id)); })
            + ", hint volume " + Try(delegate { using (SafeFileHandle h = Native.Open(volume, 0x80, false)) return ReadMarker(Native.OpenId(h, id)); });
    }

    public static string List(string root)
    {
        return Try(delegate { using (SafeFileHandle h = Native.Open(root, Native.Directory, false)) return " " + (Native.List(h) > 0 ? "names seen" : ""); });
    }

    public static string Notify(string root)
    {
        return Try(delegate { using (SafeFileHandle h = Native.Open(root, Native.Directory, false)) return " saw " + Native.WaitForChange(h); });
    }

    public static string OpenOld(string volume)
    {
        oldFile = Native.Open(volume + "\\secret.txt", Native.GenericRead, false);
        oldDirectory = Native.Open(volume + "\\", Native.Directory, false);
        oldNotify = Native.Open(volume + "\\", Native.Directory, false);
        oldVolume = Native.Open(volume, Native.VolumeTraverse, false);
        return "opened";
    }

    static string Relative(SafeFileHandle root)
    {
        string plain = Try(delegate { return ReadMarker(Native.OpenRelative(root, "secret.txt")); });
        return plain.StartsWith("YES") ? plain : plain + " and with a leading backslash "
            + Try(delegate { return ReadMarker(Native.OpenRelative(root, "\\secret.txt")); });
    }

    public static string OldFile() { return Try(delegate { Native.Read(oldFile, 19); return ""; }); }
    public static string OldList() { return Try(delegate { Native.List(oldDirectory); return ""; }); }
    public static string OldRelative() { return Relative(oldDirectory); }
    public static string OldVolume() { return Relative(oldVolume); }
    public static string OldId(long id) { return Try(delegate { return ReadMarker(Native.OpenId(oldDirectory, id)); }); }
    public static string OldNotify() { return Try(delegate { return " saw " + Native.WaitForChange(oldNotify); }); }

    // Hammers every volume number while the administrator attaches the disk, and keeps whatever it can open.
    public static string Race(string stopFile, string readyFile, long lastVolume)
    {
        const string device = @"\\?\GLOBALROOT\Device\HarddiskVolume";
        List<SafeFileHandle> files = new List<SafeFileHandle>(), volumes = new List<SafeFileHandle>(), roots = new List<SafeFileHandle>();
        // Every volume that appears gets the next number, so the 32 after the last one are all it can become.
        long lowest = lastVolume + 1;
        System.IO.File.WriteAllText(readyFile, "");
        long tries = 0, first = 0, last = 0;
        Stopwatch check = Stopwatch.StartNew();
        while (true)
        {
            if (check.ElapsedMilliseconds > 100) { if (System.IO.File.Exists(stopFile)) break; check.Restart(); }
            for (long i = lowest; i < lowest + 32; i++)
            {
                tries++;
                try
                {
                    SafeFileHandle file = Native.Open(device + i + "\\secret.txt", Native.GenericRead, false);
                    last = DateTime.UtcNow.Ticks;
                    if (first == 0) first = last;
                    if (files.Count < 50) files.Add(file); else file.Close();
                }
                catch (Win32Exception) { }
                if (volumes.Count < 50) try { volumes.Add(Native.Open(device + i, Native.VolumeTraverse, false)); } catch (Win32Exception) { }
                if (roots.Count < 50) try { roots.Add(Native.Open(device + i + "\\", Native.Directory, false)); } catch (Win32Exception) { }
            }
        }
        int heldReads = 0;
        foreach (SafeFileHandle file in files) if (Try(delegate { return ReadMarker(file); }).StartsWith("YES")) heldReads++;
        foreach (List<SafeFileHandle> set in new List<SafeFileHandle>[] { volumes, roots })
            foreach (SafeFileHandle handle in set) { if (Relative(handle).StartsWith("YES")) heldReads++; handle.Close(); }
        string held = files.Count + " file, " + volumes.Count + " volume, " + roots.Count + " root handles kept; " + heldReads + " still reach the file";
        return (first == 0 ? "file never opened" : "FILE OPENED for " + (last - first) / 10000 + " ms") + " in " + tries + " tries; " + held;
    }
}
'@

# Runs as the owner or the outsider: takes commands from its folder until told to quit. One process for the whole run,
# so that handles opened early can be tried again later.
Set-Content -LiteralPath (Join-Path $work 'worker.ps1') -Encoding ASCII -Value @'
param([Parameter(Mandatory)][string]$Folder)
$ErrorActionPreference = 'Stop'
$env:TEMP = $Folder
$env:TMP = $Folder

function Test-Owner([string]$Root) {
    function Step([string]$Name, [scriptblock]$Do) {
        try { "$Name=$(& $Do)" } catch { "$Name=FAILED $($_.Exception.Message)" }
    }
    $checks = @(
        Step 'read' { [IO.File]::ReadAllText("$($Root)secret.txt").Trim() -eq 'secret of the owner' }
        Step 'write' { [IO.File]::WriteAllText("$($Root)mine.txt", 'x'); [IO.File]::ReadAllText("$($Root)mine.txt") -eq 'x' }
        Step 'rename' { [IO.File]::Move("$($Root)mine.txt", "$($Root)renamed.txt"); [IO.File]::Exists("$($Root)renamed.txt") }
        Step 'new folder' { [IO.Directory]::CreateDirectory("$($Root)new").Exists }
        Step 'delete' { [IO.File]::Delete("$($Root)renamed.txt"); [IO.Directory]::Delete("$($Root)new"); -not [IO.File]::Exists("$($Root)renamed.txt") }
        Step 'listing' { @([IO.Directory]::GetFileSystemEntries($Root)).Count -gt 0 }
        Step 'shell folder items' { @((New-Object -ComObject Shell.Application).NameSpace($Root).Items()).Count -gt 0 }
    )
    if ($Root.Length -eq 3) {
        $drive = New-Object IO.DriveInfo $Root
        $checks += Step 'label' { $drive.VolumeLabel }
        $checks += Step 'format' { $drive.DriveFormat }
        $checks += Step 'drive type' { $drive.DriveType }
        $checks += Step 'free space' { $drive.AvailableFreeSpace -gt 0 -and $drive.TotalSize -gt $drive.AvailableFreeSpace }
        $checks += Step 'shell drive name' { (New-Object -ComObject Shell.Application).NameSpace(17).ParseName($Root).Name }
        $checks += Step 'shell free space' { (New-Object -ComObject Shell.Application).NameSpace(17).ParseName($Root).ExtendedProperty('System.FreeSpace') -gt 0 }
    }
    $checks -join ', '
}

function Get-Token {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $admin = ([Security.Principal.WindowsPrincipal]$identity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    $bypass = [bool]((whoami.exe /priv) -match 'SeChangeNotifyPrivilege.*Enabled')
    "administrator=$admin, may skip traverse checks=$bypass"
}

try {
    Add-Type -Path (Join-Path (Split-Path $Folder) 'spike.cs')
    for ($id = 1; ; $id++) {
        while (-not (Test-Path -LiteralPath "$Folder\$id.cmd")) { Start-Sleep -Milliseconds 50 }
        $name, $arguments = @(Get-Content -LiteralPath "$Folder\$id.cmd")
        if ($name -eq 'quit') { exit 0 }
        try {
            $answer = switch ($name) {
                'Test-Owner' { Test-Owner $arguments }
                'Get-Token' { Get-Token }
                default { ([Attack]::$name).Invoke([object[]]@($arguments | Where-Object { $_ })) }
            }
        } catch { $answer = "BROKEN $($_.Exception.GetBaseException().Message)" }
        Set-Content -LiteralPath "$Folder\$id.tmp" -Value $answer
        Rename-Item -LiteralPath "$Folder\$id.tmp" -NewName "$id.out"
    }
} catch { Set-Content -LiteralPath "$Folder\failed" -Value "$_" }
'@

# Runs as the sandbox's administrator. ASCII only.
# result.txt is renamed into place so the host never reads a half-written file.
# The guest shuts itself down: killing the host processes instead leaves the VM running.
Set-Content -LiteralPath (Join-Path $work 'guest.ps1') -Encoding ASCII -Value @'
$ErrorActionPreference = 'Stop'
$share = 'C:\spike'
$run = 'C:\run'
$lines = New-Object Collections.Generic.List[string]
# The host shows progress.txt when the run does not end.
function Add-Line([string]$Text) {
    $lines.Add($Text)
    Add-Content -LiteralPath "$share\progress.txt" -Value $Text
}
function Send-Result {
    Set-Content -LiteralPath "$share\result.tmp" -Value $lines
    Rename-Item -LiteralPath "$share\result.tmp" -NewName 'result.txt'
    shutdown.exe /s /t 5
}
trap { Add-Line ("error=$_ at line $($_.InvocationInfo.ScriptLineNumber)"); Send-Result; exit 1 }

function Invoke-Tool([string]$Tool, [string[]]$Arguments) {
    $output = & $Tool @Arguments
    if ($LASTEXITCODE -ne 0) { throw "$Tool exit $($LASTEXITCODE): $output" }
}
function Invoke-DiskPart([string[]]$Commands) {
    Set-Content -LiteralPath "$run\diskpart.txt" -Encoding ASCII -Value $Commands
    Invoke-Tool diskpart.exe '/s', "$run\diskpart.txt"
}

New-Item -ItemType Directory -Path $run, "$run\mount" | Out-Null
Copy-Item "$share\spike.cs", "$share\worker.ps1" $run
Add-Type -Path "$run\spike.cs"

# Throwaway accounts in a throwaway sandbox.
$password = 'Dummy-Pw0rd!'
$sids = @{}
$next = @{ owner = 0; outsider = 0 }
$workers = foreach ($who in 'owner', 'outsider') {
    Invoke-Tool net.exe 'user', $who, $password, '/add'
    $sids[$who] = (New-Object Security.Principal.NTAccount $who).Translate([Security.Principal.SecurityIdentifier]).Value
    New-Item -ItemType Directory -Path "$run\$who" | Out-Null
    Invoke-Tool icacls.exe "$run\$who", '/grant', "*$($sids[$who]):(OI)(CI)M"
    $credential = New-Object Management.Automation.PSCredential $who, (ConvertTo-SecureString $password -AsPlainText -Force)
    Start-Process powershell.exe -Credential $credential -LoadUserProfile -WorkingDirectory $run -PassThru -ArgumentList (
        "-NoProfile -ExecutionPolicy Bypass -File $run\worker.ps1 -Folder $run\$who")
}

function Start-Command([string]$Who, [string[]]$Command) {
    $next[$Who]++
    $path = "$run\$Who\$($next[$Who])"
    Set-Content -LiteralPath "$path.new" -Value $Command
    Rename-Item -LiteralPath "$path.new" -NewName "$($next[$Who]).cmd"
}
function Receive-Answer([string]$Who, [scriptblock]$Meanwhile = {}) {
    $path = "$run\$Who\$($next[$Who]).out"
    $deadline = (Get-Date).AddSeconds(90)
    while (-not (Test-Path -LiteralPath $path)) {
        if (Test-Path -LiteralPath "$run\$Who\failed") { throw "$Who failed: $(Get-Content "$run\$Who\failed")" }
        if ((Get-Date) -ge $deadline) { throw "$Who did not answer command $($next[$Who])" }
        & $Meanwhile
        Start-Sleep -Milliseconds 100
    }
    $answer = (Get-Content -LiteralPath $path) -join ' '
    if ($answer -like 'BROKEN*') { throw "$Who, command $($next[$Who]): $answer" }
    $answer
}
function Ask([string]$Who, [string[]]$Command, [scriptblock]$Meanwhile = {}) {
    Start-Command $Who $Command
    Receive-Answer $Who $Meanwhile
}

$vhd = "$run\shared.vhd"
Invoke-DiskPart "create vdisk file=$vhd maximum=32 type=fixed", "select vdisk file=$vhd", 'attach vdisk', 'convert mbr',
    'create partition primary id=07', 'format fs=exfat label=shared quick', 'assign letter=S', "assign mount=$run\mount"
[IO.File]::WriteAllText('S:\secret.txt', 'secret of the owner')
Invoke-DiskPart "select vdisk file=$vhd", 'detach vdisk'

# The FsDepends filter exists for virtual disks only: at every mount of a volume on one it replaces the volume's access list
# with that of the VHD file, which would undo the protection. An iSCSI disk is no virtual disk to Windows, so the filter
# is told not to attach itself to new volumes.
Invoke-Tool reg.exe 'add', 'HKLM\SYSTEM\CurrentControlSet\Services\FsDepends\Instances\FsDepends', '/v', 'Flags', '/t',
    'REG_DWORD', '/d', '1', '/f'

$script:attached = $null
function Mount-Shared {
    $disk = 0
    $script:attached = [Native]::Attach($vhd, [ref]$disk)
    $script:disk = $disk
    $script:device = [Native]::WaitForVolume($disk)
}
function Dismount-Shared { $script:attached.Close(); Start-Sleep -Seconds 2 }
function Find-Guid {
    foreach ($try in 1..100) {
        foreach ($name in [Native]::DosDevice([NullString]::Value)) {
            if ($name -like 'Volume{*' -and [Native]::DosDevice($name)[0] -eq $device) { return "\\?\$name" }
        }
        Start-Sleep -Milliseconds 100
    }
    throw 'the volume has no GUID name'
}
$closed = "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1301bf;;;$($sids['owner']))"
function Get-Protection { [Native]::GetSddl("\\?\GLOBALROOT$device").Replace($sids['owner'], '<owner>') }
function Set-Names {
    if (-not (Test-Path -LiteralPath 'S:\')) { Invoke-Tool mountvol.exe 'S:', "$guid\" }
    if (-not (Test-Path -LiteralPath "$run\mount\secret.txt")) { Invoke-Tool mountvol.exe "$run\mount", "$guid\" }
}
# Not with diskpart: the Virtual Disk Service it starts sometimes deletes the volume's device key when a disk goes offline,
# and DeviceCharacteristics with it.
function Set-Offline {
    [Native]::SetOffline($disk, $true)
    $deadline = (Get-Date).AddSeconds(30)
    while ([Native]::DosDevice("Harddisk$($disk)Partition1").Length -gt 0) {
        if ((Get-Date) -ge $deadline) { throw 'the volume did not go away' }
        Start-Sleep -Milliseconds 20
    }
}
function Set-Online {
    [Native]::SetOffline($disk, $false)
    $script:device = [Native]::WaitForVolume($disk)
    $script:guid = Find-Guid
}
# The registry keys of devices belong to SYSTEM, the account rsvault's service runs as.
function Invoke-RegAsSystem([string]$Arguments) {
    Remove-Item -LiteralPath "$run\system.txt" -ErrorAction SilentlyContinue
    Set-Content -LiteralPath "$run\system.cmd" -Encoding ASCII -Value "reg.exe $Arguments", ">$run\system.tmp echo %errorlevel%",
        "ren $run\system.tmp system.txt"
    Invoke-Tool schtasks.exe '/create', '/tn', 'spike', '/ru', 'SYSTEM', '/sc', 'once', '/st', '00:00', '/f', '/tr', "$run\system.cmd"
    Invoke-Tool schtasks.exe '/run', '/tn', 'spike'
    $deadline = (Get-Date).AddSeconds(30)
    while (-not (Test-Path -LiteralPath "$run\system.txt")) {
        if ((Get-Date) -ge $deadline) { throw 'the SYSTEM task did not end' }
        Start-Sleep -Milliseconds 50
    }
    if ((Get-Content -LiteralPath "$run\system.txt").Trim() -ne '0') { throw "reg as SYSTEM failed: $Arguments" }
}
function Get-VolumeKey {
    $name = @([Native]::DosDevice([NullString]::Value) |
        Where-Object { $_ -like 'STORAGE#Volume#*' -and [Native]::DosDevice($_)[0] -eq $device })[0]
    'HKLM\SYSTEM\CurrentControlSet\Enum\STORAGE\Volume\' + ($name -replace '^STORAGE#Volume#(.*)#\{[^{]*$', '$1')
}

# First candidate: an access list on the volume device, set through a handle.
function Set-ListOnly { [Native]::SetSddl("\\?\GLOBALROOT$device", $closed) }

# What works: the volume is marked as portable, so the volume manager gives it the list from this registry value when it
# starts, and with it the flag that makes Windows check the list on every open of a path, not only of the device.
$storage = 'HKLM\SYSTEM\CurrentControlSet\Control\Storage'
function Get-Characteristics([string]$Key) {
    $path = $Key -replace '^HKLM', 'HKLM:'
    if (-not (Test-Path -LiteralPath $path)) { return 'key gone' }
    $value = (Get-ItemProperty -LiteralPath $path).DeviceCharacteristics
    if ($null -eq $value) { 'value gone' } else { "0x$($value.ToString('x'))" }
}
# The list is read back, and all steps are repeated until it is there. The value is only written while the volume is
# present: a device key made by hand keeps the volume from appearing.
function Close-Volume {
    $descriptor = New-Object Security.AccessControl.RawSecurityDescriptor "O:BAG:SY$closed"
    $bytes = New-Object byte[] $descriptor.BinaryLength
    $descriptor.GetBinaryForm($bytes, 0)
    $script:restarts = @()
    foreach ($attempt in 1..5) {
        $before = $device
        $key = Get-VolumeKey
        Invoke-RegAsSystem "add `"$key`" /v DeviceCharacteristics /t REG_DWORD /d 0x40000 /f"
        Set-Offline
        $offline = Get-Characteristics $key
        Invoke-Tool reg.exe 'add', $storage, '/v', 'HotplugSecurityDescriptor', '/t', 'REG_BINARY', '/d',
            ([BitConverter]::ToString($bytes) -replace '-'), '/f'
        try { Set-Online } finally { Invoke-Tool reg.exe 'delete', $storage, '/v', 'HotplugSecurityDescriptor', '/f' }
        if ([Native]::GetSddl("\\?\GLOBALROOT$device") -eq "O:BAG:SY$closed") { $script:restarts += 'closed'; return }
        $script:restarts += "not closed (characteristics while offline: $offline, after: $(Get-Characteristics (Get-VolumeKey)), " +
            "same key $((Get-VolumeKey) -eq $key), new device $($before -ne $device), list $(Get-Protection))"
    }
    throw "the volume is not closed: $($restarts -join ', ')"
}
function Open-Volume {
    Invoke-RegAsSystem "add `"$(Get-VolumeKey)`" /v DeviceCharacteristics /t REG_DWORD /d 0 /f"
    Set-Offline
    Set-Online
}

$tick = { [IO.File]::WriteAllText('S:\tick.txt', [string](Get-Date).Ticks) }
function Get-Attacks {
    [ordered]@{
        'mount folder'                  = Ask outsider 'Path', "$run\mount\"
        'drive letter'                  = Ask outsider 'Path', 'S:\'
        'volume GUID path'              = Ask outsider 'Path', "$guid\"
        'GLOBALROOT device path'        = Ask outsider 'Path', "\\?\GLOBALROOT$device\"
        'HarddiskNPartition1 path'      = Ask outsider 'Path', "\\?\Harddisk$($disk)Partition1\"
        'device interface path'         = Ask outsider 'Path', "\\?\$interface\"
        'raw volume'                    = Ask outsider 'Raw', $guid
        'PhysicalDriveN'                = Ask outsider 'Raw', "\\.\PhysicalDrive$disk"
        'open by file ID'               = Ask outsider 'ById', $guid, $fileId
        'directory listing'             = Ask outsider 'List', "$guid\"
        'change notifications'          = Ask outsider 'Notify', "$guid\" $tick
    }
}
function Get-OldHandleAttacks {
    [ordered]@{
        'old file handle: read'                    = Ask outsider 'OldFile'
        'old folder handle: listing'               = Ask outsider 'OldList'
        'old folder handle: open a file under it'  = Ask outsider 'OldRelative'
        'old folder handle: open by file ID'       = Ask outsider 'OldId', $fileId
        'old folder handle: change notifications'  = Ask outsider 'OldNotify' $tick
        'old volume handle: open a file under it'  = Ask outsider 'OldVolume'
    }
}

$version = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
Add-Line "windows build: $($version.CurrentBuild).$($version.UBR) $($version.EditionID)"
Add-Line "owner: $(Ask owner 'Get-Token')"
Add-Line "outsider: $(Ask outsider 'Get-Token')"

# Without protection.
Mount-Shared
$guid = Find-Guid
Set-Names
$interface = @([Native]::DosDevice([NullString]::Value) | Where-Object { $_ -like 'STORAGE#Volume#*' -and [Native]::DosDevice($_)[0] -eq $device })[0]
$handle = [Native]::Open("$guid\secret.txt", [Native]::GenericRead, $false)
$fileId = [Native]::FileId($handle)
$handle.Close()
Add-Line "access list by default: $(Get-Protection)"
function Open-Old {
    $opened = Ask outsider 'OpenOld', $guid
    if ($opened -ne 'opened') { throw "the outsider could not open the early handles: $opened" }
}
$without = Get-Attacks
Open-Old
$oldWithout = Get-OldHandleAttacks

Set-ListOnly
Add-Line "access list only: $(Get-Protection)"
$listOnly = Get-Attacks
$oldListOnly = Get-OldHandleAttacks

# From an open volume again, with fresh handles from before the protection.
Set-Offline
Set-Online
Open-Old
Close-Volume
Set-Names
Add-Line "protected: $(Get-Protection)"
$with = Get-Attacks
$oldWith = Get-OldHandleAttacks
foreach ($name in $without.Keys) {
    Add-Line "attack: $name | without: $($without[$name]) | access list only: $($listOnly[$name]) | with: $($with[$name])"
}
foreach ($name in $oldWithout.Keys) {
    Add-Line "attack: $name | without: $($oldWithout[$name]) | access list only: $($oldListOnly[$name]) | with: $($oldWith[$name])"
}
Add-Line "owner, drive letter: $(Ask owner 'Test-Owner', 'S:\')"
Add-Line "owner, mount folder: $(Ask owner 'Test-Owner', "$run\mount\")"
Add-Line "owner, raw volume: $(Ask owner 'Raw', $guid)"

# Does it last?
Invoke-Tool fsutil.exe 'volume', 'dismount', $guid
Add-Line "after a forced dismount: outsider $(Ask outsider 'Path', "$guid\"), owner $(Ask owner 'Path', "$guid\")"
Set-Offline
Set-Online
Add-Line "after disk offline and online: outsider $(Ask outsider 'Path', "$guid\"), $(Get-Protection)"

# Bring the disk online, as an attach does, while the outsider hammers every volume name.
$handle = [Native]::Open("\\.\PhysicalDrive$disk", [Native]::GenericRead, $false)
$start = 512 * [long][BitConverter]::ToUInt32([Native]::Read($handle, 512), 454)
$boot = [Native]::ReadAt($handle, $start, 512)
$handle.Close()
if ([Text.Encoding]::ASCII.GetString($boot, 3, 5) -ne 'EXFAT') { throw 'no exFAT boot sector where the partition starts' }
function Write-Sector([string]$Path, [long]$Offset, [byte[]]$Sector) {
    $handle = [Native]::Open($Path, [Native]::GenericRead -bor [Native]::GenericWrite, $false)
    [Native]::WriteAt($handle, $Offset, $Sector)
    $handle.Close()
}
$tally = [ordered]@{}
function Test-Race([string]$Name, [switch]$HoldSector) {
    Open-Volume
    Set-Offline
    if ($HoldSector) { Write-Sector "\\.\PhysicalDrive$disk" $start (New-Object byte[] 512) }
    $stop = "$run\outsider\stop"
    $ready = "$run\outsider\ready"
    Remove-Item -LiteralPath $stop, $ready -ErrorAction SilentlyContinue
    Start-Command outsider 'Race', $stop, $ready, ($device -replace '^.*HarddiskVolume')
    while (-not (Test-Path -LiteralPath $ready)) { Start-Sleep -Milliseconds 50 }
    $clock = [Diagnostics.Stopwatch]::StartNew()
    try {
        Set-Online
        Close-Volume
        if ($HoldSector) {
            # Only now is there a filesystem to find; the dismount makes Windows look again.
            Write-Sector "\\?\GLOBALROOT$device" 0 $boot
            Invoke-Tool fsutil.exe 'volume', 'dismount', $guid
        }
        $attach = 'attached'
        $detail = "$($clock.ElapsedMilliseconds) ms, restarts: $($restarts -join ', ')"
    } catch {
        $attach = 'ATTACH FAILED'
        $detail = "$_"
    }
    Start-Sleep -Seconds 2
    if ($attach -eq 'attached' -and (Ask owner 'Path', "$guid\") -ne 'read YES, write YES') { $attach = 'OWNER LOCKED OUT' }
    New-Item -ItemType File -Path $stop | Out-Null
    $outsider = Receive-Answer outsider
    if ($attach -ne 'attached') {
        Set-Offline
        Write-Sector "\\.\PhysicalDrive$disk" $start $boot
        Set-Online
    }
    if ($outsider -match ' 0 volume,') { $attach += ' (outsider never found the volume)' }
    $read = if ($outsider -like 'file never opened*; 0 still reach the file') { 'outsider read nothing' } else { 'OUTSIDER READ' }
    $tally["$($Name): $attach, $read"]++
    "$attach, $read; $outsider; $detail"
}
foreach ($round in 1..5) { Add-Line "race, plain attach, round $($round): $(Test-Race 'plain attach')" }
foreach ($round in 1..40) { Add-Line "race, first sector held back, round $($round): $(Test-Race 'first sector held back' -HoldSector)" }
foreach ($name in $tally.Keys) { Add-Line "race total, $($name): $($tally[$name])" }

# Without FsDepends on the volume, the detach can take three minutes.
$key = Get-VolumeKey
Dismount-Shared
Mount-Shared
$guid = Find-Guid
Add-Line "after detach and attach: same device key $((Get-VolumeKey) -eq $key), outsider $(Ask outsider 'Path', "$guid\"), $(Get-Protection)"

foreach ($who in 'owner', 'outsider') { Start-Command $who 'quit' }
Add-Line 'done'
Send-Result
'@

$config = Join-Path $work 'spike.wsb'
Set-Content -LiteralPath $config -Encoding UTF8 -Value @"
<Configuration>
  <vGPU>Disable</vGPU>
  <Networking>Disable</Networking>
  <MappedFolders>
    <MappedFolder>
      <HostFolder>$([Security.SecurityElement]::Escape($work))</HostFolder>
      <SandboxFolder>C:\spike</SandboxFolder>
      <ReadOnly>false</ReadOnly>
    </MappedFolder>
  </MappedFolders>
  <LogonCommand>
    <Command>powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\spike\guest.ps1</Command>
  </LogonCommand>
</Configuration>
"@

$resultPath = Join-Path $work 'result.txt'
try {
    Start-Process -FilePath (Join-Path $env:SystemRoot 'System32\WindowsSandbox.exe') -ArgumentList "`"$config`""
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    $startBy = (Get-Date).AddSeconds(120)
    $started = $false
    while (-not (Test-Path -LiteralPath $resultPath)) {
        # Started right after another one closed, a sandbox can stay at an error window without a VM.
        $started = $started -or [bool](Get-Process -Name $vmProcess -ErrorAction SilentlyContinue)
        if (-not $started -and (Get-Date) -ge $startBy) { throw 'the sandbox VM did not start; wait a minute and run again' }
        if ((Get-Date) -ge $deadline) {
            Get-Content -LiteralPath (Join-Path $work 'progress.txt') -ErrorAction SilentlyContinue | Write-Output
            throw "no result from the sandbox after $TimeoutSeconds seconds"
        }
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

$result | Write-Output
if ($result[-1] -ne 'done') { throw 'the sandbox run failed' }
Remove-Item -LiteralPath $work -Recurse -Force
