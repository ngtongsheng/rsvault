// Attacks on the volume of a shared vault, for the RT-16 cases. C# 5: Windows PowerShell compiles it. From
// spikes/shared-vault/windows/privacy.ps1.
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using Microsoft.Win32.SafeHandles;

public static class VaultNative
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
    [StructLayout(LayoutKind.Sequential)]
    struct UnicodeString { public ushort Length, MaximumLength; public IntPtr Buffer; }
    [StructLayout(LayoutKind.Sequential)]
    struct ObjectAttributes { public int Length; public IntPtr Root; public IntPtr Name; public uint Attributes; public IntPtr Security, Quality; }
    [DllImport("ntdll.dll")]
    static extern int NtCreateFile(out SafeFileHandle handle, uint access, ref ObjectAttributes attributes, [Out] IntPtr[] status, IntPtr size,
        uint fileAttributes, uint share, uint disposition, uint options, IntPtr ea, uint eaLength);
    [DllImport("ntdll.dll")]
    static extern int RtlNtStatusToDosError(int status);

    [DllImport("iphlpapi.dll")]
    static extern int SetTcpEntry(int[] row);

    static void Check(bool ok) { if (!ok) throw new Win32Exception(Marshal.GetLastWin32Error()); }
    static void CheckCode(int code) { if (code != 0) throw new Win32Exception(code); }

    public static SafeFileHandle Open(string path, uint access, bool create)
    {
        SafeFileHandle handle = CreateFileW(path, access, ShareAll, IntPtr.Zero, create ? 2u : 3u, BackupSemantics, IntPtr.Zero);
        Check(!handle.IsInvalid);
        return handle;
    }

    public static byte[] Read(SafeFileHandle handle, int length)
    {
        Check(SetFilePointerEx(handle, 0, IntPtr.Zero, 0));
        byte[] buffer = new byte[length];
        int done;
        Check(ReadFile(handle, buffer, length, out done, IntPtr.Zero));
        Array.Resize(ref buffer, done);
        return buffer;
    }

    public static void Write(SafeFileHandle handle, byte[] bytes)
    {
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

    // Ends one connection on 127.0.0.1, as an administrator.
    public static void Drop(int localPort, int remotePort)
    {
        const int DeleteConnection = 12, Loopback = 0x0100007F;
        CheckCode(SetTcpEntry(new int[] { DeleteConnection, Loopback, Swap(localPort), Loopback, Swap(remotePort) }));
    }

    static int Swap(int port) { return (port & 0xFF) << 8 | port >> 8; }
}

// What the outsider does. Every method returns "YES ..." when the attack worked and "no ..." when it did not.
public static class VaultAttack
{
    const string Marker = "secret of the owner";
    static SafeFileHandle oldFile, oldDirectory, oldVolume;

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
            if (Encoding.ASCII.GetString(VaultNative.Read(handle, 512)).StartsWith(Marker)) return "";
            throw new TimeoutException("other content");
        }
    }

    static string ReadPath(string root) { return Try(delegate { return ReadMarker(VaultNative.Open(root + "secret.txt", VaultNative.GenericRead, false)); }); }

    static string WritePath(string root, string name)
    {
        return Try(delegate
        {
            using (SafeFileHandle handle = VaultNative.Open(root + name, VaultNative.GenericWrite, true)) VaultNative.Write(handle, new byte[] { 65 });
            return "";
        });
    }

    static string List(string root)
    {
        return Try(delegate { using (SafeFileHandle h = VaultNative.Open(root, VaultNative.Directory, false)) { VaultNative.List(h); return ""; } });
    }

    static string OpenDevice(string device, uint access) { return Try(delegate { VaultNative.Open(device, access, false).Close(); return ""; }); }

    // Each root is "name=path\". The first one also takes the attacks that need only one path. volume has no backslash.
    public static string[] All(string[] roots, string volume, string disk, long id)
    {
        List<string> lines = new List<string>();
        foreach (string item in roots)
        {
            string name = item.Substring(0, item.IndexOf('=')), root = item.Substring(item.IndexOf('=') + 1);
            lines.Add(name + ": read|" + ReadPath(root));
            lines.Add(name + ": write|" + WritePath(root, "intruder.txt"));
            lines.Add(name + ": list|" + List(root));
        }
        lines.Add("change notifications|" + Try(delegate { using (SafeFileHandle h = VaultNative.Open(volume + "\\", VaultNative.Directory, false)) { VaultNative.WaitForChange(h); return ""; } }));
        lines.Add("open by file ID|" + Try(delegate { using (SafeFileHandle h = VaultNative.Open(volume + "\\", 0x80, false)) return ReadMarker(VaultNative.OpenId(h, id)); }));
        lines.Add("raw volume: read|" + OpenDevice(volume, VaultNative.GenericRead));
        lines.Add("raw volume: write|" + OpenDevice(volume, VaultNative.GenericRead | VaultNative.GenericWrite));
        lines.Add("raw volume: no data access|" + OpenDevice(volume, 0));
        lines.Add("raw disk: read|" + OpenDevice(disk, VaultNative.GenericRead));
        lines.Add("raw disk: write|" + OpenDevice(disk, VaultNative.GenericRead | VaultNative.GenericWrite));
        lines.Add("raw disk: no data access|" + OpenDevice(disk, 0));
        return lines.ToArray();
    }

    public static void OpenOld(string volume)
    {
        oldFile = VaultNative.Open(volume + "\\secret.txt", VaultNative.GenericRead, false);
        oldDirectory = VaultNative.Open(volume + "\\", VaultNative.Directory, false);
        oldVolume = VaultNative.Open(volume, VaultNative.VolumeTraverse, false);
    }

    public static string[] Old()
    {
        return new string[] {
            "older file handle: read|" + Try(delegate { VaultNative.Read(oldFile, 19); return ""; }),
            "older folder handle: list|" + Try(delegate { VaultNative.List(oldDirectory); return ""; }),
            "older folder handle: open a file under it|" + Relative(oldDirectory),
            "older volume handle: open a file under it|" + Relative(oldVolume),
        };
    }

    static string Relative(SafeFileHandle root)
    {
        string plain = Try(delegate { return ReadMarker(VaultNative.OpenRelative(root, "secret.txt")); });
        return plain.StartsWith("YES") ? plain : plain + " and with a leading backslash "
            + Try(delegate { return ReadMarker(VaultNative.OpenRelative(root, "\\secret.txt")); });
    }

    // Hammers every volume number that the disk can get while it is attached, and keeps whatever it can open. With plant it
    // also tries to leave a file of its own there.
    public static string Race(bool plant, string stopFile, string readyFile, long lastVolume)
    {
        const string device = @"\\?\GLOBALROOT\Device\HarddiskVolume";
        List<SafeFileHandle> files = new List<SafeFileHandle>(), volumes = new List<SafeFileHandle>(), roots = new List<SafeFileHandle>();
        // Every volume that appears gets the next number, so the 32 after the last one are all it can become.
        long lowest = lastVolume + 1;
        System.IO.File.WriteAllText(readyFile, "");
        long tries = 0, first = 0, last = 0;
        bool planted = false;
        Stopwatch check = Stopwatch.StartNew();
        while (true)
        {
            if (check.ElapsedMilliseconds > 100) { if (System.IO.File.Exists(stopFile)) break; check.Restart(); }
            for (long i = lowest; i < lowest + 32; i++)
            {
                tries++;
                try
                {
                    SafeFileHandle file = VaultNative.Open(device + i + "\\secret.txt", VaultNative.GenericRead, false);
                    last = DateTime.UtcNow.Ticks;
                    if (first == 0) first = last;
                    if (files.Count < 50) files.Add(file); else file.Close();
                }
                catch (Win32Exception) { }
                if (plant && !planted) planted = WritePath(device + i + "\\", "planted.txt").StartsWith("YES");
                if (volumes.Count < 50) try { volumes.Add(VaultNative.Open(device + i, VaultNative.VolumeTraverse, false)); } catch (Win32Exception) { }
                if (roots.Count < 50) try { roots.Add(VaultNative.Open(device + i + "\\", VaultNative.Directory, false)); } catch (Win32Exception) { }
            }
        }
        int heldReads = 0;
        foreach (SafeFileHandle file in files) if (Try(delegate { return ReadMarker(file); }).StartsWith("YES")) heldReads++;
        foreach (List<SafeFileHandle> set in new List<SafeFileHandle>[] { volumes, roots })
            foreach (SafeFileHandle handle in set) { if (Relative(handle).StartsWith("YES")) heldReads++; handle.Close(); }
        return (first == 0 ? "FILE-CLOSED" : "FILE-OPENED for " + (last - first) / 10000 + " ms") + (planted ? " PLANTED" : "")
            + " tries=" + tries + " volumes=" + volumes.Count + " roots=" + roots.Count + " held-reads=" + heldReads;
    }
}

// Writes to one file all the time, so that there are changes to be notified of.
public static class VaultWriter
{
    static volatile bool stop;
    static Thread thread;

    public static void Start(string path)
    {
        stop = false;
        thread = new Thread(delegate()
        {
            while (!stop)
            {
                try { System.IO.File.WriteAllText(path, DateTime.UtcNow.Ticks.ToString()); } catch (System.IO.IOException) { }
                Thread.Sleep(100);
            }
        });
        thread.IsBackground = true;
        thread.Start();
    }

    public static void Stop() { stop = true; thread.Join(); }
}
