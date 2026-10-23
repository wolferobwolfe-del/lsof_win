// lsof for Windows - system handle table enumeration and file-handle inspection
// (C)opyright 2026 by Robert Wolfe & Lone Wolfe Software.

using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Threading;
using static LoneWolfe.Lsof.Native;

namespace LoneWolfe.Lsof;

/// <summary>Converts NT device paths (\Device\HarddiskVolume3\x) into DOS paths (C:\x).</summary>
internal static class PathMapper
{
    private static readonly Lazy<List<(string Device, string Dos)>> s_map = new(Build, LazyThreadSafetyMode.ExecutionAndPublication);

    private static List<(string, string)> Build()
    {
        var list = new List<(string, string)>();
        var buf = new char[4096];
        for (char c = 'A'; c <= 'Z'; c++)
        {
            string drive = c + ":";
            uint n = QueryDosDeviceW(drive, buf, buf.Length);
            if (n == 0) continue;
            int end = Array.IndexOf(buf, '\0');
            if (end <= 0) continue;
            list.Add((new string(buf, 0, end), drive));
        }
        // Network redirectors and well-known namespaces.
        list.Add((@"\Device\Mup", @"\"));
        list.Add((@"\Device\LanmanRedirector", @"\"));
        list.Add((@"\Device\NamedPipe", @"\\.\pipe"));
        list.Add((@"\Device\Mailslot", @"\\.\mailslot"));
        // Longest device names first so \Device\HarddiskVolume10 beats \Device\HarddiskVolume1.
        list.Sort((a, b) => b.Item1.Length.CompareTo(a.Item1.Length));
        return list;
    }

    public static string NtToDos(string nt)
    {
        foreach (var (dev, dos) in s_map.Value)
        {
            if (nt.StartsWith(dev, StringComparison.OrdinalIgnoreCase)
                && (nt.Length == dev.Length || nt[dev.Length] == '\\'))
            {
                string rest = nt[dev.Length..];
                if (dos == @"\\.\pipe" || dos == @"\\.\mailslot")
                    return rest.Length > 1 ? dos + rest : dos;
                return dos + rest;
            }
        }
        return nt;
    }

    public static string CleanDosPath(string p)
    {
        if (p.StartsWith(@"\\?\UNC\", StringComparison.OrdinalIgnoreCase)) return @"\\" + p[8..];
        if (p.StartsWith(@"\\?\", StringComparison.Ordinal)) return p[4..];
        if (p.StartsWith(@"\??\", StringComparison.Ordinal)) return p[4..];
        return p;
    }
}

internal readonly record struct RawHandle(int Pid, IntPtr Handle, uint Access);

internal static unsafe class HandleSnapshot
{
    /// <summary>
    /// Snapshot the system handle table and return only handles whose object type is "File".
    /// The File type index is discovered by opening a file ourselves and finding that handle.
    /// </summary>
    public static List<RawHandle> TakeFileHandles(Func<int, bool> pidFilter)
    {
        string probePath = Environment.ProcessPath ?? Path.Combine(AppContext.BaseDirectory, "lsof.dll");
        using var probe = new FileStream(probePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        IntPtr probeHandle = probe.SafeFileHandle.DangerousGetHandle();
        int self = Environment.ProcessId;

        int size = 4 << 20;
        IntPtr buf = Marshal.AllocHGlobal(size);
        try
        {
            while (true)
            {
                int st = NtQuerySystemInformation(SystemExtendedHandleInformation, buf, size, out int ret);
                if (st == STATUS_INFO_LENGTH_MISMATCH)
                {
                    Marshal.FreeHGlobal(buf);
                    size = Math.Max(size * 2, ret + (1 << 20));
                    buf = Marshal.AllocHGlobal(size);
                    continue;
                }
                if (st != 0)
                    throw new InvalidOperationException($"NtQuerySystemInformation failed (NTSTATUS 0x{st:X8})");
                break;
            }

            long count = (long)*(nuint*)buf;                                  // NumberOfHandles
            var entries = (SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX*)((byte*)buf + 2 * IntPtr.Size);

            int fileType = -1;
            for (long i = 0; i < count; i++)
            {
                if ((int)entries[i].UniqueProcessId == self && entries[i].HandleValue == probeHandle)
                {
                    fileType = entries[i].ObjectTypeIndex;
                    break;
                }
            }
            if (fileType < 0)
                throw new InvalidOperationException("could not determine the File object type index");

            var list = new List<RawHandle>(1 << 15);
            for (long i = 0; i < count; i++)
            {
                ref var e = ref entries[i];
                if (e.ObjectTypeIndex != fileType) continue;
                int pid = (int)e.UniqueProcessId;
                if (!pidFilter(pid)) continue;
                list.Add(new RawHandle(pid, e.HandleValue, e.GrantedAccess));
            }
            return list;
        }
        finally
        {
            Marshal.FreeHGlobal(buf);
        }
    }
}

internal sealed class InspectResult
{
    public string Type = "";
    public string? Name;
    public string Device = "";
    public string Node = "";
    public long? Size;
    public long? Offset;
    public bool Skip;          // e.g. \Device\Afd socket endpoints (reported from the TCP/UDP tables instead)
}

/// <summary>
/// Inspects duplicated file handles on a worker thread with a timeout. Querying the name of a
/// synchronous pipe/file with a pending I/O blocks forever; when that happens the worker is
/// abandoned (it is a background thread) and a fresh one takes over.
/// </summary>
internal sealed class HandleInspector
{
    private sealed class Worker
    {
        public readonly AutoResetEvent Go = new(false);
        public readonly AutoResetEvent Done = new(false);
        public IntPtr Handle;
        public InspectResult? Result;
        private readonly bool _wantOffset;

        public Worker(bool wantOffset)
        {
            _wantOffset = wantOffset;
            var t = new Thread(Loop) { IsBackground = true, Name = "lsof-inspect" };
            t.Start();
        }

        private void Loop()
        {
            while (true)
            {
                Go.WaitOne();
                try { Result = DoInspect(Handle, _wantOffset); }
                catch { Result = null; }
                Done.Set();
            }
        }
    }

    private Worker? _worker;
    private readonly int _timeoutMs;
    private readonly bool _wantOffset;
    public int TimedOut { get; private set; }

    public HandleInspector(int timeoutMs, bool wantOffset)
    {
        _timeoutMs = timeoutMs;
        _wantOffset = wantOffset;
    }

    /// <summary>Returns null on timeout. On timeout the caller must NOT close the handle (the stuck worker owns it).</summary>
    public InspectResult? Inspect(IntPtr dupHandle, out bool timedOut)
    {
        _worker ??= new Worker(_wantOffset);
        var w = _worker;
        w.Handle = dupHandle;
        w.Result = null;
        w.Go.Set();
        if (w.Done.WaitOne(_timeoutMs))
        {
            timedOut = false;
            return w.Result;
        }
        _worker = null;   // abandon the blocked worker
        TimedOut++;
        timedOut = true;
        return null;
    }

    [ThreadStatic] private static IntPtr t_nameBuf;
    [ThreadStatic] private static char[]? t_pathBuf;
    private const int NameBufSize = 0x10000;

    private static InspectResult DoInspect(IntPtr h, bool wantOffset)
    {
        var r = new InspectResult();
        uint ft = GetFileType(h);

        if (ft == FILE_TYPE_DISK)
        {
            bool dir = false;
            if (GetFileInformationByHandle(h, out var fi))
            {
                var st = FileStatCache.FromInfo(fi);
                dir = st.IsDir;
                r.Type = dir ? "DIR" : "REG";
                r.Device = st.Device;
                r.Node = st.Node;
                r.Size = st.Size;
            }
            else
            {
                r.Type = "REG";
            }

            r.Name = FinalPath(h);
            if (r.Name == null)
            {
                string? nt = ObjectName(h);
                if (nt != null && IsAfd(nt)) { r.Skip = true; return r; }
                if (nt != null) r.Name = PathMapper.NtToDos(nt);
                if (r.Node == "" && r.Name != null && r.Name.Length == 2 && r.Name[1] == ':') r.Type = "BLK"; // raw volume
            }

            if (wantOffset && !dir && SetFilePointerEx(h, 0, out long pos, FILE_CURRENT))
                r.Offset = pos;
            return r;
        }

        string? name = ObjectName(h);
        if (name != null && IsAfd(name)) { r.Skip = true; return r; }

        r.Type = ft switch
        {
            FILE_TYPE_CHAR => "CHR",
            FILE_TYPE_PIPE => "FIFO",
            _ => "unknown",
        };
        r.Name = name != null ? PathMapper.NtToDos(name) : null;
        return r;
    }

    private static bool IsAfd(string nt) => nt.StartsWith(@"\Device\Afd", StringComparison.OrdinalIgnoreCase);

    private static string? FinalPath(IntPtr h)
    {
        t_pathBuf ??= new char[1024];
        uint n = GetFinalPathNameByHandleW(h, t_pathBuf, (uint)t_pathBuf.Length, 0);
        if (n == 0) return null;
        if (n >= t_pathBuf.Length)
        {
            t_pathBuf = new char[n + 1];
            n = GetFinalPathNameByHandleW(h, t_pathBuf, (uint)t_pathBuf.Length, 0);
            if (n == 0 || n >= t_pathBuf.Length) return null;
        }
        return PathMapper.CleanDosPath(new string(t_pathBuf, 0, (int)n));
    }

    private static string? ObjectName(IntPtr h)
    {
        if (t_nameBuf == IntPtr.Zero) t_nameBuf = Marshal.AllocHGlobal(NameBufSize);
        if (NtQueryObject(h, ObjectNameInformation, t_nameBuf, NameBufSize, out _) != 0) return null;
        int len = (ushort)Marshal.ReadInt16(t_nameBuf);                        // UNICODE_STRING.Length (bytes)
        if (len == 0) return null;
        IntPtr p = Marshal.ReadIntPtr(t_nameBuf, IntPtr.Size);                 // UNICODE_STRING.Buffer
        return p == IntPtr.Zero ? null : Marshal.PtrToStringUni(p, len / 2);
    }

    /// <summary>lsof-style access mode character from the handle's granted access mask.</summary>
    public static char ModeChar(uint access)
    {
        const uint GENERIC_ALL = 0x10000000, GENERIC_WRITE = 0x40000000, GENERIC_READ = 0x80000000;
        bool read = (access & (0x0001u | GENERIC_READ | GENERIC_ALL)) != 0;          // FILE_READ_DATA
        bool write = (access & (0x0002u | 0x0004u | GENERIC_WRITE | GENERIC_ALL)) != 0; // WRITE_DATA | APPEND_DATA
        return read && write ? 'u' : read ? 'r' : write ? 'w' : ' ';
    }
}
