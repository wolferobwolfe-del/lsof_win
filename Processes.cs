// lsof for Windows - process table, owners, cwd/txt/mem discovery
// (C)opyright 2026 by Robert Wolfe & Lone Wolfe Software.

using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using static LoneWolfe.Lsof.Native;

namespace LoneWolfe.Lsof;

/// <summary>One running process. Owner and duplication handle are loaded lazily.</summary>
internal sealed class ProcInfo
{
    public int Pid;
    public int PPid;
    public string Name = "";

    private bool _userLoaded;
    private string _user = "?";
    private string _sid = "?";

    private bool _dupTried;
    private IntPtr _dupSource;

    public string User { get { LoadUser(); return _user; } }
    public string Sid { get { LoadUser(); return _sid; } }

    /// <summary>Process handle opened with PROCESS_DUP_HANDLE (IntPtr.Zero if denied).</summary>
    public IntPtr DupSource
    {
        get
        {
            if (!_dupTried)
            {
                _dupTried = true;
                _dupSource = OpenProcess(PROCESS_DUP_HANDLE, false, Pid);
            }
            return _dupSource;
        }
    }

    public void Close()
    {
        if (_dupSource != IntPtr.Zero) CloseHandle(_dupSource);
        _dupSource = IntPtr.Zero;
        _dupTried = false;
    }

    private static readonly Dictionary<string, string> s_sidNames = new(StringComparer.OrdinalIgnoreCase);

    private void LoadUser()
    {
        if (_userLoaded) return;
        _userLoaded = true;

        if (Pid == 0 || Pid == 4)
        {
            _user = "SYSTEM";
            _sid = "S-1-5-18";
            return;
        }

        IntPtr hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, Pid);
        if (hProc == IntPtr.Zero) return;
        try
        {
            if (!OpenProcessToken(hProc, TOKEN_QUERY, out IntPtr token)) return;
            try
            {
                GetTokenInformation(token, TokenUser, IntPtr.Zero, 0, out int len);
                if (len <= 0) return;
                IntPtr buf = Marshal.AllocHGlobal(len);
                try
                {
                    if (!GetTokenInformation(token, TokenUser, buf, len, out _)) return;
                    IntPtr pSid = Marshal.ReadIntPtr(buf); // TOKEN_USER.User.Sid
                    var sid = new SecurityIdentifier(pSid);
                    _sid = sid.Value;
                    if (!s_sidNames.TryGetValue(_sid, out string? name))
                    {
                        try
                        {
                            string full = ((NTAccount)sid.Translate(typeof(NTAccount))).Value;
                            int slash = full.IndexOf('\\');
                            name = slash >= 0 ? full[(slash + 1)..] : full;
                        }
                        catch
                        {
                            name = _sid;
                        }
                        s_sidNames[_sid] = name;
                    }
                    _user = name;
                }
                finally { Marshal.FreeHGlobal(buf); }
            }
            finally { CloseHandle(token); }
        }
        catch { /* leave as "?" */ }
        finally { CloseHandle(hProc); }
    }
}

internal static class ProcessTable
{
    /// <summary>Snapshot of all processes via Toolhelp32 (works for protected processes too).</summary>
    public static Dictionary<int, ProcInfo> Load()
    {
        var map = new Dictionary<int, ProcInfo>();
        IntPtr snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (snap == INVALID_HANDLE_VALUE || snap == IntPtr.Zero) return map;
        try
        {
            var pe = new PROCESSENTRY32W { dwSize = (uint)Marshal.SizeOf<PROCESSENTRY32W>() };
            if (!Process32FirstW(snap, ref pe)) return map;
            do
            {
                int pid = (int)pe.th32ProcessID;
                map[pid] = new ProcInfo
                {
                    Pid = pid,
                    PPid = (int)pe.th32ParentProcessID,
                    Name = CleanName(pid, pe.szExeFile),
                };
            } while (Process32NextW(snap, ref pe));
        }
        finally { CloseHandle(snap); }
        return map;
    }

    private static string CleanName(int pid, string exe)
    {
        if (pid == 0) return "Idle";
        if (exe.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)) exe = exe[..^4];
        return exe;
    }

    /// <summary>Placeholder for a PID that appears in the handle/socket tables but exited meanwhile.</summary>
    public static ProcInfo GetOrAdd(Dictionary<int, ProcInfo> map, int pid)
    {
        if (!map.TryGetValue(pid, out var p))
        {
            p = new ProcInfo { Pid = pid, Name = pid == 0 ? "Idle" : "?" };
            map[pid] = p;
        }
        return p;
    }
}

internal static class Privileges
{
    public static bool IsElevated()
    {
        try
        {
            using var id = WindowsIdentity.GetCurrent();
            return new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator);
        }
        catch { return false; }
    }

    /// <summary>Enable SeDebugPrivilege so protected/other-user processes can be opened (needs elevation).</summary>
    public static bool TryEnableDebugPrivilege()
    {
        if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, out IntPtr token))
            return false;
        try
        {
            if (!LookupPrivilegeValueW(null, "SeDebugPrivilege", out LUID luid)) return false;
            var tp = new TOKEN_PRIVILEGES { PrivilegeCount = 1, Luid = luid, Attributes = SE_PRIVILEGE_ENABLED };
            if (!AdjustTokenPrivileges(token, false, ref tp, 0, IntPtr.Zero, IntPtr.Zero)) return false;
            return Marshal.GetLastWin32Error() == 0;
        }
        finally { CloseHandle(token); }
    }
}

/// <summary>Volume serial / file index / size for a path (used for txt and mem entries).</summary>
internal sealed record FileStat(string Device, string Node, long? Size, bool IsDir);

internal static class FileStatCache
{
    private static readonly Dictionary<string, FileStat?> s_cache = new(StringComparer.OrdinalIgnoreCase);

    public static FileStat? Get(string path)
    {
        if (s_cache.TryGetValue(path, out var st)) return st;
        st = null;
        // Zero desired access + backup semantics: works on files and dirs without sharing conflicts.
        IntPtr h = CreateFileW(path, 0, FILE_SHARE_ALL, IntPtr.Zero, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, IntPtr.Zero);
        if (h != INVALID_HANDLE_VALUE)
        {
            try
            {
                if (GetFileInformationByHandle(h, out var fi))
                    st = FromInfo(fi);
            }
            finally { CloseHandle(h); }
        }
        s_cache[path] = st;
        return st;
    }

    public static FileStat FromInfo(in BY_HANDLE_FILE_INFORMATION fi)
    {
        bool dir = (fi.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
        ulong index = ((ulong)fi.FileIndexHigh << 32) | fi.FileIndexLow;
        long size = ((long)fi.FileSizeHigh << 32) | fi.FileSizeLow;
        return new FileStat($"0x{fi.VolumeSerialNumber:x8}", index.ToString(), dir ? null : size, dir);
    }
}

/// <summary>Per-process cwd (from the PEB), executable image (txt) and loaded modules (mem).</summary>
internal static class ProcessExtras
{
    public static string? GetImagePath(int pid)
    {
        IntPtr h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
        if (h == IntPtr.Zero) return null;
        try
        {
            var buf = new char[32768];
            uint size = (uint)buf.Length;
            return QueryFullProcessImageNameW(h, 0, buf, ref size) ? new string(buf, 0, (int)size) : null;
        }
        finally { CloseHandle(h); }
    }

    public static void GetCwdAndModules(int pid, string? exePath, out string? cwd, out List<string> modules)
    {
        cwd = null;
        modules = new List<string>();
        IntPtr h = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, false, pid);
        if (h == IntPtr.Zero) return;
        try
        {
            try { cwd = ReadCwd(h); } catch { cwd = null; }
            try { modules = ReadModules(h, exePath); } catch { /* ignore */ }
        }
        finally { CloseHandle(h); }
    }

    private static List<string> ReadModules(IntPtr h, string? exePath)
    {
        var result = new List<string>();
        var mods = new IntPtr[1024];
        uint needed;
        while (true)
        {
            uint cb = (uint)(mods.Length * IntPtr.Size);
            if (!EnumProcessModulesEx(h, mods, cb, out needed, LIST_MODULES_ALL)) return result;
            if (needed <= cb) break;
            mods = new IntPtr[needed / IntPtr.Size + 16];
        }
        int count = (int)(needed / IntPtr.Size);
        var name = new char[32768];
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < count; i++)
        {
            uint len = GetModuleFileNameExW(h, mods[i], name, (uint)name.Length);
            if (len == 0) continue;
            string path = PathMapper.CleanDosPath(new string(name, 0, (int)len));
            if (exePath != null && string.Equals(path, exePath, StringComparison.OrdinalIgnoreCase)) continue;
            if (seen.Add(path)) result.Add(path);
        }
        return result;
    }

    private static string? ReadCwd(IntPtr h)
    {
        IsWow64Process(h, out bool wow64);

        if (Environment.Is64BitProcess && wow64)
        {
            // 32-bit target on 64-bit Windows: walk PEB32.
            if (NtQueryInformationProcess(h, ProcessWow64Information, out IntPtr peb32, IntPtr.Size, out _) != 0
                || peb32 == IntPtr.Zero)
                return null;
            byte[]? p = Read(h, peb32 + 0x10, 4);                            // PEB32.ProcessParameters
            if (p == null) return null;
            IntPtr parms = new((long)BitConverter.ToUInt32(p, 0));
            byte[]? us = Read(h, parms + 0x24, 8);                           // CurrentDirectory.DosPath (UNICODE_STRING32)
            if (us == null) return null;
            int len = BitConverter.ToUInt16(us, 0);
            IntPtr strPtr = new((long)BitConverter.ToUInt32(us, 4));
            return ReadUnicode(h, strPtr, len);
        }
        else
        {
            var pbi = new PROCESS_BASIC_INFORMATION();
            if (NtQueryInformationProcess(h, ProcessBasicInformation, ref pbi, Marshal.SizeOf<PROCESS_BASIC_INFORMATION>(), out _) != 0
                || pbi.PebBaseAddress == IntPtr.Zero)
                return null;
            bool x64 = IntPtr.Size == 8;
            byte[]? p = Read(h, pbi.PebBaseAddress + (x64 ? 0x20 : 0x10), IntPtr.Size);
            if (p == null) return null;
            IntPtr parms = x64 ? new IntPtr(BitConverter.ToInt64(p, 0)) : new IntPtr(BitConverter.ToInt32(p, 0));
            int usSize = x64 ? 16 : 8;
            byte[]? us = Read(h, parms + (x64 ? 0x38 : 0x24), usSize);
            if (us == null) return null;
            int len = BitConverter.ToUInt16(us, 0);
            IntPtr strPtr = x64 ? new IntPtr(BitConverter.ToInt64(us, 8)) : new IntPtr(BitConverter.ToInt32(us, 4));
            return ReadUnicode(h, strPtr, len);
        }
    }

    private static string? ReadUnicode(IntPtr h, IntPtr addr, int byteLen)
    {
        if (addr == IntPtr.Zero || byteLen <= 0 || byteLen > 65534) return null;
        byte[]? b = Read(h, addr, byteLen);
        if (b == null) return null;
        string s = Encoding.Unicode.GetString(b);
        if (s.Length > 3 && s.EndsWith('\\')) s = s.TrimEnd('\\');
        return s;
    }

    private static byte[]? Read(IntPtr h, IntPtr addr, int len)
    {
        var buf = new byte[len];
        return ReadProcessMemory(h, addr, buf, new IntPtr(len), out IntPtr read) && read.ToInt64() == len ? buf : null;
    }
}
