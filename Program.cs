// lsof for Windows - list open files, pipes, devices and network endpoints per process
// (C)opyright 2026 by Robert Wolfe & Lone Wolfe Software.

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Text;
using System.Threading;
using static LoneWolfe.Lsof.Native;

[assembly: System.Runtime.Versioning.SupportedOSPlatform("windows")]

namespace LoneWolfe.Lsof;

/// <summary>One row of output: an open file, directory, device, pipe, module or socket.</summary>
internal sealed class OpenFile
{
    public ProcInfo Proc = null!;
    public int Category;        // 0 cwd, 1 txt, 2 mem, 3 handle, 4 socket (sort order, as lsof does)
    public long Order;
    public string Fd = "";      // display value, e.g. "cwd", "1A4u"
    public string FdKey = "";   // value matched by -d, e.g. "cwd", "1A4"
    public string Type = "";
    public string Device = "";
    public string SizeOff = "";
    public string Node = "";
    public string Name = "";
    public string? Path;        // matched by file-name / +d / +D selections
    public NetEntry? Net;
}

internal static class Program
{
    private const string Copyright = "(C)opyright 2026 by Robert Wolfe & Lone Wolfe Software.";

    private static int Main(string[] args)
    {
        Options o;
        try
        {
            o = Options.Parse(args);
        }
        catch (UsageException ex)
        {
            Console.Error.WriteLine($"lsof: {ex.Message}");
            Console.Error.WriteLine("Try 'lsof -h' for more information.");
            return 1;
        }

        if (o.Help) { PrintHelp(); return 0; }
        if (o.Version) { PrintVersion(); return 0; }

        if (!OperatingSystem.IsWindows())
        {
            Console.Error.WriteLine("lsof: this program runs on Windows only.");
            return 1;
        }

        bool elevated = Privileges.IsElevated();
        Privileges.TryEnableDebugPrivilege();
        if (!elevated && !o.NoWarnings)
            Console.Error.WriteLine("lsof: WARNING: not running elevated; only processes you can open are listed. " +
                                    "Run from an Administrator prompt for complete results.");

        if (!o.NoWarnings)
        {
            foreach (string n in o.Names)
                if (!File.Exists(n) && !Directory.Exists(n) && !n.StartsWith(@"\\.\", StringComparison.Ordinal))
                    Console.Error.WriteLine($"lsof: status error on {n}: No such file or directory");
        }

        var selector = new Selector(o);
        int rc = 1;
        while (true)
        {
            List<OpenFile> files;
            int timedOut;
            try
            {
                files = Collect(o, selector, out timedOut);
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine($"lsof: {ex.Message}");
                return 1;
            }

            if (files.Count > 0) rc = 0;

            if (o.Terse) PrintTerse(files);
            else if (o.Fields != null) PrintFields(files, o);
            else PrintTable(files, o);

            if (timedOut > 0 && !o.NoWarnings)
                Console.Error.WriteLine($"lsof: WARNING: {timedOut} handle(s) skipped - name query blocked longer than {o.TimeoutMs} ms (-S to change).");

            if (o.RepeatSeconds is not int secs) break;
            Console.Out.WriteLine("=======");
            Console.Out.Flush();
            Thread.Sleep(secs * 1000);
        }
        return rc;
    }

    // ---------------------------------------------------------------------------------------
    //  Collection
    // ---------------------------------------------------------------------------------------

    private static List<OpenFile> Collect(Options o, Selector sel, out int timedOut)
    {
        timedOut = 0;
        var procs = ProcessTable.Load();
        var files = new List<OpenFile>();

        // ---- Network endpoints (TCP/UDP, v4/v6) ----
        foreach (var n in NetTables.ReadAll())
        {
            var p = ProcessTable.GetOrAdd(procs, n.Pid);
            var f = new OpenFile
            {
                Proc = p,
                Category = 4,
                Order = n.LocalPort,
                Fd = "sock",
                FdKey = "sock",
                Type = n.V6 ? "IPv6" : "IPv4",
                SizeOff = "0t0",
                Node = n.Proto,
                Net = n,
            };
            if (!sel.Include(f)) continue;
            if (!o.Terse) f.Name = NetTables.FormatName(n, o.NoDns, o.NoPortNames);
            files.Add(f);
        }

        // ---- Per-process files ----
        var scan = procs.Values.Where(sel.ProcessMayHaveFiles).ToDictionary(p => p.Pid);
        if (scan.Count == 0) return files;

        foreach (var p in scan.Values)
        {
            if (p.Pid == 0 || p.Pid == 4) continue;   // Idle/System have no image or PEB

            string? exe = ProcessExtras.GetImagePath(p.Pid);
            if (exe != null) exe = PathMapper.CleanDosPath(exe);
            ProcessExtras.GetCwdAndModules(p.Pid, exe, out string? cwd, out List<string> modules);

            if (cwd != null) AddPathEntry(files, sel, p, 0, 0, "cwd", cwd, dirDefault: true);
            if (exe != null) AddPathEntry(files, sel, p, 1, 0, "txt", exe, dirDefault: false);
            for (int i = 0; i < modules.Count; i++)
                AddPathEntry(files, sel, p, 2, i, "mem", modules[i], dirDefault: false);
        }

        // ---- Open file handles from the system handle table ----
        var raw = HandleSnapshot.TakeFileHandles(pid => scan.ContainsKey(pid));
        var inspector = new HandleInspector(o.TimeoutMs, o.ShowOffset);
        IntPtr self = GetCurrentProcess();

        foreach (var h in raw)
        {
            var p = scan[h.Pid];
            IntPtr src = p.DupSource;
            if (src == IntPtr.Zero) continue;
            if (!DuplicateHandle(src, h.Handle, self, out IntPtr dup, 0, false, DUPLICATE_SAME_ACCESS)) continue;

            var r = inspector.Inspect(dup, out bool hung);
            if (hung) continue;                 // the abandoned worker still owns 'dup'
            CloseHandle(dup);
            if (r == null || r.Skip) continue;

            string hex = ((long)h.Handle).ToString("X");
            char mode = HandleInspector.ModeChar(h.Access);
            var f = new OpenFile
            {
                Proc = p,
                Category = 3,
                Order = (long)h.Handle,
                Fd = mode == ' ' ? hex : hex + mode,
                FdKey = hex,
                Type = r.Type,
                Device = r.Device,
                Node = r.Node,
                SizeOff = o.ShowOffset
                    ? (r.Offset is long off ? "0t" + off : "")
                    : (r.Size?.ToString() ?? ""),
                Name = r.Name ?? "",
                Path = r.Name,
            };
            if (sel.Include(f)) files.Add(f);
        }

        timedOut = inspector.TimedOut;
        foreach (var p in procs.Values) p.Close();
        return files;
    }

    private static void AddPathEntry(List<OpenFile> files, Selector sel, ProcInfo p, int category, int order,
        string fd, string path, bool dirDefault)
    {
        var st = FileStatCache.Get(path);
        var f = new OpenFile
        {
            Proc = p,
            Category = category,
            Order = order,
            Fd = fd,
            FdKey = fd,
            Type = st == null ? (dirDefault ? "DIR" : "REG") : (st.IsDir ? "DIR" : "REG"),
            Device = st?.Device ?? "",
            Node = st?.Node ?? "",
            SizeOff = st?.Size?.ToString() ?? "",
            Name = path,
            Path = path,
        };
        if (sel.Include(f)) files.Add(f);
    }

    // ---------------------------------------------------------------------------------------
    //  Output
    // ---------------------------------------------------------------------------------------

    private static List<OpenFile> Sorted(List<OpenFile> files) =>
        files.OrderBy(f => f.Proc.Pid)
             .ThenBy(f => f.Category)
             .ThenBy(f => f.Order)
             .ThenBy(f => f.Name, StringComparer.OrdinalIgnoreCase)
             .ToList();

    private static void PrintTerse(List<OpenFile> files)
    {
        var sb = new StringBuilder();
        foreach (int pid in files.Select(f => f.Proc.Pid).Distinct().OrderBy(x => x))
            sb.Append(pid).Append('\n');
        Console.Out.Write(sb.ToString());
        Console.Out.Flush();
    }

    private static void PrintTable(List<OpenFile> files, Options o)
    {
        if (files.Count == 0) return;

        var cols = new List<(string Header, bool Right, Func<OpenFile, string> Get)>
        {
            ("COMMAND", false, f => Trunc(f.Proc.Name, o.CmdWidth)),
            ("PID", true, f => f.Proc.Pid.ToString()),
        };
        if (o.ShowPPid) cols.Add(("PPID", true, f => f.Proc.PPid.ToString()));
        cols.Add(("USER", false, f => o.NumericUsers ? f.Proc.Sid : f.Proc.User));
        cols.Add(("FD", true, f => f.Fd));
        cols.Add(("TYPE", true, f => f.Type));
        cols.Add(("DEVICE", true, f => f.Device));
        cols.Add((o.ShowOffset ? "OFFSET" : "SIZE/OFF", true, f => f.SizeOff));
        cols.Add(("NODE", true, f => f.Node));
        cols.Add(("NAME", false, f => f.Name));

        var rows = Sorted(files).Select(f => cols.Select(c => c.Get(f)).ToArray()).ToList();
        var widths = cols.Select((c, i) => Math.Max(c.Header.Length, rows.Max(r => r[i].Length))).ToArray();

        var sb = new StringBuilder(1 << 16);
        void Emit(IReadOnlyList<string> cells)
        {
            for (int i = 0; i < cols.Count; i++)
            {
                bool last = i == cols.Count - 1;
                string v = cells[i];
                if (last) sb.Append(v);
                else
                {
                    sb.Append(cols[i].Right ? v.PadLeft(widths[i]) : v.PadRight(widths[i]));
                    sb.Append(' ');
                }
            }
            sb.Append('\n');
            if (sb.Length > 1 << 16) { Console.Out.Write(sb.ToString()); sb.Clear(); }
        }

        Emit(cols.Select(c => c.Header).ToArray());
        foreach (var r in rows) Emit(r);
        Console.Out.Write(sb.ToString());
        Console.Out.Flush();
    }

    /// <summary>lsof -F style output: one field per line, prefixed by the field character.</summary>
    private static void PrintFields(List<OpenFile> files, Options o)
    {
        string fields = o.Fields!;
        bool F(char c) => fields.IndexOf(c) >= 0;
        var sb = new StringBuilder(1 << 16);
        int lastPid = int.MinValue;

        foreach (var f in Sorted(files))
        {
            var p = f.Proc;
            if (p.Pid != lastPid)
            {
                lastPid = p.Pid;
                sb.Append('p').Append(p.Pid).Append('\n');
                if (F('c')) sb.Append('c').Append(p.Name).Append('\n');
                if (F('u')) sb.Append('u').Append(p.Sid).Append('\n');
                if (F('L')) sb.Append('L').Append(p.User).Append('\n');
                if (F('R')) sb.Append('R').Append(p.PPid).Append('\n');
            }
            sb.Append('f').Append(f.Fd.TrimEnd()).Append('\n');
            if (F('a')) sb.Append('a').Append(f.Fd.Length > 0 && "rwu".Contains(f.Fd[^1]) && f.Category == 3 ? f.Fd[^1] : ' ').Append('\n');
            if (F('t')) sb.Append('t').Append(f.Type).Append('\n');
            if (F('D') && f.Device.Length > 0) sb.Append('D').Append(f.Device).Append('\n');
            if (F('s') && f.SizeOff.Length > 0 && !o.ShowOffset) sb.Append('s').Append(f.SizeOff).Append('\n');
            if (F('o') && o.ShowOffset && f.SizeOff.Length > 0) sb.Append('o').Append(f.SizeOff).Append('\n');
            if (F('i') && f.Node.Length > 0) sb.Append('i').Append(f.Node).Append('\n');
            if (F('P') && f.Net != null) sb.Append('P').Append(f.Net.Proto).Append('\n');
            if (F('T') && f.Net != null && f.Net.State.Length > 0) sb.Append("TST=").Append(f.Net.State).Append('\n');
            if (F('n')) sb.Append('n').Append(f.Name).Append('\n');
            if (sb.Length > 1 << 16) { Console.Out.Write(sb.ToString()); sb.Clear(); }
        }
        Console.Out.Write(sb.ToString());
        Console.Out.Flush();
    }

    private static string Trunc(string s, int width) => width > 0 && s.Length > width ? s[..width] : s;

    // ---------------------------------------------------------------------------------------
    //  Help
    // ---------------------------------------------------------------------------------------

    private static string VersionString =>
        Assembly.GetExecutingAssembly().GetName().Version?.ToString(3) ?? "1.0.0";

    private static void PrintVersion()
    {
        Console.WriteLine($"lsof for Windows {VersionString}");
        Console.WriteLine(Copyright);
    }

    private static void PrintHelp()
    {
        Console.WriteLine($@"lsof for Windows {VersionString} - list open files
{Copyright}

usage: lsof [-?ahlnoPRtvw] [-c c] [+c w] [-d s] [+d|+D dir] [-F [f]] [-i [i]]
            [-p s] [-r [t]] [-s p:s] [-S [ms]] [-u s] [--] [names]

Selections are OR'ed together; use -a to AND them. A leading ^ excludes.

  -?  -h         show this help                -v          show version
  -a             AND the selections            -t          terse: PIDs only
  -c c           command name starts with c    -c /re/[i]  command matches regex
  -c ^c          exclude command c             +c w        COMMAND width (0 = full, default 15)
  -p s           PIDs, e.g. 123,456,^789       -u s        users or SIDs, e.g. rob,^SYSTEM
  -d s           FDs: cwd,txt,mem,sock or a handle (hex), ^ to exclude (always AND'ed)
  -i [i]         network files; i = [46][TCP|UDP][@host][:port[,port|lo-hi|service]]
  -s TCP:st      TCP state filter, e.g. -sTCP:LISTEN or -sTCP:^TIME_WAIT
  +d dir         files open in dir (not below)  +D dir      files open anywhere under dir
  names          files (or \\.\pipe\name pipes) to look for
  -n             no host name lookups          -P          no port name lookups
  -l             show SIDs instead of names    -R          show parent PID column
  -o             show file offset, not size    -w          suppress warnings
  -r [t]         repeat every t seconds (default 15) until Ctrl+C
  -S [ms]        handle query timeout in milliseconds (default 250)
  -F [f]         field output; f = p c u L R f a t D s o i P T n (default: all)

FD column:  cwd = current directory, txt = program image, mem = loaded module,
            sock = TCP/UDP endpoint, otherwise the handle value in hex followed
            by the access mode: r = read, w = write, u = read/write.
TYPE:       REG file, DIR directory, CHR character device, FIFO pipe,
            BLK raw volume, IPv4/IPv6 socket.

Run from an elevated (Administrator) prompt to see every process.

examples:
  lsof -i :80                  who is using port 80
  lsof -nP -iTCP -sTCP:LISTEN  all listening TCP ports, numeric
  lsof C:\data\app.log         who has this file open
  lsof +D C:\projects\web      everything open under a folder
  lsof -a -c chrome -i         network files of chrome processes
  lsof -p 1234 -d ^mem         everything PID 1234 has open except DLLs");
    }
}
