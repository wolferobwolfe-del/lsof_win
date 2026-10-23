// lsof for Windows - command-line options and selection logic
// (C)opyright 2026 by Robert Wolfe & Lone Wolfe Software.

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.RegularExpressions;

namespace LoneWolfe.Lsof;

internal sealed class UsageException : Exception
{
    public UsageException(string msg) : base(msg) { }
}

internal sealed class Options
{
    // Flags
    public bool And;               // -a
    public bool Terse;             // -t
    public bool NoDns;             // -n
    public bool NoPortNames;       // -P
    public bool NumericUsers;      // -l
    public bool ShowPPid;          // -R
    public bool NoWarnings;        // -w
    public bool ShowOffset;        // -o
    public bool Help, Version;
    public int CmdWidth = 15;      // +c w  (0 = unlimited)
    public int TimeoutMs = 250;    // -S ms
    public int? RepeatSeconds;     // -r [t]
    public string? Fields;         // -F [chars]

    // Selections (OR'ed unless -a)
    public readonly HashSet<int> Pids = new();
    public readonly HashSet<int> ExPids = new();
    public readonly List<string> Cmds = new();
    public readonly List<Regex> CmdRegexes = new();
    public readonly List<string> ExCmds = new();
    public readonly List<string> Users = new();
    public readonly List<string> ExUsers = new();
    public readonly List<NetSpec> NetSpecs = new();
    public bool NetSelected;
    public readonly List<string> Names = new();
    public readonly List<string> Dirs = new();        // +d
    public readonly List<string> TreeDirs = new();    // +D

    // Filters (always AND'ed)
    public readonly HashSet<string> Fds = new(StringComparer.OrdinalIgnoreCase);
    public readonly HashSet<string> ExFds = new(StringComparer.OrdinalIgnoreCase);
    public readonly HashSet<string> TcpStates = new(StringComparer.OrdinalIgnoreCase);
    public readonly HashSet<string> ExTcpStates = new(StringComparer.OrdinalIgnoreCase);

    private const string SimpleFlags = "atnPlRwo";

    public static Options Parse(string[] args)
    {
        var o = new Options();
        for (int i = 0; i < args.Length; i++)
        {
            string a = args[i];

            string Required(string opt)
            {
                if (a.Length > opt.Length) return a[opt.Length..];
                if (i + 1 < args.Length) return args[++i];
                throw new UsageException($"missing argument for {opt}");
            }
            string? Optional(string opt, Func<string, bool> accept)
            {
                if (a.Length > opt.Length) return a[opt.Length..];
                if (i + 1 < args.Length && accept(args[i + 1])) return args[++i];
                return null;
            }

            if (a == "--") { o.Names.AddRange(args.Skip(i + 1)); break; }
            if (a is "-h" or "-?" or "/?" or "--help") { o.Help = true; continue; }
            if (a is "-v" or "--version") { o.Version = true; continue; }

            if (a.Length > 1 && a[0] == '-' && a.Skip(1).All(c => SimpleFlags.Contains(c)))
            {
                foreach (char c in a.Skip(1))
                {
                    switch (c)
                    {
                        case 'a': o.And = true; break;
                        case 't': o.Terse = true; break;
                        case 'n': o.NoDns = true; break;
                        case 'P': o.NoPortNames = true; break;
                        case 'l': o.NumericUsers = true; break;
                        case 'R': o.ShowPPid = true; break;
                        case 'w': o.NoWarnings = true; break;
                        case 'o': o.ShowOffset = true; break;
                    }
                }
                continue;
            }

            if (a.StartsWith("-p")) { ParsePids(o, Required("-p")); continue; }
            if (a.StartsWith("-c")) { ParseCmds(o, Required("-c")); continue; }
            if (a.StartsWith("-u")) { ParseList(Required("-u"), o.Users, o.ExUsers); continue; }
            if (a.StartsWith("-d")) { ParseList(Required("-d"), o.Fds, o.ExFds); continue; }
            if (a.StartsWith("-i"))
            {
                o.NetSelected = true;
                string? spec = Optional("-i", NetSpec.LooksLikeSpec);
                try { o.NetSpecs.Add(NetSpec.Parse(spec ?? "")); }
                catch (ArgumentException ex) { throw new UsageException(ex.Message); }
                continue;
            }
            if (a.StartsWith("-s"))
            {
                string? st = Optional("-s", s => Regex.IsMatch(s, "^(tcp|udp):", RegexOptions.IgnoreCase));
                if (st != null) ParseStates(o, st);
                continue;   // plain -s: size is always shown already
            }
            if (a.StartsWith("-S"))
            {
                string? t = Optional("-S", s => int.TryParse(s, out _));
                if (t != null && (!int.TryParse(t, out o.TimeoutMs) || o.TimeoutMs < 10))
                    throw new UsageException("-S timeout must be an integer >= 10 (milliseconds)");
                continue;
            }
            if (a.StartsWith("-r"))
            {
                string? t = Optional("-r", s => int.TryParse(s, out _));
                int secs = 15;
                if (t != null && (!int.TryParse(t, out secs) || secs < 1))
                    throw new UsageException("-r interval must be a positive integer (seconds)");
                o.RepeatSeconds = secs;
                continue;
            }
            if (a.StartsWith("-F")) { o.Fields = a.Length > 2 ? a[2..] : "pcuLRftDsin"; continue; }
            if (a.StartsWith("+c"))
            {
                if (!int.TryParse(Required("+c"), out o.CmdWidth) || o.CmdWidth < 0)
                    throw new UsageException("+c width must be a non-negative integer");
                continue;
            }
            if (a.StartsWith("+d")) { o.Dirs.Add(NormPath(Required("+d"))); continue; }
            if (a.StartsWith("+D")) { o.TreeDirs.Add(NormPath(Required("+D"))); continue; }

            if (a.Length > 1 && (a[0] == '-' || a[0] == '+'))
                throw new UsageException($"unknown option: {a}");

            o.Names.Add(NormPath(a));
        }
        return o;
    }

    public static string NormPath(string p)
    {
        try { p = Path.GetFullPath(p); } catch { /* keep as given */ }
        if (p.Length > 3) p = p.TrimEnd('\\', '/');
        return p;
    }

    private static void ParsePids(Options o, string list)
    {
        foreach (string item in list.Split(',', StringSplitOptions.RemoveEmptyEntries))
        {
            bool ex = item.StartsWith('^');
            if (!int.TryParse(ex ? item[1..] : item, out int pid))
                throw new UsageException($"invalid PID: {item}");
            (ex ? o.ExPids : o.Pids).Add(pid);
        }
    }

    private static void ParseCmds(Options o, string c)
    {
        if (c.StartsWith('^')) { o.ExCmds.Add(c[1..]); return; }
        if (c.Length > 2 && c.StartsWith('/') && c.LastIndexOf('/') > 0)
        {
            int end = c.LastIndexOf('/');
            string flags = c[(end + 1)..];
            var opts = RegexOptions.CultureInvariant | (flags.Contains('i') ? RegexOptions.IgnoreCase : 0);
            try { o.CmdRegexes.Add(new Regex(c[1..end], opts)); }
            catch (ArgumentException) { throw new UsageException($"invalid -c regular expression: {c}"); }
            return;
        }
        o.Cmds.Add(c);
    }

    private static void ParseList(string list, ICollection<string> inc, ICollection<string> exc)
    {
        foreach (string item in list.Split(',', StringSplitOptions.RemoveEmptyEntries))
        {
            if (item.StartsWith('^')) exc.Add(item[1..]);
            else inc.Add(item);
        }
    }

    private static void ParseStates(Options o, string spec)
    {
        int colon = spec.IndexOf(':');
        string proto = spec[..colon].ToUpperInvariant();
        if (proto != "TCP") return;   // Windows UDP endpoints have no state
        foreach (string s in spec[(colon + 1)..].Split(',', StringSplitOptions.RemoveEmptyEntries))
        {
            if (s.StartsWith('^')) o.ExTcpStates.Add(s[1..]);
            else o.TcpStates.Add(s);
        }
    }
}

/// <summary>Implements lsof's selection rules: selections are OR'ed (AND'ed with -a); ^exclusions always apply.</summary>
internal sealed class Selector
{
    private readonly Options _o;
    public Selector(Options o) { _o = o; }

    private bool HasPid => _o.Pids.Count > 0;
    private bool HasCmd => _o.Cmds.Count > 0 || _o.CmdRegexes.Count > 0;
    private bool HasUser => _o.Users.Count > 0;
    private bool HasNet => _o.NetSelected;
    private bool HasFile => _o.Names.Count > 0 || _o.Dirs.Count > 0 || _o.TreeDirs.Count > 0;

    private bool PidMatch(ProcInfo p) => _o.Pids.Contains(p.Pid);

    private bool CmdMatch(ProcInfo p) =>
        _o.Cmds.Any(c => p.Name.StartsWith(c, StringComparison.OrdinalIgnoreCase))
        || _o.CmdRegexes.Any(r => r.IsMatch(p.Name));

    private bool UserMatch(ProcInfo p, List<string> list) =>
        list.Any(u => string.Equals(u, p.User, StringComparison.OrdinalIgnoreCase)
                   || string.Equals(u, p.Sid, StringComparison.OrdinalIgnoreCase));

    public bool ProcExcluded(ProcInfo p) =>
        _o.ExPids.Contains(p.Pid)
        || _o.ExCmds.Any(c => p.Name.StartsWith(c, StringComparison.OrdinalIgnoreCase))
        || (_o.ExUsers.Count > 0 && UserMatch(p, _o.ExUsers));

    /// <summary>Could any non-network file of this process be listed? (Avoids scanning handles needlessly.)</summary>
    public bool ProcessMayHaveFiles(ProcInfo p)
    {
        if (ProcExcluded(p)) return false;
        if (!HasPid && !HasCmd && !HasUser && !HasNet && !HasFile) return true;
        if (_o.And)
        {
            if (HasNet) return false;
            if (HasPid && !PidMatch(p)) return false;
            if (HasCmd && !CmdMatch(p)) return false;
            if (HasUser && !UserMatch(p, _o.Users)) return false;
            return true;
        }
        if (HasFile) return true;
        return (HasPid && PidMatch(p)) || (HasCmd && CmdMatch(p)) || (HasUser && UserMatch(p, _o.Users));
    }

    public bool Include(OpenFile f)
    {
        var p = f.Proc;
        if (ProcExcluded(p)) return false;
        if (!FdFilter(f)) return false;
        if (f.Net != null && !StateFilter(f.Net)) return false;

        int tests = 0, hits = 0;
        void Test(bool ok) { tests++; if (ok) hits++; }

        if (HasPid) Test(PidMatch(p));
        if (HasCmd) Test(CmdMatch(p));
        if (HasUser) Test(UserMatch(p, _o.Users));
        if (HasNet) Test(f.Net != null && (_o.NetSpecs.Count == 0 || _o.NetSpecs.Any(s => s.Matches(f.Net))));
        if (HasFile) Test(f.Path != null && FileMatch(f.Path));

        if (tests == 0) return true;
        return _o.And ? hits == tests : hits > 0;
    }

    private bool FdFilter(OpenFile f)
    {
        if (_o.Fds.Count == 0 && _o.ExFds.Count == 0) return true;
        string fd = f.FdKey;
        if (_o.ExFds.Contains(fd)) return false;
        return _o.Fds.Count == 0 || _o.Fds.Contains(fd);
    }

    private bool StateFilter(NetEntry n)
    {
        if (n.Proto != "TCP") return true;   // -s TCP:... only filters TCP endpoints (as in lsof)
        if (_o.ExTcpStates.Contains(n.State)) return false;
        return _o.TcpStates.Count == 0 || _o.TcpStates.Contains(n.State);
    }

    private bool FileMatch(string path)
    {
        foreach (string n in _o.Names)
            if (string.Equals(path, n, StringComparison.OrdinalIgnoreCase)) return true;

        foreach (string d in _o.Dirs)
        {
            if (string.Equals(path, d, StringComparison.OrdinalIgnoreCase)) return true;
            string? parent = Path.GetDirectoryName(path);
            if (parent != null && string.Equals(parent.TrimEnd('\\'), d.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase))
                return true;
        }

        foreach (string d in _o.TreeDirs)
        {
            if (string.Equals(path, d, StringComparison.OrdinalIgnoreCase)) return true;
            string prefix = d.EndsWith('\\') ? d : d + "\\";
            if (path.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)) return true;
        }
        return false;
    }
}
