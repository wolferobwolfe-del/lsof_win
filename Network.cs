// lsof for Windows - TCP/UDP endpoint tables, service names, -i address specs
// (C)opyright 2026 by Robert Wolfe & Lone Wolfe Software.

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text.RegularExpressions;
using System.Threading.Tasks;
using static LoneWolfe.Lsof.Native;

namespace LoneWolfe.Lsof;

internal sealed class NetEntry
{
    public bool V6;
    public string Proto = "";       // TCP | UDP
    public IPAddress Local = IPAddress.Any;
    public int LocalPort;
    public IPAddress? Remote;
    public int RemotePort;
    public string State = "";       // TCP only
    public int Pid;
}

internal static class NetTables
{
    private static readonly string[] s_tcpStates =
    {
        "UNKNOWN", "CLOSED", "LISTEN", "SYN_SENT", "SYN_RECEIVED", "ESTABLISHED", "FIN_WAIT_1",
        "FIN_WAIT_2", "CLOSE_WAIT", "CLOSING", "LAST_ACK", "TIME_WAIT", "DELETE_TCB",
    };

    public static List<NetEntry> ReadAll()
    {
        var list = new List<NetEntry>();
        ReadTcp(list, AF_INET);
        ReadTcp(list, AF_INET6);
        ReadUdp(list, AF_INET);
        ReadUdp(list, AF_INET6);
        return list;
    }

    private static byte[]? Fetch(bool tcp, int af)
    {
        int size = 0;
        for (int attempt = 0; attempt < 5; attempt++)
        {
            IntPtr buf = size > 0 ? Marshal.AllocHGlobal(size) : IntPtr.Zero;
            try
            {
                uint rc = tcp
                    ? GetExtendedTcpTable(buf, ref size, true, af, TCP_TABLE_OWNER_PID_ALL, 0)
                    : GetExtendedUdpTable(buf, ref size, true, af, UDP_TABLE_OWNER_PID, 0);
                if (rc == 0 && buf != IntPtr.Zero)
                {
                    var bytes = new byte[size];
                    Marshal.Copy(buf, bytes, 0, size);
                    return bytes;
                }
                if (rc != ERROR_INSUFFICIENT_BUFFER && !(rc == 0 && buf == IntPtr.Zero)) return null;
                size += 4096;
            }
            finally
            {
                if (buf != IntPtr.Zero) Marshal.FreeHGlobal(buf);
            }
        }
        return null;
    }

    private static int Port(byte[] b, int off) => (b[off] << 8) | b[off + 1];   // network byte order in low word

    private static IPAddress Addr(byte[] b, int off, int len) => new(new ReadOnlySpan<byte>(b, off, len));

    private static void ReadTcp(List<NetEntry> list, int af)
    {
        byte[]? b = Fetch(true, af);
        if (b == null) return;
        int n = BitConverter.ToInt32(b, 0);
        bool v6 = af == AF_INET6;
        int rowSize = v6 ? 56 : 24;
        for (int i = 0; i < n; i++)
        {
            int o = 4 + i * rowSize;
            if (o + rowSize > b.Length) break;
            var e = new NetEntry { V6 = v6, Proto = "TCP" };
            int state;
            if (!v6)
            {
                state = BitConverter.ToInt32(b, o);
                e.Local = Addr(b, o + 4, 4);
                e.LocalPort = Port(b, o + 8);
                e.Remote = Addr(b, o + 12, 4);
                e.RemotePort = Port(b, o + 16);
                e.Pid = BitConverter.ToInt32(b, o + 20);
            }
            else
            {
                e.Local = Addr(b, o, 16);
                e.LocalPort = Port(b, o + 20);
                e.Remote = Addr(b, o + 24, 16);
                e.RemotePort = Port(b, o + 44);
                state = BitConverter.ToInt32(b, o + 48);
                e.Pid = BitConverter.ToInt32(b, o + 52);
            }
            e.State = state >= 0 && state < s_tcpStates.Length ? s_tcpStates[state] : state.ToString();
            if (e.State == "LISTEN") { e.Remote = null; e.RemotePort = 0; }
            list.Add(e);
        }
    }

    private static void ReadUdp(List<NetEntry> list, int af)
    {
        byte[]? b = Fetch(false, af);
        if (b == null) return;
        int n = BitConverter.ToInt32(b, 0);
        bool v6 = af == AF_INET6;
        int rowSize = v6 ? 28 : 12;
        for (int i = 0; i < n; i++)
        {
            int o = 4 + i * rowSize;
            if (o + rowSize > b.Length) break;
            var e = new NetEntry { V6 = v6, Proto = "UDP" };
            if (!v6)
            {
                e.Local = Addr(b, o, 4);
                e.LocalPort = Port(b, o + 4);
                e.Pid = BitConverter.ToInt32(b, o + 8);
            }
            else
            {
                e.Local = Addr(b, o, 16);
                e.LocalPort = Port(b, o + 20);
                e.Pid = BitConverter.ToInt32(b, o + 24);
            }
            list.Add(e);
        }
    }

    // ---- Formatting -----------------------------------------------------------------------

    public static string FormatName(NetEntry e, bool noDns, bool noPortNames)
    {
        string local = Endpoint(e.Local, e.LocalPort, e.Proto, noDns, noPortNames);
        string s = local;
        if (e.Remote != null && !IsAny(e.Remote) && e.RemotePort != 0)
            s += "->" + Endpoint(e.Remote, e.RemotePort, e.Proto, noDns, noPortNames);
        if (e.Proto == "TCP" && e.State.Length > 0) s += $" ({e.State})";
        return s;
    }

    private static bool IsAny(IPAddress a) => a.Equals(IPAddress.Any) || a.Equals(IPAddress.IPv6Any);

    private static string Endpoint(IPAddress a, int port, string proto, bool noDns, bool noPortNames)
    {
        string host;
        if (IsAny(a)) host = "*";
        else
        {
            host = noDns ? a.ToString() : Resolver.Name(a);
            if (a.AddressFamily == AddressFamily.InterNetworkV6 && IPAddress.TryParse(host, out _))
                host = "[" + host + "]";
        }
        string p = port == 0 ? "*" : (noPortNames ? port.ToString() : Services.Name(port, proto));
        return host + ":" + p;
    }
}

/// <summary>Reverse DNS with a per-address cache and a short timeout.</summary>
internal static class Resolver
{
    private static readonly Dictionary<IPAddress, string> s_cache = new();
    private const int TimeoutMs = 750;

    public static string Name(IPAddress a)
    {
        if (s_cache.TryGetValue(a, out var n)) return n;
        if (IPAddress.IsLoopback(a)) n = "localhost";
        else
        {
            n = a.ToString();
            try
            {
                Task<IPHostEntry> t = Dns.GetHostEntryAsync(a);
                if (t.Wait(TimeoutMs) && !string.IsNullOrEmpty(t.Result.HostName)) n = t.Result.HostName;
            }
            catch { /* keep literal */ }
        }
        s_cache[a] = n;
        return n;
    }
}

/// <summary>Port number &lt;-&gt; service name, from %SystemRoot%\System32\drivers\etc\services.</summary>
internal static class Services
{
    private static readonly Lazy<(Dictionary<(int, string), string> ByPort, Dictionary<string, int> ByName)> s_db = new(Load);

    private static (Dictionary<(int, string), string>, Dictionary<string, int>) Load()
    {
        var byPort = new Dictionary<(int, string), string>();
        var byName = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        try
        {
            string path = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), @"drivers\etc\services");
            foreach (string raw in File.ReadLines(path))
            {
                string line = raw;
                int hash = line.IndexOf('#');
                if (hash >= 0) line = line[..hash];
                var parts = line.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
                if (parts.Length < 2) continue;
                var pp = parts[1].Split('/');
                if (pp.Length != 2 || !int.TryParse(pp[0], out int port)) continue;
                string proto = pp[1].ToUpperInvariant();
                byPort.TryAdd((port, proto), parts[0]);
                for (int i = 0; i < parts.Length; i++)
                    if (i != 1) byName.TryAdd(parts[i], port);
            }
        }
        catch { /* no services file - numbers only */ }
        return (byPort, byName);
    }

    public static string Name(int port, string proto) =>
        s_db.Value.ByPort.TryGetValue((port, proto), out var n) ? n : port.ToString();

    public static int? Port(string name) => s_db.Value.ByName.TryGetValue(name, out int p) ? p : null;
}

/// <summary>An lsof -i specification: [46][protocol][@hostname|hostaddr][:service|port[,...]]</summary>
internal sealed class NetSpec
{
    private static readonly Regex s_re = new(
        @"^(?<v>[46])?(?<p>tcp|udp)?(?:@(?<h>\[[^\]]+\]|[^:]+))?(?::(?<ports>[^:]+))?$",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    public int? Version;
    public string? Proto;
    public HashSet<IPAddress>? Hosts;
    public List<(int Lo, int Hi)>? Ports;

    public static bool LooksLikeSpec(string s) =>
        s.Length > 0 && s[0] != '-' && s[0] != '+' && s_re.IsMatch(s);

    public static NetSpec Parse(string s)
    {
        var spec = new NetSpec();
        if (s.Length == 0) return spec;
        var m = s_re.Match(s);
        if (!m.Success) throw new ArgumentException($"invalid -i specification: {s}");

        if (m.Groups["v"].Success) spec.Version = m.Groups["v"].Value == "4" ? 4 : 6;
        if (m.Groups["p"].Success) spec.Proto = m.Groups["p"].Value.ToUpperInvariant();

        if (m.Groups["h"].Success)
        {
            string host = m.Groups["h"].Value.Trim('[', ']');
            spec.Hosts = new HashSet<IPAddress>();
            if (IPAddress.TryParse(host, out var ip)) spec.Hosts.Add(Norm(ip));
            else
            {
                try { foreach (var a in Dns.GetHostAddresses(host)) spec.Hosts.Add(Norm(a)); }
                catch { throw new ArgumentException($"unknown host in -i specification: {host}"); }
            }
        }

        if (m.Groups["ports"].Success)
        {
            spec.Ports = new List<(int, int)>();
            foreach (string item in m.Groups["ports"].Value.Split(',', StringSplitOptions.RemoveEmptyEntries))
            {
                int dash = item.IndexOf('-');
                if (dash > 0)
                {
                    int lo = ParsePort(item[..dash]), hi = ParsePort(item[(dash + 1)..]);
                    spec.Ports.Add((Math.Min(lo, hi), Math.Max(lo, hi)));
                }
                else
                {
                    int p = ParsePort(item);
                    spec.Ports.Add((p, p));
                }
            }
        }
        return spec;
    }

    private static int ParsePort(string s)
    {
        if (int.TryParse(s, out int p) && p >= 0 && p <= 65535) return p;
        return Services.Port(s) ?? throw new ArgumentException($"unknown service name in -i specification: {s}");
    }

    private static IPAddress Norm(IPAddress a) => a.IsIPv4MappedToIPv6 ? a.MapToIPv4() : a;

    public bool Matches(NetEntry e)
    {
        if (Version == 4 && e.V6) return false;
        if (Version == 6 && !e.V6) return false;
        if (Proto != null && Proto != e.Proto) return false;
        if (Hosts != null)
        {
            bool hit = Hosts.Contains(Norm(e.Local)) || (e.Remote != null && Hosts.Contains(Norm(e.Remote)));
            if (!hit) return false;
        }
        if (Ports != null)
        {
            bool hit = Ports.Any(r => (e.LocalPort >= r.Lo && e.LocalPort <= r.Hi)
                                   || (e.Remote != null && e.RemotePort != 0 && e.RemotePort >= r.Lo && e.RemotePort <= r.Hi));
            if (!hit) return false;
        }
        return true;
    }
}
