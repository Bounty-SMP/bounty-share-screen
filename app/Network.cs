using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.IO.Compression;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace BountyLens
{
    // Is this really the PC the player plays on? One trick is to play on one PC and have a clean second one scanned.
    // No address leaves the PC: only what kind of connection it is, when it was made and how fast it answers.
    sealed partial class Scanner
    {
        [DllImport("iphlpapi.dll")] static extern int GetExtendedTcpTable(IntPtr table, ref int size, bool sort, int family, int kind, int reserved);
        [DllImport("iphlpapi.dll")] static extern IntPtr IcmpCreateFile();
        [DllImport("iphlpapi.dll")] static extern bool IcmpCloseHandle(IntPtr h);
        [DllImport("iphlpapi.dll")] static extern int IcmpSendEcho(IntPtr h, uint to, byte[] data, short length, ref EchoOptions options, IntPtr reply, int size, int timeout);
        [StructLayout(LayoutKind.Sequential)] struct EchoOptions { public byte Ttl, Tos, Flags, Size; public IntPtr Data; }

        sealed class Link { public IPAddress To; public int Port; public long Since; }

        static List<Link> Links(int pid)
        {
            List<Link> links = new List<Link>();
            foreach (int family in new int[] { 2, 23 })
            {
                int size = 0;
                GetExtendedTcpTable(IntPtr.Zero, ref size, false, family, 7, 0);
                if (size <= 0) continue;
                size += 8192;
                IntPtr table = Marshal.AllocHGlobal(size);
                try
                {
                    if (GetExtendedTcpTable(table, ref size, false, family, 7, 0) != 0) continue;
                    int count = Marshal.ReadInt32(table), row = family == 2 ? 160 : 192;
                    for (int i = 0; i < count; i++)
                    {
                        IntPtr r = new IntPtr(table.ToInt64() + 8 + (long)i * row);
                        int state = Marshal.ReadInt32(r, family == 2 ? 0 : 48), owner = Marshal.ReadInt32(r, family == 2 ? 20 : 52);
                        if (owner != pid || state != 5) continue; // 5: connected
                        byte[] address = new byte[family == 2 ? 4 : 16];
                        Marshal.Copy(new IntPtr(r.ToInt64() + (family == 2 ? 12 : 24)), address, 0, address.Length);
                        int port = Marshal.ReadInt32(r, family == 2 ? 16 : 44);
                        long made = Marshal.ReadInt64(r, family == 2 ? 24 : 56);
                        Link one = new Link();
                        one.To = new IPAddress(address);
                        if (one.To.IsIPv4MappedToIPv6) one.To = one.To.MapToIPv4();
                        one.Port = (port & 0xff) << 8 | (port >> 8) & 0xff;
                        one.Since = made > 0 ? Millis(DateTime.FromFileTimeUtc(made)) : 0;
                        links.Add(one);
                    }
                }
                finally { Marshal.FreeHGlobal(table); }
            }
            return links;
        }

        static bool AtHome(IPAddress a)
        {
            byte[] b = a.GetAddressBytes();
            if (b.Length == 16) return a.IsIPv6LinkLocal || (b[0] & 0xfe) == 0xfc;
            return b[0] == 10 || b[0] == 192 && b[1] == 168 || b[0] == 172 && b[1] >= 16 && b[1] < 32 || b[0] == 169 && b[1] == 254;
        }

        // What the open game is connected to. Web addresses are left out: launchers and mods use those all the time.
        Dictionary<string, object> Connection(int pid)
        {
            Dictionary<string, object> d = new Dictionary<string, object>();
            Link game = null, near = null;
            bool local = false;
            foreach (Link l in Links(pid))
            {
                if (IPAddress.IsLoopback(l.To)) { local = true; continue; }
                if (l.Port == 80 || l.Port == 443) continue;
                if (AtHome(l.To)) { near = l; continue; }
                if (game == null || l.Port == 25565 && game.Port != 25565 || (l.Port == 25565) == (game.Port == 25565) && l.Since > game.Since) game = l;
            }
            d["to"] = game != null ? "server" : near != null ? "home" : local ? "local" : "none";
            Link one = game ?? near;
            if (one != null) d["since"] = one.Since;
            if (game != null) foreach (KeyValuePair<string, object> t in Speed(game.To, game.Port)) d[t.Key] = t.Value;
            return d;
        }

        // A connection cannot be made faster than the server can be reached. If it is, something close by answers in its place.
        static Dictionary<string, object> Speed(IPAddress to, int port)
        {
            double connect = -1; long echo = -1;
            int connects = 0, echoes = 0;
            for (int i = 0; i < 5; i++)
            {
                try
                {
                    using (Ping p = new Ping())
                    {
                        PingReply r = p.Send(to, 1000);
                        if (r.Status == IPStatus.Success) { echoes++; if (echo < 0 || r.RoundtripTime < echo) echo = r.RoundtripTime; }
                    }
                }
                catch (Exception) { }
                if (i == 1 && echoes == 0) break; // this server does not answer pings, so there is nothing to compare
                try
                {
                    using (Socket s = new Socket(to.AddressFamily, SocketType.Stream, ProtocolType.Tcp))
                    {
                        Stopwatch clock = Stopwatch.StartNew();
                        IAsyncResult asked = s.BeginConnect(to, port, null, null);
                        if (asked.AsyncWaitHandle.WaitOne(1000)) { s.EndConnect(asked); double ms = clock.Elapsed.TotalMilliseconds; connects++; if (connect < 0 || ms < connect) connect = ms; }
                    }
                }
                catch (Exception) { }
            }
            Dictionary<string, object> d = new Dictionary<string, object>();
            d["connect"] = Math.Round(connect, 1); d["connects"] = connects; d["echo"] = echo; d["echoes"] = echoes;
            return d;
        }

        // Where this PC gets its internet from. A Windows PC in between answers differently from a router, whatever its address is.
        Dictionary<string, object> Internet()
        {
            Dictionary<string, object> d = new Dictionary<string, object>();
            bool shares = false, shared = false;
            IPAddress gate = null;
            foreach (NetworkInterface n in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (n.OperationalStatus != OperationalStatus.Up || n.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;
                IPInterfaceProperties p = n.GetIPProperties();
                bool real = n.NetworkInterfaceType == NetworkInterfaceType.Ethernet || n.NetworkInterfaceType == NetworkInterfaceType.Wireless80211 || n.NetworkInterfaceType == NetworkInterfaceType.GigabitEthernet;
                IPAddress way = null;
                foreach (GatewayIPAddressInformation g in p.GatewayAddresses) if (g.Address.AddressFamily == AddressFamily.InterNetwork && !g.Address.Equals(IPAddress.Any)) way = g.Address;
                foreach (UnicastIPAddressInformation a in p.UnicastAddresses) if (way == null && a.Address.ToString() == "192.168.137.1") shares = true; // Windows' own address when it shares its internet
                if (way == null || !real) continue;
                if (gate == null) gate = way;
                if (way.ToString() == "192.168.137.1" || p.DnsSuffix.Equals("mshome.net", StringComparison.OrdinalIgnoreCase)) shared = true;
            }
            d["shares"] = shares; d["shared"] = shared;
            if (gate != null && AtHome(gate))
            {
                int answer = Life(gate, 64, 0), pass = Life(IPAddress.Parse("1.1.1.1"), 1, 11013); // 11013: ran out on the way, so the first stop answers
                d["first"] = Math.Max(answer, pass);
            }
            return d;
        }

        // The number of steps an answer may still travel. Windows starts at 128, routers and phones at 64 or 255.
        static int Life(IPAddress to, byte steps, int wanted)
        {
            IntPtr h = IcmpCreateFile();
            if (h == new IntPtr(-1)) return 0;
            IntPtr reply = Marshal.AllocHGlobal(512);
            try
            {
                EchoOptions options = new EchoOptions();
                options.Ttl = steps;
                byte[] data = new byte[32];
                for (int i = 0; i < 2; i++)
                    if (IcmpSendEcho(h, BitConverter.ToUInt32(to.GetAddressBytes(), 0), data, 32, ref options, reply, 512, 800) > 0 && Marshal.ReadInt32(reply, 4) == wanted) return Marshal.ReadByte(reply, 24);
                return 0;
            }
            catch (Exception) { return 0; }
            finally { Marshal.FreeHGlobal(reply); IcmpCloseHandle(h); }
        }

        // ---- libraries that come out of a mod ----

        // Many mods unpack their own Windows libraries without a signature. If the file is exactly the one inside a mod, that mod answers for it.
        sealed class Packed1 { public string Jar, Entry, Inner; public long Length; }
        readonly ConcurrentBag<Packed1> packedLibraries = new ConcurrentBag<Packed1>();
        readonly ConcurrentDictionary<string, string> jarPrints = new ConcurrentDictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        readonly ConcurrentDictionary<string, string> looseLibraries = new ConcurrentDictionary<string, string>(StringComparer.OrdinalIgnoreCase); // real path -> path as it is sent

        void NoteLibraries(string jar, Zip zip, string inner)
        {
            if (jar == null) return;
            foreach (ZipItem e in zip.Entries)
                if (e.Length > 1024 && e.Length < 200000000 && e.Name.EndsWith(".dll", StringComparison.OrdinalIgnoreCase))
                    packedLibraries.Add(new Packed1 { Jar = jar, Entry = e.FullName, Inner = inner, Length = e.Length });
        }

        static string Print(Stream s) { using (SHA1 h = SHA1.Create()) return BitConverter.ToString(h.ComputeHash(s)); }

        List<object> FromMods()
        {
            List<object> result = new List<object>();
            Stopwatch clock = Stopwatch.StartNew();
            foreach (KeyValuePair<string, string> library in looseLibraries)
            {
                try
                {
                    long length = new FileInfo(library.Key).Length;
                    string print = null;
                    int tries = 0, same = 0;
                    foreach (Packed1 one in packedLibraries)
                    {
                        if (one.Length != length || clock.ElapsedMilliseconds > 5000 || ++tries > 12) continue;
                        if (print == null) using (FileStream f = new FileStream(library.Key, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete)) print = Print(f);
                        using (FileStream f = new FileStream(Long(one.Jar), FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                        using (ZipArchive zip = new ZipArchive(f, ZipArchiveMode.Read))
                            if (Inside(zip, one, 0) != print) continue;
                        string sha1;
                        if (!jarPrints.TryGetValue(one.Jar, out sha1)) continue;
                        Dictionary<string, object> d = new Dictionary<string, object>();
                        d["path"] = library.Value; d["jar"] = Redact(one.Jar); d["sha1"] = sha1;
                        result.Add(d);
                        if (++same == 3) break; // the same library can be in a public mod and in a private one
                    }
                }
                catch (Exception) { } // it stays an unexplained library
            }
            return result;
        }

        static string Inside(ZipArchive zip, Packed1 one, int level)
        {
            string[] inner = one.Inner.Split(new char[] { '|' }, StringSplitOptions.RemoveEmptyEntries);
            ZipArchiveEntry e = zip.GetEntry(level < inner.Length ? inner[level] : one.Entry);
            if (e == null) return "";
            using (Stream s = e.Open())
            {
                if (level >= inner.Length) return Print(s);
                using (MemoryStream copy = new MemoryStream())
                {
                    s.CopyTo(copy);
                    copy.Position = 0;
                    using (ZipArchive next = new ZipArchive(copy, ZipArchiveMode.Read)) return Inside(next, one, level + 1);
                }
            }
        }

        // ---- Java programs that were stopped halfway ----

        // Every Java program keeps a small status file while it runs. When it is killed or crashes, the file stays and still says what was started.
        List<object> JavaRuns()
        {
            List<object> found = new List<object>();
            foreach (string folder in Directory.GetDirectories(Path.GetTempPath(), "hsperfdata_*"))
                foreach (string file in Directory.GetFiles(folder))
                {
                    string text = Encoding.ASCII.GetString(Whole(file, 1 << 16));
                    Match m = Regex.Match(text, "sun\\.rt\\.javaCommand\\0+([\\x20-\\x7e]{3,1000})");
                    if (!m.Success) continue;
                    long time = Millis(File.GetLastWriteTimeUtc(file));
                    // Only the name of the program is looked at. What was typed behind it can hold a login token.
                    Match jar = Regex.Match(m.Groups[1].Value, "^(.+?\\.(?:jar|exe))(?:\\s|$)", RegexOptions.IgnoreCase);
                    string what = jar.Success ? jar.Groups[1].Value : m.Groups[1].Value.Split(' ')[0];
                    if (CheatNames.IsMatch(Path.GetFileName(what.Replace('/', '\\')))) { Trace(found, "javarun", Redact(what), time); continue; }
                    foreach (string id in CheatIds) if (id.IndexOf('/') > 0 && what.Replace('.', '/').StartsWith(id + "/", StringComparison.OrdinalIgnoreCase)) { Trace(found, "javarun", id, time, "code"); break; }
                }
            return found;
        }
    }
}
