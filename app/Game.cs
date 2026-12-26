using System;
using System.Collections;
using System.Collections.Generic;
using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.IO;
using System.IO.Compression;
using System.Management;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading.Tasks;
using Microsoft.Win32;

namespace BountyLens
{
    // The running game: how it was started, its memory, and where files came from.
    public partial class Scanner
    {
        // ---- running game ----

        // ---- where things came from ----

        List<object> CheatFolders(List<string> gameDirs)
        {
            List<object> result = new List<object>();
            Dictionary<string, bool> seen = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
            foreach (string root in GameRoots(gameDirs))
                foreach (string parent in new string[] { root, Path.Combine(root, "config") })
                    foreach (string name in Folders)
                    {
                        if (name.IndexOfAny(Path.GetInvalidFileNameChars()) >= 0 || result.Count >= 100) continue;
                        string folder = Path.Combine(parent, name);
                        if (seen.ContainsKey(folder) || !Directory.Exists(folder)) continue;
                        seen[folder] = true;
                        Dictionary<string, object> d = new Dictionary<string, object>();
                        d["name"] = name;
                        d["path"] = Redact(folder);
                        long last = 0; // a client saves its settings when the game closes, so this shows when it was last used
                        foreach (string file in Walk(folder, 2, 400)) try { last = Math.Max(last, Millis(File.GetLastWriteTimeUtc(file))); } catch (IOException) { }
                        d["time"] = last;
                        result.Add(d);
                    }
            return result;
        }

        // Places where Windows and Java keep a program's name after the file is deleted.
        // Everything is compared here on the PC; only names that match a known cheat are reported.
        List<object> Leftovers(List<string> gameDirs, bool includeSystem)
        {
            List<object> result = new List<object>();
            Dictionary<string, bool> seen = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
            if (includeSystem)
            try
            {
                const string explorer = "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\";
                foreach (string name in new string[] { "AppSwitched", "AppLaunch", "ShowJumpView" })
                    using (RegistryKey key = Registry.CurrentUser.OpenSubKey(explorer + "FeatureUsage\\" + name))
                        if (key != null) foreach (string value in key.GetValueNames()) Leftover("taskbar history", value, result, seen);
                LeftoverKey(Registry.CurrentUser, explorer + "RecentDocs", "recent documents", result, seen, 0);
                LeftoverKey(Registry.LocalMachine, "SYSTEM\\CurrentControlSet\\Control\\Session Manager\\AppCompatCache", "programs Windows has seen", result, seen, 0);
                LeftoverKey(Registry.CurrentUser, explorer + "ComDlg32\\OpenSavePidlMRU", "file picker history", result, seen, 0);
                using (RegistryKey tracing = Registry.LocalMachine.OpenSubKey("SOFTWARE\\Microsoft\\Tracing"))
                    if (tracing != null)
                        foreach (string name in tracing.GetSubKeyNames())
                        {
                            Match m = Regex.Match(name, "^(.+)_RAS(API32|MANCS)$");
                            if (m.Success) Leftover("network history", m.Groups[1].Value + ".exe", result, seen);
                        }
                string reports = Path.Combine(localAppData, "Microsoft\\Windows\\WER\\ReportArchive");
                foreach (string d in SafeDirs(reports))
                {
                    Match m = Regex.Match(Path.GetFileName(d), "^(?:AppCrash|AppHang)_([^_]+\\.(?:exe|jar))_", RegexOptions.IgnoreCase);
                    if (m.Success) Leftover("Windows crash report", m.Groups[1].Value, result, seen);
                }
            }
            catch (Exception e) { notes.Add("Program history check failed: " + e.GetType().Name); }
            if (includeSystem) Startup(result, seen);
            if (includeSystem) MoreHistory(result, seen);
            if (includeSystem)
                Events("Microsoft-Windows-Windows Defender/Operational", "EventID=1116 or EventID=1117 or EventID=5007", 30, 200, delegate(EventRecord r, long time)
                {
                    foreach (EventProperty p in r.Properties)
                        if (p.Value is string) LeftoverBytes("Windows Defender history", Encoding.UTF8.GetBytes((string)p.Value), result, seen);
                });
            leftoverBytes = 30000000;
            string recent = Path.Combine(appData, "Microsoft\\Windows\\Recent");
            foreach (string list in new string[] { "AutomaticDestinations", "CustomDestinations" })
                LeftoverFiles(Path.Combine(recent, list), "*", "jump list", result, seen);
            foreach (string root in GameRoots(gameDirs))
                LeftoverFiles(root, "hs_err_pid*.log", "game crash report", result, seen);
            return result;
        }

        // Programs set to start with Windows; only ones named like a cheat are sent.
        void Startup(List<object> result, Dictionary<string, bool> seen)
        {
            try
            {
                foreach (RegistryKey hive in new RegistryKey[] { Registry.CurrentUser, Registry.LocalMachine })
                    foreach (string name in new string[] { "Run", "RunOnce" })
                        using (RegistryKey key = hive.OpenSubKey("Software\\Microsoft\\Windows\\CurrentVersion\\" + name))
                            if (key != null)
                                foreach (string value in key.GetValueNames())
                                {
                                    Match m = Regex.Match(Convert.ToString(key.GetValue(value)), "[^\\\\\"]+\\.(?:exe|jar|bat|cmd|ahk)", RegexOptions.IgnoreCase);
                                    if (m.Success) Leftover("starts with Windows", m.Value, result, seen);
                                }
                string folder = Path.Combine(appData, "Microsoft\\Windows\\Start Menu\\Programs\\Startup");
                if (Directory.Exists(folder))
                    foreach (string file in Directory.GetFiles(folder)) Leftover("starts with Windows", Path.GetFileName(file).Replace(".lnk", ""), result, seen);
            }
            catch (Exception e) { notes.Add("Could not check startup programs: " + e.GetType().Name); }
        }

        long leftoverBytes;

        void LeftoverKey(RegistryKey hive, string path, string where, List<object> result, Dictionary<string, bool> seen, int depth)
        {
            using (RegistryKey key = hive.OpenSubKey(path))
            {
                if (key == null || depth > 2) return;
                foreach (string name in key.GetValueNames())
                {
                    byte[] data = key.GetValue(name) as byte[];
                    if (data != null && data.Length < 4000000) LeftoverBytes(where, data, result, seen);
                }
                foreach (string sub in key.GetSubKeyNames()) LeftoverKey(hive, path + "\\" + sub, where, result, seen, depth + 1);
            }
        }

        void LeftoverFiles(string folder, string pattern, string where, List<object> result, Dictionary<string, bool> seen)
        {
            try
            {
                if (!Directory.Exists(folder)) return;
                int left = 200;
                FileInfo[] newest = new DirectoryInfo(folder).GetFiles(pattern);
                Array.Sort(newest, delegate(FileInfo a, FileInfo b) { return b.LastWriteTimeUtc.CompareTo(a.LastWriteTimeUtc); });
                foreach (FileInfo entry in newest)
                {
                    if (left-- <= 0) return;
                    string file = entry.FullName;
                    try
                    {
                        long length = new FileInfo(file).Length;
                        if (length >= 4000000 || length > leftoverBytes) continue;
                        leftoverBytes -= length;
                        LeftoverBytes(where, File.ReadAllBytes(file), result, seen);
                    }
                    catch (IOException) { }
                    catch (UnauthorizedAccessException) { }
                }
            }
            catch (Exception e) { notes.Add("Could not read " + where + ": " + e.GetType().Name); }
        }

        // Windows stores names as one or two bytes a letter; read it both ways.
        // Jumping from one file ending to the next is far quicker than a pattern over all the bytes.
        void LeftoverBytes(string where, byte[] data, List<object> result, Dictionary<string, bool> seen)
        {
            string[] views = { Encoding.UTF8.GetString(data), Encoding.Unicode.GetString(data), data.Length > 1 ? Encoding.Unicode.GetString(data, 1, data.Length - 1) : "" };
            foreach (string view in views)
                for (int dot = view.IndexOf('.'); dot >= 0 && dot + 4 <= view.Length; dot = view.IndexOf('.', dot + 1))
                {
                    char first = char.ToLowerInvariant(view[dot + 1]);
                    if (first != 'e' && first != 'j' && first != 'd') continue;
                    string ext = view.Substring(dot + 1, 3).ToLowerInvariant();
                    if (ext != "exe" && ext != "jar" && ext != "dll") continue;
                    if (dot + 4 < view.Length && char.IsLetterOrDigit(view[dot + 4])) continue;
                    int start = dot;
                    while (start > 0 && dot - start < 120 && view[start - 1] >= ' ' && "\"<>|*?\\/:".IndexOf(view[start - 1]) < 0) start--;
                    if (start < dot) Leftover(where, view.Substring(start, dot + 4 - start), result, seen);
                }
        }

        void Leftover(string where, string path, List<object> result, Dictionary<string, bool> seen)
        {
            if (result.Count >= 100) return;
            string name = path.Substring(path.LastIndexOf('\\') + 1).Trim();
            if (seen.ContainsKey(name) || !CheatName(name)) return;
            seen[name] = true;
            Dictionary<string, object> d = new Dictionary<string, object>();
            d["where"] = where;
            d["name"] = Redact(name);
            result.Add(d);
        }

        // USB sticks plugged in now. Only files whose names match a known cheat are reported.
        List<string> Usb()
        {
            List<string> result = new List<string>();
            foreach (DriveInfo drive in DriveInfo.GetDrives())
            {
                try
                {
                    if (drive.DriveType != DriveType.Removable || !drive.IsReady) continue;
                    foreach (string file in Programs(drive.RootDirectory.FullName, 2, 1500))
                    {
                        string name = file.Substring(file.LastIndexOf('\\') + 1);
                        if (CheatName(name)) result.Add(file);
                    }
                }
                catch (Exception e) { notes.Add("USB drive check failed: " + e.GetType().Name); }
            }
            return result;
        }

        string CheatDomain(string host)
        {
            host = (host ?? "").Trim().TrimEnd('.').ToLowerInvariant();
            foreach (string d in Domains)
                if (host == d || host.EndsWith("." + d, StringComparison.Ordinal)) return d;
            return null;
        }

        // Windows keeps a note on each downloaded file saying which address it came from.
        // It is read only to compare with the cheat site list; other addresses never leave the PC.
        List<object> Sources()
        {
            List<object> result = new List<object>();
            if (Domains == null || Domains.Length == 0) return result;
            int looked = 0;
            foreach (string root in new string[] { "Downloads", "Desktop" })
            {
                Stack<KeyValuePair<string, int>> folders = new Stack<KeyValuePair<string, int>>();
                folders.Push(new KeyValuePair<string, int>(Path.Combine(profile, root), 0));
                while (folders.Count > 0 && looked < 4000 && result.Count < 50)
                {
                    KeyValuePair<string, int> folder = folders.Pop();
                    try
                    {
                        if (!Directory.Exists(folder.Key)) continue;
                        foreach (string file in Directory.GetFiles(folder.Key))
                        {
                            if (!Regex.IsMatch(file, "\\.(exe|jar|dll|zip|rar|7z|msi|bin)$", RegexOptions.IgnoreCase) || ++looked > 4000) continue;
                            foreach (string host in OriginHosts(file))
                            {
                                string domain = CheatDomain(host);
                                if (domain == null) continue;
                                Dictionary<string, object> found = new Dictionary<string, object>();
                                found["path"] = Redact(file);
                                found["domain"] = domain;
                                result.Add(found);
                                break;
                            }
                        }
                        if (folder.Value < 3)
                            foreach (string next in Directory.GetDirectories(folder.Key))
                                if ((File.GetAttributes(next) & FileAttributes.ReparsePoint) == 0) folders.Push(new KeyValuePair<string, int>(next, folder.Value + 1));
                    }
                    catch (Exception e) { notes.Add("Could not check where some downloads came from: " + e.GetType().Name); }
                }
            }
            return result;
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern Microsoft.Win32.SafeHandles.SafeFileHandle CreateFileW(string name, uint access, uint share, IntPtr security, uint creation, uint flags, IntPtr template);

        static List<string> OriginHosts(string file)
        {
            List<string> hosts = new List<string>();
            // The note is a hidden stream on the file, which .NET's own file functions refuse to open.
            using (Microsoft.Win32.SafeHandles.SafeFileHandle h = CreateFileW(file + ":Zone.Identifier", 0x80000000, 7, IntPtr.Zero, 3, 0, IntPtr.Zero))
            {
                if (h.IsInvalid) return hosts;
                using (FileStream stream = new FileStream(h, FileAccess.Read))
                {
                    byte[] buffer = new byte[8192];
                    int count = stream.Read(buffer, 0, buffer.Length);
                    foreach (Match m in Regex.Matches(Encoding.UTF8.GetString(buffer, 0, count), "(?im)^HostUrl=(\\S+)"))
                    {
                        Uri url;
                        if (Uri.TryCreate(m.Groups[1].Value, UriKind.Absolute, out url)) hosts.Add(url.Host);
                    }
                }
            }
            return hosts;
        }

        // Windows' short memory of looked-up addresses. Again, only cheat sites are reported.
        List<string> Lookups()
        {
            List<string> result = new List<string>();
            if (Domains == null || Domains.Length == 0) return result;
            try
            {
                using (ManagementObjectSearcher search = new ManagementObjectSearcher(@"root\StandardCimv2", "SELECT Entry FROM MSFT_DNSClientCache"))
                    foreach (ManagementObject entry in search.Get())
                    {
                        string domain = CheatDomain(entry["Entry"] as string);
                        if (domain != null && !result.Contains(domain)) result.Add(domain);
                    }
            }
            catch (Exception e) { gaps.Add("Could not check recently looked-up sites: " + e.GetType().Name); }
            return result;
        }

        // Prestige's loader points its licence server at this PC and installs its own trusted certificate, which stays behind.
        List<string> Redirects()
        {
            List<string> result = new List<string>();
            try
            {
                string hosts = Path.Combine(Environment.SystemDirectory, "drivers\\etc\\hosts");
                if (File.Exists(hosts))
                    foreach (string raw in File.ReadAllLines(hosts))
                    {
                        string[] parts = raw.Split('#')[0].Split(new char[] { ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries);
                        for (int i = 1; i < parts.Length; i++)
                        {
                            string domain = Domains == null ? null : CheatDomain(parts[i]);
                            if (domain != null && !result.Contains("hosts:" + domain)) result.Add("hosts:" + domain);
                        }
                    }
            }
            catch (Exception e) { gaps.Add("Could not check the hosts file: " + e.GetType().Name); }
            foreach (StoreLocation where in new StoreLocation[] { StoreLocation.CurrentUser, StoreLocation.LocalMachine })
            {
                try
                {
                    X509Store store = new X509Store(StoreName.Root, where);
                    store.Open(OpenFlags.ReadOnly);
                    foreach (X509Certificate2 c in store.Certificates)
                    {
                        // Only these two names are looked for; no other certificate is reported.
                        string name = c.Subject.IndexOf("mitmproxy", StringComparison.OrdinalIgnoreCase) >= 0 ? "mitmproxy"
                            : c.Subject.IndexOf("prestigeclient", StringComparison.OrdinalIgnoreCase) >= 0 ? "prestige" : null;
                        if (name != null && !result.Contains("cert:" + name)) result.Add("cert:" + name);
                    }
                    store.Close();
                }
                catch (Exception e) { gaps.Add("Could not check trusted certificates: " + e.GetType().Name); }
            }
            return result;
        }

        // The running games with their command lines, which stay on this PC.
        List<KeyValuePair<int, string>> Games(List<string> gameDirs)
        {
            List<KeyValuePair<int, string>> games = new List<KeyValuePair<int, string>>();
            try
            {
                using (ManagementObjectSearcher q = new ManagementObjectSearcher("SELECT ProcessId, CommandLine FROM Win32_Process WHERE Name = 'javaw.exe' OR Name = 'java.exe'"))
                    foreach (ManagementObject o in q.Get())
                        using (o)
                        {
                            string cmd = o["CommandLine"] as string ?? "";
                            if (!Regex.IsMatch(cmd, "--gameDir|--accessToken|net\\.minecraft\\.client|KnotClient")) continue;
                            games.Add(new KeyValuePair<int, string>(Convert.ToInt32(o["ProcessId"]), cmd));
                            string dir = GameDir(cmd);
                            if (dir != "") gameDirs.Add(dir);
                        }
            }
            catch (Exception e) { gaps.Add("Process check failed: " + e.GetType().Name); }
            return games;
        }

        static string GameDir(string cmd)
        {
            Match dir = Regex.Match(cmd, "--gameDir\\s+(?:\"([^\"]+)\"|(\\S+))");
            string gameDir = !dir.Success ? "" : dir.Groups[1].Success ? dir.Groups[1].Value : dir.Groups[2].Value;
            try { if (gameDir != "" && Path.IsPathRooted(gameDir)) gameDir = Path.GetFullPath(gameDir); } catch (Exception) { }
            return gameDir;
        }

        List<object> Processes(List<KeyValuePair<int, string>> games, string[] needles, List<string> gameDirs)
        {
            List<object> result = new List<object>();
            lock (soFar) soFar["processes"] = delegate { return CopyOf(result); };
            try
            {
                foreach (KeyValuePair<int, string> one in games)
                {
                    string cmd = one.Value, gameDir = GameDir(cmd);
                    int pid = one.Key;

                    // Only the agent paths leave the PC. The full command line holds the session token.
                    List<string> agents = new List<string>();
                    foreach (Match a in Regex.Matches(cmd, "\"-(?:javaagent|agentpath|agentlib):([^\"]+)\"|-(?:javaagent|agentpath|agentlib):(\\S+)"))
                        agents.Add(Redact((a.Groups[1].Success ? a.Groups[1].Value : a.Groups[2].Value).Split('=')[0])); // options can hold tokens

                    List<string> modules = new List<string>();
                    try
                    {
                        using (Process p = Process.GetProcessById(pid))
                            foreach (ProcessModule m in p.Modules)
                                if (modules.Count < 1000 && m.FileName.EndsWith(".dll", StringComparison.OrdinalIgnoreCase)) modules.Add(Redact(m.FileName));
                    }
                    catch (Exception e) { gaps.Add("Could not list DLLs of the game: " + e.GetType().Name); }

                    Dictionary<string, object> d = new Dictionary<string, object>();
                    Match name = Regex.Match(cmd, "--username\\s+\"?([A-Za-z0-9_]{1,16})");
                    d["username"] = name.Success ? name.Groups[1].Value : "";
                    Match version = Regex.Match(cmd, "--version\\s+\"?([A-Za-z0-9_.+-]{1,60})");
                    d["version"] = version.Success ? version.Groups[1].Value : "";
                    try { using (Process p = Process.GetProcessById(pid)) d["started"] = Millis(p.StartTime.ToUniversalTime()); }
                    catch (Exception e) { gaps.Add("Could not read when the game started: " + e.GetType().Name); }
                    d["pid"] = pid;
                    d["gameDir"] = Redact(gameDir); // tells mods in the open game apart from other installs
                    d["agents"] = agents;
                    d["modules"] = modules;
                    d["around"] = new List<object>();
                    List<KeyValuePair<string, Task<Dictionary<string, object>>>> parts = new List<KeyValuePair<string, Task<Dictionary<string, object>>>>();
                    Action<string, Action<Dictionary<string, object>>> part = delegate(string what, Action<Dictionary<string, object>> work)
                    {
                        parts.Add(new KeyValuePair<string, Task<Dictionary<string, object>>>(what, Task.Factory.StartNew(delegate
                        {
                            Dictionary<string, object> own = new Dictionary<string, object>();
                            long from = since.ElapsedMilliseconds;
                            Before("game " + what);
                            work(own);
                            Took("game " + what, from);
                            return own;
                        }, TaskCreationOptions.LongRunning)));
                    };
                    // A second open game gets its share of the time as well.
                    Stopwatch waited = Stopwatch.StartNew();
                    int share = Math.Max(5000, (GameTime - (int)since.ElapsedMilliseconds) / Math.Max(1, games.Count - result.Count));
                    part("memory", delegate(Dictionary<string, object> o) { o["memoryHits"] = MemoryFor(pid, needles, Math.Min(55000, share - 4000)); });
                    part("libraries", delegate(Dictionary<string, object> o) { o["gone"] = Gone(pid); o["unsigned"] = Unsigned(modules, pid); });
                    part("injection", delegate(Dictionary<string, object> o) { o["injected"] = Injection(pid); });
                    part("hooks", delegate(Dictionary<string, object> o) { o["hooks"] = Hooks(pid, o); });
                    part("surroundings", delegate(Dictionary<string, object> o) { Around(pid, cmd, o); });
                    part("hidden code", delegate(Dictionary<string, object> o) { Deep(pid, o); });
                    part("hiding places", delegate(Dictionary<string, object> o) { Unseen(pid, o); });
                    part("times", delegate(Dictionary<string, object> o) { Timeline(pid, o); });
                    part("loaded code", delegate(Dictionary<string, object> o) { o["classes"] = Classes(pid); });
                    part("connection", delegate(Dictionary<string, object> o) { try { o["link"] = Connection(pid); } catch (Exception e) { notes.Add("Could not see what the game is connected to: " + e.GetType().Name); } });
                    foreach (KeyValuePair<string, Task<Dictionary<string, object>>> p in parts)
                    {
                        try
                        {
                            if (!p.Value.Wait(Math.Max(1, share - (int)waited.ElapsedMilliseconds))) { gaps.Add("Looking at the open game (" + p.Key + ") took too long and was left out."); continue; }
                            foreach (KeyValuePair<string, object> r in p.Value.Result) d[r.Key] = r.Value;
                        }
                        catch (AggregateException e) { gaps.Add("Looking at the open game (" + p.Key + ") failed: " + e.InnerException.GetType().Name); }
                    }
                    d["javaOptions"] = JavaOptions(cmd);
                    // The rest looks at files, so it has a limit too and only touches its own copy.
                    Dictionary<string, object> files = new Dictionary<string, object>();
                    files["gameDir"] = d["gameDir"]; files["around"] = new List<object>((List<object>)d["around"]);
                    if (d.ContainsKey("openJars")) files["openJars"] = d["openJars"];
                    d.Remove("openJars");
                    Task rest = Task.Factory.StartNew(delegate
                    {
                        Before("game files");
                        files["modsChanged"] = ChangedSinceStart(pid, gameDirs);
                        try
                        {
                            DateTime began;
                            using (Process p = Process.GetProcessById(pid)) began = p.StartTime.ToUniversalTime();
                            files["setBack"] = SetBack(began, gameDirs); files["logHole"] = LogHole(gameDir, began);
                        }
                        catch (Exception e) { notes.Add("Could not see if something was written over: " + e.GetType().Name); }
                        List<object> extra = LaunchJars(cmd);
                        OpenJars(files, extra);
                        files["extraMods"] = extra;
                        try { files["startedMods"] = Started(gameDir, pid); }
                        catch (Exception e) { notes.Add("Could not read which mods the game started with: " + e.GetType().Name); }
                    }, TaskCreationOptions.LongRunning);
                    try
                    {
                        if (rest.Wait(Math.Max(8000, share - (int)waited.ElapsedMilliseconds))) foreach (KeyValuePair<string, object> r in files) d[r.Key] = r.Value;
                        else gaps.Add("Looking at the open game (files) took too long and was left out.");
                    }
                    catch (AggregateException e) { gaps.Add("Looking at the open game (files) failed: " + e.InnerException.GetType().Name); }
                    lock (result) result.Add(d);
                }
            }
            catch (Exception e) { gaps.Add("Process check failed: " + e.GetType().Name); }
            return result;
        }

        [StructLayout(LayoutKind.Sequential)]
        struct MBI
        {
            public IntPtr BaseAddress, AllocationBase;
            public uint AllocationProtect, Align1;
            public IntPtr RegionSize;
            public uint State, Protect, Type, Align2;
        }
        [DllImport("kernel32.dll", SetLastError = true)] static extern IntPtr OpenProcess(uint access, bool inherit, int pid);
        [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
        [DllImport("kernel32.dll")] static extern IntPtr VirtualQueryEx(IntPtr h, IntPtr address, out MBI info, IntPtr length);
        [DllImport("kernel32.dll")] static extern bool ReadProcessMemory(IntPtr h, IntPtr address, byte[] buffer, IntPtr size, out IntPtr read);

        // Read-only search for the server's strings. Nothing is copied off the PC except which strings matched.
        // All strings are searched in one pass (Aho-Corasick), with the game's memory split across the CPU cores.
        List<string> ScanMemory(int pid, string[] needles) { return MemoryFor(pid, needles, 55000); }

        List<string> MemoryFor(int pid, string[] needles, int limit)
        {
            List<string> hits = new List<string>();
            if (needles == null || needles.Length == 0) return hits;
            IntPtr h = OpenProcess(0x0400 | 0x0010, false, pid);
            if (h == IntPtr.Zero) { gaps.Add("Could not open the game's memory. If it runs as administrator, run this as administrator too."); return hits; }
            try
            {
                WordSearch words = new WordSearch(needles);
                const int chunk = 1024 * 1024, overlap = 512;
                List<KeyValuePair<long, int>> work = new List<KeyValuePair<long, int>>();
                long address = 0, total = 0;
                MBI info;
                while (VirtualQueryEx(h, new IntPtr(address), out info, new IntPtr(Marshal.SizeOf(typeof(MBI)))) != IntPtr.Zero)
                {
                    long start = info.BaseAddress.ToInt64(), size = info.RegionSize.ToInt64();
                    // Committed and readable, and not a program file Windows mapped (Java classes never live there).
                    if (info.State == 0x1000 && (info.Protect & 0x101) == 0 && info.Type != 0x1000000)
                        for (long off = 0; off < size && total < 12L * 1024 * 1024 * 1024; off += chunk - overlap)
                        {
                            int length = (int)Math.Min(chunk, size - off);
                            work.Add(new KeyValuePair<long, int>(start + off, length));
                            total += length;
                        }
                    if (size <= 0 || start + size <= address) break;
                    address = start + size;
                }
                if (total >= 12L * 1024 * 1024 * 1024) gaps.Add("Memory check stopped early (limit reached).");

                bool[] seen = new bool[needles.Length];
                long readTotal = 0;
                Stopwatch timer = Stopwatch.StartNew();
                ParallelOptions options = new ParallelOptions();
                // A few threads at most, so the game the player has open keeps running smoothly.
                options.MaxDegreeOfParallelism = Math.Max(1, Math.Min(4, Environment.ProcessorCount / 2));
                Parallel.ForEach(work, options, delegate() { return new byte[chunk]; }, delegate(KeyValuePair<long, int> part, ParallelLoopState loop, byte[] buffer)
                {
                    if (timer.ElapsedMilliseconds > limit) { loop.Stop(); return buffer; }
                    IntPtr read;
                    ReadProcessMemory(h, new IntPtr(part.Key), buffer, new IntPtr(part.Value), out read);
                    int count = (int)read.ToInt64();
                    System.Threading.Interlocked.Add(ref readTotal, count);
                    words.Step(buffer, count, 0, seen);
                    return buffer;
                }, delegate(byte[] buffer) { });
                if (timer.ElapsedMilliseconds > limit) gaps.Add("Memory check stopped early (took too long).");
                if (readTotal == 0) gaps.Add("Memory check read nothing.");
                for (int n = 0; n < needles.Length; n++) if (seen[n]) hits.Add(needles[n]);
            }
            finally { CloseHandle(h); }
            return hits;
        }
    }
}
