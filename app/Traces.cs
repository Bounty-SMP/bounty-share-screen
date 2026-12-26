using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.IO;
using System.IO.Compression;
using System.Management;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Win32;

// What cheats and people who hide them leave behind in Windows, in the game's folders and around the running game.
// Records are compared here on the PC. Only matches, settings and times are reported.
namespace BountyLens
{
    public partial class Scanner
    {
        public string[] Scripts = new string[0]; // what a script that plays for you contains
        public string[] Traits = new string[0];  // what a mod that fights for you changes in the game
        public string[] Devices = new string[0]; // hardware ids to look for

        static object Trace(string kind, string value, long time, string more)
        {
            Dictionary<string, object> d = new Dictionary<string, object>();
            d["kind"] = kind; d["value"] = value; d["time"] = time; d["more"] = more;
            return d;
        }

        static void Trace(List<object> to, string kind, string value, long time = 0, string more = "") { lock (to) if (to.Count < 150) to.Add(Trace(kind, value, time, more)); }

        Regex cheatNames;
        Regex CheatNames { get { return cheatNames ?? (cheatNames = new Regex(Names.Length == 0 ? "(?!)" : "(?:" + string.Join(")|(?:", Names) + ")", RegexOptions.IgnoreCase | RegexOptions.Compiled)); } }
        // The same names come back in many places, so each is compared once.
        readonly System.Collections.Concurrent.ConcurrentDictionary<string, bool> compared = new System.Collections.Concurrent.ConcurrentDictionary<string, bool>();
        bool CheatName(string name)
        {
            bool hit;
            if (!compared.TryGetValue(name, out hit)) compared[name] = hit = CheatNames.IsMatch(name);
            return hit;
        }
        Regex programNames;
        Regex ProgramNames { get { return programNames ?? (programNames = new Regex(ProgramPatterns.Length == 0 ? "(?!)" : "(?:" + string.Join(")|(?:", ProgramPatterns) + ")", RegexOptions.IgnoreCase | RegexOptions.Compiled)); } }

        void Try(string what, Action work)
        {
            try { work(); }
            catch (EventLogNotFoundException) { }
            catch (Exception e) { notes.Add("Could not check " + what + ": " + e.GetType().Name); }
        }

        // ---- programs Windows remembers ----

        void MoreHistory(List<object> result, Dictionary<string, bool> seen)
        {
            Action<RegistryKey, string, string> names = delegate(RegistryKey hive, string path, string where)
            {
                using (RegistryKey k = hive.OpenSubKey(path)) if (k != null) foreach (string v in k.GetValueNames()) Leftover(where, v, result, seen);
            };
            Try("game and graphics history", delegate
            {
                using (RegistryKey k = Registry.CurrentUser.OpenSubKey("System\\GameConfigStore\\Children"))
                    if (k != null) foreach (string sub in k.GetSubKeyNames())
                        using (RegistryKey game = k.OpenSubKey(sub)) Leftover("Windows game list", Convert.ToString(game.GetValue("MatchedExeFullPath")), result, seen);
                names(Registry.CurrentUser, "Software\\Microsoft\\DirectX\\UserGpuPreferences", "graphics settings");
                names(Registry.CurrentUser, "Software\\Microsoft\\Windows NT\\CurrentVersion\\AppCompatFlags\\Layers", "run as administrator settings");
                names(Registry.LocalMachine, "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\AppCompatFlags\\Layers", "run as administrator settings");
            });
            Try("permission history", delegate
            {
                using (RegistryKey k = Registry.CurrentUser.OpenSubKey("Software\\Microsoft\\Windows\\CurrentVersion\\CapabilityAccessManager\\ConsentStore"))
                    if (k != null) foreach (string what in k.GetSubKeyNames())
                        using (RegistryKey apps = k.OpenSubKey(what + "\\NonPackaged"))
                            if (apps != null) foreach (string app in apps.GetSubKeyNames()) Leftover("permission history", app.Replace('#', '\\'), result, seen);
            });
            Try("firewall rules", delegate
            {
                using (RegistryKey k = Registry.LocalMachine.OpenSubKey("SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\FirewallRules"))
                    if (k != null) foreach (string v in k.GetValueNames())
                    {
                        Match m = Regex.Match(Convert.ToString(k.GetValue(v)), "\\|App=([^|]+)");
                        if (m.Success) Leftover("firewall rules", m.Groups[1].Value, result, seen);
                    }
            });
            Try("installed programs", delegate
            {
                foreach (RegistryKey hive in new RegistryKey[] { Registry.CurrentUser, Registry.LocalMachine })
                    foreach (string path in new string[] { "Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall", "Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall" })
                        using (RegistryKey k = hive.OpenSubKey(path))
                            if (k != null) foreach (string sub in k.GetSubKeyNames())
                                using (RegistryKey app = k.OpenSubKey(sub)) if (app != null) Leftover("installed programs", Convert.ToString(app.GetValue("DisplayName")).Trim() + ".exe", result, seen);
            });
            Try("program records", delegate
            {
                string pca = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "appcompat\\pca");
                foreach (string file in new string[] { "PcaGeneralDb0.txt", "PcaGeneralDb1.txt" })
                    if (File.Exists(Path.Combine(pca, file))) LeftoverBytes("programs that were closed", Whole(Path.Combine(pca, file), 8 << 20), result, seen);
            });
            Try("activity history", delegate
            {
                foreach (string folder in SafeDirs(Path.Combine(localAppData, "ConnectedDevicesPlatform")))
                    if (File.Exists(Path.Combine(folder, "ActivitiesCache.db"))) LeftoverBytes("activity history", Whole(Path.Combine(folder, "ActivitiesCache.db"), 12 << 20), result, seen);
            });
            string[][] logs = {
                new string[] { "Microsoft-Windows-Shell-Core/Operational", "EventID=9707", "started with Windows" },
                new string[] { "Microsoft-Windows-Application-Experience/Program-Compatibility-Assistant", "EventID=17", "program log" },
                new string[] { "Microsoft-Windows-Application-Experience/Program-Telemetry", "EventID=500 or EventID=505", "program log" },
                new string[] { "Microsoft-Windows-Windows Firewall With Advanced Security/Firewall", "EventID=2004 or EventID=2097 or EventID=2006", "firewall log" },
                new string[] { "Application", "EventID=1000 or EventID=1002 or EventID=1026", "Windows crash log" }
            };
            foreach (string[] log in logs)
                Try("the " + log[2], delegate
                {
                    Events(log[0], log[1], 30, 400, delegate(EventRecord r, long time)
                    {
                        foreach (EventProperty p in r.Properties)
                            if (p.Value is string)
                                foreach (Match m in Regex.Matches((string)p.Value, "[^\\\\/:*?\"<>|\\r\\n]{1,120}\\.(?:exe|jar|dll)\\b", RegexOptions.IgnoreCase)) Leftover(log[2], m.Value, result, seen);
                    });
                });
        }

        static byte[] Whole(string file, int most)
        {
            using (FileStream s = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
            {
                if (s.Length > most) s.Seek(-most, SeekOrigin.End); // the newest part
                byte[] all = new byte[(int)Math.Min(s.Length, most)];
                int got = 0, n;
                while (got < all.Length && (n = s.Read(all, got, all.Length - got)) > 0) got += n;
                return all;
            }
        }

        // ---- signs that records were switched off, wiped or changed ----

        static readonly string[] Recorders = { "EventLog", "DPS", "PcaSvc", "Dnscache", "Schedule", "SysMain", "DiagTrack", "CDPSvc", "WinDefend" };

        List<object> Evidence()
        {
            List<object> found = new List<object>();
            Dictionary<int, Running> running = Snapshot();
            Try("Windows services", delegate
            {
                string which = "Name='" + string.Join("' OR Name='", Recorders) + "'";
                DateTime boot = DateTime.UtcNow.AddMilliseconds(-(double)GetTickCount64());
                using (ManagementObjectSearcher q = new ManagementObjectSearcher("SELECT Name, State, StartMode, ProcessId FROM Win32_Service WHERE " + which))
                    foreach (ManagementObject o in q.Get())
                        using (o)
                        {
                            string name = Convert.ToString(o["Name"]);
                            Running host;
                            if (Convert.ToString(o["StartMode"]) == "Disabled") Trace(found, "service", name, 0, "disabled");
                            else if (Convert.ToString(o["State"]) == "Stopped") Trace(found, "service", name, 0, "stopped");
                            else if (running.TryGetValue(Convert.ToInt32(o["ProcessId"]), out host) && host.Started > boot.AddMinutes(20)) Trace(found, "service", name, Millis(host.Started), "restarted");
                        }
                using (RegistryKey k = Registry.LocalMachine.OpenSubKey("SYSTEM\\CurrentControlSet\\Services\\bam"))
                    if (k != null && Convert.ToString(k.GetValue("Start")) == "4") Trace(found, "service", "bam", 0, "disabled");
            });
            Try("service changes", delegate
            {
                Events("System", "EventID=7040", 30, 400, delegate(EventRecord r, long time)
                {
                    if (r.Properties.Count < 4 || r.ProviderName != "Service Control Manager") return;
                    string name = Convert.ToString(r.Properties[3].Value);
                    if (Array.IndexOf(Recorders, name) >= 0 && Regex.IsMatch(Convert.ToString(r.Properties[2].Value), "disabled|deshabilitado|desactivado|deaktiviert|d.sactiv", RegexOptions.IgnoreCase)) Trace(found, "switchedoff", name, time);
                });
            });
            Try("clock changes", delegate
            {
                Events("System", "EventID=1 and Provider[@Name='Microsoft-Windows-Kernel-General']", 30, 400, delegate(EventRecord r, long time)
                {
                    List<DateTime> times = new List<DateTime>();
                    string by = "";
                    foreach (EventProperty p in r.Properties)
                        if (p.Value is DateTime) times.Add((DateTime)p.Value);
                        else if (p.Value is string && ((string)p.Value).IndexOf('\\') >= 0) by = Path.GetFileName((string)p.Value);
                    // Windows corrects the clock by itself through svchost.
                    if (times.Count < 2 || by == "" || by.Equals("svchost.exe", StringComparison.OrdinalIgnoreCase)) return;
                    double minutes = (times[0] - times[1]).TotalMinutes;
                    if (Math.Abs(minutes) >= 10) Trace(found, "clock", by, time, ((long)minutes).ToString());
                });
            });
            Try("the disk change journal", delegate
            {
                Events("Microsoft-Windows-Ntfs/Operational", "EventID=501", 14, 400, delegate(EventRecord r, long time)
                {
                    // Windows Search does this on its own all the time.
                    foreach (EventProperty p in r.Properties)
                        if (p.Value is string && Regex.IsMatch((string)p.Value, "^(?:.*\\\\)?fsutil(\\.exe)?$", RegexOptions.IgnoreCase)) { Trace(found, "journal", "fsutil", time); return; }
                });
            });
            Try("Windows Defender changes", delegate
            {
                Events("Microsoft-Windows-Windows Defender/Operational", "EventID=5001", 14, 20, delegate(EventRecord r, long time) { Trace(found, "defender", "off", time); });
            });
            foreach (string log in new string[] { "System", "Application", "Windows PowerShell", "Microsoft-Windows-PowerShell/Operational", "Microsoft-Windows-Windows Defender/Operational" })
                Try("log settings", delegate
                {
                    using (EventLogConfiguration c = new EventLogConfiguration(log))
                        if (!c.IsEnabled) Trace(found, "log", log, 0, "off");
                        else if (c.MaximumSizeInBytes < 600000) Trace(found, "log", log, 0, "tiny");
                });
            Try("Windows settings", delegate
            {
                Action<RegistryKey, string, string, string, string> setting = delegate(RegistryKey hive, string path, string value, string bad, string name)
                {
                    using (RegistryKey k = hive.OpenSubKey(path)) if (k != null && Convert.ToString(k.GetValue(value)) == bad) Trace(found, "setting", name);
                };
                const string advanced = "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Advanced";
                setting(Registry.LocalMachine, "SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Memory Management\\PrefetchParameters", "EnablePrefetcher", "0", "prefetch");
                SilentCrashes(found);
                VulkanLayers(found);
                HidingPlaces(found);
                setting(Registry.CurrentUser, advanced, "Start_TrackProgs", "0", "trackprograms");
                setting(Registry.CurrentUser, advanced, "Start_TrackDocs", "0", "trackfiles");
                setting(Registry.LocalMachine, "SYSTEM\\CurrentControlSet\\Control\\CI\\Config", "VulnerableDriverBlocklistEnable", "0", "driverlist");
                setting(Registry.LocalMachine, "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System", "EnableLUA", "0", "uac");
                setting(Registry.LocalMachine, "SOFTWARE\\Policies\\Microsoft\\Windows Defender", "DisableAntiSpyware", "1", "defenderpolicy");
                setting(Registry.LocalMachine, "SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Real-Time Protection", "DisableRealtimeMonitoring", "1", "defenderpolicy");
                using (RegistryKey k = Registry.CurrentUser.OpenSubKey("Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings"))
                    if (k != null && Convert.ToString(k.GetValue("ProxyEnable")) == "1" && Regex.IsMatch(Convert.ToString(k.GetValue("ProxyServer")), "127\\.0\\.0\\.1|localhost")) Trace(found, "setting", "proxy");
                foreach (RegistryKey hive in new RegistryKey[] { Registry.CurrentUser, Registry.LocalMachine })
                    using (RegistryKey k = hive.OpenSubKey("Software\\Microsoft\\Command Processor"))
                        if (k != null)
                            foreach (string rule in Commands)
                                if (Regex.IsMatch(Convert.ToString(k.GetValue("AutoRun")), rule, RegexOptions.IgnoreCase)) Trace(found, "autorun", rule);
            });
            Try("how much history there is", delegate { Trace(found, "history", HistorySize()); });
            Try("Windows accounts", delegate
            {
                string me = System.Security.Principal.WindowsIdentity.GetCurrent().User.Value;
                int others = 0;
                using (RegistryKey k = Registry.LocalMachine.OpenSubKey("SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList"))
                    if (k != null) foreach (string sid in k.GetSubKeyNames())
                        if (sid.StartsWith("S-1-5-21-") && sid != me && !sid.EndsWith("-500"))
                            using (RegistryKey one = k.OpenSubKey(sid))
                            {
                                object high = one.GetValue("LocalProfileLoadTimeHigh"), low = one.GetValue("LocalProfileLoadTimeLow");
                                if (high != null && low != null && DateTime.FromFileTimeUtc(((long)(int)high << 32) | (uint)(int)low) > DateTime.UtcNow.AddDays(-3)) others++;
                            }
                if (others > 0) Trace(found, "accounts", others.ToString());
                int mine;
                using (Process self = Process.GetCurrentProcess()) mine = self.SessionId;
                foreach (Running r in running.Values)
                    if (r.Session != mine && r.Session != 0 && r.Name.Equals("javaw.exe", StringComparison.OrdinalIgnoreCase)) { Trace(found, "otherjava", "javaw.exe"); break; }
            });
            if (GetSystemMetrics(0x1000) != 0) Trace(found, "remote", "session");
            if (GetModuleHandleW("SbieDll.dll") != IntPtr.Zero) Trace(found, "sandbox", "Sandboxie");
            Try("open connections between programs", delegate
            {
                Regex tools = new Regex("^(cheat ?engine|cedebugger|vehdebug|xenos|extreme ?injector)", RegexOptions.IgnoreCase);
                foreach (string pipe in Directory.GetFiles("\\\\.\\pipe\\"))
                {
                    string name = pipe.Substring(pipe.LastIndexOf('\\') + 1);
                    if (tools.IsMatch(name) || CheatNames.IsMatch(name + ".exe")) Trace(found, "pipe", Redact(name));
                }
            });
            Try("download records", delegate
            {
                Events("Microsoft-Windows-Bits-Client/Operational", "EventID=59", 30, 400, delegate(EventRecord r, long time)
                {
                    foreach (EventProperty p in r.Properties)
                    {
                        Uri from;
                        if (p.Value is string && ((string)p.Value).StartsWith("http") && Uri.TryCreate((string)p.Value, UriKind.Absolute, out from) && CheatDomain(from.Host) != null) Trace(found, "site", CheatDomain(from.Host), time);
                    }
                });
            });
            Try("crashes of the game", delegate
            {
                Events("Application", "EventID=1000", 30, 200, delegate(EventRecord r, long time)
                {
                    if (r.Properties.Count < 12 || !Regex.IsMatch(Convert.ToString(r.Properties[0].Value), "^javaw?\\.exe$", RegexOptions.IgnoreCase)) return;
                    string library = Convert.ToString(r.Properties[11].Value);
                    if (Regex.IsMatch(library, "\\\\(temp|downloads|desktop)\\\\", RegexOptions.IgnoreCase)) Trace(found, "crash", Redact(library), time);
                });
            });
            Try("opened folders", delegate { OpenedFolders(Registry.CurrentUser, "Software\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\Shell\\BagMRU", found, new Dictionary<string, bool>(), 0); });
            return found;
        }

        // Only how many entries each history holds, so a wiped one stands out.
        string HistorySize()
        {
            const string explorer = "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\";
            Func<string, int> count = delegate(string path) { using (RegistryKey k = Registry.CurrentUser.OpenSubKey(path)) return k == null ? 0 : k.ValueCount; };
            Func<string, int> files = delegate(string path) { return Directory.Exists(path) ? Directory.GetFiles(path).Length : 0; };
            string recent = Path.Combine(appData, "Microsoft\\Windows\\Recent");
            long days = 0;
            using (RegistryKey k = Registry.LocalMachine.OpenSubKey("SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion"))
                if (k != null && k.GetValue("InstallDate") != null) days = (Millis(DateTime.UtcNow) / 1000 - Convert.ToInt64(k.GetValue("InstallDate"))) / 86400;
            return "recent=" + files(recent) + " jump=" + files(Path.Combine(recent, "AutomaticDestinations"))
                + " ran=" + count(explorer + "UserAssist\\{CEBFF5CD-ACE2-4F4F-9178-9926F41749EA}\\Count") + " names=" + count("Software\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\Shell\\MuiCache")
                + " store=" + count("Software\\Microsoft\\Windows NT\\CurrentVersion\\AppCompatFlags\\Compatibility Assistant\\Store") + " days=" + days;
        }

        void OpenedFolders(RegistryKey hive, string path, List<object> found, Dictionary<string, bool> seen, int depth)
        {
            using (RegistryKey key = hive.OpenSubKey(path))
            {
                if (key == null || depth > 12 || seen.Count > 20000) return;
                foreach (string name in key.GetValueNames())
                {
                    byte[] data = key.GetValue(name) as byte[];
                    if (data == null || data.Length > 4000) continue;
                    for (int shift = 0; shift < 2; shift++)
                        foreach (Match m in Regex.Matches(Encoding.Unicode.GetString(data, shift, data.Length - shift), "[\\x20-\\x7e]{4,80}"))
                        {
                            string folder = m.Value.Trim();
                            if (seen.ContainsKey(folder)) continue;
                            seen[folder] = true;
                            // The letter in front can belong to the record, not to the name.
                            Match named = CheatNames.Match(folder);
                            if (named.Success) Trace(found, "openedfolder", Redact(folder.Substring(named.Index)));
                            else if (Array.IndexOf(Folders, folder.ToLowerInvariant()) >= 0) Trace(found, "openedfolder", folder);
                            else if (Array.IndexOf(Folders, folder.Substring(1).ToLowerInvariant()) >= 0) Trace(found, "openedfolder", folder.Substring(1));
                        }
                }
                foreach (string sub in key.GetSubKeyNames()) OpenedFolders(hive, path + "\\" + sub, found, seen, depth + 1);
            }
        }

        // ---- how the game is set up ----

        List<object> Setup(List<string> gameDirs)
        {
            List<object> found = new List<object>();
            Stopwatch clock = Stopwatch.StartNew();
            Regex wanted = ModuleNames;
            Dictionary<string, bool> ids = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase), done = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
            foreach (string id in CheatIds) if (id.IndexOf('/') < 0) ids[id] = true;
            int files = 0;
            List<string> roots = new List<string>();
            foreach (string root in GameRoots(gameDirs))
                if (!done.ContainsKey(root) && Directory.Exists(root)) { done[root] = true; roots.Add(root); }
            Parallel.ForEach(System.Collections.Concurrent.Partitioner.Create(roots, System.Collections.Concurrent.EnumerablePartitionerOptions.NoBuffering), new ParallelOptions { MaxDegreeOfParallelism = Threads }, delegate(string root)
            {
                if (since.ElapsedMilliseconds > 60000) { notes.Add("Some game folders were not looked into (out of time)."); return; }
                Try("a game folder", delegate
                {
                    LaunchSettings(root, found);
                    string mods = Path.Combine(root, "mods");
                    if (Directory.Exists(mods))
                    {
                        if ((File.GetAttributes(mods) & FileAttributes.ReparsePoint) != 0) Trace(found, "link", Redact(mods));
                        foreach (string jar in Directory.GetFiles(mods, "*.jar")) if ((File.GetAttributes(jar) & FileAttributes.ReparsePoint) != 0) Trace(found, "link", Redact(jar));
                    }
                    if (File.Exists(Path.Combine(root, ".hotspotrc"))) Trace(found, "javaflag", ".hotspotrc");
                    // Fabric keeps copies of what was inside each mod, also after the mod is deleted.
                    string fabric = Path.Combine(root, ".fabric");
                    if (Directory.Exists(fabric))
                        foreach (string jar in Directory.GetFiles(fabric, "*.jar", SearchOption.AllDirectories))
                        {
                            string name = Path.GetFileName(jar);
                            if (CheatNames.IsMatch(name)) { Trace(found, "remains", Redact(name)); continue; }
                            foreach (string id in ids.Keys) if (name.StartsWith(id + "-", StringComparison.OrdinalIgnoreCase)) { Trace(found, "remains", id); break; }
                        }
                    string crashes = Path.Combine(root, "crash-reports");
                    if (Directory.Exists(crashes))
                    {
                        string[] reports = Directory.GetFiles(crashes, "crash-*.txt");
                        Array.Sort(reports, StringComparer.Ordinal); // the date is in the name
                        for (int i = reports.Length - 1; i >= 0 && i >= reports.Length - 20; i--)
                            foreach (Match m in Regex.Matches(Encoding.UTF8.GetString(Whole(reports[i], 1 << 20)), "^[ \\t]+([a-z][a-z0-9_-]{2,63}): ", RegexOptions.Multiline))
                                if (ids.ContainsKey(m.Groups[1].Value)) Trace(found, "crashmod", m.Groups[1].Value, Millis(File.GetLastWriteTimeUtc(reports[i])));
                    }
                    foreach (string place in new string[] { "resourcepacks", "shaderpacks", "screenshots", "logs", "config", "schematics" })
                        foreach (string file in Walk(Path.Combine(root, place), place == "config" ? 3 : 1, 1500))
                        {
                            if (since.ElapsedMilliseconds > 60000) return;
                            FileInfo info = new FileInfo(file);
                            string ext = info.Extension.ToLowerInvariant();
                            if (info.Length < 8) continue;
                            if (ext == ".json" || ext == ".txt" || ext == ".cfg" || ext == ".toml" || ext == ".properties" || ext == ".yml" || ext == ".nbt" || ext == ".conf" || ext == "")
                            {
                                if (wanted != null && place == "config" && info.Length < 400000 && ++files < 4000) Features(file, wanted, found);
                                continue;
                            }
                            if (ext == ".png" || ext == ".gz" || ext == ".log" || ext == ".dll") continue;
                            string two = FirstTwo(file);
                            if (two == "MZ") Trace(found, "misplaced", Redact(file), Millis(info.LastWriteTimeUtc), ext == ".exe" ? "" : "disguised");
                            else if (two == "PK" && ext == ".jar" && place != "config") Trace(found, "misplacedjar", Redact(file));
                        }
                    // Clients often keep their settings in a folder of their own, under any name.
                    foreach (string own in SafeDirs(root))
                        if (wanted != null && !Regex.IsMatch(Path.GetFileName(own), "^(mods|config|saves|versions|libraries|assets|logs|resourcepacks|shaderpacks|screenshots|crash-reports|natives|runtime|\\.fabric|\\.mixin\\.out|schematics|downloads|instance|\\.?minecraft|webcache2?|bin|server-resource-packs|backups|replay_.*|defaultconfigs|kubejs|debug|data|local|cache|\\..*)$", RegexOptions.IgnoreCase))
                            foreach (string file in Walk(own, 2, 300))
                                if (Regex.IsMatch(file, "\\.(json|txt|cfg|toml|nbt|properties|yml|conf)$", RegexOptions.IgnoreCase) && new FileInfo(file).Length < 400000 && ++files < 4000 && clock.ElapsedMilliseconds < 8000) Features(file, wanted, found);
                });
            });
            return found;
        }

        readonly System.Collections.Concurrent.ConcurrentDictionary<string, bool> words = new System.Collections.Concurrent.ConcurrentDictionary<string, bool>();

        // A settings file that switches several cheat features on and off belongs to a cheat, whatever it is called.
        void Features(string file, Regex wanted, List<object> found)
        {
            try
            {
                byte[] text = Whole(file, 400000);
                List<string> hits = new List<string>();
                char[] word = new char[24];
                int length = 0;
                for (int i = 0; i <= text.Length; i++)
                {
                    int c = i < text.Length ? text[i] : 0, low = c | 32;
                    if (low >= 'a' && low <= 'z' && c >= 65) { if (length < 24) word[length] = (char)low; length++; continue; }
                    if (c == '-' && length > 0) continue;
                    if (length >= 5 && length <= 24)
                    {
                        string one = new string(word, 0, length);
                        bool hit;
                        if (!words.TryGetValue(one, out hit)) words[one] = hit = wanted.IsMatch(one); // most words come back in many files
                        if (hit && hits.Count < 12 && !hits.Contains(one)) hits.Add(one);
                    }
                    length = 0;
                }
                if (hits.Count >= 4) Trace(found, "features", Redact(file), Millis(File.GetLastWriteTimeUtc(file)), string.Join(",", hits.ToArray()));
            }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
        }

        // Launchers can be told to start the game with extra code in it.
        void LaunchSettings(string root, List<object> found)
        {
            List<string> files = new List<string>();
            foreach (string name in new string[] { "launcher_profiles.json", "launcher_profiles_microsoft_store.json", "instance.cfg", "instance.json", "profile.json" })
                if (File.Exists(Path.Combine(root, name))) files.Add(Path.Combine(root, name));
            string versions = Path.Combine(root, "versions");
            foreach (string version in SafeDirs(versions))
                if (files.Count < 80 && File.Exists(Path.Combine(version, Path.GetFileName(version) + ".json"))) files.Add(Path.Combine(version, Path.GetFileName(version) + ".json"));
            foreach (string file in files)
            {
                if (new FileInfo(file).Length > 3000000) continue;
                string text = File.ReadAllText(file);
                foreach (Match m in Regex.Matches(text, "-(?:javaagent|agentpath|Xbootclasspath/[ap]):((?:[^\"\\\\\\s=]|\\\\[^\"])+)")) Trace(found, "launchagent", Redact(m.Groups[1].Value.Replace("\\\\", "\\")));
                Match main = Regex.Match(text, "\"mainClass\"\\s*:\\s*\"([A-Za-z0-9_.$/]{3,120})\"");
                if (main.Success) Trace(found, "mainclass", main.Groups[1].Value, 0, Path.GetFileNameWithoutExtension(file));
                foreach (Match m in Regex.Matches(text, "--tweakClass[\",\\s]+([A-Za-z0-9_.$]{3,120})")) Trace(found, "tweak", m.Groups[1].Value);
            }
        }

        static List<string> Walk(string folder, int depth, int most)
        {
            List<string> files = new List<string>();
            Stack<KeyValuePair<string, int>> open = new Stack<KeyValuePair<string, int>>();
            open.Push(new KeyValuePair<string, int>(folder, depth));
            while (open.Count > 0 && files.Count < most)
            {
                KeyValuePair<string, int> at = open.Pop();
                try
                {
                    if (!Directory.Exists(at.Key)) continue;
                    files.AddRange(Directory.GetFiles(at.Key));
                    if (at.Value > 0)
                        foreach (string next in Directory.GetDirectories(at.Key))
                            if ((File.GetAttributes(next) & FileAttributes.ReparsePoint) == 0) open.Push(new KeyValuePair<string, int>(next, at.Value - 1));
                }
                catch (IOException) { }
                catch (UnauthorizedAccessException) { }
            }
            return files;
        }

        static string FirstTwo(string file)
        {
            try { using (FileStream s = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 16)) { int a = s.ReadByte(), b = s.ReadByte(); return a < 0 || b < 0 ? "" : "" + (char)a + (char)b; } }
            catch (IOException) { return ""; }
            catch (UnauthorizedAccessException) { return ""; }
        }

        // ---- scripts, mouse software and hardware that play for you ----

        List<object> Helpers(bool includeSystem)
        {
            List<object> found = new List<object>();
            foreach (string place in new string[] { "Downloads", "Desktop", "Documents", "OneDrive\\Desktop", "OneDrive\\Documents" })
                foreach (string file in Walk(Path.Combine(profile, place), 3, 20000))
                    if (Regex.IsMatch(file, "\\.(ahk|ah2|au3|lua|py|pyw|ps1|bat|cmd|vbs)$", RegexOptions.IgnoreCase)) Script(file, found);
            Try("mouse software", delegate
            {
                MouseScript(Path.Combine(localAppData, "LGHUB\\settings.db"), "Logitech G HUB", found);
                SavedClicks(Path.Combine(localAppData, "LGHUB\\settings.db"), "\"mouse\"\\s*:\\s*\\{[^{}]*\"isDown\"", "Logitech G HUB", found);
                foreach (string file in new string[] { "database.db", "database.db-wal" })
                    if (includeSystem) SavedClicks(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "SteelSeries\\GG\\apps\\engine\\db\\" + file), "\"type\":0,\"page\":(1|9),\"code\":[12],\"extraData\":1", "SteelSeries GG", found);
                foreach (string file in Walk(Path.Combine(localAppData, "LGHUB\\scripts"), 2, 200)) MouseScript(file, "Logitech G HUB", found);
                foreach (string file in Walk(Path.Combine(localAppData, "Logitech\\Logitech Gaming Software\\profiles"), 1, 200)) MouseScript(file, "Logitech Gaming Software", found);
                foreach (string maker in new string[] { "Razer", "Corsair", "SteelSeries" })
                    foreach (string parent in new string[] { Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), appData, localAppData })
                        foreach (string file in Walk(Path.Combine(parent, maker), 7, 3000))
                            if (Regex.IsMatch(file, "macro[^\\\\]*\\\\[^\\\\]+\\.xml$|\\.cueprofile$", RegexOptions.IgnoreCase)) MouseMacro(file, maker, found);
                foreach (string programs in new string[] { Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86), Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles) })
                    foreach (string folder in includeSystem ? SafeDirs(programs) : new string[0])
                        if (Path.GetFileName(folder).StartsWith("Bloody", StringComparison.OrdinalIgnoreCase) && Walk(folder, 8, 20000).Exists(delegate(string f) { return Regex.IsMatch(f, "\\.(amc2?|mgn|gmc)$", RegexOptions.IgnoreCase); }))
                            Trace(found, "mousemacro", "Bloody");
            });
            Try("saved mouse macros", delegate { MacroFolders(includeSystem, found); });
            if (includeSystem) Try("connected hardware", delegate
            {
                foreach (string bus in new string[] { "USB", "PCI" })
                    using (RegistryKey k = Registry.LocalMachine.OpenSubKey("SYSTEM\\CurrentControlSet\\Enum\\" + bus))
                        if (k != null) foreach (string id in k.GetSubKeyNames())
                            foreach (string pattern in Devices) if (Regex.IsMatch(bus + "\\" + id, pattern, RegexOptions.IgnoreCase)) { Trace(found, "device", pattern); break; }
                foreach (string temp in Directory.GetFiles(Path.Combine(localAppData, "Temp"), "JNativeHook*.dll")) { Trace(found, "keyhook", Path.GetFileName(temp), Millis(File.GetLastWriteTimeUtc(temp))); break; }
            });
            return found;
        }

        void Script(string file, List<object> found)
        {
            try
            {
                if (new FileInfo(file).Length > 300000) return;
                string rule = Rule(Encoding.UTF8.GetBytes(("file:" + Path.GetExtension(file) + "\n" + Encoding.UTF8.GetString(Whole(file, 300000)).Replace("\0", "")).ToLowerInvariant()), Scripts);
                if (rule != "") Trace(found, "script", Redact(file), Millis(File.GetLastWriteTimeUtc(file)), rule);
            }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
        }

        static void MouseScript(string file, string maker, List<object> found)
        {
            if (!File.Exists(file)) return;
            string text = Encoding.UTF8.GetString(Whole(file, 30 << 20));
            if (Regex.IsMatch(text, "Press(AndRelease)?MouseButton\\s*\\(")) Trace(found, "mousescript", maker, 0, Regex.IsMatch(text, "\\b(repeat|while)\\b") && text.IndexOf("Sleep", StringComparison.Ordinal) >= 0 ? "repeats" : "");
        }

        // A few recorded clicks can be a shortcut; a macro holds many.
        static void SavedClicks(string file, string pattern, string maker, List<object> found)
        {
            if (File.Exists(file) && Regex.Matches(Encoding.UTF8.GetString(Whole(file, 30 << 20)), pattern).Count >= 3) Trace(found, "mousemacro", maker);
        }

        static void MouseMacro(string file, string maker, List<object> found)
        {
            if (new FileInfo(file).Length < 4000000 && Regex.Matches(Encoding.UTF8.GetString(Whole(file, 4000000)), "MouseEvent|LeftClick|mouseButton", RegexOptions.IgnoreCase).Count >= 6) Trace(found, "mousemacro", maker);
        }

        // A program keeps its first name inside, also when the file is renamed.
        List<object> Renamed(List<string> programs)
        {
            List<object> found = new List<object>();
            Regex tools = new Regex("auto ?clicker|cheat ?engine|injector|murgee|macro ?recorder", RegexOptions.IgnoreCase);
            Stopwatch clock = Stopwatch.StartNew();
            Parallel.ForEach(programs, new ParallelOptions { MaxDegreeOfParallelism = Threads }, delegate(string file, ParallelLoopState state)
            {
                if (clock.ElapsedMilliseconds > 5000) { state.Stop(); return; }
                if (!file.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) && !file.EndsWith(".dll", StringComparison.OrdinalIgnoreCase)) return;
                try
                {
                    FileVersionInfo v = FileVersionInfo.GetVersionInfo(file);
                    string name = Path.GetFileName(file);
                    if (CheatNames.IsMatch(name) || tools.IsMatch(name)) return; // reported under its own name
                    foreach (string inside in new string[] { v.OriginalFilename, v.InternalName, v.ProductName, v.FileDescription })
                    {
                        if (string.IsNullOrEmpty(inside) || inside.Length < 4) continue;
                        string full = inside.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) || inside.EndsWith(".dll", StringComparison.OrdinalIgnoreCase) ? inside : inside + ".exe";
                        if (!CheatNames.IsMatch(full) && !(tools.IsMatch(full) && file.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))) continue;
                        Trace(found, "renamed", Redact(file), 0, Redact(full.Length > 100 ? full.Substring(0, 100) : full));
                        break;
                    }
                }
                catch (IOException) { }
                catch (UnauthorizedAccessException) { }
                catch (ArgumentException) { }
            });
            return found;
        }

        // ---- around the running game ----

        struct Running { public int Pid, Parent, Session; public string Name; public DateTime Started; }

        [DllImport("ntdll.dll")] static extern int NtQuerySystemInformation(int what, IntPtr buffer, int length, out int needed);
        [DllImport("kernel32.dll")] static extern bool DuplicateHandle(IntPtr from, IntPtr handle, IntPtr to, out IntPtr copy, uint access, bool inherit, uint options);
        [DllImport("kernel32.dll")] static extern IntPtr GetCurrentProcess();
        [DllImport("kernel32.dll")] static extern int GetProcessId(IntPtr process);
        [DllImport("kernel32.dll")] static extern int GetFileType(IntPtr file);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode)] static extern int GetFinalPathNameByHandleW(IntPtr file, StringBuilder path, int size, int flags);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode)] static extern IntPtr GetModuleHandleW(string name);
        [DllImport("kernel32.dll")] static extern bool CheckRemoteDebuggerPresent(IntPtr process, out bool present);
        [DllImport("user32.dll")] static extern int GetSystemMetrics(int index);

        static IntPtr SystemList(int what, out int size)
        {
            size = 1 << 20;
            for (int i = 0; i < 12; i++)
            {
                IntPtr buffer = Marshal.AllocHGlobal(size);
                int needed, status = NtQuerySystemInformation(what, buffer, size, out needed);
                if (status == 0) return buffer;
                Marshal.FreeHGlobal(buffer);
                if (status != unchecked((int)0xC0000004)) break;
                size = Math.Max(size * 2, needed + (1 << 18));
                if (size > 640 << 20) break;
            }
            return IntPtr.Zero;
        }

        static Dictionary<int, Running> Snapshot()
        {
            Dictionary<int, Running> all = new Dictionary<int, Running>();
            if (IntPtr.Size != 8) return all;
            int size;
            IntPtr list = SystemList(5, out size);
            if (list == IntPtr.Zero) return all;
            try
            {
                for (IntPtr at = list; ; )
                {
                    Running r = new Running();
                    r.Pid = (int)Marshal.ReadInt64(at, 0x50);
                    r.Parent = (int)Marshal.ReadInt64(at, 0x58);
                    r.Session = Marshal.ReadInt32(at, 0x64);
                    int length = Marshal.ReadInt16(at, 0x38);
                    IntPtr name = Marshal.ReadIntPtr(at, 0x40);
                    r.Name = name == IntPtr.Zero ? "" : Marshal.PtrToStringUni(name, length / 2);
                    long started = Marshal.ReadInt64(at, 0x20);
                    r.Started = started > 0 ? DateTime.FromFileTimeUtc(started) : DateTime.MinValue;
                    all[r.Pid] = r;
                    int next = Marshal.ReadInt32(at);
                    if (next == 0) break;
                    at = new IntPtr(at.ToInt64() + next);
                }
            }
            finally { Marshal.FreeHGlobal(list); }
            return all;
        }

        // Who started the game, what it started, who can write into it, and which jars it has open right now.
        void Around(int pid, string cmd, Dictionary<string, object> d)
        {
            List<object> found = new List<object>();
            List<string> jars = new List<string>();
            Try("what started the game", delegate
            {
                Dictionary<int, Running> all = Snapshot();
                Running game, parent;
                if (!all.TryGetValue(pid, out game)) return;
                if (all.TryGetValue(game.Parent, out parent) && parent.Started <= game.Started) Trace(found, "parent", Redact(ProgramOf(parent.Pid)), 0, IsSigned(ProgramOf(parent.Pid)) ? "signed" : "");
                foreach (Running r in all.Values)
                    if (r.Parent == pid && r.Started >= game.Started)
                    {
                        string path = ProgramOf(r.Pid);
                        if (path != "" && !InWindows(path)) Trace(found, "child", Redact(path), Millis(r.Started), IsSigned(path) ? "signed" : "");
                    }
            });
            foreach (Match m in Regex.Matches(cmd, "-Djava\\.system\\.class\\.loader|-Djdk\\.attach\\.allowAttachSelf|-XX:\\+EnableDynamicAgentLoading|-XX:\\+ReadVMOptionsFile|-noverify|-Xverify:none|-XX:-BytecodeVerification\\w*|-Dfabric\\.gameJarPath|-Dfabric\\.development")) Trace(found, "javaflag", m.Value);
            IntPtr h = OpenProcess(0x0400 | 0x0010 | 0x0040, false, pid);
            if (h == IntPtr.Zero) { notes.Add("Could not see which files the game has open."); d["around"] = found; d["openJars"] = jars; return; }
            try
            {
                bool debugged;
                if (CheckRemoteDebuggerPresent(h, out debugged) && debugged) Trace(found, "debugger", "attached");
                Try("thread starts", delegate { Detours(h, pid, found); });
                Try("libraries added later", delegate { LateLibraries(pid, found); });
                // Asking about some open files can hang, so this part may be left behind.
                Thread ask = new Thread(delegate() { Try("open files of the game", delegate { OpenHandles(h, pid, found, jars); }); });
                ask.IsBackground = true;
                ask.Start();
                if (!ask.Join(6000)) { notes.Add("Looking at the game's open files took too long."); h = IntPtr.Zero; }
                Try("Java's extension folder", delegate
                {
                    string ext = Path.Combine(Path.GetDirectoryName(Path.GetDirectoryName(ProgramOf(pid))), "lib\\ext");
                    if (Directory.Exists(ext))
                        foreach (string jar in Directory.GetFiles(ext, "*.jar"))
                            if (!Regex.IsMatch(Path.GetFileName(jar), "^(access-bridge(-\\d+)?|cldrdata|dnsns|jaccess|jfxrt|localedata|nashorn|sunec|sunjce_provider|sunmscapi|sunpkcs11|zipfs|openjsse|legacy8ujsse|crs-agent)\\.jar$", RegexOptions.IgnoreCase)) Trace(found, "javaext", Redact(jar));
                });
            }
            finally { if (h != IntPtr.Zero) CloseHandle(h); }
            lock (found) d["around"] = new List<object>(found);
            lock (jars) d["openJars"] = new List<string>(jars);
        }

        // A thread can start in a normal library that only jumps on into hidden code.
        void Detours(IntPtr h, int pid, List<object> found)
        {
            byte[] code = new byte[16];
            IntPtr size = new IntPtr(Marshal.SizeOf(typeof(MBI)));
            using (Process p = Process.GetProcessById(pid))
            {
                List<long[]> own = new List<long[]>();
                foreach (ProcessModule m in p.Modules) if (InWindows(m.FileName)) own.Add(new long[] { m.BaseAddress.ToInt64(), m.BaseAddress.ToInt64() + m.ModuleMemorySize });
                int hits = 0;
                foreach (ProcessThread t in p.Threads)
                {
                    IntPtr th = OpenThread(0x0040, false, t.Id), entry, read;
                    if (th == IntPtr.Zero) continue;
                    bool known = NtQueryInformationThread(th, 9, out entry, IntPtr.Size, IntPtr.Zero) == 0;
                    CloseHandle(th);
                    MBI info;
                    if (!known || entry == IntPtr.Zero || VirtualQueryEx(h, entry, out info, size) == IntPtr.Zero || info.Type != 0x1000000) continue;
                    long at = entry.ToInt64();
                    // Antivirus programs redirect Windows' own thread functions.
                    if (own.Exists(delegate(long[] m) { return at >= m[0] && at < m[1]; })) continue;
                    if (!ReadProcessMemory(h, entry, code, new IntPtr(16), out read) || read.ToInt64() < 16) continue;
                    long to = 0;
                    if (code[0] == 0xE9) to = at + 5 + BitConverter.ToInt32(code, 1);
                    else if (code[0] == 0x48 && code[1] == 0xB8 && code[10] == 0xFF && code[11] == 0xE0) to = BitConverter.ToInt64(code, 2);
                    else if (code[0] == 0xFF && code[1] == 0x25)
                    {
                        byte[] address = new byte[8];
                        if (ReadProcessMemory(h, new IntPtr(at + 6 + BitConverter.ToInt32(code, 2)), address, new IntPtr(8), out read) && read.ToInt64() == 8) to = BitConverter.ToInt64(address, 0);
                    }
                    if (to != 0 && VirtualQueryEx(h, new IntPtr(to), out info, size) != IntPtr.Zero && info.State == 0x1000 && info.Type == 0x20000 && ++hits <= 5) Trace(found, "detour", "0x" + at.ToString("x"));
                }
            }
        }

        void OpenHandles(IntPtr game, int pid, List<object> found, List<string> jars)
        {
            if (IntPtr.Size != 8) return;
            int me, size;
            using (Process self = Process.GetCurrentProcess()) me = self.Id;
            string any = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "ntdll.dll");
            Dictionary<int, List<long>> writers = new Dictionary<int, List<long>>();
            List<long> files = new List<long>();
            using (FileStream sample = new FileStream(any, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
            {
                IntPtr list = SystemList(64, out size);
                if (list == IntPtr.Zero) { notes.Add("Windows did not list the open files."); return; }
                try
                {
                    long count = Math.Min(Marshal.ReadInt64(list), (size - 16) / 40), fileHandle = sample.SafeFileHandle.DangerousGetHandle().ToInt64(), gameHandle = game.ToInt64();
                    int fileType = -1, processType = -1;
                    for (long i = 0; i < count && (fileType < 0 || processType < 0); i++)
                    {
                        IntPtr at = new IntPtr(list.ToInt64() + 16 + i * 40);
                        if (Marshal.ReadInt64(at, 8) != me) continue;
                        long value = Marshal.ReadInt64(at, 16);
                        if (value == fileHandle) fileType = Marshal.ReadInt16(at, 30);
                        else if (value == gameHandle) processType = Marshal.ReadInt16(at, 30);
                    }
                    for (long i = 0; i < count; i++)
                    {
                        IntPtr at = new IntPtr(list.ToInt64() + 16 + i * 40);
                        int owner = (int)Marshal.ReadInt64(at, 8), type = Marshal.ReadInt16(at, 30), access = Marshal.ReadInt32(at, 24);
                        // Files the game only reads; pipes are opened for both and can hang when asked.
                        if (owner == pid && type == fileType && (access & 3) == 1) files.Add(Marshal.ReadInt64(at, 16));
                        else if (type == processType && owner != pid && owner != me && owner > 4 && (access & 0x20) != 0)
                        {
                            if (!writers.ContainsKey(owner)) writers[owner] = new List<long>();
                            writers[owner].Add(Marshal.ReadInt64(at, 16));
                        }
                    }
                }
                finally { Marshal.FreeHGlobal(list); }
            }
            foreach (KeyValuePair<int, List<long>> w in writers)
            {
                string path = ProgramOf(w.Key);
                if (path == "" || InWindows(path)) continue;
                IntPtr from = OpenProcess(0x0040, false, w.Key);
                if (from == IntPtr.Zero) continue;
                foreach (long value in w.Value)
                {
                    IntPtr copy;
                    if (!DuplicateHandle(from, new IntPtr(value), GetCurrentProcess(), out copy, 0x1000, false, 0)) continue;
                    bool same = GetProcessId(copy) == pid;
                    CloseHandle(copy);
                    if (!same) continue;
                    Trace(found, "writer", Redact(path), 0, IsSigned(path) ? "signed" : "");
                    break;
                }
                CloseHandle(from);
            }
            Dictionary<string, bool> seen = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
            foreach (long value in files)
            {
                IntPtr copy;
                if (!DuplicateHandle(game, new IntPtr(value), GetCurrentProcess(), out copy, 0, false, 2)) continue;
                StringBuilder name = new StringBuilder(1024);
                int length = GetFileType(copy) == 1 ? GetFinalPathNameByHandleW(copy, name, name.Capacity, 0) : 0;
                CloseHandle(copy);
                if (length <= 0 || length >= name.Capacity) continue;
                string file = name.ToString();
                if (file.StartsWith("\\\\?\\") && !file.StartsWith("\\\\?\\UNC\\")) file = file.Substring(4);
                if (seen.ContainsKey(file)) continue;
                seen[file] = true;
                if (file.IndexOf("\\$Extend\\$Deleted", StringComparison.OrdinalIgnoreCase) >= 0) { Trace(found, "openedgone", "a deleted file"); continue; }
                if (!file.EndsWith(".jar", StringComparison.OrdinalIgnoreCase) && (Regex.IsMatch(file, "\\.(zip|dll|log|gz|ttf|otf|ttc|dat|mca|idx|pack|lock|modules?|ja|exe|json|db|nvph|toc|bin|cache)$|\\\\modules$", RegexOptions.IgnoreCase) || FirstTwo(file) != "PK")) continue;
                lock (jars) if (jars.Count < 600) jars.Add(file);
            }
        }

        // Jars the game has open that are neither mods nor part of its start command.
        void OpenJars(Dictionary<string, object> d, List<object> extra)
        {
            List<string> open = d.ContainsKey("openJars") ? (List<string>)d["openJars"] : new List<string>();
            d.Remove("openJars");
            Dictionary<string, bool> known = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
            foreach (object o in extra) known[(string)((Dictionary<string, object>)o)["path"]] = true;
            string mods = (string)d["gameDir"] == "" ? null : ((string)d["gameDir"]).TrimEnd('\\') + "\\mods\\";
            List<object> around = (List<object>)d["around"];
            foreach (string file in open)
            {
                string path = Redact(file);
                if (known.ContainsKey(path) || mods != null && path.StartsWith(mods, StringComparison.OrdinalIgnoreCase)) continue;
                if (!File.Exists(Long(file))) { Trace(around, "openedgone", path); continue; }
                if (Regex.IsMatch(path, "\\\\(temp|downloads|desktop|\\$recycle\\.bin)\\\\", RegexOptions.IgnoreCase)) Trace(around, "openedjar", path);
                if (extra.Count < 800)
                    try { extra.Add(ReadJar(file)); } catch (IOException) { } catch (UnauthorizedAccessException) { }
            }
        }
    }
}
