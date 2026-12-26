using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.IO.Compression;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text.RegularExpressions;
using System.Threading.Tasks;
using Microsoft.Win32;

// Places a cheat can be put so that nobody sees it. Only matches are reported.
namespace BountyLens
{
    // The checks run side by side, so their shared lists need a lock.
    sealed class Log : List<string>
    {
        public new void Add(string line) { lock (this) if (Count < 300 && !Contains(line)) base.Add(line); }
    }

    public partial class Scanner
    {
        public string[] CheatIds = new string[0]; // mod ids and package names of known cheats; sent by the server for each scan

        static int Threads { get { return Math.Max(1, Math.Min(10, Environment.ProcessorCount <= 8 ? Environment.ProcessorCount * 3 / 4 : Environment.ProcessorCount / 2)); } }

        // Folders where people put files, with how deep to look.
        List<string> Dropped(bool includeSystem)
        {
            Dictionary<string, int> places = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
            foreach (string name in new string[] { "Downloads", "Desktop", "OneDrive\\Desktop", "OneDrive\\Documents", "Documents" }) places[Path.Combine(profile, name)] = 3;
            foreach (string name in new string[] { "Music", "Pictures", "Videos", "Saved Games", "Favorites", "Contacts", "AppData\\LocalLow" }) places[Path.Combine(profile, name)] = 2;
            places[profile] = 1;
            places[Path.Combine(localAppData, "Temp")] = 2;
            places[appData] = 2;
            places[localAppData] = 2;
            List<string> files = new List<string>();
            if (includeSystem)
            {
                string windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
                places[Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData)] = 2;
                places[Environment.GetEnvironmentVariable("PUBLIC") ?? "C:\\Users\\Public"] = 3;
                places[Path.Combine(windows, "Temp")] = 1;
                places[Path.Combine(windows, "Tasks")] = 0;
                places[Path.Combine(windows, "Fonts")] = 0;
                // Where Windows Defender may not look is the first place to hide something.
                foreach (KeyValuePair<string, long> e in Excluded())
                    if (Directory.Exists(e.Key) && Path.GetPathRoot(e.Key).Length < e.Key.Length && !InWindows(e.Key) && !places.ContainsKey(e.Key.TrimEnd('\\'))) places[e.Key.TrimEnd('\\')] = 3;
                foreach (DriveInfo drive in DriveInfo.GetDrives())
                    try
                    {
                        if (drive.DriveType == DriveType.Network || drive.DriveType == DriveType.NoRootDirectory || !drive.IsReady) continue;
                        places[drive.Name] = 0;
                        foreach (string folder in SafeDirs(drive.Name))
                            if (!Regex.IsMatch(Path.GetFileName(folder), "^(Windows.*|Program Files.*|ProgramData|Users|\\$.*|System Volume Information|Recovery|PerfLogs|XboxGames|SteamLibrary)$", RegexOptions.IgnoreCase)) places[folder] = 1;
                    }
                    catch (IOException) { }
                files.AddRange(Binned());
                InJava(files);
            }
            List<string> order = new List<string>(places.Keys);
            List<string>[] parts = new List<string>[order.Count];
            Parallel.For(0, order.Count, new ParallelOptions { MaxDegreeOfParallelism = Threads }, delegate(int i) { parts[i] = Programs(order[i], places[order[i]], 20000, false, true); });
            Dictionary<string, bool> seen = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
            foreach (List<string> part in parts)
                foreach (string f in part)
                    if (!seen.ContainsKey(f)) { seen[f] = true; files.Add(f); }
            return files;
        }

        // The Recycle Bin keeps the whole file under another name, so it can be checked like any other.
        List<string> Binned()
        {
            List<string> files = new List<string>();
            string sid = System.Security.Principal.WindowsIdentity.GetCurrent().User.Value;
            foreach (DriveInfo drive in DriveInfo.GetDrives())
                try
                {
                    string bin = Path.Combine(drive.Name, "$Recycle.Bin\\" + sid);
                    if (drive.DriveType == DriveType.Fixed && drive.IsReady && Directory.Exists(bin))
                    {
                        foreach (string f in Directory.GetFiles(bin, "$R*")) if (files.Count < 1000) files.Add(f);
                        foreach (string d in Directory.GetDirectories(bin, "$R*")) if (files.Count < 3000) files.AddRange(Programs(d, 3, 500, false));
                    }
                }
                catch (IOException) { }
                catch (UnauthorizedAccessException) { }
            return files;
        }

        // Programs that are open, start with Windows or are run by a timer. Their files are looked into, not listed.
        List<string> Started(List<object> leftovers)
        {
            List<string> paths = new List<string>();
            foreach (Process p in Process.GetProcesses())
                using (p) { string path = ProgramOf(p.Id); if (path != "") paths.Add(path); }
            List<KeyValuePair<string, string>> commands = new List<KeyValuePair<string, string>>();
            try
            {
                foreach (RegistryKey hive in new RegistryKey[] { Registry.CurrentUser, Registry.LocalMachine })
                    foreach (string name in new string[] { "Software\\Microsoft\\Windows\\CurrentVersion\\Run", "Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce", "Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run", "Software\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon", "Software\\Microsoft\\Windows NT\\CurrentVersion\\Windows" })
                        using (RegistryKey key = hive.OpenSubKey(name))
                            if (key != null) foreach (string value in key.GetValueNames()) commands.Add(new KeyValuePair<string, string>("starts with Windows", Convert.ToString(key.GetValue(value))));
                using (RegistryKey services = Registry.LocalMachine.OpenSubKey("SYSTEM\\CurrentControlSet\\Services"))
                    foreach (string name in services.GetSubKeyNames())
                        try
                        {
                            using (RegistryKey s = services.OpenSubKey(name))
                                if (s != null && s.GetValue("ImagePath") != null) commands.Add(new KeyValuePair<string, string>("Windows service", Convert.ToString(s.GetValue("ImagePath"))));
                        }
                        catch (System.Security.SecurityException) { } // an entry this user may not read
            }
            catch (Exception e) { notes.Add("Could not check programs that start by themselves: " + e.GetType().Name); }
            try
            {
                object scheduler = Activator.CreateInstance(Type.GetTypeFromProgID("Schedule.Service"));
                Call(scheduler, "Connect");
                Tasks(Call(scheduler, "GetFolder", "\\"), commands, 0);
            }
            catch (Exception e) { notes.Add("Could not check scheduled tasks: " + (e.InnerException ?? e).GetType().Name); }
            Dictionary<string, bool> seen = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
            foreach (KeyValuePair<string, string> c in commands)
            {
                string line = Environment.ExpandEnvironmentVariables(c.Value);
                foreach (Match m in Regex.Matches(line, "[A-Za-z]:\\\\[^\"<>|*?\\r\\n]+?\\.(?:exe|dll|jar|bat|cmd|ps1|vbs|ahk)\\b", RegexOptions.IgnoreCase))
                {
                    paths.Add(m.Value);
                    Leftover(c.Key, m.Value, leftovers, seen);
                }
            }
            return paths;
        }

        static object Call(object on, string what, params object[] with) { return on.GetType().InvokeMember(what, BindingFlags.InvokeMethod, null, on, with); }

        static void Tasks(object folder, List<KeyValuePair<string, string>> commands, int depth)
        {
            foreach (object task in (System.Collections.IEnumerable)Call(folder, "GetTasks", 1))
                try
                {
                    string xml = (string)task.GetType().InvokeMember("Xml", BindingFlags.GetProperty, null, task, null);
                    foreach (Match m in Regex.Matches(xml, "<(?:Command|Arguments)>([^<]+)</"))
                        commands.Add(new KeyValuePair<string, string>("scheduled task", m.Groups[1].Value.Replace("&quot;", "\"").Replace("&amp;", "&")));
                }
                catch (TargetInvocationException) { } // a task this user may not read
            if (depth < 6)
                foreach (object next in (System.Collections.IEnumerable)Call(folder, "GetFolders", 0)) Tasks(next, commands, depth + 1);
        }

        // ---- files hidden behind other files ----

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        struct StreamInfo { public long Size; [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 296)] public string Name; }
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode)] static extern IntPtr FindFirstStreamW(string file, int level, out StreamInfo info, int flags);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode)] static extern bool FindNextStreamW(IntPtr find, out StreamInfo info);
        [DllImport("kernel32.dll")] static extern bool FindClose(IntPtr find);

        // Windows can keep a second file behind a normal one. It never shows up in a folder.
        List<string> Streams(List<string> files)
        {
            List<string> found = new List<string>();
            Parallel.ForEach(files, new ParallelOptions { MaxDegreeOfParallelism = Threads }, delegate(string file)
            {
                StreamInfo info;
                IntPtr find = FindFirstStreamW(file, 0, out info, 0);
                if (find == new IntPtr(-1)) return;
                try
                {
                    do
                    {
                        if (info.Size < 1024 || info.Name.StartsWith("::") || info.Name.StartsWith(":Zone.Identifier")) continue;
                        string name = info.Name.EndsWith(":$DATA") ? info.Name.Substring(0, info.Name.Length - 6) : info.Name;
                        using (Microsoft.Win32.SafeHandles.SafeFileHandle h = CreateFileW(file + name, 0x80000000, 7, IntPtr.Zero, 3, 0, IntPtr.Zero))
                        {
                            if (h.IsInvalid) continue;
                            using (FileStream s = new FileStream(h, FileAccess.Read))
                            {
                                int a = s.ReadByte(), b = s.ReadByte();
                                if (a == 'M' && b == 'Z' || a == 'P' && b == 'K') lock (found) if (found.Count < 30) found.Add(Redact(file + name));
                            }
                        }
                    } while (FindNextStreamW(find, out info));
                }
                catch (IOException) { }
                finally { FindClose(find); }
            });
            return found;
        }

        // ---- jars and zips outside the mods folder ----

        sealed class Candidate { public string Path; public DateTime Time; public bool Later; public long Size; }

        // New files and people's own folders come before old temporary and app data ones, small files before huge ones and new files before old ones, so a limit only drops the least likely. In the last group those of this month go first and then the small ones, so many are done before the few that take long.
        List<string> Newest(List<Candidate> all, int most, string what)
        {
            DateTime month = DateTime.UtcNow.AddDays(-30);
            all.Sort(delegate(Candidate a, Candidate b) { return a.Later != b.Later ? a.Later.CompareTo(b.Later) : a.Later && a.Time > month != b.Time > month ? (b.Time > month).CompareTo(a.Time > month) : a.Later ? a.Size.CompareTo(b.Size) : b.Time.CompareTo(a.Time); });
            List<string> paths = new List<string>();
            foreach (Candidate c in all) if (paths.Count < most) paths.Add(c.Path);
            if (all.Count > most) notes.Add(all.Count - most + " old " + what + " were not looked into (too many).");
            return paths;
        }

        static Candidate Offer(string path, long least, long most)
        {
            FileInfo f = new FileInfo(path);
            if (!f.Exists || f.Length < least || f.Length > most) return null;
            Candidate c = new Candidate();
            c.Path = path;
            c.Size = f.Length;
            c.Time = f.LastWriteTimeUtc > f.CreationTimeUtc ? f.LastWriteTimeUtc : f.CreationTimeUtc;
            return c;
        }

        // Installed programs are only looked into when they came in the last two months.
        static bool New(string path)
        {
            try { return File.Exists(path) && File.GetCreationTimeUtc(path) > DateTime.UtcNow.AddDays(-60); }
            catch (IOException) { return false; }
            catch (UnauthorizedAccessException) { return false; }
        }

        // What a file really is, from its first two letters, whatever its name says.
        static string Kind(string path)
        {
            using (FileStream s = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 16))
            {
                int a = s.ReadByte(), b = s.ReadByte();
                return a == 'M' && b == 'Z' ? "program" : a == 'P' && b == 'K' ? "zip" : "";
            }
        }

        const string Ordinary = "^\\.(png|jpe?g|gif|webp|mp[34]|mov|mkv|wav|ogg|docx?|xlsx?|pptx?|pdf|txt|json|log|xml|html?|css|js|ini|lnk|url|db|ldb|sqlite|sys|node|pyd|ttf|otf|apk|msi|cat|mui|ico|svg|md|yml|yaml|java|class|py|cs|cpp|h)$";

        // Splits everything worth opening into programs and zips, newest first. Odd file names are judged by their first letters.
        List<string> Sorted(List<string> dropped, List<string> executed, List<string> started, List<string> zips)
        {
            List<Candidate> programs = new List<Candidate>(), archives = new List<Candidate>();
            string installed = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
            Dictionary<string, bool> seen = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
            Regex ordinary = new Regex(Ordinary);
            List<string> all = new List<string>(started);
            foreach (string f in executed) all.Add(f.Replace("%USERPROFILE%", profile));
            all.RemoveAll(delegate(string p) { return p.Length < 4 || p[1] != ':' || InWindows(p) || p.StartsWith(installed, StringComparison.OrdinalIgnoreCase) && !New(p); });
            all.AddRange(dropped);
            List<string> unique = new List<string>();
            foreach (string path in all)
                if (!seen.ContainsKey(path) && Path.GetFileName(path).IndexOf("ShareScreen", StringComparison.OrdinalIgnoreCase) < 0) { seen[path] = true; unique.Add(path); }
            Stopwatch clock = Stopwatch.StartNew();
            int late = 0;
            List<Candidate> odd = new List<Candidate>();
            Parallel.ForEach(unique, new ParallelOptions { MaxDegreeOfParallelism = Threads }, delegate(string path)
            {
                try
                {
                    string ext = Path.GetExtension(path).ToLowerInvariant();
                    bool inTemp = path.IndexOf("\\Temp\\", StringComparison.OrdinalIgnoreCase) >= 0;
                    bool program = ext == ".exe" || ext == ".dll" || ext == ".jar" || ext == ".scr" || ext == ".com", zip = ext == ".jar" || ext == ".zip";
                    if (!program && !zip)
                    {
                        // Not a program by name. Ordinary media and the data of installed apps are left alone.
                        if (ordinary.IsMatch(ext) || path.StartsWith(localAppData, StringComparison.OrdinalIgnoreCase) && !inTemp) return;
                        Candidate o = Offer(path, 400, 60L << 20);
                        if (o != null) lock (odd) odd.Add(o);
                        return;
                    }
                    Candidate c = Offer(path, 400, 60L << 20);
                    if (c == null) return;
                    c.Later = c.Size > 15 << 20 || c.Time < DateTime.UtcNow.AddDays(-30) && (inTemp || path.StartsWith(localAppData, StringComparison.OrdinalIgnoreCase) || path.StartsWith(appData, StringComparison.OrdinalIgnoreCase));
                    if (program) lock (programs) programs.Add(c);
                    if (zip) lock (archives) archives.Add(c);
                }
                catch (Exception) { } // in use, or a name Windows will not open
            });
            // Newest first, so what came in last is always looked at. One worker at a time takes the next file.
            odd.Sort(delegate(Candidate a, Candidate b) { return b.Time.CompareTo(a.Time); });
            Parallel.ForEach(System.Collections.Concurrent.Partitioner.Create(odd, System.Collections.Concurrent.EnumerablePartitionerOptions.NoBuffering), new ParallelOptions { MaxDegreeOfParallelism = Threads }, delegate(Candidate c)
            {
                if (clock.ElapsedMilliseconds > 40000) { System.Threading.Interlocked.Increment(ref late); return; }
                try
                {
                    string kind = Kind(c.Path);
                    if (kind == "") return;
                    c.Later = c.Size > 15 << 20 || c.Path.StartsWith(profile, StringComparison.OrdinalIgnoreCase) && c.Time < DateTime.UtcNow.AddDays(-30);
                    if (kind == "program") lock (programs) programs.Add(c); else lock (archives) archives.Add(c);
                }
                catch (Exception) { } // in use, or a name Windows will not open
            });
            if (late > 0) notes.Add(late + " files with an unusual name were not looked at (out of time).");
            zips.AddRange(Newest(archives, 1500, "zip files"));
            return Newest(programs, 3000, "program files");
        }

        int innerLate;
        readonly List<object> looseMods = new List<object>();

        List<object> Loose(List<string> zips)
        {
            List<object> result = new List<object>();
            if (CheatIds.Length == 0) return result;
            Regex cheat = Names.Length == 0 ? null : CheatNames;
            Stopwatch clock = Stopwatch.StartNew();
            int late = 0;
            Parallel.ForEach(System.Collections.Concurrent.Partitioner.Create(zips, System.Collections.Concurrent.EnumerablePartitionerOptions.NoBuffering), new ParallelOptions { MaxDegreeOfParallelism = Threads }, delegate(string path)
            {
                if (since.ElapsedMilliseconds > 72000) { System.Threading.Interlocked.Increment(ref late); return; }
                Dictionary<string, bool> hits = new Dictionary<string, bool>();
                try
                {
                    using (Zip zip = Zip.Open(path))
                    {
                        LooseEntries(zip, hits, cheat, 0, clock, path, "");
                        if (hits.Count == 0 && new FileInfo(path).Length <= 20 << 20 && IsMod(zip, path)) SavedMod(path, "", null, 0, zip); // cheats are small, server programs and installers are not
                    }
                }
                catch (Exception) { } // not a real zip, or in use
                foreach (string hit in hits.Keys)
                    lock (result) if (result.Count < 60)
                    {
                        Dictionary<string, object> d = new Dictionary<string, object>();
                        d["path"] = Redact(path); d["hit"] = hit;
                        result.Add(d);
                    }
            });
            if (innerLate > 0) notes.Add(innerLate + " files packed inside other files were not looked into (out of time).");
            if (late > 0) notes.Add(late + " older zip files were not looked into (out of time).");
            return result;
        }

        void LooseEntries(Zip zip, Dictionary<string, bool> hits, Regex cheat, int level, Stopwatch clock, string path, string inside)
        {
            List<string> ids = new List<string>();
            Dictionary<string, bool> packages = new Dictionary<string, bool>();
            string folder = "";
            foreach (ZipItem e in zip.Entries)
            {
                if (hits.Count >= 4) return;
                if (e.FullName.EndsWith(".class", StringComparison.Ordinal))
                {
                    int end = e.FullName.LastIndexOf('/');
                    if (end < 0 || end == folder.Length && string.CompareOrdinal(folder, 0, e.FullName, 0, end) == 0) continue;
                    folder = e.FullName.Substring(0, end);
                    string[] parts = e.FullName.Split('/');
                    for (int n = 1; n < parts.Length && n <= 5; n++) if (packages.Count < 20000) packages[string.Join("/", parts, 0, n).ToLowerInvariant()] = true;
                    continue;
                }
                bool jar = e.Name.EndsWith(".jar", StringComparison.OrdinalIgnoreCase);
                if (cheat != null && (jar || Regex.IsMatch(e.Name, "\\.(exe|dll|zip)$", RegexOptions.IgnoreCase)) && !e.FullName.StartsWith("META-INF/", StringComparison.Ordinal) && cheat.IsMatch(e.Name)) hits["file:" + e.Name] = true;
                else if (jar && level < 2 && e.Length < 12000000 && since.ElapsedMilliseconds > 74000) System.Threading.Interlocked.Increment(ref innerLate);
                else if (jar && level < 2 && e.Length < 12000000)
                {
                    byte[] copy = Zip.Borrow((int)e.Length);
                    try
                    {
                        int size = zip.Read(e, ref copy), before = hits.Count;
                        using (Zip nested = new Zip(copy, size))
                        {
                            LooseEntries(nested, hits, cheat, level + 1, clock, path, inside + " > " + e.Name);
                            // Parts inside a mod are read with the mod. This is a mod that was put in a zip.
                            if (hits.Count == before && !e.FullName.StartsWith("META-INF/", StringComparison.Ordinal)) SavedMod(path, inside + " > " + e.Name, copy, size, nested);
                        }
                    }
                    catch (InvalidDataException) { }
                    finally { Zip.Return(copy); }
                }
                else if ((e.FullName == "fabric.mod.json" || e.FullName == "quilt.mod.json" || e.FullName == "META-INF/mods.toml") && e.Length < 200000)
                    {
                        string text = zip.Text(e);
                        if (Regex.IsMatch(text, "\"meteor\"\\s*:\\s*\\[")) ids.Add("meteor-addon");
                        Match m = Regex.Match(text, "(?:\"id\"\\s*:\\s*\"|modId\\s*=\\s*\")([A-Za-z0-9_.-]{1,64})\"");
                        if (m.Success) ids.Add(m.Groups[1].Value.ToLowerInvariant());
                    }
            }
            foreach (string id in CheatIds)
                if (ids.Contains(id.ToLowerInvariant()) || packages.ContainsKey(id.ToLowerInvariant())) { hits["id:" + id] = true; return; }
        }

        // ---- a USB stick that was pulled out ----

        [StructLayout(LayoutKind.Sequential)] struct PropertyKey { public Guid Group; public int Id; }
        [DllImport("cfgmgr32.dll", CharSet = CharSet.Unicode)] static extern int CM_Locate_DevNodeW(out int node, string id, int flags);
        [DllImport("cfgmgr32.dll", CharSet = CharSet.Unicode)] static extern int CM_Get_DevNode_PropertyW(int node, ref PropertyKey key, out int type, out long value, ref int size, int flags);

        // Only when the last storage stick was removed. Which stick it was is not reported.
        long UsbRemoved()
        {
            long newest = 0;
            try
            {
                using (RegistryKey root = Registry.LocalMachine.OpenSubKey("SYSTEM\\CurrentControlSet\\Enum\\USBSTOR"))
                    if (root != null)
                        foreach (string kind in root.GetSubKeyNames())
                            using (RegistryKey k = root.OpenSubKey(kind))
                                foreach (string serial in k.GetSubKeyNames())
                                {
                                    int node, type, size = 8;
                                    long time;
                                    PropertyKey key = new PropertyKey();
                                    key.Group = new Guid("83da6326-97a6-4088-9453-a1923f573b29"); key.Id = 103;
                                    if (CM_Locate_DevNodeW(out node, "USBSTOR\\" + kind + "\\" + serial, 1) == 0 && CM_Get_DevNode_PropertyW(node, ref key, out type, out time, ref size, 0) == 0 && time > 0)
                                        newest = Math.Max(newest, Millis(DateTime.FromFileTimeUtc(time)));
                                }
            }
            catch (Exception e) { notes.Add("Could not check removed USB drives: " + e.GetType().Name); }
            return newest;
        }
    }
}
