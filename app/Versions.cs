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
    // Game settings, game logs and installed versions.
    public partial class Scanner
    {
        // ---- game settings and game file ----

        // Minecraft keeps a mod's key settings after the mod is deleted. Only the cheat's name and
        // x-ray pack names are taken from options.txt and the resource pack folder.
        List<string> Options(List<string> gameDirs)
        {
            Dictionary<string, bool> found = new Dictionary<string, bool>();
            Regex xray = new Regex("(?<![a-z])x[-_ ]?ray(?![a-z])", RegexOptions.IgnoreCase);
            Regex against = new Regex("anti|no[-_ ]?x", RegexOptions.IgnoreCase);
            foreach (string root in GameRoots(gameDirs))
            {
                try
                {
                    string file = Path.Combine(root, "options.txt");
                    if (File.Exists(file) && new FileInfo(file).Length < 1000000)
                        foreach (string line in File.ReadAllLines(file))
                        {
                            if (line.StartsWith("key_"))
                            {
                                int colon = line.LastIndexOf(':');
                                string key = colon > 0 ? line.Substring(0, colon) : line;
                                foreach (string name in Folders)
                                    if (Regex.IsMatch(key, "(?<![a-z])" + Regex.Escape(name) + "(?![a-z])", RegexOptions.IgnoreCase)) found["bind:" + name.ToLowerInvariant()] = true;
                            }
                            else if (line.StartsWith("resourcePacks:"))
                                foreach (Match pack in Regex.Matches(line, "\"file/([^\"]{1,120})\""))
                                    if (xray.IsMatch(pack.Groups[1].Value) && !against.IsMatch(pack.Groups[1].Value)) found["pack-on:" + pack.Groups[1].Value] = true;
                        }
                    string packs = Path.Combine(root, "resourcepacks");
                    if (Directory.Exists(packs))
                        foreach (string entry in Directory.GetFileSystemEntries(packs))
                        {
                            string name = Path.GetFileName(entry);
                            if (xray.IsMatch(name) && !against.IsMatch(name) && !found.ContainsKey("pack-on:" + name)) found["pack:" + name] = true;
                        }
                }
                catch (Exception e) { notes.Add("Could not read game settings: " + e.GetType().Name); }
                if (found.Count >= 40) break;
            }
            return new List<string>(found.Keys);
        }

        // Fingerprints of plain (unmodded) game files. The server compares them with Mojang's own.
        List<object> ClientJars(List<string> gameDirs)
        {
            List<object> found = new List<object>();
            Dictionary<string, bool> seen = new Dictionary<string, bool>();
            List<string> homes = new List<string>(GameRoots(gameDirs));
            homes.Add(Path.Combine(appData, "ModrinthApp\\meta"));
            homes.Add(Path.Combine(appData, "com.modrinth.theseus\\meta"));
            List<FileInfo> jars = new List<FileInfo>();
            foreach (string home in homes)
                foreach (string dir in SafeDirs(Path.Combine(home, "versions")))
                {
                    string id = Path.GetFileName(dir);
                    if (!Regex.IsMatch(id, "^\\d+\\.\\d+(\\.\\d+)?$")) continue;
                    FileInfo jar = new FileInfo(Path.Combine(dir, id + ".jar"));
                    if (jar.Exists && jar.Length < 100000000 && !seen.ContainsKey(jar.FullName.ToLowerInvariant())) { seen[jar.FullName.ToLowerInvariant()] = true; jars.Add(jar); }
                }
            // the versions played most recently
            jars.Sort(delegate(FileInfo a, FileInfo b) { return b.LastAccessTimeUtc.CompareTo(a.LastAccessTimeUtc); });
            foreach (FileInfo jar in jars)
            {
                if (found.Count >= 4) break;
                try
                {
                    using (FileStream s = new FileStream(jar.FullName, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                    using (SHA1 h = SHA1.Create())
                    {
                        Dictionary<string, object> one = new Dictionary<string, object>();
                        one["id"] = Path.GetFileNameWithoutExtension(jar.Name);
                        one["sha1"] = BitConverter.ToString(h.ComputeHash(s)).Replace("-", "").ToLowerInvariant();
                        found.Add(one);
                    }
                }
                catch (Exception e) { notes.Add("Could not check a game file: " + e.GetType().Name); }
            }
            return found;
        }

        // ---- game logs and installed versions ----

        // Fabric and Quilt print every loaded mod at startup, so the log remembers mods that were deleted later.
        // Logs also hold chat: only the mod ids from that list are kept, and nothing else leaves the PC.
        List<string> LoggedMods(List<string> gameDirs)
        {
            Dictionary<string, bool> ids = new Dictionary<string, bool>();
            Dictionary<string, object> onServer = new Dictionary<string, object>();
            int games = 0;
            HashSet<string> looked = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (string root in GameRoots(gameDirs))
            {
                string logs = Path.Combine(root, "logs");
                if (!looked.Add(logs) || !Directory.Exists(logs)) continue;
                try
                {
                    MissingLogs(logs);
                    List<FileInfo> files = new List<FileInfo>();
                    foreach (FileInfo f in new DirectoryInfo(logs).GetFiles())
                        if ((f.Name == "latest.log" || f.Name.EndsWith(".log.gz")) && f.Length < 20000000 && f.LastWriteTimeUtc > DateTime.UtcNow.AddDays(-14))
                            files.Add(f);
                    files.Sort(delegate(FileInfo x, FileInfo y) { return y.LastWriteTimeUtc.CompareTo(x.LastWriteTimeUtc); });
                    for (int i = 0; i < files.Count && i < 40; i++)
                    {
                        // One log is one game. Only whether it joined this server is kept, never the name of another one.
                        Dictionary<string, bool> one = new Dictionary<string, bool>();
                        bool here = ReadModList(files[i].FullName, one, false, Servers);
                        if (i < 15 || here) foreach (string id in one.Keys) if (ids.Count < 1000) ids[id] = true;
                        if (!here) continue;
                        games++;
                        // Old logs are packed at the next start, so their name has the right day and their file time does not.
                        DateTime day;
                        long time = files[i].Name.Length > 10 && DateTime.TryParseExact(files[i].Name.Substring(0, 10), "yyyy-MM-dd", System.Globalization.CultureInfo.InvariantCulture, System.Globalization.DateTimeStyles.AssumeLocal | System.Globalization.DateTimeStyles.AdjustToUniversal, out day) ? Millis(day) : Millis(files[i].LastWriteTimeUtc);
                        foreach (string id in one.Keys)
                            if (onServer.ContainsKey(id) ? (long)onServer[id] < time : onServer.Count < 1500) onServer[id] = time;
                    }
                }
                catch (Exception e) { notes.Add("Could not read game logs: " + e.GetType().Name); }
            }
            Dictionary<string, object> all = new Dictionary<string, object>();
            all["games"] = games; all["mods"] = onServer;
            played = all;
            return new List<string>(ids.Keys);
        }

        // Minecraft numbers the logs of a day 1, 2, 3 without a break. A number that is not there was removed by hand.
        void MissingLogs(string folder)
        {
            Dictionary<string, HashSet<int>> days = new Dictionary<string, HashSet<int>>();
            foreach (string f in Directory.GetFiles(folder, "*.log.gz"))
            {
                Match m = Regex.Match(Path.GetFileName(f), "^(\\d{4}-\\d\\d-\\d\\d)-(\\d{1,3})\\.log\\.gz$");
                if (!m.Success) continue;
                HashSet<int> numbers;
                if (!days.TryGetValue(m.Groups[1].Value, out numbers)) days[m.Groups[1].Value] = numbers = new HashSet<int>();
                numbers.Add(int.Parse(m.Groups[2].Value));
            }
            foreach (KeyValuePair<string, HashSet<int>> day in days)
            {
                DateTime date;
                if (!DateTime.TryParseExact(day.Key, "yyyy-MM-dd", System.Globalization.CultureInfo.InvariantCulture, System.Globalization.DateTimeStyles.None, out date) || date < DateTime.Now.AddDays(-15)) continue;
                int most = 0;
                foreach (int n in day.Value) most = Math.Max(most, n);
                int gone = most - day.Value.Count;
                if (gone <= 0 || missingLogs.Count >= 20) continue;
                Dictionary<string, object> o = new Dictionary<string, object>();
                o["day"] = day.Key; o["gone"] = gone; o["of"] = most;
                lock (missingLogs) missingLogs.Add(o);
            }
        }
        readonly List<object> missingLogs = new List<object>();

        // An error in the game lists the code that was running. Code that was injected is in there too, while it is in no list of mods.
        static readonly Regex ErrorLine = new Regex("^\\s+at (?:[\\w.-]*//)?([\\w$]+(?:\\.[\\w$]+)+)\\.[\\w$<>]+\\(", RegexOptions.CultureInvariant);
        string CheatCode(string line)
        {
            Match m = ErrorLine.Match(line);
            if (!m.Success) return null;
            string path = m.Groups[1].Value.Replace('.', '/');
            if (path.StartsWith("net/minecraft/", StringComparison.Ordinal) || path.StartsWith("java", StringComparison.Ordinal)) return null;
            foreach (string id in CheatIds) if (id.IndexOf('/') > 0 && path.StartsWith(id + "/", StringComparison.OrdinalIgnoreCase)) return id;
            return null;
        }

        public string[] Servers = new string[0]; // addresses of the server that asked
        Dictionary<string, object> played = new Dictionary<string, object>();

        // Also says whether that game joined the server. Chat lines have [CHAT] in front, so nobody can fake one in chat.
        bool ReadModList(string file, Dictionary<string, bool> ids, bool ownFile = false, string[] servers = null)
        {
            bool joined = false;
            using (FileStream raw = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
            using (Stream s = file.EndsWith(".gz") ? (Stream)new GZipStream(raw, CompressionMode.Decompress) : raw)
            using (StreamReader r = new StreamReader(s))
            {
                bool inList = false;
                string line;
                for (int n = 0; n < 200000 && (line = r.ReadLine()) != null; n++)
                {
                    if (!joined && servers != null && line.IndexOf("Connecting to ", StringComparison.Ordinal) > 0)
                    {
                        Match to = Regex.Match(line, "^\\[[^\\]]*\\] \\[[^\\]]*INFO\\]:?(?: [\\[(][A-Za-z0-9_.$/]*[\\])]:?)? Connecting to ([^\\s,]{1,100}), \\d+\\s*$");
                        foreach (string server in servers) if (to.Success && !line.Contains("[CHAT]") && Regex.IsMatch(to.Groups[1].Value, server, RegexOptions.IgnoreCase)) joined = true;
                    }
                    if (!ownFile && line.Length > 8 && line.Length < 400 && (line[0] == '\t' || line[0] == ' ') && line.IndexOf("at ", 0, 8, StringComparison.Ordinal) > 0)
                    {
                        string code = CheatCode(line);
                        if (code != null) ids["code:" + code] = true;
                        continue;
                    }
                    if (line.StartsWith("["))
                        inList = Regex.IsMatch(line, "^\\[[^\\]]*\\] \\[[^\\]]*INFO\\]:?( \\([^)]*\\))? Loading \\d+ mods:\\s*$");
                    else if (inList && ids.Count < 1000)
                    {
                        Match m = Regex.Match(line, ownFile ? "^\\s*- ([a-z][a-z0-9_-]{1,63}) " : "^\\s*(?:[|\\\\]-- |- )([a-z][a-z0-9_-]{1,63}) ");
                        if (m.Success) ids[m.Groups[1].Value] = true;
                    }
                }
            }
            return joined;
        }

        // The mods the open game says it started with. The server looks for ones whose file is gone.
        List<string> Started(string gameDir, int pid)
        {
            Dictionary<string, bool> ids = new Dictionary<string, bool>();
            string log = gameDir == "" ? "" : Path.Combine(gameDir, "logs\\latest.log");
            DateTime started;
            using (Process p = Process.GetProcessById(pid)) started = p.StartTime.ToUniversalTime();
            if (log != "" && File.Exists(log) && File.GetLastWriteTimeUtc(log) >= started && new FileInfo(log).Length < 100000000) ReadModList(log, ids, true);
            return new List<string>(ids.Keys);
        }

        List<string> Versions(List<string> gameDirs)
        {
            Dictionary<string, bool> names = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
            foreach (string root in GameRoots(gameDirs))
                foreach (string d in SafeDirs(Path.Combine(root, "versions")))
                    if (names.Count < 300) names[Redact(Path.GetFileName(d))] = true;
            return new List<string>(names.Keys);
        }

        long ModsModified(List<string> gameDirs)
        {
            long newest = 0;
            foreach (string folder in ModFolders(gameDirs))
            {
                try
                {
                    foreach (string f in Directory.GetFiles(folder, "*.jar")) newest = Math.Max(newest, Millis(File.GetLastWriteTimeUtc(f)));
                    bool indexWrite = false;
                    DateTime folderTime = Directory.GetLastWriteTimeUtc(folder);
                    foreach (FileSystemInfo other in new DirectoryInfo(folder).GetFileSystemInfos())
                        if (other.Name.StartsWith(".") && Math.Abs((other.LastWriteTimeUtc - folderTime).TotalSeconds) < 2) indexWrite = true; // launcher index folders
                    if (!indexWrite) newest = Math.Max(newest, Millis(folderTime)); // a removed jar only moves the folder time
                }
                catch (Exception e) { notes.Add("Could not read mod folder times: " + e.GetType().Name); }
            }
            return newest;
        }

        static bool LooksLikeJar(string file)
        {
            using (FileStream s = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
            {
                if (s.Length < 100 || s.ReadByte() != 'P' || s.ReadByte() != 'K') return false;
                s.Position = 0;
                try
                {
                    using (ZipArchive zip = new ZipArchive(s, ZipArchiveMode.Read))
                        foreach (ZipArchiveEntry e in zip.Entries)
                            if (e.FullName.EndsWith(".class")) return true;
                }
                catch (InvalidDataException) { }
                return false;
            }
        }

        // Jars handed to the game on its command line never appear in the mods folder.
        // Only the file paths are taken from it: the rest holds the session token.
        List<object> LaunchJars(string cmd)
        {
            List<string> paths = new List<string>();
            foreach (Match m in Regex.Matches(cmd, "(?:^|\\s)(?:-cp|-classpath|--class-path)\\s+(?:\"([^\"]+)\"|(\\S+))"))
                paths.AddRange((m.Groups[1].Success ? m.Groups[1].Value : m.Groups[2].Value).Split(';'));
            foreach (Match m in Regex.Matches(cmd, "\"-Dfabric\\.addMods=([^\"]+)\"|-Dfabric\\.addMods=(\\S+)|--fabric\\.addMods\\s+(?:\"([^\"]+)\"|(\\S+))"))
                for (int g = 1; g <= 4; g++)
                    if (m.Groups[g].Success) paths.AddRange(m.Groups[g].Value.Split(';'));
            List<object> result = new List<object>();
            for (int i = 0; i < paths.Count && i < 2000; i++)
            {
                string p = paths[i];
                if (result.Count >= 400) { gaps.Add("Too many launch files; some were not checked."); break; }
                try
                {
                    if (p.EndsWith(".jar", StringComparison.OrdinalIgnoreCase) && Path.IsPathRooted(p) && File.Exists(p)) result.Add(ReadJar(p));
                    else if (p.StartsWith("@") && File.Exists(p.Substring(1)) && new FileInfo(p.Substring(1)).Length < 1000000) paths.AddRange(File.ReadAllLines(p.Substring(1)));
                    else if (p.StartsWith("@")) gaps.Add("The game was started with a mod list file that could not be read.");
                    else if (Path.IsPathRooted(p) && Directory.Exists(p))
                        foreach (string jar in Directory.GetFiles(p, "*.jar")) { if (result.Count < 400) result.Add(ReadJar(jar)); }
                }
                catch (Exception e) { gaps.Add("Could not read a launch file: " + e.GetType().Name); }
            }
            return result;
        }

        // Matched here on the PC, so names of other running programs are never sent.
        List<string> RunningMatches()
        {
            Dictionary<string, bool> found = new Dictionary<string, bool>();
            foreach (Process p in Process.GetProcesses())
            {
                using (p)
                    if (ProgramNames.IsMatch(p.ProcessName)) found[p.ProcessName] = true;
            }
            return new List<string>(found.Keys);
        }

        // Windows keeps a shortcut for recently opened files, even after the file is gone.
        List<string> Recent()
        {
            List<string> result = new List<string>();
            try
            {
                string folder = Path.Combine(appData, "Microsoft\\Windows\\Recent");
                if (!Directory.Exists(folder)) return result;
                foreach (string f in Directory.GetFiles(folder, "*.lnk"))
                {
                    string n = Path.GetFileNameWithoutExtension(f);
                    if (result.Count < 1000 && (n.EndsWith(".jar", StringComparison.OrdinalIgnoreCase) || n.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)))
                        result.Add(Redact(n));
                }
            }
            catch (Exception e) { notes.Add("Could not read recent files: " + e.GetType().Name); }
            return result;
        }
    }
}
