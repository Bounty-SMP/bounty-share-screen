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

// Collects exactly what the "What we collect" page lists. No detection rules live here:
// the server sends the memory strings per scan and does all the judging.
namespace BountyLens
{
    public partial class Scanner
    {
        readonly string profile, appData, localAppData;
        readonly Log notes = new Log();
        readonly Log gaps = new Log(); // checks that could not run
        readonly List<object> deletedAt = new List<object>();
        long binChanged;

        [DllImport("kernel32.dll")] static extern ulong GetTickCount64();

        static long Millis(DateTime utc) { return (long)(utc - new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc)).TotalMilliseconds; }
        public Action<string, double> Progress = delegate { };
        public string Modules = "";   // class names that only cheat features use
        public string[] Habits = new string[0]; // what the texts of code say about it, as name=pattern
        public string Rooms = "";     // folder names that sort the features of a client
        public string[] ProgramPatterns = new string[0];
        public string[] Domains = new string[0]; // cheat sites; only matches are ever reported
        public string[] Folders = new string[0]; // cheat settings folders to look for
        public string[] Commands = new string[0];   // patterns for evidence-wiping commands
        public string[] Names = new string[0];   // cheat file names; only matches are reported from USB drives

        public Scanner(string profile, string appData, string localAppData)
        {
            this.profile = profile;
            this.appData = appData;
            this.localAppData = localAppData;
        }

        public static Scanner ForThisPc()
        {
            return new Scanner(
                Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
                Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData));
        }

        string Redact(string p)
        {
            if (p == null) return "";
            p = Regex.Replace(p, Regex.Escape(profile), "%USERPROFILE%", RegexOptions.IgnoreCase);
            p = Regex.Replace(p, "(?:[A-Za-z]:|\\\\Device\\\\HarddiskVolume\\d+)[\\\\/]Users[\\\\/][^\\\\/]+", "%USERPROFILE%", RegexOptions.IgnoreCase);
            string user = Environment.UserName;
            if (user.Length >= 3) p = Regex.Replace(p, Regex.Escape(user), "%USERNAME%", RegexOptions.IgnoreCase);
            return Regex.Replace(p, "OneDrive - [^\\\\/]+", "OneDrive", RegexOptions.IgnoreCase);
        }

        // Called with a part's number (0 game, 1 mods, 2 history, 3 files) when that part is done.
        public Action<int> Finished = delegate { };

        // One slow check must never hold back the rest: what is ready by then is sent, and staff see what is missing.
        internal static int GameTime = 70000, ScanTime = 90000, Hurry = 20000, ModTime = 60000;
        internal Action<string> Before = delegate { }; // for tests
        readonly Stopwatch since = Stopwatch.StartNew();
        readonly Dictionary<string, long> took = new Dictionary<string, long>();
        long postUntil = long.MaxValue; // when the comparing at the end has to be done
        readonly Dictionary<string, Func<object>> soFar = new Dictionary<string, Func<object>>(); // what a check that is late already has
        static List<T> CopyOf<T>(List<T> list) { lock (list) return new List<T>(list); }
        void Took(string what, long from) { lock (took) took[what] = since.ElapsedMilliseconds - from; }

        // Everything runs side by side, so a scan takes about as long as its slowest check.
        public Dictionary<string, object> Run(string[] needles, bool includeSystem)
        {
            Progress("Looking at the running game", 0.05);
            // The game gets the processor first, so the scan does not make it stutter.
            try { using (Process self = Process.GetCurrentProcess()) self.PriorityClass = ProcessPriorityClass.BelowNormal; } catch (Exception) { }
            System.Threading.ThreadPool.SetMinThreads(32, 32); // the checks wait for each other's helpers, and Windows adds those slowly
            since.Restart();
            OtherDrives = includeSystem;
            List<string> gameDirs = new List<string>();
            List<KeyValuePair<int, string>> games = new List<KeyValuePair<int, string>>();
            if (includeSystem)
            {
                List<string> dirs = new List<string>();
                Task<List<KeyValuePair<int, string>>> asking = Task.Factory.StartNew(delegate { Before("games"); return Games(dirs); }, TaskCreationOptions.LongRunning);
                if (asking.Wait(15000)) { games = asking.Result; gameDirs.AddRange(dirs); }
                else gaps.Add("Windows took too long to say which games are open.");
            }
            Dictionary<string, object> result = new Dictionary<string, object>();
            int[] left = { 1, 1, 1, 1 }; // each part is held open until all its checks have been started
            List<Task> all = new List<Task>();
            Dictionary<string, object> open = new Dictionary<string, object>(); // checks that are not done, with what stands in for them
            bool closed = false;
            Action<string, object> put = delegate(string key, object value) { lock (result) if (!closed) result[key] = value; };
            Action<int, string, object, Func<object>> check = delegate(int part, string key, object nothing, Func<object> work)
            {
                System.Threading.Interlocked.Increment(ref left[part]);
                lock (result) open[key] = nothing;
                all.Add(Task.Factory.StartNew(delegate
                {
                    object value = nothing;
                    long from = since.ElapsedMilliseconds;
                    try { Before(key); value = work(); }
                    catch (Exception e) { gaps.Add("The check '" + key + "' failed: " + e.GetType().Name); }
                    Took(key, from);
                    lock (result) { if (closed) return; result[key] = value; open.Remove(key); }
                    if (System.Threading.Interlocked.Decrement(ref left[part]) == 0) Finished(part);
                }, TaskCreationOptions.LongRunning));
            };
            List<string> none = new List<string>();
            List<object> nobody = new List<object>();

            check(0, "processes", nobody, delegate { return Processes(games, needles, gameDirs); });
            check(0, "screens", nobody, delegate { return includeSystem ? Screens(games) : nobody; });
            check(0, "programs", none, delegate { return includeSystem ? RunningMatches() : none; });
            check(0, "running", nobody, delegate { return includeSystem ? RunningNow(games) : nobody; });
            check(1, "mods", nobody, delegate { return Mods(gameDirs); });
            check(1, "modsModified", 0L, delegate { return ModsModified(gameDirs); });
            check(1, "loggedMods", none, delegate { return LoggedMods(gameDirs); });
            check(1, "versions", none, delegate { return Versions(gameDirs); });
            check(1, "clients", nobody, delegate { return ClientJars(gameDirs); });
            check(1, "options", none, delegate { return Options(gameDirs); });
            check(1, "folders", nobody, delegate { return CheatFolders(gameDirs); });
            check(2, "recent", none, delegate { return Recent(); });
            check(2, "deleted", none, delegate { return includeSystem ? Deleted() : none; });
            check(2, "powershell", nobody, delegate { return PowerShell(includeSystem); });
            check(2, "sources", nobody, delegate { return Sources(); });
            check(2, "lookups", none, delegate { return includeSystem ? Lookups() : none; });
            check(2, "redirects", none, delegate { return includeSystem ? Redirects() : none; });
            check(2, "internet", null, delegate { return includeSystem ? Internet() : null; });
            check(2, "javaRuns", nobody, delegate { return includeSystem ? JavaRuns() : nobody; });
            check(2, "drivers", nobody, delegate { return includeSystem ? Drivers() : nobody; });
            check(2, "loaders", none, delegate { return includeSystem ? Loaders() : none; });
            check(2, "envAgents", none, delegate { return includeSystem ? EnvAgents() : none; });
            check(2, "vm", "", delegate { return includeSystem ? VirtualMachine() : ""; });
            check(2, "macros", none, delegate { return includeSystem ? Macros() : none; });
            check(2, "evidence", nobody, delegate { return includeSystem ? Evidence() : nobody; });
            check(3, "described", nobody, delegate { return Described(includeSystem); });
            check(3, "crashLists", nobody, delegate { return CrashLists(gameDirs, includeSystem); });
            check(1, "setup", nobody, delegate { return Setup(gameDirs); });
            check(3, "helpers", nobody, delegate { return Helpers(includeSystem); });
            check(2, "usbRemoved", 0L, delegate { return includeSystem ? UsbRemoved() : 0L; });
            check(3, "usb", none, delegate { return includeSystem ? Usb() : none; });
            check(3, "downloads", none, delegate { return Programs(Path.Combine(profile, "Downloads"), 3, 1500); });
            check(3, "files", none, delegate { return Elsewhere(); });
            // These share what they find: programs from the history are looked into as well.
            check(3, "executed", none, delegate
            {
                Task<List<object>> old = Task.Factory.StartNew(delegate { return Leftovers(gameDirs, includeSystem); }, TaskCreationOptions.LongRunning);
                Task<List<string>> places = Task.Factory.StartNew(delegate { return Dropped(includeSystem); }, TaskCreationOptions.LongRunning);
                List<string> executed = includeSystem ? Executed() : new List<string>();
                List<object> leftovers = new List<object>();
                List<string> started = includeSystem ? Started(leftovers) : new List<string>();
                put("executed", executed); put("ranAt", RanAt());
                List<string> dropped = places.Result, zips = new List<string>();
                List<string> programs = Sorted(dropped, executed, started, zips);
                // Each part is stored when it is done, so a slow one does not hold back the others.
                Action<string, Func<object>> also = null;
                List<Task> parts = new List<Task>();
                also = delegate(string key, Func<object> work) { parts.Add(Task.Factory.StartNew(delegate { Before(key); put(key, work()); }, TaskCreationOptions.LongRunning)); };
                also("streams", delegate { return Streams(dropped); });
                also("loose", delegate { return Loose(zips); });
                also("masked", delegate { return Masked(programs); });
                also("renamed", delegate { return Renamed(programs); });
                List<object> inside = new List<object>();
                put("inside", inside); // filled while it runs, so what is found is kept when time runs out
                Inside(programs, inside);
                leftovers.InsertRange(0, old.Result);
                put("leftovers", leftovers);
                Task.WaitAll(parts.ToArray());
                return executed;
            });
            for (int i = 0; i < 4; i++) if (System.Threading.Interlocked.Decrement(ref left[i]) == 0) Finished(i);
            if (!Task.WaitAll(all.ToArray(), Hurry))
            {
                // A game that uses the whole processor would starve the scan.
                try { using (Process self = Process.GetCurrentProcess()) self.PriorityClass = ProcessPriorityClass.Normal; } catch (Exception) { }
                Task.WaitAll(all.ToArray(), Math.Max(1000, ScanTime - (int)since.ElapsedMilliseconds));
            }
            Dictionary<string, object> done; // late checks do not know this one
            lock (result)
            {
                closed = true;
                foreach (KeyValuePair<string, object> late in open)
                {
                    Func<object> some;
                    bool has = result.ContainsKey(late.Key);
                    lock (soFar) soFar.TryGetValue(late.Key, out some);
                    gaps.Add("The check '" + late.Key + "' took too long and was " + (has || some != null ? "not finished." : "left out."));
                    if (!has) result[late.Key] = some != null ? some() : late.Value;
                }
                done = new Dictionary<string, object>(result);
                if (done.ContainsKey("inside")) done["inside"] = CopyOf((List<object>)done["inside"]);
            }
            for (int i = 0; i < 4; i++) if (left[i] > 0) Finished(i);
            if (since.ElapsedMilliseconds > 45000)
            {
                List<KeyValuePair<string, long>> slow;
                lock (took) slow = new List<KeyValuePair<string, long>>(took);
                slow.Sort(delegate(KeyValuePair<string, long> a, KeyValuePair<string, long> b) { return b.Value.CompareTo(a.Value); });
                List<string> most = new List<string>();
                foreach (KeyValuePair<string, long> s in slow) if (most.Count < 6) most.Add(s.Key + " " + s.Value / 1000 + " s");
                notes.Add("A slow scan: " + since.ElapsedMilliseconds / 1000 + " s on " + Environment.ProcessorCount + " processor threads. Slowest: " + string.Join(", ", most.ToArray()) + ".");
            }
            postUntil = since.ElapsedMilliseconds + 15000;
            try { Unfiled((List<object>)done["processes"]); }
            catch (Exception e) { notes.Add("Could not compare the changes to Minecraft with the mod files: " + e.GetType().Name); }
            try { Hiding((List<object>)done["processes"]); }
            catch (Exception e) { notes.Add("Could not compare the loaded code with the mod files: " + e.GetType().Name); }
            Zip.Forget();
            if (codeLate > 0) notes.Add("The code of " + codeLate + " mod files was not looked into (out of time).");
            try { done["fromMods"] = FromMods(); }
            catch (Exception e) { notes.Add("Could not compare the libraries in the game with the mod files: " + e.GetType().Name); }
            done["looseMods"] = CopyOf(looseMods);

            done["deletedAt"] = CopyOf(deletedAt);
            done["binChanged"] = binChanged;
            // Times only, so the server can tell what changed after staff asked.
            done["booted"] = includeSystem ? Millis(DateTime.UtcNow.AddMilliseconds(-(double)GetTickCount64())) : 0L; // counts sleep too
            done["os"] = Environment.OSVersion.Version.ToString();
            done["now"] = Millis(DateTime.UtcNow); // taken last, so it matches the moment of upload
            if (notLooked > 0) notes.Add(notLooked + " older program files were not looked into (out of time).");
            done["played"] = played; done["missingLogs"] = CopyOf(missingLogs);
            done["notes"] = CopyOf<string>(notes);
            done["gaps"] = CopyOf<string>(gaps);
            Progress("Sending results", 0.96);
            return done;
        }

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

        // ---- mods ----

        List<string> GameRoots(List<string> gameDirs)
        {
            List<string> roots = new List<string>(gameDirs);
            roots.Add(Path.Combine(appData, ".minecraft"));
            string[] containers = {
                Path.Combine(appData, "ModrinthApp\\profiles"),
                Path.Combine(appData, "PrismLauncher\\instances"),
                Path.Combine(appData, "com.modrinth.theseus\\profiles"),
                Path.Combine(profile, "curseforge\\minecraft\\Instances"),
                Path.Combine(appData, "PolyMC\\instances"), Path.Combine(appData, "MultiMC\\instances"), Path.Combine(profile, "Downloads\\MultiMC\\instances"),
                Path.Combine(appData, "ATLauncher\\instances"), Path.Combine(appData, "gdlauncher_next\\instances"), Path.Combine(appData, "gdlauncher_carbon\\data\\instances"),
                Path.Combine(appData, ".technic\\modpacks"), Path.Combine(localAppData, ".ftba\\instances"), Path.Combine(appData, ".minecraft\\versions"),
                Path.Combine(appData, ".minecraft\\home"), Path.Combine(appData, "Polyfrost\\OneClient\\clusters"), Path.Combine(appData, "OneLauncher\\clusters"), Path.Combine(profile, ".lunarclient\\offline"), Path.Combine(profile, ".lunarclient\\profiles")
            };
            foreach (string own in new string[] { ".tlauncher\\legacy\\Minecraft\\game", ".sklauncher", ".feather", ".dawn", "Polyfrost\\OneClient", "Badlion Client", "LabyMod" }) roots.Add(Path.Combine(appData, own));
            foreach (string c in containers)
            {
                foreach (string d in SafeDirs(c))
                {
                    roots.Add(d);
                    roots.Add(Path.Combine(d, ".minecraft"));
                    roots.Add(Path.Combine(d, "minecraft"));
                    roots.Add(Path.Combine(d, "instance"));
                }
            }
            return roots;
        }

        List<string> ModFolders(List<string> gameDirs)
        {
            List<string> roots = GameRoots(gameDirs);
            List<string> folders = new List<string>();
            foreach (string r in roots)
            {
                string mods = Path.Combine(r, "mods");
                if (Directory.Exists(mods) && !folders.Exists(delegate(string x) { return string.Equals(x, mods, StringComparison.OrdinalIgnoreCase); }))
                    folders.Add(mods);
            }
            return folders;
        }

        List<string> OwnMods(string folder, int depth)
        {
            List<string> found = new List<string>();
            foreach (string d in SafeDirs(folder))
                if (Regex.IsMatch(Path.GetFileName(d), "^([a-z]+-)?mods$", RegexOptions.IgnoreCase)) found.Add(d);
                else if (depth < 4 && !Regex.IsMatch(Path.GetFileName(d), "^(java-runtimes|assets|natives.*|libraries|saves|logs|agents)$", RegexOptions.IgnoreCase)) found.AddRange(OwnMods(d, depth + 1));
            return found;
        }

        // Older Windows calls stop at 260 letters. With this in front of the path they do not.
        internal static string Long(string path)
        {
            return path.Length >= 248 && path.Length > 2 && path[1] == ':' ? "\\\\?\\" + path : path;
        }

        static string Short(string path) { return path.StartsWith("\\\\?\\") ? path.Substring(4) : path; }

        internal static void LongPaths()
        {
            AppContext.SetSwitch("Switch.System.IO.UseLegacyPathHandling", false);
            AppContext.SetSwitch("Switch.System.IO.BlockLongPaths", false);
        }

        List<object> Mods(List<string> gameDirs)
        {
            List<string> files = new List<string>();
            foreach (string folder in ModFolders(gameDirs)) files.AddRange(Programs(folder, 2, 4000, false));
            // These launchers keep mods in folders of their own, sorted by game version.
            foreach (string launcher in new string[] { ".feather", ".dawn" })
                foreach (string folder in OwnMods(Path.Combine(appData, launcher), 0))
                    foreach (string file in Programs(folder, 6, 2000, false)) if (!files.Contains(file)) files.Add(file);
            if (files.Count > 8000) { gaps.Add("Too many mod files; some were not checked."); files.RemoveRange(8000, files.Count - 8000); }
            // Some players have thousands. The open game and files named like a cheat come first, then the newest.
            List<string> now = new List<string>();
            lock (gameDirs) foreach (string g in gameDirs) if (g != "") now.Add(g.TrimEnd('\\') + "\\");
            Dictionary<string, long> rank = new Dictionary<string, long>(StringComparer.OrdinalIgnoreCase);
            foreach (string f in files)
            {
                long when = 0;
                try { when = File.GetLastWriteTimeUtc(Long(f)).Ticks; } catch (Exception) { }
                bool here = now.Exists(delegate(string g) { return f.StartsWith(g, StringComparison.OrdinalIgnoreCase); });
                rank[f] = here ? long.MaxValue : CheatNames.IsMatch(Path.GetFileName(f)) ? long.MaxValue - 1 : when;
            }
            files.Sort(delegate(string a, string b) { int c = rank[b].CompareTo(rank[a]); return c != 0 ? c : string.CompareOrdinal(a, b); });
            object[] read = new object[files.Count];
            lock (soFar) soFar["mods"] = delegate { return FirstMods(read); };
            int turn = -1, late = 0;
            Parallel.For(0, files.Count, new ParallelOptions { MaxDegreeOfParallelism = Threads }, delegate(int any)
            {
                int i = System.Threading.Interlocked.Increment(ref turn); // in our order, not in blocks
                string file = files[i];
                if (since.ElapsedMilliseconds > ModTime && rank[file] < long.MaxValue - 1) { System.Threading.Interlocked.Increment(ref late); return; }
                bool jar = file.EndsWith(".jar", StringComparison.OrdinalIgnoreCase) || file.EndsWith(".disabled", StringComparison.OrdinalIgnoreCase);
                try
                {
                    if (i == 5) Before("one mod");
                    if (!jar && !LooksLikeJar(file)) return;
                    Dictionary<string, object> d = ReadJar(file);
                    d["disguised"] = !jar;
                    d["hidden"] = (File.GetAttributes(Long(file)) & FileAttributes.Hidden) != 0;
                    read[i] = d;
                }
                catch (Exception e) { gaps.Add("Could not read " + Redact(file) + ": " + e.GetType().Name); }
            });
            if (late > 0) gaps.Add(late + " older mod files outside the open game were not looked at (out of time).");
            return FirstMods(read);
        }

        List<object> FirstMods(object[] read)
        {
            List<object> found = new List<object>();
            foreach (object d in read)
            {
                if (d == null) continue;
                if (found.Count >= 2000) { gaps.Add("Too many mod files; some were not checked."); break; }
                found.Add(d);
            }
            return found;
        }

        // These patterns are long, so they are prepared once and not for every file.
        readonly object patternLock = new object();
        Regex moduleNames, roomNames;
        Regex ModuleNames { get { lock (patternLock) return Modules.Length == 0 ? null : moduleNames ?? (moduleNames = new Regex(Modules, RegexOptions.IgnoreCase | RegexOptions.Compiled)); } }
        Regex RoomNames { get { lock (patternLock) return Rooms.Length == 0 ? null : roomNames ?? (roomNames = new Regex(Rooms, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled)); } }

        // Collects the folders of code that are named like the parts of a client. Each folder is looked at once.
        sealed class RoomList
        {
            readonly Regex wanted; readonly int most; readonly HashSet<string> seen = new HashSet<string>();
            public readonly List<string> Found = new List<string>();
            public RoomList(Regex wanted, int most) { this.wanted = wanted; this.most = most; }
            public void Add(string name)
            {
                int end = name.LastIndexOf('/');
                if (wanted == null || end < 1 || end > 160 || Found.Count >= most || seen.Count >= 60000) return;
                string folder = name.Substring(0, end);
                if (seen.Add(folder) && wanted.IsMatch(folder)) Found.Add(folder.ToLowerInvariant());
            }
        }

        Dictionary<string, object> ReadJar(string file) { return ReadMod(file, false, null, 0); }

        // "kept": the file is not in a mods folder, so it does not explain any code in the game. It can also be inside a zip, then its bytes are given.
        Dictionary<string, object> ReadMod(string file, bool kept, byte[] given, int givenLength)
        {
            string sha1;
            int classes = 0, scrambled = 0, lookalike = 0;
            // Traces of hidden clients: class names built from Greek or Cyrillic lookalike letters, and Prestige's own names.
            List<string> marks = new List<string>(), ids = new List<string>();
            Dictionary<string, bool> packages = new Dictionary<string, bool>();
            Dictionary<string, bool> modules = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
            Regex wanted = ModuleNames;
            RoomList rooms = new RoomList(RoomNames, 200);
            List<string> natives = new List<string>(), traits = new List<string>();
            DateTime newest = DateTime.MinValue;
            uint stamp = 0;
            int mixins = 0;
            Saved saved = new Saved();
            byte[] buffer = Zip.Borrow(65536), content = null;
            try
            {
            using (Stream s = given != null ? (Stream)new MemoryStream(given, 0, givenLength) : new FileStream(Long(file), FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 1 << 16, FileOptions.SequentialScan))
            {
                Stream whole = s;
                if (s.Length < 12 << 20) // one read of the disk serves both the fingerprint and the contents
                {
                    content = Zip.Borrow((int)s.Length);
                    int got = 0;
                    for (int n; got < content.Length && (n = s.Read(content, got, content.Length - got)) > 0; ) got += n;
                    whole = new MemoryStream(content, 0, got);
                }
                using (SHA1 h = SHA1.Create()) sha1 = BitConverter.ToString(h.ComputeHash(whole)).Replace("-", "").ToLowerInvariant();
                whole.Position = 0;
                try
                {
                    using (Zip zip = content != null ? new Zip(content, (int)whole.Length) : new Zip(whole, false))
                    {
                        if (!kept) jarPrints[file] = sha1;
                        ReadEntries(zip, ids, packages, 0, wanted, modules, saved, ref buffer, kept ? null : file, rooms);
                        foreach (ZipItem e in zip.Entries)
                        {
                            string name = e.Name;
                            bool code = name.EndsWith(".class", StringComparison.Ordinal);
                            if (e.Stamp > stamp) { stamp = e.Stamp; DateTime packed = e.Time.ToUniversalTime(); if (packed.Year > 2000 && packed > newest) newest = packed; }
                            if (!code && natives.Count < 10 && Regex.IsMatch(name, "\\.(dll|exe|bat|ps1|vbs)$", RegexOptions.IgnoreCase)) natives.Add(name.Length > 80 ? name.Substring(0, 80) : name);
                            if (code)
                            {
                                if ((codeClock.ElapsedMilliseconds > CodeTime || saved.Mixins == 0) && Traits.Length > 0 && e.Length < 60000 && mixins < 150 && traits.Count < 5 && e.FullName.IndexOf("mixin", StringComparison.OrdinalIgnoreCase) >= 0)
                                {
                                    mixins++;
                                    string trait = Searcher(Traits).Find(buffer, zip.Read(e, ref buffer));
                                    if (trait != "" && !traits.Contains(trait)) traits.Add(trait);
                                }
                                classes++;
                                int length = name.Length - 6, same = 0;
                                bool foreign = false;
                                for (int i = 0; i < length; i++)
                                {
                                    char c = name[i];
                                    if (c == 'I' || c == 'l' || c == '1') same++;
                                    if (c >= 0x370 && c <= 0x4FF) foreign = true; // Greek and Cyrillic
                                }
                                if (length <= 2 || length >= 4 && same == length) scrambled++;
                                if (foreign) lookalike++;
                                if (name == "CaTrust.class" && !marks.Contains("catrust")) marks.Add("catrust");
                            }
                            else if (e.Length < 200000 && !marks.Contains("prestige") && Regex.IsMatch(name, "\\.(json|toml|txt|properties|MF|cfg|pem|crt)$"))
                                if (zip.Text(e).IndexOf("prestigeclient", StringComparison.OrdinalIgnoreCase) >= 0) marks.Add("prestige");
                        }
                    }
                }
                catch (InvalidDataException) { notes.Add("Not a readable jar: " + Redact(file)); }
            }
            }
            finally { Zip.Return(content); Zip.Return(buffer); }
            Dictionary<string, object> d = new Dictionary<string, object>();
            d["path"] = Redact(file);
            d["sha1"] = sha1;
            try { d["size"] = given != null ? givenLength : new FileInfo(Long(file)).Length; } catch (IOException) { }
            d["ids"] = ids;
            d["packages"] = new List<string>(packages.Keys);
            d["modules"] = new List<string>(modules.Keys);
            d["rooms"] = rooms.Found;
            d["classes"] = classes;
            d["lookalike"] = lookalike;
            d["marks"] = marks;
            d["natives"] = natives;
            foreach (string t in saved.Traits) if (!traits.Contains(t)) traits.Add(t);
            d["traits"] = traits;
            d["does"] = Worth(saved); d["habits"] = saved.Habits;
            d["whole"] = new List<string>(saved.Whole.Keys);
            if (!kept && codeClock.ElapsedMilliseconds > CodeTime) System.Threading.Interlocked.Increment(ref codeLate);
            if (!kept) { jarFolders[file] = packages; jarNames[file] = saved.Names.ToArray(); }
            d["late"] = newest == DateTime.MinValue ? 0 : (int)Math.Max(0, (newest - File.GetLastWriteTimeUtc(Long(file))).TotalDays); // a file cannot be older than what is inside it
            d["scrambled"] = classes == 0 ? 0 : (double)scrambled / classes;
            return d;
        }

        void ReadEntries(Zip zip, List<string> ids, Dictionary<string, bool> packages, int level, Regex wanted, Dictionary<string, bool> modules, Saved saved, ref byte[] buffer, string jar, RoomList rooms, string nest = "")
        {
            NoteLibraries(jar, zip, nest);
            string folder = "";
            foreach (ZipItem e in zip.Entries)
            {
                if (e.FullName.EndsWith(".class", StringComparison.Ordinal))
                {
                    if (saved.Names.Count < 200000) saved.Names.Add(NameNumber(e.FullName, e.FullName.Length - 6));
                    CodeEntry(zip, e, saved, ref buffer);
                    if (wanted != null && modules.Count < 40 && e.Name.Length > 6)
                    {
                        int inner = e.Name.IndexOf('$');
                        string simple = e.Name.Substring(0, inner >= 0 && inner < e.Name.Length - 6 ? inner : e.Name.Length - 6);
                        if (wanted.IsMatch(simple)) modules[simple] = true;
                    }
                    // Files of one folder follow each other, so most folders only need one look.
                    int end = e.FullName.LastIndexOf('/');
                    if (end < 0 || end == folder.Length && string.CompareOrdinal(folder, 0, e.FullName, 0, end) == 0) continue;
                    folder = e.FullName.Substring(0, end);
                    rooms.Add(e.FullName);
                    string[] parts = e.FullName.Split('/');
                    int depth = Math.Min(parts.Length - 1, 3);
                    if (depth > 0 && packages.Count < 3000) packages[string.Join("/", parts, 0, depth)] = true;
                }
                else if (level < 2 && e.FullName.StartsWith("META-INF/", StringComparison.Ordinal) && e.FullName.EndsWith(".jar", StringComparison.Ordinal) && e.Length < 20000000)
                {
                    byte[] copy = Zip.Borrow((int)e.Length);
                    try
                    {
                        using (Zip nested = new Zip(copy, zip.Read(e, ref copy))) ReadEntries(nested, ids, packages, level + 1, wanted, modules, saved, ref buffer, jar, rooms, nest + e.FullName + "|");
                    }
                    finally { Zip.Return(copy); }
                }
                else if ((e.FullName == "fabric.mod.json" || e.FullName == "quilt.mod.json" || e.FullName == "META-INF/mods.toml") && e.Length < 200000)
                {
                    {
                        string text = zip.Text(e);
                        // Meteor addons register themselves with a "meteor" entry point.
                        if (Regex.IsMatch(text, "\"meteor\"\\s*:\\s*\\[") && ids.Count < 200) ids.Add("meteor-addon");
                        Match m = Regex.Match(text, "(?:\"id\"\\s*:\\s*\"|modId\\s*=\\s*\")([A-Za-z0-9_.-]{1,64})\"");
                        if (m.Success && ids.Count < 200) ids.Add(m.Groups[1].Value);
                    }
                }
            }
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

        // ---- other places cheats get parked, virtual machines, macro scripts ----

        // Only files named like a known cheat are sent, from folders people drop downloads into.
        public bool OtherDrives;

        List<string> Elsewhere()
        {
            List<string> result = new List<string>();
            if (Names.Length == 0) return result;
            Regex cheat = CheatNames;
            Stopwatch clock = Stopwatch.StartNew();
            int looked = 0;
            Stack<KeyValuePair<string, int>> folders = new Stack<KeyValuePair<string, int>>();
            // other drives go on the stack first, so they are searched after the user's own folders
            if (OtherDrives)
                foreach (DriveInfo drive in DriveInfo.GetDrives())
                    if (drive.DriveType == DriveType.Fixed && drive.IsReady && !profile.StartsWith(drive.Name, StringComparison.OrdinalIgnoreCase))
                        folders.Push(new KeyValuePair<string, int>(drive.Name, 0));
            foreach (string root in new string[] { Path.Combine(profile, "Desktop"), Path.Combine(profile, "OneDrive\\Desktop"),
                Path.Combine(profile, "Documents"), Path.Combine(localAppData, "Temp"), appData })
                folders.Push(new KeyValuePair<string, int>(root, 0));
            while (folders.Count > 0 && result.Count < 100 && looked < 40000 && clock.ElapsedMilliseconds < 6000)
            {
                KeyValuePair<string, int> folder = folders.Pop();
                try
                {
                    if (!Directory.Exists(folder.Key)) continue;
                    foreach (string file in Directory.EnumerateFiles(folder.Key))
                    {
                        if (++looked >= 40000) break;
                        string ext = Path.GetExtension(file).ToLowerInvariant();
                        if ((ext == ".jar" || ext == ".exe" || ext == ".dll" || ext == ".zip" || ext == ".rar" || ext == ".ahk") && cheat.IsMatch(Path.GetFileName(file)) && result.Count < 100)
                            result.Add(Redact(file));
                    }
                    if (folder.Value >= 3) continue;
                    foreach (string next in Directory.EnumerateDirectories(folder.Key))
                        if ((File.GetAttributes(next) & FileAttributes.ReparsePoint) == 0) folders.Push(new KeyValuePair<string, int>(next, folder.Value + 1));
                }
                catch (UnauthorizedAccessException) { }
                catch (IOException) { }
            }
            return result;
        }

        // A scan run inside a virtual machine sees a clean computer instead of the one being played on.
        string VirtualMachine()
        {
            try
            {
                using (ManagementObjectSearcher q = new ManagementObjectSearcher("SELECT Manufacturer, Model FROM Win32_ComputerSystem"))
                    foreach (ManagementObject o in q.Get())
                        using (o)
                        {
                            string name = o["Manufacturer"] + " " + o["Model"];
                            if (Regex.IsMatch(name, "vmware|virtualbox|innotek|qemu|parallels|\\bkvm\\b|xen|Microsoft Corporation Virtual Machine", RegexOptions.IgnoreCase)) return name;
                        }
            }
            catch (Exception e) { notes.Add("Could not check for a virtual machine: " + e.GetType().Name); }
            return "";
        }

        // Running AutoHotkey scripts: only the script's file name.
        List<string> Macros()
        {
            List<string> result = new List<string>();
            try
            {
                using (ManagementObjectSearcher q = new ManagementObjectSearcher("SELECT CommandLine FROM Win32_Process WHERE Name LIKE 'AutoHotkey%'"))
                    foreach (ManagementObject o in q.Get())
                        using (o)
                        {
                            Match m = Regex.Match(o["CommandLine"] as string ?? "", "([^\\\\/\"]+\\.ahk)\\b", RegexOptions.IgnoreCase);
                            if (result.Count < 10) result.Add(m.Success ? Redact(m.Groups[1].Value) : "(script name not shown)");
                        }
            }
            catch (Exception e) { notes.Add("Could not check macro scripts: " + e.GetType().Name); }
            return result;
        }

        // ---- PowerShell and log wiping ----

        // Typed commands can hold passwords, so no line ever leaves the PC: only which rule or cheat name matched.
        List<object> PowerShell(bool includeSystem)
        {
            List<object> result = new List<object>();
            Dictionary<string, bool> seen = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
            List<Regex> rules = new List<Regex>();
            foreach (string rule in Commands) rules.Add(new Regex(rule, RegexOptions.IgnoreCase));
            Regex cheat = Names.Length == 0 ? null : CheatNames;
            try
            {
                string folder = Path.Combine(appData, "Microsoft\\Windows\\PowerShell\\PSReadLine");
                if (Directory.Exists(folder))
                    foreach (string file in Directory.GetFiles(folder, "*_history.txt"))
                        using (FileStream stream = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                        {
                            if (stream.Length > 1000000) stream.Seek(-1000000, SeekOrigin.End); // the newest part
                            using (StreamReader reader = new StreamReader(stream))
                            {
                                string line;
                                while ((line = reader.ReadLine()) != null) CommandLine("PowerShell history", line, rules, cheat, result, seen);
                            }
                        }
            }
            catch (Exception e) { notes.Add("Could not read PowerShell history: " + e.GetType().Name); }
            foreach (string place in new string[] { "Documents\\WindowsPowerShell", "Documents\\PowerShell", "OneDrive\\Documents\\WindowsPowerShell", "OneDrive\\Documents\\PowerShell" })
                Try("PowerShell start-up files", delegate
                {
                    string own = Path.Combine(profile, place);
                    if (Directory.Exists(own))
                        foreach (string file in Directory.GetFiles(own, "*profile.ps1"))
                            foreach (string text in File.ReadAllLines(file)) CommandLine("PowerShell start-up file", text, rules, null, result, seen);
                });
            if (!includeSystem) return result;
            Try("the Run box", delegate
            {
                using (RegistryKey k = Registry.CurrentUser.OpenSubKey("Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\RunMRU"))
                    if (k != null) foreach (string v in k.GetValueNames()) CommandLine("Run box", Convert.ToString(k.GetValue(v)), rules, cheat, result, seen);
            });
            Try("the Explorer address bar", delegate
            {
                using (RegistryKey k = Registry.CurrentUser.OpenSubKey("Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\TypedPaths"))
                    if (k != null) foreach (string v in k.GetValueNames()) CommandLine("Explorer address bar", Convert.ToString(k.GetValue(v)), rules, cheat, result, seen);
            });
            Events("Microsoft-Windows-PowerShell/Operational", "EventID=4104", 14, 600, delegate(EventRecord r, long time)
            {
                // Only short ones: long scripts belong to programs, and cleaning tools mention the same places.
                if (r.Properties.Count > 2 && Convert.ToString(r.Properties[2].Value).Length < 400) CommandLine("PowerShell log", Convert.ToString(r.Properties[2].Value), rules, null, result, seen);
            });
            try
            {
                using (ManagementObjectSearcher q = new ManagementObjectSearcher("SELECT CommandLine FROM Win32_Process WHERE Name = 'powershell.exe' OR Name = 'pwsh.exe' OR Name = 'cmd.exe'"))
                    foreach (ManagementObject o in q.Get())
                        using (o) CommandLine("open command window", o["CommandLine"] as string, rules, cheat, result, seen);
            }
            catch (Exception e) { notes.Add("Could not check open command windows: " + e.GetType().Name); }
            try
            {
                // Windows writes event 104 whenever a log is wiped. Only the log's name is kept.
                EventLogQuery query = new EventLogQuery("System", PathType.LogName,
                    "*[System[Provider[@Name='Microsoft-Windows-Eventlog'] and (EventID=104) and TimeCreated[timediff(@SystemTime) <= 1209600000]]]");
                query.ReverseDirection = true;
                using (EventLogReader reader = new EventLogReader(query))
                    for (int i = 0; i < 20; i++)
                        using (EventRecord record = reader.ReadEvent())
                        {
                            if (record == null) break;
                            if (record.Properties.Count < 3 || !record.TimeCreated.HasValue) continue;
                            Dictionary<string, object> d = new Dictionary<string, object>();
                            d["where"] = "Windows event log";
                            d["cleared"] = Convert.ToString(record.Properties[2].Value);
                            d["time"] = Millis(record.TimeCreated.Value.ToUniversalTime());
                            result.Add(d);
                        }
            }
            catch (Exception e) { notes.Add("Could not check for wiped logs: " + e.GetType().Name); }
            return result;
        }

        void CommandLine(string where, string line, List<Regex> rules, Regex cheat, List<object> result, Dictionary<string, bool> seen)
        {
            if (string.IsNullOrEmpty(line)) return;
            if (line.Length > 2000) line = line.Substring(0, 2000);
            foreach (Regex rule in rules)
                if (rule.IsMatch(line)) Found(where, "rule", rule.ToString(), result, seen);
            foreach (string domain in Domains)
                if (Regex.IsMatch(line, "(?<![a-z0-9-])" + Regex.Escape(domain) + "(?![a-z0-9.-])", RegexOptions.IgnoreCase))
                    Found(where, "site", domain, result, seen);
            if (cheat != null)
                foreach (string word in line.Split(new char[] { ' ', '\t', '"', '\'', '\\', '/', '=', ';', '(', ')', ',', '|' }, StringSplitOptions.RemoveEmptyEntries))
                    if (word.Length >= 4 && word.Length <= 100 && cheat.IsMatch(word) && !Array.Exists(Domains, d => word.IndexOf(d, StringComparison.OrdinalIgnoreCase) >= 0)) Found(where, "name", Redact(word), result, seen);
        }

        static void Found(string where, string kind, string value, List<object> result, Dictionary<string, bool> seen)
        {
            string key = where + "|" + kind + "|" + value;
            if (result.Count >= 60 || seen.ContainsKey(key)) return;
            seen[key] = true;
            Dictionary<string, object> d = new Dictionary<string, object>();
            d["where"] = where;
            d[kind] = value;
            result.Add(d);
        }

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
                List<int[]> next = new List<int[]> { new int[256] };
                List<List<int>> ends = new List<List<int>> { new List<int>() };
                for (int n = 0; n < needles.Length; n++)
                    foreach (byte[] word in new byte[][] { Encoding.ASCII.GetBytes(needles[n]), Encoding.Unicode.GetBytes(needles[n]) })
                    {
                        int state = 0;
                        foreach (byte c in word)
                        {
                            if (next[state][c] == 0) { next[state][c] = next.Count; next.Add(new int[256]); ends.Add(new List<int>()); }
                            state = next[state][c];
                        }
                        ends[state].Add(n);
                    }
                int[] table = new int[next.Count * 256];
                int[] fail = new int[next.Count];
                Queue<int> queue = new Queue<int>();
                for (int c = 0; c < 256; c++) { table[c] = next[0][c]; if (next[0][c] != 0) queue.Enqueue(next[0][c]); }
                while (queue.Count > 0)
                {
                    int state = queue.Dequeue();
                    ends[state].AddRange(ends[fail[state]]);
                    for (int c = 0; c < 256; c++)
                    {
                        int child = next[state][c];
                        if (child == 0) { table[state * 256 + c] = table[fail[state] * 256 + c]; continue; }
                        table[state * 256 + c] = child;
                        fail[child] = table[fail[state] * 256 + c];
                        queue.Enqueue(child);
                    }
                }
                bool[] has = new bool[next.Count];
                for (int i = 0; i < next.Count; i++) has[i] = ends[i].Count > 0;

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
                    int count = (int)read.ToInt64(), state = 0;
                    System.Threading.Interlocked.Add(ref readTotal, count);
                    for (int i = 0; i < count; i++)
                    {
                        state = table[(state << 8) | buffer[i]];
                        if (has[state]) foreach (int n in ends[state]) seen[n] = true;
                    }
                    return buffer;
                }, delegate(byte[] buffer) { });
                if (timer.ElapsedMilliseconds > limit) gaps.Add("Memory check stopped early (took too long).");
                if (readTotal == 0) gaps.Add("Memory check read nothing.");
                for (int n = 0; n < needles.Length; n++) if (seen[n]) hits.Add(needles[n]);
            }
            finally { CloseHandle(h); }
            return hits;
        }

        // ---- injection ----
        [DllImport("kernel32.dll")] static extern IntPtr OpenThread(uint access, bool inherit, int id);
        [DllImport("ntdll.dll")] static extern int NtQueryInformationThread(IntPtr thread, int infoClass, out IntPtr info, int length, IntPtr returned);
        [DllImport("wintrust.dll", CharSet = CharSet.Unicode)] static extern int WinVerifyTrust(IntPtr window, ref Guid action, ref TrustData data);

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        struct TrustFile { public int Size; [MarshalAs(UnmanagedType.LPWStr)] public string Path; public IntPtr File, Subject; }
        [StructLayout(LayoutKind.Sequential)]
        struct TrustData
        {
            public int Size; public IntPtr Policy, Sip; public int Ui, Revocation, Union; public IntPtr Info;
            public int State; public IntPtr StateData, Url; public int Flags, Context; public IntPtr Settings;
        }

        static readonly System.Collections.Concurrent.ConcurrentDictionary<string, bool> signed = new System.Collections.Concurrent.ConcurrentDictionary<string, bool>(StringComparer.OrdinalIgnoreCase);

        // Several checks ask about the same files, so the answer is kept for the length of the scan.
        static bool IsSigned(string path)
        {
            return signed.GetOrAdd(path, delegate(string p)
            {
                if (HasSignature(p)) return true;
                try { return InCatalog(p); } catch (Exception) { return false; }
            });
        }

        static bool HasSignature(string path)
        {
            TrustFile file = new TrustFile();
            file.Size = Marshal.SizeOf(typeof(TrustFile));
            file.Path = path;
            IntPtr p = Marshal.AllocHGlobal(file.Size);
            try
            {
                Marshal.StructureToPtr(file, p, false);
                TrustData data = new TrustData();
                data.Size = Marshal.SizeOf(typeof(TrustData));
                data.Ui = 2;           // no windows
                data.Union = 1;        // a file
                data.Info = p;
                data.Flags = 0x1000;   // cached certificates only, no network
                Guid action = new Guid("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");
                return WinVerifyTrust(new IntPtr(-1), ref action, ref data) == 0;
            }
            finally { Marshal.DestroyStructure(p, typeof(TrustFile)); Marshal.FreeHGlobal(p); }
        }

        // DLLs outside Windows that have no valid signature, or whose file has been removed since loading.
        List<string> Unsigned(List<string> redacted, int pid)
        {
            List<string> result = new List<string>();
            string windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            try
            {
                using (Process p = Process.GetProcessById(pid))
                    foreach (ProcessModule m in p.Modules)
                    {
                        string f = m.FileName;
                        if (result.Count >= 200 || !f.EndsWith(".dll", StringComparison.OrdinalIgnoreCase) || f.StartsWith(windows, StringComparison.OrdinalIgnoreCase)) continue;
                        if (!File.Exists(f) || !IsSigned(f)) { result.Add(Redact(f)); looseLibraries[f] = Redact(f); }
                    }
            }
            catch (Exception e) { gaps.Add("Could not check DLL signatures: " + e.GetType().Name); }
            return result;
        }

        // Code that was loaded without Windows' loader: a program image, or a thread, inside plain private memory.
        // A library the game still has loaded although its file is no longer there.
        List<string> Gone(int pid)
        {
            List<string> gone = new List<string>();
            try
            {
                using (Process p = Process.GetProcessById(pid))
                    foreach (ProcessModule m in p.Modules)
                        if (gone.Count < 20 && m.FileName.EndsWith(".dll", StringComparison.OrdinalIgnoreCase) && !File.Exists(m.FileName)) gone.Add(Redact(m.FileName));
            }
            catch (Exception e) { gaps.Add("Could not check the game's libraries on disk: " + e.GetType().Name); }
            return gone;
        }

        // ---- changed code in the running game ----
        // Compares the code of a few libraries in memory with their files on disk. A hook shows up as a difference.
        static readonly string[] Compared = { "jvm.dll", "java.dll", "lwjgl.dll", "lwjgl_opengl.dll", "lwjgl_vulkan.dll", "glfw.dll", "opengl32.dll", "vulkan-1.dll", "gdi32.dll", "gdi32full.dll", "user32.dll", "win32u.dll", "kernel32.dll", "kernelbase.dll", "ntdll.dll", "ws2_32.dll" };

        sealed class Span { public long Start, End; public string Path; }

        List<object> Hooks(int pid, Dictionary<string, object> d)
        {
            List<object> result = new List<object>(), blanked = new List<object>(), putBack = new List<object>(), asleep = new List<object>();
            IntPtr h = OpenProcess(0x0400 | 0x0010, false, pid);
            if (h == IntPtr.Zero) { gaps.Add("Could not compare the game's code."); return result; }
            try { Blanked(h, blanked); Asleep(h, asleep); }
            catch (Exception e) { lock (notes) notes.Add("Could not look for blanked memory: " + e.GetType().Name); }
            d["blanked"] = blanked; d["putBack"] = putBack; d["asleep"] = asleep;
            try
            {
                List<Span> loaded = new List<Span>();
                using (Process p = Process.GetProcessById(pid))
                    foreach (ProcessModule m in p.Modules)
                    {
                        Span s = new Span();
                        s.Start = m.BaseAddress.ToInt64(); s.End = s.Start + m.ModuleMemorySize; s.Path = m.FileName;
                        loaded.Add(s);
                    }
                foreach (Span m in loaded)
                {
                    string name = Path.GetFileName(m.Path).ToLowerInvariant();
                    if (Array.IndexOf(Compared, name) < 0 || !File.Exists(m.Path)) continue;
                    try { Compare(h, m, name, loaded, result, putBack); }
                    catch (Exception e) { gaps.Add("Could not compare " + name + ": " + e.GetType().Name); }
                }
            }
            catch (Exception e) { gaps.Add("Could not compare the game's code: " + e.GetType().Name); }
            finally { CloseHandle(h); }
            return result;
        }

        void Compare(IntPtr h, Span m, string name, List<Span> loaded, List<object> result, List<object> putBack)
        {
            byte[] f;
            using (FileStream s = new FileStream(m.Path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
            {
                if (s.Length > 64 * 1024 * 1024) return;
                f = new byte[s.Length];
                int got = 0, n;
                while (got < f.Length && (n = s.Read(f, got, f.Length - got)) > 0) got += n;
            }
            int pe = BitConverter.ToInt32(f, 0x3C), count = BitConverter.ToUInt16(f, pe + 6), opt = pe + 24;
            if (BitConverter.ToUInt16(f, opt) != 0x20B) return; // 64-bit only
            int table = opt + BitConverter.ToUInt16(f, pe + 20);

            // The game may still hold an older copy after an update replaced the file: then nothing can be compared.
            byte[] head = new byte[4096];
            IntPtr read;
            if (!ReadProcessMemory(h, new IntPtr(m.Start), head, new IntPtr(head.Length), out read)) return;
            if (pe + 12 > head.Length || BitConverter.ToInt32(head, pe + 8) != BitConverter.ToInt32(f, pe + 8))
            {
                notes.Add(name + " in the game is a different version than its file, so it was not compared.");
                return;
            }

            // Places Windows itself rewrites when it loads the file.
            Dictionary<int, bool> moved = new Dictionary<int, bool>();
            int reloc = Offset(f, table, count, BitConverter.ToInt32(f, opt + 112 + 5 * 8)), relocEnd = reloc + BitConverter.ToInt32(f, opt + 112 + 5 * 8 + 4);
            while (reloc > 0 && reloc + 8 <= relocEnd && reloc + 8 <= f.Length)
            {
                int page = BitConverter.ToInt32(f, reloc), block = BitConverter.ToInt32(f, reloc + 4);
                if (block < 8) break;
                for (int i = reloc + 8; i + 2 <= reloc + block && i + 2 <= f.Length; i += 2)
                {
                    int entry = BitConverter.ToUInt16(f, i);
                    if (entry >> 12 == 10) for (int k = 0; k < 8; k++) moved[page + (entry & 0xFFF) + k] = true;
                }
                reloc += block;
            }

            SortedList<int, string> exports = null;
            int reported = 0;
            List<string> restored = new List<string>();
            for (int i = 0; i < count; i++)
            {
                int section = table + i * 40;
                if ((BitConverter.ToUInt32(f, section + 36) & 0x20000000) == 0) continue; // not code
                if (Encoding.ASCII.GetString(f, section, 5) == "fothk") continue; // Windows 11 fills this one in itself
                int rva = BitConverter.ToInt32(f, section + 12), raw = BitConverter.ToInt32(f, section + 20);
                int size = Math.Min(BitConverter.ToInt32(f, section + 8), BitConverter.ToInt32(f, section + 16));
                if (size <= 0 || raw + size > f.Length) continue;
                byte[] live = new byte[size];
                if (!ReadProcessMemory(h, new IntPtr(m.Start + rva), live, new IntPtr(size), out read) || read.ToInt64() != size) { gaps.Add("Could not read all of " + name + "."); continue; }
                PutBack(h, m.Start, live, f, rva, raw, moved, delegate(int at) { if (exports == null) exports = Exports(f, table, count, opt); return Near(exports, at + 63); }, restored);
                if (restored.Count > 0 && putBack.Count < 20) { Dictionary<string, object> w = new Dictionary<string, object>(); w["dll"] = name; w["pages"] = restored.Count; w["at"] = restored[0]; putBack.Add(w); restored.Clear(); }
                for (int at = 0; at < size; at++)
                {
                    if (live[at] == f[raw + at] || moved.ContainsKey(rva + at)) continue;
                    if (++reported > 12) return;
                    if (exports == null) exports = Exports(f, table, count, opt);
                    // The jump may start a byte or two earlier, where old and new code happen to be equal.
                    string to = "";
                    for (int back = 0; back < 3 && to == "" && back <= at; back++) to = Target(h, m.Start + rva + at - back, loaded);
                    Dictionary<string, object> d = new Dictionary<string, object>();
                    d["dll"] = name;
                    d["at"] = Near(exports, rva + at);
                    d["to"] = to;
                    result.Add(d);
                    int same = 0; // one hook is one finding
                    while (at + 1 < size && same < 16) { at++; same = live[at] == f[raw + at] ? same + 1 : 0; }
                }
            }
        }

        static int Offset(byte[] f, int table, int count, int rva)
        {
            if (rva <= 0) return 0;
            for (int i = 0; i < count; i++)
            {
                int s = table + i * 40, start = BitConverter.ToInt32(f, s + 12), size = BitConverter.ToInt32(f, s + 16);
                if (rva >= start && rva < start + size) return rva - start + BitConverter.ToInt32(f, s + 20);
            }
            return 0;
        }

        static SortedList<int, string> Exports(byte[] f, int table, int count, int opt)
        {
            SortedList<int, string> result = new SortedList<int, string>();
            int e = Offset(f, table, count, BitConverter.ToInt32(f, opt + 112));
            if (e == 0) return result;
            int n = BitConverter.ToInt32(f, e + 24), functions = Offset(f, table, count, BitConverter.ToInt32(f, e + 28));
            int names = Offset(f, table, count, BitConverter.ToInt32(f, e + 32)), order = Offset(f, table, count, BitConverter.ToInt32(f, e + 36));
            for (int i = 0; i < n && i < 20000; i++)
            {
                int text = Offset(f, table, count, BitConverter.ToInt32(f, names + i * 4)), end = text;
                while (end < f.Length && f[end] != 0 && end - text < 100) end++;
                result[BitConverter.ToInt32(f, functions + BitConverter.ToUInt16(f, order + i * 2) * 4)] = Encoding.ASCII.GetString(f, text, end - text);
            }
            return result;
        }

        static string Near(SortedList<int, string> exports, int rva)
        {
            int best = -1;
            foreach (int start in exports.Keys) { if (start > rva) break; best = start; }
            return best >= 0 && rva - best < 64 ? exports[best] : "+0x" + rva.ToString("x");
        }

        // Follows the jump a hook makes. Returns the library it ends in, "hidden" for memory no file belongs to, or "" when it is not a jump.
        string Target(IntPtr h, long at, List<Span> loaded)
        {
            byte[] b = new byte[16];
            IntPtr read;
            for (int hop = 0; hop < 5; hop++)
            {
                if (!ReadProcessMemory(h, new IntPtr(at), b, new IntPtr(b.Length), out read)) return "";
                long next;
                if (b[0] == 0xE9) next = at + 5 + BitConverter.ToInt32(b, 1);
                else if (b[0] == 0xEB) next = at + 2 + (sbyte)b[1];
                else if (b[0] == 0xFF && b[1] == 0x25)
                {
                    byte[] slot = new byte[8];
                    if (!ReadProcessMemory(h, new IntPtr(at + 6 + BitConverter.ToInt32(b, 2)), slot, new IntPtr(8), out read)) return "";
                    next = BitConverter.ToInt64(slot, 0);
                }
                else if ((b[0] == 0x48 || b[0] == 0x49) && b[1] >= 0xB8 && b[1] <= 0xBF) next = BitConverter.ToInt64(b, 2);
                else
                {
                    MBI info;
                    // Only runnable memory counts as hidden code; anything else was not a real jump.
                    return hop > 0 && VirtualQueryEx(h, new IntPtr(at), out info, new IntPtr(Marshal.SizeOf(typeof(MBI)))) != IntPtr.Zero
                        && info.State == 0x1000 && info.Type != 0x1000000 && (info.Protect & 0xF0) != 0 ? "hidden" : "";
                }
                foreach (Span s in loaded) if (next >= s.Start && next < s.End && !(at >= s.Start && at < s.End)) return Redact(s.Path);
                at = next;
            }
            return "";
        }

        // Runnable memory that belongs to no file is normal for Java, but Java's never holds the text of a compiled program.
        static readonly string[] ProgramText = { "JNI_GetCreatedJavaVMs", "This program cannot be run in DOS mode", "api-ms-win-crt-", ".?AV", "library\\core\\src\\", "library/core/src/", "/rustc/", "\\.cargo\\registry\\" };
        // What such a program works with. These say more about it, and are never enough alone.
        static readonly string[] ProgramUse = { "net/minecraft/", "GetAsyncKeyState", "SendInput", "mouse_event", "SwapBuffers", "ImGui", "JNI_OnLoad" };

        void HiddenPrograms(IntPtr h, List<string> found)
        {
            Dictionary<long, List<MBI>> areas = new Dictionary<long, List<MBI>>();
            Dictionary<long, bool> runnable = new Dictionary<long, bool>();
            IntPtr size = new IntPtr(Marshal.SizeOf(typeof(MBI)));
            long address = 0;
            MBI info;
            while (VirtualQueryEx(h, new IntPtr(address), out info, size) != IntPtr.Zero)
            {
                long start = info.BaseAddress.ToInt64(), length = info.RegionSize.ToInt64(), owner = info.AllocationBase.ToInt64();
                if (info.State == 0x1000 && info.Type != 0x1000000 && (info.Protect & 0x101) == 0)
                {
                    if (!areas.ContainsKey(owner)) areas[owner] = new List<MBI>();
                    areas[owner].Add(info);
                    if ((info.Protect & 0xF0) != 0) runnable[owner] = true;
                }
                if (length <= 0 || start + length <= address) break;
                address = start + length;
            }
            byte[] buffer = new byte[1024 * 1024];
            Encoding plain = Encoding.GetEncoding(28591);
            long total = 0;
            foreach (long owner in runnable.Keys)
            {
                List<string> seen = new List<string>(), uses = new List<string>();
                long mine = 0;
                foreach (MBI part in areas[owner])
                    for (long off = 0; off < part.RegionSize.ToInt64() && mine < 64L << 20 && total < 512L << 20; off += buffer.Length - 64)
                    {
                        int want = (int)Math.Min(buffer.Length, part.RegionSize.ToInt64() - off);
                        mine += want; total += want;
                        IntPtr read;
                        if (!ReadProcessMemory(h, new IntPtr(part.BaseAddress.ToInt64() + off), buffer, new IntPtr(want), out read)) continue;
                        string text = plain.GetString(buffer, 0, (int)read.ToInt64());
                        foreach (string mark in ProgramText)
                            if (!seen.Contains(mark) && text.IndexOf(mark, StringComparison.Ordinal) >= 0) seen.Add(mark);
                        foreach (string mark in ProgramUse)
                            if (!uses.Contains(mark) && text.IndexOf(mark, StringComparison.Ordinal) >= 0) uses.Add(mark);
                    }
                if (seen.Count > 0) seen.AddRange(uses);
                if (seen.Count > 0 && found.Count < 20) found.Add("Hidden program at 0x" + owner.ToString("x") + " (" + string.Join(", ", seen.ToArray()) + ")");
            }
        }

        List<string> Injection(int pid)
        {
            List<string> found = new List<string>();
            IntPtr h = OpenProcess(0x0400 | 0x0010, false, pid);
            if (h == IntPtr.Zero) { gaps.Add("Could not look for injected code."); return found; }
            try
            {
                IntPtr size = new IntPtr(Marshal.SizeOf(typeof(MBI)));
                byte[] head = new byte[4096];
                long address = 0;
                int images = 0;
                MBI info;
                while (VirtualQueryEx(h, new IntPtr(address), out info, size) != IntPtr.Zero)
                {
                    long start = info.BaseAddress.ToInt64(), length = info.RegionSize.ToInt64();
                    if (info.State == 0x1000 && info.Type == 0x20000 && info.BaseAddress == info.AllocationBase && (info.Protect & 0x101) == 0)
                    {
                        IntPtr read;
                        if (ReadProcessMemory(h, info.BaseAddress, head, new IntPtr(Math.Min(4096, length)), out read) && read.ToInt64() >= 1024 && head[0] == 'M' && head[1] == 'Z')
                        {
                            int pe = BitConverter.ToInt32(head, 0x3C);
                            if (pe > 0 && pe < read.ToInt64() - 4 && head[pe] == 'P' && head[pe + 1] == 'E' && head[pe + 2] == 0 && head[pe + 3] == 0 && ++images <= 10)
                                found.Add("Hidden program image at 0x" + start.ToString("x"));
                        }
                    }
                    if (length <= 0 || start + length <= address) break;
                    address = start + length;
                }
                HiddenPrograms(h, found);
                using (Process p = Process.GetProcessById(pid))
                {
                    int rogue = 0;
                    foreach (ProcessThread t in p.Threads)
                    {
                        IntPtr th = OpenThread(0x0040, false, t.Id);
                        if (th == IntPtr.Zero) continue;
                        IntPtr entry;
                        if (NtQueryInformationThread(th, 9, out entry, IntPtr.Size, IntPtr.Zero) == 0 && entry != IntPtr.Zero
                            && VirtualQueryEx(h, entry, out info, size) != IntPtr.Zero && info.State == 0x1000 && info.Type != 0x1000000 && ++rogue <= 10)
                            found.Add("Thread running from hidden code at 0x" + entry.ToInt64().ToString("x"));
                        CloseHandle(th);
                    }
                }
            }
            catch (Exception e) { gaps.Add("Injection check failed: " + e.GetType().Name); }
            finally { CloseHandle(h); }
            return found;
        }

        // A mods folder that changed while the game was open is how "self destruct" clients hide.
        List<string> ChangedSinceStart(int pid, List<string> gameDirs)
        {
            List<string> changed = new List<string>();
            try
            {
                DateTime started;
                using (Process p = Process.GetProcessById(pid)) started = p.StartTime.ToUniversalTime().AddMinutes(1);
                foreach (string folder in ModFolders(gameDirs))
                {
                    bool touched = Directory.GetLastWriteTimeUtc(folder) > started;
                    // Launchers and some mods write their own folders and index files here; that also moves the folder time.
                    foreach (FileSystemInfo other in new DirectoryInfo(folder).GetFileSystemInfos())
                        if (other.LastWriteTimeUtc > started && other.Name.StartsWith(".")) touched = false;
                    foreach (string f in Directory.GetFiles(folder, "*.jar"))
                        if (File.GetLastWriteTimeUtc(f) > started || File.GetCreationTimeUtc(f) > started) touched = true; // a swapped file can keep its old date
                    if (touched) changed.Add(Redact(folder));
                }
            }
            catch (Exception e) { notes.Add("Could not compare mod folder times: " + e.GetType().Name); }
            return changed;
        }

        List<string> EnvAgents()
        {
            List<string> found = new List<string>();
            foreach (string name in new string[] { "JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS", "JDK_JAVA_OPTIONS" })
                foreach (EnvironmentVariableTarget target in new EnvironmentVariableTarget[] { EnvironmentVariableTarget.User, EnvironmentVariableTarget.Machine })
                {
                    string v = Environment.GetEnvironmentVariable(name, target);
                    if (v == null) continue;
                    foreach (Match a in Regex.Matches(v, "-(?:javaagent|agentpath|agentlib):([^\\s\"=]+)"))
                        found.Add(name + ": " + Redact(a.Groups[1].Value));
                }
            return found;
        }

        // ---- traces ----

        // A whole deleted folder keeps its files inside the bin; look a few levels down for program files.
        void DeletedInside(string stored, string original, byte[] record, List<string> result)
        {
            Stack<KeyValuePair<string, int>> folders = new Stack<KeyValuePair<string, int>>();
            folders.Push(new KeyValuePair<string, int>(stored, 0));
            while (folders.Count > 0 && result.Count < 3000)
            {
                KeyValuePair<string, int> folder = folders.Pop();
                try
                {
                    foreach (string file in Directory.GetFiles(folder.Key))
                    {
                        if (!Regex.IsMatch(file, "\\.(exe|jar)$", RegexOptions.IgnoreCase) || result.Count >= 3000) continue;
                        string name = Redact(original + file.Substring(stored.Length));
                        result.Add(name);
                        Dictionary<string, object> d = new Dictionary<string, object>();
                        d["path"] = name;
                        d["time"] = Millis(DateTime.FromFileTimeUtc(BitConverter.ToInt64(record, 16)));
                        lock (deletedAt) deletedAt.Add(d);
                    }
                    if (folder.Value < 4)
                        foreach (string next in Directory.GetDirectories(folder.Key))
                            if ((File.GetAttributes(next) & FileAttributes.ReparsePoint) == 0) folders.Push(new KeyValuePair<string, int>(next, folder.Value + 1));
                }
                catch (Exception e) { notes.Add("Could not look inside a deleted folder: " + e.GetType().Name); }
            }
        }

        List<string> Executed()
        {
            Dictionary<string, bool> seen = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
            try
            {
                using (RegistryKey root = Registry.CurrentUser.OpenSubKey("Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\UserAssist"))
                    if (root != null)
                        foreach (string g in root.GetSubKeyNames())
                            using (RegistryKey count = root.OpenSubKey(g + "\\Count"))
                                if (count != null)
                                    foreach (string n in count.GetValueNames())
                                    {
                                        Keep(seen, Rot13(n));
                                        byte[] b = count.GetValue(n) as byte[];
                                        if (b != null && b.Length >= 68) Ran(Rot13(n), Filetime(b, 60), BitConverter.ToInt32(b, 4));
                                    }
                using (RegistryKey store = Registry.CurrentUser.OpenSubKey("Software\\Microsoft\\Windows NT\\CurrentVersion\\AppCompatFlags\\Compatibility Assistant\\Store"))
                    if (store != null)
                        foreach (string n in store.GetValueNames()) Keep(seen, n);
                using (RegistryKey mui = Registry.CurrentUser.OpenSubKey("Software\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\Shell\\MuiCache"))
                    if (mui != null)
                        foreach (string n in mui.GetValueNames())
                            if (n.EndsWith(".FriendlyAppName", StringComparison.OrdinalIgnoreCase)) Keep(seen, n.Substring(0, n.Length - ".FriendlyAppName".Length));
            }
            catch (Exception e) { notes.Add("Program history check failed: " + e.GetType().Name); }
            try
            {
                // Windows' own record of recently run programs (Background Activity Moderator).
                string sid = System.Security.Principal.WindowsIdentity.GetCurrent().User.Value;
                using (RegistryKey bam = Registry.LocalMachine.OpenSubKey("SYSTEM\\CurrentControlSet\\Services\\bam\\State\\UserSettings\\" + sid))
                    if (bam != null)
                        foreach (string n in bam.GetValueNames())
                            Keep(seen, n); // no time: it is not clear if that one is the start or the end
            }
            catch (System.Security.SecurityException) { notes.Add("Windows did not allow reading the recent program record."); }
            try
            {
                // Windows 11 also writes programs that were started to a text file.
                string list = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "appcompat\\pca\\PcaAppLaunchDic.txt");
                if (File.Exists(list))
                    using (FileStream s = new FileStream(list, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                    using (StreamReader r = new StreamReader(s))
                    {
                        string line;
                        while ((line = r.ReadLine()) != null)
                        {
                            string[] part = line.Split('|');
                            Keep(seen, part[0]);
                            DateTime at;
                            if (part.Length > 1 && DateTime.TryParse(part[1], System.Globalization.CultureInfo.InvariantCulture, System.Globalization.DateTimeStyles.AssumeUniversal | System.Globalization.DateTimeStyles.AdjustToUniversal, out at)) Ran(part[0], at, 0);
                        }
                    }
            }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { } // not every PC lets a normal user read it
            return new List<string>(seen.Keys);
        }

        // When Windows last saw a program start, and how often. Same files as the list of programs that were run.
        readonly Dictionary<string, object[]> ran = new Dictionary<string, object[]>(StringComparer.OrdinalIgnoreCase);

        static DateTime Filetime(byte[] b, int at)
        {
            long t = BitConverter.ToInt64(b, at);
            return t > 0 && t < 2650467743999999999L ? DateTime.FromFileTimeUtc(t) : DateTime.MinValue;
        }

        void Ran(string path, DateTime time, int count)
        {
            if (time < DateTime.UtcNow.AddDays(-365) || time > DateTime.UtcNow.AddDays(1)) return;
            if (!path.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) && !path.EndsWith(".jar", StringComparison.OrdinalIgnoreCase)) return;
            object[] old;
            if (!ran.TryGetValue(path, out old)) ran[path] = new object[] { time, count };
            else { if (time > (DateTime)old[0]) old[0] = time; if (count > (int)old[1]) old[1] = count; }
        }

        List<object> RanAt()
        {
            List<KeyValuePair<string, object[]>> all = new List<KeyValuePair<string, object[]>>(ran);
            all.Sort(delegate(KeyValuePair<string, object[]> a, KeyValuePair<string, object[]> b) { return ((DateTime)b.Value[0]).CompareTo((DateTime)a.Value[0]); });
            List<object> list = new List<object>();
            foreach (KeyValuePair<string, object[]> r in all)
            {
                if (list.Count >= 1500) break;
                Dictionary<string, object> d = new Dictionary<string, object>();
                d["value"] = Redact(r.Key); d["time"] = Millis((DateTime)r.Value[0]); d["count"] = r.Value[1];
                // Only for new ones on a normal drive: a network or USB path can take long, and an old one says nothing.
                string p = r.Key;
                bool fixedDrive = false;
                try { fixedDrive = p.Length > 3 && p[1] == ':' && new DriveInfo(p.Substring(0, 1)).DriveType == DriveType.Fixed; } catch (ArgumentException) { }
                if (fixedDrive && (DateTime)r.Value[0] > DateTime.UtcNow.AddDays(-14)) d["gone"] = !File.Exists(p);
                list.Add(d);
            }
            return list;
        }

        void Keep(Dictionary<string, bool> seen, string path)
        {
            if (seen.Count < 3000 && (path.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) || path.EndsWith(".jar", StringComparison.OrdinalIgnoreCase)))
                seen[Redact(path)] = true;
        }

        static string Rot13(string s)
        {
            char[] c = s.ToCharArray();
            for (int i = 0; i < c.Length; i++)
            {
                if (c[i] >= 'a' && c[i] <= 'z') c[i] = (char)('a' + (c[i] - 'a' + 13) % 26);
                else if (c[i] >= 'A' && c[i] <= 'Z') c[i] = (char)('A' + (c[i] - 'A' + 13) % 26);
            }
            return new string(c);
        }

        List<string> Deleted()
        {
            List<string> result = new List<string>();
            string sid = System.Security.Principal.WindowsIdentity.GetCurrent().User.Value;
            foreach (DriveInfo drive in DriveInfo.GetDrives())
            {
                if (drive.DriveType != DriveType.Fixed || !drive.IsReady) continue;
                string bin = Path.Combine(drive.RootDirectory.FullName, "$Recycle.Bin\\" + sid);
                try
                {
                    if (!Directory.Exists(bin)) continue;
                    if (Directory.GetFiles(bin, "$I*").Length == 0) binChanged = Math.Max(binChanged, Millis(Directory.GetLastWriteTimeUtc(bin)));
                    foreach (string info in Directory.GetFiles(bin, "$I*"))
                    {
                        byte[] b = File.ReadAllBytes(info);
                        if (b.Length < 30 || result.Count >= 3000) continue;
                        // $I format: version 2 has a length field at 24, version 1 starts the path there.
                        int offset = BitConverter.ToInt64(b, 0) == 2 ? 28 : 24;
                        string original = Encoding.Unicode.GetString(b, offset, b.Length - offset).TrimEnd('\0');
                        string stored = Path.Combine(bin, "$R" + Path.GetFileName(info).Substring(2));
                        if (Directory.Exists(stored)) DeletedInside(stored, original, b, result);
                        if (Path.GetFileName(original).IndexOf("ShareScreen", StringComparison.OrdinalIgnoreCase) >= 0) continue; // old copies of this app
                        if (original.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) || original.EndsWith(".jar", StringComparison.OrdinalIgnoreCase))
                        {
                            result.Add(Redact(original));
                            Dictionary<string, object> d = new Dictionary<string, object>();
                            d["path"] = Redact(original);
                            d["time"] = Millis(DateTime.FromFileTimeUtc(BitConverter.ToInt64(b, 16))); // when it was deleted
                            lock (deletedAt) deletedAt.Add(d);
                        }
                    }
                }
                catch (Exception e) { notes.Add("Recycle Bin check failed: " + e.GetType().Name); }
            }
            return result;
        }

        List<string> Programs(string root, int depth, int cap)
        {
            List<string> result = new List<string>();
            foreach (string f in Programs(root, depth, cap, true)) result.Add(Redact(f));
            return result;
        }

        List<string> Programs(string root, int depth, int cap, bool onlyPrograms, bool newestFirst = false)
        {
            List<string> result = new List<string>();
            Queue<KeyValuePair<string, int>> queue = new Queue<KeyValuePair<string, int>>();
            queue.Enqueue(new KeyValuePair<string, int>(root, 0));
            while (queue.Count > 0 && result.Count < cap)
            {
                KeyValuePair<string, int> item = queue.Dequeue();
                try
                {
                    foreach (string at in Directory.GetFiles(Long(item.Key)))
                    {
                        string f = Short(at), ext = Path.GetExtension(f).ToLowerInvariant();
                        if (!onlyPrograms || ext == ".jar" || ext == ".exe") result.Add(f);
                        if (result.Count >= cap) break;
                    }
                }
                catch (IOException) { }
                catch (UnauthorizedAccessException) { }
                if (item.Value < depth)
                    foreach (string d in newestFirst ? NewestDirs(item.Key) : SafeDirs(item.Key)) queue.Enqueue(new KeyValuePair<string, int>(d, item.Value + 1));
            }
            return result;
        }

        // A folder with thousands of old files must not hide a new one.
        static string[] NewestDirs(string path)
        {
            try
            {
                DirectoryInfo[] all = new DirectoryInfo(Long(path)).GetDirectories();
                Array.Sort(all, delegate(DirectoryInfo a, DirectoryInfo b) { return b.LastWriteTimeUtc.CompareTo(a.LastWriteTimeUtc); });
                return Array.ConvertAll(all, delegate(DirectoryInfo d) { return Path.Combine(path, d.Name); });
            }
            catch (Exception) { return SafeDirs(path); }
        }

        static string[] SafeDirs(string path)
        {
            try { return Directory.Exists(Long(path)) ? Array.ConvertAll(Directory.GetDirectories(Long(path)), new Converter<string, string>(Short)) : new string[0]; }
            catch (IOException) { return new string[0]; }
            catch (UnauthorizedAccessException) { return new string[0]; }
        }
    }
}
