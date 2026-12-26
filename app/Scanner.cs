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

        internal static long Millis(DateTime utc) { return (long)(utc - new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc)).TotalMilliseconds; }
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

        // Works on files side by side. They are taken one by one in their order, so a time limit only leaves out the end of the list, and staff can read that it did.
        void Each<T>(IEnumerable<T> files, int until, string what, Action<T> work)
        {
            int late = 0;
            Parallel.ForEach(System.Collections.Concurrent.Partitioner.Create(files, System.Collections.Concurrent.EnumerablePartitionerOptions.NoBuffering), new ParallelOptions { MaxDegreeOfParallelism = Threads }, delegate(T one)
            {
                if (since.ElapsedMilliseconds > until) { System.Threading.Interlocked.Increment(ref late); return; }
                try { work(one); }
                catch (Exception) { } // in use, gone, or not what its name says
            });
            if (late > 0) notes.Add(late + " " + what + " were not looked into (out of time).");
        }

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
            done["now"] = Millis(DateTime.UtcNow);
            done["played"] = played; done["missingLogs"] = CopyOf(missingLogs);
            done["notes"] = CopyOf<string>(notes);
            done["gaps"] = CopyOf<string>(gaps);
            Progress("Sending results", 0.96);
            return done;
        }
    }
}
