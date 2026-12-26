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
    // Finds the mod files and says what is in each of them.
    public partial class Scanner
    {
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

        // What is inside a mod file. Launchers copy the same file into many folders, so this is remembered by its fingerprint.
        sealed class ModFacts
        {
            public readonly List<string> Ids = new List<string>(), Marks = new List<string>(), Natives = new List<string>(), Traits = new List<string>();
            public readonly Dictionary<string, bool> Packages = new Dictionary<string, bool>(), Modules = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
            public readonly Saved Saved = new Saved();
            public RoomList Rooms;
            public int Classes, Scrambled, Lookalike, Mixins;
            public DateTime Newest = DateTime.MinValue;
            public bool Complete;
        }

        readonly System.Collections.Concurrent.ConcurrentDictionary<string, ModFacts> modFacts = new System.Collections.Concurrent.ConcurrentDictionary<string, ModFacts>();

        Dictionary<string, object> ReadJar(string file) { return ReadMod(file, false, null, 0); }

        // "kept": the file is not in a mods folder, so it does not explain any code in the game. It can also be inside a zip, then its bytes are given.
        Dictionary<string, object> ReadMod(string file, bool kept, byte[] given, int givenLength)
        {
            string sha1;
            ModFacts facts;
            byte[] content = null;
            long size;
            try
            {
                using (Stream s = given != null ? (Stream)new MemoryStream(given, 0, givenLength) : new FileStream(Long(file), FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 1 << 16, FileOptions.SequentialScan))
                {
                    Stream whole = s;
                    size = s.Length;
                    if (size < 12 << 20) // one read of the disk serves both the fingerprint and the contents
                    {
                        content = Zip.Borrow((int)size);
                        int got = 0;
                        for (int n; got < content.Length && (n = s.Read(content, got, content.Length - got)) > 0; ) got += n;
                        whole = new MemoryStream(content, 0, got);
                    }
                    using (SHA1 h = SHA1.Create()) sha1 = BitConverter.ToString(h.ComputeHash(whole)).Replace("-", "").ToLowerInvariant();
                    whole.Position = 0;
                    if (!kept) jarPrints[file] = sha1;
                    // Only files from a mods folder have their libraries noted, so they do not use what was found for another kind.
                    if (!modFacts.TryGetValue(sha1, out facts) && !(kept && modFacts.TryGetValue("kept " + sha1, out facts)))
                    {
                        facts = Examine(whole, content, file, kept);
                        if (facts.Complete) modFacts[kept ? "kept " + sha1 : sha1] = facts;
                        else if (!kept && codeClock.ElapsedMilliseconds > CodeTime) System.Threading.Interlocked.Increment(ref codeLate);
                    }
                }
            }
            finally { Zip.Return(content); }
            if (!kept) { jarFolders[file] = facts.Packages; jarNames[file] = facts.Saved.Names.ToArray(); }

            Dictionary<string, object> d = new Dictionary<string, object>();
            d["path"] = Redact(file); d["sha1"] = sha1; d["size"] = size;
            d["ids"] = facts.Ids;
            d["packages"] = new List<string>(facts.Packages.Keys);
            d["modules"] = new List<string>(facts.Modules.Keys);
            d["rooms"] = facts.Rooms.Found;
            d["classes"] = facts.Classes;
            d["lookalike"] = facts.Lookalike;
            d["marks"] = facts.Marks;
            d["natives"] = facts.Natives;
            d["traits"] = facts.Traits;
            d["does"] = Worth(facts.Saved); d["habits"] = facts.Saved.Habits;
            d["whole"] = new List<string>(facts.Saved.Whole.Keys);
            d["late"] = facts.Newest == DateTime.MinValue ? 0 : (int)Math.Max(0, (facts.Newest - File.GetLastWriteTimeUtc(Long(file))).TotalDays); // a file cannot be older than what is inside it
            d["scrambled"] = facts.Classes == 0 ? 0 : (double)facts.Scrambled / facts.Classes;
            return d;
        }

        ModFacts Examine(Stream whole, byte[] content, string file, bool kept)
        {
            ModFacts facts = new ModFacts();
            facts.Rooms = new RoomList(RoomNames, 200);
            byte[] buffer = Zip.Borrow(65536);
            try
            {
                using (Zip zip = content != null ? new Zip(content, (int)whole.Length) : new Zip(whole, false))
                {
                    ReadEntries(zip, facts, 0, ref buffer, kept ? null : file, "");
                    uint stamp = 0;
                    foreach (ZipItem e in zip.Entries)
                    {
                        if (e.Stamp > stamp) { stamp = e.Stamp; DateTime packed = e.Time.ToUniversalTime(); if (packed.Year > 2000 && packed > facts.Newest) facts.Newest = packed; }
                        if (e.Name.EndsWith(".class", StringComparison.Ordinal)) LookAtClass(zip, e, facts, ref buffer);
                        else LookAtFile(zip, e, facts);
                    }
                }
                facts.Complete = codeClock.ElapsedMilliseconds <= CodeTime;
            }
            catch (InvalidDataException) { notes.Add("Not a readable jar: " + Redact(file)); }
            finally { Zip.Return(buffer); }
            foreach (string t in facts.Saved.Traits) if (!facts.Traits.Contains(t)) facts.Traits.Add(t);
            return facts;
        }

        // Traces of hidden clients: class names of one letter, or built from Greek or Cyrillic lookalike letters.
        void LookAtClass(Zip zip, ZipItem e, ModFacts facts, ref byte[] buffer)
        {
            // Normally the code is searched while it is read. This is for when there was no time for that, or it was not recognized.
            if ((codeClock.ElapsedMilliseconds > CodeTime || facts.Saved.Mixins == 0) && Traits.Length > 0 && e.Length < 60000 && facts.Mixins < 150 && facts.Traits.Count < 5 && e.FullName.IndexOf("mixin", StringComparison.OrdinalIgnoreCase) >= 0)
            {
                facts.Mixins++;
                int got = zip.Read(e, ref buffer);
                string trait = Searcher(Traits).Find(buffer, got);
                if (trait != "" && !facts.Traits.Contains(trait)) facts.Traits.Add(trait);
            }
            facts.Classes++;
            int length = e.Name.Length - 6, same = 0;
            bool foreign = false;
            for (int i = 0; i < length; i++)
            {
                char c = e.Name[i];
                if (c == 'I' || c == 'l' || c == '1') same++;
                if (c >= 0x370 && c <= 0x4FF) foreign = true; // Greek and Cyrillic
            }
            if (length <= 2 || length >= 4 && same == length) facts.Scrambled++;
            if (foreign) facts.Lookalike++;
            if (e.Name == "CaTrust.class" && !facts.Marks.Contains("catrust")) facts.Marks.Add("catrust");
        }

        static readonly Regex Runs = new Regex("\\.(dll|exe|bat|ps1|vbs)$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant), Describes = new Regex("\\.(json|toml|txt|properties|MF|cfg|pem|crt)$", RegexOptions.CultureInvariant);

        // Programs in a mod, and texts that name a client.
        static void LookAtFile(Zip zip, ZipItem e, ModFacts facts)
        {
            if (facts.Natives.Count < 10 && Runs.IsMatch(e.Name)) facts.Natives.Add(e.Name.Length > 80 ? e.Name.Substring(0, 80) : e.Name);
            if (e.Length < 200000 && !facts.Marks.Contains("prestige") && Describes.IsMatch(e.Name) && zip.Text(e).IndexOf("prestigeclient", StringComparison.OrdinalIgnoreCase) >= 0) facts.Marks.Add("prestige");
        }

        void ReadEntries(Zip zip, ModFacts facts, int level, ref byte[] buffer, string jar, string nest)
        {
            NoteLibraries(jar, zip, nest);
            string folder = "";
            foreach (ZipItem e in zip.Entries)
            {
                if (e.FullName.EndsWith(".class", StringComparison.Ordinal))
                {
                    if (facts.Saved.Names.Count < 200000) facts.Saved.Names.Add(NameNumber(e.FullName, e.FullName.Length - 6));
                    CodeEntry(zip, e, facts.Saved, ref buffer);
                    if (ModuleNames != null && facts.Modules.Count < 40 && e.Name.Length > 6)
                    {
                        int inner = e.Name.IndexOf('$');
                        string simple = e.Name.Substring(0, inner >= 0 && inner < e.Name.Length - 6 ? inner : e.Name.Length - 6);
                        if (ModuleNames.IsMatch(simple)) facts.Modules[simple] = true;
                    }
                    // Files of one folder follow each other, so most folders only need one look.
                    int end = e.FullName.LastIndexOf('/');
                    if (end < 0 || end == folder.Length && string.CompareOrdinal(folder, 0, e.FullName, 0, end) == 0) continue;
                    folder = e.FullName.Substring(0, end);
                    facts.Rooms.Add(e.FullName);
                    string[] parts = e.FullName.Split('/');
                    int depth = Math.Min(parts.Length - 1, 3);
                    if (depth > 0 && facts.Packages.Count < 3000) facts.Packages[string.Join("/", parts, 0, depth)] = true;
                }
                else if (level < 2 && e.FullName.StartsWith("META-INF/", StringComparison.Ordinal) && e.FullName.EndsWith(".jar", StringComparison.Ordinal) && e.Length < 20000000)
                {
                    byte[] copy = Zip.Borrow((int)e.Length);
                    try
                    {
                        using (Zip nested = new Zip(copy, zip.Read(e, ref copy))) ReadEntries(nested, facts, level + 1, ref buffer, jar, nest + e.FullName + "|");
                    }
                    finally { Zip.Return(copy); }
                }
                else if (NamesMod(e)) foreach (string id in ModIds(zip.Text(e))) if (facts.Ids.Count < 200) facts.Ids.Add(id);
            }
        }

        static bool NamesMod(ZipItem e) { return (e.FullName == "fabric.mod.json" || e.FullName == "quilt.mod.json" || e.FullName == "META-INF/mods.toml") && e.Length < 200000; }

        // The name a mod gives itself. Meteor addons also register themselves with a "meteor" entry point.
        static List<string> ModIds(string text)
        {
            List<string> ids = new List<string>();
            if (Regex.IsMatch(text, "\"meteor\"\\s*:\\s*\\[")) ids.Add("meteor-addon");
            Match m = Regex.Match(text, "(?:\"id\"\\s*:\\s*\"|modId\\s*=\\s*\")([A-Za-z0-9_.-]{1,64})\"");
            if (m.Success) ids.Add(m.Groups[1].Value);
            return ids;
        }
    }
}
