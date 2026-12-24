using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.IO.Compression;
using System.Text;
using System.Text.RegularExpressions;

// What the code of a saved mod file can do, without starting it. A cheat with a new name still has to use the same parts of the game.
namespace BountyLens
{
    public partial class Scanner
    {
        public string[] JarActs = new string[0]; // the same kind of list as Acts, for the file as a whole

        // The names to look for, by a number made from their letters, so a class is read without making text of it.
        sealed class Wanted
        {
            public Dictionary<ulong, int> Ids = new Dictionary<ulong, int>();
            public List<KeyValuePair<string, int[]>> Acts = new List<KeyValuePair<string, int[]>>(), Whole = new List<KeyValuePair<string, int[]>>();
            public ConcurrentDictionary<ulong, string> Labels = new ConcurrentDictionary<ulong, string>();
            public Regex Label;
            public int Longest, Mixin; // Mixin: the mark on code that changes Minecraft itself

            public Wanted(string[] acts, string[] whole, string labels)
            {
                Add(acts, Acts); Add(whole, Whole);
                List<KeyValuePair<string, int[]>> one = new List<KeyValuePair<string, int[]>>();
                Add(new string[] { "mixin=Lorg/spongepowered/asm/mixin/Mixin;" }, one); Mixin = one[0].Value[0];
                Label = labels.Length == 0 ? null : new Regex(labels, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled);
            }
            void Add(string[] rules, List<KeyValuePair<string, int[]>> to)
            {
                foreach (string rule in rules)
                {
                    int split = rule.IndexOf('=');
                    if (split < 1) continue;
                    string[] names = rule.Substring(split + 1).Split('&');
                    int[] ids = new int[names.Length];
                    for (int i = 0; i < names.Length; i++)
                    {
                        byte[] b = Encoding.UTF8.GetBytes(names[i]);
                        ulong key = Number(b, 0, b.Length);
                        if (!Ids.TryGetValue(key, out ids[i])) Ids[key] = ids[i] = Ids.Count + 1;
                        Longest = Math.Max(Longest, b.Length);
                    }
                    to.Add(new KeyValuePair<string, int[]>(rule.Substring(0, split), ids));
                }
            }
        }

        // Paths, sentences and patterns are most of the texts in code. No menu name has one of these letters, not even in disguise.
        static bool CouldBeName(byte[] b, int at, int length)
        {
            for (int i = at; i < at + length; i++)
                switch (b[i])
                {
                    case (byte)'/': case (byte)';': case (byte)'(': case (byte)'{': case (byte)'%': case (byte)'=': case (byte)'<': case (byte)'\\': case (byte)'"': case (byte)':': case (byte)',': case 10: return false;
                }
            return true;
        }

        static ulong Number(byte[] b, int at, int length)
        {
            ulong h = 14695981039346656037;
            for (int i = at; i < at + length; i++) h = (h ^ b[i]) * 1099511628211;
            return h;
        }

        sealed class Saved
        {
            public Dictionary<string, Family> Families = new Dictionary<string, Family>();
            public Dictionary<string, bool> Whole = new Dictionary<string, bool>();
            public long Bytes;
            public List<string> Traits = new List<string>(), Habits = new List<string>(); public int Mixins;
            public List<ulong> Names = new List<ulong>(); // every class in the file, as a number
        }

        // Texts that code only has for one reason, like the names of the records Windows keeps. The list comes from the server.
        sealed class HabitList
        {
            readonly List<KeyValuePair<string, Regex>> rules = new List<KeyValuePair<string, Regex>>();
            readonly RuleSearch words; // a text without any of these cannot fit a pattern
            public bool Any { get { return rules.Count > 0; } }
            public HabitList(string[] list)
            {
                List<string> all = new List<string>();
                foreach (string line in list)
                {
                    string[] parts = line.Split('\n'); string rule = parts[0];
                    int split = rule.IndexOf('=');
                    if (split <= 0) continue;
                    all.Add(parts.Length > 1 ? parts[1] : "");
                    rules.Add(new KeyValuePair<string, Regex>(rule.Substring(0, split), new Regex(rule.Substring(split + 1), RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled)));
                }
                if (all.Count > 0 && !all.Contains("")) words = new RuleSearch(new string[] { "words\n" + string.Join("|", all) }).AnyCase();
            }
            public string Of(string text)
            {
                foreach (KeyValuePair<string, Regex> rule in rules) if (rule.Value.IsMatch(text)) return rule.Key;
                return "";
            }
            public string Of(byte[] b, int at, int length) { return words == null || words.Any(b, at, length) ? Of(Encoding.UTF8.GetString(b, at, length)) : ""; }
        }
        HabitList habits;
        HabitList KnownHabits { get { lock (wantedLock) return habits ?? (habits = new HabitList(Habits)); } }

        Wanted wantedCode;
        readonly object wantedLock = new object();
        readonly Stopwatch codeClock = new Stopwatch(); // runs from the first file on
        const int CodeTime = 45000;
        int codeLate;

        Wanted WantedCode()
        {
            lock (wantedLock)
            {
                if (wantedCode == null) { wantedCode = new Wanted(Acts, JarActs, Labels); codeClock.Start(); }
                return wantedCode;
            }
        }

        // Big public libraries. In the open game their code is still checked.
        static readonly Regex Library = new Regex("^(kotlinx?|scala|it/unimi|org/(apache|lwjgl|slf4j|joml|jetbrains|bouncycastle|jcodec|sqlite)|com/(google|ibm|sun|typesafe|fasterxml|mojang)|io/netty|net/(minecraft|fabricmc|minecraftforge|neoforged)|META-INF)/", RegexOptions.CultureInvariant | RegexOptions.Compiled);

        // One file never needs long, and all of them together have a limit, so a huge mod folder cannot hold up the scan.
        bool CodeEntry(Zip zip, ZipItem e, Saved saved, ref byte[] buffer)
        {
            if (Acts.Length == 0 || e.Length < 60 || e.Length > 600000 || saved.Bytes > 60 << 20 || codeClock.ElapsedMilliseconds > CodeTime || Library.IsMatch(e.FullName)) return false;
            int got = zip.Read(e, ref buffer);
            saved.Bytes += got;
            Code(e.FullName.Substring(0, e.FullName.Length - 6), buffer, got, saved);
            return true;
        }

        void Code(string name, byte[] b, int size, Saved saved)
        {
            Wanted w = WantedCode();
            if (size < 12 || b[0] != 0xCA || b[1] != 0xFE) return;
            int count = b[8] << 8 | b[9], at = 10;
            int[] start = new int[count];
            List<int> texts = new List<int>();
            HashSet<int> here = null;
            bool game = false;
            for (int i = 1; i < count; i++)
            {
                if (at + 3 > size) return;
                int tag = b[at];
                if (tag == 1)
                {
                    int length = b[at + 1] << 8 | b[at + 2];
                    if (at + 3 + length > size) return;
                    start[i] = at;
                    if (length >= 4 && length <= w.Longest)
                    {
                        int id;
                        if (w.Ids.TryGetValue(Number(b, at + 3, length), out id)) { if (here == null) here = new HashSet<int>(); here.Add(id); }
                    }
                    if (!game && length > 14 && b[at + 3] == 'n' && b[at + 4] == 'e' && b[at + 5] == 't' && b[at + 6] == '/' && b[at + 7] == 'm' && b[at + 8] == 'i' && b[at + 9] == 'n' && b[at + 10] == 'e' && b[at + 11] == 'c') game = true;
                    at += 3 + length;
                }
                else if (tag == 8) { texts.Add(b[at + 1] << 8 | b[at + 2]); at += 3; }
                else if (tag == 7 || tag == 16 || tag == 19 || tag == 20) at += 3;
                else if (tag == 15) at += 4;
                else if (tag == 5 || tag == 6) { at += 9; i++; }
                else if (tag == 3 || tag == 4 || tag >= 9 && tag <= 12 || tag == 17 || tag == 18) at += 5;
                else return;
            }
            HabitList known = KnownHabits;
            if (known.Any && saved.Habits.Count < 12)
                foreach (int t in texts)
                {
                    if (t >= count || start[t] == 0) continue;
                    int from = start[t] + 3, length = b[start[t] + 1] << 8 | b[start[t] + 2];
                    if (length < 6 || length > 200) continue;
                    string habit = known.Of(b, from, length);
                    if (habit == "" || saved.Habits.Count >= 12) continue;
                    habit += "=" + FamilyOf(name);
                    if (!saved.Habits.Contains(habit)) saved.Habits.Add(habit);
                }
            List<string> labels = null;
            if (w.Label != null)
                foreach (int t in texts)
                {
                    if (t >= count || start[t] == 0) continue;
                    int from = start[t] + 3, length = b[start[t] + 1] << 8 | b[start[t] + 2];
                    if (length < 3 || length > 72 || !CouldBeName(b, from, length)) continue;
                    ulong key = Number(b, from, length);
                    string label;
                    if (!w.Labels.TryGetValue(key, out label))
                    {
                        w.Labels[key] = label = LabelOf(w.Label, Encoding.UTF8.GetString(b, from, length));
                    }
                    if (label != "") { if (labels == null) labels = new List<string>(); labels.Add(label); }
                }
            if (here != null) foreach (KeyValuePair<string, int[]> act in w.Whole) if (Array.TrueForAll(act.Value, here.Contains)) saved.Whole[act.Key] = true;
            if (here != null && here.Contains(w.Mixin))
            {
                // Its folder can have any name, and it can sit in a jar inside the jar.
                if (Traits.Length > 0 && size < 60000 && saved.Mixins++ < 400 && saved.Traits.Count < 5)
                {
                    byte[] own = new byte[size];
                    Buffer.BlockCopy(b, 0, own, 0, size);
                    string trait = Rule(own, Traits);
                    if (trait != "" && !saved.Traits.Contains(trait)) saved.Traits.Add(trait);
                }
                here.Remove(w.Mixin);
                if (here.Count == 0) here = null;
            }
            if (here == null && labels == null && !game) return;
            string maker = FamilyOf(name);
            Family f;
            if (!saved.Families.TryGetValue(maker, out f)) { if (saved.Families.Count >= 400) return; saved.Families[maker] = f = new Family(); f.Name = maker; }
            f.Count++;
            if (game) f.Game = true;
            if (labels != null) foreach (string label in labels) if (f.Labels.Count < 30 && !f.Labels.Contains(label)) f.Labels.Add(label);
            if (here == null) return;
            foreach (KeyValuePair<string, int[]> act in w.Acts) if (!f.Acts.ContainsKey(act.Key) && Array.TrueForAll(act.Value, here.Contains)) f.Acts[act.Key] = 1;
        }

        // Only code that can aim and hit, or that names several cheat features, is worth telling the server about.
        static List<object> Worth(Saved saved)
        {
            List<object> list = new List<object>();
            foreach (Family f in saved.Families.Values)
            {
                bool fights = f.Acts.ContainsKey("turn") && (f.Acts.ContainsKey("attack") || f.Acts.ContainsKey("click"));
                if (!f.Game || !fights && f.Labels.Count < 3 && f.Labels.FindAll(x => x[0] == '~').Count < 2 || list.Count >= 8) continue;
                Dictionary<string, object> o = new Dictionary<string, object>();
                o["name"] = f.Name; o["acts"] = new List<string>(f.Acts.Keys); o["labels"] = f.Labels; o["count"] = f.Count;
                list.Add(o);
            }
            return list;
        }

        // Mod files that are not in a mods folder: downloads, the desktop, the recycle bin.
        Dictionary<string, object> LooseCode(string path, Zip zip)
        {
            Saved saved = new Saved();
            byte[] buffer = new byte[65536];
            if (new FileInfo(path).Length > 12 << 20) return null; // cheats are small, server programs and installers are not
            foreach (ZipItem e in zip.Entries)
                if (e.FullName.EndsWith(".class", StringComparison.Ordinal)) CodeEntry(zip, e, saved, ref buffer);
                else if (e.FullName.StartsWith("META-INF/", StringComparison.Ordinal) && e.FullName.EndsWith(".jar", StringComparison.Ordinal) && e.Length < 12000000)
                {
                    byte[] copy = Zip.Borrow((int)e.Length);
                    try
                    {
                        using (Zip nested = new Zip(copy, zip.Read(e, ref copy)))
                            foreach (ZipItem n in nested.Entries) if (n.FullName.EndsWith(".class", StringComparison.Ordinal)) CodeEntry(nested, n, saved, ref buffer);
                    }
                    catch (InvalidDataException) { }
                    finally { Zip.Return(copy); }
                }
            List<object> worth = Worth(saved);
            if (worth.Count == 0) return null;
            Dictionary<string, object> d = new Dictionary<string, object>();
            d["path"] = Redact(path); d["does"] = worth;
            using (FileStream s = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
            using (System.Security.Cryptography.SHA1 h = System.Security.Cryptography.SHA1.Create()) d["sha1"] = BitConverter.ToString(h.ComputeHash(s)).Replace("-", "").ToLowerInvariant();
            return d;
        }

        // ---- code that hides under the name of a normal mod ----

        readonly ConcurrentDictionary<string, Dictionary<string, bool>> jarFolders = new ConcurrentDictionary<string, Dictionary<string, bool>>(StringComparer.OrdinalIgnoreCase);
        // Java and mod loaders make small classes while the game runs. Those are in no file by design.
        static readonly Regex MadeWhileRunning = new Regex("\\$\\$|\\$Proxy|Lambda|/0x|\\+0x|LambdaForm|Accessor\\d+$|EventHandler_|ASMEvent|mixinextras|/synthetic/|_\\$|\\$Generated", RegexOptions.CultureInvariant);

        readonly ConcurrentDictionary<string, ulong[]> jarNames = new ConcurrentDictionary<string, ulong[]>(StringComparer.OrdinalIgnoreCase);
        static ulong NameNumber(string name, int length)
        {
            ulong h = 14695981039346656037;
            for (int i = 0; i < length; i++) h = (h ^ (name[i] == '.' ? '/' : name[i])) * 1099511628211;
            return h;
        }

        // Which pieces of code were merged into Minecraft while no file on this PC has them.
        void Unfiled(List<object> processes)
        {
            foreach (object one in processes)
            {
                Dictionary<string, object> p = (Dictionary<string, object>)one, classes = p.ContainsKey("classes") ? p["classes"] as Dictionary<string, object> : null;
                object kept;
                if (classes == null || !classes.TryGetValue("merged", out kept)) continue;
                classes.Remove("merged");
                Dictionary<string, string> merged = (Dictionary<string, string>)kept;
                long started = p.ContainsKey("started") ? (long)p["started"] : 0;
                Dictionary<ulong, string> left = new Dictionary<ulong, string>();
                List<string> cheats = new List<string>();
                foreach (string name in merged.Keys)
                {
                    string path = name.Replace('.', '/');
                    if (cheats.Count < 20) foreach (string id in CheatIds) if (id.IndexOf('/') > 0 && path.StartsWith(id + "/", StringComparison.OrdinalIgnoreCase)) { cheats.Add(path); break; }
                    if (!MadeWhileRunning.IsMatch(path)) left[NameNumber(path, path.Length)] = path;
                }
                int all = left.Count;
                foreach (ulong[] names in jarNames.Values) foreach (ulong n in names) if (left.Count > 0) left.Remove(n);
                // A file that was replaced after the start is another version than the one in the game.
                HashSet<string> changed = new HashSet<string>();
                if (left.Count > 0)
                    foreach (KeyValuePair<string, Dictionary<string, bool>> jar in jarFolders)
                    {
                        bool later = true;
                        try { later = started == 0 || Millis(File.GetLastWriteTimeUtc(Long(jar.Key))) > started || Millis(File.GetCreationTimeUtc(Long(jar.Key))) > started; }
                        catch (Exception) { }
                        if (later) foreach (string f in jar.Value.Keys) changed.Add(f);
                    }
                List<object> lost = new List<object>();
                int count = 0;
                foreach (string path in left.Values)
                {
                    if (changed.Contains(Folder(path, 3))) continue;
                    count++;
                    if (lost.Count >= 40) continue;
                    Dictionary<string, object> o = new Dictionary<string, object>();
                    o["name"] = path; o["into"] = merged[path.Replace('/', '.')];
                    lost.Add(o);
                }
                p["merged"] = all; p["unfiled"] = lost; p["unfiledCount"] = count; p["mergedCheats"] = cheats;
            }
        }

        static string Folder(string name, int depth)
        {
            string[] p = name.Split('/');
            return string.Join("/", p, 0, Math.Min(p.Length - 1, depth));
        }

        // Loaded code that acts on the game, in a folder that a mod file has, but that is not in any file itself.
        void Hiding(List<object> processes)
        {
            foreach (object one in processes)
            {
                Dictionary<string, object> p = (Dictionary<string, object>)one, classes = p.ContainsKey("classes") ? p["classes"] as Dictionary<string, object> : null;
                object kept;
                if (classes == null || !classes.TryGetValue("acting", out kept)) continue;
                classes.Remove("acting");
                Dictionary<string, List<string>> acting = (Dictionary<string, List<string>>)kept;
                long started = p.ContainsKey("started") ? (long)p["started"] : 0;
                Dictionary<string, List<string>> left = new Dictionary<string, List<string>>();
                foreach (string name in acting.Keys)
                {
                    string folder = Folder(name, 3);
                    if (folder == "" || MadeWhileRunning.IsMatch(name)) continue;
                    List<string> names;
                    if (!left.TryGetValue(folder, out names)) left[folder] = names = new List<string>();
                    names.Add(name);
                }
                Dictionary<string, bool> skip = new Dictionary<string, bool>(), seen = new Dictionary<string, bool>();
                Stopwatch clock = Stopwatch.StartNew();
                int checkedNames = 0;
                foreach (List<string> l in left.Values) checkedNames += l.Count;
                foreach (KeyValuePair<string, Dictionary<string, bool>> jar in jarFolders)
                {
                    List<string> folders = new List<string>();
                    foreach (string f in left.Keys) if (jar.Value.ContainsKey(f)) folders.Add(f);
                    if (folders.Count == 0) continue;
                    if (clock.ElapsedMilliseconds > 15000) { skip.Clear(); left.Clear(); notes.Add("Not all loaded code was compared with the mod files (out of time)."); break; }
                    try
                    {
                        // A file that was changed after the start is not what the game has loaded.
                        bool changed = started == 0 || Millis(File.GetLastWriteTimeUtc(Long(jar.Key))) > started || Millis(File.GetCreationTimeUtc(Long(jar.Key))) > started;
                        foreach (string f in folders) { seen[f] = true; if (changed) skip[f] = true; }
                        if (changed) continue;
                        using (FileStream s = new FileStream(Long(jar.Key), FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                        using (ZipArchive zip = new ZipArchive(s, ZipArchiveMode.Read)) Cross(zip, folders, left, 0);
                    }
                    catch (Exception) { foreach (string f in folders) skip[f] = true; }
                }
                List<object> hiding = new List<object>();
                int lost = 0;
                foreach (KeyValuePair<string, List<string>> l in left)
                {
                    if (!seen.ContainsKey(l.Key) || skip.ContainsKey(l.Key)) continue;
                    foreach (string name in l.Value)
                    {
                        lost++;
                        if (hiding.Count >= 40) continue;
                        Dictionary<string, object> o = new Dictionary<string, object>();
                        o["name"] = name; o["acts"] = acting[name];
                        hiding.Add(o);
                    }
                }
                p["hiding"] = hiding; p["hidingCount"] = lost; p["actingCount"] = checkedNames;
            }
        }

        static void Cross(ZipArchive zip, List<string> folders, Dictionary<string, List<string>> left, int level)
        {
            HashSet<string> names = new HashSet<string>();
            foreach (ZipArchiveEntry e in zip.Entries) if (e.FullName.EndsWith(".class", StringComparison.Ordinal)) names.Add(e.FullName.Substring(0, e.FullName.Length - 6));
            bool open = false;
            foreach (string f in folders) { left[f].RemoveAll(names.Contains); if (left[f].Count > 0) open = true; }
            if (!open || level >= 2) return;
            foreach (ZipArchiveEntry e in zip.Entries)
                if (e.FullName.StartsWith("META-INF/") && e.FullName.EndsWith(".jar") && e.Length < 20000000)
                    using (MemoryStream copy = new MemoryStream((int)e.Length))
                    {
                        using (Stream inner = e.Open()) inner.CopyTo(copy);
                        copy.Position = 0;
                        using (ZipArchive nested = new ZipArchive(copy, ZipArchiveMode.Read)) Cross(nested, folders, left, level + 1);
                    }
        }
    }
}
