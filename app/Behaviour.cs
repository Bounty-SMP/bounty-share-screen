using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Text;
using System.Text.RegularExpressions;

// Finds cheats that nobody has a name for yet, by what their code does and by the marks they leave in Java.
// Like the list of classes, this only reads: nothing is written to the game and nothing runs inside it.
namespace BountyLens
{
    public partial class Scanner
    {
        public string[] Acts = new string[0]; // "attack=name&name": code that uses all of these names can do this
        public string Labels = "";            // feature names as a cheat menu shows them

        // Some cheats write the words of their menu so that a search does not find them: "A.uto Totem", "Aut0 T0tem", wide letters, letters of other alphabets.
        const string Alike = "\u0430a\u0435e\u043Eo\u0440p\u0441c\u0443y\u0445x\u0456i\u0458j\u0455s\u0501d\u051Bq\u051Dw\u04BBh\u0442t\u043Am\u043Ak\u043Cm\u043Dh\u0432b\u03B1a\u03BFo\u03C1p\u03BDv\u03B9i\u03BAk\u03C4t\u0131i\u0261g";
        static string Undisguised(string text)
        {
            string wide;
            try { wide = text.Normalize(NormalizationForm.FormKC).ToLowerInvariant(); } catch (ArgumentException) { return text; }
            StringBuilder b = new StringBuilder();
            bool letters = false, foreign = false;
            foreach (char c in wide) if (c >= 'a' && c <= 'z') letters = true;
            for (int i = 0; i < wide.Length; i++)
            {
                char c = wide[i];
                if (c >= '\u200B' && c <= '\u200F' || c == '\u2060' || c == '\uFEFF' || c == '\u00AD') continue;
                if (c == '.' && i == 1 && wide.Length > 6) continue;
                if (c > 127)
                {
                    int at = -1;
                    for (int k = 0; k < Alike.Length; k += 2) if (Alike[k] == c) { at = k; break; }
                    if (at < 0) return text;
                    foreign = true; c = Alike[at + 1];
                }
                else if (c == '0') c = 'o'; else if (c == '1') c = 'i'; else if (c == '3') c = 'e'; else if (c == '4') c = 'a'; else if (c == '5') c = 's'; else if (c == '7') c = 't';
                b.Append(c);
            }
            return foreign && !letters ? text : b.ToString(); // a word in another language is not a disguise
        }

        // The feature a text stands for, "" for none. A "~" in front: it was written in disguise.
        static string LabelOf(Regex label, string text)
        {
            if (text.Length < 3 || text.Length > 26) return "";
            string hidden = "";
            if (!label.IsMatch(text)) { hidden = "~"; string plain = Undisguised(text); if (plain == text || plain == text.ToLowerInvariant() || !label.IsMatch(plain)) return ""; text = plain; }
            return hidden + Regex.Replace(text.ToLowerInvariant(), "[ _-]", "");
        }

        sealed class Family
        {
            public string Name, Loader; public int Count; public bool Game;
            public Dictionary<string, int> Acts = new Dictionary<string, int>();
            public List<string> Labels = new List<string>(), Habits = new List<string>();
            public Dictionary<string, Family> Parts = new Dictionary<string, Family>(); // the mods of one maker, one by one
        }

        // The game's own code. Without a mod loader its classes have names of a few letters and no folder.
        static readonly Regex GameCode = new Regex("^(net/minecraft/|com/mojang/blaze3d/|[a-z]{1,4}(\\$[a-z0-9]{1,3})?$)");
        // A launcher starts these from outside Java.
        static readonly Regex GameStart = new Regex("^net/minecraft/(client/main/Main|launchwrapper/|bundler/|server/Main|client/MinecraftApplet)");

        // Classes are judged together when they come from one maker.
        static string FamilyOf(string name)
        {
            string[] p = name.Split('/');
            int folders = p.Length - 1;
            bool all = true;
            for (int i = 0; i < folders; i++) if (p[i].Length > 2) all = false;
            if (folders == 0 || all) return "(short names)";
            bool shared = Regex.IsMatch(name, "^((com|io|org|net|me|dev)/)?(github|gitlab|example)/");
            return string.Join("/", p, 0, Math.Min(folders, shared ? 3 : 2));
        }

        void Behaviour(IntPtr h, JavaView view, List<LoadedClass> all, List<Span> loaded, Dictionary<string, object> d)
        {
            Stopwatch clock = Stopwatch.StartNew();
            const int Limit = 12000;
            // Names are stored once in Java, so a name is looked at once and after that only its address is compared.
            Dictionary<string, int> wanted = new Dictionary<string, int>();
            List<KeyValuePair<string, int[]>> acts = new List<KeyValuePair<string, int[]>>();
            foreach (string rule in Acts)
            {
                int split = rule.IndexOf('=');
                if (split < 1) continue;
                string[] names = rule.Substring(split + 1).Split('&');
                int[] ids = new int[names.Length];
                for (int i = 0; i < names.Length; i++) { if (!wanted.TryGetValue(names[i], out ids[i])) wanted[names[i]] = ids[i] = wanted.Count + 1; }
                acts.Add(new KeyValuePair<string, int[]>(rule.Substring(0, split), ids));
            }
            Regex label = Labels.Length == 0 ? null : new Regex(Labels, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
            Dictionary<long, int> known = new Dictionary<long, int>();
            Dictionary<long, string> labels = new Dictionary<long, string>(), said = new Dictionary<long, string>();
            Dictionary<string, bool> gameLoaders = new Dictionary<string, bool>();
            int game = 0, marked = 0;
            foreach (LoadedClass c in all) if (c.Loader != "" && GameCode.IsMatch(c.Name)) { game++; gameLoaders[c.Loader] = true; }

            List<string> ids2 = new List<string>(), natives = new List<string>(), moved = new List<string>();
            Dictionary<string, Family> families = new Dictionary<string, Family>();
            Dictionary<long, bool> entries = new Dictionary<long, bool>();
            long low = view.Static("CodeCache._low_bound"), high = view.Static("CodeCache._high_bound");
            bool done = true;
            Dictionary<string, List<string>> acting = new Dictionary<string, List<string>>();
            Dictionary<string, string> merged = new Dictionary<string, string>();
            Dictionary<long, string> dotted = new Dictionary<long, string>();
            long marker = 0;
            byte[] tags = new byte[65536], slots = new byte[65536 * 8];
            RoomList rooms = new RoomList(RoomNames, 400);
            foreach (LoadedClass c in all) if (!JavasOwn.IsMatch(c.Name) && !(c.Loader != "" && GameCode.IsMatch(c.Name))) rooms.Add(c.Name);
            d["rooms"] = rooms.Found;
            foreach (LoadedClass c in all)
            {
                if (clock.ElapsedMilliseconds > Limit) { done = false; break; }
                if (c.Loader != "" && GameCode.IsMatch(c.Name))
                {
                    if (!GameStart.IsMatch(c.Name) && view.AskedFromOutside(c)) { marked++; if (ids2.Count < 40) ids2.Add(c.Name); }
                    Patched(h, view, c, low, high, entries, loaded, natives, moved);
                    Merged(view, c, tags, slots, dotted, ref marker, merged);
                    continue;
                }
                if (JavasOwn.IsMatch(c.Name)) continue;
                int n = view.Pool(c, tags, slots);
                if (n == 0) continue;
                Family f;
                string name = FamilyOf(c.Name), key = name + "|" + c.Loader;
                if (!families.TryGetValue(key, out f)) { families[key] = f = new Family(); f.Name = name; f.Loader = c.Loader; }
                f.Count++;
                Family part;
                string partName = Folder(c.Name, name.Split('/').Length + 1);
                if (!f.Parts.TryGetValue(partName, out part)) { part = new Family(); part.Name = partName; if (f.Parts.Count < 300) f.Parts[partName] = part; }
                HashSet<int> here = null;
                for (int i = 1; i < n; i++)
                {
                    if (tags[i] != 1 && tags[i] != 8) continue; // a name, or a text the code uses
                    long at = BitConverter.ToInt64(slots, i * 8);
                    if (tags[i] == 8)
                    {
                        string text, habit;
                        if (!said.TryGetValue(at, out habit)) { text = view.Symbol(at); said[at] = habit = text.Length < 6 || text.Length > 200 ? "" : KnownHabits.Of(text); }
                        if (habit != "" && !f.Habits.Contains(habit)) f.Habits.Add(habit);
                        if (label == null) continue;
                        if (!labels.TryGetValue(at, out text))
                        {
                            text = view.Symbol(at);
                            text = LabelOf(label, text); labels[at] = text = text == "" ? null : text;
                        }
                        if (text != null && f.Labels.Count < 30 && !f.Labels.Contains(text)) f.Labels.Add(text);
                        if (text != null && part.Labels.Count < 30 && !part.Labels.Contains(text)) part.Labels.Add(text);
                        continue;
                    }
                    int id;
                    if (!known.TryGetValue(at, out id))
                    {
                        string text = view.Symbol(at);
                        if (!wanted.TryGetValue(text, out id)) id = 0;
                        if (id == 0 && (text.StartsWith("net/minecraft/", StringComparison.Ordinal) || text.StartsWith("Lnet/minecraft/", StringComparison.Ordinal))) id = -1;
                        known[at] = id;
                    }
                    if (id == 0) continue;
                    if (id < 0) { f.Game = true; continue; }
                    if (here == null) here = new HashSet<int>();
                    here.Add(id);
                }
                if (here == null) continue;
                Dictionary<string, bool> did = new Dictionary<string, bool>();
                foreach (KeyValuePair<string, int[]> act in acts)
                    if (!did.ContainsKey(act.Key) && Array.TrueForAll(act.Value, here.Contains)) { did[act.Key] = true; int was; f.Acts.TryGetValue(act.Key, out was); f.Acts[act.Key] = was + 1; part.Acts[act.Key] = 1; }
                if ((did.ContainsKey("attack") || did.ContainsKey("turn") || did.ContainsKey("click")) && acting.Count < 5000) acting[c.Name] = new List<string>(did.Keys);
            }

            // Everything that acts on the game must come from some file. The server compares these names with the files the scan found.
            List<object> unknown = new List<object>(), touching = new List<object>();
            List<string> habits = new List<string>();
            foreach (Family f in families.Values) foreach (string habit in f.Habits) if (habits.Count < 60) habits.Add(habit + "=" + f.Name);
            d["habits"] = habits;
            foreach (Family f in families.Values)
            {
                if (f.Game && f.Acts.Count > 0 && touching.Count < 400)
                {
                    Dictionary<string, object> t = new Dictionary<string, object>();
                    t["name"] = f.Name; t["count"] = f.Count; t["acts"] = new List<string>(f.Acts.Keys);
                    touching.Add(t);
                }
                bool apart = game > 0 && f.Game && f.Loader != "" && f.Loader.IndexOf("jdk/internal/loader/", StringComparison.Ordinal) < 0 && f.Loader.IndexOf("sun/misc/Launcher", StringComparison.Ordinal) < 0 && !gameLoaders.ContainsKey(f.Loader);
                // Ghost clients often only aim and press keys, without an attack of their own.
                if (!f.Acts.ContainsKey("attack") && !(f.Acts.ContainsKey("click") && f.Acts.ContainsKey("turn")) && f.Labels.Count < 2 && !apart || unknown.Count >= 60) continue;
                Dictionary<string, object> o = new Dictionary<string, object>();
                o["name"] = f.Name; o["loader"] = f.Loader; o["count"] = f.Count; o["acts"] = f.Acts; o["labels"] = f.Labels; o["apart"] = apart;
                if (f.Parts.Count > 1)
                {
                    List<object> parts = new List<object>();
                    foreach (Family t in f.Parts.Values)
                    {
                        if (t.Acts.Count == 0 && t.Labels.Count == 0 || parts.Count >= 80) continue;
                        Dictionary<string, object> q = new Dictionary<string, object>();
                        q["name"] = t.Name; q["acts"] = new List<string>(t.Acts.Keys); q["labels"] = t.Labels;
                        parts.Add(q);
                    }
                    o["parts"] = parts;
                }
                unknown.Add(o);
            }
            d["families"] = unknown; d["touching"] = touching;
            d["outside"] = ids2; d["outsideCount"] = marked; d["gameClasses"] = game;
            d["natives"] = natives; d["moved"] = moved;
            long can = view.Address("JvmtiExport._can_hotswap_or_post_breakpoint");
            // From Java 24 on this is always on, so there it says nothing. Off in a clean game was checked on 17 and 21.
            long current = view.Address("JDK_Version._current"), major = view.Address("JDK_Version._major");
            int java = current > 0 && major >= 0 ? view.Byte(current + major) : 0;
            d["java"] = java;
            d["rewritable"] = java >= 17 && java <= 21 && can > 0 && view.Byte(can) == 1;
            d["deep"] = done && game > 500;
            if (done && game > 500) d["merged"] = merged;
            if (done && game > 500) d["acting"] = acting; // compared with the mod files at the end, never sent
        }

        // A mod changes Minecraft by having its code merged into Minecraft's own classes. The loader writes down next to each piece where it came from.
        // That note stays for as long as the game runs, also when the mod deletes its file or leaves the list of mods.
        const string MergedMark = "Lorg/spongepowered/asm/mixin/transformer/meta/MixinMerged;";
        static readonly Regex SourceFile = new Regex("\\.(java|kt|scala|groovy|class|json)$"); // the name of the file the code was written in
        static readonly Regex DottedName = new Regex("^[A-Za-z_][\\w$]*(\\.[A-Za-z_$][\\w$]*)+$", RegexOptions.CultureInvariant);

        static void Merged(JavaView view, LoadedClass c, byte[] tags, byte[] slots, Dictionary<long, string> dotted, ref long marker, Dictionary<string, string> merged)
        {
            int n = view.Pool(c, tags, slots);
            bool has = false;
            for (int i = 1; i < n && !has; i++)
            {
                if (tags[i] != 1) continue;
                long at = BitConverter.ToInt64(slots, i * 8);
                if (marker == 0 && !dotted.ContainsKey(at))
                {
                    string text = view.Symbol(at);
                    dotted[at] = text.Length < 200 && DottedName.IsMatch(text) ? text : null;
                    if (text == MergedMark) marker = at;
                }
                has = marker != 0 && at == marker;
            }
            if (!has) return;
            HashSet<long> texts = new HashSet<long>(); // what the code itself says, like setting names
            for (int i = 1; i < n; i++) if (tags[i] == 8) texts.Add(BitConverter.ToInt64(slots, i * 8));
            for (int i = 1; i < n; i++)
            {
                if (tags[i] != 1) continue;
                long at = BitConverter.ToInt64(slots, i * 8);
                if (texts.Contains(at)) continue;
                string text;
                if (!dotted.TryGetValue(at, out text)) { text = view.Symbol(at); dotted[at] = text = text.Length < 200 && DottedName.IsMatch(text) ? text : null; }
                if (text != null && !SourceFile.IsMatch(text) && merged.Count < 12000 && !merged.ContainsKey(text)) merged[text] = c.Name;
            }
        }

        // Minecraft has no functions written outside Java, and all of its code runs from Java's own code area.
        void Patched(IntPtr h, JavaView view, LoadedClass c, long low, long high, Dictionary<long, bool> entries, List<Span> loaded, List<string> natives, List<string> moved)
        {
            if (low == 0 || high <= low) return;
            foreach (MethodAt m in view.Methods(c))
            {
                if (m.Native && natives.Count < 20) natives.Add(c.Name + "." + view.NameOf(m));
                foreach (long to in m.Entries)
                {
                    if (to == 0) continue;
                    bool odd;
                    if (!entries.TryGetValue(to, out odd))
                    {
                        if (to < low || to >= high) odd = true;
                        else
                        {
                            // A redirect is a jump as the very first thing, to somewhere outside that area.
                            long jump = view.Jump(to);
                            odd = jump != 0 && (jump < low || jump >= high) && Owner(h, jump, loaded) != "";
                        }
                        entries[to] = odd;
                    }
                    if (!odd) continue;
                    if (moved.Count < 20) moved.Add(c.Name + "." + view.NameOf(m));
                    break;
                }
            }
        }
    }
}
