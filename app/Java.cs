using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;

// Reads the list of classes Java has loaded, straight from the game's memory. Java describes its own layout for tools like this.
// Nothing is written to the game and nothing runs inside it.
namespace BountyLens
{
    sealed class LoadedClass { public string Name, Loader; public long Address; }
    struct MethodAt { public long Address; public bool Native; public long[] Entries; }

    sealed class JavaView
    {
        [DllImport("kernel32.dll")] static extern bool ReadProcessMemory(IntPtr h, IntPtr address, byte[] buffer, IntPtr size, out IntPtr read);
        const int Block = 65536;
        readonly IntPtr h;
        readonly Dictionary<long, byte[]> blocks = new Dictionary<long, byte[]>();
        readonly Queue<long> order = new Queue<long>();
        public readonly Dictionary<string, long> Fields = new Dictionary<string, long>(), Sizes = new Dictionary<string, long>(); // offset, or address for static fields

        public JavaView(IntPtr process) { h = process; }

        // Whole blocks are kept for a while, because neighbours are nearly always read next.
        byte[] At(long block)
        {
            byte[] b;
            if (blocks.TryGetValue(block, out b)) return b;
            // The oldest block makes room and its memory is used again.
            if (order.Count >= 1000)
            {
                long oldest = order.Dequeue();
                b = blocks[oldest];
                blocks.Remove(oldest);
            }
            if (b == null) b = new byte[Block]; else Array.Clear(b, 0, Block);
            IntPtr read;
            if (!ReadProcessMemory(h, new IntPtr(block), b, new IntPtr(Block), out read))
            {
                // Part of the block may be unreadable: take the pages that are there.
                byte[] page = new byte[4096];
                bool any = false;
                for (int i = 0; i < Block; i += 4096)
                    if (ReadProcessMemory(h, new IntPtr(block + i), page, new IntPtr(4096), out read)) { Array.Copy(page, 0, b, i, 4096); any = true; }
                if (!any) b = null;
            }
            blocks[block] = b;
            order.Enqueue(block);
            return b;
        }

        public bool Read(long at, byte[] to, int count)
        {
            for (int done = 0; done < count; )
            {
                if (at + done < 65536 || at + done > 0x7FFFFFFFFFFF) return false;
                long block = (at + done) & ~(long)(Block - 1);
                int from = (int)(at + done - block), n = Math.Min(count - done, Block - from);
                byte[] b = At(block);
                if (b == null) return false;
                Array.Copy(b, from, to, done, n);
                done += n;
            }
            return true;
        }

        readonly byte[] word = new byte[8];
        public long Long(long at) { return Read(at, word, 8) ? BitConverter.ToInt64(word, 0) : 0; }
        public int Int(long at) { return Read(at, word, 4) ? BitConverter.ToInt32(word, 0) : 0; }

        public string Plain(long at)
        {
            StringBuilder s = new StringBuilder();
            byte[] one = new byte[1];
            while (at != 0 && s.Length < 200 && Read(at, one, 1) && one[0] != 0) { s.Append((char)one[0]); at++; }
            return s.ToString();
        }

        // The tables in jvm.dll that say where everything is. They are in every Java since version 5.
        public bool Open(Func<string, long> export)
        {
            string s = "gHotSpotVMStruct";
            long at = Long(export(s + "s")), stride = Long(export(s + "EntryArrayStride"));
            long type = Long(export(s + "EntryTypeNameOffset")), field = Long(export(s + "EntryFieldNameOffset")), fixedAt = Long(export(s + "EntryIsStaticOffset")), offset = Long(export(s + "EntryOffsetOffset")), address = Long(export(s + "EntryAddressOffset"));
            if (at == 0 || stride < 24 || stride > 200) return false;
            for (int i = 0; i < 20000; i++, at += stride)
            {
                long name = Long(at + type);
                if (name == 0) break;
                Fields[Plain(name) + "." + Plain(Long(at + field))] = Int(at + fixedAt) != 0 ? Long(at + address) : Long(at + offset);
            }
            s = "gHotSpotVMType";
            at = Long(export(s + "s")); stride = Long(export(s + "EntryArrayStride"));
            type = Long(export(s + "EntryTypeNameOffset"));
            long size = Long(export(s + "EntrySizeOffset"));
            for (int i = 0; i < 20000 && at != 0 && stride >= 24 && stride <= 200; i++, at += stride)
            {
                long name = Long(at + type);
                if (name == 0) break;
                Sizes[Plain(name)] = Long(at + size);
            }
            return Fields.ContainsKey("ClassLoaderDataGraph._head") && Fields.ContainsKey("ClassLoaderData._klasses") && Fields.ContainsKey("Klass._next_link") && Fields.ContainsKey("Symbol._body");
        }

        public string Symbol(long at)
        {
            if (at == 0 || !Read(at + Fields["Symbol._length"], word, 2)) return "";
            int n = BitConverter.ToUInt16(word, 0);
            if (n == 0 || n > 1000) return "";
            byte[] b = new byte[n];
            return Read(at + Fields["Symbol._body"], b, n) ? Encoding.UTF8.GetString(b) : "";
        }

        long F(string name) { long v; return Fields.TryGetValue(name, out v) ? v : -1; }
        public long Address(string name) { return F(name); }
        public long Static(string name) { long at = F(name); return at < 0 ? 0 : Long(at); }
        public int Byte(long at) { return Read(at, word, 1) ? word[0] : -1; }

        // Programs outside Java must ask it for a function or field before they can use it, and Java keeps that on the class.
        public bool AskedFromOutside(LoadedClass c)
        {
            long functions = F("InstanceKlass._methods_jmethod_ids"), fields = F("InstanceKlass._jni_ids");
            return functions >= 0 && Long(c.Address + functions) != 0 || fields >= 0 && Long(c.Address + fields) != 0;
        }

        // The names and texts a class uses. Returns how many there are.
        public int Pool(LoadedClass c, byte[] tags, byte[] slots)
        {
            long size, at = F("InstanceKlass._constants"), data = F("Array<u1>._data");
            if (at < 0 || F("ConstantPool._length") < 0 || F("ConstantPool._tags") < 0 || !Sizes.TryGetValue("ConstantPool", out size)) return 0;
            long pool = Long(c.Address + at);
            int n = pool == 0 ? 0 : Int(pool + F("ConstantPool._length"));
            if (n < 2 || n > 65535) return 0;
            return Read(Long(pool + F("ConstantPool._tags")) + (data < 0 ? 4 : data), tags, n) && Read(pool + size, slots, n * 8) ? n : 0;
        }

        public IEnumerable<MethodAt> Methods(LoadedClass c)
        {
            long list = F("InstanceKlass._methods") < 0 ? 0 : Long(c.Address + F("InstanceKlass._methods")), start = F("Array<Method*>._data");
            int n = list == 0 ? 0 : Int(list + Math.Max(0, F("Array<Method*>._length")));
            if (n <= 0 || n > 65535) yield break;
            long flags = F("Method._access_flags"), a = F("Method._i2i_entry"), b = F("Method._from_compiled_entry"), e = F("Method._from_interpreted_entry");
            for (int i = 0; i < n; i++)
            {
                long m = Long(list + (start < 0 ? 8 : start) + i * 8);
                if (m == 0) continue;
                MethodAt one = new MethodAt();
                one.Address = m; one.Native = (Int(m + flags) & 0x100) != 0;
                one.Entries = new long[] { a < 0 ? 0 : Long(m + a), b < 0 ? 0 : Long(m + b), e < 0 ? 0 : Long(m + e) };
                yield return one;
            }
        }

        // The number is read first: every read uses the same small buffer.
        string Name(long index, long constants)
        {
            if (!Sizes.ContainsKey("ConstantPool") || !Read(index, word, 2)) return "";
            int number = BitConverter.ToUInt16(word, 0);
            return Symbol(Long(Long(constants) + Sizes["ConstantPool"] + number * 8));
        }

        public string NameOf(MethodAt m)
        {
            long fixedPart = Long(m.Address + F("Method._constMethod"));
            return Name(fixedPart + F("ConstMethod._name_index"), fixedPart + F("ConstMethod._constants"));
        }

        // Where the first instruction jumps to, or 0 when it is not a jump.
        readonly byte[] code = new byte[16];
        public long Jump(long at)
        {
            if (!Read(at, code, 16)) return 0;
            if (code[0] == 0xE9) return at + 5 + BitConverter.ToInt32(code, 1);
            if (code[0] == 0x48 && code[1] == 0xB8 && code[10] == 0xFF && code[11] == 0xE0) return BitConverter.ToInt64(code, 2);
            if (code[0] == 0x49 && code[1] >= 0xB8 && code[1] <= 0xBB && code[10] == 0x41 && code[11] == 0xFF) return BitConverter.ToInt64(code, 2);
            if (code[0] == 0xFF && code[1] == 0x25) return Long(at + 6 + BitConverter.ToInt32(code, 2));
            return 0;
        }

        // Which kind of loader this is: "" for Java's own, "?" when it cannot be told.
        string Loader(long data)
        {
            long handle = Long(data + F("ClassLoaderData._class_loader"));
            if (handle == 0) return "";
            long o = Long(handle);
            if (o == 0) return "";
            if ((o & 7) != 0 || o > 0x7FFFFFFFFFFF) return "?";
            long narrow = F("oopDesc._metadata._compressed_klass"), at = F("CompressedKlassPointers._narrow_klass._base"), shift = F("CompressedKlassPointers._narrow_klass._shift");
            if (at < 0) { at = F("CompressedKlassPointers._base"); shift = F("CompressedKlassPointers._shift"); }
            if (narrow < 0 || at < 0 || shift < 0) return "?";
            long klass = Long(at) + ((long)(uint)Int(o + narrow) << Int(shift));
            string name = Symbol(Long(klass + F("Klass._name")));
            return name == "" ? "?" : name;
        }

        public List<LoadedClass> Classes(Stopwatch clock, int limit)
        {
            List<LoadedClass> all = new List<LoadedClass>();
            long data = Long(F("ClassLoaderDataGraph._head")), next = F("ClassLoaderData._next"), first = F("ClassLoaderData._klasses"), link = F("Klass._next_link"), named = F("Klass._name");
            Dictionary<long, bool> seen = new Dictionary<long, bool>();
            for (; data != 0 && !seen.ContainsKey(data) && seen.Count < 200000 && clock.ElapsedMilliseconds < limit; data = Long(data + next))
            {
                seen[data] = true;
                string loader = null;
                int n = 0;
                for (long k = Long(data + first); k != 0 && n < 200000 && clock.ElapsedMilliseconds < limit; k = Long(k + link), n++)
                {
                    string name = Symbol(Long(k + named));
                    if (name == "" || name[0] == '[') continue;
                    if (loader == null) loader = Loader(data);
                    LoadedClass c = new LoadedClass();
                    c.Name = name; c.Loader = loader; c.Address = k;
                    all.Add(c);
                }
            }
            return all;
        }

        // Where the game goes when it runs a method: machine code for native ones, Java's own runner for the rest.
        public IEnumerable<KeyValuePair<string, long>> Entries(LoadedClass c, Dictionary<long, bool> runners)
        {
            long list = Long(c.Address + F("InstanceKlass._methods")), size;
            if (list == 0 || F("InstanceKlass._methods") < 0 || !Sizes.TryGetValue("Method", out size)) yield break;
            int n = Int(list + Math.Max(0, F("Array<Method*>._length")));
            if (n <= 0 || n > 65535) yield break;
            long start = F("Array<Method*>._data"); if (start < 0) start = 8;
            long flags = F("Method._access_flags"), fixedPart = F("Method._constMethod"), constants = F("ConstMethod._constants"), index = F("ConstMethod._name_index");
            for (int i = 0; i < n; i++)
            {
                long m = Long(list + start + i * 8);
                if (m == 0) continue;
                long to = (Int(m + flags) & 0x100) != 0 ? Long(m + size) : 0, cm = Long(m + fixedPart), runner = Long(m + F("Method._i2i_entry"));
                bool first = runner != 0 && !runners.ContainsKey(runner); // only a few dozen different ones exist
                if (first) runners[runner] = true;
                if (to == 0 && !first) continue;
                string name = Name(cm + index, cm + constants);
                if (to != 0) yield return new KeyValuePair<string, long>(c.Name + "." + name, to);
                if (first) yield return new KeyValuePair<string, long>(c.Name + "." + name, runner);
            }
        }
    }

    public partial class Scanner
    {
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode)] static extern IntPtr LoadLibraryExW(string file, IntPtr zero, uint flags);
        [DllImport("kernel32.dll", CharSet = CharSet.Ansi)] static extern IntPtr GetProcAddress(IntPtr library, string name);
        [DllImport("kernel32.dll")] static extern bool FreeLibrary(IntPtr library);

        static readonly Regex JavasOwn = new Regex("^(java|javax|jdk|sun|com/sun|org/(xml|w3c|ietf|jcp)|netscape|apple|com/azul|com/oracle|oracle|org/graalvm|com/ibm|com/jetbrains)/");

        // A cheat that is put into a running game has no file in the mods folder, but Java still has to load its classes.
        // Only names that match the list for this scan, or that have no business being there, leave the PC.
        Dictionary<string, object> Classes(int pid)
        {
            Dictionary<string, object> d = new Dictionary<string, object>();
            IntPtr h = OpenProcess(0x0400 | 0x0010, false, pid), file = IntPtr.Zero;
            if (h == IntPtr.Zero) return d; // the other memory checks already report this
            try
            {
                List<Span> loaded = Loaded(pid);
                Span jvm = loaded.Find(delegate(Span s) { return s.Path.EndsWith("\\jvm.dll", StringComparison.OrdinalIgnoreCase); });
                if (jvm == null || (file = LoadLibraryExW(jvm.Path, IntPtr.Zero, 1)) == IntPtr.Zero) return d; // 1: look up names only, run nothing
                JavaView view = new JavaView(h);
                if (!view.Open(delegate(string name) { long at = GetProcAddress(file, name).ToInt64(); return at == 0 ? 0 : at - file.ToInt64() + jvm.Start; }))
                {
                    notes.Add("This Java does not say where its classes are, so they were not listed.");
                    return d;
                }
                Stopwatch clock = Stopwatch.StartNew();
                List<LoadedClass> all = view.Classes(clock, 15000);
                List<string> packages = new List<string>(), cheats = new List<string>(), features = new List<string>(), own = new List<string>();
                foreach (string id in CheatIds) if (id.IndexOf('/') > 0) packages.Add(id + "/");
                Regex wanted = ModuleNames;
                Dictionary<string, int> per = new Dictionary<string, int>();
                foreach (LoadedClass c in all)
                {
                    string name = c.Name.Split('+')[0], hit = packages.Find(delegate(string p) { return name.StartsWith(p, StringComparison.OrdinalIgnoreCase); });
                    if (hit != null)
                    {
                        int n; per.TryGetValue(hit, out n); per[hit] = n + 1;
                        if (n < 3 && cheats.Count < 60) cheats.Add(name);
                    }
                    else if (wanted != null && features.Count < 300)
                    {
                        string outer = name.Split('$')[0]; // parts of a class count as the class
                        if (wanted.IsMatch(outer.Substring(outer.LastIndexOf('/') + 1)) && !features.Contains(outer)) features.Add(outer);
                    }
                    if ((c.Loader == "" || c.Loader.EndsWith("$PlatformClassLoader")) && own.Count < 20 && !JavasOwn.IsMatch(name)) own.Add(name);
                }
                List<string> hidden = new List<string>();
                Dictionary<long, bool> runners = new Dictionary<long, bool>();
                Dictionary<long, string> owners = new Dictionary<long, string>();
                foreach (LoadedClass c in all)
                {
                    if (clock.ElapsedMilliseconds > 20000 || hidden.Count >= 20) break;
                    foreach (KeyValuePair<string, long> e in view.Entries(c, runners))
                    {
                        string to;
                        if (!owners.TryGetValue(e.Value & ~4095L, out to)) owners[e.Value & ~4095L] = to = Owner(h, e.Value, loaded);
                        if (to == "hidden" && hidden.Count < 20) hidden.Add(e.Key);
                    }
                }
                // A game that closes or is still starting can give half a list. That must not count as a clean one.
                d["total"] = all.Count; d["full"] = clock.ElapsedMilliseconds < 15000 && all.Count > 1000;
                try { Behaviour(h, view, all, loaded, d); }
                catch (Exception e) { notes.Add("Could not check what the loaded code does: " + e.GetType().Name); }
                d["switches"] = JavaSwitches(view);
                d["cheats"] = cheats; d["features"] = features; d["own"] = own; d["hidden"] = hidden;
            }
            catch (Exception e) { notes.Add("Could not list the classes of the game: " + e.GetType().Name); }
            finally { if (file != IntPtr.Zero) FreeLibrary(file); CloseHandle(h); }
            return d;
        }
    }
}
