using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.IO.Compression;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading.Tasks;
using Microsoft.Win32;

// Deeper checks of the running game and of program files on the PC. Read-only, like the rest.
namespace BountyLens
{
    public partial class Scanner
    {
        int notLooked;
        public string[] Content = new string[0]; // what to look for inside program files; sent by the server for each scan

        [DllImport("psapi.dll", CharSet = CharSet.Unicode)] static extern int GetMappedFileNameW(IntPtr process, IntPtr address, StringBuilder name, int size);
        [DllImport("psapi.dll", SetLastError = true)] static extern bool QueryWorkingSetEx(IntPtr process, [In, Out] PageInfo[] pages, int bytes);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode)] static extern int QueryDosDeviceW(string drive, StringBuilder target, int size);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode)] static extern bool QueryFullProcessImageNameW(IntPtr process, int flags, StringBuilder name, ref int size);

        [StructLayout(LayoutKind.Sequential)] struct PageInfo { public IntPtr Address; public IntPtr State; }
        [StructLayout(LayoutKind.Sequential)] struct Area { public int Left, Top, Right, Bottom; }
        delegate bool EachWindow(IntPtr window, IntPtr extra);
        [DllImport("user32.dll")] static extern bool EnumWindows(EachWindow each, IntPtr extra);
        [DllImport("user32.dll")] static extern bool IsWindowVisible(IntPtr window);
        [DllImport("user32.dll")] static extern int GetWindowThreadProcessId(IntPtr window, out int pid);
        [DllImport("user32.dll")] static extern bool GetWindowRect(IntPtr window, out Area area);
        [DllImport("user32.dll")] static extern int GetWindowLongW(IntPtr window, int index);
        [DllImport("user32.dll")] static extern bool GetWindowDisplayAffinity(IntPtr window, out int affinity);

        static List<Span> Loaded(int pid)
        {
            List<Span> loaded = new List<Span>();
            using (Process p = Process.GetProcessById(pid))
                foreach (ProcessModule m in p.Modules)
                {
                    Span s = new Span();
                    s.Start = m.BaseAddress.ToInt64(); s.End = s.Start + m.ModuleMemorySize; s.Path = m.FileName;
                    loaded.Add(s);
                }
            return loaded;
        }

        static bool InWindows(string path) { return path.StartsWith(Environment.GetFolderPath(Environment.SpecialFolder.Windows) + "\\", StringComparison.OrdinalIgnoreCase); }

        // Everything about one running game that needs its memory map.
        void Deep(int pid, Dictionary<string, object> d)
        {
            List<string> unlisted = new List<string>();
            List<object> rewritten = new List<object>(), tables = new List<object>();
            d["unlisted"] = unlisted; d["rewritten"] = rewritten; d["tables"] = tables;
            IntPtr h = OpenProcess(0x0400 | 0x0010, false, pid);
            if (h == IntPtr.Zero) { gaps.Add("Could not check the game's libraries closely."); return; }
            try
            {
                List<Span> loaded = Loaded(pid);
                Libraries(h, loaded, unlisted, rewritten);
                foreach (Span m in loaded)
                {
                    string name = Path.GetFileName(m.Path).ToLowerInvariant();
                    if (Array.IndexOf(Compared, name) < 0 || !File.Exists(m.Path)) continue;
                    try { Tables(h, m, name, loaded, tables); }
                    catch (Exception e) { gaps.Add("Could not check the tables of " + name + ": " + e.GetType().Name); }
                }
            }
            catch (Exception e) { gaps.Add("Could not check the game's libraries closely: " + e.GetType().Name); }
            finally { CloseHandle(h); }
        }

        // Libraries that are mapped but missing from the game's own list, and libraries whose code was written over.
        void Libraries(IntPtr h, List<Span> loaded, List<string> unlisted, List<object> rewritten)
        {
            Dictionary<long, Span> known = new Dictionary<long, Span>();
            foreach (Span s in loaded) known[s.Start] = s;
            Dictionary<long, List<PageInfo>> code = new Dictionary<long, List<PageInfo>>();
            IntPtr size = new IntPtr(Marshal.SizeOf(typeof(MBI)));
            long address = 0;
            MBI info;
            while (VirtualQueryEx(h, new IntPtr(address), out info, size) != IntPtr.Zero)
            {
                long start = info.BaseAddress.ToInt64(), length = info.RegionSize.ToInt64(), owner = info.AllocationBase.ToInt64();
                if (info.State == 0x1000 && info.Type == 0x1000000 && (info.Protect & 0xF0) != 0)
                {
                    if (!code.ContainsKey(owner)) code[owner] = new List<PageInfo>();
                    for (long at = start; at < start + length; at += 4096)
                    {
                        PageInfo page = new PageInfo();
                        page.Address = new IntPtr(at);
                        code[owner].Add(page);
                    }
                }
                if (length <= 0 || start + length <= address) break;
                address = start + length;
            }
            foreach (KeyValuePair<long, List<PageInfo>> image in code)
            {
                Span s;
                if (!known.TryGetValue(image.Key, out s))
                {
                    string path = MappedPath(h, image.Key);
                    if (unlisted.Count < 20) unlisted.Add(path == "" ? "(no file)" : Redact(path));
                    continue;
                }
                // Windows shares a library's code between programs until somebody writes to it.
                PageInfo[] pages = image.Value.ToArray();
                if (!QueryWorkingSetEx(h, pages, pages.Length * Marshal.SizeOf(typeof(PageInfo)))) continue;
                int changed = 0;
                foreach (PageInfo page in pages)
                {
                    long state = page.State.ToInt64();
                    if ((state & 1) != 0 && (state & 0x8000) == 0) changed++;
                }
                if (changed < 8 || rewritten.Count >= 100 || s.Path.IndexOf("\\DriverStore\\", StringComparison.OrdinalIgnoreCase) >= 0) continue; // a hook or two is normal, and graphics drivers rewrite themselves
                Dictionary<string, object> d = new Dictionary<string, object>();
                d["path"] = Redact(s.Path); d["changed"] = changed; d["pages"] = pages.Length;
                rewritten.Add(d);
            }
        }

        static string MappedPath(IntPtr h, long address)
        {
            StringBuilder name = new StringBuilder(1024), target = new StringBuilder(1024);
            if (GetMappedFileNameW(h, new IntPtr(address), name, name.Capacity) == 0) return "";
            string path = name.ToString();
            foreach (DriveInfo drive in DriveInfo.GetDrives())
            {
                string letter = drive.Name.TrimEnd('\\');
                if (QueryDosDeviceW(letter, target, target.Capacity) != 0 && path.StartsWith(target + "\\", StringComparison.OrdinalIgnoreCase)) return letter + path.Substring(target.Length);
            }
            return path;
        }

        // A hook can also leave the code alone and change the address lists the code jumps through.
        void Tables(IntPtr h, Span m, string name, List<Span> loaded, List<object> result)
        {
            byte[] f = File.ReadAllBytes(m.Path);
            int pe = BitConverter.ToInt32(f, 0x3C), count = BitConverter.ToUInt16(f, pe + 6), opt = pe + 24;
            if (BitConverter.ToUInt16(f, opt) != 0x20B) return;
            int table = opt + BitConverter.ToUInt16(f, pe + 20);
            byte[] head = new byte[4096];
            IntPtr read;
            if (!ReadProcessMemory(h, new IntPtr(m.Start), head, new IntPtr(head.Length), out read) || pe + 12 > head.Length
                || BitConverter.ToInt32(head, pe + 8) != BitConverter.ToInt32(f, pe + 8)) return; // not the same version as the file
            byte[] live = new byte[m.End - m.Start];
            for (int at = 0; at < live.Length; at += 4096) // page by page: some pages may not be readable
            {
                byte[] page = new byte[4096];
                if (ReadProcessMemory(h, new IntPtr(m.Start + at), page, new IntPtr(4096), out read)) Array.Copy(page, 0, live, at, Math.Min(4096, live.Length - at));
            }
            int reported = 0;

            // Functions this library borrows from others.
            int import = Offset(f, table, count, BitConverter.ToInt32(f, opt + 112 + 8));
            for (int i = import; i > 0 && i + 20 <= f.Length && BitConverter.ToInt32(f, i + 12) != 0; i += 20)
            {
                string from = Text(f, Offset(f, table, count, BitConverter.ToInt32(f, i + 12)));
                int names = BitConverter.ToInt32(f, i), slots = BitConverter.ToInt32(f, i + 16);
                int list = Offset(f, table, count, names != 0 ? names : slots);
                for (int n = 0; list > 0 && list + n * 8 + 8 <= f.Length && n < 5000; n++)
                {
                    long entry = BitConverter.ToInt64(f, list + n * 8);
                    if (entry == 0 || slots + n * 8 + 8 > live.Length) break;
                    string to = Owner(h, BitConverter.ToInt64(live, slots + n * 8), loaded);
                    if (to == "" || to != "hidden" && (InWindows(to) || string.Equals(Path.GetFileName(to), from, StringComparison.OrdinalIgnoreCase) || string.Equals(to, m.Path, StringComparison.OrdinalIgnoreCase))) continue;
                    Table(result, name, entry < 0 ? from : Text(f, Offset(f, table, count, (int)entry) + 2), to, ref reported);
                }
            }

            // Java's own function lists. Each address in the file should still point into the same library.
            if (name != "jvm.dll" && name != "java.dll") return;
            long wanted = BitConverter.ToInt64(f, opt + 24);
            // The library itself lists a few slots that Windows fills in when it loads it (Control Flow Guard).
            Dictionary<long, bool> windows = new Dictionary<long, bool>();
            int config = Offset(f, table, count, BitConverter.ToInt32(f, opt + 112 + 10 * 8));
            if (config > 0 && config + 4 <= f.Length)
                for (int i = config + 8; i + 8 <= Math.Min(f.Length, config + BitConverter.ToInt32(f, config)); i += 4) windows[BitConverter.ToInt64(f, i) - wanted] = true;
            int reloc = Offset(f, table, count, BitConverter.ToInt32(f, opt + 112 + 5 * 8)), end = reloc + BitConverter.ToInt32(f, opt + 112 + 5 * 8 + 4);
            while (reloc > 0 && reloc + 8 <= end && reloc + 8 <= f.Length)
            {
                int page = BitConverter.ToInt32(f, reloc), block = BitConverter.ToInt32(f, reloc + 4);
                if (block < 8) break;
                for (int i = reloc + 8; i + 2 <= reloc + block && i + 2 <= f.Length; i += 2)
                {
                    int entry = BitConverter.ToUInt16(f, i), rva = page + (entry & 0xFFF);
                    if (entry >> 12 != 10 || rva + 8 > live.Length || windows.ContainsKey(rva)) continue;
                    int raw = Offset(f, table, count, rva);
                    if (raw == 0 || raw + 8 > f.Length) continue;
                    long was = BitConverter.ToInt64(f, raw) - wanted, now = BitConverter.ToInt64(live, rva);
                    if (now == was + m.Start || !IsCode(f, table, count, was) || now >= m.Start && now < m.End) continue;
                    string to = Owner(h, now, loaded);
                    if (to == "hidden" || to != "" && !InWindows(to)) Table(result, name, "list +0x" + rva.ToString("x"), to, ref reported);
                }
                reloc += block;
            }
        }

        void Table(List<object> result, string dll, string at, string to, ref int reported)
        {
            if (++reported > 12) return;
            Dictionary<string, object> d = new Dictionary<string, object>();
            d["dll"] = dll; d["at"] = at; d["to"] = to == "hidden" ? to : Redact(to);
            result.Add(d);
        }

        static string Text(byte[] f, int at)
        {
            int end = at;
            while (at > 2 && end < f.Length && f[end] != 0 && end - at < 100) end++;
            return at > 2 ? Encoding.ASCII.GetString(f, at, end - at) : "";
        }

        static bool IsCode(byte[] f, int table, int count, long rva)
        {
            for (int i = 0; i < count; i++)
            {
                int s = table + i * 40, start = BitConverter.ToInt32(f, s + 12);
                if (rva >= start && rva < start + BitConverter.ToInt32(f, s + 8)) return (BitConverter.ToUInt32(f, s + 36) & 0x20000000) != 0;
            }
            return false;
        }

        // The library an address belongs to, "hidden" for small runnable memory without a file, or "".
        // Java writes its own fast code into one very large block; that is normal.
        string Owner(IntPtr h, long at, List<Span> loaded)
        {
            foreach (Span s in loaded) if (at >= s.Start && at < s.End) return s.Path;
            MBI info, part;
            IntPtr size = new IntPtr(Marshal.SizeOf(typeof(MBI)));
            if (at < 65536 || VirtualQueryEx(h, new IntPtr(at), out info, size) == IntPtr.Zero || info.State != 0x1000 || (info.Protect & 0xF0) == 0) return "";
            if (info.Type == 0x1000000) return "hidden"; // a mapped library that is not on the game's list
            long owner = info.AllocationBase.ToInt64(), end = owner;
            while (end - owner < 16L << 20 && VirtualQueryEx(h, new IntPtr(end), out part, size) != IntPtr.Zero && part.AllocationBase.ToInt64() == owner) end += part.RegionSize.ToInt64();
            return end - owner < 16L << 20 ? "hidden" : "";
        }

        // Launch options that swap Java's own code for other files.
        List<string> JavaOptions(string cmd)
        {
            List<string> found = new List<string>();
            foreach (Match m in Regex.Matches(cmd, "(?:^|\\s)\"?(-Xbootclasspath(?:/[ap])?|--patch-module|-XX:Flags|-XX:VMOptionsFile)[:=\\s]\\s*(?:\"([^\"]+)\"|([^\\s\"]+))"))
                if (found.Count < 10) found.Add(m.Groups[1].Value + " " + Redact(m.Groups[2].Success ? m.Groups[2].Value : m.Groups[3].Value));
            return found;
        }

        // Programs that hide their window from recordings, or draw an invisible click-through window over the game.
        List<object> Screens(List<object> processes)
        {
            List<object> result = new List<object>();
            Dictionary<int, bool> games = new Dictionary<int, bool>();
            foreach (object o in processes) games[(int)((Dictionary<string, object>)o)["pid"]] = true;
            List<Area> screens = new List<Area>();
            List<KeyValuePair<IntPtr, int>> windows = new List<KeyValuePair<IntPtr, int>>();
            EachWindow each = delegate(IntPtr w, IntPtr extra)
            {
                int pid;
                Area a;
                if (!IsWindowVisible(w) || GetWindowThreadProcessId(w, out pid) == 0 || !GetWindowRect(w, out a)) return true;
                windows.Add(new KeyValuePair<IntPtr, int>(w, pid));
                if (games.ContainsKey(pid) && (GetWindowLongW(w, -20) & 0x20) == 0 && a.Right - a.Left > 300) screens.Add(a);
                return true;
            };
            EnumWindows(each, IntPtr.Zero);
            GC.KeepAlive(each);
            Dictionary<string, bool> seen = new Dictionary<string, bool>();
            int self;
            using (Process me = Process.GetCurrentProcess()) self = me.Id;
            foreach (KeyValuePair<IntPtr, int> w in windows)
            {
                if (w.Value == self) continue;
                Area a;
                int hidden;
                GetWindowRect(w.Key, out a);
                string why = GetWindowDisplayAffinity(w.Key, out hidden) && hidden != 0 ? "hidden" : "";
                int style = GetWindowLongW(w.Key, -20); // layered, click-through and always on top
                if (why == "" && (style & 0x80028) == 0x80028)
                    foreach (Area g in screens)
                    {
                        long wide = Math.Min(a.Right, g.Right) - Math.Max(a.Left, g.Left), high = Math.Min(a.Bottom, g.Bottom) - Math.Max(a.Top, g.Top);
                        if (wide > 0 && high > 0 && wide * high * 10 >= (long)(g.Right - g.Left) * (g.Bottom - g.Top) * 6) why = "overlay";
                    }
                if (why == "") continue;
                string path = ProgramOf(w.Value);
                if (path != "" && InWindows(path)) continue;
                string name = games.ContainsKey(w.Value) ? "the game" : path == "" ? "(unknown program)" : Path.GetFileName(path);
                if (seen.ContainsKey(why + name) || result.Count >= 20) continue;
                seen[why + name] = true;
                Dictionary<string, object> d = new Dictionary<string, object>();
                d["name"] = name; d["why"] = why; d["signed"] = path != "" && IsSigned(path); d["game"] = games.ContainsKey(w.Value);
                result.Add(d);
            }
            return result;
        }

        static string ProgramOf(int pid)
        {
            IntPtr h = OpenProcess(0x1000, false, pid);
            if (h == IntPtr.Zero) return "";
            StringBuilder name = new StringBuilder(1024);
            int size = name.Capacity;
            bool ok = QueryFullProcessImageNameW(h, 0, name, ref size);
            CloseHandle(h);
            return ok ? name.ToString() : "";
        }

        // Windows settings that push a library into every program, or run something in place of Java.
        List<string> Loaders()
        {
            List<string> found = new List<string>();
            try
            {
                const string nt = "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\";
                using (RegistryKey k = Registry.LocalMachine.OpenSubKey(nt + "Windows"))
                    if (k != null && Convert.ToString(k.GetValue("LoadAppInit_DLLs")) == "1" && Convert.ToString(k.GetValue("AppInit_DLLs")).Trim() != "")
                        found.Add("AppInit_DLLs: " + Redact(Convert.ToString(k.GetValue("AppInit_DLLs"))));
                using (RegistryKey k = Registry.LocalMachine.OpenSubKey("SYSTEM\\CurrentControlSet\\Control\\Session Manager\\AppCertDlls"))
                    if (k != null) foreach (string v in k.GetValueNames()) found.Add("AppCertDlls: " + Redact(Convert.ToString(k.GetValue(v))));
                foreach (string java in new string[] { "javaw.exe", "java.exe" })
                    using (RegistryKey k = Registry.LocalMachine.OpenSubKey(nt + "Image File Execution Options\\" + java))
                        if (k != null)
                            foreach (string v in new string[] { "Debugger", "VerifierDlls" })
                                if (k.GetValue(v) != null) found.Add(java + " " + v + ": " + Redact(Convert.ToString(k.GetValue(v))));
            }
            catch (Exception e) { notes.Add("Could not check library settings: " + e.GetType().Name); }
            return found;
        }

        // ---- what program files are made for ----

        // A cheat can be renamed, but it still has to contain what it works with. Only the path and which rule matched are sent.
        List<object> Inside(List<string> executed, bool includeSystem)
        {
            List<object> result = new List<object>();
            if (Content.Length == 0) return result;
            Dictionary<string, DateTime> files = new Dictionary<string, DateTime>(StringComparer.OrdinalIgnoreCase);
            Action<string> offer = delegate(string path)
            {
                try
                {
                    string ext = Path.GetExtension(path).ToLowerInvariant();
                    if (ext != ".dll" && ext != ".exe" && ext != ".jar" || Path.GetFileName(path).IndexOf("ShareScreen", StringComparison.OrdinalIgnoreCase) >= 0) return;
                    FileInfo file = new FileInfo(path);
                    if (file.Exists && file.Length > 400 && file.Length < 48L << 20) files[path] = file.LastWriteTimeUtc > file.CreationTimeUtc ? file.LastWriteTimeUtc : file.CreationTimeUtc;
                }
                catch (Exception) { } // names Windows will not open
            };
            foreach (string folder in new string[] { Path.Combine(profile, "Downloads"), Path.Combine(profile, "Desktop"), Path.Combine(profile, "OneDrive\\Desktop"), Path.Combine(profile, "Documents"), Path.Combine(localAppData, "Temp"), appData })
                foreach (string f in Programs(folder, 2, 4000, false)) offer(f);
            string programs = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
            if (includeSystem)
                foreach (string f in executed)
                {
                    string path = f.Replace("%USERPROFILE%", profile);
                    if (path.Length > 3 && path[1] == ':' && !InWindows(path) && !path.StartsWith(programs, StringComparison.OrdinalIgnoreCase)) offer(path);
                }
            List<string> order = new List<string>(files.Keys);
            order.Sort(delegate(string a, string b) { return files[b].CompareTo(files[a]); }); // newest first
            if (order.Count > 1200) order.RemoveRange(1200, order.Count - 1200);
            Stopwatch clock = Stopwatch.StartNew();
            ParallelOptions options = new ParallelOptions();
            options.MaxDegreeOfParallelism = Math.Max(1, Math.Min(4, Environment.ProcessorCount / 2));
            Parallel.ForEach(order, options, delegate(string path)
            {
                if (clock.ElapsedMilliseconds > 12000) { System.Threading.Interlocked.Increment(ref notLooked); return; }
                try
                {
                    string rule = path.EndsWith(".jar", StringComparison.OrdinalIgnoreCase) ? AgentJar(path) : Rule(File.ReadAllBytes(path));
                    if (rule == "" || rule != "agent" && IsSigned(path)) return;
                    Dictionary<string, object> d = new Dictionary<string, object>();
                    d["path"] = Redact(path); d["rule"] = rule;
                    lock (result) if (result.Count < 60) result.Add(d);
                }
                catch (Exception) { } // in use, or not a real program
            });
            return result;
        }

        // A rule is a name and some groups, one per line. Every group needs one of its words (split by |) in the file.
        string Rule(byte[] bytes)
        {
            string text = Encoding.GetEncoding(28591).GetString(bytes);
            foreach (string rule in Content)
            {
                string[] lines = rule.Split('\n');
                bool all = lines.Length > 1;
                for (int i = 1; i < lines.Length && all; i++)
                {
                    bool any = false;
                    foreach (string word in lines[i].Split('|'))
                        if (text.IndexOf(word, StringComparison.Ordinal) >= 0 || text.IndexOf(string.Join("\0", Array.ConvertAll(word.ToCharArray(), Convert.ToString)), StringComparison.Ordinal) >= 0) { any = true; break; }
                    all = any;
                }
                if (all) return lines[0];
            }
            return "";
        }

        // A jar that says it can be attached to a Java program that is already running.
        static string AgentJar(string path)
        {
            using (ZipArchive zip = ZipFile(path))
            {
                ZipArchiveEntry manifest = zip.GetEntry("META-INF/MANIFEST.MF");
                if (manifest == null || manifest.Length > 1 << 20) return "";
                using (StreamReader r = new StreamReader(manifest.Open())) return Regex.IsMatch(r.ReadToEnd(), "^Agent-Class:", RegexOptions.Multiline) ? "agent" : "";
            }
        }

        static ZipArchive ZipFile(string path) { return new ZipArchive(new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete), ZipArchiveMode.Read); }
    }
}
