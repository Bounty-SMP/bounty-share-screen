using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;

namespace BountyLens
{
    // Things that are made to stay out of sight: libraries that were loaded by hand, hooks that change no code, disks inside a file and folders the virus scanner may not look in.
    public partial class Scanner
    {
        [DllImport("kernel32.dll")] static extern bool GetThreadContext(IntPtr thread, IntPtr context);
        [DllImport("ntdll.dll", EntryPoint = "NtQueryInformationThread")] static extern int ThreadBasics(IntPtr thread, int infoClass, byte[] info, int length, IntPtr returned);

        sealed class Area2 { public long Start, End; public bool Runs; public List<long[]> Parts = new List<long[]>(); }

        static Span At(Span[] sorted, long address)
        {
            int low = 0, high = sorted.Length - 1;
            while (low <= high)
            {
                int mid = (low + high) / 2;
                if (address < sorted[mid].Start) high = mid - 1;
                else if (address >= sorted[mid].End) low = mid + 1;
                else return sorted[mid];
            }
            return null;
        }

        void Unseen(int pid, Dictionary<string, object> d)
        {
            List<object> lists = new List<object>(), running = new List<object>(), watched = new List<object>(), guarded = new List<object>();
            d["byHand"] = lists; d["hiddenRuns"] = running; d["watched"] = watched; d["guarded"] = guarded;
            if (IntPtr.Size != 8) return;
            IntPtr h = OpenProcess(0x0400 | 0x0010, false, pid);
            if (h == IntPtr.Zero) { gaps.Add("Could not look for libraries that were loaded by hand."); return; }
            try
            {
                Span[] loaded = Loaded(pid).ToArray();
                Array.Sort(loaded, delegate(Span a, Span b) { return a.Start.CompareTo(b.Start); });
                List<Area2> areas = Areas(h, loaded, guarded);
                // Java keeps its own fast code in one very large block.
                Area2 java = null;
                foreach (Area2 a in areas) if (a.End - a.Start >= 32L << 20 && (java == null || a.End - a.Start > java.End - java.Start)) java = a;
                foreach (Area2 a in areas) if (lists.Count < 10) FunctionList(h, a, loaded, lists);
                if (java != null) areas.Remove(java);
                Threads2(h, pid, loaded, java == null ? new Area2[0] : areas.ToArray(), running, watched);
            }
            catch (Exception e) { gaps.Add("Could not look for libraries that were loaded by hand: " + e.GetType().Name); }
            finally { CloseHandle(h); }
        }

        // All memory without a file that can run, and pages of known libraries that raise an alarm when they are used.
        static List<Area2> Areas(IntPtr h, Span[] loaded, List<object> guarded)
        {
            IntPtr size = new IntPtr(Marshal.SizeOf(typeof(MBI)));
            List<Area2> areas = new List<Area2>();
            Area2 now = null;
            long address = 0;
            MBI info;
            while (VirtualQueryEx(h, new IntPtr(address), out info, size) != IntPtr.Zero)
            {
                long start = info.BaseAddress.ToInt64(), length = info.RegionSize.ToInt64(), owner = info.AllocationBase.ToInt64();
                if (info.State != 0x10000 && info.Type != 0x1000000)
                {
                    if (now == null || now.Start != owner) { now = new Area2(); now.Start = owner; areas.Add(now); }
                    now.End = start + length;
                    if (info.State == 0x1000)
                    {
                        if ((info.Protect & 0xF0) != 0) now.Runs = true;
                        if ((info.Protect & 0x101) == 0) now.Parts.Add(new long[] { start, length });
                    }
                }
                else if (info.State == 0x1000 && info.Type == 0x1000000 && (info.Protect & 0x100) != 0 && (info.Protect & 0xF0) != 0 && guarded.Count < 10)
                {
                    Span s = At(loaded, start);
                    string name = s == null ? "" : Path.GetFileName(s.Path).ToLowerInvariant();
                    if (Array.IndexOf(Compared, name) >= 0)
                    {
                        Dictionary<string, object> one = new Dictionary<string, object>();
                        one["dll"] = name; one["at"] = "+0x" + (start - s.Start).ToString("x");
                        guarded.Add(one);
                    }
                }
                if (length <= 0 || start + length <= address) break;
                address = start + length;
            }
            return areas.FindAll(delegate(Area2 a) { return a.Runs; });
        }

        // A program needs a list of the Windows functions it calls. Windows fills it in for a normal library; who loads one by hand has to do that too.
        // The start of the program can be wiped afterwards, but not this list.
        static void FunctionList(IntPtr h, Area2 a, Span[] loaded, List<object> found)
        {
            const int block = 1 << 20;
            byte[] b = new byte[block];
            int best = 0, series = 0, shown = 0;
            List<string> from = new List<string>(), names = new List<string>();
            long lowest = loaded.Length == 0 ? long.MaxValue : loaded[0].Start, highest = loaded.Length == 0 ? 0 : loaded[loaded.Length - 1].End;
            foreach (long[] part in a.Parts)
            {
                int run = 0;
                names.Clear();
                for (long off = 0; off < Math.Min(part[1], 256L << 20); off += block)
                {
                    IntPtr read;
                    if (!ReadProcessMemory(h, new IntPtr(part[0] + off), b, new IntPtr(Math.Min(block, part[1] - off)), out read)) { run = 0; names.Clear(); continue; }
                    int count = (int)read.ToInt64();
                    for (int i = 0; i + 8 <= count; i += 8)
                    {
                        long v = BitConverter.ToInt64(b, i);
                        if (v == 0) continue; // the end of one library's part
                        Span s = v < lowest || v >= highest ? null : At(loaded, v);
                        if (s == null) { if (run > 0) { run = 0; names.Clear(); } continue; }
                        if (run++ == 0) series++;
                        string name = Path.GetFileName(s.Path).ToLowerInvariant();
                        if (names.Count < 12 && !names.Contains(name)) names.Add(name);
                        if (run > best) { best = run; if (from.Count != names.Count || shown != series) { from = new List<string>(names); shown = series; } }
                    }
                }
            }
            if (best < 16) return;
            Dictionary<string, object> one = new Dictionary<string, object>();
            one["at"] = "0x" + a.Start.ToString("x"); one["count"] = best; one["from"] = from; one["size"] = a.End - a.Start;
            found.Add(one);
        }

        static bool IsCall(byte[] c) { return c[2] == 0xE8 || c[5] == 0xFF && (c[6] & 0x38) == 0x10 || c[4] == 0xFF && (c[5] & 0x38) == 0x10 || c[1] == 0xFF && (c[2] & 0x38) == 0x10 || c[0] == 0xFF && (c[1] & 0x38) == 0x10; }

        // Every thread keeps a list of the places it has to return to. Hidden code that is at work is on it, also when the thread itself began in a normal place.
        // A thread can also be told to stop at an address. Debuggers do that, and so do hooks that want to leave the code as it was.
        void Threads2(IntPtr h, int pid, Span[] loaded, Area2[] hidden, List<object> running, List<object> watched)
        {
            Dictionary<long, int> seen = new Dictionary<long, int>();
            Dictionary<string, int> stops = new Dictionary<string, int>();
            Dictionary<long, bool> asked = new Dictionary<long, bool>();
            long low = long.MaxValue, high = 0;
            foreach (Area2 a in hidden) { low = Math.Min(low, a.Start); high = Math.Max(high, a.End); }
            IntPtr memory = Marshal.AllocHGlobal(1232 + 16), context = new IntPtr((memory.ToInt64() + 15) & ~15L);
            byte[] b = new byte[65536], basic = new byte[48], ends = new byte[24], before = new byte[7];
            try
            {
                using (Process p = Process.GetProcessById(pid))
                    foreach (ProcessThread t in p.Threads)
                    {
                        IntPtr th = OpenThread(0x0048, false, t.Id), read;
                        if (th == IntPtr.Zero) continue;
                        try
                        {
                            for (int i = 0; i < 1232; i += 8) Marshal.WriteInt64(context, i, 0);
                            Marshal.WriteInt32(context, 0x30, 0x100010); // only these four addresses
                            if (GetThreadContext(th, context))
                            {
                                long on = Marshal.ReadInt64(context, 0x70);
                                for (int i = 0; i < 4; i++)
                                {
                                    long stop = Marshal.ReadInt64(context, 0x48 + i * 8);
                                    if (stop == 0 || (on >> (i * 2) & 3) == 0) continue;
                                    Span s = At(loaded, stop);
                                    string where = s == null ? "outside every library" : Path.GetFileName(s.Path).ToLowerInvariant() + " +0x" + (stop - s.Start).ToString("x");
                                    int was; stops.TryGetValue(where, out was); stops[where] = was + 1;
                                }
                            }
                            if (hidden.Length == 0 || ThreadBasics(th, 0, basic, 48, IntPtr.Zero) != 0 || !Peek(h, BitConverter.ToInt64(basic, 8), ends)) continue;
                            long top = BitConverter.ToInt64(ends, 8), bottom = BitConverter.ToInt64(ends, 16);
                            if (top - bottom > 64L << 20) continue;
                            Dictionary<long, bool> mine = new Dictionary<long, bool>();
                            for (long at = bottom; at < top; at += b.Length)
                            {
                                if (!ReadProcessMemory(h, new IntPtr(at), b, new IntPtr(Math.Min(b.Length, top - at)), out read)) continue;
                                int count = (int)read.ToInt64();
                                for (int i = 0; i + 8 <= count; i += 8)
                                {
                                    long v = BitConverter.ToInt64(b, i);
                                    if (v < low || v >= high) continue;
                                    foreach (Area2 a in hidden)
                                    {
                                        if (v < a.Start + 7 || v >= a.End || mine.ContainsKey(a.Start)) continue;
                                        bool call;
                                        if (!asked.TryGetValue(v, out call)) asked[v] = call = Peek(h, v - 7, before) && IsCall(before);
                                        if (call) mine[a.Start] = true;
                                    }
                                }
                            }
                            foreach (long a in mine.Keys) { int was; seen.TryGetValue(a, out was); seen[a] = was + 1; }
                        }
                        finally { CloseHandle(th); }
                    }
            }
            finally { Marshal.FreeHGlobal(memory); }
            foreach (KeyValuePair<long, int> s in seen)
            {
                if (running.Count >= 10) break;
                Dictionary<string, object> one = new Dictionary<string, object>();
                one["at"] = "0x" + s.Key.ToString("x"); one["threads"] = s.Value;
                running.Add(one);
            }
            foreach (KeyValuePair<string, int> s in stops)
            {
                if (watched.Count >= 10) break;
                Dictionary<string, object> one = new Dictionary<string, object>();
                one["at"] = s.Key; one["threads"] = s.Value;
                watched.Add(one);
            }
        }

        // ---- hiding places on the PC ----
        const string DefenderLog = "Microsoft-Windows-Windows Defender/Operational";
        readonly object excludedLock = new object();
        List<KeyValuePair<string, long>> excluded;

        // Folders and files somebody told Windows Defender not to look at. Windows only shows the list to an administrator, but the log says when one was added.
        List<KeyValuePair<string, long>> Excluded()
        {
            lock (excludedLock)
            {
                if (excluded != null) return excluded;
                excluded = new List<KeyValuePair<string, long>>();
                Dictionary<string, bool> seen = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
                Events(DefenderLog, "EventID=5007", 90, 4000, delegate(EventRecord r, long time)
                {
                    if (r.Properties.Count < 4) return;
                    Match m = Regex.Match(Convert.ToString(r.Properties[3].Value), "\\\\Exclusions\\\\(?:Paths|Processes)\\\\(.+?) = 0x", RegexOptions.IgnoreCase);
                    if (!m.Success || seen.ContainsKey(m.Groups[1].Value) || excluded.Count >= 40) return;
                    seen[m.Groups[1].Value] = true;
                    excluded.Add(new KeyValuePair<string, long>(m.Groups[1].Value, time));
                });
                return excluded;
            }
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, EntryPoint = "QueryDosDeviceW")] static extern int DriveTarget(string letter, StringBuilder target, int size);

        void HidingPlaces(List<object> found)
        {
            Try("folders Windows Defender skips", delegate
            {
                foreach (KeyValuePair<string, long> e in Excluded()) Trace(found, "avskip", Redact(e.Key), e.Value, File.Exists(e.Key) || Directory.Exists(e.Key) ? "" : "gone");
            });
            Try("game hacks Windows Defender found", delegate
            {
                Dictionary<string, bool> seen = new Dictionary<string, bool>();
                Events(DefenderLog, "EventID=1116", 90, 200, delegate(EventRecord r, long time)
                {
                    if (r.Properties.Count < 22) return;
                    string threat = Convert.ToString(r.Properties[7].Value);
                    Match file = Regex.Match(Convert.ToString(r.Properties[21].Value), "file:_([^;>]+?\\.(?:exe|dll|jar|sys|zip|rar|7z))(?:$|[;>-])", RegexOptions.IgnoreCase);
                    if (!file.Success || !Regex.IsMatch(threat, "GameHack|GameCheat|Inject", RegexOptions.IgnoreCase) || seen.ContainsKey(file.Groups[1].Value)) return;
                    seen[file.Groups[1].Value] = true;
                    Trace(found, "avhit", Redact(file.Groups[1].Value), time, threat.Length > 80 ? threat.Substring(0, 80) : threat);
                });
            });
            Try("disks inside a file", delegate
            {
                Dictionary<string, bool> seen = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
                Events("Microsoft-Windows-VHDMP-Operational", "EventID=1 or EventID=12 or EventID=23 or EventID=25", 30, 1000, delegate(EventRecord r, long time)
                {
                    // Virtual machines, Linux on Windows and Docker open their own disks all day.
                    if (r.UserId != null && r.UserId.Value.StartsWith("S-1-5-83-")) return;
                    foreach (EventProperty p in r.Properties)
                    {
                        string path = p.Value as string;
                        if (path != null && path.StartsWith("\\\\?\\")) path = path.Substring(4);
                        if (path == null || seen.Count >= 20 || seen.ContainsKey(path) || !Regex.IsMatch(path, "\\.(vhdx?|iso|img)$", RegexOptions.IgnoreCase)) continue;
                        if (Regex.IsMatch(path, "\\\\(ext4|docker_data|swap|vm_bundles|Virtual Hard Disks|Containers|WindowsApps|Packages|wsl[^\\\\]*)(\\\\|\\.vhdx$)", RegexOptions.IgnoreCase) || InWindows(path)) continue;
                        seen[path] = true;
                        Trace(found, "vdisk", Redact(path), time, File.Exists(path) ? "" : "gone");
                    }
                });
            });
            Try("drives that are not a real disk", delegate
            {
                StringBuilder target = new StringBuilder(1024);
                foreach (DriveInfo drive in DriveInfo.GetDrives())
                {
                    if (DriveTarget(drive.Name.TrimEnd('\\'), target, target.Capacity) == 0) continue;
                    Match m = Regex.Match(target.ToString(), "VeraCrypt|TrueCrypt|ImDisk|Dokan|WinFsp", RegexOptions.IgnoreCase);
                    if (m.Success) Trace(found, "vault", drive.Name.Substring(0, 2), 0, m.Value.ToLowerInvariant());
                }
            });
        }
    }
}
