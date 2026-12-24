using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;

namespace BountyLens
{
    // When code came into the running game. Windows keeps these times itself; they are only read, nothing in the game is changed.
    public partial class Scanner
    {
        [DllImport("kernel32.dll")] static extern bool GetThreadTimes(IntPtr thread, out long created, out long ended, out long kernel, out long user);
        [DllImport("ntdll.dll")] static extern void RtlGetUnloadEventTraceEx(out IntPtr elementSize, out IntPtr elementCount, out IntPtr trace);
        [DllImport("ntdll.dll", EntryPoint = "NtQueryInformationProcess")] static extern int ProcessBasics(IntPtr process, int infoClass, IntPtr[] info, int length, IntPtr returned);

        static bool Peek(IntPtr h, long at, byte[] into)
        {
            IntPtr read;
            return at > 65536 && ReadProcessMemory(h, new IntPtr(at), into, new IntPtr(into.Length), out read) && read.ToInt64() == into.Length;
        }

        void Timeline(int pid, Dictionary<string, object> d)
        {
            List<object> entered = new List<object>(), threads = new List<object>(), left = new List<object>(), ran = new List<object>();
            d["entered"] = entered; d["threads"] = threads; d["left"] = left; d["ranDuring"] = ran;
            if (IntPtr.Size != 8) return;
            IntPtr h = OpenProcess(0x0400 | 0x0010, false, pid);
            if (h == IntPtr.Zero) { notes.Add("Could not read when code came into the game."); return; }
            try
            {
                DateTime started;
                using (Process p = Process.GetProcessById(pid)) started = p.StartTime.ToUniversalTime();
                List<Span> loaded = Loaded(pid);
                Try("when libraries came into the game", delegate { Entered(h, started, entered); });
                Try("when threads of the game started", delegate { Started(h, pid, started, loaded, threads); });
                Try("libraries that left the game", delegate { Left(h, loaded, left); });
                Try("programs that ran next to the game", delegate { RanDuring(started, ran); });
            }
            finally { CloseHandle(h); }
        }

        // The game's own list of libraries. Windows writes down when each one was loaded.
        void Entered(IntPtr h, DateTime started, List<object> found)
        {
            IntPtr[] basic = new IntPtr[6];
            if (ProcessBasics(h, 0, basic, 48, IntPtr.Zero) != 0) return;
            byte[] eight = new byte[8], entry = new byte[0x110];
            if (!Peek(h, basic[1].ToInt64() + 0x18, eight)) return;
            long head = BitConverter.ToInt64(eight, 0) + 0x10, at;
            if (!Peek(h, head, eight)) return;
            at = BitConverter.ToInt64(eight, 0);
            for (int i = 0; i < 2000 && at != head && at != 0 && Peek(h, at, entry); i++, at = BitConverter.ToInt64(entry, 0))
            {
                long when = BitConverter.ToInt64(entry, 0x100);
                int length = BitConverter.ToUInt16(entry, 0x48);
                byte[] text = new byte[Math.Min(length, 2000)];
                if (length == 0 || !Peek(h, BitConverter.ToInt64(entry, 0x50), text)) continue;
                string path = Encoding.Unicode.GetString(text);
                if (InWindows(path) || when < 125000000000000000L || when > DateTime.UtcNow.AddDays(1).ToFileTimeUtc()) continue;
                DateTime time = DateTime.FromFileTimeUtc(when);
                if (time < started.AddMinutes(-1)) continue;
                if (found.Count < 150) Trace(found, "library", Redact(path), Millis(time), File.Exists(path) ? IsSigned(path) ? "signed" : "" : "gone");
            }
        }

        // Threads that began in memory without a file, or in a library outside Windows and Java, with the moment they began.
        void Started(IntPtr h, int pid, DateTime started, List<Span> loaded, List<object> found)
        {
            IntPtr size = new IntPtr(Marshal.SizeOf(typeof(MBI)));
            using (Process p = Process.GetProcessById(pid))
                foreach (ProcessThread t in p.Threads)
                {
                    IntPtr th = OpenThread(0x0040, false, t.Id), entry;
                    if (th == IntPtr.Zero) continue;
                    try
                    {
                        long made, ended, kernel, user;
                        if (NtQueryInformationThread(th, 9, out entry, IntPtr.Size, IntPtr.Zero) != 0 || entry == IntPtr.Zero || !GetThreadTimes(th, out made, out ended, out kernel, out user) || made <= 0) continue;
                        MBI info;
                        if (VirtualQueryEx(h, entry, out info, size) == IntPtr.Zero || info.State != 0x1000) continue;
                        string owner = info.Type == 0x1000000 ? Owner(h, entry.ToInt64(), loaded) : "hidden";
                        if (owner == "" || owner != "hidden" && (InWindows(owner) || IsSigned(owner))) continue;
                        if (found.Count < 40) Trace(found, "thread", owner == "hidden" ? owner : Redact(owner), Millis(DateTime.FromFileTimeUtc(made)));
                    }
                    finally { CloseHandle(th); }
                }
        }

        // Windows remembers the last 64 libraries that were taken out of a program again. A cheat that removes itself stays on this list.
        void Left(IntPtr h, List<Span> loaded, List<object> found)
        {
            IntPtr sizeAt, countAt, traceAt;
            RtlGetUnloadEventTraceEx(out sizeAt, out countAt, out traceAt);
            int size = Marshal.ReadInt32(sizeAt), count = Marshal.ReadInt32(countAt);
            byte[] pointer = new byte[8];
            if (size < 92 || size > 256 || count < 1 || count > 256 || !Peek(h, traceAt.ToInt64(), pointer)) return;
            byte[] all = new byte[size * count];
            if (!Peek(h, BitConverter.ToInt64(pointer, 0), all)) return; // nothing was ever removed
            string system = Environment.GetFolderPath(Environment.SpecialFolder.System);
            Dictionary<string, bool> seen = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
            for (int i = 0; i < count; i++)
            {
                int at = i * size;
                if (BitConverter.ToInt64(all, at) == 0) continue;
                string name = Encoding.Unicode.GetString(all, at + 28, 64).Split('\0')[0];
                if (name == "" || seen.ContainsKey(name)) continue;
                seen[name] = true;
                if (name.IndexOfAny(Path.GetInvalidFileNameChars()) < 0 && File.Exists(Path.Combine(system, name))) continue;
                // Loaded again, or still there: not removed.
                if (loaded.Exists(delegate(Span s) { return Path.GetFileName(s.Path).StartsWith(name, StringComparison.OrdinalIgnoreCase); })) continue;
                Trace(found, "left", Redact(name), 0, (BitConverter.ToInt64(all, at + 8) / 1024).ToString());
            }
        }

        // Windows 11 writes down when programs were started. Only unsigned or missing programs from user folders that ran while the game was open are kept.
        void RanDuring(DateTime started, List<object> found)
        {
            string log = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "appcompat\\pca\\PcaAppLaunchDic.txt");
            if (!File.Exists(log)) return;
            string text;
            using (StreamReader r = new StreamReader(new FileStream(log, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete), Encoding.UTF8, true)) text = r.ReadToEnd();
            foreach (string line in text.Split('\n'))
            {
                int bar = line.LastIndexOf('|');
                DateTime time;
                if (bar < 4 || !DateTime.TryParse(line.Substring(bar + 1).Trim(), System.Globalization.CultureInfo.InvariantCulture, System.Globalization.DateTimeStyles.AssumeUniversal | System.Globalization.DateTimeStyles.AdjustToUniversal, out time)) continue;
                string path = line.Substring(0, bar).Trim();
                if (time < started.AddMinutes(-2) || !path.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) || InWindows(path)) continue;
                bool there = File.Exists(path);
                bool fine = false;
                try { fine = there && (IsSigned(path) || Own(path)); } // this app itself is not signed either
                catch (IOException) { }
                catch (UnauthorizedAccessException) { }
                if (fine) continue;
                if (found.Count < 40) Trace(found, "ran", Redact(path), Millis(time), there ? "" : "gone");
            }
        }
    }
}
