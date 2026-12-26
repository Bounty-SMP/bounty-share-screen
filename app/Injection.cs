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
    // Code that was put into the running game from outside.
    public partial class Scanner
    {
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
    }
}
