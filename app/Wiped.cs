using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using Microsoft.Win32;

namespace BountyLens
{
    // What stays behind in a running game after something was taken out of it again. Everything here is only read.
    public partial class Scanner
    {
        // Windows gives a program its own copy of a page of code the moment somebody writes to it, and never takes that copy back.
        // Own copies that are equal to the file were changed and then put back.
        void PutBack(IntPtr h, long start, byte[] live, byte[] f, int rva, int raw, Dictionary<int, bool> moved, Func<int, string> near, List<string> found)
        {
            int count = live.Length / 4096;
            PageInfo[] pages = new PageInfo[count];
            for (int i = 0; i < count; i++) pages[i].Address = new IntPtr(start + rva + i * 4096L);
            if (count == 0 || !QueryWorkingSetEx(h, pages, count * Marshal.SizeOf(typeof(PageInfo)))) return;
            for (int i = 0; i < count && found.Count < 20; i++)
            {
                long state = pages[i].State.ToInt64();
                if ((state & 1) == 0 || (state & 0x8000) != 0) continue;
                bool same = true;
                for (int at = i * 4096; at < i * 4096 + 4096 && same; at++) same = live[at] == f[raw + at] || moved.ContainsKey(rva + at);
                if (same) found.Add(near(rva + i * 4096));
            }
        }

        // Runnable memory that was used and is now nothing but zeros. Programs give memory back when they are done, they do not blank it first.
        void Blanked(IntPtr h, List<object> found)
        {
            IntPtr size = new IntPtr(Marshal.SizeOf(typeof(MBI)));
            Dictionary<long, long> reserved = new Dictionary<long, long>();
            List<MBI> parts = new List<MBI>();
            long address = 0;
            MBI info;
            while (VirtualQueryEx(h, new IntPtr(address), out info, size) != IntPtr.Zero)
            {
                long start = info.BaseAddress.ToInt64(), length = info.RegionSize.ToInt64(), owner = info.AllocationBase.ToInt64(), was;
                if (info.State != 0x10000) { reserved.TryGetValue(owner, out was); reserved[owner] = was + length; }
                if (info.State == 0x1000 && info.Type == 0x20000 && (info.Protect & 0xF0) != 0 && (info.Protect & 0x100) == 0) parts.Add(info);
                if (length <= 0 || start + length <= address) break;
                address = start + length;
            }
            byte[] page = new byte[4096];
            foreach (MBI part in parts)
            {
                long all = reserved[part.AllocationBase.ToInt64()], length = part.RegionSize.ToInt64();
                if (all > 32L << 20 || length < 8192 || found.Count >= 20) continue; // Java's own code area is far larger
                PageInfo[] pages = new PageInfo[length / 4096];
                for (int i = 0; i < pages.Length; i++) pages[i].Address = new IntPtr(part.BaseAddress.ToInt64() + i * 4096L);
                if (!QueryWorkingSetEx(h, pages, pages.Length * Marshal.SizeOf(typeof(PageInfo)))) continue;
                int used = 0, empty = 0;
                foreach (PageInfo p in pages)
                {
                    IntPtr read;
                    if ((p.State.ToInt64() & 1) == 0 || !ReadProcessMemory(h, p.Address, page, new IntPtr(4096), out read)) continue;
                    used++;
                    if (Array.TrueForAll(page, delegate(byte b) { return b == 0; })) empty++;
                }
                if (used < 2 || empty < used) continue;
                Dictionary<string, object> d = new Dictionary<string, object>();
                d["at"] = "0x" + part.BaseAddress.ToInt64().ToString("x"); d["pages"] = empty; d["size"] = all;
                found.Add(d);
            }
        }

        // Settings of Java that decide what it writes down and who may look into it, as they are now. The server compares them with how the game was started.
        static readonly string[] Switches = { "SuppressFatalErrorMessage", "CreateCoredumpOnCrash", "CreateMinidumpOnCrash", "DisableAttachMechanism", "EnableDynamicAgentLoading", "BytecodeVerificationRemote", "UsePerfData", "StartAttachListener" };

        static Dictionary<string, object> JavaSwitches(JavaView view)
        {
            Dictionary<string, object> found = new Dictionary<string, object>();
            string type = view.Address("JVMFlag.flags") > 0 ? "JVMFlag" : "Flag";
            long list = view.Static(type + ".flags"), count = view.Static(type + ".numFlags"), size;
            long name = view.Address(type + "._name"), at = view.Address(type + "._addr"), origin = view.Address(type + "._flags");
            if (list == 0 || count < 10 || count > 5000 || name < 0 || at < 0 || origin < 0 || !view.Sizes.TryGetValue(type, out size)) return found;
            for (long i = 0; i < count; i++)
            {
                string one = view.Plain(view.Long(list + i * size + name));
                if (Array.IndexOf(Switches, one) < 0) continue;
                found[one] = (view.Byte(view.Long(list + i * size + at)) == 1 ? "on" : "off") + " " + (view.Int(list + i * size + origin) & 15);
            }
            return found;
        }

        [StructLayout(LayoutKind.Sequential)] struct FileTimes { public long Created, Read, Written, Changed; public uint Attributes; }
        [DllImport("kernel32.dll", SetLastError = true)] static extern bool GetFileInformationByHandleEx(Microsoft.Win32.SafeHandles.SafeFileHandle file, int what, out FileTimes times, int size);

        // A program can set back the date of a file, but Windows keeps a second time that says when anything about the file changed.
        // Switching a mod on or off renames it, and that moves the time of the folder as well. Writing over a file does not.
        List<object> SetBack(DateTime started, List<string> gameDirs)
        {
            List<object> found = new List<object>();
            Try("mods that were written over", delegate
            {
                foreach (string folder in ModFolders(gameDirs))
                    foreach (string jar in Directory.GetFiles(folder, "*.jar"))
                        try
                        {
                            if (File.GetLastWriteTimeUtc(jar) > started) continue; // reported as changed already
                            FileTimes times;
                            using (FileStream s = new FileStream(jar, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 1))
                                if (!GetFileInformationByHandleEx(s.SafeFileHandle, 0, out times, Marshal.SizeOf(typeof(FileTimes))) || times.Changed <= 0) continue;
                            DateTime changed = DateTime.FromFileTimeUtc(times.Changed);
                            if (changed < started.AddMinutes(1) || changed > DateTime.UtcNow.AddMinutes(1) || found.Count >= 200) continue;
                            bool renamed = Math.Abs((Directory.GetLastWriteTimeUtc(folder) - changed).TotalSeconds) < 5;
                            Trace(found, "setback", Redact(jar), Millis(changed), renamed ? "renamed" : "");
                        }
                        catch (IOException) { }
                        catch (UnauthorizedAccessException) { }
            });
            return found;
        }

        // The game keeps its place in its own log. When something shortens that log in between, Windows fills the hole with empty bytes.
        long LogHole(string gameDir, DateTime started)
        {
            string log = gameDir == "" ? "" : Path.Combine(gameDir, "logs\\latest.log");
            if (log == "" || !File.Exists(log) || File.GetLastWriteTimeUtc(log) < started) return 0;
            byte[] b = Zip.Borrow(1 << 18);
            long run = 0, longest = 0;
            using (FileStream s = new FileStream(log, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 1))
                for (int n; s.Position < 100000000 && (n = s.Read(b, 0, b.Length)) > 0; )
                    for (int i = 0; i < n; i++) if (b[i] != 0) run = 0; else if (++run > longest) longest = run;
            Zip.Return(b);
            return longest;
        }

        // Windows can be told to forget crashes of one program.
        void SilentCrashes(List<object> found)
        {
            const string at = "Software\\Microsoft\\Windows\\Windows Error Reporting";
            foreach (RegistryKey hive in new RegistryKey[] { Registry.CurrentUser, Registry.LocalMachine })
                using (RegistryKey k = hive.OpenSubKey(at + "\\ExcludedApplications"))
                    if (k != null)
                        foreach (string name in k.GetValueNames())
                            if (name.Equals("javaw.exe", StringComparison.OrdinalIgnoreCase) || name.Equals("java.exe", StringComparison.OrdinalIgnoreCase)) { Trace(found, "setting", "gamecrashes"); return; }
        }
    }
}
