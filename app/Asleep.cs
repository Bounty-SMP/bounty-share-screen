using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.Win32;

namespace BountyLens
{
    // Places where something waits without being seen: memory that is only runnable for a moment, a menu in a window of its own, and libraries that Vulkan loads by itself.
    public partial class Scanner
    {
        // Memory that was asked for as runnable, holds something, and is not runnable anywhere right now. Java never leaves its own code like that.
        void Asleep(IntPtr h, List<object> found)
        {
            IntPtr size = new IntPtr(Marshal.SizeOf(typeof(MBI)));
            Dictionary<long, long> held = new Dictionary<long, long>();
            Dictionary<long, bool> awake = new Dictionary<long, bool>();
            long address = 0;
            MBI info;
            while (VirtualQueryEx(h, new IntPtr(address), out info, size) != IntPtr.Zero)
            {
                long start = info.BaseAddress.ToInt64(), length = info.RegionSize.ToInt64(), owner = info.AllocationBase.ToInt64(), was;
                if (info.State == 0x1000 && info.Type == 0x20000 && (info.AllocationProtect & 0xF0) != 0)
                {
                    if ((info.Protect & 0xF0) != 0) awake[owner] = true;
                    held.TryGetValue(owner, out was); held[owner] = was + length;
                }
                if (length <= 0 || start + length <= address) break;
                address = start + length;
            }
            foreach (KeyValuePair<long, long> one in held)
            {
                if (one.Value < 16384 || awake.ContainsKey(one.Key) || found.Count >= 20) continue;
                Dictionary<string, object> d = new Dictionary<string, object>();
                d["at"] = "0x" + one.Key.ToString("x"); d["size"] = one.Value;
                found.Add(d);
            }
        }

        [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern int GetClassNameW(IntPtr window, StringBuilder name, int size);

        // A game has one window that can be seen. Only the kind of window is kept, never its title.
        void GameWindows(List<KeyValuePair<IntPtr, int>> windows, Dictionary<int, bool> games, List<object> result)
        {
            foreach (int game in games.Keys)
            {
                List<string> kinds = new List<string>();
                foreach (KeyValuePair<IntPtr, int> w in windows)
                {
                    Area a;
                    if (w.Value != game || !GetWindowRect(w.Key, out a) || a.Right - a.Left < 150 || a.Bottom - a.Top < 100) continue;
                    StringBuilder name = new StringBuilder(128);
                    GetClassNameW(w.Key, name, name.Capacity);
                    kinds.Add(name.ToString());
                }
                if (kinds.Count < 2) continue;
                kinds.Remove("GLFW30"); // the game itself
                foreach (string kind in kinds)
                {
                    if (result.Count >= 20) return;
                    Dictionary<string, object> d = new Dictionary<string, object>();
                    d["name"] = kind; d["why"] = "window"; d["signed"] = false; d["game"] = true;
                    result.Add(d);
                }
            }
        }

        // Libraries that are loaded into every game that draws with Vulkan. Steam, OBS and Epic use this, and so can anything else.
        void VulkanLayers(List<object> found)
        {
            foreach (RegistryKey hive in new RegistryKey[] { Registry.CurrentUser, Registry.LocalMachine })
                foreach (string kind in new string[] { "ImplicitLayers", "ExplicitLayers" })
                    using (RegistryKey k = hive.OpenSubKey("SOFTWARE\\Khronos\\Vulkan\\" + kind))
                    {
                        if (k == null) continue;
                        foreach (string file in k.GetValueNames())
                            try
                            {
                                if (!File.Exists(file) || new FileInfo(file).Length > 1 << 20) continue;
                                Match m = Regex.Match(File.ReadAllText(file), "\"library_path\"\\s*:\\s*\"((?:[^\"\\\\]|\\\\.)+)\"");
                                if (!m.Success) continue;
                                string dll = Path.GetFullPath(Path.Combine(Path.GetDirectoryName(file), m.Groups[1].Value.Replace("\\\\", "\\").Replace('/', '\\')));
                                Trace(found, "vklayer", Redact(dll), 0, !File.Exists(dll) ? "gone" : IsSigned(dll) ? "signed" : "unsigned");
                            }
                            catch (Exception) { } // not a normal path, or no right to read it
                    }
        }
    }
}
