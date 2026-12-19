using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.Win32;

// Drivers: programs that run inside Windows itself. Only odd ones are reported, never the whole list.
namespace BountyLens
{
    public partial class Scanner
    {
        public string[] DriverNames = new string[0]; // drivers that cheats are known to use; sent by the server for each scan

        [DllImport("ntdll.dll")] static extern int NtQuerySystemInformation(int what, byte[] data, int size, out int needed);
        [DllImport("wintrust.dll", CharSet = CharSet.Unicode)] static extern bool CryptCATAdminAcquireContext2(out IntPtr admin, IntPtr subsystem, string algorithm, IntPtr policy, int flags);
        [DllImport("wintrust.dll")] static extern bool CryptCATAdminCalcHashFromFileHandle2(IntPtr admin, Microsoft.Win32.SafeHandles.SafeFileHandle file, ref int size, byte[] hash, int flags);
        [DllImport("wintrust.dll")] static extern IntPtr CryptCATAdminEnumCatalogFromHash(IntPtr admin, byte[] hash, int size, int flags, IntPtr previous);
        [DllImport("wintrust.dll")] static extern bool CryptCATAdminReleaseCatalogContext(IntPtr admin, IntPtr catalog, int flags);
        [DllImport("wintrust.dll")] static extern bool CryptCATAdminReleaseContext(IntPtr admin, int flags);

        // Most of Windows' own files are signed through a separate list instead of inside the file.
        static bool InCatalog(string path)
        {
            foreach (string algorithm in new string[] { "SHA256", "SHA1" })
            {
                IntPtr admin;
                if (!CryptCATAdminAcquireContext2(out admin, IntPtr.Zero, algorithm, IntPtr.Zero, 0)) continue;
                try
                {
                    using (FileStream f = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                    {
                        byte[] hash = new byte[64];
                        int size = hash.Length;
                        if (!CryptCATAdminCalcHashFromFileHandle2(admin, f.SafeFileHandle, ref size, hash, 0)) continue;
                        IntPtr catalog = CryptCATAdminEnumCatalogFromHash(admin, hash, size, 0, IntPtr.Zero);
                        if (catalog == IntPtr.Zero) continue;
                        CryptCATAdminReleaseCatalogContext(admin, catalog, 0);
                        return true;
                    }
                }
                finally { CryptCATAdminReleaseContext(admin, 0); }
            }
            return false;
        }

        // Windows writes driver paths in a few different ways.
        static string DriverPath(string raw)
        {
            string windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows), p = raw.Trim().Trim('"');
            if (p.StartsWith("\\??\\")) p = p.Substring(4);
            if (p.StartsWith("\\SystemRoot\\", StringComparison.OrdinalIgnoreCase)) p = windows + p.Substring(11);
            else if (p.StartsWith("system32\\", StringComparison.OrdinalIgnoreCase)) p = windows + "\\" + p;
            else if (p.StartsWith("\\Windows\\", StringComparison.OrdinalIgnoreCase)) p = Path.GetPathRoot(windows).TrimEnd('\\') + p;
            else if (p.IndexOf('\\') < 0 && p != "") p = windows + "\\System32\\drivers\\" + p;
            return Environment.ExpandEnvironmentVariables(p);
        }

        // Drivers belong to Windows, an installed program or Windows Defender's own folder.
        static bool OddDriverPlace(string path)
        {
            return !InWindows(path) && !path.StartsWith(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), StringComparison.OrdinalIgnoreCase)
                && path.IndexOf("\\ProgramData\\Microsoft\\", StringComparison.OrdinalIgnoreCase) < 0;
        }

        List<object> Drivers()
        {
            List<object> result = new List<object>();
            Regex known = DriverNames.Length == 0 ? null : new Regex("^(?:" + string.Join("|", DriverNames) + ")(?:\\.sys)?$", RegexOptions.IgnoreCase);
            Dictionary<string, bool> loaded = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
            try
            {
                // Everything that is loaded right now, also when its service entry was removed afterwards.
                int needed;
                byte[] data = new byte[1 << 20];
                if (NtQuerySystemInformation(11, data, data.Length, out needed) == 0)
                    for (int i = 0, at = 8; i < BitConverter.ToInt32(data, 0) && at + 296 <= data.Length; i++, at += 296)
                    {
                        int end = at + 40;
                        while (end < at + 296 && data[end] != 0) end++;
                        string path = DriverPath(Encoding.Default.GetString(data, at + 40, end - at - 40));
                        if (path != "") loaded[path] = true;
                    }
            }
            catch (Exception e) { notes.Add("Could not list loaded drivers: " + e.GetType().Name); }
            if (loaded.Count == 0) gaps.Add("Could not list the loaded drivers.");
            string windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            System.Threading.Tasks.Parallel.ForEach(loaded.Keys, new System.Threading.Tasks.ParallelOptions { MaxDegreeOfParallelism = Threads }, delegate(string path)
            {
                string file = Path.GetFileName(path), why = "", original = "";
                try
                {
                    bool there = File.Exists(path);
                    // Windows keeps spare copies of disk drivers under a dump_ name that has no file.
                    if (!there && file.StartsWith("dump_", StringComparison.OrdinalIgnoreCase)) return;
                    if (!there) why = "gone";
                    else
                    {
                        if (!file.EndsWith(".sys", StringComparison.OrdinalIgnoreCase) && InWindows(path)) return; // parts of Windows itself
                        original = FileVersionInfo.GetVersionInfo(path).OriginalFilename ?? "";
                        if (!IsSigned(path)) why = "unsigned";
                        else if (OddDriverPlace(path)) why = "place";
                    }
                }
                catch (Exception) { } // locked: the name is still compared
                bool byName = known != null && known.IsMatch(file), byOriginal = known != null && original != "" && known.IsMatch(original);
                if (why != "" || byName || byOriginal) Driver(result, path, why, byName ? file : byOriginal ? original : "", 0);
            });
            try
            {
                // Registered drivers, running or not, whose file lies somewhere a driver does not belong.
                using (RegistryKey services = Registry.LocalMachine.OpenSubKey("SYSTEM\\CurrentControlSet\\Services"))
                    foreach (string name in services.GetSubKeyNames())
                        try
                        {
                            using (RegistryKey s = services.OpenSubKey(name))
                            {
                                object type = s == null ? null : s.GetValue("Type");
                                if (!(type is int) || (int)type > 2) continue;
                                string path = DriverPath(Convert.ToString(s.GetValue("ImagePath")));
                                if (path == "" || loaded.ContainsKey(path)) continue;
                                bool match = known != null && (known.IsMatch(Path.GetFileName(path)) || known.IsMatch(name));
                                bool odd = OddDriverPlace(path);
                                if (match || odd) Driver(result, path, odd ? "registered" : "", match ? name : "", 0);
                            }
                        }
                        catch (System.Security.SecurityException) { } // an entry this user may not read
            }
            catch (Exception e) { notes.Add("Could not read the driver list: " + e.GetType().Name); }
            // Windows notes each driver that is installed, and each one it refused to load.
            Events("System", "EventID=7045", 30, 400, delegate(EventRecord r, long time)
            {
                if (r.Properties.Count < 2) return;
                string path = DriverPath(Convert.ToString(r.Properties[1].Value));
                if (!path.EndsWith(".sys", StringComparison.OrdinalIgnoreCase)) return;
                bool match = known != null && (known.IsMatch(Path.GetFileName(path)) || known.IsMatch(Convert.ToString(r.Properties[0].Value)));
                if (match || OddDriverPlace(path)) Driver(result, path, "installed", match ? Path.GetFileName(path) : "", time);
            });
            Events("Microsoft-Windows-CodeIntegrity/Operational", "EventID=3023 or EventID=3004 or EventID=3077", 30, 200, delegate(EventRecord r, long time)
            {
                foreach (EventProperty p in r.Properties)
                {
                    string path = p.Value as string;
                    if (path == null || !path.EndsWith(".sys", StringComparison.OrdinalIgnoreCase)) continue;
                    Driver(result, Path.GetFileName(path), "blocked", "", time);
                    return;
                }
            });
            try
            {
                using (RegistryKey k = Registry.LocalMachine.OpenSubKey("SYSTEM\\CurrentControlSet\\Control"))
                {
                    string start = Convert.ToString(k.GetValue("SystemStartOptions")).ToUpperInvariant();
                    foreach (string option in new string[] { "TESTSIGNING", "DISABLE_INTEGRITY_CHECKS" })
                        if (start.Contains(option)) Driver(result, option, "setting", "", 0);
                }
            }
            catch (Exception e) { notes.Add("Could not read the driver settings: " + e.GetType().Name); }
            return result;
        }

        void Driver(List<object> result, string path, string why, string match, long time)
        {
            string shown = Redact(path);
            lock (result)
            {
                foreach (Dictionary<string, object> o in result)
                    if ((string)o["path"] == shown && (string)o["why"] == why) return;
                if (result.Count >= 60) return;
                Dictionary<string, object> d = new Dictionary<string, object>();
                d["path"] = shown; d["why"] = why; d["match"] = match; d["time"] = time;
                result.Add(d);
            }
        }

        delegate void OneEvent(EventRecord record, long time);

        void Events(string log, string which, int days, int most, OneEvent use)
        {
            try
            {
                EventLogQuery query = new EventLogQuery(log, PathType.LogName, "*[System[(" + which + ") and TimeCreated[timediff(@SystemTime) <= " + (days * 86400000L) + "]]]");
                query.ReverseDirection = true;
                using (EventLogReader reader = new EventLogReader(query))
                    for (int i = 0; i < most; i++)
                        using (EventRecord record = reader.ReadEvent())
                        {
                            if (record == null) return;
                            use(record, record.TimeCreated.HasValue ? Millis(record.TimeCreated.Value.ToUniversalTime()) : 0);
                        }
            }
            catch (Exception e) { notes.Add("Could not read the log " + log + ": " + e.GetType().Name); }
        }
    }
}
