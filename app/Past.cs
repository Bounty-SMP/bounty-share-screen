using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.Win32;

namespace BountyLens
{
    // What Windows and Java still know about programs that are renamed or gone.
    partial class Scanner
    {
        // Set when it is used: a path made before LongPaths() ran would switch long paths off for the whole app.
        internal static string ProgramRecords;

        // Windows notes what a program calls itself. That stays when the file is renamed or deleted.
        List<object> Described(bool includeSystem)
        {
            List<object> found = new List<object>();
            Dictionary<string, bool> seen = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
            Regex tools = new Regex("auto ?clicker|cheat ?engine|injector|murgee|macro ?recorder", RegexOptions.IgnoreCase);
            Action<string, string, long> look = delegate(string path, string called, long time)
            {
                path = Environment.ExpandEnvironmentVariables((path ?? "").Trim()); called = (called ?? "").Trim();
                if (path.Length < 4 || path.Length > 400 || called.Length < 4 || called.Length > 100) return;
                string name = path.Substring(path.LastIndexOf('\\') + 1), full = called.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ? called : called + ".exe";
                if (CheatName(name) || tools.IsMatch(name)) return; // reported under its own name
                if (!CheatName(full) && !tools.IsMatch(full) || seen.ContainsKey(path)) return;
                seen[path] = true;
                bool there = false;
                try { there = File.Exists(path); } catch (ArgumentException) { }
                Trace(found, there ? "described" : "describedgone", Redact(path), time, Redact(called));
            };
            string records = ProgramRecords ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "appcompat\\pca");
            Try("names of programs", delegate
            {
                foreach (string file in new string[] { "PcaGeneralDb0.txt", "PcaGeneralDb1.txt" })
                {
                    string path = Path.Combine(records, file);
                    if (!File.Exists(path)) continue;
                    string[] lines = Encoding.Unicode.GetString(Whole(path, 8 << 20)).Split('\n');
                    for (int i = lines.Length - 1; i >= 0; i--) // the newest first
                    {
                        string[] part = lines[i].Split('|');
                        DateTime when;
                        if (part.Length < 4) continue;
                        bool dated = DateTime.TryParse(part[0].Trim('\uFEFF', ' '), System.Globalization.CultureInfo.InvariantCulture, System.Globalization.DateTimeStyles.AssumeUniversal | System.Globalization.DateTimeStyles.AdjustToUniversal, out when);
                        look(part[2], part[3], dated ? Millis(when) : 0);
                    }
                }
            });
            if (!includeSystem) return found;
            Try("names of started programs", delegate
            {
                const string end = ".FriendlyAppName";
                using (RegistryKey k = Registry.CurrentUser.OpenSubKey("Software\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\Shell\\MuiCache"))
                    if (k != null) foreach (string v in k.GetValueNames())
                        if (v.EndsWith(end, StringComparison.OrdinalIgnoreCase)) look(v.Substring(0, v.Length - end.Length), Convert.ToString(k.GetValue(v)), 0);
            });
            Try("names in the program log", delegate
            {
                Events("Microsoft-Windows-Application-Experience/Program-Telemetry", "EventID=500 or EventID=505", 30, 400, delegate(System.Diagnostics.Eventing.Reader.EventRecord r, long time)
                {
                    // The path, followed by what the program calls itself.
                    for (int i = 0; i + 1 < r.Properties.Count; i++)
                        if (Regex.IsMatch(Convert.ToString(r.Properties[i].Value), "^[a-z]:\\\\", RegexOptions.IgnoreCase)) { look(Convert.ToString(r.Properties[i].Value), Convert.ToString(r.Properties[i + 1].Value), time); break; }
                });
            });
            return found;
        }

        // When Java crashes, it writes down every library that was in the game. Only those from the temporary folder are sent.
        List<object> CrashLists(List<string> gameDirs, bool includeSystem)
        {
            Dictionary<string, object> found = new Dictionary<string, object>(StringComparer.OrdinalIgnoreCase);
            Stopwatch clock = Stopwatch.StartNew();
            List<FileInfo> files = new List<FileInfo>();
            foreach (string root in GameRoots(gameDirs))
                try { files.AddRange(new DirectoryInfo(root).GetFiles("hs_err_pid*.log")); } catch (IOException) { } catch (UnauthorizedAccessException) { }
            List<string> reports = new List<string> { Path.Combine(localAppData, "Microsoft\\Windows\\WER") };
            if (includeSystem) reports.Add(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "Microsoft\\Windows\\WER"));
            foreach (string root in reports)
                foreach (string kind in new string[] { "ReportArchive", "ReportQueue" })
                    foreach (string d in SafeDirs(Path.Combine(root, kind)))
                        if (Regex.IsMatch(Path.GetFileName(d), "_javaw?\\.exe_", RegexOptions.IgnoreCase))
                            try { FileInfo f = new FileInfo(Path.Combine(d, "Report.wer")); if (f.Exists) files.Add(f); } catch (IOException) { } catch (UnauthorizedAccessException) { }
            files.Sort(delegate(FileInfo a, FileInfo b) { return b.LastWriteTimeUtc.CompareTo(a.LastWriteTimeUtc); });
            Regex line = new Regex("(?:^0x[0-9a-f]+ - 0x[0-9a-f]+\\s+|^LoadedModule\\[\\d+\\]=)([a-z]:\\\\(?:[^\\r\\n]*\\\\)?temp\\\\[^\\r\\n]+?)\\s*$", RegexOptions.IgnoreCase | RegexOptions.Multiline);
            for (int i = 0; i < files.Count && i < 40 && since.ElapsedMilliseconds < 45000; i++)
                try
                {
                    byte[] raw = Whole(files[i].FullName, 4 << 20);
                    string text = (raw.Length > 1 && (raw[0] == 0xFF || raw.Length > 3 && raw[1] == 0) ? Encoding.Unicode : Encoding.UTF8).GetString(raw);
                    foreach (Match m in line.Matches(text))
                    {
                        string path = Redact(m.Groups[1].Value);
                        if (found.Count < 80 && path.Length < 400 && !found.ContainsKey(path)) found[path] = Trace("crashlist", path, Millis(files[i].LastWriteTimeUtc), "");
                    }
                }
                catch (IOException) { }
                catch (UnauthorizedAccessException) { }
            return new List<object>(found.Values);
        }
    }
}
