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
    // Other places where cheats are kept, scripts and cleaned logs.
    public partial class Scanner
    {
        // ---- other places cheats get parked, virtual machines, macro scripts ----

        // Only files named like a known cheat are sent, from folders people drop downloads into.
        public bool OtherDrives;

        List<string> Elsewhere()
        {
            List<string> result = new List<string>();
            if (Names.Length == 0) return result;
            lock (soFar) soFar["files"] = delegate { lock (result) return new List<string>(result); };
            // The player's own folders come first. Temp can hold more files than all the others together.
            List<string> roots = new List<string>();
            foreach (string own in new string[] { "Desktop", "OneDrive\\Desktop", "Documents", "OneDrive\\Documents" }) roots.Add(Path.Combine(profile, own));
            roots.Add(appData);
            if (OtherDrives)
                foreach (DriveInfo drive in DriveInfo.GetDrives())
                    if (drive.DriveType == DriveType.Fixed && drive.IsReady && !profile.StartsWith(drive.Name, StringComparison.OrdinalIgnoreCase)) roots.Add(drive.Name);
            roots.Add(Path.Combine(localAppData, "Temp"));
            foreach (string root in roots)
                if (!NamedLikeCheats(root, result)) notes.Add("Not every file name in " + Redact(root) + " was looked at (too many).");
            return result;
        }

        // Looks at file names, folder by folder. False: there were too many to look at all of them.
        bool NamedLikeCheats(string root, List<string> result)
        {
            Regex cheat = CheatNames;
            Queue<KeyValuePair<string, int>> folders = new Queue<KeyValuePair<string, int>>();
            folders.Enqueue(new KeyValuePair<string, int>(root, 0));
            for (int looked = 0; folders.Count > 0; )
            {
                if (result.Count >= 100) return true;
                KeyValuePair<string, int> folder = folders.Dequeue();
                try
                {
                    if (!Directory.Exists(folder.Key)) continue;
                    foreach (string file in Directory.EnumerateFiles(folder.Key))
                    {
                        if (++looked >= 60000 || since.ElapsedMilliseconds > 45000) return false;
                        if (Packs.IsMatch(file) && cheat.IsMatch(Path.GetFileName(file))) lock (result) if (result.Count < 100) result.Add(Redact(file));
                    }
                    if (folder.Value >= 3) continue;
                    foreach (string next in Directory.EnumerateDirectories(folder.Key))
                        if ((File.GetAttributes(next) & FileAttributes.ReparsePoint) == 0) folders.Enqueue(new KeyValuePair<string, int>(next, folder.Value + 1));
                }
                catch (IOException) { }
                catch (UnauthorizedAccessException) { }
            }
            return true;
        }

        static readonly Regex Packs = new Regex("\\.(jar|exe|dll|zip|rar|ahk)$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

        // A scan run inside a virtual machine sees a clean computer instead of the one being played on.
        string VirtualMachine()
        {
            try
            {
                using (ManagementObjectSearcher q = new ManagementObjectSearcher("SELECT Manufacturer, Model FROM Win32_ComputerSystem"))
                    foreach (ManagementObject o in q.Get())
                        using (o)
                        {
                            string name = o["Manufacturer"] + " " + o["Model"];
                            if (Regex.IsMatch(name, "vmware|virtualbox|innotek|qemu|parallels|\\bkvm\\b|xen|Microsoft Corporation Virtual Machine", RegexOptions.IgnoreCase)) return name;
                        }
            }
            catch (Exception e) { notes.Add("Could not check for a virtual machine: " + e.GetType().Name); }
            return "";
        }

        // Running AutoHotkey scripts: only the script's file name.
        List<string> Macros()
        {
            List<string> result = new List<string>();
            try
            {
                using (ManagementObjectSearcher q = new ManagementObjectSearcher("SELECT CommandLine FROM Win32_Process WHERE Name LIKE 'AutoHotkey%'"))
                    foreach (ManagementObject o in q.Get())
                        using (o)
                        {
                            Match m = Regex.Match(o["CommandLine"] as string ?? "", "([^\\\\/\"]+\\.ahk)\\b", RegexOptions.IgnoreCase);
                            if (result.Count < 10) result.Add(m.Success ? Redact(m.Groups[1].Value) : "(script name not shown)");
                        }
            }
            catch (Exception e) { notes.Add("Could not check macro scripts: " + e.GetType().Name); }
            return result;
        }

        // ---- PowerShell and log wiping ----

        // Typed commands can hold passwords, so no line ever leaves the PC: only which rule or cheat name matched.
        List<object> PowerShell(bool includeSystem)
        {
            List<object> result = new List<object>();
            Dictionary<string, bool> seen = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
            List<Regex> rules = new List<Regex>();
            foreach (string rule in Commands) rules.Add(new Regex(rule, RegexOptions.IgnoreCase));
            Regex cheat = Names.Length == 0 ? null : CheatNames;
            try
            {
                string folder = Path.Combine(appData, "Microsoft\\Windows\\PowerShell\\PSReadLine");
                if (Directory.Exists(folder))
                    foreach (string file in Directory.GetFiles(folder, "*_history.txt"))
                        using (FileStream stream = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                        {
                            if (stream.Length > 1000000) stream.Seek(-1000000, SeekOrigin.End); // the newest part
                            using (StreamReader reader = new StreamReader(stream))
                            {
                                string line;
                                while ((line = reader.ReadLine()) != null) CommandLine("PowerShell history", line, rules, cheat, result, seen);
                            }
                        }
            }
            catch (Exception e) { notes.Add("Could not read PowerShell history: " + e.GetType().Name); }
            foreach (string place in new string[] { "Documents\\WindowsPowerShell", "Documents\\PowerShell", "OneDrive\\Documents\\WindowsPowerShell", "OneDrive\\Documents\\PowerShell" })
                Try("PowerShell start-up files", delegate
                {
                    string own = Path.Combine(profile, place);
                    if (Directory.Exists(own))
                        foreach (string file in Directory.GetFiles(own, "*profile.ps1"))
                            foreach (string text in File.ReadAllLines(file)) CommandLine("PowerShell start-up file", text, rules, null, result, seen);
                });
            if (!includeSystem) return result;
            Try("the Run box", delegate
            {
                using (RegistryKey k = Registry.CurrentUser.OpenSubKey("Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\RunMRU"))
                    if (k != null) foreach (string v in k.GetValueNames()) CommandLine("Run box", Convert.ToString(k.GetValue(v)), rules, cheat, result, seen);
            });
            Try("the Explorer address bar", delegate
            {
                using (RegistryKey k = Registry.CurrentUser.OpenSubKey("Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\TypedPaths"))
                    if (k != null) foreach (string v in k.GetValueNames()) CommandLine("Explorer address bar", Convert.ToString(k.GetValue(v)), rules, cheat, result, seen);
            });
            Events("Microsoft-Windows-PowerShell/Operational", "EventID=4104", 14, 600, delegate(EventRecord r, long time)
            {
                // Only short ones: long scripts belong to programs, and cleaning tools mention the same places.
                if (r.Properties.Count > 2 && Convert.ToString(r.Properties[2].Value).Length < 400) CommandLine("PowerShell log", Convert.ToString(r.Properties[2].Value), rules, null, result, seen);
            });
            try
            {
                using (ManagementObjectSearcher q = new ManagementObjectSearcher("SELECT CommandLine FROM Win32_Process WHERE Name = 'powershell.exe' OR Name = 'pwsh.exe' OR Name = 'cmd.exe'"))
                    foreach (ManagementObject o in q.Get())
                        using (o) CommandLine("open command window", o["CommandLine"] as string, rules, cheat, result, seen);
            }
            catch (Exception e) { notes.Add("Could not check open command windows: " + e.GetType().Name); }
            try
            {
                // Windows writes event 104 whenever a log is wiped. Only the log's name is kept.
                EventLogQuery query = new EventLogQuery("System", PathType.LogName,
                    "*[System[Provider[@Name='Microsoft-Windows-Eventlog'] and (EventID=104) and TimeCreated[timediff(@SystemTime) <= 1209600000]]]");
                query.ReverseDirection = true;
                using (EventLogReader reader = new EventLogReader(query))
                    for (int i = 0; i < 20; i++)
                        using (EventRecord record = reader.ReadEvent())
                        {
                            if (record == null) break;
                            if (record.Properties.Count < 3 || !record.TimeCreated.HasValue) continue;
                            Dictionary<string, object> d = new Dictionary<string, object>();
                            d["where"] = "Windows event log";
                            d["cleared"] = Convert.ToString(record.Properties[2].Value);
                            d["time"] = Millis(record.TimeCreated.Value.ToUniversalTime());
                            result.Add(d);
                        }
            }
            catch (Exception e) { notes.Add("Could not check for wiped logs: " + e.GetType().Name); }
            return result;
        }

        void CommandLine(string where, string line, List<Regex> rules, Regex cheat, List<object> result, Dictionary<string, bool> seen)
        {
            if (string.IsNullOrEmpty(line)) return;
            if (line.Length > 2000) line = line.Substring(0, 2000);
            foreach (Regex rule in rules)
                if (rule.IsMatch(line)) Found(where, "rule", rule.ToString(), result, seen);
            foreach (string domain in Domains)
                if (Regex.IsMatch(line, "(?<![a-z0-9-])" + Regex.Escape(domain) + "(?![a-z0-9.-])", RegexOptions.IgnoreCase))
                    Found(where, "site", domain, result, seen);
            if (cheat != null)
                foreach (string word in line.Split(new char[] { ' ', '\t', '"', '\'', '\\', '/', '=', ';', '(', ')', ',', '|' }, StringSplitOptions.RemoveEmptyEntries))
                    if (word.Length >= 4 && word.Length <= 100 && cheat.IsMatch(word) && !Array.Exists(Domains, d => word.IndexOf(d, StringComparison.OrdinalIgnoreCase) >= 0)) Found(where, "name", Redact(word), result, seen);
        }

        static void Found(string where, string kind, string value, List<object> result, Dictionary<string, bool> seen)
        {
            string key = where + "|" + kind + "|" + value;
            if (result.Count >= 60 || seen.ContainsKey(key)) return;
            seen[key] = true;
            Dictionary<string, object> d = new Dictionary<string, object>();
            d["where"] = where;
            d[kind] = value;
            result.Add(d);
        }
    }
}
