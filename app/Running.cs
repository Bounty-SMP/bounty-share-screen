using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Management;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading.Tasks;

// Programs and scripts that are running during the check. Only ones that match a rule are reported, never the whole list.
namespace BountyLens
{
    public partial class Scanner
    {
        public string[] Live = new string[0]; // what a running program that plays for you contains

        [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern int GetWindowTextW(IntPtr window, StringBuilder text, int size);

        List<object> RunningNow(List<KeyValuePair<int, string>> games)
        {
            List<object> found = new List<object>();
            Dictionary<int, bool> skip = new Dictionary<int, bool>();
            foreach (KeyValuePair<int, string> g in games) skip[g.Key] = true;
            using (Process me = Process.GetCurrentProcess()) skip[me.Id] = true;
            Dictionary<string, List<int>> programs = new Dictionary<string, List<int>>(StringComparer.OrdinalIgnoreCase);
            foreach (Process p in Process.GetProcesses())
                using (p)
                {
                    if (skip.ContainsKey(p.Id)) continue;
                    string path = ProgramOf(p.Id);
                    if (path == "" || InWindows(path)) continue;
                    if (!programs.ContainsKey(path)) programs[path] = new List<int>();
                    programs[path].Add(p.Id);
                }
            Dictionary<string, string> titles = Titles(programs);
            Dictionary<int, bool> runners = new Dictionary<int, bool>();
            Stopwatch clock = Stopwatch.StartNew();
            Parallel.ForEach(programs.Keys, new ParallelOptions { MaxDegreeOfParallelism = Threads }, delegate(string path)
            {
                try
                {
                    if (!File.Exists(path)) { Trace(found, "gone", Redact(path)); return; }
                    string name = Path.GetFileNameWithoutExtension(path), alias = Alias(path, name);
                    if (alias != "")
                    {
                        Trace(found, "alias", Redact(path), 0, alias);
                        if (alias.StartsWith("AutoHotkey", StringComparison.OrdinalIgnoreCase)) lock (runners) foreach (int id in programs[path]) runners[id] = true;
                    }
                    if (IsSigned(path)) return;
                    if (titles.ContainsKey(path)) Trace(found, "title", Redact(path), 0, titles[path]);
                    if (Regex.IsMatch(path, "\\\\(temp|downloads|desktop)\\\\", RegexOptions.IgnoreCase)) Trace(found, "loose", Redact(path));
                    if (clock.ElapsedMilliseconds > 8000 || new FileInfo(path).Length > 64 << 20) return;
                    byte[] bytes = Whole(path, 64 << 20);
                    string rule = Rule(bytes, Content);
                    if (rule == "") rule = Rule(bytes, Live);
                    if (rule != "" && !Own(path)) Trace(found, "program", Redact(path), 0, rule);
                    string script = Packed(bytes);
                    if (script == "") return;
                    rule = RunningRule(".ahk", script);
                    Trace(found, "packed", Redact(path), 0, rule);
                }
                catch (IOException) { }
                catch (UnauthorizedAccessException) { }
                catch (ArgumentException) { }
            });
            Try("running scripts", delegate { RunningScripts(runners, skip, found); });
            return found;
        }

        // A renamed program still holds its first name inside. Only a name that matches a rule is kept.
        string Alias(string path, string name)
        {
            foreach (string pattern in ProgramPatterns) if (Regex.IsMatch(name, pattern, RegexOptions.IgnoreCase)) return "";
            if (CheatNames.IsMatch(name + ".exe")) return name.Length > 100 ? name.Substring(0, 100) : name;
            FileVersionInfo v = FileVersionInfo.GetVersionInfo(path);
            foreach (string text in new string[] { v.OriginalFilename, v.InternalName, v.ProductName, v.FileDescription })
            {
                if (string.IsNullOrEmpty(text) || text.Length < 4 || text.Length > 100) continue;
                string inside = Regex.Replace(text, "\\.exe$", "", RegexOptions.IgnoreCase);
                foreach (string pattern in ProgramPatterns) if (Regex.IsMatch(inside, pattern, RegexOptions.IgnoreCase)) return inside;
                if (CheatNames.IsMatch(inside + ".exe")) return inside;
            }
            return "";
        }

        // Window titles are compared here. Only the word that matched leaves the PC.
        Dictionary<string, string> Titles(Dictionary<string, List<int>> programs)
        {
            Dictionary<int, string> owner = new Dictionary<int, string>();
            foreach (KeyValuePair<string, List<int>> p in programs) foreach (int id in p.Value) owner[id] = p.Key;
            Dictionary<string, string> hits = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            Regex tools = new Regex("auto[ -]?clicker|macro ?recorder", RegexOptions.IgnoreCase);
            EachWindow each = delegate(IntPtr w, IntPtr extra)
            {
                int pid;
                string path;
                if (GetWindowThreadProcessId(w, out pid) == 0 || !owner.TryGetValue(pid, out path) || hits.ContainsKey(path)) return true;
                StringBuilder text = new StringBuilder(200);
                if (GetWindowTextW(w, text, text.Capacity) < 4) return true;
                Match m = tools.Match(text.ToString());
                if (!m.Success) m = CheatNames.Match(text + ".exe");
                if (m.Success) hits[path] = m.Value;
                return true;
            };
            EnumWindows(each, IntPtr.Zero);
            GC.KeepAlive(each);
            return hits;
        }

        // Macro scripts can be packed into a program. The script stays readable at the end of it.
        static string Packed(byte[] bytes)
        {
            string text = Encoding.GetEncoding(28591).GetString(bytes);
            int at = text.IndexOf("; <COMPILER: v", StringComparison.Ordinal);
            return at < 0 ? "" : text.Substring(at, Math.Min(300000, text.Length - at));
        }

        string RunningRule(string kind, string script)
        {
            return Rule(Encoding.UTF8.GetBytes(("running:\nfile:" + kind + "\n" + script.Replace("\0", "")).ToLowerInvariant()), Scripts);
        }

        // The command line stays here; only the script's file name and the rule it matched are sent.
        void RunningScripts(Dictionary<int, bool> runners, Dictionary<int, bool> skip, List<object> found)
        {
            using (ManagementObjectSearcher q = new ManagementObjectSearcher("SELECT ProcessId, Name, CommandLine FROM Win32_Process"))
                foreach (ManagementObject o in q.Get())
                    using (o)
                    {
                        int pid = Convert.ToInt32(o["ProcessId"]);
                        string program = o["Name"] as string ?? "", cmd = o["CommandLine"] as string ?? "";
                        if (skip.ContainsKey(pid) || !runners.ContainsKey(pid) && !Regex.IsMatch(program, "^(autohotkey.*|autoit3.*|pythonw?|py|pyw|node|lua.*|wscript|cscript|powershell|pwsh|cmd|javaw?)\\.exe$", RegexOptions.IgnoreCase)) continue;
                        Match m = Regex.Match(cmd, "\"([^\"]+\\.(?:ahk|ah2|au3|pyw?|lua|js|vbs|ps1|bat|cmd|jar))\"|(?<=\\s)([^\\s\"]+\\.(?:ahk|ah2|au3|pyw?|lua|js|vbs|ps1|bat|cmd|jar))(?=\\s|$)", RegexOptions.IgnoreCase);
                        string file = m.Groups[1].Success ? m.Groups[1].Value : m.Groups[2].Value;
                        if (file == "" && (runners.ContainsKey(pid) || program.StartsWith("AutoHotkey", StringComparison.OrdinalIgnoreCase)))
                        {
                            // Without a script it opens the one with its own name.
                            string exe = ProgramOf(pid);
                            foreach (string own in new string[] { exe == "" ? "" : Path.ChangeExtension(exe, ".ahk"), Path.Combine(profile, "Documents\\AutoHotkey.ahk") })
                                if (file == "" && own != "" && File.Exists(own)) file = own;
                        }
                        try
                        {
                            if (file == "" || !Path.IsPathRooted(file) || !File.Exists(file)) continue;
                            if (file.EndsWith(".jar", StringComparison.OrdinalIgnoreCase))
                            {
                                using (System.IO.Compression.ZipArchive zip = ZipFile(file))
                                    foreach (System.IO.Compression.ZipArchiveEntry e in zip.Entries)
                                        if (e.FullName.IndexOf("jnativehook/", StringComparison.OrdinalIgnoreCase) >= 0) { Trace(found, "keyjar", Redact(file)); break; }
                                continue;
                            }
                            if (new FileInfo(file).Length > 1000000) continue;
                            string rule = RunningRule(Path.GetExtension(file), Encoding.UTF8.GetString(Whole(file, 1000000)));
                            if (rule != "") Trace(found, "script", Redact(file), Millis(File.GetLastWriteTimeUtc(file)), rule);
                        }
                        catch (IOException) { }
                        catch (UnauthorizedAccessException) { }
                        catch (ArgumentException) { }
                        catch (InvalidDataException) { }
                    }
        }

        // Saved macros of mouse makers that keep them in a folder of their own. The newest change counts, also when a macro was deleted.
        void MacroFolders(bool includeSystem, List<object> found)
        {
            List<KeyValuePair<string, string>> places = new List<KeyValuePair<string, string>>();
            Action<string, string> place = delegate(string maker, string folder) { places.Add(new KeyValuePair<string, string>(maker, folder)); };
            place("Roccat", Path.Combine(appData, "ROCCAT\\SWARM\\macro"));
            foreach (string name in new string[] { "BY-COMBO2", "BYCOMBO2", "BYCOMBO-2" }) foreach (string sub in new string[] { "Mac", "Macro" }) place("Glorious or a similar mouse", Path.Combine(appData, name + "\\" + sub));
            place("Asus", Path.Combine(profile, "Documents\\ASUS\\ROG\\ROG Armoury\\common\\Macro"));
            foreach (string folder in SafeDirs(Path.Combine(profile, "Documents"))) if (folder.EndsWith("Gaming Mouse", StringComparison.OrdinalIgnoreCase)) place("Redragon or a similar mouse", Path.Combine(folder, "MacroDB"));
            foreach (string root in new string[] { appData, localAppData }) foreach (string folder in SafeDirs(Path.Combine(root, "CoolerMaster"))) place("Cooler Master", Path.Combine(folder, "Macro"));
            if (includeSystem)
                foreach (string root in new string[] { Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86), Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles) })
                    foreach (string folder in SafeDirs(root))
                        if (Regex.IsMatch(Path.GetFileName(folder), "gaming mouse|gamingmouse", RegexOptions.IgnoreCase)) { place("Other gaming mouse", Path.Combine(folder, "Macro")); place("Other gaming mouse", Path.Combine(folder, "Mac")); }
            foreach (KeyValuePair<string, string> p in places)
            {
                if (!Directory.Exists(p.Value)) continue;
                DateTime newest = Directory.GetLastWriteTimeUtc(p.Value);
                int files = 0;
                foreach (string file in Walk(p.Value, 3, 500)) { files++; if (File.GetLastWriteTimeUtc(file) > newest) newest = File.GetLastWriteTimeUtc(file); }
                Trace(found, "macrofolder", p.Key, Millis(newest), files > 0 ? "saved" : "empty");
            }
        }

        // Windows loads a library whatever its file is called, and a library made after the game started was not part of it.
        void LateLibraries(int pid, List<object> found)
        {
            using (Process p = Process.GetProcessById(pid))
            {
                DateTime started = p.StartTime.ToUniversalTime();
                foreach (ProcessModule m in p.Modules)
                {
                    string file = m.FileName;
                    if (InWindows(file)) continue;
                    if (!Regex.IsMatch(file, "\\.(dll|exe|drv|ocx|cpl|ax|acm|node|asi|pyd)$", RegexOptions.IgnoreCase)) Trace(found, "oddlibrary", Redact(file), 0, File.Exists(file) && IsSigned(file) ? "signed" : "");
                    else if (File.Exists(file) && File.GetCreationTimeUtc(file) > started.AddMinutes(3) && !IsSigned(file)) Trace(found, "latelibrary", Redact(file), Millis(File.GetCreationTimeUtc(file)));
                }
            }
        }
    }
}
