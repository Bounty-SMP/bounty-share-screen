using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading.Tasks;

// Mod files and programs that are kept outside the places where they belong. Only what matches is reported.
namespace BountyLens
{
    public partial class Scanner
    {
        const int LooseLimit = 200;

        // The file was thrown away under this name. Windows keeps it next to the file in the Recycle Bin.
        static string NameBefore(string path)
        {
            Match m = Regex.Match(path, "^(.*\\\\\\$Recycle\\.Bin\\\\[^\\\\]+\\\\)\\$R([^\\\\]*)(\\\\.*)?$", RegexOptions.IgnoreCase);
            if (!m.Success) return "";
            try
            {
                byte[] b = File.ReadAllBytes(m.Groups[1].Value + "$I" + m.Groups[2].Value);
                int offset = b.Length < 30 ? 0 : BitConverter.ToInt64(b, 0) == 2 ? 28 : 24;
                return offset == 0 ? "" : Encoding.Unicode.GetString(b, offset, (b.Length - offset) & ~1).Split('\0')[0] + m.Groups[3].Value;
            }
            catch (IOException) { return ""; }
            catch (UnauthorizedAccessException) { return ""; }
        }

        static bool IsMod(Zip zip, string path)
        {
            if (Regex.IsMatch(path, "\\.jar(\\.\\w{1,12})?$", RegexOptions.IgnoreCase)) return true;
            foreach (ZipItem e in zip.Entries) if (e.FullName == "fabric.mod.json" || e.FullName == "quilt.mod.json" || e.FullName == "META-INF/mods.toml" || e.FullName == "META-INF/neoforge.mods.toml") return true;
            return false;
        }

        // The same look a mod in the mods folder gets. Kept only when its code can fight or is named like a cheat.
        void SavedMod(string path, string inside, byte[] content, int length, Zip zip)
        {
            lock (looseMods) if (looseMods.Count >= LooseLimit) return;
            Dictionary<string, object> d = ReadMod(path, true, content, length);
            bool worth = ((List<object>)d["does"]).Count > 0;
            foreach (string list in new string[] { "marks", "habits" }) worth |= ((List<string>)d[list]).Count > 0;
            foreach (string list in new string[] { "modules", "rooms" }) worth |= ((List<string>)d[list]).Count >= 3;
            if (!worth) return;
            // Plugins for servers have parts called combat and movement too.
            bool plugin = false, mod = false;
            foreach (ZipItem e in zip.Entries)
            {
                plugin |= e.FullName == "plugin.yml" || e.FullName == "paper-plugin.yml" || e.FullName == "velocity-plugin.json" || e.FullName == "bungee.yml";
                mod |= e.FullName == "fabric.mod.json" || e.FullName == "quilt.mod.json" || e.FullName == "META-INF/mods.toml" || e.FullName == "META-INF/neoforge.mods.toml" || e.FullName == "mcmod.info";
            }
            d["plugin"] = plugin && !mod;
            string before = NameBefore(path);
            if (before != "") d["was"] = Redact(before) + inside;
            d["path"] = Redact(path) + inside;
            lock (looseMods) if (looseMods.Count < LooseLimit) looseMods.Add(d);
        }

        // ---- programs in the folders of Java ----

        // Nobody looks between the hundreds of files of Java. What Java brought itself has the date of the folder it is in.
        static void InJava(List<string> files)
        {
            List<string> homes = new List<string>();
            foreach (string root in new string[] { Environment.GetEnvironmentVariable("ProgramW6432"), Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86) })
                foreach (string name in new string[] { "Java", "Eclipse Adoptium", "Eclipse Foundation", "AdoptOpenJDK", "Zulu", "Amazon Corretto", "BellSoft", "Microsoft" })
                    if (!string.IsNullOrEmpty(root) && Directory.Exists(Path.Combine(root, name)) && !homes.Contains(Path.Combine(root, name)))
                        if (name != "Microsoft") homes.Add(Path.Combine(root, name));
                        else foreach (string d in SafeDirs(Path.Combine(root, name))) if (Path.GetFileName(d).StartsWith("jdk", StringComparison.OrdinalIgnoreCase)) homes.Add(d);
            foreach (string home in homes)
            {
                Queue<KeyValuePair<string, int>> folders = new Queue<KeyValuePair<string, int>>();
                folders.Enqueue(new KeyValuePair<string, int>(home, 0));
                for (int seen = 0; folders.Count > 0 && seen < 3000; seen++)
                {
                    KeyValuePair<string, int> folder = folders.Dequeue();
                    try
                    {
                        bool own = Regex.IsMatch(folder.Key, "\\\\(bin|bin\\\\(server|client|plugin2|dtplugin)|lib(\\\\.*)?)$", RegexOptions.IgnoreCase);
                        DateTime made = Directory.GetCreationTimeUtc(folder.Key);
                        foreach (string f in Directory.GetFiles(folder.Key))
                            if (Regex.IsMatch(f, "\\.(exe|dll|jar|scr|com|bat|tmp|dat)$", RegexOptions.IgnoreCase) && (!own || Math.Abs((File.GetCreationTimeUtc(f) - made).TotalHours) > 24)) files.Add(f);
                    }
                    catch (IOException) { }
                    catch (UnauthorizedAccessException) { }
                    if (folder.Value < 7) foreach (string d in SafeDirs(folder.Key)) folders.Enqueue(new KeyValuePair<string, int>(d, folder.Value + 1));
                }
            }
        }

        // ---- programs that are not what they say ----

        static readonly Regex Borrowed = new Regex("^(javaw?|javac|svchost|explorer|conhost|dllhost|csrss|lsass|smss|wininit|winlogon|services|taskhostw?|sihost|ctfmon|dwm|rundll32|regsvr32|runtimebroker|spoolsv|searchhost|msedge|chrome|firefox|discord|steam)( ?\\(\\d+\\))?\\.exe$", RegexOptions.IgnoreCase);

        // Tools that lock a program so nobody can see what it does. They name their own parts in the first page of the file.
        static string Locked(string path)
        {
            byte[] b = new byte[4096];
            int got;
            using (FileStream s = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 4096)) got = s.Read(b, 0, b.Length);
            if (got < 512 || b[0] != 'M' || b[1] != 'Z') return null;
            int pe = BitConverter.ToInt32(b, 60);
            if (pe < 64 || pe + 24 > got || b[pe] != 'P' || b[pe + 1] != 'E') return null;
            int parts = BitConverter.ToUInt16(b, pe + 6), at = pe + 24 + BitConverter.ToUInt16(b, pe + 20);
            for (int i = 0; i < parts && at + 40 <= got; i++, at += 40)
            {
                string name = Encoding.ASCII.GetString(b, at, 8).TrimEnd('\0').ToLowerInvariant();
                if (name.StartsWith(".vmp")) return "VMProtect";
                if (name.StartsWith(".themida") || name.StartsWith(".winlice")) return "Themida";
                if (name.StartsWith(".enigma")) return "Enigma";
            }
            return "";
        }

        // Temporary folders named after a cheat. They stay when the files in them are gone.
        void LoaderFolders(List<object> found)
        {
            if (Names.Length == 0) return;
            List<DirectoryInfo> named = new List<DirectoryInfo>();
            foreach (string temp in new string[] { Path.Combine(localAppData, "Temp"), Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "Temp") })
                try { foreach (string d in Directory.EnumerateDirectories(temp)) if (CheatNames.IsMatch(Path.GetFileName(d))) named.Add(new DirectoryInfo(d)); }
                catch (IOException) { }
                catch (UnauthorizedAccessException) { }
            named.Sort(delegate(DirectoryInfo a, DirectoryInfo b) { return b.CreationTimeUtc.CompareTo(a.CreationTimeUtc); });
            for (int i = 0; i < named.Count && i < 60; i++) Trace(found, "folder", Redact(named[i].FullName), Millis(named[i].CreationTimeUtc));
        }

        // Unsigned programs with a borrowed name, or locked against reading.
        List<object> Masked(List<string> programs)
        {
            List<object> found = new List<object>();
            LoaderFolders(found);
            Stopwatch clock = Stopwatch.StartNew();
            Parallel.ForEach(programs, new ParallelOptions { MaxDegreeOfParallelism = Threads }, delegate(string file)
            {
                if (clock.ElapsedMilliseconds > 15000 || file.EndsWith(".jar", StringComparison.OrdinalIgnoreCase)) return;
                try
                {
                    string before = NameBefore(file), shown = before == "" ? file : before;
                    string locked = Locked(file);
                    if (locked == null) return; // not a program
                    bool java = Regex.IsMatch(shown, "\\\\javaw?\\.exe$", RegexOptions.IgnoreCase);
                    // Some free builds of Java have no signature. Those have the rest of Java around them.
                    bool borrowed = Borrowed.IsMatch(Path.GetFileName(shown)) && !(java && (Regex.IsMatch(shown, "\\\\bin\\\\[^\\\\]+$", RegexOptions.IgnoreCase) || File.Exists(Path.Combine(Path.GetDirectoryName(file), "jli.dll"))));
                    if (!borrowed && locked == "" || IsSigned(file) || Own(file)) return;
                    FileInfo f = new FileInfo(file);
                    Trace(found, borrowed ? "borrowed" : "locked", Redact(shown), Millis(f.CreationTimeUtc > f.LastWriteTimeUtc ? f.CreationTimeUtc : f.LastWriteTimeUtc), (before == "" ? "" : "binned ") + locked);
                }
                catch (Exception) { } // in use, or gone
            });
            return found;
        }
    }
}
