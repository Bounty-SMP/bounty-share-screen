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
    // What ran on this PC, what was deleted, and the helpers for files.
    public partial class Scanner
    {
        // ---- traces ----

        // A whole deleted folder keeps its files inside the bin; look a few levels down for program files.
        void DeletedInside(string stored, string original, byte[] record, List<string> result)
        {
            Stack<KeyValuePair<string, int>> folders = new Stack<KeyValuePair<string, int>>();
            folders.Push(new KeyValuePair<string, int>(stored, 0));
            while (folders.Count > 0 && result.Count < 3000)
            {
                KeyValuePair<string, int> folder = folders.Pop();
                try
                {
                    foreach (string file in Directory.GetFiles(folder.Key))
                    {
                        if (!Regex.IsMatch(file, "\\.(exe|jar)$", RegexOptions.IgnoreCase) || result.Count >= 3000) continue;
                        string name = Redact(original + file.Substring(stored.Length));
                        result.Add(name);
                        Dictionary<string, object> d = new Dictionary<string, object>();
                        d["path"] = name;
                        d["time"] = Millis(DateTime.FromFileTimeUtc(BitConverter.ToInt64(record, 16)));
                        lock (deletedAt) deletedAt.Add(d);
                    }
                    if (folder.Value < 4)
                        foreach (string next in Directory.GetDirectories(folder.Key))
                            if ((File.GetAttributes(next) & FileAttributes.ReparsePoint) == 0) folders.Push(new KeyValuePair<string, int>(next, folder.Value + 1));
                }
                catch (Exception e) { notes.Add("Could not look inside a deleted folder: " + e.GetType().Name); }
            }
        }

        List<string> Executed()
        {
            Dictionary<string, bool> seen = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
            try
            {
                using (RegistryKey root = Registry.CurrentUser.OpenSubKey("Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\UserAssist"))
                    if (root != null)
                        foreach (string g in root.GetSubKeyNames())
                            using (RegistryKey count = root.OpenSubKey(g + "\\Count"))
                                if (count != null)
                                    foreach (string n in count.GetValueNames())
                                    {
                                        Keep(seen, Rot13(n));
                                        byte[] b = count.GetValue(n) as byte[];
                                        if (b != null && b.Length >= 68) Ran(Rot13(n), Filetime(b, 60), BitConverter.ToInt32(b, 4));
                                    }
                using (RegistryKey store = Registry.CurrentUser.OpenSubKey("Software\\Microsoft\\Windows NT\\CurrentVersion\\AppCompatFlags\\Compatibility Assistant\\Store"))
                    if (store != null)
                        foreach (string n in store.GetValueNames()) Keep(seen, n);
                using (RegistryKey mui = Registry.CurrentUser.OpenSubKey("Software\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\Shell\\MuiCache"))
                    if (mui != null)
                        foreach (string n in mui.GetValueNames())
                            if (n.EndsWith(".FriendlyAppName", StringComparison.OrdinalIgnoreCase)) Keep(seen, n.Substring(0, n.Length - ".FriendlyAppName".Length));
            }
            catch (Exception e) { notes.Add("Program history check failed: " + e.GetType().Name); }
            try
            {
                // Windows' own record of recently run programs (Background Activity Moderator).
                string sid = System.Security.Principal.WindowsIdentity.GetCurrent().User.Value;
                using (RegistryKey bam = Registry.LocalMachine.OpenSubKey("SYSTEM\\CurrentControlSet\\Services\\bam\\State\\UserSettings\\" + sid))
                    if (bam != null)
                        foreach (string n in bam.GetValueNames())
                            Keep(seen, n); // no time: it is not clear if that one is the start or the end
            }
            catch (System.Security.SecurityException) { notes.Add("Windows did not allow reading the recent program record."); }
            try
            {
                // Windows 11 also writes programs that were started to a text file.
                string list = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "appcompat\\pca\\PcaAppLaunchDic.txt");
                if (File.Exists(list))
                    using (FileStream s = new FileStream(list, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                    using (StreamReader r = new StreamReader(s))
                    {
                        string line;
                        while ((line = r.ReadLine()) != null)
                        {
                            string[] part = line.Split('|');
                            Keep(seen, part[0]);
                            DateTime at;
                            if (part.Length > 1 && DateTime.TryParse(part[1], System.Globalization.CultureInfo.InvariantCulture, System.Globalization.DateTimeStyles.AssumeUniversal | System.Globalization.DateTimeStyles.AdjustToUniversal, out at)) Ran(part[0], at, 0);
                        }
                    }
            }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { } // not every PC lets a normal user read it
            return new List<string>(seen.Keys);
        }

        // When Windows last saw a program start, and how often. Same files as the list of programs that were run.
        readonly Dictionary<string, object[]> ran = new Dictionary<string, object[]>(StringComparer.OrdinalIgnoreCase);

        static DateTime Filetime(byte[] b, int at)
        {
            long t = BitConverter.ToInt64(b, at);
            return t > 0 && t < 2650467743999999999L ? DateTime.FromFileTimeUtc(t) : DateTime.MinValue;
        }

        void Ran(string path, DateTime time, int count)
        {
            if (time < DateTime.UtcNow.AddDays(-365) || time > DateTime.UtcNow.AddDays(1)) return;
            if (!path.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) && !path.EndsWith(".jar", StringComparison.OrdinalIgnoreCase)) return;
            object[] old;
            if (!ran.TryGetValue(path, out old)) ran[path] = new object[] { time, count };
            else { if (time > (DateTime)old[0]) old[0] = time; if (count > (int)old[1]) old[1] = count; }
        }

        List<object> RanAt()
        {
            List<KeyValuePair<string, object[]>> all = new List<KeyValuePair<string, object[]>>(ran);
            all.Sort(delegate(KeyValuePair<string, object[]> a, KeyValuePair<string, object[]> b) { return ((DateTime)b.Value[0]).CompareTo((DateTime)a.Value[0]); });
            List<object> list = new List<object>();
            foreach (KeyValuePair<string, object[]> r in all)
            {
                if (list.Count >= 1500) break;
                Dictionary<string, object> d = new Dictionary<string, object>();
                d["value"] = Redact(r.Key); d["time"] = Millis((DateTime)r.Value[0]); d["count"] = r.Value[1];
                // Only for new ones on a normal drive: a network or USB path can take long, and an old one says nothing.
                string p = r.Key;
                bool fixedDrive = false;
                try { fixedDrive = p.Length > 3 && p[1] == ':' && new DriveInfo(p.Substring(0, 1)).DriveType == DriveType.Fixed; } catch (ArgumentException) { }
                if (fixedDrive && (DateTime)r.Value[0] > DateTime.UtcNow.AddDays(-14)) d["gone"] = !File.Exists(p);
                list.Add(d);
            }
            return list;
        }

        void Keep(Dictionary<string, bool> seen, string path)
        {
            if (seen.Count < 3000 && (path.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) || path.EndsWith(".jar", StringComparison.OrdinalIgnoreCase)))
                seen[Redact(path)] = true;
        }

        static string Rot13(string s)
        {
            char[] c = s.ToCharArray();
            for (int i = 0; i < c.Length; i++)
            {
                if (c[i] >= 'a' && c[i] <= 'z') c[i] = (char)('a' + (c[i] - 'a' + 13) % 26);
                else if (c[i] >= 'A' && c[i] <= 'Z') c[i] = (char)('A' + (c[i] - 'A' + 13) % 26);
            }
            return new string(c);
        }

        List<string> Deleted()
        {
            List<string> result = new List<string>();
            string sid = System.Security.Principal.WindowsIdentity.GetCurrent().User.Value;
            foreach (DriveInfo drive in DriveInfo.GetDrives())
            {
                if (drive.DriveType != DriveType.Fixed || !drive.IsReady) continue;
                string bin = Path.Combine(drive.RootDirectory.FullName, "$Recycle.Bin\\" + sid);
                try
                {
                    if (!Directory.Exists(bin)) continue;
                    if (Directory.GetFiles(bin, "$I*").Length == 0) binChanged = Math.Max(binChanged, Millis(Directory.GetLastWriteTimeUtc(bin)));
                    foreach (string info in Directory.GetFiles(bin, "$I*"))
                    {
                        byte[] b = File.ReadAllBytes(info);
                        if (b.Length < 30 || result.Count >= 3000) continue;
                        // $I format: version 2 has a length field at 24, version 1 starts the path there.
                        int offset = BitConverter.ToInt64(b, 0) == 2 ? 28 : 24;
                        string original = Encoding.Unicode.GetString(b, offset, b.Length - offset).TrimEnd('\0');
                        string stored = Path.Combine(bin, "$R" + Path.GetFileName(info).Substring(2));
                        if (Directory.Exists(stored)) DeletedInside(stored, original, b, result);
                        if (Path.GetFileName(original).IndexOf("ShareScreen", StringComparison.OrdinalIgnoreCase) >= 0) continue; // old copies of this app
                        if (original.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) || original.EndsWith(".jar", StringComparison.OrdinalIgnoreCase))
                        {
                            result.Add(Redact(original));
                            Dictionary<string, object> d = new Dictionary<string, object>();
                            d["path"] = Redact(original);
                            d["time"] = Millis(DateTime.FromFileTimeUtc(BitConverter.ToInt64(b, 16))); // when it was deleted
                            lock (deletedAt) deletedAt.Add(d);
                        }
                    }
                }
                catch (Exception e) { notes.Add("Recycle Bin check failed: " + e.GetType().Name); }
            }
            return result;
        }

        List<string> Programs(string root, int depth, int cap)
        {
            List<string> result = new List<string>();
            foreach (string f in Programs(root, depth, cap, true)) result.Add(Redact(f));
            return result;
        }

        List<string> Programs(string root, int depth, int cap, bool onlyPrograms, bool newestFirst = false)
        {
            List<string> result = new List<string>();
            Queue<KeyValuePair<string, int>> queue = new Queue<KeyValuePair<string, int>>();
            queue.Enqueue(new KeyValuePair<string, int>(root, 0));
            while (queue.Count > 0 && result.Count < cap)
            {
                KeyValuePair<string, int> item = queue.Dequeue();
                try
                {
                    foreach (string at in Directory.GetFiles(Long(item.Key)))
                    {
                        string f = Short(at), ext = Path.GetExtension(f).ToLowerInvariant();
                        if (!onlyPrograms || ext == ".jar" || ext == ".exe") result.Add(f);
                        if (result.Count >= cap) break;
                    }
                }
                catch (IOException) { }
                catch (UnauthorizedAccessException) { }
                if (item.Value < depth)
                    foreach (string d in newestFirst ? NewestDirs(item.Key) : SafeDirs(item.Key)) queue.Enqueue(new KeyValuePair<string, int>(d, item.Value + 1));
            }
            return result;
        }

        // A folder with thousands of old files must not hide a new one.
        static string[] NewestDirs(string path)
        {
            try
            {
                DirectoryInfo[] all = new DirectoryInfo(Long(path)).GetDirectories();
                Array.Sort(all, delegate(DirectoryInfo a, DirectoryInfo b) { return b.LastWriteTimeUtc.CompareTo(a.LastWriteTimeUtc); });
                return Array.ConvertAll(all, delegate(DirectoryInfo d) { return Path.Combine(path, d.Name); });
            }
            catch (Exception) { return SafeDirs(path); }
        }

        static string[] SafeDirs(string path)
        {
            try { return Directory.Exists(Long(path)) ? Array.ConvertAll(Directory.GetDirectories(Long(path)), new Converter<string, string>(Short)) : new string[0]; }
            catch (IOException) { return new string[0]; }
            catch (UnauthorizedAccessException) { return new string[0]; }
        }
    }
}
