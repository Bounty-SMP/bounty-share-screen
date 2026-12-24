using System;
using System.Collections;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Net;
using System.Text;
using System.Web.Script.Serialization;

namespace BountyLens
{
    public class Claim
    {
        public string Token, Staff, Player;
        public string[] Needles, Programs, Domains, Folders, Names, Commands, Content, Drivers, CheatIds, Scripts, Traits, Devices, Acts, JarActs, Live, Ours, Servers;
        public string Modules, Labels, Rooms; public string[] Habits;
    }

    public static class Api
    {
        static Dictionary<string, object> Post(string path, object body, string token)
        {
            return Post(path, body, token, true);
        }

        static Dictionary<string, object> Post(string path, object body, string token, bool preferIPv4)
        {
            Uri uri = new Uri(Config.Server + path);
            // Plain http is only allowed to this same PC, for testing.
            if (uri.Scheme != "https" && !uri.IsLoopback) throw new Exception("This build points to an insecure server.");
            ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls12;
            JavaScriptSerializer json = new JavaScriptSerializer();
            json.MaxJsonLength = 32 * 1024 * 1024; // the server still limits what it accepts
            HttpWebRequest req = (HttpWebRequest)WebRequest.Create(uri);
            req.Method = "POST";
            req.ContentType = "application/json";
            req.UserAgent = "BountyShareScreen/1.0";
            req.Timeout = 30000;
            req.AllowAutoRedirect = false;
            // Skipping an IPv6 address makes .NET try the next one.
            req.ServicePoint.BindIPEndPointDelegate = !preferIPv4 ? (BindIPEndPoint)null : delegate(ServicePoint point, IPEndPoint remote, int tries)
            {
                if (remote.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6 && !IPAddress.IsLoopback(remote.Address))
                    throw new InvalidOperationException("IPv4 first");
                return null;
            };
            if (token != null) req.Headers["x-scan-token"] = token;
            byte[] data = Encoding.UTF8.GetBytes(json.Serialize(body));
            if (data.Length > 8192) // lists of file names shrink to about a tenth
            {
                using (MemoryStream packed = new MemoryStream())
                {
                    using (GZipStream z = new GZipStream(packed, CompressionMode.Compress, true)) z.Write(data, 0, data.Length);
                    data = packed.ToArray();
                }
                req.Headers["x-lens-encoding"] = "gzip";
            }
            try
            {
                using (Stream s = req.GetRequestStream()) s.Write(data, 0, data.Length);
                using (WebResponse res = req.GetResponse())
                using (StreamReader r = new StreamReader(res.GetResponseStream()))
                    return json.Deserialize<Dictionary<string, object>>(r.ReadToEnd());
            }
            catch (WebException e)
            {
                // an IPv6-only connection: send it the normal way (nothing reached the server yet)
                if (preferIPv4 && (e.Status == WebExceptionStatus.ConnectFailure || e.Status == WebExceptionStatus.UnknownError))
                    return Post(path, body, token, false);
                HttpWebResponse res = e.Response as HttpWebResponse;
                if (res != null)
                    using (StreamReader r = new StreamReader(res.GetResponseStream()))
                    {
                        object message;
                        Dictionary<string, object> err = null;
                        try { err = json.Deserialize<Dictionary<string, object>>(r.ReadToEnd()); } catch (ArgumentException) { }
                        if (err != null && err.TryGetValue("error", out message)) throw new Exception(Convert.ToString(message));
                    }
                throw new Exception("Could not reach the " + Config.Community + " server. Check your internet and try again.");
            }
        }

        public static Claim Claim(string pin)
        {
            Dictionary<string, object> body = new Dictionary<string, object>();
            body["pin"] = pin;
            Dictionary<string, object> r = Post("/api/scan/claim", body, null);
            Claim c = new Claim();
            c.Token = (string)r["token"];
            c.Staff = (string)r["staff"];
            c.Player = (string)r["player"];
            List<string> needles = new List<string>();
            foreach (object n in (IEnumerable)r["needles"]) needles.Add((string)n);
            c.Needles = needles.ToArray();
            List<string> programs = new List<string>();
            foreach (object n in (IEnumerable)r["programs"]) programs.Add((string)n);
            c.Programs = programs.ToArray();
            List<string> domains = new List<string>();
            if (r.ContainsKey("domains")) foreach (object n in (IEnumerable)r["domains"]) domains.Add((string)n);
            c.Domains = domains.ToArray();
            c.Folders = Strings(r, "folders");
            c.Names = Strings(r, "names");
            c.Commands = Strings(r, "commands");
            c.Content = Strings(r, "content");
            c.Drivers = Strings(r, "drivers");
            c.CheatIds = Strings(r, "cheatIds");
            c.Scripts = Strings(r, "scripts"); c.Traits = Strings(r, "traits"); c.Devices = Strings(r, "devices"); c.Live = Strings(r, "live"); c.Ours = Strings(r, "ours"); c.Servers = Strings(r, "servers");
            c.Modules = string.Join("|", Strings(r, "modules")); c.Rooms = string.Join("|", Strings(r, "rooms")); c.Habits = Strings(r, "habits");
            c.Acts = Strings(r, "acts"); c.JarActs = Strings(r, "jarActs"); c.Labels = string.Join("|", Strings(r, "labels"));
            return c;
        }

        static string[] Strings(Dictionary<string, object> r, string key)
        {
            List<string> values = new List<string>();
            if (r.ContainsKey(key)) foreach (object n in (IEnumerable)r[key]) values.Add((string)n);
            return values.ToArray();
        }

        public static void Report(Claim claim, Dictionary<string, object> scan)
        {
            Post("/api/scan/report", scan, claim.Token);
        }
    }
}
