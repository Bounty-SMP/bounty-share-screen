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
    // What the server answers to a PIN: who asked, and the lists to compare this PC with.
    public class Claim
    {
        public string Token, Staff, Player;
        public string[] Needles;
        internal Dictionary<string, object> lists;

        internal string[] List(string key)
        {
            List<string> values = new List<string>();
            if (lists.ContainsKey(key)) foreach (object n in (IEnumerable)lists[key]) values.Add((string)n);
            return values.ToArray();
        }

        // Long patterns come in pieces.
        string Pattern(string key) { return string.Join("|", List(key)); }

        public void GiveTo(Scanner s)
        {
            s.ProgramPatterns = List("programs"); s.Domains = List("domains"); s.Folders = List("folders"); s.Names = List("names");
            s.Commands = List("commands"); s.Content = List("content"); s.DriverNames = List("drivers"); s.CheatIds = List("cheatIds");
            s.Scripts = List("scripts"); s.Live = List("live"); s.Ours = List("ours"); s.Servers = List("servers"); s.Traits = List("traits");
            s.Devices = List("devices"); s.Habits = List("habits"); s.Acts = List("acts"); s.JarActs = List("jarActs");
            s.Modules = Pattern("modules"); s.Rooms = Pattern("rooms"); s.Labels = Pattern("labels");
        }
    }

    // The server could not be reached, so trying again can help.
    public class Offline : Exception { public Offline(string message) : base(message) { } }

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
                throw new Offline("Could not reach the " + Config.Community + " server. Check your internet and try again.");
            }
        }

        public static Claim Claim(string pin)
        {
            Dictionary<string, object> body = new Dictionary<string, object>();
            body["pin"] = pin;
            Dictionary<string, object> r = Post("/api/scan/claim", body, null);
            Claim c = new Claim();
            c.Token = (string)r["token"]; c.Staff = (string)r["staff"]; c.Player = (string)r["player"];
            c.lists = r;
            c.Needles = c.List("needles");
            return c;
        }

        // The server only counts a scan once, so sending it again does no harm.
        public static void Report(Claim claim, Dictionary<string, object> scan)
        {
            for (int left = 2; ; left--)
                try
                {
                    scan["now"] = Scanner.Millis(DateTime.UtcNow); // the server compares this with its own clock, so it has to be the moment of sending
                    Post("/api/scan/report", scan, claim.Token);
                    return;
                }
                catch (Offline) { if (left == 0) throw; System.Threading.Thread.Sleep(2500); }
        }
    }
}
