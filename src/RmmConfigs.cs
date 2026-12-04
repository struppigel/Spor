using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;

namespace Spor
{
    /// <summary>
    /// (pure) Settings of remote access tools that attackers install as often as helpers do (REMOTE ACCESS, "Remote access tools"):
    /// the server a SimpleHelp, Datto RMM or abused SimpleHelp gateway client reports to, the scripts Action1 ran, whether an
    /// UltraVNC server has passwords. Only formats confirmed by vendor documentation or incident reports; passwords are never shown.
    /// </summary>
    static class RmmConfigs
    {
        /// <summary>SimpleHelp's serviceconfig.xml (JWAppsSharedConfig): the lines starting with &lt;ConnectTo name the servers (CISA AA25-163A).</summary>
        internal static List<string> SimpleHelpServers(string xml) =>
            Regex.Split(xml ?? "", "\r?\n").Select(l => l.Trim()).Where(l => l.StartsWith("<ConnectTo", StringComparison.OrdinalIgnoreCase))
                 .Select(l => Util.Clip(l, 200)).Distinct().ToList();

        static readonly Regex UrlName = new Regex(@"^(https?|udp|tcp)__(.+)__(\d{1,5})$", Util.RX);

        /// <summary>
        /// A file name in SimpleHelp's JWAppsSharedConfig\hash.repository\urls\ ("http__203.0.113.5__443"): the address the client
        /// connected to as "http 203.0.113.5:443", or null for other names.
        /// </summary>
        internal static string SimpleHelpUrlName(string fileName)
        {
            var m = UrlName.Match(fileName ?? "");
            return m.Success ? $"{m.Groups[1].Value.ToLowerInvariant()} {m.Groups[2].Value}:{m.Groups[3].Value}" : null;
        }

        static readonly Regex SgLine = new Regex(@"^\s*sg_servers\s*=\s*(.*?)\s*$", Util.RX | RegexOptions.Multiline);
        static readonly Regex Hex = new Regex(@"^(?:[0-9a-f]{2})+$", Util.RX);

        /// <summary>
        /// simplegateway.service (abused SimpleHelp builds; SimpleService.exe reads it): the sg_servers values ("udp://203.0.113.5:5555"),
        /// hex-encoded ones decoded (" (hex-decoded)" appended). A file that is all hex is decoded first.
        /// </summary>
        internal static List<string> SgServers(string text)
        {
            var res = new List<string>();
            var t = (text ?? "").Trim();
            var compact = Regex.Replace(t, @"\s+", "");
            bool fileHex = false;
            if (compact.Length >= 16 && Hex.IsMatch(compact) && Decode(compact) is string whole) { t = whole; fileHex = true; }
            foreach (Match m in SgLine.Matches(t))
            {
                var v = m.Groups[1].Value.Trim().Trim('"', '\'');
                if (v.Length == 0) continue;
                if (Hex.IsMatch(v) && v.Length >= 8 && Decode(v) is string d) res.Add(Util.Clip(d, 200) + " (hex-decoded)");
                else res.Add(Util.Clip(v, 200) + (fileHex ? " (hex-decoded)" : ""));
            }
            return res.Distinct().ToList();
        }

        /// <summary>Hex digits as text when they decode to printable ASCII, else null.</summary>
        static string Decode(string hex)
        {
            var b = new byte[hex.Length / 2];
            for (int i = 0; i < b.Length; i++) b[i] = Convert.ToByte(hex.Substring(2 * i, 2), 16);
            var s = Encoding.ASCII.GetString(b);
            return s.All(ch => ch == '\r' || ch == '\n' || ch == '\t' || (ch >= ' ' && ch < 127)) ? s : null;
        }

        static readonly Regex CsConnection = new Regex(@"CsConnection:\s*Logging in to CS\s+([^\s:]+):(\d{1,5})", Util.RX);

        /// <summary>
        /// Datto RMM's log.txt (CentraStage): the servers of "CsConnection: Logging in to CS host:port" lines in order (oldest first,
        /// the caller passes the archives first), each once at its last place: the last one is the newest.
        /// </summary>
        internal static List<string> DattoServers(IEnumerable<string> lines)
        {
            var res = new List<string>();
            foreach (var l in lines ?? Enumerable.Empty<string>())
            {
                var m = CsConnection.Match(l ?? "");
                if (!m.Success) continue;
                var s = m.Groups[1].Value + ":" + m.Groups[2].Value;
                res.Remove(s);
                res.Add(s);
            }
            return res;
        }

        /// <summary>Action1's scripts (\Action1\scripts\): what an Action1 admin ran on the PC.</summary>
        internal static bool Action1Script(string fileName) =>
            Regex.IsMatch(fileName ?? "", @"^Run_(Command|PowerShell)_", Util.RX);

        // the scheme is optional: download events keep host and path only ("from: app.action1.com/agent/...")
        static readonly Regex Action1Url = new Regex(@"(?<![\w.-])(https?://)?app\.action1\.com/agent/[^\s""'<>|;]+", Util.RX);

        /// <summary>Action1 agent installer URLs in a text (app.action1.com/agent/&lt;organization id&gt;/...: the account the agent joins).</summary>
        internal static List<string> Action1Urls(string text) =>
            Action1Url.Matches(text ?? "").Cast<Match>().Select(m => m.Value).Distinct(Util.IC).ToList();

        /// <summary>
        /// UltraVNC's ultravnc.ini: whether passwd (full control) and passwd2 (view only) are set, from its [ultravnc] section (any
        /// section when it has none). Null: the key is missing. The values themselves are never read out.
        /// </summary>
        internal static (bool? Full, bool? View) UltraVncPasswords(string ini)
        {
            bool? full = null, view = null, fullAny = null, viewAny = null;
            string section = null;
            foreach (var raw in Regex.Split(ini ?? "", "\r?\n"))
            {
                var l = raw.Trim();
                var sec = Regex.Match(l, @"^\[(.+)\]$");
                if (sec.Success) { section = sec.Groups[1].Value.Trim(); continue; }
                var m = Regex.Match(l, @"^(passwd2?)\s*=\s*(.*)$", Util.RX);
                if (!m.Success) continue;
                bool set = m.Groups[2].Value.Trim().Length > 0, two = m.Groups[1].Value.Length == 7;
                bool inMain = section != null && section.Equals("ultravnc", StringComparison.OrdinalIgnoreCase);
                if (two) { viewAny = viewAny ?? set; if (inMain) view = set; }
                else { fullAny = fullAny ?? set; if (inMain) full = set; }
            }
            return (full ?? fullAny, view ?? viewAny);
        }
    }
}
