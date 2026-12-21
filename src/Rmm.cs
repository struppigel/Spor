using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.RegularExpressions;

namespace Spor
{
    /// <summary>One row of resources/rmm.txt: a remote access or device sharing tool, found by its signer and version information.</summary>
    sealed class RmmTool
    {
        public string Tool, Category, Signer;
        public Regex Product, Names;
        public bool Remote => Category == "remote";
    }

    /// <summary>
    /// (pure) Remote access tools by signer, product and files (integration plan item 7; REMOTE ACCESS): which tool a program is, the
    /// files of a renamed one, and tools stacked within a day. A tool attackers installed often runs under other names (ControlR as
    /// "MSCVC\islass.exe" with company "Micronsoft"), so a tool found this way whose names are nowhere in its path or services, and
    /// two or more remote tools installed within 24 hours, are !suspicious-rmm. Anything else is context (!remote-access).
    /// </summary>
    static class Rmm
    {
        public const string File = "Spor.rmm.txt";
        public const string SuspiciousFlag = "!suspicious-rmm";
        public static readonly TimeSpan StackSpan = TimeSpan.FromHours(24);

        public static List<RmmTool> Tools => tools ?? (tools = Util.DataFile(File, Parse, out _));
        static List<RmmTool> tools;

        /// <summary>(pure) rmm.txt: tool, category, signer, product regex, names regex (tab-separated; # comments).</summary>
        internal static List<RmmTool> Parse(string text)
        {
            var res = new List<RmmTool>();
            foreach (var raw in (text ?? "").Split('\n'))
            {
                var line = raw.TrimEnd('\r');
                if (line.Trim().Length == 0 || line.TrimStart().StartsWith("#")) continue;
                var f = line.Split('\t');
                if (f.Length < 5 || f[0].Trim().Length == 0 || f[4].Trim().Length == 0) continue;
                try
                {
                    res.Add(new RmmTool
                    {
                        Tool = f[0].Trim(), Category = f[1].Trim().ToLowerInvariant(), Signer = f[2].Trim(),
                        Product = f[3].Trim().Length > 0 ? new Regex(f[3].Trim(), Util.RX) : null,
                        Names = new Regex(f[4].Trim(), Util.RX),
                    });
                }
                catch (ArgumentException) { }   // a broken regex in an override file: the row is left out
            }
            return res;
        }

        /// <summary>
        /// (pure) The tool a program is: a row whose signer is part of the program's valid signer (or "*") and whose product regex
        /// matches "product | description | company" (a "*" row needs one). Null when none.
        /// </summary>
        internal static RmmTool Match(IEnumerable<RmmTool> rows, string signer, bool valid, string company, string product, string description)
        {
            var meta = $"{product} | {description} | {company}";
            foreach (var r in rows)
            {
                bool any = r.Signer == "*";
                if (any ? r.Product == null : !valid || (signer ?? "").IndexOf(r.Signer, StringComparison.OrdinalIgnoreCase) < 0) continue;
                if (r.Product != null && !r.Product.IsMatch(meta)) continue;
                return r;
            }
            return null;
        }

        /// <summary>
        /// (pure) The remote control tool of a program or installer that is only on disk (a download): as Match, "device" tools left
        /// out. An .msi has no version information, so its file name stands for the product (ScreenConnect.ClientSetup.msi).
        /// </summary>
        internal static RmmTool OnDisk(IEnumerable<RmmTool> rows, string path, string signer, bool valid, string company, string product, string description)
        {
            if ((path ?? "").EndsWith(".msi", StringComparison.OrdinalIgnoreCase) && product == null && description == null) product = Util.Leaf(path);
            return Match(rows.Where(r => r.Remote), signer, valid, company, product, description);
        }

        /// <summary>Timeline sources that show a program ran.</summary>
        static readonly string[] RunSources = { "PF", "PCA", "UA", "BAM", "4688", "SYSMON", "PROC" };

        /// <summary>(pure) What a file's timeline sources say about a run: "run traces: PF, BAM" or "no run trace in the time window".</summary>
        internal static string RunTraces(IEnumerable<string> sources)
        {
            var had = new HashSet<string>(sources);
            var runs = RunSources.Where(had.Contains).ToList();
            return runs.Count > 0 ? "run traces: " + string.Join(", ", runs) : "no run trace in the time window";
        }

        /// <summary>
        /// (pure) A rebranded remote control tool by the files in its program's folder (names: file names there; client: file names in
        /// its DesktopClient subfolder). ControlR (Bitbound) keeps its libraries whatever it is renamed to: Bitbound.SimpleMessenger.dll
        /// or its own SignalR client (*.Libraries.Signalr.Client.dll) alone, *.Agent.Common.dll with a SignalR client or the Avalonia
        /// desktop client, Avalonia*.dll in DesktopClient with a SignalR client. Not by signer: its official builds are signed with a
        /// DigiCert certificate of unknown name, rebranded kits with anything. The tool, or null.
        /// </summary>
        internal static string Fingerprint(ICollection<string> names, ICollection<string> client)
        {
            bool Has(IEnumerable<string> l, string n) => l != null && l.Any(x => x.Equals(n, StringComparison.OrdinalIgnoreCase));
            bool Ends(IEnumerable<string> l, string tail) => l != null && l.Any(x => x.EndsWith(tail, StringComparison.OrdinalIgnoreCase) && x.Length > tail.Length);
            bool Avalonia(IEnumerable<string> l) => l != null && l.Any(x => x.StartsWith("Avalonia", StringComparison.OrdinalIgnoreCase) && x.EndsWith(".dll", StringComparison.OrdinalIgnoreCase));
            const string AspNetSignalR = "Microsoft.AspNetCore.SignalR.Client.dll", OwnSignalR = ".Libraries.Signalr.Client.dll";
            if (Has(names, "Bitbound.SimpleMessenger.dll") || Has(client, "Bitbound.SimpleMessenger.dll")) return "ControlR";
            if (Ends(names, OwnSignalR) || Ends(client, OwnSignalR)) return "ControlR";
            bool signalR = Has(names, AspNetSignalR) || Has(client, AspNetSignalR);
            if (Ends(names, ".Agent.Common.dll") && (signalR || Avalonia(client))) return "ControlR";
            if (Avalonia(client) && signalR) return "ControlR";
            return null;
        }

        /// <summary>(pure) A tool running under other names: its names regex matches neither its program's path nor a service that runs it.</summary>
        internal static bool Renamed(RmmTool t, string path, IEnumerable<string> services) =>
            t != null && !t.Names.IsMatch(path ?? "") && !(services ?? Enumerable.Empty<string>()).Any(s => t.Names.IsMatch(s ?? ""));

        /// <summary>
        /// (pure) Remote tools installed within StackSpan of a different one (attackers stack them: Tiflux, then UltraVNC, Splashtop and
        /// ScreenConnect on one PC): for each such tool the other tools and their times, oldest first.
        /// </summary>
        internal static Dictionary<string, List<(string Tool, DateTime T)>> Stacked(IEnumerable<(string Tool, DateTime? Installed)> found)
        {
            var times = found.Where(f => f.Installed.HasValue).GroupBy(f => f.Tool, Util.IC)
                             .Select(g => (Tool: g.Key, T: g.Min(f => f.Installed.Value))).ToList();
            var res = new Dictionary<string, List<(string, DateTime)>>(Util.IC);
            foreach (var a in times)
            {
                var others = times.Where(b => !b.Tool.Equals(a.Tool, StringComparison.OrdinalIgnoreCase) && (b.T - a.T).Duration() <= StackSpan)
                                  .OrderBy(b => b.T).Select(b => (b.Tool, b.T)).ToList();
                if (others.Count > 0) res[a.Tool] = others;
            }
            return res;
        }
    }
}
