using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.RegularExpressions;

namespace Spor
{
    /// <summary>
    /// (pure) Programs that pose as Windows or a well-known vendor (!poses-as, reasons for Why). Each check returns a reason or null.
    /// Measured on 605 FRST logs before it was written (December 2026): the lookalike and claim checks fired only on malware there
    /// (a renamed ControlR as islass.exe signed by another company with company "Micronsoft", sxhost.exe, aisvchost.exe,
    /// RuntimeBrokerEx.exe, a Realtek-signed ClrBase.exe in ProgramData\Microsoft\Windows\Caches). The checks a broad rule would make
    /// noisy are cut down on purpose: no uninstall entry is flagged for "Microsoft ..." with another publisher (localized publisher
    /// names, Windows' own entry without one, PWAs), no OEM tool in its own Program Files folder (unsigned or subcontractor-signed).
    /// </summary>
    static class Masquerade
    {
        /// <summary>(pure) Optimal string alignment distance (Damerau-Levenshtein without repeated edits), ignoring case; max+1 when larger.</summary>
        internal static int Distance(string a, string b, int max = 2)
        {
            a = (a ?? "").ToLowerInvariant(); b = (b ?? "").ToLowerInvariant();
            if (Math.Abs(a.Length - b.Length) > max) return max + 1;
            var d = new int[a.Length + 1, b.Length + 1];
            for (int i = 0; i <= a.Length; i++) d[i, 0] = i;
            for (int j = 0; j <= b.Length; j++) d[0, j] = j;
            for (int i = 1; i <= a.Length; i++)
                for (int j = 1; j <= b.Length; j++)
                {
                    int cost = a[i - 1] == b[j - 1] ? 0 : 1;
                    d[i, j] = Math.Min(Math.Min(d[i - 1, j] + 1, d[i, j - 1] + 1), d[i - 1, j - 1] + cost);
                    if (i > 1 && j > 1 && a[i - 1] == b[j - 2] && a[i - 2] == b[j - 1]) d[i, j] = Math.Min(d[i, j], d[i - 2, j - 2] + 1);
                }
            return Math.Min(d[a.Length, b.Length], max + 1);
        }

        /// <summary>A valid signature by Microsoft (also a catalog signature, the signer then ends in " (catalog)").</summary>
        internal static bool MicrosoftSigned(string signer, bool valid) => valid && (signer ?? "").IndexOf("Microsoft", StringComparison.OrdinalIgnoreCase) >= 0;

        static readonly Regex ProgramExt = new Regex(@"\.(exe|scr|com)$", Util.RX);

        /// <summary>
        /// Windows' process names a lookalike imitates: Rules.SystemNames of 5 or more letters, without services.exe (a program called
        /// service.exe is common: NZXT CAM, Elytra, Autodesk's license manager).
        /// </summary>
        static readonly List<string> LookalikeTargets = Rules.SystemNames
            .Select(n => n.Substring(0, n.Length - 4).ToLowerInvariant()).Where(n => n.Length >= 5 && n != "services").ToList();

        /// <summary>
        /// (pure) A program without a valid signature named close to one of Windows' own processes: one letter added, missing, changed
        /// or swapped (sxhost.exe), two for names of 7 or more letters (dasHost.exe, sdkhost.exe), or the name with up to two more
        /// letters (aisvchost.exe, RuntimeBrokerEx.exe). The exact names are Rules.SystemName's. "named close to Windows' sihost.exe",
        /// or null. A validly signed program is never one: McAfee's uihost.exe (31 of 605 FRST logs), Dolby's DSRHost.exe; a signed
        /// impostor gets its reason from FakeMicrosoft or VendorFolder.
        /// </summary>
        internal static string Lookalike(string fileName, string signer, bool valid)
        {
            if (string.IsNullOrEmpty(fileName) || !ProgramExt.IsMatch(fileName) || valid) return null;
            var b = fileName.Substring(0, fileName.LastIndexOf('.')).ToLowerInvariant();
            if (b.Length < 5 || LookalikeTargets.Contains(b)) return null;
            var hit = LookalikeTargets.FirstOrDefault(t => Distance(b, t, 1) == 1 || (b.Contains(t) && b.Length - t.Length <= 2))
                      ?? LookalikeTargets.FirstOrDefault(t => t.Length >= 7 && Distance(b, t, 2) == 2);
            return hit == null ? null : "named close to Windows' " + Rules.SystemNames.First(n => n.StartsWith(hit + ".", StringComparison.OrdinalIgnoreCase));
        }

        static readonly Regex Word = new Regex(@"[A-Za-z]+", Util.RX);

        /// <summary>(pure) The first word of the version text that imitates "Microsoft" (one or two letters off), or null.</summary>
        internal static string MicrosoftLookalike(string text) =>
            Word.Matches(text ?? "").Cast<Match>().Select(m => m.Value)
                .FirstOrDefault(w => w.Length >= 7 && !w.Equals("Microsoft", StringComparison.OrdinalIgnoreCase) && Distance(w, "microsoft") <= 2);

        static bool SaysMicrosoft(string text) => Word.Matches(text ?? "").Cast<Match>().Any(m => m.Value.Equals("Microsoft", StringComparison.OrdinalIgnoreCase));

        static string SignedBy(string signer, bool valid) =>
            string.IsNullOrEmpty(signer) ? "unsigned" : (valid ? "signed by " : "signature not valid, signer ") + signer;

        /// <summary>The first word of a signer that names it (not "The"), lower case, or null.</summary>
        static string SignerWord(string signer) =>
            Word.Matches(signer ?? "").Cast<Match>().Select(m => m.Value.ToLowerInvariant()).FirstOrDefault(w => w.Length >= 3 && w != "the");

        /// <summary>
        /// (pure) Version information that poses as Microsoft: a company, product or description with a word one or two letters off
        /// "Microsoft" (Micronsoft, Microsft) unless Microsoft signed it; or that says Microsoft while another company signed the file
        /// validly and the signer's name is not in the file's path (an OEM's tool in its own folder with company "Microsoft" is not).
        /// </summary>
        internal static string FakeMicrosoft(string signer, bool valid, string company, string product, string description, string path)
        {
            if (MicrosoftSigned(signer, valid)) return null;
            var fields = new[] { ("company", company), ("product", product), ("description", description) }.Where(f => !string.IsNullOrWhiteSpace(f.Item2)).ToList();
            foreach (var (name, value) in fields)
                if (MicrosoftLookalike(value) is string w)
                    return $"version information: {name} \"{value}\" imitates Microsoft ({w}); {SignedBy(signer, valid)}";
            if (!valid || string.IsNullOrEmpty(signer)) return null;
            var claim = fields.FirstOrDefault(f => SaysMicrosoft(f.Item2));
            if (claim.Item2 == null) return null;
            var sw = SignerWord(signer);
            if (sw != null && (path ?? "").IndexOf(sw, StringComparison.OrdinalIgnoreCase) >= 0) return null;
            return $"version information says Microsoft ({claim.Item1} \"{claim.Item2}\"), but signed by {signer}";
        }

        /// <summary>(pure) An uninstall entry whose publisher or name imitates "Microsoft" (Micronsoft): the reason, or null.</summary>
        internal static string FakeMicrosoftEntry(string displayName, string publisher)
        {
            if (MicrosoftLookalike(publisher) is string p) return $"uninstall entry: publisher \"{publisher}\" imitates Microsoft ({p})";
            if (MicrosoftLookalike(displayName) is string d) return $"uninstall entry: name \"{displayName}\" imitates Microsoft ({d})";
            return null;
        }

        /// <summary>
        /// Vendors whose ProgramData folder malware hides in (folder name -> words its signer or company has). Not Microsoft:
        /// ProgramData\Microsoft holds many vendors' files (FakeMicrosoft covers a file there that claims to be Microsoft's).
        /// </summary>
        static readonly Dictionary<string, string[]> Vendors = new Dictionary<string, string[]>(StringComparer.OrdinalIgnoreCase)
        {
            ["Intel"] = new[] { "intel" }, ["Google"] = new[] { "google" }, ["NVIDIA"] = new[] { "nvidia" }, ["NVIDIA Corporation"] = new[] { "nvidia" },
            ["AMD"] = new[] { "amd", "advanced micro" }, ["Adobe"] = new[] { "adobe" }, ["Apple"] = new[] { "apple" }, ["Mozilla"] = new[] { "mozilla" },
            ["Oracle"] = new[] { "oracle" }, ["Dell"] = new[] { "dell" }, ["HP"] = new[] { "hp", "hewlett" }, ["Lenovo"] = new[] { "lenovo" },
            ["Realtek"] = new[] { "realtek" }, ["Logitech"] = new[] { "logitech" }, ["ASUS"] = new[] { "asus" }, ["Acer"] = new[] { "acer" },
        };

        static readonly Regex DataVendor = new Regex(@"^[a-z]:\\programdata\\([^\\]+)\\", Util.RX);
        static readonly Regex MicrosoftProgramFiles = new Regex(@"^[a-z]:\\program files( \(x86\))?\\microsoft\\", Util.RX);

        /// <summary>A word of the text starts with one of the vendor's words ("ASUSTeK COMPUTER INC." names ASUS).</summary>
        static bool Names(string text, string[] words) => words.Any(w => Regex.IsMatch(text ?? "", @"\b" + Regex.Escape(w), Util.RX));

        /// <summary>
        /// (pure) A program in another vendor's folder: in ProgramData\&lt;vendor&gt;\ (Vendors) while neither its signer nor its company
        /// names that vendor (an unsigned file only when it has another company: vendors ship unsigned helpers), or in Program
        /// Files\Microsoft\ validly signed by another company (not Skype, Microsoft's). A Microsoft signature is always fine.
        /// </summary>
        internal static string VendorFolder(string path, string signer, bool valid, string company)
        {
            if (string.IsNullOrEmpty(path) || MicrosoftSigned(signer, valid)) return null;
            var m = DataVendor.Match(path);
            if (m.Success && Vendors.TryGetValue(m.Groups[1].Value, out var words) && !Names(signer, words) && !Names(company, words))
            {
                if (valid && !string.IsNullOrEmpty(signer)) return $"in {m.Groups[1].Value}'s folder (ProgramData\\{m.Groups[1].Value}), but signed by {signer}";
                if (!string.IsNullOrWhiteSpace(company)) return $"in {m.Groups[1].Value}'s folder (ProgramData\\{m.Groups[1].Value}), but {SignedBy(signer, valid)}, company {company}";
            }
            if (MicrosoftProgramFiles.IsMatch(path) && valid && !string.IsNullOrEmpty(signer) && signer.IndexOf("Skype", StringComparison.OrdinalIgnoreCase) < 0)
                return $"in Microsoft's folder (Program Files\\Microsoft), but signed by {signer}";
            return null;
        }

        /// <summary>(pure) All reasons a file poses as Windows or a vendor (Lookalike, FakeMicrosoft, VendorFolder), in that order.</summary>
        internal static List<string> Reasons(string path, string signer, bool valid, string company, string product, string description)
        {
            var leaf = (path ?? "").Substring((path ?? "").LastIndexOf('\\') + 1);
            return new[]
            {
                Lookalike(leaf, signer, valid),
                FakeMicrosoft(signer, valid, company, product, description, path),
                VendorFolder(path, signer, valid, company),
            }.Where(r => r != null).ToList();
        }
    }
}
