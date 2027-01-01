using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using Microsoft.Win32;

namespace Spor
{
    /// <summary>A PE file with what the side-loading rule needs. From disk the parts are read only when asked for; tests give them directly.</summary>
    sealed class PeFile
    {
        public readonly string Path;
        readonly Lazy<(bool Valid, string Signer, string Status)> sig;
        readonly Lazy<string> original;
        readonly Lazy<PeInfo> pe;

        public PeFile(string path, bool signedValid, string signer, string originalName, PeInfo info)
            : this(path, () => (signedValid, signer, signedValid ? "valid" : "unsigned"), () => originalName, () => info) { }

        public PeFile(string path, Func<(bool Valid, string Signer, string Status)> sig, Func<string> original, Func<PeInfo> pe)
        {
            Path = path;
            this.sig = new Lazy<(bool, string, string)>(sig);
            this.original = new Lazy<string>(original);
            this.pe = new Lazy<PeInfo>(() => pe() ?? PeInfo.Empty);
        }

        public string Name => System.IO.Path.GetFileName(Path);
        public bool SignedValid => sig.Value.Valid;
        public string Signer => sig.Value.Signer;
        /// <summary>The signature could not be checked (no access): neither signed nor unsigned.</summary>
        public bool Unknown => sig.Value.Status == "no access";
        public string OriginalName => original.Value;
        public PeInfo Pe => pe.Value;
    }

    /// <summary>A validly signed program next to an unsigned DLL it imports or names in its code (Named).</summary>
    sealed class SideloadHit
    {
        public PeFile Host, Dll;
        public bool Named;                        // not imported: the DLL's name is in the program's code (LoadLibrary at run time)
        public string ProxyFile, ProxyOriginal;   // a validly signed DLL in the folder whose original name is the side-loaded DLL's name
        public int Forwarded, Exports;            // of the side-loaded DLL: exports that only forward or jump, all named exports

        /// <summary>Most exports forward or jump elsewhere: a proxy in front of the real DLL.</summary>
        public bool ProxyByExports => Exports >= 2 && Forwarded * 2 > Exports;

        public string Evidence =>
            ProxyFile != null ? $"proxy DLL, forwards to {ProxyFile} (original name {ProxyOriginal})"
            : ProxyByExports ? $"exports forwarded: {Forwarded} of {Exports}" : null;

        /// <summary>Details of the DLL's line. No status words in brackets: parsers read those as the line's status.</summary>
        public string DllDetails =>
            "loaded by " + Host.Name + (string.IsNullOrEmpty(Host.Signer) ? "" : " (signed by " + Host.Signer + ")") + (Named ? "; " + NamedText : "") + (Evidence != null ? "; " + Evidence : "");

        public const string NamedText = "named in the program, loaded at run time";

        public string HostDetails => "side-loads " + Dll.Name;
    }

    /// <summary>
    /// DLL side-loading (search-order hijacking): a validly signed program, outside Windows and Program Files, imports a DLL that sits next
    /// to it and is not validly signed. Windows loads the DLL from the program's folder first, so the signed program runs the attacker's code.
    /// A proxy DLL forwards the real exports to the renamed original, so the program keeps working.
    /// Some hosts load their DLL with LoadLibrary, so it is in no import table (PlugX: Word 2007's WINWORD.exe): for programs that are
    /// persisted or running, an unsigned DLL counts too when its name is in the program's code (NamesIn).
    /// </summary>
    static class Sideload
    {
        public const string Flag = "!sideload";

        static HashSet<string> known;

        /// <summary>KnownDLLs: always loaded from System32, never from a program's folder.</summary>
        public static ICollection<string> KnownDlls
        {
            get
            {
                if (known != null) return known;
                known = new HashSet<string>(Util.IC);
                try
                {
                    using (var k = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\Session Manager\KnownDLLs"))
                        if (k != null)
                            foreach (var n in k.GetValueNames())
                                if (k.GetValue(n) is string v && v.EndsWith(".dll", StringComparison.OrdinalIgnoreCase)) known.Add(v);
                }
                catch { }
                return known;
            }
        }

        /// <summary>API sets and KnownDLLs: Windows resolves these itself.</summary>
        public static bool Ignored(string import, ICollection<string> knownDlls) =>
            string.IsNullOrEmpty(import) || import.StartsWith("api-ms-", StringComparison.OrdinalIgnoreCase)
            || import.StartsWith("ext-ms-", StringComparison.OrdinalIgnoreCase) || (knownDlls != null && knownDlls.Contains(import));

        /// <summary>
        /// The side-loaded DLLs of a host program (pure: everything comes from the records). host: an .exe outside trusted locations and
        /// validly signed (an unsigned host is visible anyway and abuses no trust). folderDlls: the DLLs in the host's folder.
        /// Plugin DLLs that a program loads with LoadLibrary (NSIS, Inno Setup) are not imported, so they never match without `named`:
        /// the names of DLLs in the program's code (NamesIn), given only for persisted and running programs.
        /// </summary>
        public static List<SideloadHit> Decide(PeFile host, IEnumerable<PeFile> folderDlls, ICollection<string> knownDlls, ICollection<string> named = null)
        {
            var hits = new List<SideloadHit>();
            if (host == null || !host.Path.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) || Rules.InTrustedLocation(host.Path)) return hits;
            var dlls = folderDlls.Where(d => !d.Path.Equals(host.Path, StringComparison.OrdinalIgnoreCase)).ToList();
            var candidates = host.Pe.Imports.Where(i => !Ignored(i, knownDlls))
                .Select(i => dlls.FirstOrDefault(d => d.Name.Equals(i, StringComparison.OrdinalIgnoreCase))).Where(d => d != null).ToList();
            int imported = candidates.Count;
            if (named != null)
                candidates.AddRange(dlls.Where(d => !candidates.Contains(d) && !Ignored(d.Name, knownDlls) && named.Contains(d.Name, Util.IC)).ToList());
            if (candidates.Count == 0 || !host.SignedValid) return hits;
            for (int i = 0; i < candidates.Count; i++)
            {
                var dll = candidates[i];
                if (dll.SignedValid || dll.Unknown) continue;
                var hit = new SideloadHit { Host = host, Dll = dll, Named = i >= imported, Exports = dll.Pe.Exports.Count, Forwarded = dll.Pe.ForwardedExports };
                var proxy = dlls.FirstOrDefault(d => d != dll && !d.Name.Equals(dll.Name, StringComparison.OrdinalIgnoreCase)
                                                     && string.Equals(d.OriginalName, dll.Name, StringComparison.OrdinalIgnoreCase) && d.SignedValid);
                if (proxy != null) { hit.ProxyFile = proxy.Name; hit.ProxyOriginal = proxy.OriginalName; }
                hits.Add(hit);
            }
            return hits;
        }

        /// <summary>How much of a program NamesIn reads: code and strings come before an installer's appended data.</summary>
        const int MaxNameRead = 32 << 20;

        /// <summary>
        /// (pure) Which of the DLL names occur in a program's bytes as text, ASCII or UTF-16, any case, as a whole name ("wwlib.dll" is not
        /// in "xwwlib.dll"). One pass over the ".dll" endings, so many names cost no more than one.
        /// </summary>
        internal static HashSet<string> NamesIn(byte[] data, ICollection<string> names)
        {
            var found = new HashSet<string>(Util.IC);
            if (data == null || names == null || names.Count == 0) return found;
            foreach (int step in new[] { 1, 2 })   // 1: ASCII, 2: UTF-16
            {
                // the character at i, or \0 when it is none
                char At(int i) => i < 0 || i + step > data.Length || (step == 2 && data[i + 1] != 0) || data[i] < 0x20 || data[i] > 0x7E ? '\0' : char.ToLowerInvariant((char)data[i]);
                for (int i = 0; i + 4 * step <= data.Length; i++)
                {
                    if (data[i] != '.' || At(i) != '.' || At(i + step) != 'd' || At(i + 2 * step) != 'l' || At(i + 3 * step) != 'l') continue;
                    if (IsNameChar(At(i + 4 * step))) continue;   // ".dllx"
                    foreach (var n in names)
                    {
                        if (found.Contains(n) || !n.EndsWith(".dll", StringComparison.OrdinalIgnoreCase)) continue;
                        int stem = n.Length - 4, k = 1;
                        while (k <= stem && At(i - k * step) == char.ToLowerInvariant(n[stem - k])) k++;
                        if (k > stem && !IsNameChar(At(i - k * step))) found.Add(n);
                    }
                }
            }
            return found;
        }

        static bool IsNameChar(char ch) => char.IsLetterOrDigit(ch) || ch == '_' || ch == '-' || ch == '.';

        /// <summary>The first MaxNameRead bytes of a file (read only, also while it runs).</summary>
        static byte[] Head(string path)
        {
            using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
            {
                var b = new byte[(int)Math.Min(fs.Length, MaxNameRead)];
                int n = 0, r;
                while (n < b.Length && (r = fs.Read(b, n, b.Length - n)) > 0) n += r;
                if (n < b.Length) Array.Resize(ref b, n);
                return b;
            }
        }

        /// <summary>
        /// (pure) A module loaded from outside Windows and Program Files that stands in for one of Windows' DLLs: named like a DLL in
        /// System32 (windowsHasName) and most of its exports forward or jump (a proxy that passes the real calls on). Whatever loaded it,
        /// signed or not (FRST64.exe loading a version.dll planted in Downloads): the evidence for its line, or null.
        /// </summary>
        public static string WindowsProxy(string modulePath, bool windowsHasName, PeInfo pe)
        {
            if (!windowsHasName || pe == null || string.IsNullOrEmpty(modulePath) || Rules.InTrustedLocation(modulePath)) return null;
            int n = pe.Exports.Count, fw = pe.ForwardedExports;
            return n >= 2 && fw * 2 > n ? $"proxy of Windows' {System.IO.Path.GetFileName(modulePath)}, exports forwarded: {fw} of {n}" : null;
        }

        /// <summary>A file on disk: signature, version and PE headers read when the rule asks for them.</summary>
        public static PeFile FromDisk(string p) =>
            new PeFile(p, () => { var sg = Signature.Check(p); return (sg.Valid, sg.Signer, sg.Status); }, () => Signature.Names(p).Original, () => Pe.Read(p));

        /// <summary>
        /// The side-loaded DLLs of a program on disk, checked once per program and scan, without a finding (Usb decides per place on the
        /// drive whether a hit is one). named: also DLLs the program only names in its code (persisted and running programs), not in the
        /// folder of an installed program (Uninstall keys), whose own plugins are often unsigned.
        /// </summary>
        public static List<SideloadHit> Look(Ctx c, string host, bool named = false)
        {
            if (string.IsNullOrEmpty(host) || !Rules.DrivePath.IsMatch(host) || !host.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)) return new List<SideloadHit>();
            host = c.RealCase(host);
            var cache = named ? c.SideloadsNamed : c.Sideloads;   // apart: the files and USB checks must not see the named ones
            if (cache.TryGetValue(host, out var hits)) return hits;
            hits = new List<SideloadHit>();
            try
            {
                if (File.Exists(host) && !Rules.InTrustedLocation(host))
                {
                    var folder = System.IO.Path.GetDirectoryName(host);
                    var hostFile = FromDisk(host);
                    // cheap first: only a program that imports a DLL lying next to it needs signatures
                    var imported = hostFile.Pe.Imports.Where(i => !Ignored(i, KnownDlls)).Select(i => System.IO.Path.Combine(folder, i)).Where(File.Exists).ToList();
                    HashSet<string> inCode = null;
                    if (named && !c.InInstalledFolder(host))
                    {
                        var beside = Directory.EnumerateFiles(folder, "*.dll").Take(500).Select(System.IO.Path.GetFileName).Where(n => !Ignored(n, KnownDlls)).ToList();
                        if (beside.Count > 0 && hostFile.SignedValid) inCode = NamesIn(Head(host), beside);
                    }
                    if (imported.Count > 0 || inCode?.Count > 0)
                    {
                        // the imported DLLs always; the others (for a proxy's renamed original) up to 500
                        var dlls = imported.Concat(Directory.EnumerateFiles(folder, "*.dll").Take(500)).Distinct(Util.IC).Select(FromDisk).ToList();
                        hits = Decide(hostFile, dlls, KnownDlls, inCode);
                    }
                }
            }
            catch (Exception e) { c.Err.Add("side-loading check of " + host + ": " + e.Message); }
            return cache[host] = hits;
        }

        /// <summary>
        /// Look, and the program goes to the SUMMARY once (c.Find). Callers add the flag and details to their own lines (Files) or call
        /// Events (Persistence, Processes).
        /// </summary>
        public static List<SideloadHit> For(Ctx c, string host, bool named = false)
        {
            var all = Look(c, host, named);
            // only DLLs without a SUMMARY line yet: the files module may have reported the imported ones before
            var hits = all.Where(h => c.SideloadsFound.Add(h.Host.Path + "|" + h.Dll.Path)).ToList();
            if (hits.Count > 0)
            {
                // one SUMMARY line per program (a program with its ffmpeg and openssl DLLs is one finding), the DLLs on dll: sub-lines;
                // time = the oldest DLL created
                DateTime? t = null;
                var more = new List<(string Key, string Value)>();
                foreach (var h in hits)
                {
                    var f = c.F(h.Dll.Path);
                    try { var ct = File.GetCreationTimeUtc(h.Dll.Path); if (!t.HasValue || ct < t) t = ct; } catch { }
                    // the status in brackets only when it is one (unsigned, invalid signature, ...); "not validly signed" is a detail
                    var details = string.Join("; ", new[] { f.Status == "-" ? "not validly signed" : null, h.Named ? SideloadHit.NamedText : null, h.Evidence }.Where(x => !string.IsNullOrEmpty(x)));
                    more.Add(("dll", Log.Item(f.Path, f.Status, details)));
                }
                var first = hits[0];
                var signer = string.IsNullOrEmpty(first.Host.Signer) ? "" : $" (signed by {first.Host.Signer})";
                var names = string.Join(", ", hits.Select(h => h.Dll.Name).Distinct(Util.IC));
                c.Find(t, $"DLL side-loading: {c.File(first.Host.Path)}{signer}", $"side-loads {names}", new List<string> { Flag }, more);
            }
            return all;
        }

        /// <summary>
        /// Marks the DLL's (or the host's) timeline details of a hit as written; false when they already were. Each module that finds
        /// the hit (files, persistence, processes) calls Events, and the details must reach the timeline only once.
        /// </summary>
        public static bool Claim(Ctx c, SideloadHit h, bool dllLine) =>
            c.SideloadLines.Add((dllLine ? "dll|" : "host|") + h.Dll.Path + "|" + h.Host.Path);

        /// <summary>Timeline lines of a hit, those no module has written yet: the DLL (flagged) and its host, when they are new.</summary>
        public static void Events(Ctx c, SideloadHit h)
        {
            try
            {
                if (Claim(c, h, dllLine: true)) c.Event(File.GetCreationTimeUtc(h.Dll.Path), "NEW", h.Dll.Path, h.DllDetails, new List<string> { Flag });
                if (Claim(c, h, dllLine: false)) c.Event(File.GetCreationTimeUtc(h.Host.Path), "NEW", h.Host.Path, h.HostDetails);
            }
            catch { }
        }

        /// <summary>The DLL as a "module:" sub-line value: "path [status] => details &lt;==== !sideload".</summary>
        public static string ModuleLine(Ctx c, SideloadHit h)
        {
            var f = c.F(h.Dll.Path);
            return Log.Item(f.Path, f.Status, h.DllDetails, Flag);
        }
    }
}
