using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Text.RegularExpressions;

namespace Spor.Modules
{
    /// <summary>
    /// File drops: executables, scripts, archives and disk images created in the time window in user-writable places
    /// (Downloads, Desktop, Documents, AppData, Temp, ProgramData, Public, Windows\Temp), with the download URL from Zone.Identifier.
    /// Time = file creation (when it was downloaded, extracted or dropped).
    /// </summary>
    class Files : IModule
    {
        public string Id => "files";
        public string Name => "NEW FILES";
        public string Description => "executables, scripts and archives created recently, with download origin";

        internal static readonly Regex Exec = new Regex(@"\.(exe|dll|node|scr|com|pif|cpl|sys|ocx|drv|efi|msi|msp|msc|jar|jnlp|xll|xlam|docm|dotm|xlsm|pptm|ppam|appx|msix|appinstaller|application|appref-ms|rdp|library-ms|search-ms|settingcontent-ms|scf|iqy|slk)$", Util.RX);
        // scripts: up to 3 folder levels deep (loaders use e.g. AppData\Roaming\x\y\run.vbs), except where scripts are normal
        internal static readonly Regex Script = new Regex(@"\.(bat|cmd|ps1|psm1|psd1|vbs|vbe|js|jse|jsc|wsf|wsh|wsc|sct|hta|py|pyw|au3|a3x|ahk)$", Util.RX);
        static readonly Regex Shortcut = new Regex(@"\.(lnk|url)$", Util.RX);
        static Regex ScriptNoise => Whitelist.ScriptNoise;   // resources/whitelist.txt
        static readonly Regex Archive = new Regex(@"\.(zip|rar|7z|cab|iso|img|vhd|vhdx|tar|gz|tgz|ace|arj|z)$", Util.RX);
        static HashSet<string> SkipDirs => Whitelist.SkipDirs;   // resources/whitelist.txt

        /// <summary>
        /// A folder NEW FILES does not enter: a skip-dir name (whitelist.txt); "Packages" only as Util.StoreSkip has it (the Store apps'
        /// own folders in AppData\Local\Packages, other Packages folders), so a folder malware made in there is read.
        /// </summary>
        static bool SkipDir(string folder)
        {
            var name = Util.Leaf(folder);
            bool store = SkipDirs.Contains("Packages") && Util.StoreSkip(folder);
            return store || (SkipDirs.Contains(name) && !name.Equals("Packages", StringComparison.OrdinalIgnoreCase));
        }
        static Regex Breadcrumb => Whitelist.Breadcrumb;   // resources/whitelist.txt

        /// <summary>A new file of one folder, with its Zone.Identifier.</summary>
        sealed class NewFile
        {
            public FileInfo F;
            public Zone Zone;
            public bool HasUrl => Zone != null && Zone.HasUrl;
            public bool Padded;   // hashing it would read hundreds of MB of padding
            public readonly List<string> Flags = new List<string>();     // besides the name flags (Rules.Flags), which the timeline adds itself
            public readonly List<string> Details = new List<string>();   // after the origin
            public readonly List<(string Key, string Value)> More = new List<(string Key, string Value)>();   // sub-lines after the URLs
        }

        /// <summary>New scripts read for their content (ScriptHits): up to this size.</summary>
        internal const long ScriptReadMax = 256 * 1024;

        /// <summary>The scripts read for their content: cmd, PowerShell, Windows Script Host and HTML applications (what ClickFix drops).</summary>
        internal static readonly Regex ContentTypes = new Regex(@"\.(ps1|psm1|bat|cmd|vbs|vbe|js|jse|wsf|hta)$", Util.RX);

        /// <summary>A file at most one folder below a Temp folder (an installer unpacks its scripts deeper: Temp\chocolatey\pkg\tools\).</summary>
        static readonly Regex ShallowTemp = new Regex(@"\\(temp|tmp)\\([^\\]+\\)?[^\\]+$", Util.RX);
        static readonly Regex InTemp = new Regex(@"\\(temp|tmp)\\", Util.RX);

        /// <summary>(pure) Not deeper than one folder below a Temp folder (ShallowTemp); a path outside Temp is not.</summary>
        internal static bool NotDeepInTemp(string path) => !InTemp.IsMatch(path ?? "") || ShallowTemp.IsMatch(path ?? "");

        /// <summary>(pure) A comment line of the script's language (a command there does not run); a line of other text is code.</summary>
        internal static bool CommentLine(string ext, string line)
        {
            var s = (line ?? "").TrimStart();
            switch ((ext ?? "").TrimStart('.').ToLowerInvariant())
            {
                case "ps1": case "psm1": return s.StartsWith("#");
                case "bat": case "cmd": return Regex.IsMatch(s, @"^(@?rem(\s|$)|::)", Util.RX);
                case "vbs": case "vbe": return s.StartsWith("'") || Regex.IsMatch(s, @"^rem(\s|$)", Util.RX);
                case "js": case "jse": return s.StartsWith("//");
                default: return false;
            }
        }

        /// <summary>
        /// (pure) The 0-based indexes of a script's lines that download or run code (ClickFix.HistorySuspicious: Rules.PsSus without
        /// the fetch-only curl / iwr). Comment lines of its language (ext) are skipped. A ClickFix command drops such a script
        /// (Temp\Z308.ps1 in retro-tile).
        /// </summary>
        internal static List<int> ScriptHits(IList<string> lines, string ext = ".ps1")
        {
            var hits = new List<int>();
            for (int i = 0; i < lines.Count; i++)
                if (!CommentLine(ext, lines[i]) && ClickFix.HistorySuspicious(lines[i])) hits.Add(i);
            return hits;
        }

        /// <summary>
        /// (pure) A new script whose content is read: cmd, PowerShell, WSH or HTA (ContentTypes), at most ScriptReadMax bytes, in a drop
        /// location or a random-named folder; in Temp at most one folder down (installers and package managers unpack theirs deeper).
        /// </summary>
        internal static bool ReadsContent(string path, long length)
        {
            path = path ?? "";
            if (!ContentTypes.IsMatch(path) || length > ScriptReadMax) return false;
            if (!Rules.DropLocation(path) && !Names.RandomFolder(path)) return false;
            return NotDeepInTemp(path);
        }

        /// <summary>
        /// A new script that downloads or runs code: !suspicious, its first two such lines on command: sub-lines, and every such line
        /// for Autodetect (known families' commands).
        /// </summary>
        void ScriptContent(NewFile f)
        {
            List<string> lines;
            try { lines = Util.AllLines(f.F.FullName); } catch { return; }
            var hits = ScriptHits(lines, f.F.Extension);
            if (hits.Count == 0) return;
            f.Flags.Add("!suspicious");
            f.Details.Add(Util.Plural(hits.Count, "line downloads or runs code", "lines download or run code"));
            foreach (var i in hits.Take(2)) f.More.Add(("command", ShownLine(lines, i)));
            foreach (var i in hits)
                c.Observe("cmd", lines[i], f.F.CreationTimeUtc, $"script {f.F.FullName} {ShownLine(lines, i)}");
        }

        /// <summary>(pure) A script line as the log shows it: "line N: text", cut at 200 characters (a Base64 line can be 100 KB).</summary>
        internal static string ShownLine(IList<string> lines, int i) => $"line {i + 1}: {Rules.Fix(Util.Cut(Util.Clip(lines[i]), 200))}";

        /// <summary>
        /// Signed programs in a drop-location folder with new files, and the unsigned DLLs next to them they import (Sideload).
        /// The DLL gets !sideload and the evidence, the program "side-loads x.dll"; files that are not new get their own timeline lines.
        /// </summary>
        void SideLoading(string dir, List<NewFile> all)
        {
            List<string> exes;
            try { exes = Directory.EnumerateFiles(dir, "*.exe").Take(50).ToList(); } catch { return; }
            foreach (var exe in exes)
                foreach (var h in Sideload.For(c, exe))
                {
                    var dll = all.FirstOrDefault(f => f.F.FullName.Equals(h.Dll.Path, StringComparison.OrdinalIgnoreCase));
                    var host = all.FirstOrDefault(f => f.F.FullName.Equals(h.Host.Path, StringComparison.OrdinalIgnoreCase));
                    if (dll != null && Sideload.Claim(c, h, dllLine: true)) { if (!dll.Flags.Contains(Sideload.Flag)) dll.Flags.Add(Sideload.Flag); dll.Details.Add(h.DllDetails); }
                    if (host != null && Sideload.Claim(c, h, dllLine: false)) host.Details.Add(h.HostDetails);
                    Sideload.Events(c, h);   // the lines not written here (a file that is not new); never twice
                }
        }

        static string Details(NewFile f)
        {
            var d = new[] { f.Zone?.Text }.Concat(f.Details).Where(s => !string.IsNullOrEmpty(s)).ToList();
            return d.Count > 0 ? string.Join("; ", d) : null;
        }

        Ctx c;
        Regex noise;

        /// <summary>Folders right below System32 / SysWOW64 created in the time window (NEW FILES reads them).</summary>
        readonly HashSet<string> newWinDirs = new HashSet<string>(Util.IC);

        public const string NewInWindowsFlag = "!new-in-windows";

        /// <summary>A file inside one of the new folders below System32 / SysWOW64 or right below Windows.</summary>
        bool InNewWindowsFolder(string p) => newWinDirs.Any(d => p.StartsWith(d + "\\", StringComparison.OrdinalIgnoreCase));

        /// <summary>The new folders right below Windows (of newWinDirs): read 2 levels deep, where other vendors' software lives too.</summary>
        readonly HashSet<string> topWinDirs = new HashSet<string>(Util.IC);

        /// <summary>
        /// A file in a new Windows folder that is no evidence: below System32 / SysWOW64 Windows' own (validly signed by Microsoft); right
        /// below Windows (ConnectWise's LTSvc, SCCM's ccmcache) any program or library with a valid signature. Scripts never are.
        /// </summary>
        bool SignedInNewWindowsFolder(string p) =>
            topWinDirs.Any(d => p.StartsWith(d + "\\", StringComparison.OrdinalIgnoreCase)) ? Signature.Applies(p) && c.SignedOk(p) : WindowsSigned(p);

        /// <summary>Language folders of Windows (en-US, sr-Latn-RS, qps-ploc): the names of the cultures .NET knows, not any "xy-ZZ".</summary>
        static readonly HashSet<string> Cultures = new HashSet<string>(
            System.Globalization.CultureInfo.GetCultures(System.Globalization.CultureTypes.AllCultures).Select(ci => ci.Name)
                  .Where(n => n.Contains("-")).Concat(new[] { "qps-ploc", "qps-ploca", "qps-plocm" }), Util.IC);

        /// <summary>
        /// (pure) A folder right below the Windows folder that NEW FILES reads: created in the time window, not a reparse point, not one
        /// of Windows' own names (whitelist scope windows-folder, language folders), and not created within an hour of the Windows
        /// install or feature upgrade (osInstallUtc), which recreates all of them.
        /// </summary>
        internal static bool NewWindowsFolder(string name, DateTime createdUtc, FileAttributes attr, DateTime since, DateTime? osInstallUtc, ICollection<string> windowsOwn)
        {
            if (createdUtc < since || (attr & FileAttributes.ReparsePoint) != 0) return false;
            if ((windowsOwn != null && windowsOwn.Contains(name)) || Cultures.Contains(name ?? "")) return false;
            return !(osInstallUtc.HasValue && Math.Abs((createdUtc - osInstallUtc.Value).TotalHours) <= 1);
        }

        /// <summary>
        /// A file of Windows itself: a type that carries a signature, validly signed by Microsoft. Not SignedOk: that is also true for
        /// types without a signature (.node, .js) and for any publisher (OpenJS signs node.exe).
        /// </summary>
        internal static bool WindowsSigned(string p)
        {
            try
            {
                if (!Signature.Applies(p) || !File.Exists(p)) return false;
                var s = Signature.Check(p);
                return s.Valid && (s.Signer ?? "").StartsWith("Microsoft", StringComparison.OrdinalIgnoreCase);
            }
            catch { return false; }
        }

        public void Execute(Ctx ctx)
        {
            c = ctx; noise = Rules.Noise(Whitelist.Noise("files"));
            newWinDirs.Clear(); topWinDirs.Clear();   // Scanner.All keeps one instance: a second scan in the window starts afresh
            var sw = Stopwatch.StartNew();
            var roots = new List<(string Dir, bool Archives)>();
            foreach (var p in c.Profiles)
            {
                foreach (var d in new[] { "Downloads", "Desktop", "Documents" }) roots.Add((Path.Combine(p.Path, d), true));
                roots.Add((Path.Combine(p.Path, @"AppData\Local\Temp"), true));
                roots.Add((Path.Combine(p.Path, @"AppData\Roaming"), false));
                roots.Add((Path.Combine(p.Path, @"AppData\Local"), false));
            }
            roots.Add((Path.Combine(c.WinDir, "Temp"), true));
            roots.Add((Ctx.Env("ProgramData"), false));
            roots.Add((Ctx.Env("PUBLIC"), true));
            // what Windows runs after a reset (C:\Recovery\OEM), and folders new in the time window right below System32 / SysWOW64:
            // malware stages there as SYSTEM (WEEVILPROXY: System32\<task name>\node.exe and its .node addons)
            roots.Add((Path.Combine(c.SystemDrive + "\\", @"Recovery\OEM"), false));
            foreach (var sys in new[] { "System32", "SysWOW64" })
                try
                {
                    foreach (var d in new DirectoryInfo(Path.Combine(c.WinDir, sys)).GetDirectories())
                        if (d.CreationTimeUtc >= c.Since && (d.Attributes & FileAttributes.ReparsePoint) == 0) { roots.Add((d.FullName, false)); newWinDirs.Add(d.FullName); }
                }
                catch { }
            // and folders new right below the Windows folder that are not Windows' own (DIRTYBULK's PUMPBENCH copies its USB worm set
            // to C:\Windows\rootdir), 2 levels deep; a feature update recreates Windows' folders: none from the hour of an install
            var shallow = topWinDirs;
            try
            {
                var osInstall = c.OsInstallTime;
                foreach (var d in new DirectoryInfo(c.WinDir).GetDirectories())
                    if (NewWindowsFolder(d.Name, d.CreationTimeUtc, d.Attributes, c.Since, osInstall, Whitelist.WindowsFolders))
                    { roots.Add((d.FullName, false)); newWinDirs.Add(d.FullName); shallow.Add(d.FullName); }
            }
            catch { }

            var seen = new HashSet<string>(Util.IC);
            var found = new List<(FileInfo F, bool Arch)>();
            int nfiles = 0, ndirs = 0;
            var back = new List<(FileInfo F, DateTime Ch)>();   // programs/scripts with old whole-second creation time and recent change time
            var qk = new Dictionary<string, int>(Util.IC);
            var padded = new Dictionary<string, string>(Util.IC);   // file -> "padded: N MB of byte 0xXX"
            foreach (var (root, arch) in roots)
            {
                if (string.IsNullOrEmpty(root) || !Directory.Exists(root)) continue;
                var st = new Stack<(string, int)>(); st.Push((root, 0));
                while (st.Count > 0)
                {
                    var (dir, depth) = st.Pop();
                    if (!seen.Add(dir)) continue;   // AppData\Local\Temp is inside AppData\Local
                    ndirs++;
                    FileSystemInfo[] items;
                    try { items = new DirectoryInfo(dir).GetFileSystemInfos(); } catch { continue; }
                    foreach (var it in items)
                    {
                        if ((it.Attributes & FileAttributes.Directory) != 0)
                        {
                            if ((it.Attributes & FileAttributes.ReparsePoint) == 0 && depth < (shallow.Contains(root) ? 2 : 7) && !(Rules.Whitelist && SkipDir(it.FullName))) st.Push((it.FullName, depth + 1));
                            continue;
                        }
                        nfiles++;
                        if ((it.Attributes & (FileAttributes)(0x1000 | 0x40000 | 0x400000)) != 0) continue;   // cloud placeholders
                        bool isArch = Archive.IsMatch(it.Name);
                        bool script = Script.IsMatch(it.Name) && depth <= 3 && !(Rules.Whitelist && ScriptNoise.IsMatch(it.FullName));
                        // shortcuts only with a lowered zone (!motw-removed): new .lnk files on the Desktop are normal
                        bool shortcut = Shortcut.IsMatch(it.Name) && Rules.DropLocation(it.FullName);
                        // big new files in drop locations, whatever their type: padding against scanner size limits (!padded)
                        string pad = depth <= 3 && it.CreationTimeUtc >= c.Since && ((FileInfo)it).Length > Padded.MinExe && Rules.DropLocation(it.FullName)
                                     ? Padded.OfFile((FileInfo)it) : null;
                        if (pad != null) padded[it.FullName] = pad;
                        if (!Exec.IsMatch(it.Name) && !script && !shortcut && !(isArch && arch && depth <= 2) && pad == null) continue;
                        if (it.CreationTimeUtc < c.Since)
                        {
                            // an "old" program or script whose creation time is a whole second (as timestomping tools write it) but whose
                            // NTFS change time is recent: its times were probably set back to hide it from this scan
                            // (programs and scripts only: shortcuts and padded data files are here for other checks)
                            if ((Exec.IsMatch(it.Name) || script) && it.CreationTimeUtc.Ticks % 10000000 == 0 && Native.ChangeTime(it.FullName) is DateTime ch
                                && ch >= c.Since && ch > it.CreationTimeUtc.AddDays(1) && ch > it.LastWriteTimeUtc.AddDays(1))
                            {
                                back.Add(((FileInfo)it, ch));
                            }
                            continue;
                        }
                        if (shortcut && !Exec.IsMatch(it.Name) && !Rules.MotwRemoved(it.FullName, Ads.Origin(it.FullName))) continue;
                        var rel = it.FullName.Length > 2 ? it.FullName.Substring(2) : it.FullName;
                        // known-noise folders hide only files without flags and, for executables, with a valid signature
                        if (Rules.Whitelist && noise.IsMatch(rel) && Rules.Flags(it.FullName).Count == 0 && pad == null && c.SignedOk(it.FullName))
                        {
                            var m = noise.Match(rel); var k = it.FullName.Substring(0, 2 + m.Index + m.Length);
                            qk[k] = qk.TryGetValue(k, out var n) ? n + 1 : 1;
                            continue;
                        }
                        // .NET's BreadcrumbStore: empty marker files named after assemblies ("netcore,DryIoc.dll"); a file with content stays
                        if (Rules.Whitelist && Breadcrumb.IsMatch(rel) && ((FileInfo)it).Length == 0)
                        {
                            var k = it.FullName.Substring(0, 2) + Breadcrumb.Match(rel).Value;
                            qk[k] = qk.TryGetValue(k, out var n) ? n + 1 : 1;
                            continue;
                        }
                        // a new folder below System32: a Windows update's files are validly signed (hidden); the rest is evidence
                        if (Rules.Whitelist && InNewWindowsFolder(it.FullName) && SignedInNewWindowsFolder(it.FullName)) continue;
                        found.Add(((FileInfo)it, isArch));
                    }
                }
            }

            // the checks below (well-known signer, Windows' own, timestomping candidates, the lines) ask for the signatures of nearly
            // all of these: on several threads first (Signature.Prewarm)
            Signature.Prewarm(found.Select(f => f.F.FullName).Concat(back.Select(b => b.F.FullName)).ToList());
            // per folder: up to PerDir files one by one, else one line for the folder (installers unpack hundreds of DLLs)
            int per = c.Opt.PerDir, withUrl = 0;
            // folders with a new program: padding next to one (same folder or the folder above) is a strong sign
            var programDirs = new HashSet<string>(found.Where(f => Exec.IsMatch(f.F.Name)).Select(f => f.F.DirectoryName), Util.IC);
            var byRoot = new List<NewFile>();   // the files with their checks done, written per install root below
            foreach (var g in found.GroupBy(f => f.F.DirectoryName, Util.IC))
            {
                var all = g.OrderBy(f => f.F.CreationTimeUtc).Select(f => new NewFile { F = f.F, Zone = Ads.Origin(f.F.FullName) }).ToList();
                foreach (var f in all)
                    if (Rules.MotwRemoved(f.F.FullName, f.Zone)) f.Flags.Add("!motw-removed");
                foreach (var f in all.Where(f => ReadsContent(f.F.FullName, f.F.Length)))   // cloud placeholders are left out above
                    ScriptContent(f);
                if (Rules.DropLocation(g.Key + @"\x")) SideLoading(g.Key, all);
                foreach (var f in all)
                    if (Names.RenamedDetail(c, f.F.FullName) is string renamed) { f.Flags.Add(Names.RenamedFlag); f.Details.Add(renamed); }
                foreach (var f in all.Where(f => InNewWindowsFolder(f.F.FullName) && !SignedInNewWindowsFolder(f.F.FullName)))
                    f.Flags.Add(NewInWindowsFlag);   // not Windows' own (also node.exe signed by OpenJS, .node, .js), in a folder new below System32
                foreach (var f in all.Where(f => padded.ContainsKey(f.F.FullName)))
                {
                    // the flag on programs and on data next to a new program; else only the detail (a big download can be padded too)
                    f.Padded = true;
                    f.Details.Add(padded[f.F.FullName]);
                    var parent = Path.GetDirectoryName(g.Key);
                    if (Exec.IsMatch(f.F.Name) || programDirs.Contains(g.Key) || (parent != null && programDirs.Contains(parent))) f.Flags.Add(Padded.Flag);
                }
                byRoot.AddRange(all);
            }
            // lines per install root (an update unpacks into dozens of subfolders: one line for all of them, not one per folder)
            foreach (var g in byRoot.GroupBy(f => InstallRoot(f.F.FullName), Util.IC))
            {
                var all = g.OrderBy(f => f.F.CreationTimeUtc).ToList();
                // a file with a strong flag or a hint (from its name or from the checks above) always gets its own line
                var flagged = all.Where(f => Rules.Strong(Rules.Flags(f.F.FullName)).Count > 0 || f.Flags.Count > 0).ToList();
                var rest = all.Except(flagged).ToList();
                // a well-known publisher's validly signed files (an update of an installed program): only their names, never their own line
                var signedByKnown = Rules.Whitelist ? rest.Where(f => !f.HasUrl && !f.Padded && c.ByTrustedSigner(f.F.FullName)).ToList() : new List<NewFile>();
                var open = rest.Except(signedByKnown).ToList();
                var single = open.Count <= per ? open : open.Where(f => f.HasUrl || f.Padded).ToList();   // every download and padded file keeps its own line
                foreach (var f in flagged.Concat(single))
                {
                    if (f.HasUrl) withUrl++;
                    var more = (f.Zone?.Urls ?? new List<(string Key, string Value)>()).Concat(f.More).ToList();
                    c.Event(f.F.CreationTimeUtc, "NEW", f.F.FullName, Details(f), f.Flags.Count > 0 ? f.Flags : null, noHash: f.Padded,
                            more: more.Count > 0 ? more : null);
                }
                var others = rest.Except(single).ToList();
                if (others.Count > 0)
                {
                    var names = others.Select(f => f.F.Name).ToList();
                    var ordered = names.Where(n => n.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)).Concat(names).Distinct(Util.IC);   // programs first
                    var folders = others.Select(f => f.F.DirectoryName).Distinct(Util.IC).Count();
                    var known = signedByKnown.Count > 0 ? $", {signedByKnown.Count} validly signed by a well-known publisher" : "";
                    // the names on files: sub-lines (an installer unpacks hundreds)
                    c.Event(others[0].F.CreationTimeUtc, "NEW", null,
                            text: $"{c.RealCase(g.Key)}\\ => {others.Count} new files" + (folders > 1 ? $" in {folders} folders" : "") + known,
                            more: Log.Chunks(ordered).Select(p => ("files", p)).ToList());
                }
            }
            c.Out.Comment($"Checked {nfiles} files in {ndirs} folders ({sw.Elapsed.TotalSeconds:N1} s): {found.Count} executables, scripts or archives created in the last {c.Opt.Days} days, {withUrl} of them with a download URL.");
            Backdated(back);
            c.Out.Comment("They are in the timeline (NEW). A folder with more than " + per + " new files is one line, its names on files: lines (installers, updates); files with a download URL always get their own line.");
            c.Out.Hidden(qk, "new files");
        }

        /// <summary>
        /// Old-looking files with a recent NTFS change time. Installers and updaters copy files with their original (whole-second) times,
        /// many files in one folder tree within a minute: one unflagged line per such batch, with the names of its files that are not
        /// validly signed. A single file or two, unsigned or not validly signed, is flagged !timestomped. Validly signed files are not
        /// timestomping candidates, but they count for the batch: an install of signed programs with one unsigned .jar is a batch.
        /// Windows Update's download folder is left out (its packages keep the times they were built with).
        /// </summary>
        void Backdated(List<(FileInfo F, DateTime Ch)> back)
        {
            bool Candidate(string p) => !Rules.Whitelist || !Signature.Applies(p) || !c.SignedOk(p);
            foreach (var x in Batches(back.Where(b => !(Rules.Whitelist && Rules.InWindowsUpdateFolder(b.F.FullName))), b => b.F.FullName, b => b.Ch))
            {
                var cand = x.Where(b => Candidate(b.F.FullName)).ToList();
                if (cand.Count == 0) continue;
                if (Rules.Whitelist && x.Count >= 3)
                {
                    foreach (var fo in cand.GroupBy(b => b.F.DirectoryName, Util.IC))
                        c.Event(fo.Max(b => b.Ch), "STP", null,
                                text: $"{Rules.Fix(fo.Key)}\\ => {Util.Plural(fo.Count(), "file", "files")} written with older timestamps (installer or update, {x.Count} programs at once)",
                                more: Log.Chunks(fo.Select(b => Rules.Fix(b.F.Name))).Select(p => ("files", p)).ToList());
                    continue;
                }
                foreach (var b in cand)
                {
                    // the line's time is the NTFS change time (when the times were set); TIMESTOMPING lists the file too
                    c.Event(b.Ch, "STP", b.F.FullName, Timestomp.StpDetail(b.F.CreationTimeUtc, b.F.LastWriteTimeUtc), new List<string> { "!timestomped" });
                    c.Backdated.Add((b.F.FullName, b.F.CreationTimeUtc, b.F.LastWriteTimeUtc, b.Ch));
                }
            }
        }

        /// <summary>
        /// (pure) Backdated files in batches: the same folder tree (two levels below AppData\Local|Roaming|LocalLow, ProgramData or a
        /// profile folder, else the file's folder) and change times at most 60 s apart.
        /// </summary>
        /// <summary>
        /// (pure) The folder tree a file was installed or unpacked into: two levels below AppData\Local|Roaming|LocalLow, ProgramData or
        /// a profile folder, one level below Program Files, else the file's folder (C:\Users\x\AppData\Local\Kingsoft\WPS Office\...\a.dll
        /// -> ...\AppData\Local\Kingsoft\WPS Office).
        /// </summary>
        internal static string InstallRoot(string p)
        {
            foreach (var rx in new[] { @"^(.*?\\AppData\\(Local|Roaming|LocalLow)\\[^\\]+(\\[^\\]+)?)\\", @"^([a-z]:\\ProgramData\\[^\\]+(\\[^\\]+)?)\\",
                                       @"^([a-z]:\\Program Files( \(x86\))?\\[^\\]+)\\", @"^([a-z]:\\Users\\[^\\]+\\[^\\]+(\\[^\\]+)?)\\" })
            { var m = Regex.Match(p ?? "", rx, Util.RX); if (m.Success) return m.Groups[1].Value; }
            return Util.Folder(p);
        }

        internal static List<List<T>> Batches<T>(IEnumerable<T> items, Func<T, string> path, Func<T, DateTime> changed)
        {
            var res = new List<List<T>>();
            foreach (var g in items.GroupBy(b => InstallRoot(path(b)), Util.IC))
            {
                List<T> cur = null;
                foreach (var b in g.OrderBy(changed))
                {
                    if (cur == null || (changed(b) - changed(cur[cur.Count - 1])).TotalSeconds > 60) res.Add(cur = new List<T>());
                    cur.Add(b);
                }
            }
            return res;
        }
    }
}
