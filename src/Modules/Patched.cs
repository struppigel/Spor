using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Text.RegularExpressions;

namespace Spor.Modules
{
    /// <summary>
    /// PATCHED APPS: a sweep that needs no evidence. Token and wallet stealers patch Electron apps so the theft runs with every start of
    /// the app and survives the stealer's removal. Discord's index.js (discord_desktop_core) is the classic target: a clean one is the
    /// single line module.exports = require('./core.asar'); and anything more is code someone added. Clean files are only counted.
    /// Nothing is hidden by the whitelist.
    /// </summary>
    class Patched : IModule
    {
        public string Id => "patched";
        public string Name => "PATCHED APPS";
        public string Description => "chat and wallet apps whose code was changed, found without other evidence";

        const int MaxIndexFiles = 200;             // Discord index.js files checked, all profiles
        internal const int MaxIndexText = 4 << 20; // bytes of an index.js read
        internal const int ContentChars = 200;     // characters on the content: line
        internal const int MaxUrls = 10;           // addresses on the urls: lines

        internal enum Kind { Clean, Mod, Patched }

        /// <summary>What an index.js holds: the clean line, the clean line and one known client mod's loader line, or anything else.</summary>
        internal sealed class IndexCheck
        {
            public Kind Kind;
            public string Mod;       // the client mod's name (Kind.Mod)
            public string ModPath;   // the file its loader line requires (Kind.Mod)
            public string Why;       // why it is not clean (Kind.Patched)
        }

        Ctx c;

        public void Execute(Ctx ctx)
        {
            c = ctx;
            var sw = Stopwatch.StartNew();
            DiscordIndexFiles();
            ElectronApps();
            c.Out.Comment($"Took {sw.Elapsed.TotalSeconds:N1} s.");
        }

        // ---------------------------------------------------------------- Discord index.js

        static readonly Regex DiscordFolder = new Regex(@"^Discord(PTB|Canary|Development)?$", Util.RX);

        /// <summary>A Discord version folder: app-1.0.9270 (LocalAppData) or 0.0.309 (RoamingAppData, older installs).</summary>
        static readonly Regex VersionFolder = new Regex(@"^(app-.+|\d+(\.\d+)+)$", Util.RX);

        /// <summary>Where Discord keeps its modules, below a profile: LocalAppData (app-*) and RoamingAppData (older installs: 0.0.309).</summary>
        internal static readonly string[] IndexRoots = { @"AppData\Local", @"AppData\Roaming" };

        /// <summary>
        /// (reads folder listings only) The Discord index.js files below one LocalAppData or RoamingAppData folder, in the layouts
        /// Rules.DiscordIndex knows: Discord*\{app-*|0.0.309}\modules\discord_desktop_core*\discord_desktop_core\index.js and
        /// Discord*\{app-*|0.0.309}\modules\discord_desktop_core*\index.js.
        /// </summary>
        internal static List<string> IndexFiles(string root, int max = MaxIndexFiles)
        {
            var res = new List<string>();
            foreach (var d in Dirs(root).Where(d => DiscordFolder.IsMatch(Util.Leaf(d))))
                foreach (var app in Dirs(d).Where(a => VersionFolder.IsMatch(Util.Leaf(a))))
                    foreach (var m in Dirs(Path.Combine(app, "modules")).Where(m => Util.Leaf(m).StartsWith("discord_desktop_core", StringComparison.OrdinalIgnoreCase)))
                        foreach (var f in new[] { Path.Combine(m, "discord_desktop_core", "index.js"), Path.Combine(m, "index.js") })
                        {
                            if (res.Count >= max) return res;
                            if (Rules.DiscordIndex.IsMatch(f) && File.Exists(f)) res.Add(f);
                        }
            return res;
        }

        /// <summary>Subfolders (not reparse points) of a folder; none when it is missing or unreadable.</summary>
        static IEnumerable<string> Dirs(string dir)
        {
            try
            {
                if (string.IsNullOrEmpty(dir) || !Directory.Exists(dir)) return new string[0];
                return new DirectoryInfo(dir).GetDirectories().Where(x => (x.Attributes & FileAttributes.ReparsePoint) == 0).Select(x => x.FullName)
                                             .OrderBy(x => x, Util.IC).ToList();
            }
            catch { return new string[0]; }
        }

        // JavaScript between tokens: only these characters count as space, so a no-break space or a zero-width character is "more".
        const string W = @"[ \t\r\n\f\v]*";
        const string Core = @"module" + W + @"\." + W + @"exports" + W + "=" + W + @"require" + W + @"\(" + W + @"(?<q>['""])\./core\.asar\k<q>" + W + @"\)" + W + ";?";
        const string Req = @"require" + W + @"\(" + W + @"(?<r>['""])(?<mod>(?:\\.|(?!\k<r>)[^\\\r\n])*)\k<r>" + W + @"\)" + W + ";?";
        const RegexOptions JS = RegexOptions.CultureInvariant;   // JavaScript is case-sensitive

        static readonly Regex CleanIndex = new Regex(@"\A" + W + Core + W + @"\z", JS);
        static readonly Regex[] ModIndex =
        {
            new Regex(@"\A" + W + Req + W + Core + W + @"\z", JS),
            new Regex(@"\A" + W + Core + W + Req + W + @"\z", JS),
        };
        static readonly Regex AnyReq = new Regex(Req, JS);

        /// <summary>
        /// Client mods whose installer adds one loader line to index.js: listed as context, never flagged. The loader line must name the
        /// mod's own file, exactly, in the Roaming folder of the profile Discord is installed in (a stealer's file named like it in Temp,
        /// or in a folder that only ends like the mod's, is no client mod).
        /// </summary>
        internal static readonly (string Name, string Rel)[] KnownMods =
        {
            ("BetterDiscord", @"AppData\Roaming\BetterDiscord\data\betterdiscord.asar"),
        };

        /// <summary>A JavaScript string literal's text: \\ -> \, \/ -> /, \" -> ", and / as \ (Windows paths written either way).</summary>
        static string Unescape(string s) => Regex.Replace(s ?? "", @"\\(.)", "$1").Replace('/', '\\');

        /// <summary>The mod whose file (profile + Rel) a loader line requires, in one of these profiles; else null.</summary>
        static string ModOf((string Name, string Rel)[] mods, string required, IEnumerable<string> profiles)
        {
            var p = Unescape(required);
            return mods.FirstOrDefault(k => profiles.Any(pr => !string.IsNullOrEmpty(pr) && p.Equals(Path.Combine(pr, k.Rel), StringComparison.OrdinalIgnoreCase))).Name;
        }

        /// <summary>
        /// (pure) Clean (the one core.asar line), a known client mod's loader line next to it, or patched (with the reason). profiles:
        /// the profile folder(s) a client mod's file may be in (the one Discord is installed in).
        /// </summary>
        internal static IndexCheck ClassifyIndex(string text, IEnumerable<string> profiles)
        {
            profiles = profiles?.ToList() ?? new List<string>();
            string KnownMod(string required) => ModOf(KnownMods, required, profiles);
            text = (text ?? "").TrimStart('﻿');
            if (text.Trim(' ', '\t', '\r', '\n', '\f', '\v').Length == 0) return new IndexCheck { Kind = Kind.Patched, Why = "empty file" };
            if (CleanIndex.IsMatch(text)) return new IndexCheck { Kind = Kind.Clean };
            foreach (var rx in ModIndex)
            {
                var m = rx.Match(text);
                if (!m.Success) continue;
                var mod = KnownMod(m.Groups["mod"].Value);
                if (mod != null) return new IndexCheck { Kind = Kind.Mod, Mod = mod, ModPath = Unescape(m.Groups["mod"].Value) };
            }
            var loader = AnyReq.Matches(text).Cast<Match>().Select(m => KnownMod(m.Groups["mod"].Value)).FirstOrDefault(n => n != null);
            return new IndexCheck
            {
                Kind = Kind.Patched,
                Why = loader != null ? $"expected the one core.asar line and the {loader} loader line, has more code" : "expected the one core.asar line",
            };
        }

        static readonly Regex Url = new Regex(@"\b(?:https?|wss?|ftp)://[^\s'""`<>\\)\]}]{1,200}", Util.RX);

        /// <summary>(pure) The distinct web addresses in a text, in order, at most max (More: how many more), invisible characters escaped.</summary>
        internal static (List<string> Shown, int More) Urls(string text, int max = MaxUrls)
        {
            var all = new List<string>();
            var seen = new HashSet<string>(Util.IC);
            foreach (Match m in Url.Matches(text ?? ""))
            {
                var u = m.Value.TrimEnd('.', ',', ';', ':');
                if (u.Length > 0 && seen.Add(u)) all.Add(Rules.Fix(u));
            }
            return (all.Take(max).ToList(), Math.Max(0, all.Count - max));
        }

        static readonly Regex Spaces = new Regex(@"[ \t]+", RegexOptions.CultureInvariant);

        /// <summary>(pure) The start of a script on one line: line breaks and runs of spaces become one space, at most n characters, invisible characters escaped.</summary>
        internal static string Content(string text, int n = ContentChars) => Rules.Fix(Util.Cut(Spaces.Replace(Util.Clip(text), " "), n));

        /// <summary>(pure) The number of lines of a text ("N+" when only the start of the file was read).</summary>
        internal static string Lines(string text, bool cut)
        {
            text = text ?? "";
            int n = text.Length == 0 ? 0 : text.Count(ch => ch == '\n') + (text.EndsWith("\n") ? 0 : 1);
            return cut ? n + "+ lines" : Util.Plural(n, "line", "lines");
        }

        void DiscordIndexFiles()
        {
            int total = 0, clean = 0, profiles = 0;
            var listed = new List<(string Path, IndexCheck Check, string Text, bool Cut, FileInfo Info)>();
            foreach (var p in c.Profiles)
            {
                var files = new List<string>();
                foreach (var r in IndexRoots) files.AddRange(IndexFiles(Path.Combine(p.Path, r), MaxIndexFiles - total - files.Count));
                if (files.Count > 0) profiles++;
                foreach (var f in files)
                {
                    total++;
                    string text; bool cut; FileInfo fi;
                    try { (text, cut) = ResetHooks.Head(f, MaxIndexText); fi = new FileInfo(f); }
                    catch (Exception e) { c.Err.Add("Discord index.js " + f + ": " + e.Message); continue; }
                    var chk = ClassifyIndex(text, new[] { p.Path });
                    if (chk.Kind == Kind.Clean) { clean++; continue; }
                    listed.Add((f, chk, text, cut, fi));
                }
            }
            c.Out.Comment($"Checked {Util.Plural(total, "Discord index.js file", "Discord index.js files")} in {Util.Plural(profiles, "profile", "profiles")}: " +
                          $"{clean} as installed (the one core.asar line).");
            if (total >= MaxIndexFiles) c.Out.Comment($"Stopped at {MaxIndexFiles} files; the rest is not checked.");

            c.Out.Sub("Discord index.js",
                "Discord's index.js is the one line module.exports = require('./core.asar'); anything more is code someone added (token stealers).\n" +
                "A client mod (BetterDiscord) adds one loader line: listed without a flag, its file on the script: line.\n" +
                "Times UTC (file modified); content: = the start of the file, urls: = the web addresses in it; hashes in FILES.");
            var t = new Table("@modified", "*file", "!status", "=details", "<flags");
            foreach (var x in listed)
            {
                var st = c.F(x.Path);
                var mtime = x.Info.LastWriteTimeUtc;
                var parts = new List<string> { x.Info.Length + " bytes", Lines(x.Text, x.Cut), "created " + Log.T(x.Info.CreationTimeUtc) };
                var flags = Rules.Flags(x.Path);
                var more = new List<(string Key, string Value)>();
                if (x.Check.Kind == Kind.Patched)
                {
                    parts.Add(x.Check.Why);
                    flags.Add(Rules.PatchedAppFlag);
                    c.MarkPath(x.Path, Rules.PatchedAppFlag);
                    more.Add(("content", Content(x.Text)));
                    var (urls, extra) = Urls(x.Text);
                    var items = urls.Concat(extra > 0 ? new[] { $"+{extra} more" } : new string[0]);
                    foreach (var chunk in Log.Chunks(items)) more.Add(("urls", chunk));
                    foreach (var u in urls)
                        if (Uri.TryCreate(u, UriKind.Absolute, out var uri) && !uri.IsLoopback) c.Observe("domain", uri.Host, mtime, st.Path);
                }
                else
                {
                    parts.Add($"client mod {x.Check.Mod} (one loader line)");
                    more.Add(("script", ModFile(x.Check.ModPath)));
                }
                var details = string.Join("; ", parts);
                t.Add(Log.T(mtime), st.Path, st.Status, details, Rules.FlagCol(flags));
                foreach (var m in more) t.More(m.Key, m.Value);
                Report(mtime, x.Path, st.Path, details, flags, more);
            }
            t.WriteTo(c.Out, "no changed Discord index.js");
        }

        // ---------------------------------------------------------------- Electron apps (app.asar)

        const int MaxApps = 300, MaxSweepDirs = 5000, MaxNodeFiles = 2000, NodeListed = 10;

        /// <summary>Where a client mod (or a patcher) keeps the original app.asar it replaced.</summary>
        internal static readonly string[] KeptOriginals = { "_app.asar", "app.orig.asar", "app.asar.orig", "app.asar.bak" };

        /// <summary>Wallet apps by their folder: only a word in the details (every Electron app is checked the same way).</summary>
        static readonly Regex Wallet = new Regex(@"\\(exodus|atomic|Ledger Live|Trezor Suite|Guarda|Jaxx Liberty|Daedalus[^\\]*)\\", Util.RX);

        /// <summary>LocalAppData folders the sweep does not enter: Temp (NEW FILES lists it) and the Store apps' Packages.</summary>
        static readonly Regex SkipLocal = new Regex(@"^(Temp|Packages)$", Util.RX);

        /// <summary>
        /// Client mods that replace Discord's app.asar with a loader of their own and keep the original next to it (_app.asar): listed
        /// as context when the loader only requires the mod's patcher, exactly, in a profile's Roaming folder (as KnownMods).
        /// </summary>
        internal static readonly (string Name, string Rel)[] KnownAsarMods =
        {
            ("Vencord", @"AppData\Roaming\Vencord\dist\patcher.js"),
            ("Equicord", @"AppData\Roaming\Equicord\dist\patcher.js"),
        };

        static readonly Regex LoaderOnly = new Regex(@"\A" + W + "(?:module" + W + @"\." + W + "exports" + W + "=" + W + ")?" + Req + W + @"\z", JS);

        /// <summary>(pure) A loader that only requires a known client mod's patcher in one of these profiles: the mod and the patcher's path; else null.</summary>
        internal static (string Name, string Path)? AsarModLoader(string indexJs, IEnumerable<string> profiles)
        {
            var m = LoaderOnly.Match((indexJs ?? "").TrimStart('﻿'));
            if (!m.Success) return null;
            var name = ModOf(KnownAsarMods, m.Groups["mod"].Value, profiles ?? new string[0]);
            return name != null ? (name, Unescape(m.Groups["mod"].Value)) : ((string, string)?)null;
        }

        /// <summary>The profiles an app's client mod may live in: the one the app is installed in, else (Program Files) every profile.</summary>
        List<string> ProfilesFor(string path)
        {
            var own = c.Profiles.Select(p => p.Path).Where(p => !string.IsNullOrEmpty(p) && path.StartsWith(p.TrimEnd('\\') + "\\", StringComparison.OrdinalIgnoreCase)).ToList();
            return own.Count > 0 ? own : c.Profiles.Select(p => p.Path).ToList();
        }

        internal sealed class Counter { public int Dirs; public bool Capped; }

        /// <summary>
        /// (reads folder listings) The app.asar of Electron apps: per profile AppData\Local\*\ (and Squirrel's app-* version folders below
        /// it) and AppData\Local\Programs\*\, Program Files *\ and *\*\, and the folders of programs other modules named (timeline).
        /// No trusted-publisher exception: Discord, Slack and the wallets are exactly what stealers patch.
        /// </summary>
        internal static List<string> AsarFiles(IEnumerable<string> profiles, IEnumerable<string> programFiles, IEnumerable<string> programDirs, Counter n)
        {
            var res = new List<string>();
            var seen = new HashSet<string>(Util.IC);
            void Try(string appDir)
            {
                var a = Rules.ElectronAsar(appDir);
                if (a == null || seen.Contains(a)) return;
                if (res.Count >= MaxApps) { n.Capped = true; return; }   // one more app than the cap: not checked
                seen.Add(a);
                res.Add(a);
            }
            IEnumerable<string> Sub(string dir)
            {
                if (string.IsNullOrEmpty(dir)) return new string[0];
                if (++n.Dirs > MaxSweepDirs) { n.Capped = true; return new string[0]; }
                return Dirs(dir);
            }
            foreach (var p in profiles.Where(p => !string.IsNullOrEmpty(p)))
            {
                var local = Path.Combine(p, @"AppData\Local");
                foreach (var d in Sub(local).Where(d => !SkipLocal.IsMatch(Util.Leaf(d))))
                {
                    Try(d);
                    foreach (var a in Sub(d).Where(x => Util.Leaf(x).StartsWith("app-", StringComparison.OrdinalIgnoreCase))) Try(a);
                }
                foreach (var d in Sub(Path.Combine(local, "Programs"))) Try(d);
            }
            foreach (var pf in programFiles.Where(x => !string.IsNullOrEmpty(x)).Distinct(Util.IC))
                foreach (var d in Sub(pf)) { Try(d); foreach (var d2 in Sub(d)) Try(d2); }
            foreach (var d in programDirs) Try(d);
            return res;
        }

        /// <summary>The Electron program of an app folder: its biggest .exe (the updater and uninstaller are small).</summary>
        static string MainExe(string appDir)
        {
            try
            {
                return new DirectoryInfo(appDir).GetFiles("*.exe").OrderByDescending(f => f.Length).Select(f => f.FullName).FirstOrDefault();
            }
            catch { return null; }
        }

        /// <summary>.node files (native modules) in app.asar.unpacked created more than 10 minutes after the program.</summary>
        static List<string> NewNodeFiles(string unpacked, DateTime? exeCreated)
        {
            var res = new List<string>();
            if (!exeCreated.HasValue || !Directory.Exists(unpacked)) return res;
            try
            {
                int n = 0;
                foreach (var f in Directory.EnumerateFiles(unpacked, "*.node", SearchOption.AllDirectories))
                {
                    if (++n > MaxNodeFiles) break;
                    try { if (File.GetCreationTimeUtc(f) > exeCreated.Value + Asar.Slack) res.Add(f); } catch { }
                }
            }
            catch { }
            return res;
        }

        internal sealed class AppCheck
        {
            public string Asar, Exe;
            public bool IsFolder;            // app.asar is a folder (a client mod's loader), not an archive
            public bool HasIntegrity;
            public string Mismatch, Note;
            public List<string> Signs = new List<string>();
            public List<string> Unexplained = new List<string>();   // the signs a client mod does not explain (no times, no original kept)
            public List<string> NewNode = new List<string>();
            public bool AppFolder;
            public (string Name, string Path)? Mod;
            public DateTime Modified;
            public long Size;
            public bool Flag => Mismatch != null || Spor.Asar.Flagged(Mod == null ? Signs : Unexplained);
            public bool Listed => Mismatch != null || Signs.Count > 0 || Mod != null;
        }

        /// <summary>The index.js Electron would load first: resources\app\, an app.asar folder, else the one inside the archive.</summary>
        static string LoaderText(string asar, string resDir, bool isFolder)
        {
            try
            {
                var f = Path.Combine(resDir, "app", "index.js");
                if (!File.Exists(f) && isFolder) f = Path.Combine(asar, "index.js");
                if (File.Exists(f)) return ResetHooks.Head(f, Asar.MaxEntry).Text;
                if (isFolder) return null;
                using (var fs = new FileStream(asar, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 4096))
                {
                    var h = Asar.ReadHeader(fs, Asar.MaxEntry);
                    var b = h != null ? Asar.Entry(fs, h, "index.js") : null;
                    return b != null ? System.Text.Encoding.UTF8.GetString(b) : null;
                }
            }
            catch { return null; }
        }

        AppCheck CheckApp(string asar)
        {
            var r = new AppCheck { Asar = asar };
            var resDir = Path.GetDirectoryName(asar);
            var appDir = Path.GetDirectoryName(resDir);
            r.Exe = MainExe(appDir);
            FileInfo ei = null;
            try
            {
                r.IsFolder = Directory.Exists(asar);
                if (r.IsFolder) r.Modified = Directory.GetLastWriteTimeUtc(asar);
                else { var ai = new FileInfo(asar); r.Modified = ai.LastWriteTimeUtc; r.Size = ai.Length; }
                if (r.Exe != null) ei = new FileInfo(r.Exe);
            }
            catch (Exception e) { c.Err.Add("app.asar " + asar + ": " + e.Message); return null; }

            // the exact check: the program's integrity resource against the archive's header
            var raw = r.Exe != null ? Pe.Resource(r.Exe, "INTEGRITY", "ELECTRONASAR", Asar.MaxIntegrity) : null;
            if (raw != null)
                foreach (var e in Asar.ParseIntegrity(System.Text.Encoding.UTF8.GetString(raw)))
                {
                    if (!Path.Combine(appDir, e.File).Equals(asar, StringComparison.OrdinalIgnoreCase)) continue;
                    r.HasIntegrity = true;
                    if (!e.Alg.Equals("SHA256", StringComparison.OrdinalIgnoreCase)) { r.Note = "integrity algorithm " + Rules.Fix(e.Alg) + " not checked"; continue; }
                    var h = r.IsFolder ? null : Asar.ReadHeader(asar);
                    var got = h != null ? Asar.HeaderSha256(h) : null;
                    if (got == null || got != e.Value) r.Mismatch = got == null
                        ? "no valid ASAR archive, the program's ASAR integrity resource expects one"
                        : $"header SHA256 {got} differs from the program's ASAR integrity resource ({Rules.Fix(e.Value)})";
                }

            // the signs, also with a matching integrity resource: it covers only the header, so bytes changed inside a file at the
            // same length keep it (Electron checks the files' block hashes only with its fuse on)
            DateTime? exeCreated = null, exeModified = null;
            try { if (ei != null) { exeCreated = ei.CreationTimeUtc; exeModified = ei.LastWriteTimeUtc; } } catch { }
            var lastInstall = c.InstallTime(asar);
            DateTime? appCreated = null;
            try { appCreated = Directory.GetCreationTimeUtc(appDir); } catch { }
            foreach (var t in new[] { appCreated, exeCreated })
                if (t.HasValue && (lastInstall == null || t > lastInstall)) lastInstall = t;
            r.NewNode = r.IsFolder ? new List<string>() : NewNodeFiles(asar + ".unpacked", exeCreated);
            r.AppFolder = Directory.Exists(Path.Combine(resDir, "app"));
            var kept = KeptOriginals.FirstOrDefault(k => File.Exists(Path.Combine(resDir, k)));
            r.Signs = Asar.Signs(r.Modified, exeModified, lastInstall, r.AppFolder, r.NewNode.Count, kept);
            if (r.IsFolder) r.Signs.Insert(0, "app.asar is a folder, not an archive");
            // a client mod explains its own archive (its times, the original kept, a folder); not a resources\app folder or new modules
            r.Unexplained = Asar.Signs(r.Modified, null, null, r.AppFolder, r.NewNode.Count, null);
            if (r.Mismatch == null && kept != null) r.Mod = AsarModLoader(LoaderText(asar, resDir, r.IsFolder), ProfilesFor(asar));
            return r;
        }

        void ElectronApps()
        {
            var n = new Counter();
            var programDirs = c.Events.Where(e => e.Path != null && e.Path.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) && Rules.DrivePath.IsMatch(e.Path))
                               .Select(e => Util.Folder(e.Path)).Distinct(Util.IC).ToList();
            var asars = AsarFiles(c.Profiles.Select(p => p.Path),
                                  new[] { Ctx.Env("ProgramW6432"), Ctx.Env("ProgramFiles"), Ctx.Env("ProgramFiles(x86)") }, programDirs, n);
            var checks = asars.Select(CheckApp).Where(x => x != null).ToList();
            var listed = checks.Where(x => x.Listed).ToList();
            c.Out.Comment($"Checked {Util.Plural(checks.Count, "Electron app", "Electron apps")} ({checks.Count(x => x.HasIntegrity)} with an ASAR integrity resource): " +
                          $"{checks.Count - listed.Count} as installed.");
            if (n.Capped) c.Out.Comment($"Stopped at {MaxApps} apps or {MaxSweepDirs} folders; the rest is not checked.");

            c.Out.Sub("Electron apps (app.asar)",
                "An app.asar that differs from the program's ASAR integrity resource, or with two signs of a change after install: !patched-app.\n" +
                "Signs: modified more than 10 min after the program or the last install, a resources\\app folder, new .node files, the original kept.\n" +
                "One sign is listed without a flag (a repair can make one); so are client mods (Vencord) with their original, unless other signs remain.\n" +
                "An app that updates only its app.asar itself gets both time signs: check its own updater before reporting.\n" +
                "Times UTC (file modified); program: = the app's program; hashes in FILES.");
            var t = new Table("@modified", "*file", "!status", "=details", "<flags");
            foreach (var x in listed)
            {
                var st = x.IsFolder ? (Path: Rules.Fix(x.Asar) + "\\", Status: "-") : c.F(x.Asar);
                var parts = new List<string>();
                if (!x.IsFolder) parts.Add(x.Size + " bytes");
                if (Wallet.IsMatch(x.Asar)) parts.Add("wallet app");
                if (x.Note != null) parts.Add(x.Note);
                if (x.Mismatch != null) parts.Add(x.Mismatch);
                if (x.Mod != null && x.Mismatch == null) parts.Add($"client mod {x.Mod.Value.Name} (its loader, the original kept)");
                parts.AddRange(x.Signs);
                var flags = Rules.Flags(x.Asar);
                if (x.Flag) { flags.Add(Rules.PatchedAppFlag); c.MarkPath(x.Asar, Rules.PatchedAppFlag); }
                var more = new List<(string Key, string Value)>();
                if (x.Exe != null) { var ps = c.F(x.Exe); more.Add(("program", Log.Item(ps.Path, ps.Status))); }
                if (x.AppFolder) more.Add(("folder", Rules.Fix(Path.Combine(Path.GetDirectoryName(x.Asar), "app")) + "\\"));
                foreach (var f in x.NewNode.Take(NodeListed)) { var fs = c.F(f); more.Add(("module", Log.Item(fs.Path, fs.Status))); }
                if (x.NewNode.Count > NodeListed) more.Add(("module", $"+{x.NewNode.Count - NodeListed} more"));
                if (x.Mod != null && x.Mismatch == null) more.Add(("script", ModFile(x.Mod.Value.Path)));
                var details = string.Join("; ", parts);
                t.Add(Log.T(x.Modified), st.Path, st.Status, details, Rules.FlagCol(flags));
                foreach (var m in more) t.More(m.Key, m.Value);
                Report(x.Modified, x.IsFolder ? null : x.Asar, st.Path, details, flags, more);
            }
            t.WriteTo(c.Out, "no changed Electron apps");
        }

        /// <summary>A client mod's file on a script: line: path [status] => modified; size.</summary>
        string ModFile(string path)
        {
            var st = c.F(path);
            try
            {
                var fi = new FileInfo(path);
                if (fi.Exists) return Log.Item(st.Path, st.Status, Log.T(fi.LastWriteTimeUtc) + "; " + fi.Length + " bytes");
            }
            catch { }
            return Log.Item(st.Path, st.Status);
        }

        /// <summary>
        /// Into the timeline when modified in the time window (a strong flag takes it to SUMMARY from there), else straight into SUMMARY
        /// when flagged. A client mod without flags is only in the section and the timeline.
        /// </summary>
        void Report(DateTime t, string path, string disp, string details, List<string> flags, List<(string Key, string Value)> more)
        {
            bool inWindow = t >= c.Since;
            if (inWindow) c.Event(t, "PAT", path, details, flags, text: path == null ? disp : null, more: more);
            if (!inWindow && Rules.Strong(flags).Count > 0) c.Find(t, disp, details, flags, more);
        }
    }
}
