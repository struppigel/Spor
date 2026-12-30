using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.RegularExpressions;

namespace Spor
{
    /// <summary>What Correlate found around a script-runtime launcher; the decision (Signals) is pure.</summary>
    sealed class RuntimeFolder
    {
        public string Launcher;                                   // the program
        public bool New;                                          // it or files below it were created in the time window
        public List<string> Padded = new List<string>();          // padded files below it (!padded or a "padded:" detail)
        public List<string> RandomData = new List<string>();      // random-named, high-entropy data files with an unknown extension
        public List<string> DotFiles = new List<string>();        // hidden or dot files next to a script container
        public List<(string Path, DateTime? Run)> Children = new List<(string, DateTime?)>();   // programs it started outside its folder, and the run that did (null: none known)
        public List<(string Path, DateTime Run)> MotwNearRun = new List<(string, DateTime)>();  // !motw-removed files written within 2 minutes of one of its runs, and that run
    }

    /// <summary>
    /// Checks that need the results of several modules. Runs after all modules, before the timeline is written.
    /// Script-runtime launchers: their script files on the timeline line, and !runtime-loader when the folder also shows loader signs.
    /// </summary>
    static class Correlate
    {
        public const string RuntimeFlag = "!runtime-loader";
        const long RandomDataMin = 512 * 1024;
        static readonly string[] RunSources = { "PF", "PCA", "UA", "BAM", "PROC", "TSK", "4688", "SYSMON" };

        /// <summary>Data files a random name and high entropy are normal for (media, archives, models, caches, ...).</summary>
        static readonly Regex KnownData = new Regex(
            @"\.(exe|dll|pyd|so|zip|7z|rar|gz|xz|bz2|tar|zst|png|jpe?g|webp|gif|bmp|ico|svg|ogg|opus|mp3|wav|flac|m4a|mp4|webm|mkv|avi|mov|ttf|otf|woff2?|" +
            @"pak|asar|rpa|rpyc|rpy|pyc|pyz|jar|class|json|xml|txt|log|ini|cfg|db|sqlite|cab|msi|iso|img|pdf|docx?|xlsx?|pptx?|chm|pck|bundle|assets|" +
            @"ress?|unity3d|npz|pt|onnx|gguf|safetensors|nupkg|vsix|crx|blob|ldb|idx|pack)$", Util.RX);

        /// <summary>The loader signs that make a new script-runtime folder !runtime-loader; none for a folder that is not new.</summary>
        public static List<string> Signals(RuntimeFolder r)
        {
            var s = new List<string>();
            if (r == null || !r.New) return s;
            s.AddRange(FolderSigns(r));
            s.AddRange(r.Children.Select(x => "started " + x.Path).Distinct(Util.IC));
            s.AddRange(r.MotwNearRun.Select(x => "!motw-removed file " + x.Path + " written within 2 minutes of a run").Distinct(Util.IC));
            return s;
        }

        /// <summary>The signs in the folder itself: on the launcher's first line.</summary>
        static IEnumerable<string> FolderSigns(RuntimeFolder r) =>
            r.Padded.Select(p => "padded file " + p)
             .Concat(r.RandomData.Select(p => "random-named encrypted-looking data file " + p))
             .Concat(r.DotFiles.Select(p => "hidden file " + p + " next to its scripts"));

        /// <summary>
        /// (pure) The signs of each run (programs it started, !motw-removed files written near it), for that run's line: a later run's
        /// notes do not belong on the first line. Run null: a started program without a known run (on the first line). None for a
        /// folder that is not new.
        /// </summary>
        public static List<(DateTime? Run, List<string> Notes)> RunNotes(RuntimeFolder r)
        {
            if (r == null || !r.New) return new List<(DateTime?, List<string>)>();
            return r.Children.Select(x => (Run: x.Run, Note: "started " + x.Path))
                    .Concat(r.MotwNearRun.Select(x => (Run: (DateTime?)x.Run, Note:"!motw-removed file " + x.Path + " written within 2 minutes of this run")))
                    .GroupBy(x => x.Run).OrderBy(g => g.Key ?? DateTime.MinValue)
                    .Select(g => (g.Key, g.Select(x => x.Note).Distinct(Util.IC).ToList())).ToList();
        }

        /// <summary>
        /// (pure) The run something at time t belongs to: the latest run at or before t (a dropper writes and starts things after it
        /// starts), else the nearest; only runs within `window` seconds when given. Null for none.
        /// </summary>
        internal static DateTime? RunOf(IEnumerable<DateTime> runs, DateTime t, double? window = null)
        {
            var near = runs.Where(r => window == null || Math.Abs((r - t).TotalSeconds) <= window.Value).ToList();
            if (near.Count == 0) return null;
            var before = near.Where(r => r <= t).ToList();
            return before.Count > 0 ? before.Max() : near.OrderBy(r => Math.Abs((r - t).TotalSeconds)).First();
        }

        /// <summary>
        /// (pure) The run lines of a launcher: each run with notes, in time order. Only the first and the last are flagged: a loader task
        /// that runs every few minutes would fill the timeline and SUMMARY otherwise; the runs between are counted ("+N more times").
        /// </summary>
        internal static List<(DateTime Run, List<string> Notes, bool Flagged)> RunLines(List<(DateTime? Run, List<string> Notes)> notes)
        {
            var runs = notes.Where(n => n.Run != null).OrderBy(n => n.Run.Value).ToList();
            return runs.Select((n, i) => (n.Run.Value, n.Notes, i == 0 || i == runs.Count - 1)).ToList();
        }

        /// <summary>
        /// (pure) The signs on the launcher's first line: the folder's, and programs it started without a known run. The first line
        /// carries !runtime-loader only with one of these; the others are on their run's line.
        /// </summary>
        internal static List<string> FirstLineSigns(RuntimeFolder r, List<(DateTime? Run, List<string> Notes)> notes) =>
            FolderSigns(r).Concat(notes.Where(n => n.Run == null).SelectMany(n => n.Notes)).ToList();

        /// <summary>(pure) An Electron launcher validly signed by a well-known publisher (Rules.TrustedSigners): not checked for loader signs.</summary>
        internal static bool KnownGoodElectron(string kind, Signature.Result sg) =>
            kind == "Electron" && sg != null && sg.Valid
            && Rules.TrustedSigners.Contains((sg.Signer ?? "").Replace(" (catalog)", "").Replace(" (package)", ""));

        public static void Run(Ctx c)
        {
            ShimCopies(c);
            try { RuntimeLaunchers(c); }
            catch (Exception e) { c.Err.Add("script-runtime check: " + e.Message); }
            try { BunLoaders(c); }
            catch (Exception e) { c.Err.Add("Bun program check: " + e.Message); }
            try { UsbDrives(c); }
            catch (Exception e) { c.Err.Add("USB drive check: " + e.Message); }
            try { RunDialogChains(c); }
            catch (Exception e) { c.Err.Add("Run dialog check: " + e.Message); }
            try { DownloadHours(c); }
            catch (Exception e) { c.Err.Add("SRUM download check: " + e.Message); }
        }

        /// <summary>How long after a bare tool typed in the Run dialog its follow-ups count (RunDialogChain).</summary>
        internal static readonly TimeSpan RunChainSpan = TimeSpan.FromMinutes(2);

        /// <summary>Windows tools that download: one of them run right after the Run dialog is evidence (csc.exe or ilasm.exe alone is not).</summary>
        internal static readonly Regex DownloadTool = new Regex(@"\\(curl|wget|powershell|pwsh|mshta|bitsadmin|certutil)\.exe$", Util.RX);

        /// <summary>A new script, program or shortcut in a user profile: what a ClickFix command drops.</summary>
        internal static readonly Regex UserDrop = new Regex(@"^[a-z]:\\users\\[^\\]+\\.+\.(ps1|psm1|bat|cmd|vbs|vbe|js|jse|wsf|hta|exe|dll|scr|msi|lnk|zip)$", Util.RX);

        /// <summary>(pure) A new script or program in a profile (NEW), also one deleted again (USN, change journal); not DISM's own files in Temp (Noise), not Spor itself (fertile-cavern: a "ClickFix" chain whose only file was Spor.exe).</summary>
        internal static bool Drop(TEvent e) => (e.Src == "NEW" || e.Src == "USN") && e.Path != null && !e.Noise && UserDrop.IsMatch(e.Path) && !Modules.Downloads.IsSpor(e.Path);

        /// <summary>
        /// SRUM writes its records about once an hour: an SRU event's time is when the record was written, the activity was in the hour
        /// before it.
        /// </summary>
        internal static readonly TimeSpan SrumHour = TimeSpan.FromHours(1);

        /// <summary>(pure) A download tool's SRUM record (SRU) at srumT can hold activity at t: t in (srumT - SrumHour, srumT].</summary>
        internal static bool InSrumHour(DateTime t, DateTime srumT) => t <= srumT && t > srumT - SrumHour;

        /// <summary>
        /// (pure) What followed a bare Windows tool typed in the Run dialog at `t` (ClickFix: the page makes the user open cmd or
        /// PowerShell and paste; RunMRU then holds only "cmd"): file events in (t, t + RunChainSpan], new scripts and programs in a
        /// profile (NEW) and runs of LOLBins (PF) other than the typed tool; and a download tool's SRUM record (SRU, hourly) that can
        /// hold such a run (written within an hour after the span). Strong: a new file or a download tool among them. "then:" values
        /// (time [source] path), at most 5, oldest first.
        /// </summary>
        internal static (bool Strong, List<string> Then) RunDialogChain(string tool, DateTime t, IEnumerable<TEvent> events)
        {
            var then = new List<string>();
            bool strong = false;
            bool Other(string p) => !Util.Leaf(p).Equals((tool ?? "") + ".exe", StringComparison.OrdinalIgnoreCase);
            foreach (var e in events.Where(e => e.Path != null && e.T > t && e.T <= t + RunChainSpan + (e.Src == "SRU" ? SrumHour : TimeSpan.Zero))
                                    .OrderBy(e => e.T))
            {
                bool dropped = Drop(e) && e.T <= t + RunChainSpan;
                bool lol = e.Src == "PF" && e.T <= t + RunChainSpan && Rules.Lol.IsMatch(e.Path) && Other(e.Path);
                bool srum = e.Src == "SRU" && DownloadTool.IsMatch(e.Path) && Other(e.Path);
                if (!dropped && !lol && !srum) continue;
                if (dropped || DownloadTool.IsMatch(e.Path)) strong = true;
                var line = ThenLine(e) + (srum ? " => SRUM record: used in the hour before" : "");
                if (!then.Contains(line)) then.Add(line);
            }
            return (strong, then.Take(5).ToList());
        }

        static string ThenLine(TEvent e) => $"{Log.T(e.T)} [{e.Src}] {Rules.Fix(e.Path)}";

        /// <summary>(pure) A file that came with a browser download (NEW with a Zone.Identifier URL on a from: sub-line): not what a pasted command drops.</summary>
        static bool Downloaded(TEvent e) => e.More != null && e.More.Any(m => m.Key == "from" || m.Key == "referrer");

        /// <summary>(pure) A drop (Drop) in a drop location or a random-named folder, not a browser download: what a ClickFix command leaves.</summary>
        internal static bool StrongDrop(TEvent e) => Drop(e) && (Rules.DropLocation(e.Path) || Names.RandomFolder(e.Path)) && !Downloaded(e);

        /// <summary>
        /// (pure) A ClickFix chain anchored on a run of the tool (no typed time; ToolRuns): the then: lines as RunDialogChain gives them,
        /// and the drops that make it evidence. Only a new script or program in a drop location or a random-named folder within
        /// RunChainSpan counts (StrongDrop): runs of cmd and PowerShell are everyday (an updater's cmd /c powershell), a LOLBin or a
        /// SRUM record after one is context only.
        /// </summary>
        internal static (List<string> Drops, List<string> Then) RunChain(string tool, DateTime run, IEnumerable<TEvent> events)
        {
            var all = events.ToList();
            var drops = all.Where(e => StrongDrop(e) && e.T > run && e.T <= run + RunChainSpan).OrderBy(e => e.T).Select(ThenLine).Distinct().ToList();
            return (drops, RunDialogChain(tool, run, all).Then);
        }

        /// <summary>Sources of a program's runs with their start time (BAM: the last run's end; close enough for a console).</summary>
        static readonly string[] ToolRunSources = { "PF", "BAM" };

        /// <summary>
        /// (pure) The runs of a bare tool from the Run dialog history that anchor a ClickFix chain (RunDialogChain): runs of
        /// Windows' own &lt;tool&gt;.exe (PF, BAM) in the events, without the ones within RunChainSpan of a time already checked
        /// (the newest Run dialog entry's), newest first (the cap keeps the latest chains).
        /// </summary>
        internal static List<DateTime> ToolRuns(string tool, IEnumerable<TEvent> events, IEnumerable<DateTime> checkedTimes)
        {
            var done = checkedTimes.ToList();
            return events.Where(e => e.Path != null && ToolRunSources.Contains(e.Src) && Rules.InTrustedLocation(e.Path)
                                     && Util.Leaf(e.Path).Equals(tool + ".exe", StringComparison.OrdinalIgnoreCase))
                         .Select(e => e.T).Distinct()
                         .Where(r => !done.Any(d => Math.Abs((r - d).TotalSeconds) <= RunChainSpan.TotalSeconds))
                         .OrderByDescending(r => r).ToList();
        }

        /// <summary>At most this many chain lines per bare tool from runs (a helper's own cmd sessions would repeat them).</summary>
        const int ToolRunChainsMax = 3;

        /// <summary>
        /// Windows' own download tools whose first SRUM record next to a new drop is evidence (PowerShell does too much else to tell).
        /// Only the copies in System32 and SysWOW64: Git's and other programs' curl.exe in Program Files are a developer's.
        /// </summary>
        static readonly Regex FetchTool = new Regex(@"^[a-z]:\\windows\\(system32|syswow64)\\(curl|mshta|bitsadmin|certutil)\.exe$", Util.RX);

        /// <summary>
        /// (pure) Download tools first active in the window (SRU, FetchTool) whose SRUM hour holds the creation of a new script or program
        /// in a drop location or a random-named folder of a profile (NEW, UserDrop): retro-tile's curl.exe (first seen 14:32, 541 KB
        /// received) and Temp\Z308.ps1 (created 14:29:45). The drops oldest first.
        /// </summary>
        internal static List<(TEvent Srum, List<TEvent> Drops)> DownloadHourDrops(IEnumerable<TEvent> events)
        {
            var all = events.ToList();
            var drops = all.Where(StrongDrop).ToList();
            return all.Where(e => e.Src == "SRU" && e.Path != null && FetchTool.IsMatch(e.Path))
                      .Select(s => (Srum: s, Drops: drops.Where(d => InSrumHour(d.T, s.T)).OrderBy(d => d.T).ToList()))
                      .Where(x => x.Drops.Count > 0).ToList();
        }

        /// <summary>The SRU line of a download tool whose SRUM hour holds a new drop gets !suspicious and the drops (DownloadHourDrops).</summary>
        static void DownloadHours(Ctx c)
        {
            foreach (var (s, drops) in DownloadHourDrops(c.Events))
            {
                s.Flags = (s.Flags ?? new List<string>()).Concat(new[] { "!suspicious" }).Distinct().ToList();
                s.Extra = string.Join("; ", new[] { s.Extra, "used in the hour a new script or program appeared in the profile (ClickFix download)" }
                                                .Where(x => !string.IsNullOrEmpty(x)));
                s.More = (s.More ?? new List<(string Key, string Value)>())
                         .Concat(drops.Take(5).Select(d => ("near", $"{Log.T(d.T)} [{d.Src}] {Rules.Fix(d.Path)}"))).ToList();
            }
        }

        static readonly Regex RunText = new Regex(@"Run dialog: (.*)$", Util.RX);

        /// <summary>
        /// The newest Run dialog entry of a user when it is a bare tool (ClickFix.BareToolName): what followed it within RunChainSpan
        /// as "then:" sub-lines, and !suspicious when a new file in the profile or a download tool did (RunDialogChain).
        /// </summary>
        static void RunDialogChains(Ctx c)
        {
            var checkedTimes = new Dictionary<string, List<DateTime>>(Util.IC);   // tool -> times of newest entries already checked
            foreach (var e in c.Events.Where(e => e.Src == "RUN" && e.Path == null && e.Text != null).ToList())
            {
                var m = RunText.Match(e.Text);
                var tool = m.Success ? Modules.ClickFix.BareToolName(m.Groups[1].Value) : null;
                if (tool == null) continue;
                if (!checkedTimes.TryGetValue(tool, out var ts)) checkedTimes[tool] = ts = new List<DateTime>();
                ts.Add(e.T);
                var (strong, then) = RunDialogChain(tool, e.T, c.Events);
                if (then.Count == 0) continue;
                e.More = (e.More ?? new List<(string Key, string Value)>()).Concat(then.Select(x => ("then", x))).ToList();
                if (!strong) continue;
                e.Flags = (e.Flags ?? new List<string>()).Concat(new[] { "!suspicious" }).Distinct().ToList();
                e.Extra = string.Join("; ", new[] { e.Extra, $"followed within {RunChainSpan.TotalMinutes:0} minutes by a new script or program or a download tool (ClickFix)" }
                                               .Where(x => !string.IsNullOrEmpty(x)));
            }

            // a bare tool further down the history has no time of its own (retro-tile: "cmd" at order 6 after the user typed five more
            // entries looking into it): each run of the tool anchors the chain, and one with a new drop is a timeline line of its own
            var reported = new HashSet<string>(c.Events.Where(e => e.Src == "RUN" && e.More != null)
                                                       .SelectMany(e => e.More.Where(x => x.Key == "then").Select(x => x.Value)), Util.IC);
            foreach (var g in c.RunMruTools.GroupBy(x => x.Tool, Util.IC))
            {
                var tool = g.Key.ToLowerInvariant();
                var order = g.Min(x => x.Order);
                var done = checkedTimes.TryGetValue(tool, out var ts) ? ts : new List<DateTime>();
                foreach (var (run, then) in RunChains(tool, c.Events, done, reported))
                    c.Events.Add(new TEvent
                    {
                        T = run, Src = "RUN",
                        // a prefetch run has no user; the entry's place says how far back it was typed
                        Text = $"{tool}.exe run; Run dialog history has \"{tool}\" (entry {order}" + (order > 1 ? ", typed at an unknown time)" : ")"),
                        Extra = $"followed within {RunChainSpan.TotalMinutes:0} minutes by a new script or program in a drop location (ClickFix)",
                        Flags = new List<string> { "!suspicious" },
                        More = then.Select(x => ("then", x)).ToList(),
                    });
            }
        }

        /// <summary>
        /// (pure) The run-anchored chains of a tool to report (RunChain with a drop), newest first, at most ToolRunChainsMax: each needs
        /// a drop no newer chain and no Run dialog line reported yet (reported: their then: lines; the drops of each chain are added).
        /// One cmd session with child cmd.exe runs, or a run long after the typed one, is one line.
        /// </summary>
        internal static List<(DateTime Run, List<string> Then)> RunChains(string tool, IList<TEvent> events, IEnumerable<DateTime> checkedTimes, ISet<string> reported)
        {
            var res = new List<(DateTime, List<string>)>();
            foreach (var run in ToolRuns(tool, events, checkedTimes))
            {
                var (drops, then) = RunChain(tool, run, events);
                if (drops.Count == 0 || drops.All(reported.Contains)) continue;
                reported.UnionWith(drops);
                res.Add((run, then));
                if (res.Count == ToolRunChainsMax) break;
            }
            return res;
        }

        /// <summary>The detail a folded ShimCache time gets after its time.</summary>
        internal const string CopiedNote = "(before it was created: a copy keeps the original's time)";

        /// <summary>
        /// (pure) ShimCache times of copied files. ShimCache records a file's modification time, and a copy keeps the original's (a
        /// PavinLoader MSBuild.exe copied in November shows its July build time). A file with a ShimCache time (an SC event, or a pending
        /// finding from before the time window), other evidence (any other source) and a creation time later than that modification
        /// time (2 s slack; proof that it is a copy) loses its SC events; the earliest other event gets the time as a "shimcache:" detail,
        /// so the line is sorted by when the file was really seen. Returns the indexes of the pending findings that stay findings.
        /// </summary>
        internal static List<int> FoldCopiedShimCache(List<TEvent> events, IList<(DateTime? T, string Path)> pending, Func<string, DateTime?> created)
        {
            var shim = events.Where(e => e.Src == "SC" && e.Path != null).Select(e => (e.Path, T: (DateTime?)e.T))
                             .Concat(pending.Select(p => (p.Path, p.T)))
                             .Where(x => x.Path != null && x.T.HasValue).GroupBy(x => x.Path, Util.IC);
            var folded = new HashSet<string>(Util.IC);
            foreach (var g in shim)
            {
                var modified = g.Min(x => x.T.Value);
                var others = events.Where(e => e.Src != "SC" && e.Path != null && e.Path.Equals(g.Key, StringComparison.OrdinalIgnoreCase))
                                   .OrderBy(e => e.T).ToList();
                if (others.Count == 0) continue;
                var cr = created(g.Key);
                if (!cr.HasValue || cr.Value <= modified.AddSeconds(2)) continue;
                events.RemoveAll(e => e.Src == "SC" && e.Path != null && e.Path.Equals(g.Key, StringComparison.OrdinalIgnoreCase));
                var first = others[0];
                // a new list: modules may share theirs between events
                first.More = (first.More ?? new List<(string Key, string Value)>())
                             .Concat(new[] { ("shimcache", $"file modified {Log.T(modified)} {CopiedNote}") }).ToList();
                folded.Add(g.Key);
            }
            return Enumerable.Range(0, pending.Count).Where(i => pending[i].Path == null || !folded.Contains(pending[i].Path)).ToList();
        }

        /// <summary>
        /// The pending ShimCache findings (Ctx.PendingShim): folded into later evidence when copied, else written as before, with the
        /// file's marks (in a Defender exclusion, ...: no timeline event gets them for it) and its path for Autodetect.
        /// </summary>
        internal static void ShimCopies(Ctx c)
        {
            var pending = c.PendingShim.ToList();
            c.PendingShim.Clear();
            IEnumerable<int> keep;
            try
            {
                DateTime? Created(string p)
                {
                    try { var r = c.RealCase(p); return File.Exists(r) ? File.GetCreationTimeUtc(r) : (DateTime?)null; } catch { return null; }
                }
                keep = FoldCopiedShimCache(c.Events, pending.Select(p => (p.T, p.Path)).ToList(), Created);
            }
            catch (Exception e) { c.Err.Add("ShimCache copy check: " + e.Message); keep = Enumerable.Range(0, pending.Count); }
            foreach (var i in keep)
            {
                var p = pending[i];
                if (p.Path != null && Rules.DrivePath.IsMatch(p.Path)) c.Observe("path", p.Path, p.T);
                var flags = (p.Flags ?? new List<string>()).Concat(c.MarksOf(p.Path, p.T)).Distinct().ToList();
                c.FindAs(p.Module, p.T, p.Item, p.Details, flags);
            }
        }

        /// <summary>
        /// Programs of the timeline compiled with Bun, its JavaScript inside (Rules.BunLoader): !runtime-loader on all their lines (MarkPath,
        /// before ApplyMarks), the reason to Why. Only programs in drop locations or random-named folders are read (headers and the last
        /// 64 bytes), and signatures checked only for Bun programs.
        /// </summary>
        internal static void BunLoaders(Ctx c)
        {
            var exes = c.Events.Where(e => e.Path != null && e.Path.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) && Rules.DrivePath.IsMatch(e.Path))
                               .GroupBy(e => c.RealCase(e.Path), Util.IC);
            foreach (var g in exes)
            {
                var exe = g.Key;
                if (!(Rules.DropLocation(exe) || Names.RandomFolder(exe)) || !File.Exists(exe)) continue;
                var payload = Pe.BunPayload(exe);
                var reason = payload == null ? null : Rules.BunLoader(exe, payload, c.SignedOk(exe));
                if (reason == null) continue;
                c.MarkPath(exe, RuntimeFlag);
                foreach (var p in g.Select(e => e.Path).Prepend(exe).Distinct()) Why.Add(p, RuntimeFlag, reason);
            }
        }

        static readonly Regex VolumePath =new Regex(@"^\\VOLUME\{[0-9a-f]+-([0-9a-f]{8})\}", Util.RX);

        /// <summary>Registry key times can lag behind the connect itself.</summary>
        static readonly TimeSpan ConnectSlack = TimeSpan.FromMinutes(2);

        /// <summary>
        /// (pure) "on USB drive LABEL (serial X)" for a file on a removable or USB volume that USB DRIVES saw, else null. Not mounted:
        /// Prefetch's \VOLUME{...-SERIAL}, always. Mounted: its drive letter, only for an event at or after the last connect of the device
        /// that has the letter now (Since); before that, or when the connect time is unknown, the letter may have been another drive.
        /// </summary>
        internal static string UsbDriveOf(string path, DateTime time, IDictionary<string, string> volumes,
                                          IDictionary<string, (string Label, DateTime? Since)> letters)
        {
            if (string.IsNullOrEmpty(path)) return null;
            var m = VolumePath.Match(path);
            var serial = m.Success ? m.Groups[1].Value.ToUpperInvariant() : null;   // Prefetch writes it in either case; serials are kept upper case
            if (serial != null && volumes.TryGetValue(serial, out var label))
                return "on USB drive " + (string.IsNullOrEmpty(label) ? "" : Rules.Fix(label) + " ") + "(serial " + serial + ")";
            if (path.Length >= 2 && path[1] == ':' && letters.TryGetValue(path.Substring(0, 2), out var drive)
                && drive.Since.HasValue && time >= drive.Since.Value - ConnectSlack)
                return "on USB drive " + path.Substring(0, 2).ToUpperInvariant() + (string.IsNullOrEmpty(drive.Label) ? "" : " " + Rules.Fix(drive.Label));
            return null;
        }

        /// <summary>Timeline lines of files on USB drives say so (runs from a USB stick are how worms start).</summary>
        static void UsbDrives(Ctx c)
        {
            if (c.UsbVolumes.Count == 0 && c.UsbLetters.Count == 0) return;
            foreach (var e in c.Events)
            {
                var d = UsbDriveOf(e.Path, e.T, c.UsbVolumes, c.UsbLetters);
                if (d == null || (e.Extra ?? "").IndexOf("on USB drive", StringComparison.OrdinalIgnoreCase) >= 0) continue;
                e.Extra = string.IsNullOrEmpty(e.Extra) ? d : e.Extra + "; " + d;
            }
        }

        static bool Under(string path, string dir) => path != null && path.StartsWith(dir + "\\", StringComparison.OrdinalIgnoreCase);

        static void RuntimeLaunchers(Ctx c)
        {
            var trees = new Dictionary<string, List<(string Rel, FileInfo F)>>(Util.IC);
            var exes = c.Events.Where(e => e.Path != null && e.Path.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) && Rules.DrivePath.IsMatch(e.Path))
                                .GroupBy(e => c.RealCase(e.Path), Util.IC).ToList();
            foreach (var g in exes)
            {
                var exe = g.Key;
                if (Rules.InTrustedLocation(exe) || Rules.Interpreter.IsMatch(exe) || !File.Exists(exe)) continue;
                var dir = Path.GetDirectoryName(exe);
                // a program directly in Downloads, Desktop, Temp, ...: the folder holds other apps' files, its markers say nothing
                if (Rules.SharedFolder(dir)) continue;
                if (!trees.TryGetValue(dir, out var tree)) trees[dir] = tree = Tree(dir);
                var kind = Rules.ScriptRuntime(exe, tree.Select(t => t.Rel));
                if (kind == null) continue;
                // Electron apps of well-known publishers are everywhere (Discord, VS Code, Slack, with updaters and helpers): validly
                // signed by one of them, they keep the normal whitelist and are never !runtime-loader. Any other Electron app is checked
                // like the other runtimes: a lot of malware is Electron-based.
                bool knownGood = KnownGoodElectron(kind, Signature.Check(exe));
                if (!knownGood) c.RuntimeLaunchers.Add(exe);

                var containers = tree.Where(t => Rules.ScriptContainer.IsMatch(t.Rel) && !Rules.RuntimeLibFolder.IsMatch(t.Rel)).ToList();
                var containerDirs = new HashSet<string>(containers.Select(t => t.F.DirectoryName), Util.IC);
                var hidden = tree.Where(t => !Rules.RuntimeLibFolder.IsMatch(t.Rel) && (t.F.Name.StartsWith(".") || (t.F.Attributes & FileAttributes.Hidden) != 0)
                                             && !Regex.IsMatch(t.F.Name, @"^(desktop\.ini|thumbs\.db|\.ds_store)$", Util.RX)).ToList();
                var created = tree.Select(t => t.F.CreationTimeUtc).Concat(new[] { File.GetCreationTimeUtc(exe) });
                var events = g.ToList();
                var runs = events.Where(e => RunSources.Contains(e.Src)).ToList();
                var runTimes = runs.Select(e => e.T).ToList();
                // the run a thing belongs to (RunOf)
                DateTime? RunAt(DateTime? t, double? window = null) => t.HasValue ? RunOf(runTimes, t.Value, window) : null;
                var r = new RuntimeFolder
                {
                    Launcher = exe,
                    New = created.Any(t => t >= c.Since),
                    Padded = c.Events.Where(e => Under(e.Path, dir) && ((e.Flags != null && e.Flags.Contains("!padded")) || (e.Extra ?? "").Contains("padded: ")))
                                     .Select(e => c.RealCase(e.Path)).Distinct(Util.IC).ToList(),
                    RandomData = tree.Where(t => t.F.Length > RandomDataMin && !KnownData.IsMatch(t.F.Name) && Names.IsRandom(t.F.Name) && Entropy(t.F) > 7.9)
                                     .Select(t => t.F.FullName).ToList(),
                    DotFiles = hidden.Where(t => containerDirs.Contains(t.F.DirectoryName)).Select(t => t.F.FullName).ToList(),
                    // programs it started itself: outside its folder and outside Windows and Program Files, or a proxy-execution
                    // launcher with arguments that start a program (conhost, WerFault, a shell of a CLI tool are no sign)
                    Children = c.Launches.Where(l => l.Parent.Equals(exe, StringComparison.OrdinalIgnoreCase) && !Under(l.Child, dir)
                                                     && (!Rules.InTrustedLocation(l.Child) || Rules.ProxyLaunch(l.Child, l.CommandLine)))
                                         .Select(l => (l.Child, RunAt(l.T))).Distinct().ToList(),
                    // written within 2 minutes of a run: given to the latest such run at or before it, else the nearest
                    MotwNearRun = c.Events.Where(e => e.Path != null && e.Flags != null && e.Flags.Contains("!motw-removed"))
                                          .Select(e => (Run: RunAt(e.T, 120), Path: c.RealCase(e.Path)))
                                          .Where(x => x.Run != null)
                                          .Select(x => (x.Path, x.Run.Value)).Distinct().ToList(),
                };
                var signals = knownGood ? new List<string>() : Signals(r);
                var notes = signals.Count > 0 ? RunNotes(r) : new List<(DateTime? Run, List<string> Notes)>();

                // the script files on the launcher's first line: hidden ones first, then the biggest containers
                var shown = hidden.Concat(containers.OrderByDescending(t => t.F.Length)).Distinct().Take(10).ToList();
                var more = shown.Select(t => ("script", Log.Item(c.F(t.F.FullName, false).Path, null,
                    $"{Log.T(t.F.CreationTimeUtc)}; {t.F.Length} bytes" + ((t.F.Attributes & FileAttributes.Hidden) != 0 || t.F.Name.StartsWith(".") ? "; hidden" : "")))).ToList();
                // the first line: the folder's signs (and programs it started without a known run); each run's signs go on its own line
                var firstSigns = signals.Count > 0 ? FirstLineSigns(r, notes) : new List<string>();
                var extra = $"script runtime {kind}" + (containers.Count + hidden.Count > shown.Count ? $", {containers.Count + hidden.Count} script and hidden files" : "")
                            + (firstSigns.Count > 0 ? "; " + string.Join("; ", firstSigns) : "");
                var first = events.OrderBy(e => e.T).First();
                c.Events.Add(new TEvent
                {
                    T = first.T, Src = first.Src, Path = first.Path, Extra = extra, NoHash = first.NoHash,
                    // flagged only with signs of its own: the others are on their run's line
                    Flags = firstSigns.Count > 0 ? new List<string> { RuntimeFlag } : null, More = more,
                });
                foreach (var (runT, runNotes, flagged) in RunLines(notes))
                {
                    var run = runs.First(e => e.T == runT);
                    c.Events.Add(new TEvent
                    {
                        T = run.T, Src = run.Src, Path = run.Path, Extra = string.Join("; ", runNotes), NoHash = run.NoHash, Pid = run.Pid,
                        Flags = flagged ? new List<string> { RuntimeFlag } : null,
                    });
                }
            }
        }

        /// <summary>Files up to two folders below dir (relative paths), at most 5000.</summary>
        static List<(string Rel, FileInfo F)> Tree(string dir)
        {
            var res = new List<(string, FileInfo)>();
            var st = new Stack<(DirectoryInfo D, int Depth)>();
            st.Push((new DirectoryInfo(dir), 0));
            while (st.Count > 0 && res.Count < 5000)
            {
                var (d, depth) = st.Pop();
                FileSystemInfo[] items;
                try { items = d.GetFileSystemInfos(); } catch { continue; }
                foreach (var it in items)
                {
                    if ((it.Attributes & FileAttributes.Directory) != 0)
                    {
                        if (depth < 2 && (it.Attributes & FileAttributes.ReparsePoint) == 0) st.Push(((DirectoryInfo)it, depth + 1));
                        continue;
                    }
                    res.Add((it.FullName.Substring(dir.Length).TrimStart('\\'), (FileInfo)it));
                }
            }
            return res;
        }

        /// <summary>Entropy of 128 KB: the start and the middle of the file.</summary>
        static double Entropy(FileInfo f)
        {
            try
            {
                using (var fs = new FileStream(f.FullName, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                {
                    var b = new byte[128 * 1024];
                    int n = fs.Read(b, 0, 64 * 1024);
                    fs.Position = Math.Max(0, fs.Length / 2);
                    int m = fs.Read(b, n, 64 * 1024);
                    return Util.Entropy(b, n + m);
                }
            }
            catch { return 0; }
        }
    }
}
