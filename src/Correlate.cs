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
            try { UsbDrives(c); }
            catch (Exception e) { c.Err.Add("USB drive check: " + e.Message); }
            try { RunDialogChains(c); }
            catch (Exception e) { c.Err.Add("Run dialog check: " + e.Message); }
        }

        /// <summary>How long after a bare tool typed in the Run dialog its follow-ups count (RunDialogChain).</summary>
        internal static readonly TimeSpan RunChainSpan = TimeSpan.FromMinutes(2);

        /// <summary>Windows tools that download: one of them run right after the Run dialog is evidence (csc.exe or ilasm.exe alone is not).</summary>
        static readonly Regex DownloadTool = new Regex(@"\\(curl|wget|powershell|pwsh|mshta|bitsadmin|certutil)\.exe$", Util.RX);

        /// <summary>A new script, program or shortcut in a user profile: what a ClickFix command drops.</summary>
        static readonly Regex UserDrop = new Regex(@"^[a-z]:\\users\\[^\\]+\\.+\.(ps1|psm1|bat|cmd|vbs|vbe|js|jse|wsf|hta|exe|dll|scr|msi|lnk|zip)$", Util.RX);

        /// <summary>
        /// (pure) What followed a bare Windows tool typed in the Run dialog at `t` (ClickFix: the page makes the user open cmd or
        /// PowerShell and paste; RunMRU then holds only "cmd"): file events in (t, t + RunChainSpan], new scripts and programs in a
        /// profile (NEW) and runs of LOLBins (PF) other than the typed tool. Strong: a new file or a download tool among them. "then:"
        /// values (time [source] path), at most 5, oldest first.
        /// </summary>
        internal static (bool Strong, List<string> Then) RunDialogChain(string tool, DateTime t, IEnumerable<TEvent> events)
        {
            var then = new List<string>();
            bool strong = false;
            foreach (var e in events.Where(e => e.Path != null && e.T > t && e.T <= t + RunChainSpan).OrderBy(e => e.T))
            {
                bool dropped = e.Src == "NEW" && UserDrop.IsMatch(e.Path);
                bool lol = e.Src == "PF" && Rules.Lol.IsMatch(e.Path) && !Util.Leaf(e.Path).Equals((tool ?? "") + ".exe", StringComparison.OrdinalIgnoreCase);
                if (!dropped && !lol) continue;
                if (dropped || DownloadTool.IsMatch(e.Path)) strong = true;
                var line = $"{Log.T(e.T)} [{e.Src}] {Rules.Fix(e.Path)}";
                if (!then.Contains(line)) then.Add(line);
            }
            return (strong, then.Take(5).ToList());
        }

        static readonly Regex RunText = new Regex(@"Run dialog: (.*)$", Util.RX);

        /// <summary>
        /// The newest Run dialog entry of a user when it is a bare tool (ClickFix.BareToolName): what followed it within RunChainSpan
        /// as "then:" sub-lines, and !suspicious when a new file in the profile or a download tool did (RunDialogChain).
        /// </summary>
        static void RunDialogChains(Ctx c)
        {
            foreach (var e in c.Events.Where(e => e.Src == "RUN" && e.Path == null && e.Text != null).ToList())
            {
                var m = RunText.Match(e.Text);
                var tool = m.Success ? Modules.ClickFix.BareToolName(m.Groups[1].Value) : null;
                if (tool == null) continue;
                var (strong, then) = RunDialogChain(tool, e.T, c.Events);
                if (then.Count == 0) continue;
                e.More = (e.More ?? new List<(string Key, string Value)>()).Concat(then.Select(x => ("then", x))).ToList();
                if (!strong) continue;
                e.Flags = (e.Flags ?? new List<string>()).Concat(new[] { "!suspicious" }).Distinct().ToList();
                e.Extra = string.Join("; ", new[] { e.Extra, $"followed within {RunChainSpan.TotalMinutes:0} minutes by a new script or program or a download tool (ClickFix)" }
                                               .Where(x => !string.IsNullOrEmpty(x)));
            }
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

        /// <summary>The pending ShimCache findings (Ctx.PendingShim): folded into later evidence when copied, else written as before.</summary>
        static void ShimCopies(Ctx c)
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
            foreach (var i in keep) { var p = pending[i]; c.FindAs(p.Module, p.T, p.Item, p.Details, p.Flags); }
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
