using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.Win32;
using Spor.Modules;

namespace Spor
{
    interface IModule
    {
        string Id { get; }
        string Name { get; }          // section heading, e.g. "PREFETCH"
        string Description { get; }   // shown in the window and after the heading
        void Execute(Ctx c);
    }

    /// <summary>Runs the selected modules and writes the log. Used by the window and the command line.</summary>
    static class Scanner
    {
        public static readonly IModule[] All =
        {
            new Prefetch(), new Amcache(), new ExecEvidence(), new Files(), new Timestomp(), new Downloads(), new Software(), new Persistence(),
            new Processes(), new Security(), new ClickFix(), new RemoteAccess(), new Network(), new Accounts(), new Drops(), new Patched(), new Usb()
        };

        /// <summary>
        /// Scan profiles: which modules run. Default = everything except the USB drive listing; USB worm = the drive listing and the modules
        /// that show a worm's installed copy (persistence, processes, programs run, new files, Prefetch for runs from USB volumes); All = all.
        /// </summary>
        public static readonly (string Id, string Name, string[] Modules)[] Profiles =
        {
            ("default", "Default", All.Where(m => m.Id != "usb").Select(m => m.Id).ToArray()),
            ("usb", "USB worm", new[] { "prefetch", "exec", "files", "persistence", "processes", "usb" }),
            ("all", "All", All.Select(m => m.Id).ToArray()),
        };

        /// <summary>The modules of a profile (case-insensitive id); null for an unknown profile.</summary>
        public static HashSet<string> ProfileModules(string id)
        {
            var p = Profiles.FirstOrDefault(x => x.Id.Equals(id ?? "", StringComparison.OrdinalIgnoreCase));
            return p.Id == null ? null : new HashSet<string>(p.Modules, StringComparer.OrdinalIgnoreCase);
        }

        /// <summary>(pure) The modules a scan runs, in module order: the -modules list if given, else the profile's.</summary>
        internal static List<IModule> Selected(Options o)
        {
            var sel = o.Modules ?? ProfileModules(o.Profile) ?? ProfileModules("default");
            return All.Where(m => sel.Contains(m.Id)).ToList();
        }

        /// <summary>Timeline source tags, in the order they are listed on a line.</summary>
        static readonly (string Tag, string Meaning)[] Tags =
        {
            ("PF", "Prefetch: program run"),
            ("PCA", "Program Compatibility Assistant: program launched"),
            ("UA", "UserAssist: program started from Explorer/Start menu"),
            ("BAM", "Background Activity Moderator: program ran"),
            ("4688", "Security event 4688: process created (only with process creation auditing)"),
            ("SYSMON", "Sysmon event 1: process created"),
            ("PROC", "process running now (time = when it started)"),
            ("MPL", "Defender looked the file up in the cloud (usually when it ran or was written)"),
            ("SRU", "SRUM: program first active in the window"),
            ("AM", "Amcache: time = when Windows wrote the entry (the file was there; not necessarily run)"),
            ("SC", "ShimCache: time = the file's modification time (not when it ran or arrived: a copied file keeps its old time)"),
            ("NEW", "file created"),
            ("STP", "timestamps set, possibly faked (timestomping)"),
            ("USN", "change journal: program or script created and deleted again (time = created)"),
            ("DRP", "drop folder sweep: a loader project folder in a Windows cache or system folder (time = folder created)"),
            ("PAT", "app code changed: Discord index.js or an Electron app.asar (time = file modified)"),
            ("DL", "browser download"),
            ("OPN", "file opened in Explorer"),
            ("JMP", "file opened with a program (jump list: last time it was opened)"),
            ("DLG", "file or folder chosen in an Open/Save dialog"),
            ("BAG", "folder browsed in Explorer (ShellBags)"),
            ("ISO", "disk image mounted"),
            ("ARC", "archive tool used"),
            ("INS", "software installed, updated or removed"),
            ("AUT", "Run key, TypeLib entry or PowerShell profile changed"),
            ("SVC", "service installed or changed"),
            ("TSK", "scheduled task created, changed or deleted"),
            ("STA", "Startup folder item created"),
            ("RST", "reset/setup hook file created or changed (C:\\Recovery\\OEM, Setup\\Scripts, unattend.xml)"),
            ("DRV", "Amcache: driver recorded"),
            ("DEF", "Defender event"),
            ("LOG", "event log cleared"),
            ("USR", "account created or changed"),
            ("CAM", "webcam used (last use per program)"),
            ("MIC", "microphone used (last use per program)"),
            ("RUN", "Run dialog (Win+R) used"),
            ("ADR", "Explorer address bar"),
            ("PSH", "PowerShell history written"),
            ("DAV", "WebDAV or network share used"),
            ("RMM", "remote access tool"),
            ("USB", "USB storage device connected or disconnected"),
        };

        /// <summary>"EXECUTION EVIDENCE" -> "Execution evidence", "CLICKFIX" -> "ClickFix".</summary>
        public static string Pretty(IModule m) =>
            m.Id == "clickfix" ? "ClickFix" : m.Id == "usb" ? "USB drives" : m.Name.Substring(0, 1) + m.Name.Substring(1).ToLowerInvariant();

        public static string Version
        {
            get { var v = Assembly.GetExecutingAssembly().GetName().Version; return $"{v.Major}.{v.Minor}.{v.Build}"; }
        }

        public static string DefaultLog() =>
            Path.Combine(Path.GetDirectoryName(Assembly.GetExecutingAssembly().Location) ?? ".", "Spor.txt");

        /// <summary>Returns the log path. progress(text, done, total) is called before each module and at the end.</summary>
        public static string Run(Options o, Action<string, int, int> progress)
        {
            Rules.Whitelist = o.Whitelist;
            Signature.Reset();   // a new scan in the same window must not reuse old results
            Why.Clear();
            Rules.ExtraNoise = o.ExtraNoise ?? "";
            var mods = Selected(o);
            var total = Stopwatch.StartNew();
            var sections = new List<Log>();
            var times = new List<string>();
            var sigTimes = new List<string>();   // signature check time per module
            var log = new Log();
            using (var c = new Ctx(o))
            {
                var startErr = c.Err.ToList(); c.Err.Clear();
                times.Add($"startup {total.Elapsed.TotalSeconds:N1} s");   // users and their hives
                for (int i = 0; i < mods.Count; i++)
                {
                    var m = mods[i];
                    progress?.Invoke(m.Description, i, mods.Count);
                    c.Out = new Log(); c.Module = Pretty(m); c.Err.Clear();
                    var sw = Stopwatch.StartNew();
                    var sig0 = Signature.CheckTime;
                    c.Out.Heading(m.Name + " - " + m.Description);
                    try { m.Execute(c); }
                    catch (Exception e) { c.Err.Add($"MODULE FAILED: {e.GetType().Name}: {e.Message} at {e.StackTrace?.Split('\n').FirstOrDefault()?.Trim()}"); }
                    if (c.Err.Count > 0) { c.Out.Sub("Errors"); var et = new Table("*error"); foreach (var e in c.Err) et.Add(e); et.WriteTo(c.Out); }
                    sections.Add(c.Out);
                    times.Add($"{m.Id} {sw.Elapsed.TotalSeconds:N1} s");
                    var sigs = (Signature.CheckTime - sig0).TotalSeconds;
                    if (sigs >= 0.5) sigTimes.Add($"{m.Id} {sigs:N1} s");
                }
                progress?.Invoke("Writing the log", mods.Count, mods.Count);
                c.Err.Clear();
                var csw = Stopwatch.StartNew();
                Correlate.Run(c);   // checks across modules (script-runtime launchers); its errors go to the header
                startErr.AddRange(c.Err); c.Err.Clear();
                c.ApplyMarks();     // flags modules gave a file (Defender detected it, ...) on all its timeline events
                times.Add($"correlate {csw.Elapsed.TotalSeconds:N1} s");

                // known malware (curated patterns) over everything collected; before the timeline, so its file lines get !known-malware.
                // Signers of files first checked by the timeline: a second pass after it (SUMMARY findings only).
                var asw = Stopwatch.StartNew();
                c.Module = "Autodetect";
                try { Autodetect.Run(c); }
                catch (Exception e) { c.Err.Add($"Autodetect FAILED: {e.GetType().Name}: {e.Message}"); }
                asw.Stop();
                var tsw = Stopwatch.StartNew();
                var timeline = Timeline(c, out var rows);
                times.Add($"timeline {tsw.Elapsed.TotalSeconds:N1} s");
                asw.Start();
                try { Autodetect.Companies(c); }
                catch (Exception e) { c.Err.Add($"Autodetect FAILED: {e.GetType().Name}: {e.Message}"); }
                times.Add($"autodetect {asw.Elapsed.TotalSeconds:N1} s");
                startErr.AddRange(c.Err); c.Err.Clear();
                Header(c, log, startErr);
                Summary(c, log, rows);
                Append(log, timeline);
                foreach (var s in sections) Append(log, s);
                // the late whitelist's marks (Aggr), now that every module's findings are known: decided before FILES (which lists a
                // file only marked lines name with a mark itself), FILES' own marks after it; hidden at the very end, so FILES sees
                // every line
                var keep = AggrKeep(c, log.Lines);
                Aggr.Finish(log.Lines, 0, keep, false, final: false);
                int filesStart = log.Lines.Count;
                Files(c, log);
                Aggr.Finish(log.Lines, filesStart, keep, false, final: false);
                Aggr.Finish(log.Lines, 0, null, Aggr.Hide);
                // new whitelist rules on trial: marks only, after the last step that hides marked lines
                if (Rules.Whitelist)
                    try { Trial.Mark(log.Lines, p => c.MarksOf(p)); }
                    catch (Exception e) { log.Comment($"the trial of new whitelist rules failed: {e.GetType().Name}: {e.Message}"); }
                Legend(log);
                log.W();
                if (c.ShadowNote != null) log.W(c.ShadowNote);
                // where the time goes: signature checks (counted in the module that checked a file first) and hashing (FILES)
                log.Heading($"End of log. Scan took {total.Elapsed.TotalSeconds:N1} s ({string.Join(", ", times)}); " +
                            $"{Signature.Checks} signature checks {Signature.CheckTime.TotalSeconds:N1} s ({string.Join(", ", sigTimes)}); " +
                            $"hashed {c.HashFiles} files, {c.HashBytes / 1024 / 1024} MB, {c.HashTime.TotalSeconds:N1} s");
            }

            string path = o.Out ?? DefaultLog();
            try { Write(path, log); }
            catch when (o.Out == null)
            {
                path = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory), "Spor.txt");
                Write(path, log);
            }
            return path;
        }

        /// <summary>
        /// When a line the late whitelist marked stays marked (Aggr.Finish): not when it names a file another module flagged
        /// (Ctx.MarksOf: Defender detected it, it is in a Defender exclusion, ...), a file SUMMARY names, or a file in the folder of
        /// one SUMMARY names outside Windows / Program Files (masq.txt next to a detected RobRunAIO.exe; a lure's notes in Downloads).
        /// </summary>
        static readonly Regex FileLike = new Regex(@"\\[^\\]+\.[A-Za-z0-9]{1,10}$", Util.RX);

        static Func<string, bool> AggrKeep(Ctx c, List<string> lines)
        {
            var summaryPaths = new HashSet<string>(Util.IC);
            var summaryFolders = new HashSet<string>(Util.IC);
            bool inSummary = false;
            foreach (var l in lines)
            {
                if (l.StartsWith("==================== ", StringComparison.Ordinal)) inSummary = l.StartsWith("==================== SUMMARY", StringComparison.Ordinal);
                if (!inSummary) continue;
                // only candidates that end in an extension: "C:\Users\Fadi" (cut at the blank in "Fadi pc") would match everything
                foreach (var p in Aggr.PathCandidates(l).Where(p => FileLike.IsMatch(p)))
                {
                    summaryPaths.Add(p);
                    var folder = Util.Folder(p);
                    // a real folder of its own (not C:\, C:\Users, a profile): three levels at least, outside Windows / Program Files
                    if (folder.Count(ch => ch == '\\') >= 3 && !Rules.InTrustedLocation(p)) summaryFolders.Add(folder);
                }
            }
            return text =>
            {
                try
                {
                    foreach (var p in Aggr.PathCandidates(text))
                        if (c.MarksOf(p).Count > 0 || (FileLike.IsMatch(p) && (summaryPaths.Contains(p) || (summaryFolders.Contains(Util.Folder(p)) && !Rules.InTrustedLocation(p)))))
                            return true;
                }
                catch { }
                return false;
            };
        }

        static void Append(Log log, Log part)
        {
            if (log.Lines.Count > 0 && log.Lines[log.Lines.Count - 1].Length > 0) log.W();
            log.Lines.AddRange(part.Lines);
        }

        // every line without a URL's password (Secrets): history, command lines and arguments are quoted as they are
        static void Write(string path, Log log) => File.WriteAllText(path, string.Join("\r\n", log.Lines.Select(Secrets.Redact)) + "\r\n", new UTF8Encoding(true));

        static void Header(Ctx c, Log log, List<string> err)
        {
            var o = c.Opt;
            bool admin;
            using (var id = WindowsIdentity.GetCurrent()) admin = new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator);
            string os = "";
            try
            {
                using (var k = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion"))
                {
                    var build = Convert.ToString(k.GetValue("CurrentBuildNumber"));
                    var name = Convert.ToString(k.GetValue("ProductName"));
                    if (int.TryParse(build, out var b) && b >= 22000) name = name.Replace("Windows 10", "Windows 11");   // ProductName still says 10 on 11
                    os = $"{name} {k.GetValue("DisplayVersion")}, build {build}.{k.GetValue("UBR")}";
                }
            }
            catch { }
            var now = DateTime.Now;
            log.Heading($"Spor {Version} - forensic triage log");
            log.W($"Created:   {now.ToUniversalTime().ToString(Log.TimeFmt)} UTC (local time {now:HH:mm}, UTC{now:zzz})");
            log.W($"Computer:  {Environment.MachineName}, {os}, {(Environment.Is64BitProcess ? "64-bit" : "32-bit")}");
            log.W($"Run by:    {Environment.UserName}{(admin ? " (administrator)" : "  -- NOT AS ADMINISTRATOR: most results are missing --")}");
            if (Native.MachineSid() is string msid) log.W($"Machine SID: {msid}");
            log.W($"Users:     {string.Join(", ", c.Profiles.Select(p => p.User))}");
            log.W($"Options:   last {o.Days} days, whitelist {(Rules.Whitelist ? "on" : "OFF (everything shown)")}{(Rules.ExtraNoise.Length > 0 ? ", extra noise " + Rules.ExtraNoise : "")}, " +
                  (o.NoHash ? "no hashes" : o.Algo + " hashes of files up to " + o.MaxMB + " MB") +
                  (o.Modules != null ? ", only " + string.Join(", ", Selected(o).Select(m => m.Id)) : ", profile " + (ProfileModules(o.Profile) != null ? o.Profile.ToLowerInvariant() : "default")) +
                  (Autodetect.Patterns.Source != "built in" ? ", autodetect patterns from " + Autodetect.Patterns.Source : "") +
                  (Rules.PublishersSource != null ? ", publishers from " + Rules.PublishersSource : "") +
                  (Whitelist.Source != null ? ", whitelist from " + Whitelist.Source : ""));
            log.W("Times:     UTC, except created and modified in FILES (local time of this PC, as FRST shows them)");
            log.W("Format:    one item per line: time [sources] item [status] => details <==== flags (parts left out when empty);");
            log.W("           (lines in brackets) are comments, \"(line: ...)\" names the parts; indented \"key: value\" lines belong to the item above.");
            log.W("           Hashes, signatures and versions of the files: FILES near the end. Sources, status words and flags: LEGEND at the end.");
            foreach (var e in err) log.W("Error:     " + e);
        }

        internal class Row { public DateTime T; public string Src, Status, Obj, Details, Aggr; public List<string> Flags, Files; public List<string> Paths = new List<string>(); public List<(string Key, string Value)> More; }

        /// <summary>Path with version numbers, dated / numbered / GUID folder names replaced by #, for grouping.</summary>
        static readonly Regex ShapeGuid = new Regex(@"\{?[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\}?", Util.RX);
        static readonly Regex ShapeHex = new Regex(@"(?<![0-9a-z])(?=[0-9a-f]*\d)[0-9a-f]{8,}(?![0-9a-z])", Util.RX);   // ids, hashes, commit prefixes
        static readonly Regex ShapeLong = new Regex(@"\d{6,}", Util.RX);                                                 // dates, times, counters
        static readonly Regex ShapeVersion = new Regex(@"\d+([._]\d+)+", Util.RX);
        static readonly Regex ShapeLetter = new Regex(@"\p{L}", Util.RX);

        /// <summary>
        /// A path with the numbers in its folder names replaced by "#", for grouping one file's versions, dated or random temp folders.
        /// Only the number or id is replaced (Microsoft.Net.8.0.Runtime.811E9382F7C0D322A19E -> Microsoft.Net.#.Runtime.#, app-1.0.9267 ->
        /// app-#, Claude_5.1.2.0_x64__id -> Claude_#_x64__id), so differently named folders with random ids are not one group; a folder
        /// name that is nothing but numbers and ids becomes "#" as a whole (20261103-075951-1, {GUID}, 13.827.2.6342-1794635423).
        /// </summary>
        internal static string Shape(string p)
        {
            int k = p.LastIndexOf('\\');
            if (k < 0) return p;
            string Seg(string seg)
            {
                var s = ShapeVersion.Replace(ShapeLong.Replace(ShapeHex.Replace(ShapeGuid.Replace(seg, "#"), "#"), "#"), "#");
                return s.IndexOf('#') >= 0 && !ShapeLetter.IsMatch(s) ? "#" : s;
            }
            return string.Join("\\", p.Substring(0, k).Split('\\').Select(Seg)) + p.Substring(k);
        }

        /// <summary>
        /// For lines whose sources only record a file, not an action: what the line's time is. Lines with a run, download, ... need none.
        /// </summary>
        static string TimeMeaning(IEnumerable<string> sources)
        {
            var s = sources.Distinct().ToList();
            // short: the SUMMARY header and the LEGEND say these times are no proof that the program ran
            if (s.All(x => x == "SC")) return "file modified";
            if (s.All(x => x == "AM")) return "Amcache write";
            if (s.All(x => x == "SC" || x == "AM")) return "file modified or Amcache write";
            return null;
        }

        /// <summary>
        /// (pure) The lines of one file that stay when it has more than two: the first, the last, and a flagged one whose flags and
        /// family no line kept so far has. A repeat with the same flags (a vulnerable driver a tool installs every day) is one of the
        /// "+N more times" of the last line.
        /// </summary>
        internal static List<List<TEvent>> Kept(List<List<TEvent>> cl)
        {
            if (cl.Count <= 2) return cl;
            string Key(List<TEvent> x) => string.Join(" ", x.Where(e => e.Flags != null).SelectMany(e => e.Flags)
                                                            .Concat(x.Where(e => e.Path != null).SelectMany(e => Rules.Flags(e.Path)))
                                                            .Concat(x.Where(e => e.Known != null).Select(e => e.Known))
                                                            .Distinct().OrderBy(f => f, StringComparer.Ordinal));
            var seen = new HashSet<string> { Key(cl[0]), Key(cl[cl.Count - 1]) };
            var keep = new List<List<TEvent>>();
            for (int i = 0; i < cl.Count; i++)
                if (i == 0 || i == cl.Count - 1 || (cl[i].Any(StrongEvent) && seen.Add(Key(cl[i])))) keep.Add(cl[i]);
            return keep;
        }

        /// <summary>A strong flag on the event or in its file name. Not !known-malware: Autodetect puts it on every event of a file.</summary>
        static bool StrongEvent(TEvent e) =>
            Rules.Strong(Rules.Flags(e.Path)).Count > 0 || (e.Flags != null && Rules.Strong(e.Flags).Any(f => f != Autodetect.Flag));

        /// <summary>Sources whose time is an hour bucket, not when it happened (SRUM): they join the line of the same run.</summary>
        static readonly HashSet<string> HourlySources = new HashSet<string> { "SRU" };

        /// <summary>
        /// (pure) The timeline lines of one file: an event within 2 minutes of the previous one joins its line (one program start, seen by
        /// several sources). Different processes stay apart when flagged: an event with a strong flag and a PID the line does not have
        /// starts a new line, and so does an event with another PID after a line with a strong flag. Events without a PID (Prefetch, BAM,
        /// file events) join the line whose nearest event is closest in time, so they are not given to another process's line. An hour
        /// bucket (SRUM) joins the nearest line within an hour: it is the same run, not a later one.
        /// </summary>
        internal static List<List<TEvent>> Lines(IEnumerable<TEvent> events)
        {
            var all = events.OrderBy(e => e.T).ToList();
            var lines = new List<List<TEvent>>();
            foreach (var chain in Chains(all.Where(e => !HourlySources.Contains(e.Src ?? ""))))
                lines.AddRange(SplitByProcess(chain));
            var hourly = new List<TEvent>();
            foreach (var e in all.Where(e => HourlySources.Contains(e.Src ?? "")))
            {
                var near = lines.Select(l => (Line: l, Gap: l.Min(x => Math.Abs((x.T - e.T).TotalSeconds))))
                                .Where(x => x.Gap <= 3600).OrderBy(x => x.Gap).Select(x => x.Line).FirstOrDefault();
                if (near != null) near.Add(e);
                else hourly.Add(e);
            }
            lines.AddRange(Chains(hourly));   // hour buckets of a file seen by nothing else: as before
            // in time order; events at the same time keep their order (OrderBy is stable)
            return lines.Select(l => l.OrderBy(e => e.T).ToList()).OrderBy(l => l[0].T).ToList();
        }

        /// <summary>Events no more than 2 minutes apart, in time order.</summary>
        static List<List<TEvent>> Chains(IEnumerable<TEvent> events)
        {
            var chains = new List<List<TEvent>>();
            foreach (var e in events.OrderBy(e => e.T))
            {
                if (chains.Count == 0 || (e.T - chains[chains.Count - 1].Last().T).TotalSeconds > 120) chains.Add(new List<TEvent>());
                chains[chains.Count - 1].Add(e);
            }
            return chains;
        }

        /// <summary>One chain's lines: split by process (events with a PID), then each event without a PID to the nearest line.</summary>
        static List<List<TEvent>> SplitByProcess(List<TEvent> chain)
        {
            var lines = new List<List<TEvent>>();
            var pids = new HashSet<int>();   // of the current line
            bool strong = false;
            foreach (var e in chain.Where(e => e.Pid != null))
            {
                bool s = StrongEvent(e);
                if (lines.Count == 0 || (!pids.Contains(e.Pid.Value) && (s || strong)))
                {
                    lines.Add(new List<TEvent>());
                    pids.Clear();
                    strong = false;
                }
                lines[lines.Count - 1].Add(e);
                pids.Add(e.Pid.Value);
                strong |= s;
            }
            if (lines.Count <= 1) return new List<List<TEvent>> { chain.ToList() };
            foreach (var e in chain.Where(e => e.Pid == null))
                lines.OrderBy(l => l.Min(x => Math.Abs((x.T - e.T).TotalSeconds))).First().Add(e);
            return lines;
        }

        /// <summary>
        /// (pure) A line's time: its latest event; on a flagged line (a strong flag on an event, !known-malware included, or in the file
        /// name), the first flagged event (when it happened); for a flag in the file name that is the line's first event.
        /// </summary>
        internal static DateTime LineTime(List<TEvent> line)
        {
            if (line.Any(e => Rules.Strong(Rules.Flags(e.Path)).Count > 0)) return line.Min(e => e.T);
            return line.Where(e => e.Flags != null && Rules.Strong(e.Flags).Count > 0).Select(e => (DateTime?)e.T).Min() ?? line.Max(e => e.T);
        }

        /// <summary>(pure) MergeDetails of events without a PID (all of one process).</summary>
        internal static List<string> MergeDetails(IEnumerable<string> extras) => MergeDetails(extras.Select(x => ((int?)null, x)));

        /// <summary>
        /// (pure) The details of merged events (PID, details), in order, split at "; ". A part is left out when an earlier event gave it
        /// already, or when another event of the same process (same PID, or both without one) has a part that ends with ", " and it:
        /// "parent cmd.exe" (4688) next to "running, pid 5, parent cmd.exe" (PROC). Case does not matter (Explorer.EXE, explorer.exe).
        /// Parts of one event are kept as they are (a command line can contain "; ").
        /// </summary>
        internal static List<string> MergeDetails(IEnumerable<(int? Pid, string Extra)> events)
        {
            var ex = events.Where(e => !string.IsNullOrEmpty(e.Extra)).Distinct()
                           .Select(e => (e.Pid, Parts: e.Extra.Split(new[] { "; " }, StringSplitOptions.None))).ToList();
            var res = new List<string>();
            for (int i = 0; i < ex.Count; i++)
                foreach (var p in ex[i].Parts)
                {
                    bool dup = false;
                    for (int j = 0; j < ex.Count && !dup; j++)
                        if (j != i)
                            dup = ex[j].Parts.Any(q => (j < i && string.Equals(q, p, StringComparison.OrdinalIgnoreCase))
                                                       || (ex[j].Pid == ex[i].Pid && q.EndsWith(", " + p, StringComparison.OrdinalIgnoreCase)));
                    if (!dup) res.Add(p);
                }
            return res;
        }

        /// <summary>Sub-lines with an address: a download's URL, the page it was started from, the referrer.</summary>
        static readonly string[] UrlKeys = { "from", "page", "referrer" };

        /// <summary>A URL without scheme, query and fragment, lowercased: the browser's "host/path" and the Zone.Identifier's full URL match.</summary>
        static string UrlKey(string u)
        {
            var s = Regex.Replace(u ?? "", @"^[a-z][a-z0-9+.-]*://", "", RegexOptions.IgnoreCase);
            int q = s.IndexOfAny(new[] { '?', '#' });
            return (q >= 0 ? s.Substring(0, q) : s).TrimEnd('/').ToLowerInvariant();
        }

        /// <summary>
        /// (pure) The sub-lines of merged events, in order, each once. An address is written once: from, page, referrer in this order,
        /// one of them left out when an earlier one has the same address (the browser's "host/path" before the Zone.Identifier's full
        /// URL, a page or referrer that is the download URL itself, a referrer that is the page).
        /// </summary>
        internal static List<(string Key, string Value)> MergeMore(IEnumerable<(string Key, string Value)> more)
        {
            var all = more.Distinct().ToList();
            var kept = new List<(string Key, string Value)>();
            foreach (var k in UrlKeys)
                foreach (var m in all.Where(m => m.Key == k).OrderBy(m => (m.Value ?? "").Contains("://") ? 1 : 0))
                    if (!kept.Any(x => UrlKey(x.Value) == UrlKey(m.Value))) kept.Add(m);
            var res = new List<(string Key, string Value)>();
            bool placed = false;
            foreach (var m in all)
            {
                if (!UrlKeys.Contains(m.Key)) res.Add(m);
                else if (!placed) { res.AddRange(kept); placed = true; }
            }
            return res;
        }

        /// <summary>
        /// Sub-lines the SUMMARY writes under a line: a download's addresses, a Defender detection's items, the first folder of a drop
        /// folder's group, and the ShimCache time of a copied file.
        /// </summary>
        internal static readonly HashSet<string> SummaryKeys = new HashSet<string> { "from", "page", "referrer", "file", "process", "resource", "group", "shimcache", "dll", "command", "content", "urls", "program", "then", "near" };

        /// <summary>
        /// (pure) The events the timeline writes: a folded one (TEvent.Folded) only when it has a flag or a known family, or when
        /// another source saw the same file within 2 minutes (its line then also says that the file was deleted). A flag that a whole
        /// folder got (a Defender exclusion, a known malware's folder) on more than FoldedPer folded files of it is one line, the
        /// first file's; files Defender detected keep their own.
        /// </summary>
        internal static List<TEvent> Unfolded(IEnumerable<TEvent> events)
        {
            var all = events.ToList();
            if (!all.Any(e => e.Folded)) return all;
            var folded = new HashSet<string>(all.Where(e => e.Folded && e.Path != null).Select(e => e.Path), Util.IC);
            var others = all.Where(e => !e.Folded && e.Src != "USN" && e.Path != null && folded.Contains(e.Path)).ToLookup(e => e.Path, e => e.T, Util.IC);
            bool Seen(TEvent e) => e.Path != null && others[e.Path].Any(t => (t - e.T).Duration() <= TimeSpan.FromMinutes(2));
            bool Flagged(TEvent e) => (e.Flags != null && e.Flags.Count > 0) || e.Known != null;
            var first = new Dictionary<TEvent, TEvent>(); var rest = new HashSet<TEvent>();
            foreach (var g in all.Where(e => e.Folded && e.Path != null && Flagged(e) && !Seen(e) && e.Flags?.Contains(Security.DetectedFlag) != true)
                                 .GroupBy(e => string.Join("|", Timestomp.GoneFolder(e.Path).ToLowerInvariant(), string.Join(" ", e.Flags ?? new List<string>()), e.Known)))
            {
                var l = g.OrderBy(e => e.T).ToList();
                if (l.Count <= FoldedPer) continue;
                var f = l[0];
                first[f] = new TEvent { T = f.T, Src = f.Src, Path = f.Path, Flags = f.Flags, Known = f.Known, NoHash = f.NoHash, More = f.More, Folded = true,
                                        Extra = f.Extra + $"; +{l.Count - 1} more files of this folder with the same flags, created and deleted again" };
                rest.UnionWith(l.Skip(1));
            }
            return all.Where(e => !e.Folded || ((Flagged(e) || Seen(e)) && !rest.Contains(e))).Select(e => first.TryGetValue(e, out var one) ? one : e).ToList();
        }

        /// <summary>More folded files of a folder with the same flags than this are one timeline line (Unfolded).</summary>
        const int FoldedPer = 4;

        /// <summary>
        /// (pure) A deletion (USN) of another file than the one a merged line shows: "deleted 10:26:49" would read as this file's, before it
        /// was created. It is on the other file's path: sub-line instead (DeletedNote).
        /// </summary>
        internal static bool OtherDeleted(TEvent e, string shown) => e.Src == "USN" && !string.Equals(e.Path, shown, StringComparison.OrdinalIgnoreCase);

        /// <summary>(pure) "; deleted ... (change journal)" for a path: sub-line, from the file's newest deletion; "" without one.</summary>
        internal static string DeletedNote(IEnumerable<TEvent> file) =>
            file.Where(e => e.Src == "USN" && !string.IsNullOrEmpty(e.Extra)).OrderBy(e => e.T).LastOrDefault() is TEvent d ? "; " + d.Extra : "";

        static Log Timeline(Ctx c, out List<Row> result)
        {
            var rows = new List<Row>();
            var signedHidden = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
            int defUpdates = 0;
            int Order(string t) { for (int i = 0; i < Tags.Length; i++) if (Tags[i].Tag == t) return i; return 99; }
            // whitelist: a file validly signed by a well-known publisher, without flags, is counted instead of listed
            // (a deleted file: its signed newer version next to it, see Ctx.Replacement)
            string SignedBy(string path)
            {
                if (!Rules.Whitelist || !Signature.Applies(path) || Rules.Strong(Rules.Flags(path)).Count > 0 || Rules.Lol.IsMatch(path)
                    || Rules.Interpreter.IsMatch(path) || Rules.DropLocation(path) || Names.RandomFolder(path) || c.RuntimeLaunchers.Contains(c.RealCase(path))
                    || c.LolbinCopy(path) != null) return null;   // a LOLBin copy (also a validly signed, renamed one) is never hidden
                var real = c.RealCase(path);
                if (!File.Exists(real)) real = c.Replacement(real);
                if (real == null) return null;
                var sg = Signature.Check(real);
                var who = (sg.Signer ?? "").Replace(" (catalog)", "").Replace(" (package)", "");
                return sg.Valid && Rules.TrustedSigners.Contains(who) ? who : null;
            }
            // one group per file; files in folders that differ only in numbers (version folders, timestamped or random temp folders)
            // are one group too, so a test harness or an auto-updater does not fill the timeline
            foreach (var g in Unfolded(c.Events).Where(e => e.Path != null).GroupBy(e => Shape(e.Path), Util.IC))
            {
                // same file within 2 minutes = one line (one program start, seen by several sources)
                var cl = Lines(g);
                var paths = g.Select(e => e.Path).Distinct(Util.IC).ToList();
                // the same file again and again (python.exe, an updater): keep the first and the last time in the window,
                // and a flagged one with flags not kept yet (Kept); the last line says how many are left out
                int dropped = 0;
                if (cl.Count > 2)
                {
                    var keep = Kept(cl);
                    dropped = cl.Count - keep.Count;
                    cl = keep;
                }
                var first = cl[0].Min(e => e.T);
                if (!cl.Any(x => x.Any(e => e.Flags != null && e.Flags.Count > 0)))
                {
                    if (Rules.Whitelist && paths.All(Rules.DefenderUpdate) && paths.All(p => Rules.Flags(p).Count == 0)) { defUpdates += cl.Count + dropped; continue; }
                    var who = paths.Select(SignedBy).ToList();
                    if (who.All(w => w != null)) { var k = who[0]; signedHidden[k] = (signedHidden.TryGetValue(k, out var n) ? n : 0) + cl.Count + dropped; continue; }
                }
                foreach (var x in cl)
                {
                    var path = x.OrderByDescending(e => e.T).First().Path;
                    var ex = MergeDetails(x.Where(e => !OtherDeleted(e, path)).Select(e => (e.Pid, e.Extra)));
                    ex.InsertRange(0, x.Where(e => e.Known != null).Select(e => e.Known).Distinct());   // the family first
                    if (c.LolbinCopy(path) is string copy) ex.Add(copy);
                    if (TimeMeaning(x.Select(e => e.Src)) is string tm) ex.Add(tm);   // last, so the other details keep their place
                    bool last = x == cl[cl.Count - 1];
                    if (dropped > 0 && last)
                        // several folders: their path: sub-lines below carry the times
                        ex.Add(paths.Count > 1 ? $"+{dropped} more times in between (all paths below)" : $"+{dropped} more times since {first.ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture)}");
                    var f = c.F(path, !x.All(e => e.NoHash));
                    var row = new Row
                    {
                        T = LineTime(x), Src = string.Join(" ", x.Select(e => e.Src).Distinct().OrderBy(Order)), Status = f.Status, Obj = f.Path, Files = paths,
                        Details = string.Join("; ", ex), Flags = c.WithLolbinCopy(path, Rules.Flags(path).Concat(x.Where(e => e.Flags != null).SelectMany(e => e.Flags))).Distinct().ToList(),
                        // sub-lines of file events too (script files of a runtime launcher, ...)
                        More = MergeMore(x.Where(e => e.More != null).SelectMany(e => e.More)),
                    };
                    if (row.More.Count == 0) row.More = null;
                    // grouped lines: every real path with its own times, so nothing has to be guessed for removal
                    if (paths.Count > 1 && last)
                        foreach (var pg in g.GroupBy(e => e.Path, Util.IC).OrderBy(pg => pg.Max(e => e.T)))
                        {
                            var pf = c.F(pg.Key, !pg.All(e => e.NoHash));
                            var times = pg.Select(e => e.T).Distinct().Count();
                            row.Paths.Add(Log.Item(pf.Path, pf.Status, $"{Log.T(pg.Max(e => e.T))}" + (times > 1 ? $", first {Log.T(pg.Min(e => e.T))}, {times} times" : "") + DeletedNote(pg),
                                                   Rules.FlagCol(Rules.Flags(pg.Key))));
                        }
                    rows.Add(row);
                }
            }
            foreach (var e in c.Events.Where(e => e.Path == null))
                rows.Add(new Row { T = e.T, Src = e.Src, Status = "-", Obj = e.Text, Flags = e.Flags ?? new List<string>(), More = e.More, Aggr = e.Aggr,
                                   Details = string.Join("; ", new[] { e.Extra, TimeMeaning(new[] { e.Src }) }.Where(s => !string.IsNullOrEmpty(s))) });
            rows = rows.OrderBy(x => x.T).ToList();   // oldest first: read it like a story

            var log = new Log();
            log.Heading($"TIMELINE - last {c.Opt.Days} days, oldest first");
            log.Comment("Sources [PF AM ...], status [gone ...] and flags <==== !...: see LEGEND at the end of the log.");
            log.Comment("A file seen by several sources within 2 minutes is one line. A file seen many times: the first and the last time.");
            // one comment per hidden kind (one line would be too long)
            var hiddenParts = new List<string>();
            if (defUpdates > 0) hiddenParts.Add($"{Util.Plural(defUpdates, "run", "runs")} of Defender update packages (AM_Delta_Patch_*.exe)");
            if (signedHidden.Count > 0)
                hiddenParts.Add($"{Util.Plural(signedHidden.Values.Sum(), "run", "runs")} of files validly signed by well-known publishers, without flags: " +
                                string.Join(", ", signedHidden.OrderByDescending(kv => kv.Value).Select(kv => $"{kv.Key} {kv.Value}")));
            for (int i = 0; i < hiddenParts.Count; i++)
                log.Comment((i == 0 ? "Hidden (-nowhitelist lists them): " : "") + hiddenParts[i] + ".");   // each comment line a whole sentence
            var t = new Table("@time", "[sources", "*file or event", "!status", "=details", "<flags");
            if (Aggr.On) TimelineAggr(c, rows);
            foreach (var r in rows)
            {
                t.Add(Log.T(r.T), r.Src, r.Obj, r.Status, r.Details, Rules.FlagCol(r.Flags));
                t.Aggr(r.Aggr);
                foreach (var p in r.Paths) t.More("path", p);
                if (r.More != null) foreach (var m in r.More) t.More(m.Key, m.Value);
            }
            t.WriteTo(log);
            result = rows;
            return log;
        }

        /// <summary>A NEW burst's app folder: two levels below AppData or ProgramData (deeper than a drop location), else null.</summary>
        static readonly Regex BurstRootRx = new Regex(@"^[A-Z]:\\(USERS\\[^\\]+\\APPDATA\\(LOCAL|ROAMING|LOCALLOW)|PROGRAMDATA)\\[^\\]+\\[^\\]+\\", Util.RX);
        internal const int BurstMin = 5;
        internal static readonly TimeSpan BurstSpan = TimeSpan.FromMinutes(10);

        /// <summary>
        /// (pure) The groups of a list of (time, key) that are bursts: BurstMin or more within BurstSpan of the group's first, per key.
        /// Returns the indexes in bursts.
        /// </summary>
        internal static HashSet<int> Bursts(IList<(DateTime T, string Key)> items)
        {
            var res = new HashSet<int>();
            foreach (var g in items.Select((x, i) => (x.T, x.Key, I: i)).Where(x => x.Key != null).GroupBy(x => x.Key, Util.IC))
            {
                var l = g.OrderBy(x => x.T).ToList();
                for (int i = 0; i < l.Count;)
                {
                    int j = i;
                    while (j + 1 < l.Count && l[j + 1].T - l[i].T <= BurstSpan) j++;
                    if (j - i + 1 >= BurstMin) for (int k = i; k <= j; k++) res.Add(l[k].I);
                    i = j + 1;
                }
            }
            return res;
        }

        /// <summary>
        /// Late whitelist (Aggr) on timeline lines without flags: files in updater staging folders (Rules.InUpdaterStaging), and
        /// bursts of new executables an app updater writes: BurstMin or more NEW-only lines within BurstSpan in one app folder two levels
        /// below AppData / ProgramData (no drop location, no random-named folder), each validly signed by the same signer, without
        /// details (no zone, no download). Text events bring their reason along (TEvent.Aggr).
        /// </summary>
        static void TimelineAggr(Ctx c, List<Row> rows)
        {
            bool Plain(Row r) => r.Aggr == null && r.Files != null && r.Files.Count > 0 && Aggr.Harmless(r.Flags);
            foreach (var r in rows.Where(Plain))
                if (r.Files.All(Aggr.Staging)) r.Aggr = "files in updater staging folders";
            string Key(Row r)
            {
                if (!Plain(r) || r.Src != "NEW" || r.Files.Count != 1 || !string.IsNullOrEmpty(r.Details) || (r.More != null && r.More.Count > 0)
                    || !(string.IsNullOrEmpty(r.Status) || r.Status == "-")) return null;
                var p = r.Files[0];
                var m = BurstRootRx.Match(p);
                if (!m.Success || Rules.DropLocation(p) || Names.RandomFolder(p) || !Signature.Applies(p)) return null;
                try
                {
                    var real = c.RealCase(p);
                    if (!File.Exists(real)) return null;
                    var sg = Signature.Check(real);
                    return sg.Valid ? m.Value + "|" + (sg.Signer ?? "").Replace(" (catalog)", "") : null;
                }
                catch { return null; }
            }
            var keys = rows.Select(r => (r.T, Key(r))).ToList();
            foreach (var i in Bursts(keys)) rows[i].Aggr = "new validly signed files of an app update (5+ in one app folder within 10 minutes, one signer)";
        }

        internal static readonly TimeSpan FoldSpan = TimeSpan.FromMinutes(2);

        /// <summary>
        /// (pure) SUMMARY lines of files in one folder that say the same (source, status, details, flags) within FoldSpan of the first:
        /// one line, the first, with "+N more files like it in this folder (see the timeline)". A dropper's folder of eight DLLs with
        /// !motw-removed is one line, not eight. Lines with sub-lines or several paths stay as they are. New rows: the timeline's stay.
        /// </summary>
        internal static List<Row> FoldFolders(List<Row> rows, Func<Row, string> flags)
        {
            var res = new List<Row>();
            var groups = new List<(int At, int More, DateTime First)>();
            var open = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);   // key -> its newest group
            foreach (var r in rows)
            {
                bool foldable = Rules.DrivePath.IsMatch(r.Obj ?? "") && r.Paths.Count == 0 && (r.More == null || r.More.Count == 0) && r.Aggr == null;
                var key = foldable ? string.Join("\n", Util.Folder(r.Obj), r.Src, r.Status, r.Details, flags(r)) : null;
                if (key != null && open.TryGetValue(key, out var gi) && r.T - groups[gi].First <= FoldSpan)
                {
                    groups[gi] = (groups[gi].At, groups[gi].More + 1, groups[gi].First);
                    continue;
                }
                res.Add(r);
                if (key != null) { groups.Add((res.Count - 1, 0, r.T)); open[key] = groups.Count - 1; }
            }
            foreach (var o in groups.Where(o => o.More > 0))
            {
                var r = res[o.At];
                var more = $"+{o.More} more {(o.More == 1 ? "file" : "files")} like it in this folder (see the timeline)";
                res[o.At] = new Row { T = r.T, Src = r.Src, Status = r.Status, Obj = r.Obj, Aggr = r.Aggr, Flags = r.Flags, Files = r.Files, Paths = r.Paths, More = r.More,
                                      Details = string.IsNullOrEmpty(r.Details) ? more : r.Details + "; " + more };
            }
            return res;
        }

        /// <summary>
        /// (pure) SUMMARY timeline lines of one known malware family ("known malware SalatStealer: note"): the first
        /// Autodetect.PerFamily stay, the rest become one finding "Family: N more timeline lines match (see the timeline)" at the
        /// newest folded line's time, like Autodetect's own findings. A family that copies itself under every program's name filled
        /// the SUMMARY with 493 lines. Only a line whose shown flags (shown, default its flags) say nothing strong but !known-malware
        /// folds: one with !defender-detected or !hidden-task too stays, and does not count. Rows in time order; the timeline keeps every
        /// line.
        /// </summary>
        internal static (List<Row> Rows, List<(DateTime T, string Text)> More) FoldKnown(List<Row> rows, Func<Row, List<string>> shown = null)
        {
            shown = shown ?? (r => r.Flags ?? new List<string>());
            const string Known = "known malware ";
            string Key(Row r)
            {
                var d = r.Details ?? "";
                if (!d.StartsWith(Known, StringComparison.Ordinal)) return null;
                if (Rules.Strong(shown(r)).Any(f => f != Autodetect.Flag)) return null;   // more to say than the family
                d = d.Substring(Known.Length);
                int end = d.IndexOfAny(new[] { ':', ';' });
                return (end > 0 ? d.Substring(0, end) : d).Trim();
            }
            var kept = new List<Row>();
            var count = new Dictionary<string, int>(StringComparer.Ordinal);
            var folded = new Dictionary<string, (int N, DateTime Last)>(StringComparer.Ordinal);
            foreach (var r in rows)
            {
                var k = Key(r);
                if (k == null) { kept.Add(r); continue; }
                count[k] = count.TryGetValue(k, out var n) ? n + 1 : 1;
                if (count[k] <= Autodetect.PerFamily) { kept.Add(r); continue; }
                folded[k] = (folded.TryGetValue(k, out var f) ? f.N + 1 : 1, r.T);
            }
            var more = folded.Select(f =>
            {
                var family = f.Key;
                return (f.Value.Last, $"{family}: {f.Value.N} more timeline {(f.Value.N == 1 ? "line matches" : "lines match")} (see the timeline) <==== {Autodetect.Flag}");
            }).ToList();
            return (kept, more);
        }

        internal const string ExclusionText = "Defender exclusion added or changed: ";
        internal const string ExclusionsText = "Defender exclusions added or changed: ";

        static readonly Regex ExclusionValue = new Regex(
            @"^(?:HKLM|HKEY_LOCAL_MACHINE)\\SOFTWARE\\(Policies\\)?Microsoft\\Windows Defender\\Exclusions\\(\w+)\\(.+?)(?: = [^\\]*)?$", Util.RX);

        /// <summary>
        /// (pure) SUMMARY lines of Defender exclusions added for one item within FoldSpan of the first: malware excludes its payload as a
        /// path, as a process by path and by name, and again through the policy key, 4 to 6 lines per payload. One line, the first:
        /// "Defender exclusions added or changed: C:\x\a.exe (Paths, Processes, Processes by name, Paths (policy))". The item is the full
        /// path when one line has it (a name-only Processes line joins the path with its name). Rows in time order; the timeline keeps
        /// every line.
        /// </summary>
        internal static List<Row> FoldExclusions(List<Row> rows)
        {
            var res = new List<Row>();
            var groups = new List<(int At, DateTime First, string Full, string Leaf, List<string> Kinds, List<string> Flags, int N)>();
            foreach (var r in rows)
            {
                var m = r.Src == "DEF" && (r.Obj ?? "").StartsWith(ExclusionText, StringComparison.Ordinal)
                    ? ExclusionValue.Match(r.Obj.Substring(ExclusionText.Length)) : null;
                if (m == null || !m.Success) { res.Add(r); continue; }
                var value = m.Groups[3].Value.Trim().TrimEnd('\\');
                bool named = value.IndexOf('\\') < 0;
                var leaf = Util.Leaf(value);
                var kind = m.Groups[2].Value + (named ? " by name" : "") + (m.Groups[1].Success ? " (policy)" : "");
                int gi = groups.FindLastIndex(g => r.T - g.First <= FoldSpan
                    && (named ? g.Leaf.Equals(leaf, StringComparison.OrdinalIgnoreCase)
                              : (g.Full != null ? g.Full.Equals(value, StringComparison.OrdinalIgnoreCase) : g.Leaf.Equals(leaf, StringComparison.OrdinalIgnoreCase))));
                if (gi >= 0)
                {
                    var g = groups[gi];
                    if (!g.Kinds.Contains(kind)) g.Kinds.Add(kind);
                    g.Flags.AddRange(r.Flags ?? new List<string>());
                    groups[gi] = (g.At, g.First, g.Full ?? (named ? null : value), g.Leaf, g.Kinds, g.Flags, g.N + 1);
                    continue;
                }
                res.Add(r);
                groups.Add((res.Count - 1, r.T, named ? null : value, leaf, new List<string> { kind }, new List<string>(r.Flags ?? new List<string>()), 1));
            }
            foreach (var g in groups.Where(g => g.N > 1))   // the same kind again too: its flags are on the one line
            {
                var r = res[g.At];
                res[g.At] = new Row { T = r.T, Src = r.Src, Status = r.Status, Aggr = r.Aggr, Files = r.Files, Paths = r.Paths, More = r.More, Details = r.Details,
                                      Obj = $"{ExclusionsText}{g.Full ?? g.Leaf} ({string.Join(", ", g.Kinds)})",
                                      Flags = g.Flags.Distinct().ToList() };
            }
            return res;
        }

        const string InstallText = "service installed: ";
        internal static readonly TimeSpan InstallBurst = TimeSpan.FromMinutes(10);

        /// <summary>
        /// (pure) SUMMARY lines of services installed within InstallBurst of the first, with nothing but the context flag !new-service (a
        /// security product installs a dozen drivers): one line, the first, with "+N more services installed within 10 minutes (see
        /// PERSISTENCE): a, b, c, ...". A line with any other flag stays on its own.
        /// </summary>
        internal static List<(DateTime? T, string[] Fields, List<(string Key, string Value)> More)> FoldInstalls(
            List<(DateTime? T, string[] Fields, List<(string Key, string Value)> More)> findings)
        {
            bool Plain((DateTime? T, string[] Fields, List<(string Key, string Value)> More) f) =>
                f.T.HasValue && (f.Fields[2] ?? "").StartsWith(InstallText, StringComparison.Ordinal) && f.Fields[5] == "!new-service";
            var res = new List<(DateTime? T, string[] Fields, List<(string Key, string Value)> More)>();
            (int At, DateTime First, List<string> Names) open = (-1, DateTime.MinValue, null);
            var groups = new List<(int At, List<string> Names)>();
            foreach (var f in findings.Select((f, i) => (f, i)).OrderBy(x => Plain(x.f) ? 0 : 1).ThenBy(x => x.f.T ?? DateTime.MaxValue).ThenBy(x => x.i).Select(x => x.f))
            {
                if (Plain(f) && open.Names != null && f.T.Value - open.First <= InstallBurst)
                {
                    var name = f.Fields[2].Substring(InstallText.Length);
                    int colon = name.IndexOf(": ", StringComparison.Ordinal);
                    open.Names.Add(colon > 0 ? name.Substring(0, colon) : name);
                    continue;
                }
                res.Add(f);
                if (Plain(f)) { open = (res.Count - 1, f.T.Value, new List<string>()); groups.Add((open.At, open.Names)); }
                else open = (-1, DateTime.MinValue, null);
            }
            foreach (var g in groups.Where(g => g.Names.Count > 0))
            {
                var f = res[g.At];
                var fields = (string[])f.Fields.Clone();
                var names = string.Join(", ", g.Names.Take(3)) + (g.Names.Count > 3 ? ", ..." : "");
                fields[2] += (fields[2].Contains(" => ") ? "; " : " => ") +
                             $"+{g.Names.Count} more {(g.Names.Count == 1 ? "service" : "services")} installed within {InstallBurst.TotalMinutes:0} minutes (see PERSISTENCE): {names}";
                res[g.At] = (f.T, fields, f.More);
            }
            return res;
        }

        const string SideloadText = "DLL side-loading: ";

        /// <summary>
        /// (pure) SUMMARY side-loading findings of several programs that load the same DLLs (one version.dll in Downloads next to ten
        /// signed installers): one line, the first program's, with "+N more programs side-load it: a.exe, b.exe, ..." (at most 3 named).
        /// Fields: time, module, text, status, details, flags; More: the dll: sub-lines that say which DLLs.
        /// </summary>
        internal static List<(DateTime? T, string[] Fields, List<(string Key, string Value)> More)> FoldSideloads(
            List<(DateTime? T, string[] Fields, List<(string Key, string Value)> More)> findings)
        {
            string Key((DateTime? T, string[] Fields, List<(string Key, string Value)> More) f) =>
                (f.Fields[2] ?? "").StartsWith(SideloadText, StringComparison.Ordinal) && f.More != null && f.More.Any(m => m.Key == "dll")
                    ? f.Fields[1] + "\n" + string.Join("\n", f.More.Where(m => m.Key == "dll").Select(m => m.Value).OrderBy(v => v, StringComparer.OrdinalIgnoreCase))
                    : null;
            var res = new List<(DateTime? T, string[] Fields, List<(string Key, string Value)> More)>();
            var first = new Dictionary<string, (int At, List<string> Hosts)>(StringComparer.OrdinalIgnoreCase);
            foreach (var f in findings)
            {
                var k = Key(f);
                if (k != null && first.TryGetValue(k, out var g))
                {
                    // the program: "DLL side-loading: C:\x\a.exe (signed by X) => side-loads ..." -> a.exe
                    var host = f.Fields[2].Substring(SideloadText.Length);
                    var ends = new[] { " (signed by ", " [", " => " }.Select(s => host.IndexOf(s, StringComparison.Ordinal)).Where(i => i > 0).ToList();
                    host = ends.Count > 0 ? host.Substring(0, ends.Min()) : host;
                    g.Hosts.Add(Util.Leaf(host));
                    continue;
                }
                res.Add(f);
                if (k != null) first[k] = (res.Count - 1, new List<string>());
            }
            foreach (var g in first.Values.Where(g => g.Hosts.Count > 0))
            {
                var f = res[g.At];
                var fields = (string[])f.Fields.Clone();
                var names = string.Join(", ", g.Hosts.Distinct(StringComparer.OrdinalIgnoreCase).Take(3)) + (g.Hosts.Count > 3 ? ", ..." : "");
                fields[2] += $"; +{g.Hosts.Count} more {(g.Hosts.Count == 1 ? "program side-loads" : "programs side-load")} it: {names}";
                res[g.At] = (f.T, fields, f.More);
            }
            return res;
        }

        /// <summary>
        /// (pure) A jump list or ShellBags line flagged only for a folder with an invisible name on another drive (Rules.BlankFolder): it
        /// has no SUMMARY line of its own, Downloads writes one per folder.
        /// </summary>
        internal static bool BlankFolderOnly(Row r)
        {
            var src = (r.Src ?? "").Split(' ');
            var strong = Rules.Strong(r.Flags);
            return src.All(x => x == "JMP" || x == "BAG" || x == "OPN") && (src.Contains("JMP") || src.Contains("BAG"))
                   && strong.Count > 0 && strong.All(f => f == Modules.Usb.WormFlag);
        }

        static void Summary(Ctx c, Log log, List<Row> rows)
        {
            log.W();
            log.Heading("SUMMARY - flagged items; details in the sections below");
            log.Comment("time = when it happened, except: ShimCache = the file's modification time (a copied file keeps its old time; a copy seen otherwise has it as a shimcache: detail), Amcache = when Windows wrote the entry.");
            log.Comment("Also not when it happened: Run keys and services = when the key was last changed, tasks and Startup items = file created, log and config files = file last written.");
            // hints (Rules.Hints) count only with a strong flag on the same line or in the same folder
            var strongFolders = new HashSet<string>(rows.Where(r => Rules.Strong(r.Flags).Count > 0 && Rules.DrivePath.IsMatch(r.Obj ?? ""))
                                                        .Select(r => Util.Folder(r.Obj)), Util.IC);
            List<string> Shown(Row r)
            {
                var strong = Rules.Strong(r.Flags);
                bool hints = strong.Count > 0 || (Rules.DrivePath.IsMatch(r.Obj ?? "") && strongFolders.Contains(Util.Folder(r.Obj)));
                return hints ? strong.Concat(Rules.HintsOf(r.Flags)).ToList() : strong;
            }
            var (flagged, knownMore) = FoldKnown(FoldFolders(FoldExclusions(rows.Where(r => Shown(r).Count > 0 && !BlankFolderOnly(r)).ToList()), r => string.Join(" ", Shown(r))), Shown);
            var lolbins = rows.Where(r => r.Flags.Contains("!lolbin") && Rules.DrivePath.IsMatch(r.Obj ?? "")).Select(r => Util.Leaf(r.Obj)).Distinct(Util.IC).ToList();
            var t = new Table("@time", "[from", "*item", "!status", "=details", "<flags");
            // sorted by time, oldest first; findings without a time (signatures, Run dialog, ...) at the end, in module order
            List<(string Key, string Value)> NoMore = null;
            // the same finding again and again (a service a security product reinstalls, one Defender threat detected many times): one
            // line at its newest time, "+N more times since <first>" like the timeline's lines
            // only findings with a reason the reader can see: a strong flag (FindingFlags, or written after "<====" in the text, as
            // Autodetect and USB DRIVES do). Without one (a remote access tool's folder, an account created, a big upload) the item is in
            // its section only; a flag that is quiet (!lolbin) or a hint is no reason on its own.
            bool Flagged((DateTime? T, string Module, string Text) f)
            {
                var fl = c.FindingFlags.TryGetValue(f.Module + "\n" + f.Text, out var ff) ? ff : new List<string>();
                int cut = (f.Text ?? "").IndexOf(" <==== ", StringComparison.Ordinal);
                if (cut >= 0) fl = fl.Concat(f.Text.Substring(cut + 7).Split(new[] { ' ' }, StringSplitOptions.RemoveEmptyEntries)).ToList();
                // evidence (a strong flag) or context (an info flag: a remote access tool, an account created, ...); same list, by time
                return Rules.Strong(fl).Count > 0 || fl.Any(Rules.Info.Contains);
            }
            var findings = c.Findings.Where(Flagged).GroupBy(f => (f.Module, f.Text)).Select(g =>
            {
                var times = g.Where(f => f.T.HasValue).Select(f => f.T.Value).Distinct().OrderBy(x => x).ToList();
                var f0 = g.First();
                var text = Repeated(f0.Text, times);
                return (T: times.Count > 0 ? times[times.Count - 1] : f0.T, Fields: new[] { Log.T(times.Count > 0 ? times[times.Count - 1] : f0.T), f0.Module, text, null, null,
                                                     c.FindingFlags.TryGetValue(f0.Module + "\n" + f0.Text, out var ff) ? Rules.FlagCol(ff) : null },
                        More: c.FindingMore.TryGetValue(f0.Text ?? "", out var fm) ? fm : NoMore);
            }).ToList();
            findings = FoldInstalls(FoldSideloads(findings));
            findings.AddRange(knownMore.Select(k => (T: (DateTime?)k.T, Fields: new[] { Log.T(k.T), "Autodetect", k.Text, null, null, null }, More: NoMore)));
            var items = flagged.Select(r => (T: (DateTime?)r.T, Fields: new[] { Log.T(r.T), "timeline " + r.Src, r.Obj, r.Status, r.Details, Rules.FlagCol(Shown(r)) }, More: r.More))
                .Concat(findings)
                .Select((x, i) => (x.T, x.Fields, x.More, I: i))
                .OrderBy(x => x.T.HasValue ? 0 : 1).ThenBy(x => x.T ?? DateTime.MaxValue).ThenBy(x => x.I);
            foreach (var x in items)
            {
                t.Add(x.Fields);
                // a download's addresses and a Defender detection's items: the line itself does not have them
                if (x.More != null) foreach (var m in x.More.Where(m => SummaryKeys.Contains(m.Key))) t.More(m.Key, m.Value);
            }
            t.WriteTo(log, "nothing flagged");
            if (lolbins.Count > 0) log.Wrap("LOLBins run in the last " + c.Opt.Days + " days (normal on many PCs, see the timeline): ", lolbins);
        }

        /// <summary>
        /// (pure) A SUMMARY finding's text for the times it happened (oldest first): itself for one time, else with "+N more times
        /// since &lt;first&gt;" added as its last detail ("item => details; +N more ..." or "item => +N more ...").
        /// </summary>
        internal static string Repeated(string text, IList<DateTime> times)
        {
            if (times == null || times.Count < 2) return text;
            var more = $"+{times.Count - 1} more times since {times[0]:yyyy-MM-dd HH:mm}";
            text = text ?? "";
            // flags written in the text (Autodetect: "... <==== !known-malware") stay at its end
            int cut = text.IndexOf(" <==== ", StringComparison.Ordinal);
            var head = cut >= 0 ? text.Substring(0, cut) : text;
            var tail = cut >= 0 ? text.Substring(cut) : "";
            return (head.Contains(" => ") ? head + "; " + more : head + " => " + more) + tail;
        }

        /// <summary>
        /// (pure) The three parts of a FILES entry: the signature for the line ("valid; signer X; note Z", without the thumbprint), the
        /// file: sub-line ("md5 M; size N; created T; modified T; amcache sha1 S") and the version: sub-line (the version resource,
        /// then "thumbprint T"). Missing values are left out; a part without any value is null.
        /// </summary>
        internal static (string Signature, string File, string Version) FileParts(string signature, string version, string amSha1, string md5, string size,
                                                                                    string created, string modified)
        {
            string Join(IEnumerable<string> parts) { var l = parts.Where(p => !string.IsNullOrEmpty(p)).ToList(); return l.Count > 0 ? string.Join("; ", l) : null; }
            string L(string name, string value) => string.IsNullOrEmpty(value) || value == "-" ? null : name + " " + value;
            var sigParts = (signature ?? "").Split(new[] { "; " }, StringSplitOptions.RemoveEmptyEntries).ToList();
            var thumb = sigParts.FirstOrDefault(p => p.StartsWith("thumbprint ", StringComparison.Ordinal));
            var file = Join(new[] { L("md5", md5), L("size", size), L("created", created), L("modified", modified), L("amcache sha1", amSha1) });
            var ver = Join(new[] { version == "none" ? null : version, thumb });
            return (Join(sigParts.Where(p => p != thumb)), file, ver);
        }

        // where a path in a line can end: the path is followed by " [status]", " => ", ",", ")", ... or the end of the line
        static readonly HashSet<char> PathEnd = new HashSet<char> { ' ', ',', ';', ')', ']', '"', '\'', '|', '<', '>', '\t' };

        /// <summary>
        /// (pure) The keys (FILES paths) the lines name: the full path in a line (case-insensitive), or - for grouped lines
        /// ("folder\ => 14 new files" with "files: a.exe, b.exe" sub-lines) - the folder on its own (followed by a blank, ",", ...)
        /// and the file name in the same item (its line and its indented sub-lines). A bare name elsewhere ("parent services.exe")
        /// does not count.
        /// </summary>
        internal static HashSet<string> ShownFiles(IEnumerable<string> lines, IEnumerable<string> keys)
        {
            var want = new HashSet<string>(keys, Util.IC);
            var byFolder = new Dictionary<string, List<string>>(Util.IC);
            foreach (var k in want)
            {
                int i = k.LastIndexOf('\\');
                if (i < 2 || i == k.Length - 1) continue;
                var f = k.Substring(0, i + 1);
                if (!byFolder.TryGetValue(f, out var l)) byFolder[f] = l = new List<string>();
                l.Add(k);
            }
            var shown = new HashSet<string>(Util.IC);
            var folders = new HashSet<string>(Util.IC);
            var block = new StringBuilder();
            void Flush()
            {
                if (folders.Count > 0)
                {
                    var text = block.ToString();
                    foreach (var f in folders)
                        foreach (var k in byFolder[f])
                            if (!shown.Contains(k) && NamedIn(text, k.Substring(f.Length))) shown.Add(k);
                }
                folders.Clear(); block.Clear();
            }
            foreach (var line in lines)
            {
                if (line == null) continue;
                if (!line.StartsWith(" ", StringComparison.Ordinal)) Flush();   // a new item: its sub-lines are indented
                block.Append(line).Append('\n');
                for (int s = line.IndexOf(":\\", StringComparison.Ordinal); s >= 1; s = line.IndexOf(":\\", s + 2, StringComparison.Ordinal))
                {
                    int st = s - 1;
                    if (!char.IsLetter(line[st]) || (st > 0 && char.IsLetterOrDigit(line[st - 1]))) continue;
                    // every place the path can end: paths hold blanks and parens ("Program Files (x86)")
                    for (int e = s + 2; e <= line.Length; e++)
                    {
                        if (e < line.Length && !PathEnd.Contains(line[e])) continue;
                        var cand = line.Substring(st, e - st);
                        if (want.Contains(cand)) shown.Add(cand);
                        else if (cand.EndsWith("\\", StringComparison.Ordinal) && byFolder.ContainsKey(cand)) folders.Add(cand);
                    }
                }
            }
            Flush();
            return shown;
        }

        /// <summary>The file name as a whole word of an item's text (after a blank, ",", ":", "\" or "(", before a blank, ",", ";", ")" or "]").</summary>
        static bool NamedIn(string text, string name)
        {
            for (int i = text.IndexOf(name, StringComparison.OrdinalIgnoreCase); i >= 0; i = text.IndexOf(name, i + 1, StringComparison.OrdinalIgnoreCase))
            {
                int e = i + name.Length;
                bool before = i == 0 || " ,:\\(\n\t".IndexOf(text[i - 1]) >= 0;
                bool after = e == text.Length || " ,;)]\n\t".IndexOf(text[e]) >= 0;
                if (before && after) return true;
            }
            return false;
        }

        /// <summary>
        /// (pure) The FILES keys to list, sorted, and how many the whitelist leaves out: a validly signed file no section shows (the
        /// programs of the services and drivers Persistence hides, ...). Anything else - unsigned, a bad signature, no access, not an
        /// executable - stays listed. signer(key) = the signature description ("valid; signer X; ..."), null if none.
        /// </summary>
        internal static (List<string> Keep, int Hidden) FilesToList(IEnumerable<string> keys, Func<string, string> signer, ISet<string> shown, bool whitelist)
        {
            var keep = new List<string>(); int hidden = 0;
            foreach (var k in keys.Distinct(StringComparer.OrdinalIgnoreCase).OrderBy(k => k, StringComparer.OrdinalIgnoreCase))
            {
                var sg = signer(k);
                bool valid = sg != null && (sg == "valid" || sg.StartsWith("valid;", StringComparison.Ordinal));
                if (whitelist && valid && !shown.Contains(k)) { hidden++; continue; }
                keep.Add(k);
            }
            return (keep, hidden);
        }

        /// <summary>Media, subtitles and images, and the Recycle Bin's $I index files: their hashes say nothing about malware.</summary>
        static readonly Regex DataFile = new Regex(
            @"\.(MKV|MP4|AVI|MOV|WMV|M4V|WEBM|M2TS|MPG|MPEG|VOB|FLV|MP3|M4A|FLAC|WAV|OGG|OPUS|AAC|WMA|SRT|ASS|SSA|SUB|IDX|VTT|JPG|JPEG|PNG|GIF|BMP|WEBP|HEIC|TIF|TIFF|NEF|CR2)$" +
            @"|\\\$RECYCLE\.BIN\\[^\\]+\\\$I[^\\]+$", Util.RX);

        /// <summary>
        /// (pure) Why the late whitelist leaves a FILES entry out, or null: a file only lines the late whitelist hides name, or a plain
        /// data file. Never a flagged file (path flags, marks such as a Defender detection, LOLBin copy), a random-looking name or
        /// folder, and never a file no line names at all: a module checked it for a reason (random-named files in System32\drivers).
        /// </summary>
        internal static string FileAggr(string key, bool namedByAny, bool namedByUnmarked, bool marked)
        {
            if (marked || Rules.Strong(Rules.Flags(key)).Count > 0 || Names.IsRandom(Util.Leaf(key)) || Names.RandomFolder(key)) return null;
            if (DataFile.IsMatch(key)) return "media, subtitle, image and Recycle Bin index files";
            if (namedByAny && !namedByUnmarked) return "files only hidden lines name";
            return null;
        }

        /// <summary>
        /// (pure) AMCACHE FILES entries in bulk folders, with the reason: a folder with AmcacheBulk or more entries (toolchains such as
        /// msys64, Git\usr\bin, R tools: an inventory of a whole folder) of which no unmarked line names one, none flagged or marked.
        /// </summary>
        internal static Dictionary<string, string> AmcacheBulkFolders(IEnumerable<string> keys, ISet<string> named, Func<string, bool> marked)
        {
            var res = new Dictionary<string, string>(Util.IC);
            foreach (var g in keys.Where(k => k.LastIndexOf('\\') > 2).GroupBy(k => k.Substring(0, k.LastIndexOf('\\') + 1), Util.IC))
            {
                var l = g.ToList();
                if (l.Count < AmcacheBulk || Rules.DropLocation(l[0]) || Names.RandomFolder(l[0])
                    || l.Any(k => named.Contains(k) || marked(k) || Rules.Strong(Rules.Flags(k)).Count > 0)) continue;
                foreach (var k in l) res[k] = "Amcache-only files in " + g.Key;
            }
            return res;
        }

        internal const int AmcacheBulk = 20;

        static void Files(Ctx c, Log log)
        {
            var all = c.Sha256.Keys.Concat(c.Signer.Keys).Concat(c.ToHash.Keys).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
            HashSet<string> shown = null, shownUnmarked = null;
            if (Rules.Whitelist)
            {
                shown = ShownFiles(Aggr.WithoutSentinels(log.Lines), all);
                shownUnmarked = ShownFiles(Aggr.Unmarked(log.Lines), all);   // late whitelist: what stays when marked records go
                // an app execution alias shows the program it starts (its status is that program's)
                foreach (var (alias, target) in c.AliasTargets())
                {
                    if (shown.Contains(alias)) shown.Add(target);
                    if (shownUnmarked.Contains(alias)) shownUnmarked.Add(target);
                }
            }
            var (files, hidden) = FilesToList(all, k => c.Signer.TryGetValue(k, out var s) ? s : null, shown ?? new HashSet<string>(), Rules.Whitelist);
            if (files.Count > 0 || hidden > 0)
            {
                log.W();
                log.Heading($"FILES - {c.Opt.Algo}, signature and version of the files as they are on disk now");
                log.Comment("Three lines per file. The line: hash and signature: valid / invalid / revoked / expired / unsigned, \"(catalog)\" = signed through a Windows catalog; signer; note.");
                log.Comment("file: md5 = MD5 of the file now; size = bytes; created, modified = file times in LOCAL time of this PC (as FRST shows them), not UTC; amcache sha1 = the file when Windows recorded it (differs if replaced since).");
                log.Comment("version: file version, description, product, company, original name; thumbprint = certificate SHA1.");
                if (hidden > 0)
                    log.Comment($"Hidden: {Util.Plural(hidden, "validly signed file", "validly signed files")} no section above shows (Windows drivers and system files, programs of trusted services); -nowhitelist lists them.");
                var t = new Table("*file", ">" + c.Opt.Algo.ToLowerInvariant(), "signature");
                c.HashAll(files);
                foreach (var k in files)
                {
                    c.Sha256.TryGetValue(k, out var h); c.Signer.TryGetValue(k, out var sg); c.Version.TryGetValue(k, out var vi); c.AmSha1.TryGetValue(k, out var am);
                    c.Md5.TryGetValue(k, out var md5); bool meta = c.Meta.TryGetValue(k, out var fm);
                    var (sig, fileLine, versionLine) = FileParts(sg, vi, am?.ToUpperInvariant(), md5, meta ? fm.Size.ToString() : null,
                        meta ? Log.T(Util.FrstLocal(fm.Created, c.LocalOffset)) : null, meta ? Log.T(Util.FrstLocal(fm.Modified, c.LocalOffset)) : null);
                    t.Add(k, h ?? "not hashed", sig);
                    t.More("file", fileLine);
                    t.More("version", versionLine);
                    if (Aggr.On) t.Aggr(FileAggr(k, shown.Contains(k), shownUnmarked.Contains(k), c.MarksOf(k).Count > 0 || c.LolbinCopy(k) != null));
                }
                t.WriteTo(log);
            }
            // not the files the whitelist left out of FILES either: they are known good
            var amOnly = c.AmSha1.Where(kv => !c.Sha256.ContainsKey(kv.Key) && !c.Signer.ContainsKey(kv.Key) && !c.ToHash.ContainsKey(kv.Key)).ToList();
            if (amOnly.Count > 0)
            {
                log.W();
                log.Heading("AMCACHE FILES - SHA1 from Amcache of files not listed above (the file when Windows recorded it)");
                var t = new Table("*file", ">sha1");
                var bulk = Aggr.On ? AmcacheBulkFolders(amOnly.Select(kv => kv.Key), ShownFiles(Aggr.Unmarked(log.Lines), amOnly.Select(kv => kv.Key)),
                                                        k => c.MarksOf(k).Count > 0 || c.LolbinCopy(k) != null)
                                   : new Dictionary<string, string>();
                foreach (var kv in amOnly.OrderBy(kv => kv.Key, StringComparer.OrdinalIgnoreCase))
                {
                    t.Add(kv.Key, kv.Value.ToUpperInvariant());
                    if (bulk.TryGetValue(kv.Key, out var why)) t.Aggr(why);
                }
                t.WriteTo(log);
            }
        }

        /// <summary>Legend: one entry per line. Not item lines: parsers skip this section by its title.</summary>
        internal static void Legend(Log log)
        {
            log.W();
            log.Heading("LEGEND");
            log.W("Sources (timeline, in brackets after the time):");
            // at least two blanks after the longest code: parsers split code and meaning there
            int w = Tags.Max(t => t.Tag.Length) + 2;
            foreach (var t in Tags) log.W("    " + t.Tag.PadRight(w) + t.Meaning);
            log.W();
            log.W("Status (in brackets after a file; no status = the file is there and validly signed or not an executable):");
            foreach (var (k, v) in new[] {
                ("gone", "deleted since"), ("no access", "Spor could not read it"), ("unsigned", "executable without a signature"),
                ("invalid signature", "the signature does not verify (file changed after signing, untrusted root, ...); see FILES"),
                ("revoked signature", "the certificate was revoked or explicitly distrusted (e.g. stolen)"),
                ("expired signature", "the certificate expired and the signature has no timestamp"),
                ("volume not mounted", "the drive is not there now"), ("> N MB, not hashed", "too big for the hash limit") })
                log.W("    " + k.PadRight(20) + v);
            log.W();
            log.W("Flags (after <====):");
            foreach (var f in Rules.FlagLegend)
            {
                int i = f.IndexOf(" = ");
                log.W("    " + (i > 0 ? f.Substring(0, i).PadRight(28) + f.Substring(i + 3) : f));
            }
        }
    }
}
