using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Text.RegularExpressions;

namespace Spor
{
    /// <summary>
    /// New whitelist rules on trial, like -aggressive in 0.10.0 to 0.21.0: a flagged line one of them would hide stays in the log and
    /// ends in Aggr.Mark (" ~"), so uploaded logs show over time whether such a line ever mattered. Nothing is hidden, moved or changed
    /// but for the mark. Runs on the finished lines, after the last Aggr.Finish (which hides what it finds marked), not with
    /// -nowhitelist. Rules: docs/.WHITELISTING.md, "The second trial".
    /// </summary>
    static class Trial
    {
        /// <summary>Rule names as the comment under the SUMMARY lists them, in this order.</summary>
        internal const string TaskLeftover = "windows-task-leftover", DeviceToast = "device-setup-toast", Unpacked = "unpacked-times",
                              KnownRoot = "known-root", RobloxUpload = "roblox-upload", DefenderDriver = "defender-driver";
        static readonly string[] Names = { TaskLeftover, DeviceToast, Unpacked, KnownRoot, RobloxUpload, DefenderDriver };

        /// <summary>The flags a line may have for a rule to mark it. Any other flag, but the quiet !lolbin, keeps it unmarked.</summary>
        static readonly Dictionary<string, string[]> Allowed = new Dictionary<string, string[]>
        {
            { TaskLeftover, new[] { "!task-deleted" } }, { DeviceToast, new[] { "!task-deleted" } }, { Unpacked, new[] { "!timestomped" } },
            { KnownRoot, new[] { "!custom-root", "!new-root" } }, { RobloxUpload, new[] { "!upload" } },
            { DefenderDriver, new[] { "!suspicious-driver", "!new-service" } },
        };

        /// <summary>A flagged record: its first line, taken apart, and the paths in it and its sub-lines.</summary>
        sealed class Item
        {
            public int Line;
            public DateTime T;
            public string Text;          // after the time, without the flags
            public List<string> Flags;
            public List<string> Paths;
        }

        const string FlagSep = " <==== ";
        static readonly Regex Time = new Regex(@"^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d) ", RegexOptions.CultureInvariant);

        // ---- the rules' line forms: SUMMARY, timeline and section lines ----

        const string LeftoverText = "leftover in the registry (no task file, no task data)";
        /// <summary>"[Persistence] task \X: leftover in the registry (...)" (SUMMARY) or "[task] \X" (the section, where only a leftover has no program).</summary>
        static readonly Regex Leftover = new Regex(@"^(?:\[Persistence\] task (\\.+): " + Regex.Escape(LeftoverText) + @"|\[task\] (\\(?:(?! => | \[|[a-z]:\\).)+))$", RegexOptions.CultureInvariant);
        /// <summary>The task a record is about: "[Autodetect] task \X: ...", "[task] \X => ...".</summary>
        static readonly Regex TaskName = new Regex(@"^(?:\[[^\]]+\] )?(?:\[task\]|task) (\\.+?)(?=: | => | \[|$)", RegexOptions.CultureInvariant);
        static readonly Regex Toast = new Regex(@"^\\PostponeDeviceSetupToast_S-1-5-21-\d{1,10}-\d{1,10}-\d{1,10}-\d{1,10}_\d{1,4}$", RegexOptions.CultureInvariant);
        static readonly Regex SetTimes = new Regex(@"^\[(?:timeline )?STP\] ([A-Za-z]:\\.+?)(?: \[[^\]]+\])? => set: ", RegexOptions.CultureInvariant);
        static readonly Regex MoreFiles = new Regex(@"; \+(\d{1,6}) more files? ", RegexOptions.CultureInvariant);
        static readonly Regex Root = new Regex(@"^(?:\[Defender\] root certificate \([^)]*\): |\[[^\]]+\] )(.+) => thumbprint ([0-9A-Fa-f]{40}); valid ", RegexOptions.CultureInvariant);
        /// <summary>Only a file that is gone (or without a status): SRUM lines get !upload when the signature is not valid, so one that is there is no Roblox.</summary>
        static readonly Regex Roblox = new Regex(@"^\[Network\] [a-z]:\\(?:Users\\[^\\]+\\AppData\\Local|Program Files \(x86\))\\Roblox\\Versions\\version-[0-9a-f]{16}\\RobloxPlayerBeta\.exe(?: \[gone\])? sent \d+ bytes ", Util.RX);
        /// <summary>A gone driver of eight random letters whose service has the same name.</summary>
        static readonly Regex RandomDriver = new Regex(
            @"^(?:\[(?:timeline )?SVC\] [a-z]:\\Windows\\System32\\drivers\\(?<n>[a-z]{8})\.sys \[gone\] => service \k<n> installed(?:; service \k<n> \(\w+\) changed)?" +
            @"|\[Persistence\] service (?:installed: )?(?<n>[a-z]{8})(?: \(\w+\))?: [a-z]:\\Windows\\System32\\drivers\\\k<n>\.sys \[gone\]" +
            @"|\[driver\] (?<n>[a-z]{8}) => [a-z]:\\Windows\\System32\\drivers\\\k<n>\.sys \[gone\](?:, start \w+)?)$", Util.RX);
        /// <summary>"Defender action taken: X => action Quarantine": the action is in Windows' language.</summary>
        static readonly Regex Quarantine = new Regex(@"^\[DEF\] Defender action taken: .* => action (?:quarant|cuarent|karant|kwarant|карант)", Util.RX);

        /// <summary>
        /// Comodo's "AAA Certificate Services", a public root that Windows does not list as its own on every PC. By thumbprint: anyone
        /// can make a certificate with its name.
        /// </summary>
        const string AaaThumbprint = "D1EB23A46D17D68FD92564C2F1F1601764D8E349";

        /// <summary>Roots a program makes on each PC anew (no thumbprint to compare): the whole subject.</summary>
        static readonly HashSet<string> RootSubjects = new HashSet<string>(StringComparer.Ordinal)
        {
            "CN=Malwarebytes Web Protection, C=EN",
            "CN=Blizzard Battle.net Local Cert, OU=Battle.net, O=Blizzard Entertainment, L=Irvine, S=California, C=US",
        };

        internal const int LeftoverMin = 5, UnpackedMin = 10;
        internal static readonly TimeSpan LeftoverSpan = TimeSpan.FromMinutes(2), UnpackedSpan = TimeSpan.FromMinutes(5), DriverSpan = TimeSpan.FromSeconds(2);

        static readonly Regex TempFolder = new Regex(@"\\Te?mp\\", Util.RX);
        static readonly Regex[] UnpackRoots =
        {
            new Regex(@"^([a-z]:\\Users\\(?!Public\\|Default\\)[^\\]+\\(?!AppData\\)[^\\]+\\[^\\]+)\\", Util.RX),
            new Regex(@"^([a-z]:\\(?!Users\\|Windows\\|ProgramData\\|Program Files|Recovery\\|PerfLogs\\|\$)[^\\]+\\[^\\]+)\\", Util.RX),
            new Regex(@"^([a-z]:\\(?!Users\\|Windows\\|ProgramData\\|Program Files|Recovery\\|PerfLogs\\|\$)[^\\]+)\\", Util.RX),
        };

        /// <summary>
        /// (pure) The unpacked folder a file is in: a folder in Downloads, Desktop, Documents, ..., or one or two levels below a drive.
        /// Null for a file right in Downloads, and for AppData, ProgramData, Windows, Program Files, Temp folders and the Public profile, where
        /// malware puts its files.
        /// </summary>
        internal static string UnpackRoot(string path)
        {
            if (TempFolder.IsMatch(path ?? "")) return null;
            foreach (var rx in UnpackRoots) { var m = rx.Match(path ?? ""); if (m.Success) return m.Groups[1].Value; }
            return null;
        }

        /// <summary>A path up to its extension: "C:\x\a.exe sent 5 bytes", "C:\x\a.exe (signed by Y)".</summary>
        static readonly Regex UpToExtension = new Regex(@"^.*?\.[a-z0-9]{1,5}(?= )", Util.RX);

        /// <summary>(pure) The paths a line names, also without the text some lines have after one.</summary>
        internal static IEnumerable<string> PathsIn(string line)
        {
            foreach (Match m in Why.PathIn.Matches(line))
            {
                yield return m.Value;
                var x = UpToExtension.Match(m.Value);
                if (x.Success) yield return x.Value;
            }
        }

        /// <summary>(pure) The items that are in a group of at least `min` (counted by size) within `span`.</summary>
        static IEnumerable<T> Burst<T>(IEnumerable<T> items, Func<T, DateTime> time, Func<List<T>, int> size, int min, TimeSpan span)
        {
            var l = items.OrderBy(time).ToList();
            var hit = new bool[l.Count];
            for (int from = 0, to = 0, done = 0; from < l.Count; from++)
            {
                while (to < l.Count && time(l[to]) - time(l[from]) <= span) to++;
                if (to == done) continue;   // ends where the last window did: a part of it, nothing new
                done = to;
                if (size(l.GetRange(from, to - from)) >= min) for (int i = from; i < to; i++) hit[i] = true;
            }
            return l.Where((x, i) => hit[i]);
        }

        /// <summary>
        /// (pure) Marks the lines the trial rules would hide, and adds the comment with the counts at the end of the SUMMARY. marksOf:
        /// the flags modules gave a file (Ctx.MarksOf). A line is never marked when it has a flag its rule does not name, or when a file
        /// in it (or in its sub-lines) has a strong one anywhere else in the log. Returns the number of marked lines per rule.
        /// </summary>
        public static Dictionary<string, int> Mark(List<string> lines, Func<string, IEnumerable<string>> marksOf)
        {
            var items = new List<Item>();
            var strong = new Dictionary<string, HashSet<string>>(Util.IC);   // path -> the strong flags of the records that name it
            var badTasks = new HashSet<string>(Util.IC);   // task names of the records with a strong flag (a known family's, ...)
            var quarantines = new List<DateTime>();
            for (int i = 0; i < lines.Count; i++)
            {
                var l = lines[i];
                if (l.Length == 0 || l[0] == ' ' || l[0] == '(') continue;
                var tm = Time.Match(l);
                DateTime t = default(DateTime);
                bool timed = tm.Success && DateTime.TryParseExact(tm.Groups[1].Value, "yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture, DateTimeStyles.None, out t);
                if (timed && Quarantine.IsMatch(l.Substring(tm.Length))) quarantines.Add(t);
                int cut = l.LastIndexOf(FlagSep, StringComparison.Ordinal);
                if (cut < 0) continue;
                var flags = l.Substring(cut + FlagSep.Length).Split(new[] { ' ' }, StringSplitOptions.RemoveEmptyEntries).ToList();
                if (flags.Count == 0 || flags.Any(f => f[0] != '!')) continue;
                var record = new List<string> { l.Substring(0, cut) };
                for (int j = i + 1; j < lines.Count && lines[j].StartsWith("    ", StringComparison.Ordinal); j++) record.Add(lines[j]);
                var paths = record.SelectMany(PathsIn).Distinct(Util.IC).ToList();
                var evidence = Rules.Strong(flags);
                if (evidence.Count > 0)
                {
                    var task = TaskName.Match(timed ? l.Substring(tm.Length, cut - tm.Length) : l.Substring(0, cut));
                    if (task.Success) badTasks.Add(task.Groups[1].Value);
                    foreach (var p in paths)
                    {
                        if (!strong.TryGetValue(p, out var known)) strong[p] = known = new HashSet<string>();
                        known.UnionWith(evidence);
                    }
                }
                if (timed) items.Add(new Item { Line = i, T = t, Text = l.Substring(tm.Length, cut - tm.Length), Flags = flags, Paths = paths });
            }

            var marked = new Dictionary<int, string>();   // line -> rule
            void Hit(Item x, string rule)
            {
                var ok = Allowed[rule];
                bool Other(IEnumerable<string> flags) => flags.Any(f => f != "!lolbin" && !ok.Contains(f));
                if (Other(x.Flags) || x.Paths.Any(p => (strong.TryGetValue(p, out var s) && Other(s)) || Other(marksOf(p)))) return;
                if (!marked.ContainsKey(x.Line)) marked[x.Line] = rule;
            }

            // tasks Windows removed from its registry list (an upgrade clears dozens at once), and its device setup reminder
            var tasks = items.Select(x => (X: x, M: Leftover.Match(x.Text))).Where(x => x.M.Success && x.X.Flags.Contains("!task-deleted"))
                             .Select(x => (x.X, Name: x.M.Groups[1].Success ? x.M.Groups[1].Value : x.M.Groups[2].Value))
                             .Where(x => !badTasks.Contains(x.Name)).ToList();
            foreach (var x in Burst(tasks.Where(x => x.Name.StartsWith(@"\Microsoft\", StringComparison.Ordinal)), x => x.X.T,
                                    g => g.Select(x => x.Name).Distinct(Util.IC).Count(), LeftoverMin, LeftoverSpan)) Hit(x.X, TaskLeftover);
            foreach (var x in tasks.Where(x => Toast.IsMatch(x.Name))) Hit(x.X, DeviceToast);

            // times set on many files of one unpacked folder: an unpacker gives files the archive's times. Not a folder with a file
            // that has another strong flag
            var set = items.Where(x => x.Flags.Contains("!timestomped")).Select(x => (X: x, M: SetTimes.Match(x.Text))).Where(x => x.M.Success)
                           .Select(x => (x.X, Path: x.M.Groups[1].Value, Root: UnpackRoot(x.M.Groups[1].Value),
                                         More: MoreFiles.Match(x.X.Text) is Match mm && mm.Success ? int.Parse(mm.Groups[1].Value, CultureInfo.InvariantCulture) : 0))
                           .Where(x => x.Root != null).ToList();
            foreach (var g in set.GroupBy(x => x.Root, Util.IC))
            {
                if (strong.Any(s => s.Key.StartsWith(g.Key + "\\", StringComparison.OrdinalIgnoreCase) && s.Value.Any(f => f != "!timestomped"))) continue;
                foreach (var x in Burst(g, x => x.X.T, b => b.GroupBy(x => x.Path, Util.IC).Sum(p => 1 + p.Max(x => x.More)), UnpackedMin, UnpackedSpan)) Hit(x.X, Unpacked);
            }

            foreach (var x in items)
            {
                if (x.Flags.Contains("!custom-root") && Root.Match(x.Text) is Match r && r.Success
                    && (r.Groups[2].Value.Equals(AaaThumbprint, StringComparison.OrdinalIgnoreCase) || RootSubjects.Contains(r.Groups[1].Value))) Hit(x, KnownRoot);
                if (x.Flags.Contains("!upload") && Roblox.IsMatch(x.Text)) Hit(x, RobloxUpload);
                if (RandomDriver.IsMatch(x.Text) && quarantines.Any(q => (q - x.T).Duration() <= DriverSpan)) Hit(x, DefenderDriver);
            }

            foreach (var m in marked) lines[m.Key] += Aggr.Mark;
            var counts = Names.Select(n => (Name: n, Count: marked.Values.Count(v => v == n))).Where(n => n.Count > 0).ToDictionary(n => n.Name, n => n.Count);
            if (counts.Count > 0) lines.Insert(SummaryEnd(lines), "(" + Comment(counts) + ")");
            return counts;
        }

        /// <summary>(pure) "~ at the end of a line = trial: ...", with the marked lines of the whole log per rule.</summary>
        internal static string Comment(Dictionary<string, int> counts) =>
            "~ at the end of a line = on trial: a new whitelist rule would hide it, the finding still counts. Marked lines in this log: "
            + string.Join(", ", Names.Where(counts.ContainsKey).Select(n => $"{n} ({counts[n]})"));

        /// <summary>(pure) Where the comment goes: after the last line of the SUMMARY, before the blank line above the next heading.</summary>
        static int SummaryEnd(List<string> lines)
        {
            const string head = "==================== ";
            int start = lines.FindIndex(l => l.StartsWith(head + "SUMMARY", StringComparison.Ordinal));
            if (start < 0) return lines.Count;
            int end = lines.FindIndex(start + 1, l => l.StartsWith(head, StringComparison.Ordinal));
            if (end < 0) end = lines.Count;
            while (end > start + 1 && lines[end - 1].Length == 0) end--;
            return end;
        }
    }
}
