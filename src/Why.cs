using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.RegularExpressions;

namespace Spor
{
    /// <summary>
    /// Why a flag that stands for several cases was set (!deceptive-name, !poses-as, !suspicious-driver, ...): the reason is written as
    /// an indented "why: ..." sub-line under every line that carries the flag for that file or item (section, timeline, SUMMARY), so the
    /// flag can stay one word. Reasons are kept per subject: a file path (display form, any case) or an item text. Table.WriteTo looks
    /// them up for the line's item and target. Filled during one scan; Clear() at its start.
    /// </summary>
    static class Why
    {
        static readonly object gate = new object();
        static readonly Dictionary<string, List<(string Flag, string Reason)>> map =
            new Dictionary<string, List<(string, string)>>(StringComparer.OrdinalIgnoreCase);

        public static void Clear() { lock (gate) map.Clear(); }

        /// <summary>The key of a subject: a path as the log shows it (Rules.Fix), trimmed.</summary>
        static string Key(string subject) => Rules.Fix((subject ?? "").Trim().Trim('"').TrimEnd('\\'));

        /// <summary>A reason for `flag` on `subject` (a path or an item text). Empty values are ignored; the same reason is kept once.</summary>
        public static void Add(string subject, string flag, string reason)
        {
            if (string.IsNullOrWhiteSpace(subject) || string.IsNullOrEmpty(flag) || string.IsNullOrWhiteSpace(reason)) return;
            var k = Key(subject);
            lock (gate)
            {
                if (!map.TryGetValue(k, out var list)) map[k] = list = new List<(string, string)>();
                if (!list.Any(x => x.Flag == flag && x.Reason == reason)) list.Add((flag, reason));
            }
        }

        /// <summary>Reasons for several flags on one subject (pairs from Rules.FlagReasons and the like).</summary>
        public static void Add(string subject, IEnumerable<(string Flag, string Reason)> reasons)
        {
            if (reasons == null) return;
            foreach (var (f, r) in reasons) Add(subject, f, r);
        }

        /// <summary>The reasons registered for `flag` on `subject` (empty when none).</summary>
        public static List<string> Of(string subject, string flag)
        {
            lock (gate)
                return map.TryGetValue(Key(subject), out var list) ? list.Where(x => x.Flag == flag).Select(x => x.Reason).ToList() : new List<string>();
        }

        /// <summary>A path inside a line's item text: from a drive letter to a status, details, a separator or the end.</summary>
        internal static readonly Regex PathIn =new Regex(@"(?<![A-Za-z])[A-Za-z]:\\.*?(?= \[| => |; |, | <==== |$)", Util.RX);

        /// <summary>
        /// (pure apart from the registry) The "why" values for one log line: the reasons registered for its flags on its subjects (the
        /// item and target fields, the part before " => ", and the paths in them), in the order they were added, each once.
        /// </summary>
        public static List<string> For(IEnumerable<string> subjects, IEnumerable<string> flags)
        {
            var res = new List<string>();
            var fl = new HashSet<string>((flags ?? Enumerable.Empty<string>()).Where(f => !string.IsNullOrEmpty(f)));
            if (fl.Count == 0) return res;
            lock (gate)
            {
                if (map.Count == 0) return res;
                var keys = new List<string>();
                foreach (var s in subjects ?? Enumerable.Empty<string>())
                {
                    if (string.IsNullOrWhiteSpace(s) || s == "-") continue;
                    keys.Add(s);
                    int cut = s.IndexOf(" => ", StringComparison.Ordinal);
                    if (cut > 0) keys.Add(s.Substring(0, cut));
                    foreach (Match m in PathIn.Matches(s)) keys.Add(m.Value);
                }
                foreach (var k in keys.Select(Key).Distinct(StringComparer.OrdinalIgnoreCase))
                    if (map.TryGetValue(k, out var list))
                        foreach (var (f, r) in list)
                            if (fl.Contains(f) && !res.Contains(r)) res.Add(r);
            }
            return res;
        }
    }
}
