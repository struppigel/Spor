using System;
using System.Collections.Generic;
using System.Text;

namespace Spor
{
    /// <summary>
    /// (pure) Scheduled tasks as the Task Scheduler service keeps them in the registry (TaskCache\Tree\&lt;name&gt; with Id and SD,
    /// TaskCache\Tasks\{Id} with Actions). A task can run from there alone: malware deletes the task file in System32\Tasks, or the
    /// SD value of its Tree key so that Task Scheduler and schtasks no longer show it (Tarrask). Such a task is !ghost-task.
    /// </summary>
    static class TaskCache
    {
        public const string GhostFlag = "!hidden-task";

        public const string TreePath = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree";
        public const string TasksPath = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tasks";

        /// <summary>One action of a task: a program with its arguments, or a COM handler (Clsid set).</summary>
        public sealed class Action { public string Command = "", Args = "", Clsid; }

        const ushort Exec = 0x6666, Com = 0x7777;

        /// <summary>
        /// (pure) The actions of an Actions value: version (2 bytes; version 3 then has the context, a length-prefixed UTF-16 string),
        /// then per action its type (0x6666 program, 0x7777 COM handler) and id; a program has command, arguments and working folder
        /// (and, version 3, 2 bytes of flags), a COM handler its CLSID (16 bytes) and data. Strings are a 4-byte byte count and UTF-16.
        /// What cannot be read ends the list (an empty one for no or broken data).
        /// </summary>
        public static List<Action> ParseActions(byte[] b)
        {
            var res = new List<Action>();
            if (b == null || b.Length < 2) return res;
            int o = 0;
            ushort version = BitConverter.ToUInt16(b, o); o += 2;
            if (version >= 3 && Str(b, ref o) == null) return res;   // the context ("Author", "LocalSystem")
            while (o + 2 <= b.Length)
            {
                ushort type = BitConverter.ToUInt16(b, o); o += 2;
                if (type != Exec && type != Com) break;
                if (Str(b, ref o) == null) break;   // the action's id
                if (type == Exec)
                {
                    var cmd = Str(b, ref o); var args = cmd == null ? null : Str(b, ref o); var dir = args == null ? null : Str(b, ref o);
                    if (dir == null) break;
                    res.Add(new Action { Command = cmd, Args = args });
                    if (version >= 3) { if (o + 2 > b.Length) break; o += 2; }
                }
                else
                {
                    if (o + 16 > b.Length) break;
                    var clsid = new Guid(SubArray(b, o, 16)); o += 16;
                    if (Str(b, ref o) == null) break;   // the handler's data
                    res.Add(new Action { Clsid = clsid.ToString("B").ToUpperInvariant() });
                }
            }
            return res;
        }

        /// <summary>A 4-byte byte count and that many bytes of UTF-16, or null (does not fit, odd count).</summary>
        static string Str(byte[] b, ref int o)
        {
            if (o + 4 > b.Length) return null;
            uint n = BitConverter.ToUInt32(b, o);
            if (n % 2 != 0 || n > b.Length - o - 4) return null;
            var s = Encoding.Unicode.GetString(b, o + 4, (int)n);
            o += 4 + (int)n;
            return s.TrimEnd('\0');
        }

        static byte[] SubArray(byte[] b, int o, int n) { var r = new byte[n]; Array.Copy(b, o, r, 0, n); return r; }

        /// <summary>Context: a removed task left its name in TaskCache\Tree (no task file, no Tasks\{Id} data): it cannot run.</summary>
        public const string LeftoverFlag = DeletedFlag;

        /// <summary>Context: a scheduled task was deleted (event 141), or a removed one left its name in the registry (LeftoverFlag).</summary>
        public const string DeletedFlag = "!task-deleted";

        /// <summary>
        /// (pure) A Tree entry whose task file is gone: null when it still has its task data (Tasks\{Id}: a task that can run, judged by its
        /// actions); else a leftover of a removed task: true = list it (outside \Microsoft\, or its key written in the time window: a
        /// removal tool or a half-done cleanup of malware leaves exactly this), false = count it (Windows' own tasks that upgrades left
        /// behind are all under \Microsoft\ and old).
        /// </summary>
        public static bool? ListLeftover(string name, bool hasData, DateTime? written, DateTime since)
        {
            if (hasData) return null;
            bool windows = (name ?? "").StartsWith(@"\Microsoft\", StringComparison.OrdinalIgnoreCase);
            return !windows || (written.HasValue && written.Value >= since);
        }

        /// <summary>(pure) What hides a task registered in TaskCache, or null: its task file is gone, or its Tree key has no SD.</summary>
        public static string Hidden(bool hasFile, bool hasSd) =>
            !hasFile && !hasSd ? "only in the registry (no task file, no security descriptor)"
            : !hasFile ? "only in the registry (no task file)"
            : !hasSd ? "no security descriptor (Task Scheduler and schtasks do not show it)" : null;

        /// <summary>(pure) An Actions value as the Task Scheduler writes it (for tests): version 3, the context, program actions.</summary>
        internal static byte[] Build(string context, params (string Cmd, string Args)[] actions)
        {
            var o = new List<byte>();
            void S(string s) { var x = Encoding.Unicode.GetBytes(s ?? ""); o.AddRange(BitConverter.GetBytes((uint)x.Length)); o.AddRange(x); }
            o.AddRange(BitConverter.GetBytes((ushort)3));
            S(context);
            foreach (var (cmd, args) in actions)
            {
                o.AddRange(BitConverter.GetBytes(Exec));
                S(""); S(cmd); S(args); S("");
                o.AddRange(new byte[2]);
            }
            return o.ToArray();
        }
    }
}
