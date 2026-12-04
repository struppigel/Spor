using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;

namespace Spor
{
    /// <summary>One entry of a jump list: the file an application opened, when, how often (Automatic), or a shortcut it keeps (Custom).</summary>
    sealed class JumpEntry
    {
        public string Path;          // the target (from the shortcut, else the DestList path)
        public DateTime? Accessed;   // DestList last access (Automatic only)
        public int? Count;           // DestList access count (format 3 and 4)
        public bool Pinned;
        public string Host;          // NetBIOS name of the PC the entry was made on
        public Lnk Link;             // the shortcut stream (null when it is missing)
    }

    /// <summary>
    /// (pure) Jump lists (integration plan item 8c): AppData\Roaming\Microsoft\Windows\Recent\AutomaticDestinations\&lt;AppID&gt;
    /// .automaticDestinations-ms is a compound file (Cfb) with a DestList stream (one entry per file the app opened: entry number,
    /// last access, pin, access count, path) and one shortcut stream per entry, named by the entry number in hex; CustomDestinations\
    /// &lt;AppID&gt;.customDestinations-ms holds shortcuts one after another. Untrusted input: every read is bounds-checked.
    /// </summary>
    static class JumpList
    {
        public const int MaxEntries = 2000;

        static uint U32(byte[] b, int o) => o >= 0 && o + 4 <= b.Length ? BitConverter.ToUInt32(b, o) : 0;
        static int I32(byte[] b, int o) => o >= 0 && o + 4 <= b.Length ? BitConverter.ToInt32(b, o) : 0;
        static ushort U16(byte[] b, int o) => o >= 0 && o + 2 <= b.Length ? BitConverter.ToUInt16(b, o) : (ushort)0;

        static bool Plausible(DateTime? t) => t.HasValue && t.Value.Year >= 2005 && t.Value.Year <= 2100;

        /// <summary>
        /// Where an entry's fields are, from its start (the 32-byte DestList header comes first): every format has a checksum, four
        /// GUIDs, the NetBIOS name at 72 and the entry number at 88. Format 1 (Windows 7/8): last access at 96, pin at 104, path size at
        /// 108. Formats 3 and 4 (Windows 10): access count at 112, path size at 124, 4 bytes after the path. Format 6 (Windows 11,
        /// seen on 24H2 in December 2026): 4 more bytes at 96, so everything after moves by 4.
        /// </summary>
        static readonly (int Time, int Pin, int Count, int Size, int Tail)[] V1 = { (96, 104, -1, 108, 0) };
        static readonly (int Time, int Pin, int Count, int Size, int Tail)[] V3 = { (96, 104, 112, 124, 4), (100, 108, 116, 128, 4) };

        /// <summary>One entry at `o` with a layout; null when it does not read right (time out of range, path size or text broken).</summary>
        static (uint Number, DateTime? Accessed, int? Count, bool Pinned, string Host, string Path, int End)? Entry(byte[] b, int o, (int Time, int Pin, int Count, int Size, int Tail) l)
        {
            if (o + l.Size + 2 > b.Length) return null;
            int chars = U16(b, o + l.Size), end = o + l.Size + 2 + chars * 2;
            if (chars == 0 || end + l.Tail > b.Length) return null;   // Edge keeps URLs of 5000 characters
            long ft = BitConverter.ToInt64(b, o + l.Time);
            var accessed = Util.FtTime(ft);
            if (ft != 0 && !Plausible(accessed)) return null;          // no time is fine (an entry never opened since it was pinned)
            var path = Encoding.Unicode.GetString(b, o + l.Size + 2, chars * 2);
            if (path.Any(ch => ch < 0x20)) return null;
            var host = Encoding.ASCII.GetString(b, o + 72, 16).TrimEnd('\0', ' ');
            return (U32(b, o + 88), accessed, l.Count < 0 ? (int?)null : I32(b, o + l.Count), I32(b, o + l.Pin) != -1, host, path, end + l.Tail);
        }

        /// <summary>
        /// (pure) The DestList stream: (entry number, last access, access count, pinned, host, path) per entry, in the layout whose first
        /// entry reads right (formats 3 and later have two). Stops at the first entry that does not (a broken or unknown format).
        /// </summary>
        internal static List<(uint Number, DateTime? Accessed, int? Count, bool Pinned, string Host, string Path)> DestList(byte[] b)
        {
            var res = new List<(uint, DateTime?, int?, bool, string, string)>();
            if (b == null || b.Length < 32) return res;
            uint version = U32(b, 0);
            if (version < 1 || version > 9) return res;
            // the first entry decides the layout: it has a time (the newest file), so a layout that reads garbage there fails
            var layout = (version < 3 ? V1 : V3).Where(l => Entry(b, 32, l) is var e && e != null && e.Value.Accessed.HasValue)
                                               .Cast<(int, int, int, int, int)?>().FirstOrDefault();
            if (layout == null) return res;
            for (int o = 32, n = 0; n < MaxEntries; n++)
            {
                var e = Entry(b, o, layout.Value);
                if (e == null) break;
                res.Add((e.Value.Number, e.Value.Accessed, e.Value.Count, e.Value.Pinned, e.Value.Host, e.Value.Path));
                o = e.Value.End;
            }
            return res;
        }

        /// <summary>(pure) An .automaticDestinations-ms file's entries, newest first: the DestList entries with their shortcut streams.</summary>
        public static List<JumpEntry> Automatic(byte[] file)
        {
            var streams = Cfb.Streams(file);
            var res = new List<JumpEntry>();
            if (!streams.TryGetValue("DestList", out var dl)) return res;
            foreach (var (number, accessed, count, pinned, host, path) in DestList(dl))
            {
                Lnk l = null;
                if (streams.TryGetValue(number.ToString("x"), out var s)) try { l = Lnk.Parse(s); } catch { }
                res.Add(new JumpEntry { Path = Target(l) ?? path, Accessed = accessed, Count = count, Pinned = pinned, Host = host, Link = l });
            }
            return res.OrderByDescending(e => e.Accessed ?? DateTime.MinValue).ToList();
        }

        /// <summary>The header every shortcut starts with: its size (0x4C) and the shell link CLSID {00021401-0000-0000-C000-000000000046}.</summary>
        static readonly byte[] LnkHeader = { 0x4C, 0, 0, 0, 0x01, 0x14, 0x02, 0, 0, 0, 0, 0, 0xC0, 0, 0, 0, 0, 0, 0, 0x46 };

        /// <summary>(pure) A .customDestinations-ms file's shortcuts (tasks and pinned items an app put in its jump list), in file order.</summary>
        public static List<JumpEntry> Custom(byte[] file)
        {
            var res = new List<JumpEntry>();
            if (file == null) return res;
            var starts = new List<int>();
            for (int i = 0; i + LnkHeader.Length <= file.Length && starts.Count < MaxEntries; i++)
            {
                int j = 0;
                while (j < LnkHeader.Length && file[i + j] == LnkHeader[j]) j++;
                if (j == LnkHeader.Length) { starts.Add(i); i += LnkHeader.Length - 1; }
            }
            for (int k = 0; k < starts.Count; k++)
            {
                int end = k + 1 < starts.Count ? starts[k + 1] : file.Length;
                var part = new byte[end - starts[k]];
                Buffer.BlockCopy(file, starts[k], part, 0, part.Length);
                Lnk l = null;
                try { l = Lnk.Parse(part); } catch { }
                if (Target(l) is string t) res.Add(new JumpEntry { Path = t, Link = l });
            }
            return res;
        }

        /// <summary>A shortcut's target with its arguments' file left out: the link info path, else the item list path.</summary>
        static string Target(Lnk l) => l == null ? null : !string.IsNullOrEmpty(l.Target) ? l.Target : !string.IsNullOrEmpty(l.IdListTarget) ? l.IdListTarget : null;
    }
}
