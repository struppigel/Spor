using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;

namespace Spor
{
    /// <summary>
    /// (pure) Jump list AppIDs (the file name of a jump list, JumpList): Windows computes a program's AppID as a CRC-64 of its path,
    /// so the programs Spor saw name the jump lists they wrote. Hexacorn's calculator (hexacorn.com/blog/?p=1859, appid_calc.pl):
    /// reflected polynomial 0x92C64265D32139A4, start value all ones, no final XOR, over the upper-cased path in UTF-16LE, with
    /// the folder replaced by its known-folder GUID: System32, SysWOW64, Windows, Program Files and Program Files (x86); other paths
    /// (AppData\Local\Programs, ...) as they are. Checked against Notepad's published IDs and 22 jump lists on a Windows 11 PC.
    /// Apps that set their own AppUserModelID (Store apps, Chrome, Office) do not match; Spor.appids.txt next to Spor.exe names
    /// those ("appid|description" per line, JLECmd's AppIDs.txt format, quotes allowed).
    /// </summary>
    static class AppId
    {
        const ulong Poly = 0x92C64265D32139A4;
        static readonly ulong[] Table = MakeTable();

        static ulong[] MakeTable()
        {
            var t = new ulong[256];
            for (uint i = 0; i < 256; i++)
            {
                ulong v = i;
                for (int k = 0; k < 8; k++) v = (v & 1) != 0 ? (v >> 1) ^ Poly : v >> 1;
                t[i] = v;
            }
            return t;
        }

        internal static ulong Crc64(byte[] data)
        {
            ulong crc = ulong.MaxValue;
            foreach (var b in data) crc = (crc >> 8) ^ Table[(crc ^ b) & 0xFF];
            return crc;
        }

        /// <summary>
        /// The AppID of a path or AppUserModelID exactly as Windows hashes it (already normalized), as Windows writes it in a jump
        /// list's file name: lower-case hex without leading zeros (Chrome's 6da48f37c95d6e1 has 15 digits).
        /// </summary>
        internal static string Of(string normalized) =>
            Crc64(Encoding.Unicode.GetBytes((normalized ?? "").ToUpperInvariant())).ToString("x");

        /// <summary>An AppID as Of writes it: lower case, no leading zeros (lists may pad it to 16 digits).</summary>
        internal static string Norm(string id)
        {
            var s = (id ?? "").Trim().ToLowerInvariant().TrimStart('0');
            return s.Length == 0 && (id ?? "").Trim().Length > 0 ? "0" : s;
        }

        public const string System = "{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}", SystemX86 = "{D65231B0-B2F1-4857-A4CE-A8E7C6EA7D27}",
                            Windows = "{F38BF404-1D43-42F2-9305-67DE0B28FC23}", ProgramFilesX64 = "{6D809377-6AF0-444B-8957-A3773F02200E}",
                            ProgramFilesX86 = "{7C5A40EF-A0FB-4BFC-874A-C0F2E0B9FA8E}";

        /// <summary>The known folders Windows puts in place of a program's folder, for this PC's folders (longest first).</summary>
        internal static List<(string Root, string Guid)> Folders(string winDir, string programFiles, string programFilesX86)
        {
            var l = new List<(string, string)>();
            if (!string.IsNullOrEmpty(winDir))
            {
                l.Add((winDir.TrimEnd('\\') + @"\System32", System));
                l.Add((winDir.TrimEnd('\\') + @"\SysWOW64", SystemX86));
                l.Add((winDir.TrimEnd('\\'), Windows));
            }
            if (!string.IsNullOrEmpty(programFilesX86) && !programFilesX86.Equals(programFiles, StringComparison.OrdinalIgnoreCase))
                l.Add((programFilesX86.TrimEnd('\\'), ProgramFilesX86));
            if (!string.IsNullOrEmpty(programFiles)) l.Add((programFiles.TrimEnd('\\'), ProgramFilesX64));
            return l.OrderByDescending(x => x.Item1.Length).ToList();
        }

        /// <summary>The AppID Windows gives a program at this path (folders: Folders()).</summary>
        internal static string ForPath(string path, List<(string Root, string Guid)> folders)
        {
            if (string.IsNullOrEmpty(path)) return null;
            foreach (var (root, guid) in folders ?? new List<(string, string)>())
                if (path.Length > root.Length + 1 && path.StartsWith(root + "\\", StringComparison.OrdinalIgnoreCase))
                    return Of(guid + path.Substring(root.Length));
            return Of(path);
        }

        /// <summary>An AppID list ("appid|description", optionally in double quotes, '#' comments): id (Norm) -> description.</summary>
        internal static Dictionary<string, string> ParseList(string text)
        {
            var d = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            foreach (var raw in (text ?? "").Split('\n'))
            {
                var line = raw.Trim();
                if (line.Length == 0 || line.StartsWith("#")) continue;
                var i = line.IndexOf('|');
                if (i <= 0) continue;
                var id = line.Substring(0, i).Trim().Trim('"').Trim();
                var desc = line.Substring(i + 1).Trim().Trim('"').Trim();
                if (id.Length == 0 || desc.Length == 0 || !id.All(Uri.IsHexDigit)) continue;
                id = Norm(id);
                if (!d.ContainsKey(id)) d[id] = desc;   // the first one when an ID is listed twice
            }
            return d;
        }

        public const string ListFile = "Spor.appids.txt";
        public static Dictionary<string, string> List => list ?? (list = Util.DataFile(ListFile, ParseList, out _));
        static Dictionary<string, string> list;
    }
}
