using System;
using System.Collections.Generic;
using System.Text;
using System.Text.RegularExpressions;

namespace Spor
{
    /// <summary>
    /// (pure) Shell items one at a time (integration plan item 8d): the folders Explorer remembers (ShellBags, BagMRU: one shell item
    /// per registry value, a folder's children in the subkey of the same number) and the files and folders of Open/Save dialogs
    /// (ComDlg32). Untrusted input: bounds-checked, never throws.
    /// </summary>
    static class ShellItems
    {
        static readonly Guid MyComputer = new Guid("20D04FE0-3AEA-1069-A2D8-08002B30309D");
        static readonly Guid Network = new Guid("F02C1A0D-BE21-4350-88B0-7367FC96EF3C");

        /// <summary>What a shell item is in a path.</summary>
        internal enum Kind { Unknown, Computer, Network, Drive, Folder, Share }

        /// <summary>
        /// (pure) One shell item (its 2-byte size first): the computer and the network roots, a drive ("C:"), a folder or file (its long
        /// name), a network share ("\\server\share", also "\\server@SSL\DavWWWRoot"); Unknown for anything else (a control panel item,
        /// a zip folder, a phone), whose children are then left out.
        /// </summary>
        internal static (Kind Kind, string Name) Parse(byte[] b)
        {
            try
            {
                if (b == null || b.Length < 3) return (Kind.Unknown, null);
                int size = Math.Min(BitConverter.ToUInt16(b, 0), b.Length), type = b[2];
                if (type == 0x1F && size >= 20)
                {
                    var g = new Guid(Sub(b, 4, 16));
                    return g == MyComputer ? (Kind.Computer, "") : g == Network ? (Kind.Network, "") : (Kind.Unknown, null);
                }
                if ((type & 0x70) == 0x20)
                {
                    var d = Ascii(b, 3, size);
                    return Regex.IsMatch(d ?? "", @"^[A-Za-z]:\\?$") ? (Kind.Drive, d.Substring(0, 2)) : (Kind.Unknown, null);
                }
                if ((type & 0x70) == 0x30)
                {
                    var n = Lnk.FileEntryName(b, 0, size);
                    return string.IsNullOrEmpty(n) ? (Kind.Unknown, null) : (Kind.Folder, n);
                }
                if ((type & 0x70) == 0x40)
                {
                    // network location: flags, then the location as text ("\\server\share")
                    for (int i = 3; i + 2 < size; i++)
                        if (b[i] == '\\' && b[i + 1] == '\\') { var s = Ascii(b, i, size); if (!string.IsNullOrEmpty(s)) return (Kind.Share, s); }
                }
            }
            catch { }
            return (Kind.Unknown, null);
        }

        /// <summary>(pure) The path a child item makes under its parent's path ("" = the computer: a drive starts the path).</summary>
        internal static string Join(string parent, (Kind Kind, string Name) item)
        {
            switch (item.Kind)
            {
                case Kind.Computer: case Kind.Network: return "";
                case Kind.Drive: return item.Name;
                case Kind.Share: return item.Name;
                case Kind.Folder: return string.IsNullOrEmpty(parent) ? null : parent.TrimEnd('\\') + "\\" + item.Name;
                default: return null;
            }
        }

        /// <summary>(pure) Value names of an MRU key in the order of its MRUListEx value (newest first): little-endian int32s up to -1.</summary>
        internal static List<int> MruOrder(byte[] mruListEx)
        {
            var res = new List<int>();
            if (mruListEx == null) return res;
            for (int i = 0; i + 4 <= mruListEx.Length && res.Count < 4096; i += 4)
            {
                int n = BitConverter.ToInt32(mruListEx, i);
                if (n < 0) break;
                res.Add(n);
            }
            return res;
        }

        /// <summary>(pure) A LastVisitedPidlMRU value: the program (UTF-16, NUL-terminated) and the folder's item list after it.</summary>
        internal static (string Program, string Folder) LastVisited(byte[] b)
        {
            if (b == null || b.Length < 4) return (null, null);
            int e = 0;
            while (e + 1 < b.Length && (b[e] != 0 || b[e + 1] != 0)) e += 2;
            var prog = Encoding.Unicode.GetString(b, 0, e);
            string folder = null;
            try { if (e + 2 < b.Length) folder = Lnk.IdList(b, e + 2, b.Length); } catch { }
            return (prog, folder);
        }

        static byte[] Sub(byte[] b, int o, int n) { var r = new byte[n]; Buffer.BlockCopy(b, o, r, 0, n); return r; }

        static string Ascii(byte[] b, int o, int end)
        {
            int e = o;
            while (e < end && e < b.Length && b[e] != 0) e++;
            return e > o ? Encoding.Default.GetString(b, o, e - o) : null;
        }
    }
}
