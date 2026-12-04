using System;
using System.Collections.Generic;
using System.Text;

namespace Spor
{
    /// <summary>
    /// (pure) A minimal read-only reader of Compound File Binary files ([MS-CFB]: jump lists' .automaticDestinations-ms): the streams
    /// by name. Files on the user's disk are untrusted input, so every read is bounds-checked, sector chains are capped by the number
    /// of sectors (a loop ends there), and a broken file gives what could be read, never an exception.
    /// </summary>
    static class Cfb
    {
        static readonly byte[] Magic = { 0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1 };
        const uint EndOfChain = 0xFFFFFFFE, FreeSect = 0xFFFFFFFF;
        public const int MaxFile = 20 << 20;      // jump lists are a few KB to a few MB
        public const int MaxStreams = 4096;

        static uint U32(byte[] b, int o) => o >= 0 && o + 4 <= b.Length ? BitConverter.ToUInt32(b, o) : FreeSect;
        static ushort U16(byte[] b, int o) => o >= 0 && o + 2 <= b.Length ? BitConverter.ToUInt16(b, o) : (ushort)0;
        static ulong U64(byte[] b, int o) => o >= 0 && o + 8 <= b.Length ? BitConverter.ToUInt64(b, o) : 0;

        /// <summary>(pure) True when the bytes start like a compound file.</summary>
        public static bool Is(byte[] b)
        {
            if (b == null || b.Length < 512) return false;
            for (int i = 0; i < Magic.Length; i++) if (b[i] != Magic[i]) return false;
            return true;
        }

        /// <summary>(pure) Every stream of the file by its name (the last one wins when two have the same name); empty when it is no compound file.</summary>
        public static Dictionary<string, byte[]> Streams(byte[] b)
        {
            var res = new Dictionary<string, byte[]>(StringComparer.OrdinalIgnoreCase);
            if (!Is(b) || b.Length > MaxFile) return res;
            int shift = U16(b, 0x1E), miniShift = U16(b, 0x20);
            if (shift != 9 && shift != 12 || miniShift != 6) return res;
            int ss = 1 << shift, mss = 1 << miniShift;
            uint cutoff = U32(b, 0x38);
            int sectors = (b.Length - ss) / ss;   // sector n starts at (n + 1) * ss
            if (sectors <= 0) return res;

            // FAT: sector numbers from the DIFAT (109 in the header, then chained DIFAT sectors)
            var fatSectors = new List<uint>();
            for (int i = 0; i < 109; i++) { var s = U32(b, 0x4C + i * 4); if (s < sectors) fatSectors.Add(s); }
            uint dif = U32(b, 0x44);
            for (int guard = 0; dif < sectors && guard < sectors; guard++)
            {
                int o = (int)(dif + 1) * ss;
                for (int i = 0; i < ss / 4 - 1; i++) { var s = U32(b, o + i * 4); if (s < sectors) fatSectors.Add(s); }
                dif = U32(b, o + ss - 4);
            }
            var fat = new List<uint>();
            foreach (var s in fatSectors)
            {
                int o = (int)(s + 1) * ss;
                for (int i = 0; i < ss / 4 && o + i * 4 + 4 <= b.Length; i++) fat.Add(U32(b, o + i * 4));
            }

            List<uint> Chain(uint start, List<uint> table, int max)
            {
                var c = new List<uint>();
                var seen = new HashSet<uint>();
                for (uint s = start; s != EndOfChain && s < table.Count && c.Count < max && seen.Add(s); s = table[(int)s]) c.Add(s);
                return c;
            }
            byte[] Read(List<uint> chain, ulong size, int unit, Func<uint, int> offset, byte[] from)
            {
                if (size > (ulong)MaxFile) return null;
                var r = new byte[(int)Math.Min(size, (ulong)chain.Count * (ulong)unit)];
                int at = 0;
                foreach (var s in chain)
                {
                    int o = offset(s), n = Math.Min(unit, r.Length - at);
                    if (n <= 0) break;
                    if (o < 0 || o + n > from.Length) return null;
                    Buffer.BlockCopy(from, o, r, at, n);
                    at += n;
                }
                return r;
            }

            // directory: 128-byte entries along the directory sector chain
            var dir = Read(Chain(U32(b, 0x30), fat, sectors), (ulong)sectors * (ulong)ss, ss, s => (int)(s + 1) * ss, b);
            if (dir == null || dir.Length < 128) return res;
            var entries = new List<(string Name, int Type, uint Start, ulong Size)>();
            for (int o = 0; o + 128 <= dir.Length && entries.Count < MaxStreams; o += 128)
            {
                int nameLen = Math.Min((int)U16(dir, o + 64), 64);
                var name = nameLen >= 2 ? Encoding.Unicode.GetString(dir, o, nameLen - 2) : "";
                ulong size = U64(dir, o + 120);
                if (ss == 512) size &= 0xFFFFFFFF;   // version 3: the high half may hold garbage
                entries.Add((name, dir[o + 66], U32(dir, o + 116), size));
            }
            if (entries.Count == 0 || entries[0].Type != 5) return res;   // the root entry comes first

            // mini stream (the root entry's stream) and mini FAT, for streams below the cutoff
            var root = entries[0];
            var mini = Read(Chain(root.Start, fat, sectors), root.Size, ss, s => (int)(s + 1) * ss, b) ?? new byte[0];
            var miniFat = new List<uint>();
            var mf = Read(Chain(U32(b, 0x3C), fat, sectors), (ulong)sectors * (ulong)ss, ss, s => (int)(s + 1) * ss, b);
            if (mf != null) for (int i = 0; i + 4 <= mf.Length; i += 4) miniFat.Add(U32(mf, i));

            foreach (var e in entries)
            {
                if (e.Type != 2) continue;
                byte[] data = e.Size < cutoff
                    ? Read(Chain(e.Start, miniFat, mini.Length / mss + 1), e.Size, mss, s => (int)s * mss, mini)
                    : Read(Chain(e.Start, fat, sectors), e.Size, ss, s => (int)(s + 1) * ss, b);
                if (data != null) res[e.Name] = data;
            }
            return res;
        }
    }
}
