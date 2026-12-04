using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using Spor.Modules;
using Xunit;

namespace Spor.Tests
{
    /// <summary>Jump lists (Cfb, JumpList) and Open/Save dialogs and ShellBags (ShellItems): integration plan items 8c and 8d.</summary>
    public class JumpListTests
    {
        /// <summary>A minimal compound file (512-byte sectors): FAT in sector 0, directory in 1, mini FAT in 2, the mini stream after.</summary>
        static byte[] Compound(params (string Name, byte[] Data)[] streams)
        {
            const uint End = 0xFFFFFFFE, Free = 0xFFFFFFFF, FatSect = 0xFFFFFFFD;
            var mini = new List<byte>();
            var miniFat = new List<uint>();
            var starts = new List<uint>();
            foreach (var (_, data) in streams)
            {
                starts.Add((uint)(mini.Count / 64));
                int n = Math.Max(1, (data.Length + 63) / 64);
                for (int i = 0; i < n; i++) miniFat.Add(i == n - 1 ? End : (uint)(mini.Count / 64 + i + 1));
                mini.AddRange(data);
                while (mini.Count % 64 != 0 || mini.Count / 64 < miniFat.Count) mini.Add(0);
            }
            int miniSectors = (mini.Count + 511) / 512;
            int total = 3 + miniSectors;
            var file = new byte[512 * (total + 1)];
            void U32(int o, uint v) => BitConverter.GetBytes(v).CopyTo(file, o);
            void U16(int o, ushort v) => BitConverter.GetBytes(v).CopyTo(file, o);
            new byte[] { 0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1 }.CopyTo(file, 0);
            U16(0x18, 0x3E); U16(0x1A, 3); U16(0x1C, 0xFFFE); U16(0x1E, 9); U16(0x20, 6);
            U32(0x2C, 1); U32(0x30, 1); U32(0x38, 4096); U32(0x3C, 2); U32(0x40, 1); U32(0x44, End); U32(0x48, 0);
            for (int i = 0; i < 109; i++) U32(0x4C + i * 4, i == 0 ? 0u : Free);
            int fat = 512, dir = 1024, mf = 1536, ms = 2048;
            for (int i = 0; i < 128; i++) U32(fat + i * 4, Free);
            U32(fat, FatSect); U32(fat + 4, End); U32(fat + 8, End);
            for (int i = 0; i < miniSectors; i++) U32(fat + (3 + i) * 4, i == miniSectors - 1 ? End : (uint)(4 + i));
            for (int i = 0; i < 128; i++) U32(mf + i * 4, i < miniFat.Count ? miniFat[i] : Free);
            mini.ToArray().CopyTo(file, ms);
            void Entry(int index, string name, byte type, uint start, uint size)
            {
                int o = dir + index * 128;
                var n = Encoding.Unicode.GetBytes(name);
                n.CopyTo(file, o);
                U16(o + 64, (ushort)(n.Length + 2));
                file[o + 66] = type;
                U32(o + 68, Free); U32(o + 72, Free); U32(o + 76, Free);
                U32(o + 116, start); U32(o + 120, size);
            }
            Entry(0, "Root Entry", 5, 3, (uint)mini.Count);
            for (int i = 0; i < streams.Length; i++) Entry(i + 1, streams[i].Name, 2, starts[i], (uint)streams[i].Data.Length);
            return file;
        }

        static readonly DateTime Opened = new DateTime(2026, 12, 3, 0, 53, 40, DateTimeKind.Utc);

        /// <summary>A DestList stream: format 6 (Windows 11, offsets as on a 24H2 PC) or format 1 (Windows 7).</summary>
        static byte[] DestList(int version, params (uint Number, string Path, int Count)[] entries)
        {
            var b = new List<byte>();
            b.AddRange(BitConverter.GetBytes(version)); b.AddRange(BitConverter.GetBytes(entries.Length));
            b.AddRange(new byte[24]);
            foreach (var (number, path, count) in entries)
            {
                bool v6 = version >= 3;
                var e = new byte[v6 ? 130 : 110];
                Encoding.ASCII.GetBytes("ANNA-PC").CopyTo(e, 72);
                BitConverter.GetBytes(number).CopyTo(e, 88);
                BitConverter.GetBytes(Opened.ToFileTimeUtc()).CopyTo(e, v6 ? 100 : 96);
                BitConverter.GetBytes(-1).CopyTo(e, v6 ? 108 : 104);
                if (v6) BitConverter.GetBytes(count).CopyTo(e, 116);
                BitConverter.GetBytes((ushort)path.Length).CopyTo(e, v6 ? 128 : 108);
                b.AddRange(e);
                b.AddRange(Encoding.Unicode.GetBytes(path));
                if (v6) b.AddRange(new byte[4]);
            }
            return b.ToArray();
        }

        [Fact]
        public void CompoundFileStreams()
        {
            var big = Enumerable.Range(0, 300).Select(i => (byte)i).ToArray();   // several mini sectors
            var s = Cfb.Streams(Compound(("DestList", new byte[] { 1, 2, 3 }), ("1", big)));
            Assert.Equal(new byte[] { 1, 2, 3 }, s["DestList"]);
            Assert.Equal(big, s["1"]);
        }

        [Fact]
        public void BrokenFilesGiveNothing()
        {
            Assert.Empty(Cfb.Streams(new byte[600]));
            var f = Compound(("DestList", new byte[] { 1 }));
            BitConverter.GetBytes(5u).CopyTo(f, 0x30);   // the directory points past the file
            Assert.Empty(Cfb.Streams(f));
            Assert.Empty(Cfb.Streams(null));
        }

        [Fact]
        public void DestListFormat6()
        {
            var l = JumpList.DestList(DestList(6, (1, @"C:\Users\anna\Downloads\setup.exe", 3), (2, "ms-screenclip:///?source=HotKey", 973)));
            Assert.Equal(2, l.Count);
            Assert.Equal((1u, (DateTime?)Opened, (int?)3, false, "ANNA-PC", @"C:\Users\anna\Downloads\setup.exe"), l[0]);
            Assert.Equal(973, l[1].Count);
        }

        [Fact]
        public void DestListFormat1() =>
            Assert.Equal(@"E:\run.bat", Assert.Single(JumpList.DestList(DestList(1, (7, @"E:\run.bat", 0)))).Path);

        [Fact]
        public void AutomaticWithoutShortcutStreamsUsesTheDestListPath()
        {
            var e = Assert.Single(JumpList.Automatic(Compound(("DestList", DestList(6, (1, @"\\203.0.113.5\share\a.exe", 1))))));
            Assert.Equal(@"\\203.0.113.5\share\a.exe", e.Path);
            Assert.Equal(Opened, e.Accessed);
        }

        [Fact]
        public void ATruncatedDestListStops()
        {
            var b = DestList(6, (1, @"C:\a.exe", 1), (2, @"C:\b.exe", 1));
            Assert.Single(JumpList.DestList(b.Take(b.Length - 10).ToArray()));
        }

        // ---- shell items ----

        static byte[] Item(byte type, byte[] body)
        {
            var b = new List<byte> { 0, 0, type };
            b.AddRange(body);
            var size = BitConverter.GetBytes((ushort)b.Count);
            b[0] = size[0]; b[1] = size[1];
            return b.ToArray();
        }

        static byte[] Folder(string name) => Item(0x31, new byte[11].Concat(Encoding.ASCII.GetBytes(name)).Concat(new byte[] { 0, 0 }).ToArray());
        static byte[] Drive(string d) => Item(0x2F, Encoding.ASCII.GetBytes(d + "\\").Concat(new byte[19]).ToArray());
        static byte[] Computer() => Item(0x1F, new byte[] { 0x50 }.Concat(new Guid("20D04FE0-3AEA-1069-A2D8-08002B30309D").ToByteArray()).ToArray());

        [Fact]
        public void ShellItemKinds()
        {
            Assert.Equal((ShellItems.Kind.Computer, ""), ShellItems.Parse(Computer()));
            Assert.Equal((ShellItems.Kind.Drive, "C:"), ShellItems.Parse(Drive("C:")));
            Assert.Equal((ShellItems.Kind.Folder, "Temp"), ShellItems.Parse(Folder("Temp")));
            var share = Item(0x41, new byte[] { 0x82, 0 }.Concat(Encoding.ASCII.GetBytes(@"\\files.example.com@SSL\DavWWWRoot")).Concat(new byte[] { 0, 0 }).ToArray());
            Assert.Equal((ShellItems.Kind.Share, @"\\files.example.com@SSL\DavWWWRoot"), ShellItems.Parse(share));
            Assert.Equal(ShellItems.Kind.Unknown, ShellItems.Parse(Item(0x71, new byte[30])).Kind);   // a control panel item
            Assert.Equal(ShellItems.Kind.Unknown, ShellItems.Parse(new byte[] { 9 }).Kind);
        }

        [Fact]
        public void ShellBagPaths()
        {
            var computer = ShellItems.Join(null, ShellItems.Parse(Computer()));
            var c = ShellItems.Join(computer, ShellItems.Parse(Drive("C:")));
            Assert.Equal(@"C:\Users", ShellItems.Join(c, ShellItems.Parse(Folder("Users"))));
            Assert.Null(ShellItems.Join(null, ShellItems.Parse(Folder("Users"))));   // a folder without its drive
        }

        [Fact]
        public void MruOrderUpToTheEnd() =>
            Assert.Equal(new[] { 2, 0, 1 }, ShellItems.MruOrder(new byte[] { 2, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF, 5, 0, 0, 0 }));

        [Fact]
        public void LastVisitedProgramAndFolder()
        {
            var v = Encoding.Unicode.GetBytes("app.exe\0").Concat(Computer()).Concat(Drive("C:")).Concat(Folder("Temp")).Concat(new byte[] { 0, 0 }).ToArray();
            Assert.Equal(("app.exe", @"C:\Temp"), ShellItems.LastVisited(v));
        }

        [Theory]
        [InlineData(@"\\files.example.com@SSL\DavWWWRoot", true)]
        [InlineData(@"C:\Users\anna\AppData\Local\Temp\7zO8A2B1C3D", true)]
        [InlineData(@"C:\Users\anna\AppData\Local\Temp\Rar$EXa1234.5678", true)]
        [InlineData(@"C:\ProgramData\Intel\_", true)]                 // punctuation-only folder
        [InlineData(@"C:\Users\anna\Downloads", false)]               // everybody browses it
        [InlineData(@"C:\Users\anna\Documents\Projects", false)]
        public void FoldersShown(string path, bool shown) => Assert.Equal(shown, Downloads.FolderShown(path));

        [Theory]
        [InlineData(@"C:\Users\anna\Downloads\setup.exe", false, true)]
        [InlineData(@"C:\Users\anna\Documents\report.docx", false, false)]
        [InlineData(@"\\203.0.113.5\share\report.docx", false, true)]
        [InlineData(@"C:\Program Files\BraveSoftware\Brave-Browser\Application\brave.exe", true, false)]   // an app's own task
        [InlineData(@"C:\Users\anna\AppData\Local\Temp\x\run.exe", true, true)]
        [InlineData("ms-screenclip:///?source=HotKey", false, false)]                                        // no file
        public void JumpListEntriesShown(string path, bool custom, bool shown) => Assert.Equal(shown, Downloads.JumpShown(path, -1, false, custom));
    }
}
