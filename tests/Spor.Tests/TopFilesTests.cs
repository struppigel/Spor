using System;
using System.IO;
using System.Linq;
using System.Text.RegularExpressions;
using Spor.Modules;
using Xunit;

namespace Spor.Tests
{
    /// <summary>
    /// NEW FILES right in AppData\Local, AppData\Roaming and ProgramData: data files of any type, !fake-image and random-named folders
    /// (tidal-tide / curious-sycamore: ifwf.e4, 4f7P3U.png and 7WP65k78z4PQxKD were in FRST and not in Spor).
    /// </summary>
    public class TopFilesTests
    {
        static readonly DateTime Since = new DateTime(2026, 11, 4, 0, 0, 0, DateTimeKind.Utc);
        static readonly Whitelist.Data Built = Whitelist.Parse(Util.Embedded(Whitelist.OverrideFile));

        static byte[] Noise(int n) => Enumerable.Range(0, n).Select(i => (byte)(0xA7 ^ (i * 37))).ToArray();
        static byte[] Bytes(string latin1) => System.Text.Encoding.GetEncoding(28591).GetBytes(latin1);

        [Theory]
        [InlineData("4f7P3U.png", 64)]
        [InlineData("Svie24xHm5.png", 32)]
        [InlineData("a.JPG", 5000)]
        [InlineData("a.ico", 1)]
        public void AnImageNameWithoutAnImageIsFlagged(string name, int size) => Assert.True(Files.FakeImage(name, Noise(size)));

        [Theory]
        [InlineData("a.png", "\u0089PNG\r\n\u001a\n\0\0\0\rIHDR")]
        [InlineData("a.png", "\u00ff\u00d8\u00ff\u00e0\0\u0010JFIF")]    // a JPEG named .png
        [InlineData("a.gif", "GIF89a")]
        [InlineData("a.bmp", "BM\0\0")]
        [InlineData("a.ico", "\0\0\u0001\0\u0001\0")]
        [InlineData("a.webp", "RIFF\0\0\0\0WEBPVP8 ")]
        [InlineData("a.jpg", "\0\0\0\u0020ftypavif")]
        [InlineData("a.png", "<!DOCTYPE html>")]                         // an error page a downloader saved
        [InlineData("a.svg.png", "\u00ef\u00bb\u00bf<?xml version=\"1.0\"?>")]
        [InlineData("a.png", "{\"error\":\"not found\"}")]
        [InlineData("a.png", "Not Found")]
        [InlineData("a.ico", "\0\0\0\0\0\0\0\0")]                       // written during a crash
        [InlineData("a.png", "")]
        public void AnImageOfAnyFormatIsNot(string name, string head) => Assert.False(Files.FakeImage(name, Bytes(head)));

        [Theory]
        [InlineData("9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08")]   // 32 bytes in hex
        [InlineData("n4bQgYhMfWWaL+qgxVrQFaO/TxsrC4Is0V1sFbDwCgg=\r\n")]                   // in Base64
        public void AKeyStoredAsTextIsFlagged(string key) => Assert.True(Files.FakeImage("jaw9Bytr4W.png", Bytes(key)));

        [Theory]
        [InlineData(@"C:\ProgramData\46b035aabd1\", "known malware Vidar: ")]
        [InlineData(@"C:\Users\anna\AppData\Local\ifwf.e4", "known malware ClickFix cmd loader: ")]
        public void AutodetectKnowsThePath(string path, string start) => Assert.StartsWith(start, Files.KnownMalware(path));

        [Fact]
        public void AnUnknownPathIsNoMalware() => Assert.Null(Files.KnownMalware(@"C:\Users\anna\AppData\Local\7WP65k78z4PQxKD\"));

        [Fact]
        public void OnlyImageNames()
        {
            Assert.False(Files.FakeImage("ifwf.e4", Noise(64)));
            Assert.False(Files.FakeImage("a.png.bak", Noise(64)));
            Assert.False(Files.FakeImage("a.png", null));   // not readable
        }

        [Fact]
        public void TheFlagIsStrong() => Assert.Single(Rules.Strong(new[] { Files.FakeImageFlag }.ToList()));

        /// <summary>The scores of FenrisHub's test_script_helpers.py: the C# model must give the same.</summary>
        [Theory]
        [InlineData("svchost", -0.6286)]
        [InlineData("Microsoft Edge", -2.0714)]
        [InlineData("xkqzvbtwplr", 1.8227)]
        [InlineData("a8F3kQ9zLmw", 2.2509)]
        [InlineData("\u00dcberpr\u00fcfung", -1.0182)]
        [InlineData("\u041f\u0440\u0438\u0432\u0435\u0442 \u043c\u0438\u0440", -3.3850)]
        [InlineData("{4F3A-11}", 3.9544)]
        [InlineData("setup (1)", 0.4311)]
        [InlineData("tmp4a8f.tmp", 0.9891)]
        [InlineData("7WP65k78z4PQxKD", 2.6447)]
        [InlineData("", 0)]
        public void RandomnessIsFenrisHubs(string name, double score) => Assert.Equal(score, RandomName.Randomness(name), 4);

        [Theory]
        [InlineData("7WP65k78z4PQxKD")]
        [InlineData("SCtulOFCByli")]
        [InlineData("ZbozMLQvc")]
        [InlineData("xhsjcdiazpcfzr")]
        public void ANewRandomFolderIsListed(string name) => Assert.True(New(name, Since.AddDays(1)));

        [Theory]
        [InlineData("D3DSCache")]
        [InlineData("CrashDumps")]
        [InlineData("Microsoft")]
        [InlineData("NVLDDMKM")]   // a known clean name
        [InlineData("xq7z")]       // too short to tell
        [InlineData("G HUB")]      // whitelist: top-folder
        public void ANormalFolderIsNot(string name) => Assert.False(New(name, Since.AddDays(1)));

        static bool New(string name, DateTime created, FileAttributes a = FileAttributes.Directory) =>
            Files.NewRandomFolder(name, created, a, Since, Built.Of("top-folder").ToHashSet(StringComparer.OrdinalIgnoreCase));

        [Fact]
        public void AnOldFolderOrAJunctionIsNot()
        {
            Assert.False(New("7WP65k78z4PQxKD", Since.AddDays(-1)));
            Assert.False(New("7WP65k78z4PQxKD", Since.AddDays(1), FileAttributes.Directory | FileAttributes.ReparsePoint));
        }

        [Fact]
        public void WithoutTheWhitelistAProductFolderIsListed() =>
            Assert.True(Files.NewRandomFolder("G HUB", Since.AddDays(1), FileAttributes.Directory, Since, null));

        [Theory]
        [InlineData(@"\ProgramData\ntuser.pol", true)]
        [InlineData(@"\ProgramData\agent.update.1764900000.bdinstall.v2.bin", true)]
        [InlineData(@"\Users\anna\AppData\Local\resmon.resmoncfg", true)]
        [InlineData(@"\Users\anna\AppData\Local\IconCache.db", true)]
        [InlineData(@"\Users\anna\AppData\Local\ifwf.e4", false)]
        [InlineData(@"\Users\anna\AppData\Local\4f7P3U.png", false)]
        [InlineData(@"\Users\anna\AppData\Local\x\resmon.resmoncfg", false)]
        [InlineData(@"\Users\anna\AppData\Local\ntuser.pol", false)]
        public void HarmlessTopFiles(string path, bool harmless) =>
            Assert.Equal(harmless, new Regex(Whitelist.Joined(Built, "top-file"), Util.RX).IsMatch(path));

        [Fact]
        public void TheCapKeepsTheNewestAndEveryFlaggedFile()
        {
            var files = Enumerable.Range(0, Files.TopFilesMax + 20).Select(i => (T: Since.AddMinutes(i), Bad: i < 2)).ToList();
            var shown = Files.TopShown(files, f => f.T, f => f.Bad);
            Assert.Equal(Files.TopFilesMax + 2, shown.Count);
            Assert.Equal(2, shown.Count(f => f.Bad));
            Assert.Contains(files.Last(), shown);
            Assert.Equal(shown.OrderBy(f => f.T), shown);
            Assert.Equal(files.Count, Files.TopShown(files, f => f.T, f => f.Bad, int.MaxValue).Count);   // -nowhitelist
        }

        [Theory]
        [InlineData(@"C:\Users\anna\AppData\Local\ifwf.e4", true)]
        [InlineData(@"C:\Users\anna\AppData\Local\Svie24xHm5.png", true)]
        [InlineData(@"C:\Users\anna\AppData\Local\svie24xhm5.png", false)]
        [InlineData(@"C:\Users\anna\Pictures\ql2vj.png", false)]
        public void TheRecurringNamesAreAFamily(string path, bool hit) =>
            Assert.Equal(hit, Autodetect.Patterns.Match("path", path).Any(p => p.ToString().Contains("ClickFix cmd loader") || p.Family == "ClickFix cmd loader"));
    }
}
