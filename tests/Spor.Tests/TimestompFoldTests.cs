using System;
using System.Collections.Generic;
using System.Linq;
using Spor.Modules;
using Xunit;

namespace Spor.Tests
{
    /// <summary>
    /// TIMESTOMPING folds (Spor 0.16.0): an install's files written with package times (wintry-mirror: 465 SUMMARY lines from the
    /// LibreOffice MSI) and bursts of set times are no longer one SUMMARY line each; a file that could be malware keeps its line.
    /// </summary>
    public class TimestompFoldTests
    {
        static readonly DateTime Installed = new DateTime(2026, 12, 4, 3, 18, 38, DateTimeKind.Utc);   // LibreOffice's Uninstall key

        [Theory]
        [InlineData(@"C:\Program Files\LibreOffice\share\extensions\nlpsolver\nlpsolver.jar", -1, true)]          // 03:17:29
        [InlineData(@"C:\Program Files\LibreOffice\help\en-US\bookmarks.js", -5, true)]                           // 03:13:42 (help pack)
        [InlineData(@"C:\Program Files\LibreOffice\program\soffice.exe", -29, true)]
        [InlineData(@"C:\Program Files\LibreOffice\program\soffice.exe", -45, false)]                             // long before the install
        [InlineData(@"C:\Program Files\LibreOffice\program\soffice.exe", 10, false)]                              // after it
        [InlineData(@"C:\Program Files\LibreOffice\program\invoice.pdf.exe", -1, false)]                          // a strong flag of its own
        public void InstallFold(string path, int minutes, bool folded) =>
            Assert.Equal(folded, Timestomp.InstallFold(path, Installed.AddMinutes(minutes), Installed));

        [Fact]
        public void NoInstallNoFold() => Assert.False(Timestomp.InstallFold(@"C:\Program Files\x\a.jar", Installed, null));

        [Fact]
        public void ADropLocationIsNeverFolded() =>
            Assert.False(Timestomp.InstallFold(@"C:\Users\anna\AppData\Local\Temp\a.exe", Installed, Installed));

        [Theory]
        [InlineData(@"C:\Users\anna\Downloads\a.js", "-", true)]                    // drop location
        [InlineData(@"E:\Games\x\red4ext.dll", "unsigned", true)]                   // an unsigned library
        [InlineData(@"E:\Games\x\red4ext.dll", "-", false)]                         // validly signed
        [InlineData(@"C:\Users\anna\OneDrive\x\main.js", "-", false)]               // a script: folds
        public void WhatKeepsItsLine(string path, string status, bool keeps) => Assert.Equal(keeps, Timestomp.BurstKeeps(path, status));

        [Theory]
        [InlineData(@"C:\Users\anna\OneDrive\Docs\Sub\a.js", @"C:\Users\anna\OneDrive")]
        [InlineData(@"C:\Users\anna\AppData\Roaming\CELSYSUserData\CELSYS\x\a.zip", @"C:\Users\anna\AppData\Roaming\CELSYSUserData")]
        [InlineData(@"C:\Program Files\WindowsApps\Pkg_1.0\a.dll", @"C:\Program Files\WindowsApps")]
        [InlineData(@"F:\Documents\zato tl\www\a.js", @"F:\Documents\zato tl")]
        public void BurstRoots(string path, string root) => Assert.Equal(root, Timestomp.BurstRoot(path));

        static List<(string Path, DateTime Changed, int Count, bool Keep)> Files(int n, int secondsApart, string folder = @"C:\Users\anna\OneDrive\x")
        {
            var t = new DateTime(2026, 11, 20, 11, 7, 0, DateTimeKind.Utc);
            return Enumerable.Range(0, n).Select(i => ($"{folder}\\f{i}.js", t.AddSeconds(i * secondsApart), 1, false)).ToList();
        }

        [Fact]
        public void TenFilesWithinFiveMinutesAreOneLine()
        {
            var b = Timestomp.Bursts(Files(12, 20));
            Assert.Equal((@"C:\Users\anna\OneDrive", 11), b[@"C:\Users\anna\OneDrive\x\f0.js"]);
            Assert.Equal(11, b.Count(kv => kv.Value.Root == null));
        }

        [Fact]
        public void NineFilesStayLines() => Assert.Empty(Timestomp.Bursts(Files(9, 20)));

        [Fact]
        public void FilesFarApartAreNoBurst() => Assert.Empty(Timestomp.Bursts(Files(12, 60 * 6)));

        [Fact]
        public void ABatchCountsWithItsFiles()
        {
            // two same-second batches of 5 files each: 10 files
            var t = new DateTime(2026, 11, 20, 11, 7, 0, DateTimeKind.Utc);
            var b = Timestomp.Bursts(new List<(string, DateTime, int, bool)> { (@"C:\x\y\a.jar", t, 5, false), (@"C:\x\y\b.jar", t.AddMinutes(1), 5, false) });
            Assert.Equal(9, b[@"C:\x\y\a.jar"].More);
        }

        [Fact]
        public void AFileThatKeepsItsLineIsNotInTheBurst()
        {
            var f = Files(12, 20);
            f[3] = (f[3].Path, f[3].Changed, 1, true);
            var b = Timestomp.Bursts(f);
            Assert.False(b.ContainsKey(f[3].Path));
            Assert.Equal(10, b[f[0].Path].More);
        }
    }
}
