using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using Spor.Modules;
using Xunit;

namespace Spor.Tests
{
    /// <summary>
    /// NWHStealer's miner in a fake Store app folder (enchanted-lake, Spor 0.20.0): the folder, the old ShimCache finding's marks,
    /// the excluded folders for Autodetect; and Bun-compiled loaders.
    /// </summary>
    public class LogReview21Tests
    {
        const string Fake = @"C:\Users\anna\AppData\Local\Packages\Microsoft.Windows.PeopleExperienceHost_gw1n1c2fhyeqy";
        const string Miner = Fake + @"\AC\Temp\RuntimeBroker.exe";
        static readonly DateTime At = new DateTime(2026, 9, 18, 16, 35, 52, DateTimeKind.Utc);

        // ---- a Store app folder named like Windows' own with another publisher ID ----

        [Theory]
        [InlineData(Miner, true)]
        [InlineData(Fake, true)]
        [InlineData(@"C:\Users\anna\AppData\Local\Packages\microsoft.windows.peopleexperiencehost_GW1N1C2FHYEQY\x.exe", true)]
        [InlineData(@"C:\Users\anna\AppData\Local\Packages\Microsoft.Windows.PeopleExperienceHost_cw5n1h2txyewy\AC\Temp\x.exe", false)]
        [InlineData(@"C:\Users\anna\AppData\Local\Packages\Microsoft.Windows.Photos_8wekyb3d8bbwe\LocalState\x.exe", false)]
        [InlineData(@"C:\Users\anna\AppData\Local\Packages\Microsoft.SkypeApp_kzf8qxf38zg5c\x.exe", false)]   // not Microsoft.Windows.*
        [InlineData(@"C:\Users\anna\AppData\Local\Packages\SpotifyAB.SpotifyMusic_zpdnekdrzrea0\x.exe", false)]
        [InlineData(@"C:\Users\anna\AppData\Local\Packages\Microsoft.Windows.Search_cw5n1h2txyewyx\x.exe", false)]   // 14 characters: no ID
        [InlineData(@"C:\Users\anna\AppData\Local\Vendor\Microsoft.Windows.Search_gw1n1c2fhyeqy\x.exe", false)]      // not in Packages
        public void AFakeStoreAppFolderPosesAsWindows(string path, bool fake)
        {
            var hits = Rules.FlagReasons(path).Where(r => r.Flag == Rules.PosesAsFlag).ToList();
            Assert.Equal(fake, hits.Count == 1);
            if (fake) Assert.Contains("publisher ID gw1n1c2fhyeqy", hits[0].Reason, StringComparison.OrdinalIgnoreCase);
        }

        [Fact]
        public void TheReasonNamesTheAppAndTheId() =>
            Assert.Equal("in a fake Store app folder: Microsoft.Windows.PeopleExperienceHost with publisher ID gw1n1c2fhyeqy (Windows' own end in "
                         + "cw5n1h2txyewy or 8wekyb3d8bbwe)", Rules.FakeStoreReason(Miner));

        [Theory]
        [InlineData(Fake, false)]                                                                                         // NEW FILES enters it
        [InlineData(@"C:\Users\anna\AppData\Local\Packages\Microsoft.Windows.PeopleExperienceHost_cw5n1h2txyewy", true)]
        [InlineData(@"C:\Users\anna\AppData\Local\Packages\Microsoft.Windows.Photos_8wekyb3d8bbwe", true)]
        [InlineData(@"C:\Users\anna\AppData\Local\Packages\Microsoft.SkypeApp_kzf8qxf38zg5c", true)]
        [InlineData(@"C:\Users\anna\AppData\Local\Packages\SpotifyAB.SpotifyMusic_zpdnekdrzrea0", true)]
        public void OnlyWindowsOwnStoreAppFoldersAreSkipped(string folder, bool skipped) => Assert.Equal(skipped, Util.StoreSkip(folder));

        // ---- old ShimCache findings: the file's marks, and Autodetect ----

        [Fact]
        public void AnOldShimCacheFindingGetsItsMarksAndIsObserved()
        {
            using (var c = new Ctx(new Options()))
            {
                c.MarkFolder(Fake, Security.InExclusionFlag, unsigned: true);
                c.PendingShim.Add((At, "Execution evidence", Miner, Miner + " [gone]", "ShimCache: file modified", new List<string> { Rules.PosesAsFlag }));
                Correlate.ShimCopies(c);
                var text = Miner + " [gone] => ShimCache: file modified";
                Assert.Contains(c.Findings, f => f.Module == "Execution evidence" && f.Text == text && f.T == At);
                Assert.Equal(new[] { Rules.PosesAsFlag, Security.InExclusionFlag }, c.FindingFlags["Execution evidence\n" + text]);
                Assert.Contains(c.Observed, o => o.Kind == "path" && o.Value == Miner && o.T == At);
            }
        }

        [Fact]
        public void AMarkFromLaterThanTheOldFileDoesNotApply()
        {
            using (var c = new Ctx(new Options()))
            {
                c.MarkFolder(Fake, Security.InExclusionFlag, unsigned: true, since: At.AddDays(30));   // excluded in the time window
                c.PendingShim.Add((At, "Execution evidence", Miner, Miner, "ShimCache: file modified", new List<string> { Rules.PosesAsFlag }));
                Correlate.ShimCopies(c);
                Assert.Equal(new[] { Rules.PosesAsFlag }, c.FindingFlags["Execution evidence\n" + Miner + " => ShimCache: file modified"]);
            }
        }

        // ---- Defender path exclusions: exists or gone, and the path for Autodetect ----

        [Fact]
        public void AnExcludedPathExistsOrIsGone()
        {
            var dir = Path.Combine(Path.GetTempPath(), "spor-excl-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(dir);
            try { Assert.Equal("exists", Security.ExclusionState(dir)); }
            finally { Directory.Delete(dir); }
            Assert.Equal("gone", Security.ExclusionState(dir));
        }

        [Theory]
        [InlineData(Fake, false, true, Fake + @"\")]
        [InlineData(Fake + @"\", false, false, Fake + @"\")]                           // gone, no extension: a folder
        [InlineData(@"C:\Users\anna\AppData\Local\x\a.exe", false, false, @"C:\Users\anna\AppData\Local\x\a.exe")]   // gone program
        [InlineData(@"C:\Users\anna\AppData\Local\x\a.exe", true, false, @"C:\Users\anna\AppData\Local\x\a.exe")]
        [InlineData(@"C:\Users\anna\Games\v1.2", false, true, @"C:\Users\anna\Games\v1.2\")]                         // a folder with a dot
        [InlineData(@"C:\", false, true, @"C:\")]
        public void AnExcludedPathAsAutodetectGetsIt(string path, bool isFile, bool isDir, string key) =>
            Assert.Equal(key, Security.ExcludedPathKey(path, isFile, isDir));

        [Theory]
        [InlineData(Fake + @"\")]
        [InlineData(@"C:\Users\anna\AppData\Local\Microsoft\OfficeBroker\")]
        public void AnExcludedFamilyFolderIsNamed(string folder)
        {
            using (var c = new Ctx(new Options()))
            {
                c.Observe("path", folder, DateTime.UtcNow.AddHours(-1), "Defender exclusion (Paths (policy)): " + folder.TrimEnd('\\'));
                Autodetect.Run(c);
                Assert.Contains(c.Findings, f => f.Text.Contains(Autodetect.Flag) && f.Text.Contains("NWHStealer"));
            }
        }

        [Theory]
        [InlineData(@"\RuntimeBrokerService", true)]
        [InlineData(@"\WindowsSystemService", true)]
        [InlineData(@"\Microsoft\Windows\WindowsSystemService", false)]
        public void NwhStealersTasks(string task, bool hit)
        {
            using (var c = new Ctx(new Options()))
            {
                c.Observe("task", task, DateTime.UtcNow.AddHours(-1));
                Autodetect.Run(c);
                Assert.Equal(hit, c.Findings.Any(f => f.Text.Contains("NWHStealer")));
            }
        }

        // ---- Bun-compiled programs ----

        [Theory]
        [InlineData(".bun", "a .bun section")]
        [InlineData(".bundata", "a .bundata section")]
        [InlineData(".buncode", "a .buncode section")]
        [InlineData(".data", null)]
        [InlineData(".bunx", null)]
        public void ABunSection(string section, string payload) =>
            Assert.Equal(payload, Pe.BunPayload(new MemoryStream(new PeBuilder().SectionName(section).Build())));

        [Fact]
        public void OlderBunBuildsEndWithATrailer() =>
            Assert.Equal("a Bun trailer", Pe.BunPayload(new MemoryStream(new PeBuilder().Overlay(Encoding.ASCII.GetBytes("js\n" + Pe.BunTrailer + "\n")).Build())));

        [Fact]
        public void TheTrailerAloneIsNoProgram() =>
            Assert.Null(Pe.BunPayload(new MemoryStream(Encoding.ASCII.GetBytes(new string('x', 200) + Pe.BunTrailer + "\n"))));

        [Fact]
        public void TheSectionNamesAreRead()
        {
            Assert.Equal(new[] { ".bun" }, Pe.Parse(new MemoryStream(new PeBuilder().SectionName(".bun").Build())).Sections);
            Assert.Equal(new[] { ".data" }, Pe.SectionNames(new MemoryStream(new PeBuilder().Build())));
            Assert.Empty(Pe.SectionNames(new MemoryStream(new byte[100])));
        }

        [Theory]
        [InlineData(@"C:\Users\anna\AppData\Local\Temp\x.exe", "a .bun section", false, "drop location")]
        [InlineData(@"C:\Users\anna\Downloads\setup.exe", "a Bun trailer", false, "drop location")]
        [InlineData(@"C:\Users\anna\AppData\Local\Programs\Vendor\Tool\tool.exe", "a .bun section", false, null)]   // installed
        [InlineData(@"C:\Users\anna\AppData\Local\Temp\x.exe", "a .bun section", true, null)]                        // validly signed
        [InlineData(@"C:\Users\anna\AppData\Local\Temp\x.exe", null, false, null)]                                   // no Bun program
        public void ABunLoader(string path, string payload, bool valid, string where)
        {
            var r = Rules.BunLoader(path, payload, valid);
            if (where == null) Assert.Null(r);
            else Assert.Equal($"Bun-compiled JavaScript program ({payload}) without a valid signature in a {where}", r);
        }

        [Fact]
        public void ABunLoaderOnTheTimelineIsMarked()
        {
            var dir = Path.Combine(Path.GetTempPath(), "spor-bun-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(dir);
            var exe = Path.Combine(dir, "loader.exe");
            var plain = Path.Combine(dir, "plain.exe");
            try
            {
                File.WriteAllBytes(exe, new PeBuilder().SectionName(".bun").Build());
                File.WriteAllBytes(plain, new PeBuilder().Build());
                using (var c = new Ctx(new Options()))
                {
                    c.Event(DateTime.UtcNow.AddMinutes(-5), "NEW", exe);
                    c.Event(DateTime.UtcNow.AddMinutes(-5), "NEW", plain);
                    Correlate.BunLoaders(c);
                    Assert.Contains(Correlate.RuntimeFlag, c.MarksOf(exe));
                    Assert.Contains(Why.Of(exe, Correlate.RuntimeFlag), r => r.StartsWith("Bun-compiled JavaScript program (a .bun section)"));
                    Assert.Empty(c.MarksOf(plain));
                }
            }
            finally { Directory.Delete(dir, true); }
        }
    }
}
