using System;
using System.Collections.Generic;
using System.Linq;
using Spor.Modules;
using Xunit;

namespace Spor.Tests
{
    /// <summary>
    /// autumn-hawk (Spor 0.23.0): DISM's own files filled the list of created and deleted files, so it did not reach back to the time of
    /// the malware; a ScreenConnect installer in Downloads had no flag; the user's full Defender scan that never finished was missing.
    /// </summary>
    public class AutumnHawkTests
    {
        [Fact]
        public void AMergedLineShowsOnlyItsOwnFilesDeletion()
        {
            var t = new System.DateTime(2026, 12, 21, 10, 26, 48, System.DateTimeKind.Utc);
            const string a = @"C:\Users\anna\AppData\Local\Temp\x_1\setup.exe", b = @"C:\Users\anna\AppData\Local\Temp\x_2\setup.exe";
            var first = new TEvent { T = t, Src = "USN", Path = a, Extra = "deleted 2026-12-21 10:26:49 (change journal)" };
            var last = new TEvent { T = t.AddMinutes(1), Src = "USN", Path = b, Extra = "deleted 2026-12-21 10:27:50 (change journal)" };
            Assert.True(Scanner.OtherDeleted(first, b));
            Assert.False(Scanner.OtherDeleted(last, b.ToUpperInvariant()));
            Assert.False(Scanner.OtherDeleted(new TEvent { T = t, Src = "PF", Path = a }, b));
            Assert.Equal("; deleted 2026-12-21 10:26:49 (change journal)", Scanner.DeletedNote(new[] { first }));
            Assert.Equal("", Scanner.DeletedNote(new[] { new TEvent { T = t, Src = "PF", Path = a, Extra = "x" } }));
        }

        static readonly DateTime T = new DateTime(2026, 12, 19, 18, 10, 0, DateTimeKind.Utc);
        const string Temp = @"C:\Users\anna\AppData\Local\Temp\";
        const string Dism = Temp + @"60C20A57-E268-49C4-B79F-5F907931FB2B\";
        static readonly string[] DismFiles =
        {
            "DismHost.exe", "AppxProvider.dll", "AssocProvider.dll", "CbsProvider.dll", "DismCore.dll", "DismCorePS.dll", "DismProv.dll", "DmiProvider.dll",
            "FfuProvider.dll", "FolderProvider.dll", "GenericProvider.dll", "IBSProvider.dll", "ImagingProvider.dll", "IntlProvider.dll", "LogProvider.dll",
            "MsiProvider.dll", "OfflineSetupProvider.dll", "OSProvider.dll", "ProvProvider.dll", "SetupPlatformProvider.dll", "SmiProvider.dll",
            "SysprepProvider.dll", "TransmogProvider.dll", "UnattendProvider.dll", "VhdProvider.dll", "WimProvider.dll",
        };

        static (DateTime, DateTime, string) G(string path, double minutes = 0) => (T.AddMinutes(minutes), T.AddMinutes(minutes + 1), path);
        static List<(DateTime, DateTime, string)> Many(int n, string folder, double minutes = 0) =>
            Enumerable.Range(0, n).Select(i => G($"{folder}f{i}.dll", minutes + i / 60.0)).ToList();
        static List<string> Paths(IEnumerable<Timestomp.GoneLine> lines) => lines.SelectMany(l => l.Files).Select(f => f.Path).ToList();

        // ---- 1. files created and deleted again ----

        [Fact]
        public void DismsFilesAreCountedAForeignOneIsListed()
        {
            var plan = Timestomp.PlanGone(DismFiles.Select(n => G(Dism + n)).Append(G(Dism + "payload.exe")), true);
            Assert.Equal(26, plan.Dism.Count);
            Assert.Equal(Dism + "payload.exe", Assert.Single(plan.Lines).Files[0].Path);
        }

        [Fact]
        public void AGuidFolderWithoutDismHostIsNotDism()
        {
            var plan = Timestomp.PlanGone(DismFiles.Skip(1).Select(n => G(Dism + n)), true);
            Assert.Empty(plan.Dism);
            Assert.Equal(25, Assert.Single(plan.Lines).Files.Count);
        }

        [Fact]
        public void TheMalwareKeepsItsLines()
        {
            var malware = new[] { "c9Dy85QO.exe", "Gelhn83V.exe", "MTD3i4lb.exe" }.Select(n => @"C:\Users\anna\AppData\Roaming\" + n).ToList();
            var later = Enumerable.Range(0, 70).Select(i => G($@"{Temp}x{i}\setup.dll", 120 + i));   // 70 newer folders with a file each
            var plan = Timestomp.PlanGone(malware.Select(p => G(p)).Concat(later), true);
            Assert.All(malware, p => Assert.Contains(plan.Lines, l => l.Folder == null && l.Files[0].Path == p));
            Assert.Equal(Timestomp.ShortLivedMax + 3, plan.Lines.Count);
            Assert.Equal(30, plan.Omitted.Count);
            Assert.Contains($@"{Temp}x0\setup.dll", Paths(plan.Omitted));   // the oldest are left out
        }

        [Fact]
        public void AFolderIsOneLineAndCountsOnceForTheLimit()
        {
            var plan = Timestomp.PlanGone(Enumerable.Range(0, 30).SelectMany(i => Many(10, $@"{Temp}app{i}\", i)), true);
            Assert.Equal(30, plan.Lines.Count);
            Assert.Empty(plan.Omitted);
            Assert.All(plan.Lines, l => Assert.Equal(10, l.Files.Count));
        }

        [Fact]
        public void FourFilesOfAFolderStayLines() => Assert.All(Timestomp.PlanGone(Many(4, Temp + @"x\"), true).Lines, l => Assert.Null(l.Folder));

        [Fact]
        public void APauseStartsANewLine() =>
            Assert.Equal(2, Timestomp.PlanGone(Many(5, Temp + @"x\").Concat(Many(5, Temp + @"x\", 120)), true).Lines.Count);

        [Theory]
        [InlineData(@"C:\$Recycle.Bin\S-1-5-21-1-2-3-1001\$RV3YELL\valve\cl_dlls\client.dll", @"C:\$Recycle.Bin\S-1-5-21-1-2-3-1001")]
        [InlineData(@"D:\$RECYCLE.BIN\S-1-5-21-1-2-3-1001\$RAAA.exe", @"D:\$RECYCLE.BIN\S-1-5-21-1-2-3-1001")]
        [InlineData(Temp + @"a\b.dll", Temp + "a")]
        [InlineData(Temp + "b.dll", @"C:\Users\anna\AppData\Local\Temp")]
        [InlineData(@"C:\Users\anna\Desktop\Game\hl.exe", @"C:\Users\anna\Desktop\Game")]
        [InlineData(@"C:\Users\Public\.ff_tmp\prefs.js", @"C:\Users\Public\.ff_tmp")]
        [InlineData(@"D:\Apocalypter\BepInEx\plugins\Vistas\a.dll", @"D:\Apocalypter\BepInEx")]
        public void TheFolderAFileIsFoldedInto(string path, string folder) => Assert.Equal(folder, Timestomp.GoneFolder(path));

        [Theory]
        [InlineData(@"C:\Users\anna\AppData\Roaming\c9Dy85QO.exe", true)]
        [InlineData(@"C:\Users\anna\AppData\Local\x.exe", true)]
        [InlineData(@"C:\ProgramData\wildrig.exe", true)]
        [InlineData(@"H:\Downloads\x.exe", true)]
        [InlineData(@"C:\Users\Public\x.exe", true)]
        [InlineData(Temp + @"x\invoice.pdf.exe", true)]    // a strong flag of its own
        [InlineData(Temp + "x.exe", false)]
        [InlineData(@"C:\Users\anna\Desktop\Game\hl.exe", false)]
        public void FilesThatKeepTheirLine(string path, bool keeps) => Assert.Equal(keeps, Timestomp.KeepsLine(path));

        [Fact]
        public void WindowsStagingIsCounted()
        {
            var plan = Timestomp.PlanGone(new[]
            {
                G(@"C:\$WINDOWS.~BT\NewOS\Windows\System32\Recovery\b9cc1ad7\Windows\WinSxS\x86_a\a.dll"),
                G(@"C:\ProgramData\Microsoft\Windows\Containers\Layers\5cdeae44\Files\Windows\WinSxS\msil_b\b.dll"),
            }, true);
            Assert.Equal(2, plan.Staging.Count);
            Assert.Empty(plan.Lines);
        }

        [Fact]
        public void WithoutTheWhitelistEveryFileIsALine()
        {
            var plan = Timestomp.PlanGone(DismFiles.Select(n => G(Dism + n)).Concat(Many(300, Temp + @"x\")), false);
            Assert.Equal(326, plan.Lines.Count);
            Assert.All(plan.Lines, l => Assert.Null(l.Folder));
            Assert.Empty(plan.Dism);
            Assert.Empty(plan.Omitted);
        }

        [Fact]
        public void TheSameFileInSimilarFoldersIsOneLine()
        {
            // a test run every few minutes, 60 times, and one older dropper that would have been pushed out
            var ids = Enumerable.Range(0, 60).Select(i => (0x0839010c + i * 7919).ToString("x8")).ToList();
            var plan = Timestomp.PlanGone(ids.SelectMany((id, i) => new[] { G($@"{Temp}app_{id}\setup.exe", 10 + i), G($@"{Temp}app_{id}\version.dll", 10 + i) })
                                             .Append(G(Temp + @"kq\drop.exe")), true, n => n == "version.dll");
            Assert.Equal(3, plan.Lines.Count);
            Assert.Empty(plan.Omitted);
            Assert.Equal(Temp + @"kq\drop.exe", plan.Lines[0].Files[0].Path);
            var setup = plan.Lines.Single(l => l.Files[0].Path.EndsWith("setup.exe"));
            Assert.Equal($@"{Temp}app_{ids[59]}\setup.exe", setup.Files[0].Path);   // the newest stands for them
            Assert.Equal(60, setup.AllFiles.Count());
            Assert.Equal("also in 59 similar folders since 2026-12-19 18:20:00", Timestomp.SimilarText(setup));
            var paths = Timestomp.SimilarPaths(setup, p => p + " [gone]");
            Assert.Equal(Timestomp.SimilarMax + 1, paths.Count);
            Assert.Equal(("path", $@"{Temp}app_{ids[49]}\setup.exe [gone] => 2026-12-19 19:09:00; deleted 2026-12-19 19:10:00"), paths[0]);
            Assert.Equal(("info", "+49 older ones (-nowhitelist lists them)"), paths[Timestomp.SimilarMax]);
        }

        [Fact]
        public void SimilarFoldersWithTheSameFilesAreOneLineOthersAreNot()
        {
            const string a = Temp + @"x_0839010c\", b = Temp + @"x_36ed1bcf\";
            var line = Assert.Single(Timestomp.PlanGone(Many(6, a).Concat(Many(6, b, 5)), true).Lines);
            Assert.Equal(b.TrimEnd('\\'), line.Folder);
            Assert.Equal(6, line.Files.Count);
            Assert.Equal((("path", a + " => 2026-12-19 18:10:00; deleted 2026-12-19 18:11:05")), Assert.Single(Timestomp.SimilarPaths(line, p => p)));
            // the older folder used twice, with a pause: its earlier run keeps a line
            var twice = Timestomp.PlanGone(Many(6, a).Concat(Many(6, a, 120)).Concat(Many(6, b, 130)), true).Lines;
            Assert.Equal(new[] { 0, 1 }, twice.Select(l => l.Similar.Count));
            // other files in it: another program
            Assert.Equal(2, Timestomp.PlanGone(Many(6, a).Concat(Many(7, b, 5)), true).Lines.Count);
            // names without a number or id in the folder stay apart
            Assert.Equal(2, Timestomp.PlanGone(new[] { G(Temp + @"abc\setup.exe"), G(Temp + @"xyz\setup.exe") }, true).Lines.Count);
        }

        [Fact]
        public void FilesThatKeepTheirLineAreNotMerged() =>
            Assert.Equal(2, Timestomp.PlanGone(new[] { G(Temp + @"x_0839010c\invoice.pdf.exe"), G(Temp + @"x_36ed1bcf\invoice.pdf.exe") }, true).Lines.Count);

        [Fact]
        public void AFoldedLineNamesItsFiles()
        {
            var files = Many(30, Temp + @"x\sub\");
            var (text, more) = Timestomp.GoneText(Assert.Single(Timestomp.PlanGone(files, true).Lines), Temp + "x");
            Assert.Equal(Temp + @"x\ => 30 DLLs created and deleted again, last deleted 2026-12-19 18:11:29", text);
            Assert.StartsWith(@"sub\f0.dll, sub\f1.dll, ", more[0].Value);   // paths below the folder
            Assert.All(more.Take(more.Count - 1), m => Assert.Equal("files", m.Key));
            Assert.Equal(("info", "+10 more names"), more.Last());
        }

        [Fact]
        public void ProgramsAndScriptsOfAFolderKeepTheirLines()
        {
            var plan = Timestomp.PlanGone(Many(30, Temp + @"x\").Concat(new[] { G(Temp + @"x\run.exe"), G(Temp + @"x\a.ps1", 1) }), true);
            Assert.Equal(3, plan.Lines.Count);
            Assert.Equal(30, Assert.Single(plan.Lines, l => l.Folder != null).Files.Count);
            Assert.Equal(new[] { "run.exe", "a.ps1" }, plan.Lines.Where(l => l.Folder == null).Select(l => Util.Leaf(l.Files[0].Path)));
        }

        [Fact]
        public void AnUnpackedToolkitIsOneLineScriptsBeforeDlls()
        {
            var tools = Enumerable.Range(0, 11).Select(i => G($@"{Temp}kit\t{i}.{(i % 2 == 0 ? "exe" : "ps1")}", 1));
            var plan = Timestomp.PlanGone(Many(30, Temp + @"kit\").Concat(tools), true);
            var (text, more) = Timestomp.GoneText(Assert.Single(plan.Lines), Temp + "kit");
            Assert.Contains("41 programs, scripts and DLLs created", text);
            Assert.StartsWith("t0.exe, t1.ps1, ", more[0].Value);
            // ten are still a line each
            Assert.Equal(10, Timestomp.PlanGone(tools.Take(10), true).Lines.Count);
        }

        [Fact]
        public void LooseFilesInTempAreNeverFolded()
        {
            // sublime-zephyr: three random names next to an Edge updater
            var names = new[] { "MicrosoftEdgeUpdateSetup.exe", "KS9khEGC.exe", "KnL3Cp86.exe", "K9IM9UxB.exe", "a.dll", "b.dll" };
            Assert.All(Timestomp.PlanGone(names.Select(n => G(Temp + n)), true).Lines, l => Assert.Null(l.Folder));
            Assert.Equal(6, Timestomp.PlanGone(names.Select(n => G(Temp + n)), true).Lines.Count);
        }

        [Fact]
        public void TheRecycleBinIsFoldedWhateverTheType()
        {
            var files = Enumerable.Range(0, 6).Select(i => G($@"C:\$Recycle.Bin\S-1-5-21-1-2-3-1001\$R{i}\python{i}.exe")).Append(G(@"C:\$Recycle.Bin\S-1-5-21-1-2-3-1001\$R1\version.dll"));
            Assert.Equal(7, Assert.Single(Timestomp.PlanGone(files, true, n => n == "version.dll").Lines).Files.Count);
        }

        [Fact]
        public void AFileCreatedAgainAndAgainIsOneLine()
        {
            // async-driver: Users\Public\.ff_tmp\prefs.js, ten times
            var line = Assert.Single(Timestomp.PlanGone(Enumerable.Range(0, 10).Select(i => G(@"C:\Users\Public\.ff_tmp\prefs.js", i * 90)), true).Lines);
            Assert.Null(line.Folder);
            Assert.Equal(10, line.Files.Count);
            Assert.Equal(T.AddMinutes(810), line.At);   // the last time
        }

        [Fact]
        public void ADllWithAWindowsNameKeepsItsLine()
        {
            bool Windows(string n) => new[] { "version.dll", "msvcp140.dll", "d3dcompiler_47.dll" }.Contains(n.ToLowerInvariant());
            var plan = Timestomp.PlanGone(Many(30, Temp + @"x\").Concat(new[] { G(Temp + @"x\VERSION.dll"), G(Temp + @"x\msvcp140.dll"), G(Temp + @"x\D3DCOMPILER_47.DLL") }), true, Windows);
            Assert.Equal(Temp + @"x\VERSION.dll", Assert.Single(plan.Lines, l => l.Folder == null).Files[0].Path);
            Assert.Equal(32, Assert.Single(plan.Lines, l => l.Folder != null).Files.Count);   // runtime libraries are everywhere
            Assert.False(Timestomp.WindowsDllName(Temp + @"x\version.exe", n => true));
        }

        [Fact]
        public void RepeatsAndWindowsNamesOnTheLines()
        {
            using (var c = new Ctx(new Options()))
            {
                var t = DateTime.UtcNow.Date.AddDays(-2).AddHours(6);
                var gone = Enumerable.Range(0, 3).Select(i => (t.AddSeconds(i * 20), t.AddSeconds(i * 20 + 5), @"C:\Users\Public\.ff_tmp\prefs.js"))
                                     .Append((t, t.AddSeconds(5), Temp + @"x\version.dll")).ToList();
                Timestomp.ShortLivedFiles(c, gone);
                var first = Log.T(t);
                Assert.Contains($@"{Log.T(t.AddSeconds(40))} C:\Users\Public\.ff_tmp\prefs.js [gone] => deleted {Log.T(t.AddSeconds(45))}; +2 more times since {first}", c.Out.Lines);
                Assert.Contains($@"{first} {Temp}x\version.dll [gone] => deleted {Log.T(t.AddSeconds(5))}; named like a Windows DLL", c.Out.Lines);
                // the earlier times stay folded although they are within 2 minutes of the line's own event
                Assert.Equal(4, c.Events.Count);
                Assert.Equal(2, Scanner.Unfolded(c.Events).Count);
                Assert.Contains(c.Events, e => !e.Folded && e.Extra.EndsWith("(change journal); +2 more times since " + first));
            }
        }

        static TEvent Usn(string path, params string[] flags) =>
            new TEvent { T = T, Src = "USN", Path = path, Folded = true, Flags = flags.Length > 0 ? flags.ToList() : null };

        [Fact]
        public void TheTimelineWritesAFoldedFileOnlyWhenItSaysMore()
        {
            var plain = Usn(Temp + @"x\a.dll");
            var flagged = Usn(Temp + @"x\b.dll", "!defender-detected");
            var known = Usn(Temp + @"x\c.dll"); known.Known = "known malware X";
            var ran = Usn(Temp + @"x\d.exe");
            var run = new TEvent { T = T.AddSeconds(30), Src = "PF", Path = Temp + @"X\D.EXE" };
            var ranLater = Usn(Temp + @"x\e.exe");
            var later = new TEvent { T = T.AddHours(3), Src = "PF", Path = Temp + @"x\e.exe" };
            var shown = Scanner.Unfolded(new[] { plain, flagged, known, ran, run, ranLater, later });
            Assert.Equal(new[] { flagged, known, ran, run, later }, shown);
        }

        [Fact]
        public void AFlagOfAWholeFolderIsOneLine()
        {
            // a game folder the user excluded from Defender, 83 files of it deleted: not 83 SUMMARY lines
            var events = Enumerable.Range(0, 83).Select(i => Usn($@"D:\Games\App\f{i}.exe", "!in-defender-exclusion")).ToList();
            events.Add(Usn(@"D:\Games\App\bad.exe", "!defender-detected", "!in-defender-exclusion"));
            events.AddRange(Enumerable.Range(0, 4).Select(i => Usn($@"D:\Games\Other\f{i}.exe", "!in-defender-exclusion")));
            foreach (var e in events) e.Extra = "deleted";
            var shown = Scanner.Unfolded(events);
            Assert.Equal(6, shown.Count);
            Assert.Equal("deleted; +82 more files of this folder with the same flags, created and deleted again", shown[0].Extra);
            Assert.Equal(@"D:\Games\App\bad.exe", shown[1].Path);   // what Defender detected keeps its line
            Assert.Equal("deleted", events[0].Extra);                // the event itself is unchanged
        }

        [Fact]
        public void TheClickFixChecksSeeFoldedFilesButNotDisms()
        {
            var cmd = T.AddMinutes(-1);
            Assert.True(Correlate.RunDialogChain("cmd", cmd, new[] { Usn(Temp + @"x\a.dll") }).Strong);
            var dism = Usn(Dism + "DismHost.exe"); dism.Noise = true;
            Assert.False(Correlate.RunDialogChain("cmd", cmd, new[] { dism }).Strong);
        }

        [Fact]
        public void TheSectionAndItsTimelineEvents()
        {
            using (var c = new Ctx(new Options()))
            {
                var t = DateTime.UtcNow.AddDays(-2);
                (DateTime, DateTime, string) At(string path, int s) => (t.AddSeconds(s), t.AddSeconds(s + 60), path);
                var gone = DismFiles.Select(n => At(Dism + n, 100)).Concat(Enumerable.Range(0, 6).Select(i => At($@"{Temp}app\f{i}.dll", i)))
                                    .Append(At(@"C:\Users\anna\AppData\Roaming\Gelhn83V.exe", 50)).ToList();
                Timestomp.ShortLivedFiles(c, gone);
                var log = c.Out.Lines.ToList();
                Assert.Contains(log, l => l.StartsWith("(Hidden: 26 files of DISM"));
                Assert.Contains(log, l => l.Contains(@"\Temp\app\ => 6 DLLs created and deleted again, last deleted "));
                Assert.Contains("    files: f0.dll, f1.dll, f2.dll, f3.dll, f4.dll, f5.dll", log);
                Assert.Contains(log, l => l.Contains(@"\AppData\Roaming\Gelhn83V.exe [gone] => deleted "));
                Assert.DoesNotContain(log, l => l.Contains("DismHost.exe"));
                // every file is an event, the timeline writes two lines; a detection brings a hidden file back
                Assert.Equal(33, c.Events.Count(e => e.Path != null));
                Assert.Equal(2, Scanner.Unfolded(c.Events).Count);
                c.MarkPath(Dism + "DismCore.dll", "!defender-detected");
                c.ApplyMarks();
                Assert.Contains(Scanner.Unfolded(c.Events), e => e.Path == Dism + "DismCore.dll");
            }
        }

        // ---- 2. remote access tools on disk ----

        static string OnDisk(string path, string signer, bool valid, string company, string product) =>
            Rmm.OnDisk(Rmm.Tools, path, signer, valid, company, product, null)?.Tool;

        [Theory]
        [InlineData(@"C:\Users\anna\Downloads\ScreenConnect.ClientSetup.exe", "ConnectWise, LLC", true, "ScreenConnect", "ScreenConnect")]
        [InlineData(@"C:\Users\anna\Downloads\invoice.exe", "ConnectWise, LLC", true, "ScreenConnect", "ScreenConnect")]      // renamed
        [InlineData(@"C:\Users\anna\Downloads\ScreenConnect.ClientSetup.msi", "ConnectWise, LLC", true, null, "ScreenConnect")]   // an .msi has no version information
        [InlineData(@"C:\Users\anna\Downloads\ScreenConnect.ClientSetup.msi", null, false, null, null)]                    // the name alone is not enough
        [InlineData(@"C:\Users\anna\Downloads\AnyDesk.exe", "AnyDesk Software GmbH", true, "AnyDesk", "AnyDesk")]
        [InlineData(@"C:\Users\anna\Downloads\usb-network-gate.exe", "Element 5 Limited Liability Company", true, "USB Network Gate", null)]   // device sharing
        [InlineData(@"C:\Users\anna\Downloads\steam.exe", "Valve Corp.", true, "Steam", null)]
        public void ToolsOnDisk(string path, string signer, bool valid, string product, string tool) => Assert.Equal(tool, OnDisk(path, signer, valid, null, product));

        [Fact]
        public void WhetherAToolOnDiskRan()
        {
            Assert.Equal("no run trace in the time window", Rmm.RunTraces(new[] { "SC", "NEW", "DL" }));   // ShimCache is no proof
            Assert.Equal("run traces: PF, BAM", Rmm.RunTraces(new[] { "BAM", "NEW", "PF", "PF" }));
        }

        // ---- 3. Defender scans ----

        const string Sys = "S-1-5-18", User = "S-1-5-21-1-2-3-1001";
        static Security.ScanEvent Scan(int id, string kind, double minutes = 0, string reason = null, string text = null, string sid = User) =>
            new Security.ScanEvent { T = T.AddMinutes(minutes), Id = id, Kind = kind, Reason = reason, ReasonText = text, Sid = sid, User = sid == Sys ? @"NT-AUTORITÄT\SYSTEM" : @"PC\anna" };

        [Fact]
        public void TheUsersAbortedFullScanIsListed()
        {
            var (lines, skipped, _) = Security.ScanLines(new[] { Scan(1002, "2", 0, "0", "Unbekannt"), Scan(1002, "1", 4, "4", "Die geplante Überprüfung wurde übersprungen", Sys) });
            Assert.Equal(@"Defender full scan aborted: reason 0 (Unbekannt); started by PC\anna", Assert.Single(lines).Text);
            Assert.Equal(1, skipped);
        }

        [Fact]
        public void CompletedScans()
        {
            var full = Scan(1001, "2", 1); full.Took = new TimeSpan(26, 3, 26);
            var (lines, _, quick) = Security.ScanLines(new[] { Scan(1001, "1", 9), Scan(1001, "1", 2), full, Scan(1001, "3", 3) });
            Assert.Equal(new[] { @"Defender full scan completed in 26:03:26; started by PC\anna", @"Defender custom scan completed; started by PC\anna" }, lines.Select(l => l.Text));
            Assert.Equal(new[] { T.AddMinutes(2), T.AddMinutes(9) }, quick);
        }

        [Fact]
        public void AFailedScanHasItsError()
        {
            var e = Scan(1005, "2"); e.Error = "0x80508023"; e.ErrorText = "The program could not find the malware";
            Assert.Equal(@"Defender full scan failed: error 0x80508023 (The program could not find the malware); started by PC\anna", Security.ScanText(e));
        }

        [Fact]
        public void RepeatsOfSystemsQuickScanAreOneLineAUsersAreNot()
        {
            var sys = Enumerable.Range(0, 5).Select(i => Scan(1002, "1", i * 60, "3", "RPC", Sys));
            var user = Enumerable.Range(0, 2).Select(i => Scan(1002, "1", 500 + i, "3", "RPC"));
            var (lines, _, _) = Security.ScanLines(sys.Concat(user));
            Assert.Equal(3, lines.Count);
            Assert.Equal(T.AddMinutes(240), lines[0].T);   // at its last time
            Assert.Equal("Defender quick scan aborted: connection to Defender closed (RPC rundown); started by SYSTEM; +4 more times since 2026-12-19 18:10:00", lines[0].Text);
        }

        [Theory]
        [InlineData("Ŝčĥέδυŀěð şçąη ẁąŝ şκíφφэδ", null)]                       // Microsoft's test text, seen on real PCs
        [InlineData("ГРČ ċǿñпэćтĭǿπ ґџńðõŵй", null)]
        [InlineData("RPC-Verbindungsübersicht", "RPC-Verbindungsübersicht")]
        [InlineData("Сканирование остановлено (RPC)", "Сканирование остановлено (RPC)")]   // Russian stays
        [InlineData("Η σάρωση διακόπηκε", "Η σάρωση διακόπηκε")]                          // Greek too
        [InlineData("Přeskočeno, žádná změna", "Přeskočeno, žádná změna")]
        [InlineData("", null)]
        public void UnreadableTextIsLeftOut(string text, string shown) => Assert.Equal(shown, Security.Readable(text));

        [Fact]
        public void AnUnknownScanTypeKeepsWindowsWord()
        {
            var e = Scan(1002, "9", 0, "7"); e.KindText = "Offlineüberprüfung";
            Assert.Equal(@"Defender scan (Offlineüberprüfung) aborted: reason 7; started by PC\anna", Security.ScanText(e));
        }
    }
}
