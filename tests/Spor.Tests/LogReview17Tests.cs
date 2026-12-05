using System;
using System.Collections.Generic;
using System.Linq;
using Spor.Modules;
using Xunit;

namespace Spor.Tests
{
    /// <summary>
    /// What the review of eight 0.12.0 to 0.17.0 logs (December 2026) found wrong or noisy, as pure checks with the strings of those
    /// logs (user names changed): a signed file manager marked as a loader, a Defender detection with no name, FRSTEnglish's files
    /// flagged as timestomped, folder names taken for ClickFix text, 70 SUMMARY lines of Defender exclusions, 493 of one stealer.
    /// </summary>
    [Collection("static rules")]   // Rules.Whitelist
    public class LogReview17Tests
    {
        static readonly DateTime At = new DateTime(2026, 12, 1, 14, 2, 11, DateTimeKind.Utc);

        // ---------------- a signed program does not inherit a loaded file's known-malware mark ----------------

        const string Payload = @"C:\Users\anna\AppData\Local\Microsoft\Office\Cache\334A110A\ONENOTERUNTIMEBROKER.EXE";

        [Theory]
        [InlineData(@"C:\Users\anna\AppData\Local\Voidstar\FilePilot\FPilot.exe", true, false)]    // read the payload for its icon
        [InlineData(@"C:\Users\anna\AppData\Local\Voidstar\FilePilot\FPilot.exe", false, true)]    // unsigned (or gone): a dropper
        [InlineData(@"C:\Users\anna\AppData\Local\Temp\setup.exe", true, true)]                   // a drop location: signed or not
        [InlineData(@"C:\Users\anna\AppData\Local\Microsoft\Office\Cache\run.exe", true, true)]   // the payload is in its folder
        [InlineData(@"C:\Windows\explorer.exe", false, false)]                                    // trusted location
        public void WhoLoadedKnownMalware(string program, bool signed, bool relates) =>
            Assert.Equal(relates, Prefetch.Relates(program, Payload, () => signed));

        [Theory]   // review: a signed interpreter runs the malware's scripts, its prefetch still relates
        [InlineData(@"C:\Users\anna\AppData\Local\Programs\Python\Python312\python.exe")]
        [InlineData(@"C:\Users\anna\AppData\Roaming\Svc\AutoIt3.exe")]
        [InlineData(@"C:\Users\anna\AppData\Local\nodejs\node.exe")]
        public void ASignedInterpreterRelates(string program) => Assert.True(Prefetch.Relates(program, Payload, () => true));

        [Fact]
        public void TheSignatureIsCheckedOnlyWhenItDecides()
        {
            bool asked = false;
            Assert.True(Prefetch.Relates(@"C:\Users\anna\Downloads\a.exe", Payload, () => { asked = true; return true; }));
            Assert.False(asked);
        }

        // ---------------- Defender: Spor as the process ----------------

        [Theory]
        [InlineData(@"D:\Tools\Spor.exe", "", true)]
        [InlineData(@"C:\Users\anna\Downloads\Spor (1).exe", "", true)]
        [InlineData(@"C:\Users\anna\Downloads\triage.exe", @"C:\Users\anna\Downloads\triage.exe", true)]   // this run, renamed
        [InlineData(@"C:\Users\anna\Downloads\NotSpor.exe", "", false)]
        [InlineData(@"C:\Windows\explorer.exe", @"D:\Tools\Spor.exe", false)]
        public void SporAsTheDetectingProcess(string proc, string self, bool spor)
        {
            var s = Security.ProcessPart(proc, self);
            Assert.StartsWith("process " + proc, s);
            Assert.Equal(spor, s.EndsWith(" (Spor: Defender caught the file while Spor read it)"));
        }

        // ---------------- !in-defender-exclusion from the time it was added ----------------

        [Theory]
        [InlineData(@"HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths\C:\Users\anna\AppData\Local\Temp = 0x0",
                    @"software\microsoft\windows defender\exclusions\paths\c:\users\anna\appdata\local\temp")]
        [InlineData(@"HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions\Processes\C:\ProgramData\a b\x.exe = 0x0",
                    @"software\policies\microsoft\windows defender\exclusions\processes\c:\programdata\a b\x.exe")]
        [InlineData(@"HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Processes\notepad.exe",
                    @"software\microsoft\windows defender\exclusions\processes\notepad.exe")]
        [InlineData(@"HKLM\SOFTWARE\Microsoft\Windows Defender\Real-Time Protection\DisableRealtimeMonitoring = 0x1", null)]
        [InlineData("", null)]
        public void TheExclusionA5007EventNames(string value, string key) => Assert.Equal(key, Security.ExclusionKey(value));

        [Theory]
        [InlineData(null, 0, true)]        // no 5007 event: older than the window
        [InlineData(0, -120, false)]       // a Temp file from two hours before
        [InlineData(0, -30, true)]         // within MarkSlack
        [InlineData(0, 300, true)]
        public void AFolderMarkFromWhenItWasAdded(int? sinceMinutes, int atMinutes, bool applies) =>
            Assert.Equal(applies, Ctx.FolderMarkApplies(sinceMinutes.HasValue ? At.AddMinutes(sinceMinutes.Value) : (DateTime?)null, At.AddMinutes(atMinutes)));

        [Fact]
        public void ALineWithoutATimeGetsTheMark() => Assert.True(Ctx.FolderMarkApplies(At, null));

        [Fact]   // review: an excluded program's own lines also only from when it was excluded
        public void APathMarkFromWhenItWasAdded()
        {
            const string P = @"C:\Users\anna\AppData\Roaming\Svc\host.exe";
            using (var c = new Ctx(new Options()))
            {
                c.MarkPath(P, Security.InExclusionFlag, At);
                c.MarkPath(P, Rules.PatchedAppFlag);
                Assert.Equal(new[] { Rules.PatchedAppFlag }, c.MarksOf(P, At.AddHours(-2)));
                Assert.Equal(2, c.MarksOf(P, At.AddMinutes(-30)).Count);
                Assert.Equal(2, c.MarksOf(P).Count);
                c.MarkPath(P, Security.InExclusionFlag);   // marked again without a time: always
                Assert.Equal(2, c.MarksOf(P, At.AddHours(-2)).Count);
            }
        }

        // ---------------- !deceptive-name ----------------

        [Theory]
        [InlineData(@"C:\Users\anna\.local\bin\uv.exe")]                                                     // a dot folder
        [InlineData(@"C:\Users\anna\Downloads\Godot_v4.5-stable_win64.exe\Godot_v4.5-stable_win64.exe")]     // a zip extracted into its name
        [InlineData(@"C:\Program Files\x\y.dll")]
        [InlineData(null)]
        public void NotAFolderNamedLikeAFile(string path) => Assert.Null(Rules.DisguisedFolder(path));

        [Theory]
        [InlineData(@"C:\Users\anna\AppData\Roaming\ab.exe\evil.dll", ".exe")]
        [InlineData(@"C:\Program Files\App\app.exe.local\comctl32.dll", ".local")]
        [InlineData(@"C:\Users\anna\Downloads\Godot.exe\Godot.exe\x.dll", ".exe")]   // the inner folder is not named like its file
        [InlineData(@"C:\Users\anna\Downloads\a.scr\b.exe", ".scr")]
        public void AFolderNamedLikeAFile(string path, string ext)
        {
            Assert.Equal(ext, Rules.DisguisedFolder(path), StringComparer.OrdinalIgnoreCase);
            Assert.True(Rules.InDisguisedFolder(path));
        }

        // ---------------- ClickFix: words in folder names, Spotlight ----------------

        static string Cap(string a, string b) => a + b;   // ClickFix text from parts (Defender quarantines it whole)

        [Theory]
        [InlineData(@"C:\Program Files (x86)\Steam\steamapps\common\Once Human", false)]
        [InlineData(@"D:\Games\Robotics Lab\", false)]
        [InlineData(@"C:\Users\anna\Documents\Verified", false)]
        [InlineData("microsoft-edge:https://www.bing.com/spotlight?spotlightid=abc&q=Lake%20Bled&form=SPLTMD", false)]   // Windows Spotlight
        [InlineData(@"C:\Users\anna\AppData\Local\Temp\x.exe -human", true)]                                         // more than a path
        [InlineData("microsoft-edge:https://example.com/a", true)]                                                    // not Bing
        [InlineData("microsoft-edge:https://www.bing.com/x\" & calc", true)]
        public void TypedText(string typed, bool suspicious) => Assert.Equal(suspicious, ClickFix.Typed(typed));

        [Fact]
        public void CaptchaTextStillCounts()
        {
            Assert.True(ClickFix.Typed(Cap("# I am not a ro", "bot - Cloudflare Ray ID: 9a1b")));
            Assert.True(ClickFix.Typed(Cap(@"C:\Windows\System32\mshta.exe ", "https://example.com/c # I am human")));
        }

        // ---------------- FRSTEnglish ----------------

        [Theory]
        [InlineData(@"C:\Users\anna\Downloads\FRST64.exe", true)]
        [InlineData(@"C:\Users\anna\Downloads\FRSTEnglish.exe", true)]
        [InlineData(@"C:\Users\anna\Downloads\FRST64English (2).exe", true)]
        [InlineData(@"C:\Users\anna\Downloads\FRST(1).exe", true)]
        [InlineData(@"C:\Users\anna\Downloads\NotFRST.exe", false)]
        [InlineData(@"C:\Users\anna\Downloads\FRSTEnglish.exe.bak", false)]
        public void FrstPrograms(string path, bool frst) => Assert.Equal(frst, Timestomp.FrstExe.IsMatch(path));

        // ---------------- timestomp bursts chain ----------------

        static List<(string Path, DateTime Changed, int Count, bool Keep)> Stream(int n, int secondsApart, int startSecond = 0) =>
            Enumerable.Range(0, n).Select(i => ($@"C:\Users\anna\AppData\Local\Godot\x\f{startSecond}_{i}.pck",
                                                At.AddSeconds(startSecond + i * secondsApart), 1, false)).ToList();

        [Fact]
        public void AnUnpackingOfHalfAnHourIsOneBurst()
        {
            var files = Stream(90, 20);   // 30 minutes, one file every 20 seconds: six 5-minute windows
            var b = Timestomp.Bursts(files);
            Assert.Equal(1, b.Count(kv => kv.Value.Root != null));
            Assert.Equal((@"C:\Users\anna\AppData\Local\Godot", 89), b[files[0].Path]);
            Assert.Equal(90, b.Count);
        }

        [Fact]
        public void ALongerPauseStartsANewBurst()
        {
            var files = Stream(12, 20).Concat(Stream(12, 20, 20 * 12 + 60 * 6)).ToList();   // 6 minutes after the first's last file
            var b = Timestomp.Bursts(files);
            Assert.Equal(2, b.Count(kv => kv.Value.Root != null));
            Assert.Equal(11, b[files[0].Path].More);
            Assert.Equal(11, b[files[12].Path].More);
        }

        [Fact]   // review: a slower stretch in the middle (fewer than 10 per 5 minutes, no longer pause) does not split it
        public void ASlowMiddleStaysInTheBurst()
        {
            var files = Stream(12, 20).Concat(Stream(4, 120, 20 * 12 + 60)).Concat(Stream(12, 20, 20 * 12 + 60 + 4 * 120 + 60)).ToList();
            var b = Timestomp.Bursts(files);
            Assert.Equal(1, b.Count(kv => kv.Value.Root != null));
            Assert.Equal(27, b[files[0].Path].More);
        }

        [Fact]
        public void ASlowChainAloneIsNoBurst() => Assert.Empty(Timestomp.Bursts(Stream(30, 60)));

        // ---------------- SUMMARY: Defender exclusions per item ----------------

        const string Ex = @"HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\";
        const string PolEx = @"HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions\";
        const string Pay = @"C:\Users\anna\AppData\Roaming\Svc\host.exe";

        static Scanner.Row Def(int seconds, string value, params string[] flags) =>
            new Scanner.Row { T = At.AddSeconds(seconds), Src = "DEF", Status = "", Obj = Scanner.ExclusionText + value, Details = "",
                              Flags = (flags.Length > 0 ? flags : new[] { "!defender-tampered" }).ToList() };

        [Fact]
        public void TheExclusionsOfOnePayloadAreOneLine()
        {
            var rows = new List<Scanner.Row>
            {
                Def(0, Ex + @"Paths\" + Pay + " = 0x0"),
                Def(1, Ex + @"Processes\" + Pay + " = 0x0"),
                Def(1, Ex + @"Processes\host.exe = 0x0", "!defender-tampered", "!miner"),
                Def(2, PolEx + @"Paths\" + Pay + " = 0x0"),
                Def(2, Ex + @"Paths\C:\Users\anna\AppData\Local\Temp = 0x0"),   // another item
                Def(300, Ex + @"Processes\" + Pay + " = 0x0"),                  // later than FoldSpan
                new Scanner.Row { T = At.AddSeconds(3), Src = "NEW", Status = "", Obj = Pay, Details = "", Flags = new List<string>() },
            };
            var folded = Scanner.FoldExclusions(rows);
            Assert.Equal(4, folded.Count);
            Assert.Equal(Scanner.ExclusionsText + Pay + " (Paths, Processes, Processes by name, Paths (policy))", folded[0].Obj);
            Assert.Equal(new[] { "!defender-tampered", "!miner" }, folded[0].Flags);
            Assert.Equal(Scanner.ExclusionText + Ex + @"Paths\C:\Users\anna\AppData\Local\Temp = 0x0", folded[1].Obj);   // alone: as it was
            Assert.Equal(Scanner.ExclusionText + Ex + @"Processes\" + Pay + " = 0x0", folded[2].Obj);
            Assert.Equal(Scanner.ExclusionText + Ex + @"Paths\" + Pay + " = 0x0", rows[0].Obj);   // the timeline's row is unchanged
        }

        [Fact]
        public void ANameFirstTakesThePathThatFollows()
        {
            var folded = Scanner.FoldExclusions(new List<Scanner.Row> { Def(0, Ex + @"Processes\host.exe = 0x0"), Def(1, Ex + @"Paths\" + Pay + " = 0x0") });
            Assert.Single(folded);
            Assert.Equal(Scanner.ExclusionsText + Pay + " (Processes by name, Paths)", folded[0].Obj);
        }

        [Fact]   // review: the same kind again is folded too, its flags on the one line
        public void TheSameExclusionAgainIsOneLine()
        {
            var folded = Scanner.FoldExclusions(new List<Scanner.Row> { Def(0, Ex + @"Paths\" + Pay + " = 0x0"),
                                                                        Def(5, Ex + @"Paths\" + Pay + " = 0x0", "!defender-tampered", "!miner") });
            var r = Assert.Single(folded);
            Assert.Equal(Scanner.ExclusionsText + Pay + " (Paths)", r.Obj);
            Assert.Equal(new[] { "!defender-tampered", "!miner" }, r.Flags);
        }

        [Fact]   // review: the long registry root name
        public void TheLongRootFoldsToo()
        {
            var folded = Scanner.FoldExclusions(new List<Scanner.Row> { Def(0, @"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths\" + Pay),
                                                                        Def(1, Ex + @"Processes\host.exe") });
            Assert.Equal(Scanner.ExclusionsText + Pay + " (Paths, Processes by name)", Assert.Single(folded).Obj);
        }

        [Fact]
        public void OtherDefenderLinesStay()
        {
            var r = new Scanner.Row { T = At, Src = "DEF", Status = "", Obj = "Defender exclusion removed: " + Ex + @"Paths\C:\x", Flags = new List<string>() };
            Assert.Same(r, Scanner.FoldExclusions(new List<Scanner.Row> { r, Def(1, Ex + @"Paths\C:\x = 0x0") })[0]);
        }

        // ---------------- SUMMARY: one known family's timeline lines ----------------

        static Scanner.Row Known(int i, string family = "SalatStealer", string note = "program in a tw-*.tmp folder") =>
            new Scanner.Row { T = At.AddSeconds(i), Src = "RUN", Status = "", Obj = $@"C:\x\f{i}.exe", Details = $"known malware {family}: {note}; zone 3",
                              Flags = new List<string> { "!known-malware" } };

        [Fact]
        public void AFamilysTimelineLinesBeyondTheFirstTenAreOneFinding()
        {
            var rows = Enumerable.Range(0, 25).Select(i => Known(i)).Concat(new[] { Known(30, "RenLoader", "loader") }).ToList();
            var (kept, more) = Scanner.FoldKnown(rows);
            Assert.Equal(Autodetect.PerFamily + 1, kept.Count);
            Assert.Equal(@"C:\x\f30.exe", kept.Last().Obj);
            var m = Assert.Single(more);
            Assert.Equal(At.AddSeconds(24), m.T);
            Assert.Equal("SalatStealer: 15 more timeline lines match (see the timeline) <==== !known-malware", m.Text);
        }

        [Fact]
        public void TenLinesStay()
        {
            var (kept, more) = Scanner.FoldKnown(Enumerable.Range(0, Autodetect.PerFamily).Select(i => Known(i)).ToList());
            Assert.Equal(Autodetect.PerFamily, kept.Count);
            Assert.Empty(more);
        }

        [Fact]   // review: a line with more to say than the family stays, and does not count
        public void ALineWithAnotherStrongFlagStays()
        {
            var detected = Known(5);
            detected.Flags = new List<string> { "!known-malware", Security.DetectedFlag };
            var hinted = Known(6);
            hinted.Flags = new List<string> { "!known-malware", Rules.RootProgramFlag };   // a hint
            var rows = Enumerable.Range(0, 5).Select(i => Known(i)).Concat(new[] { detected, hinted })
                                 .Concat(Enumerable.Range(7, 8).Select(i => Known(i))).ToList();   // 15 lines, one with !defender-detected
            var (kept, more) = Scanner.FoldKnown(rows);
            Assert.Contains(detected, kept);
            Assert.Equal(Autodetect.PerFamily + 1, kept.Count);
            Assert.EndsWith("4 more timeline lines match (see the timeline) <==== !known-malware", Assert.Single(more).Text);
            // the SUMMARY's shown flags decide: a flag it does not show is no reason to stay
            var (kept2, _) = Scanner.FoldKnown(rows, r => r.Flags.Where(f => f != Security.DetectedFlag).ToList());
            Assert.Equal(Autodetect.PerFamily, kept2.Count);
        }

        // ---------------- SalatStealer's tw-*.tmp folders ----------------

        static readonly Autodetect.Db Db = Autodetect.Parse(Autodetect.Embedded());

        [Theory]
        [InlineData(@"C:\Windows\System32\config\systemprofile\AppData\Local\tw-2c74-d58-26c3c3.tmp\conhost.exe", true)]
        [InlineData(@"C:\Windows\System32\config\systemprofile\AppData\Local\tw-1a-2b-3c.tmp\Steam\steam.exe", true)]
        [InlineData(@"C:\Windows\System32\config\systemprofile\AppData\Local\tw-2c74-d58-26c3c3.tmp\x.dll", false)]
        [InlineData(@"C:\Users\anna\AppData\Local\tw-2c74-d58-26c3c3.tmp\conhost.exe", false)]   // a user's Temp files: not the row
        [InlineData(@"C:\Windows\System32\config\systemprofile\AppData\Local\tw-2c74-d58-26c3c3.tmp\a\b\c.exe", false)]
        public void SalatStealerFolders(string path, bool known) =>
            Assert.Equal(known, Db.Match("path", path).Any(p => p.Family == "SalatStealer"));

        // ---------------- hidden accounts of an app ----------------

        [Theory]
        [InlineData("CodexSandboxOffline", "CodexSandboxService.OpenAI.Codex", true)]
        [InlineData("CodexSandboxOnline", "CodexSandboxService", true)]
        [InlineData("CodexSandboxOffline", "WinDefend", false)]   // no Codex service: a planted name
        [InlineData("CodexSandbox", "CodexSandboxService", false)]
        [InlineData("support", "CodexSandboxService", false)]
        public void AHiddenAccountOfAnApp(string name, string service, bool app)
        {
            var before = Rules.Whitelist;
            try
            {
                Rules.Whitelist = true;
                Assert.Equal(app, Accounts.AppAccount(name, new[] { "Dhcp", service }));
                Rules.Whitelist = false;
                Assert.False(Accounts.AppAccount(name, new[] { service }));
            }
            finally { Rules.Whitelist = before; }
        }
    }
}
