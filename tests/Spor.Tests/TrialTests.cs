using System;
using System.Collections.Generic;
using System.Linq;
using Xunit;

namespace Spor.Tests
{
    /// <summary>New whitelist rules on trial (Trial): lines get " ~" and nothing else changes; any other flag keeps a line unmarked.</summary>
    public class TrialTests
    {
        const string Head = "==================== ";
        static readonly string[] NoMarks = new string[0];

        /// <summary>A log with these SUMMARY lines and, after them, these timeline lines.</summary>
        static List<string> Log(IEnumerable<string> summary, IEnumerable<string> rest = null) =>
            new[] { Head + "Spor", "", Head + "SUMMARY - flagged items", "(line: x)", "" }.Concat(summary)
                .Concat(new[] { "", Head + "TIMELINE", "" }).Concat(rest ?? NoMarks).ToList();

        /// <summary>The log's marked lines (without the mark), after checking that nothing else changed but the comment.</summary>
        static List<string> Marked(List<string> before, Func<string, IEnumerable<string>> marksOf = null)
        {
            var lines = before.ToList();
            var counts = Trial.Mark(lines, marksOf ?? (p => NoMarks));
            var marked = lines.Where(Aggr.IsMarked).Select(l => l.Substring(0, l.Length - Aggr.Mark.Length)).ToList();
            Assert.Equal(marked.Count, counts.Values.Sum());
            var after = lines.Select(l => Aggr.IsMarked(l) ? l.Substring(0, l.Length - Aggr.Mark.Length) : l).ToList();
            if (marked.Count > 0)
            {
                int comment = after.FindIndex(l => l.StartsWith("(~ at the end of a line", StringComparison.Ordinal));
                Assert.True(comment > after.FindIndex(l => l.StartsWith(Head + "SUMMARY")) && comment < after.FindIndex(l => l.StartsWith(Head + "TIMELINE")));
                Assert.EndsWith(")", after[comment]);
                after.RemoveAt(comment);
            }
            Assert.Equal(before, after);   // no line is hidden, moved or changed
            return marked;
        }

        static string Task(string time, string name) =>
            $"2026-12-22 {time} [Persistence] task {name}: leftover in the registry (no task file, no task data) <==== !task-deleted";

        static List<string> Leftovers(int n) => Enumerable.Range(1, n).Select(i => Task("05:46:1" + i, @"\Microsoft\Windows\Example\Task" + i)).ToList();

        [Fact]
        public void ManyWindowsTasksLeftAtOnce()
        {
            var section = @"2026-12-22 05:46:13 [task] \Microsoft\Windows\Example\Task1 <==== !task-deleted";
            Assert.Equal(6, Marked(Log(Leftovers(5), new[] { section })).Count);
            Assert.Empty(Marked(Log(Leftovers(4))));
            var alone = Task("09:00:00", @"\Microsoft\Windows\Example\Alone");
            var other = Task("05:46:13", @"\Updater");
            Assert.Equal(5, Marked(Log(Leftovers(5).Concat(new[] { alone, other }))).Count);   // hours later, or not under \Microsoft\
        }

        [Fact]
        public void ATaskOfAKnownFamilyStaysUnmarked()
        {
            var bad = @"2026-12-22 05:46:20 [Autodetect] task \Microsoft\Windows\Example\Task2: leftover => Example-Miner: task that starts the miner <==== !known-malware";
            var marked = Marked(Log(Leftovers(6).Concat(new[] { bad })));
            Assert.Equal(5, marked.Count);
            Assert.DoesNotContain(marked, l => l.Contains("Task2"));
        }

        [Theory]
        [InlineData(@"C:\Users\Public\Documents\kit\a.dll")]
        [InlineData(@"C:\Temp\kit\a.dll")]
        [InlineData(@"D:\x\Temp\kit\a.dll")]
        public void FoldersWhereMalwareDropsAreNoUnpackedFolders(string path) => Assert.Null(Trial.UnpackRoot(path));

        [Fact]
        public void TheDeviceSetupReminder()
        {
            Assert.Single(Marked(Log(new[] { Task("19:11:26", @"\PostponeDeviceSetupToast_S-1-5-21-1000000001-1000000002-1000000003-1001_0") })));
            Assert.Empty(Marked(Log(new[] { Task("19:11:26", @"\PostponeDeviceSetupToast_x") })));
        }

        static List<string> SetTimes(string folder, int n, string flags = "!timestomped") => Enumerable.Range(10, n)
            .Select(i => $@"2026-12-15 00:19:{i} [timeline STP] {folder}\Bin\file{i}.dll [unsigned] => set: B 2019-02-25 16:48:02.0000000, M 2019-02-25 16:48:02.0000000 <==== {flags}").ToList();

        [Fact]
        public void TimesOfAnUnpackedFolder()
        {
            Assert.Equal(10, Marked(Log(SetTimes(@"C:\Users\anna\Downloads\Family Tree", 10))).Count);
            Assert.Empty(Marked(Log(SetTimes(@"C:\Users\anna\Downloads\Family Tree", 9))));
            // a folded line counts the files it stands for
            var fold = @"2026-12-15 00:19:03 [timeline STP] F:\Old\Tree\Bin\a.exe => set: B 2019-02-25 16:48:12.0000000, M 2019-02-25 16:48:12.0000000; +284 more files with set times under F:\Old\Tree\ in one burst <==== !timestomped";
            Assert.Single(Marked(Log(new[] { fold })));
        }

        [Theory]
        [InlineData(@"C:\Users\anna\AppData\Local\Temp\x")]
        [InlineData(@"C:\Users\anna\AppData\Roaming\x")]
        [InlineData(@"C:\ProgramData\x")]
        [InlineData(@"C:\Windows\x")]
        public void TimesWhereMalwareLives(string folder) => Assert.Empty(Marked(Log(SetTimes(folder, 12))));

        [Fact]
        public void AFolderWithAnotherStrongFlagIsNeverMarked()
        {
            var lines = SetTimes(@"C:\Users\anna\Downloads\Game", 12);
            var dll = @"2026-12-15 00:20:00 [timeline NEW] C:\Users\anna\Downloads\Game\version.dll [unsigned] => loaded by game.exe <==== !sideload";
            Assert.Empty(Marked(Log(lines, new[] { dll })));
        }

        [Theory]
        [InlineData("CN=AAA Certificate Services, O=Comodo CA Limited, L=Salford, S=Greater Manchester, C=GB", "D1EB23A46D17D68FD92564C2F1F1601764D8E349", "!custom-root !new-root", true)]
        [InlineData("CN=AAA Certificate Services, O=Comodo CA Limited, L=Salford, S=Greater Manchester, C=GB", "00EB23A46D17D68FD92564C2F1F1601764D8E349", "!custom-root", false)]   // only its name
        [InlineData("CN=Malwarebytes Web Protection, C=EN", "00EB23A46D17D68FD92564C2F1F1601764D8E349", "!custom-root", true)]
        [InlineData("CN=Malwarebytes Web Protection, C=EN, O=x", "00EB23A46D17D68FD92564C2F1F1601764D8E349", "!custom-root", false)]
        [InlineData("CN=Malwarebytes Web Protection, C=EN", "00EB23A46D17D68FD92564C2F1F1601764D8E349", "!custom-root !poses-as", false)]
        public void KnownRoots(string subject, string thumbprint, string flags, bool marked)
        {
            var tail = $"{subject} => thumbprint {thumbprint}; valid 2004-01-01 to 2028-12-31 <==== {flags}";
            var log = Log(new[] { "2026-12-01 10:00:00 [Defender] root certificate (machine): " + tail }, new[] { "2026-12-01 10:00:00 [machine] " + tail });
            Assert.Equal(marked ? 2 : 0, Marked(log).Count);
        }

        const string RobloxExe = @"C:\Users\anna\AppData\Local\Roblox\Versions\version-2c6fd5e09aaf4cfa\RobloxPlayerBeta.exe";

        [Fact]
        public void RobloxUploads()
        {
            string Line(string p, string flags = "!upload") => $"2026-11-29 12:32:00 [Network] {p} [gone] sent 5839136960 bytes (11-28 to 11-29, SRUM) <==== {flags}";
            Assert.Single(Marked(Log(new[] { Line(RobloxExe) })));
            Assert.Empty(Marked(Log(new[] { Line(RobloxExe, "!upload !in-defender-exclusion") })));
            Assert.Empty(Marked(Log(new[] { Line(RobloxExe).Replace("[gone]", "[unsigned]") })));   // the real one is signed
            Assert.Empty(Marked(Log(new[] { Line(RobloxExe).Replace("[gone]", "[invalid signature]") })));
            Assert.Empty(Marked(Log(new[] { Line(@"C:\Users\anna\AppData\Local\Roblox\Versions\x\RobloxPlayerBeta.exe") })));
            // a strong flag of the file on another line, or one a module gave it
            Assert.Empty(Marked(Log(new[] { Line(RobloxExe) }, new[] { $"2026-11-29 12:00:00 [NEW] {RobloxExe} [unsigned] => zone 3 <==== !motw-removed" })));
            Assert.Empty(Marked(Log(new[] { Line(RobloxExe) }), p => p == RobloxExe ? new[] { "!defender-detected" } : NoMarks));
        }

        [Fact]
        public void ADriverDefenderUsedForAQuarantine()
        {
            var lines = new[]
            {
                @"2026-12-28 00:33:11 [timeline SVC] C:\Windows\System32\drivers\lpsxjajq.sys [gone] => service lpsxjajq installed <==== !suspicious-driver",
                "    why: random-looking driver file name",
                @"2026-12-28 00:33:11 [Persistence] service installed: lpsxjajq: C:\Windows\System32\drivers\lpsxjajq.sys [gone] <==== !suspicious-driver",
            };
            var section = @"2026-12-28 00:33:11 [driver] lpsxjajq => C:\Windows\System32\drivers\lpsxjajq.sys [gone] <==== !suspicious-driver";
            string Act(string time, string action) => $"2026-12-28 {time} [DEF] Defender action taken: Trojan:Win32/Example => action {action}";
            Assert.Equal(3, Marked(Log(lines, new[] { Act("00:33:12", "Quarantine"), section })).Count);
            Assert.Equal(3, Marked(Log(lines, new[] { Act("00:33:09", "Quarantäne; process x"), section })).Count);   // German Windows
            Assert.Empty(Marked(Log(lines, new[] { Act("00:33:30", "Quarantine"), section })));
            Assert.Empty(Marked(Log(lines, new[] { Act("00:33:11", "Allow"), section })));
            Assert.Empty(Marked(Log(lines.Select(l => l.Replace(" [gone]", " [unsigned]")), new[] { Act("00:33:12", "Quarantine") })));
            Assert.Empty(Marked(Log(lines.Select(l => l.Replace("service lpsxjajq", "service other").Replace("installed: lpsxjajq", "installed: other")), new[] { Act("00:33:12", "Quarantine") })));
        }

        [Fact]
        public void ALogWithoutNoiseStaysAsItIs() =>
            Assert.Empty(Marked(Log(new[] { @"2026-12-15 00:20:00 [timeline NEW] C:\Users\anna\Downloads\setup.exe [unsigned] <==== !motw-removed" })));
    }
}
