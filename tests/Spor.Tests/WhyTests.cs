using System.Collections.Generic;
using System.Linq;
using Xunit;

namespace Spor.Tests
{
    /// <summary>
    /// Why: a flag that stands for several cases says which one on a "why:" sub-line (Spor 0.16.0). Paths are unique per test: the
    /// registry is shared by the whole scan (and by tests running in parallel), so no test clears it.
    /// </summary>
    public class WhyTests
    {
        const string Time = "2026-12-03 10:00:00";

        static List<string> Written(Table table)
        {
            var log = new Log();
            table.WriteTo(log);
            return log.Lines.Skip(2).ToList();
        }

        [Fact]
        public void APathFlagWritesItsReasonUnderTheLine()
        {
            var p = @"C:\Users\anna\Downloads\why-test-1\invoice.pdf.exe";
            var fl = Rules.Flags(p);
            Assert.Contains(Rules.DeceptiveNameFlag, fl);
            var t = new Table("@time", "[sources", "*file", "!status", "=details", "<flags");
            t.Add(Time, "NEW", p, "unsigned", "-", Rules.FlagCol(fl));
            Assert.Equal(new[] { Time + " [NEW] " + p + " [unsigned] <==== !deceptive-name", "    why: double extension (.pdf.exe)" }, Written(t));
        }

        [Fact]
        public void TheReasonFollowsTheFlagIntoSummaryLinesWithDetails()
        {
            var p = @"C:\Windows\System32\drivers\why-test-2\kzqxvjwp.sys";
            Why.Add(p, Rules.SuspiciousDriverFlag, Rules.DriverOutside);
            // a finding's item is "text => details": the path is found inside it
            Assert.Equal(new[] { Rules.DriverOutside },
                         Why.For(new[] { "service installed: kz: " + p + " [gone] => details" }, new[] { Rules.SuspiciousDriverFlag }));
        }

        [Fact]
        public void OnlyTheFlagsOnTheLineGiveReasons()
        {
            var p = @"C:\ProgramData\why-test-3\a.exe";
            Why.Add(p, Rules.PosesAsFlag, "named like Windows' a.exe");
            Assert.Empty(Why.For(new[] { p }, new[] { "!lolbin" }));
            Assert.Single(Why.For(new[] { p.ToUpperInvariant() }, new[] { Rules.PosesAsFlag }));   // any case
        }

        [Fact]
        public void AReasonTheRecordAlreadyHasIsNotRepeated()
        {
            var item = @"HKU\anna\Software\Classes\TypeLib\{why-test-4}\1.0\0\win32";
            Why.Add(item, Rules.DeceptiveNameFlag, "already said");
            var t = new Table("@time", "<flags", "*key");
            t.Add(Time, Rules.DeceptiveNameFlag, item);
            t.More("why", "already said");
            Assert.Equal(new[] { Time + " " + item + " <==== !deceptive-name", "    why: already said" }, Written(t));
        }

        [Fact]
        public void EachCaseOfDeceptiveNameHasItsReason()
        {
            Assert.Contains(Rules.FlagReasons(@"C:\x\ab.exe\evil.dll"), r => r.Reason.StartsWith("in a folder named like a file (.exe\\)"));
            Assert.Contains(Rules.FlagReasons(@"C:\x\a => b.exe"), r => r.Reason.Contains("log text"));
            Assert.Contains(Rules.FlagReasons("C:\\x\\a\u200Bb.exe"), r => r.Reason.StartsWith("invisible character"));
            Assert.Contains(Rules.FlagReasons(@"C:\x\folder.\b.exe"), r => r.Reason.Contains("ends in a dot or a space"));
            Assert.All(Rules.FlagReasons(@"C:\x\ab.exe\evil.dll"), r => Assert.Equal(Rules.DeceptiveNameFlag, r.Flag));
        }

        [Fact]
        public void OneFlagForSeveralCases()
        {
            var fl = Rules.Flags(@"C:\x\ab.exe\invoice.pdf.exe");
            Assert.Single(fl, f => f == Rules.DeceptiveNameFlag);   // two cases, one flag
        }
    }
}
