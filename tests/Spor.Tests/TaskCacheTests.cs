using System;
using System.Linq;
using System.Text;
using Xunit;

namespace Spor.Tests
{
    /// <summary>
    /// Scheduled tasks the Task Scheduler runs from its registry cache (TaskCache) without a task file, or with the SD
    /// value of their Tree key deleted (Tarrask). A coinminer (log happy-boulder) created \RuntimeBroker and \StateRepositoryBroker
    /// that way: its program ran with svchost as parent while PERSISTENCE listed no task.
    /// </summary>
    public class TaskCacheTests
    {
        [Fact]
        public void TheProgramsOfAnActionsValue()
        {
            var blob = TaskCache.Build("LocalSystem", (@"C:\Recovery\OEM\Essentials\RuntimeBroker.exe", ""), (@"C:\Windows\System32\cmd.exe", "/c echo x"));
            var acts = TaskCache.ParseActions(blob);
            Assert.Equal(2, acts.Count);
            Assert.Equal(@"C:\Recovery\OEM\Essentials\RuntimeBroker.exe", acts[0].Command);
            Assert.Equal("", acts[0].Args);
            Assert.Equal("/c echo x", acts[1].Args);
            Assert.Null(acts[0].Clsid);
        }

        [Fact]
        public void AComHandlerAction()
        {
            // version 3, context "Author", one COM action with its CLSID and empty data
            var clsid = new Guid("0f87369f-a4e5-4cfc-bd3e-73e6154572dd");
            var b = new System.Collections.Generic.List<byte>();
            void S(string s) { var x = Encoding.Unicode.GetBytes(s); b.AddRange(BitConverter.GetBytes((uint)x.Length)); b.AddRange(x); }
            b.AddRange(BitConverter.GetBytes((ushort)3)); S("Author");
            b.AddRange(BitConverter.GetBytes((ushort)0x7777)); S(""); b.AddRange(clsid.ToByteArray()); S("");
            var acts = TaskCache.ParseActions(b.ToArray());
            Assert.Single(acts);
            Assert.Equal("{0F87369F-A4E5-4CFC-BD3E-73E6154572DD}", acts[0].Clsid);
        }

        [Fact]
        public void BrokenOrMissingDataGivesWhatCouldBeRead()
        {
            Assert.Empty(TaskCache.ParseActions(null));
            Assert.Empty(TaskCache.ParseActions(new byte[] { 3 }));
            var blob = TaskCache.Build("Author", (@"C:\x\a.exe", "-a"), (@"C:\x\b.exe", ""));
            // cut inside the second action: the first one stays
            var cut = blob.Take(blob.Length - 6).ToArray();
            Assert.Single(TaskCache.ParseActions(cut));
            // a byte count beyond the end
            var bad = (byte[])blob.Clone();
            BitConverter.GetBytes((uint)0x7FFFFFF0).CopyTo(bad, 2);
            Assert.Empty(TaskCache.ParseActions(bad));
            // an unknown action type ends the list
            var odd = TaskCache.Build("Author", (@"C:\x\a.exe", ""));
            BitConverter.GetBytes((ushort)0x8888).CopyTo(odd, 2 + 4 + Encoding.Unicode.GetByteCount("Author"));
            Assert.Empty(TaskCache.ParseActions(odd));
        }

        [Fact]
        public void WhatHidesATask()
        {
            Assert.Null(TaskCache.Hidden(true, true));
            Assert.Equal("only in the registry (no task file)", TaskCache.Hidden(false, true));
            Assert.Contains("no security descriptor", TaskCache.Hidden(true, false));
            Assert.Equal("only in the registry (no task file, no security descriptor)", TaskCache.Hidden(false, false));
        }

        static readonly DateTime Since = new DateTime(2026, 11, 1, 0, 0, 0, DateTimeKind.Utc);

        [Fact]
        public void ATaskWithItsDataIsNoLeftover() =>
            Assert.Null(TaskCache.ListLeftover(@"\Updater", true, Since.AddYears(-1), Since));

        [Theory]
        [InlineData(@"\Apex Pipeline Israel 14671-306-1001", -400)]   // outside \Microsoft\: whatever its age
        [InlineData(@"\Lenovo\Update", -400)]
        [InlineData(@"\Microsoft\Windows\SyncSession", 5)]           // written in the time window
        [InlineData(@"\X", null)]                                     // no key time
        public void ALeftoverThatIsListed(string name, int? days) =>
            Assert.True(TaskCache.ListLeftover(name, false, days.HasValue ? Since.AddDays(days.Value) : (DateTime?)null, Since));

        [Theory]
        [InlineData(@"\Microsoft\Windows\Application Experience\AitAgent")]   // Windows upgrades leave these (a clean PC had 38)
        [InlineData(@"\microsoft\windows\ws\WSTask")]
        public void AnOldWindowsLeftoverIsCounted(string name) =>
            Assert.False(TaskCache.ListLeftover(name, false, Since.AddDays(-200), Since));

        [Fact]
        public void TheLeftoverFlagIsContext()
        {
            Assert.Contains(TaskCache.LeftoverFlag, Rules.Info);
            Assert.Empty(Rules.Strong(new System.Collections.Generic.List<string> { TaskCache.LeftoverFlag }));
            Assert.Contains(Rules.FlagLegend, f => f.StartsWith(TaskCache.LeftoverFlag + " = context: ", StringComparison.Ordinal));
        }

        [Fact]
        public void TheFlagIsStrongAndInTheLegend()
        {
            Assert.Contains(Rules.FlagLegend, f => f.StartsWith(TaskCache.GhostFlag + " = ", StringComparison.Ordinal));
            Assert.Equal(new[] { TaskCache.GhostFlag }, Rules.Strong(new System.Collections.Generic.List<string> { TaskCache.GhostFlag }));
        }
    }
}
