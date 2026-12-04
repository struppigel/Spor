using System;
using System.Collections.Generic;
using Spor.Modules;
using Xunit;

namespace Spor.Tests
{
    /// <summary>
    /// A bare tool typed in the Run dialog and what followed (Correlate.RunDialogChain, Spor 0.16.0). wintry-mirror: "cmd" at
    /// 00:52:54, then curl wrote Temp\Z594.ps1 (+19 s), host.bat / host.ps1 appeared (+35 s) and csc.exe ran (+38 s).
    /// </summary>
    public class RunDialogChainTests
    {
        static readonly DateTime Typed = new DateTime(2026, 12, 3, 0, 52, 54, DateTimeKind.Utc);

        static TEvent E(int seconds, string src, string path) => new TEvent { T = Typed.AddSeconds(seconds), Src = src, Path = path };

        [Fact]
        public void TheClickFixChainIsEvidence()
        {
            var events = new List<TEvent>
            {
                E(19, "NEW", @"C:\Users\anna\AppData\Local\Temp\Z594.ps1"),
                E(35, "NEW", @"C:\Users\anna\AppData\Local\6UCImeuKY2c\host.bat"),
                E(35, "NEW", @"C:\Users\anna\AppData\Local\6UCImeuKY2c\host.ps1"),
                E(38, "PF", @"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe"),
            };
            var (strong, then) = Correlate.RunDialogChain("cmd", Typed, events);
            Assert.True(strong);
            Assert.Equal(4, then.Count);
            Assert.Equal(@"2026-12-03 00:53:13 [NEW] C:\Users\anna\AppData\Local\Temp\Z594.ps1", then[0]);
        }

        [Fact]
        public void TheTypedToolItselfIsNoFollowUp() =>
            Assert.Empty(Correlate.RunDialogChain("cmd", Typed, new List<TEvent> { E(14, "PF", @"C:\Windows\System32\cmd.exe") }).Then);

        [Fact]
        public void ACompilerAloneIsShownButNoEvidence()
        {
            // woven-badge: cmd, then csc.exe 29 s later (a .NET app or a script compiling, or not)
            var (strong, then) = Correlate.RunDialogChain("cmd", Typed, new List<TEvent> { E(29, "PF", @"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe") });
            Assert.False(strong);
            Assert.Single(then);
        }

        [Fact]
        public void ADownloadToolIsEvidence() =>
            Assert.True(Correlate.RunDialogChain("powershell", Typed, new List<TEvent> { E(30, "PF", @"C:\Windows\System32\curl.exe") }).Strong);

        [Fact]
        public void LaterEventsDoNotCount() =>
            Assert.Empty(Correlate.RunDialogChain("cmd", Typed, new List<TEvent>
            {
                E(5 * 60, "PF", @"C:\Windows\System32\curl.exe"),
                E(-10, "NEW", @"C:\Users\anna\Downloads\a.exe"),   // before it
            }).Then);

        [Fact]
        public void FilesOutsideAProfileDoNotCount() =>
            Assert.Empty(Correlate.RunDialogChain("cmd", Typed, new List<TEvent> { E(20, "NEW", @"C:\Program Files\App\app.exe") }).Then);

        [Theory]
        [InlineData("cmd", "cmd")]
        [InlineData("powershell.exe", "powershell")]
        [InlineData(@"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", "powershell")]
        [InlineData("cmd /c start x", null)]
        [InlineData("regedit", null)]
        public void BareToolNames(string typed, string tool) => Assert.Equal(tool, ClickFix.BareToolName(typed));
    }
}
