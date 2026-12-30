using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using Spor.Modules;
using Xunit;

namespace Spor.Tests
{
    /// <summary>Findings of the December 2026 review of the 0.24.0 logs: missed detections, wrong flags, hive copies.</summary>
    public class LogReview24Tests
    {
        static readonly Autodetect.Db Db = Autodetect.Parse(Autodetect.Embedded());

        static string[] Family(string kind, string value) => Db.Match(kind, value).Select(p => p.Family).Distinct().ToArray();

        // ---------------- missed detections ----------------

        [Theory]
        [InlineData(@"C:\Users\anna\AppData\Local\Temp\tmp-96718-X5rTv7XyHUWB\CapCut.exe")]
        [InlineData(@"C:\Users\anna\AppData\Local\Temp\TMP-32443-S2Q7KEAFD1LB\CAPCUT.EXE")]
        [InlineData(@"C:\Users\anna\AppData\Local\Temp\tmp-90452-xrfNmk5uUdwX\KCrashReporter_x64.exe")]
        [InlineData(@"C:\Users\anna\AppData\Local\Temp\tmp-20656-vmkfjqTWAOFi\ehyISWlPN.exe")]
        public void AnyProgramInARenLoaderFolder(string path) => Assert.Single(Db.Match("path", path), p => p.Family == "RenLoader");   // one note, not two

        [Theory]
        [InlineData(@"C:\Users\anna\AppData\Local\Temp\tmp-96718-X5rTv7XyHUWB\data.bin")]
        [InlineData(@"C:\Users\anna\AppData\Local\Temp\tmp-96718-X5rTv7XyHUWB\bin\tool.exe")]   // not directly in it
        [InlineData(@"C:\Users\anna\AppData\Local\Temp\tmp-96718\tool.exe")]
        public void OtherTmpFolders(string path) => Assert.Empty(Family("path", path));

        [Theory]
        [InlineData("path", @"C:\ProgramData\ReaItekHD\taskhost.exe", "ReaItekHD-Miner")]
        [InlineData("path", @"C:\ProgramData\WindowsTask\MicrosoftHost.exe", "ReaItekHD-Miner")]
        [InlineData("path", @"C:\ProgramData\Windows Tasks Service\winserv.exe", "ReaItekHD-Miner")]
        [InlineData("task", @"\Microsoft\Windows\Wininet\winsers", "ReaItekHD-Miner")]
        [InlineData("task", @"\Microsoft\Windows\WindowsBackup\OnlogonCheck", "ReaItekHD-Miner")]
        [InlineData("path", @"C:\Windows\System32\config\systemprofile\AppData\Roaming\SysHealth\SysHealthAgent.exe", "SysHealth-Miner")]
        [InlineData("path", @"C:\Users\anna\AppData\Roaming\SYSHEALTH\SYSHEALTHSVC_BCDAA5A0EDC464C8.EXE", "SysHealth-Miner")]
        [InlineData("path", @"C:\Users\anna\AppData\Roaming\SysHealth\updates\a51cba0e6ad2.exe", "SysHealth-Miner")]
        [InlineData("path", @"C:\Users\anna\AppData\Roaming\VLCManager\VLCManagerHost.exe", "SysHealth-Miner")]
        [InlineData("task", @"\SysHealthAgentLogon", "SysHealth-Miner")]
        public void TwoMiners(string kind, string value, string family) => Assert.Equal(new[] { family }, Family(kind, value));

        [Theory]
        [InlineData("path", @"C:\ProgramData\Realtek\RtkAudUService64.exe")]
        [InlineData("path", @"C:\ProgramData\RealtekHD\x.exe")]   // with an l
        [InlineData("path", @"C:\Program Files\VideoLAN\VLC\vlc.exe")]
        [InlineData("path", @"C:\Program Files\SysHealth\SysHealthAgent.exe")]
        [InlineData("path", @"C:\Users\anna\AppData\Local\Programs\VLCManager\VLCManager.exe")]
        [InlineData("path", @"C:\Users\anna\AppData\Roaming\VLCManager\VLCManagerSetup.exe")]
        [InlineData("task", @"\Microsoft\Windows\Wininet\CacheTask")]
        [InlineData("task", @"\Microsoft\Windows\WindowsBackup\ConfigNotification")]
        public void NotTheMiners(string kind, string value) => Assert.Empty(Family(kind, value));

        [Theory]
        [InlineData("C:\\Users\\anna\\Downloads\\B\u041E\u041ETS\u0415\u0425\u0415C-64.EXE", true)]
        [InlineData("c:\\users\\anna\\downloads\\b\u043E\u043Ets\u0435\u0445\u0435c-64.exe", true)]   // Amcache: lower case
        [InlineData("C:\\x\\\u0441hrome.exe", true)]                    // only the first letter is Cyrillic
        [InlineData("C:\\x\\\u0435\u0445plorer.exe", true)]              // reads as a Windows program
        [InlineData("C:\\x\\\u0441md.exe", true)]
        [InlineData("C:\\x\\\u0455v\u0441\u04BBost.exe", true)]
        [InlineData("C:\\Users\\\u041Elga\\Documents\\x.exe", false)]   // the user's name
        [InlineData("C:\\x\\Photoshop\u0443.docx", false)]            // a Russian ending
        [InlineData("C:\\x\\BOOTSEXEC-64.EXE", false)]
        [InlineData("C:\\x\\\u0422\u0415\u0421\u0422.exe", false)]      // a Russian word
        [InlineData("C:\\x\\\u0422\u0415\u0421\u0422v2.exe", false)]    // with a version
        [InlineData("C:\\x\\Install \u0418\u0433\u0440\u0430.exe", false)]
        [InlineData("C:\\x\\\u03BCTorrent.exe", false)]                 // a Greek mu looks like no Latin letter
        [InlineData("C:\\x\\\u00B5Torrent.exe", false)]
        public void LookAlikeLetters(string path, bool flagged)
        {
            Assert.Equal(flagged, Rules.FlagReasons(path).Any(r => r.Flag == Rules.DeceptiveNameFlag));
            if (flagged) Assert.Contains("U+04", Rules.LookAlikes(path));
        }

        // ---------------- wrong flags ----------------

        [Fact]
        public void ALocalPathInLongFormIsNoNetworkPath()
        {
            const string p = @"\\?\C:\Program Files\Example\host.exe";
            Assert.Equal(@"C:\Program Files\Example\host.exe", Persistence.TypeLibTarget(p));
            Assert.Empty(Persistence.TypeLibReasons(p, false, false));
            Assert.NotEmpty(Persistence.TypeLibReasons(@"\\?\UNC\files.example.com\x\x.tlb", false, false));
            Assert.NotEmpty(Persistence.TypeLibReasons(@"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy1\x\x.dll", false, false));
            Assert.NotEmpty(Persistence.TypeLibReasons(@"script:\\?\C:\x\x.sct", false, false));
        }

        [Theory]
        [InlineData(@"C:\ProgramData\Microsoft\Windows Defender\Definition Updates\{0A1B2C3D-0000-0000-0000-000000000000}\MpKslDrv.sys", true)]
        [InlineData(@"C:\ProgramData\Microsoft\Windows Defender\Definition Updates\Default\MpKslDrv.sys", true)]
        [InlineData(@"C:\ProgramData\Example\MpKslDrv.sys", false)]
        public void DefendersScanDriverUnderItsOtherName(string path, bool own) => Assert.Equal(own, Rules.DefenderDriver.IsMatch(path));

        [Fact]
        public void AGameNamedLikeControlR()
        {
            Assert.Null(Rmm.Match(Rmm.Tools, "Some Signer", true, "Remedy", "CONTROLResonant", null));
            Assert.Equal("ControlR", Rmm.Match(Rmm.Tools, "Some Signer", true, "Bitbound", "ControlR Agent", null)?.Tool);
        }

        [Theory]
        [InlineData("Not Applicable", "9", true, null)]
        [InlineData("Nicht verfügbar", "9", true, null)]
        [InlineData("Nicht verfügbar", null, true, "action Nicht verfügbar")]
        [InlineData("Quarantäne", "2", false, "action Quarantäne")]
        [InlineData("No action", "9", false, "action No action")]   // what was done: nothing
        [InlineData(null, "9", true, null)]
        public void TheActionOfADetection(string action, string id, bool detection, string part) => Assert.Equal(part, Security.ActionPart(action, id, detection));

        [Fact]
        public void SeggersDriverIsNotRandom()
        {
            Assert.Empty(Rules.FlagReasons(@"c:\st\drivers\jlinkcdc.sys"));
            Assert.NotEmpty(Rules.FlagReasons(@"c:\st\drivers\lktrozkc.sys"));
        }

        [Fact]
        public void SporItselfIsNoClickFixDrop()
        {
            // a Spor.exe that is gone, or this one; not one with other content
            var gone = @"C:\Users\anna\Downloads\nowhere-" + Guid.NewGuid().ToString("N") + @"\Spor.exe";
            var t = new DateTime(2026, 12, 28, 8, 17, 0);
            TEvent New(string path) => new TEvent { T = t.AddSeconds(30), Src = "NEW", Path = path };
            Assert.False(Correlate.Drop(New(gone)));
            Assert.False(Correlate.RunDialogChain("cmd", t, new[] { New(gone) }).Strong);
            Assert.True(Correlate.Drop(New(@"C:\Users\anna\Downloads\setup.exe")));
            Assert.True(Correlate.Drop(New(@"C:\Users\anna\AppData\Local\Temp\nowhere\Spor.exe")));   // gone, and not where a user saves
        }

        // ---------------- hive copies ----------------

        [Fact]
        public void ALogThatCannotBeCopiedDoesNotLoseTheHive()
        {
            var dir = Path.Combine(Path.GetTempPath(), "sportest_" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(dir);
            try
            {
                string src = Path.Combine(dir, "NTUSER.DAT"), dst = Path.Combine(dir, "copy.dat");
                foreach (var x in new[] { "", ".LOG1", ".LOG2" }) File.WriteAllText(src + x, "x" + x);
                string Copy(string from, string to)
                {
                    File.Copy(from, to, true);
                    if (from.EndsWith(".LOG1")) throw new IOException("in use");
                    return "plain copy";
                }
                var errors = new List<string>();
                Assert.Equal("plain copy", Ctx.CopyHive(src, dst, Copy, errors, " of anna"));
                Assert.True(File.Exists(dst));
                Assert.False(File.Exists(dst + ".LOG1"));   // no partial copy for Windows to replay
                Assert.True(File.Exists(dst + ".LOG2"));
                Assert.Equal("NTUSER.DAT.LOG1 of anna could not be copied (in use): the newest entries may be missing", Assert.Single(errors));
                Assert.Throws<IOException>(() => Ctx.CopyHive(src, dst, (f, g) => throw new IOException("locked"), errors));   // the hive itself
            }
            finally { Directory.Delete(dir, true); }
        }
    }
}
