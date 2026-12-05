using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using Spor.Modules;
using Xunit;

namespace Spor.Tests
{
    /// <summary>
    /// DIRTYBULK (Mandiant, 2025: a USB worm that installs a cryptominer): PUMPBENCH runs as a svchost DcomLaunch service x+6 digits
    /// whose ServiceDll is System32\x+6 digits.dat, which Spor trusted as a System32 file without a signature type; XMRig's command
    /// lines put the pool before --algo or have none; the worm's set lands in C:\Windows\rootdir, which NEW FILES did not read.
    /// </summary>
    public class DirtyBulkTests
    {
        static readonly Autodetect.Db Db = Autodetect.Parse(Autodetect.Embedded());
        static List<string> Families(string kind, string value) => Db.Match(kind, value).Select(p => p.Family).Distinct().ToList();

        // ---------------- PE files under a data file's name ----------------

        [Fact]
        public void APeHeaderIsMzWithAPeSignature()
        {
            Assert.True(Pe.LooksLikePe(new PeBuilder().Dll().Build()));
            Assert.True(Pe.LooksLikePe(new PeBuilder(true).Build()));
            var mzOnly = new byte[128]; mzOnly[0] = (byte)'M'; mzOnly[1] = (byte)'Z'; mzOnly[0x3C] = 0x40;   // MZ, no "PE\0\0" at 0x40
            Assert.False(Pe.LooksLikePe(mzOnly));
            var outside = (byte[])mzOnly.Clone(); outside[0x3C] = 0xF0;                                       // PE offset past the bytes
            Assert.False(Pe.LooksLikePe(outside));
            Assert.False(Pe.LooksLikePe(System.Text.Encoding.ASCII.GetBytes("MZ is how this text starts, but it is text, not a program at all...")));
            Assert.False(Pe.LooksLikePe(new byte[] { 0x4D, 0x5A }));
            Assert.False(Pe.LooksLikePe(null));
        }

        static string TempDir()
        {
            var dir = Path.Combine(Path.GetTempPath(), "spor-dirtybulk-" + Guid.NewGuid().ToString("N").Substring(0, 8));
            Directory.CreateDirectory(dir);
            return dir;
        }

        [Fact]
        public void AnUnsignedDllNamedDatIsCheckedByItsContent()
        {
            var dir = TempDir();
            try
            {
                var dat = Path.Combine(dir, "x135682.dat");
                File.WriteAllBytes(dat, new PeBuilder(true).Dll().Import("KERNEL32.dll").Build());
                var text = Path.Combine(dir, "config.dat");
                File.WriteAllText(text, "not a program");
                var node = Path.Combine(dir, "addon.node");
                File.WriteAllBytes(node, new PeBuilder(true).Dll().Build());
                using (var c = new Ctx(new Options()))
                {
                    Assert.Equal("-", c.F(dat).Status);   // before: a .dat has no signature type
                    Assert.True(c.SignedOk(dat));
                    Assert.True(c.AsCode(dat));
                    Assert.Contains("unsigned", c.F(dat).Status);   // the cached status was dropped
                    Assert.False(c.SignedOk(dat));
                    Assert.True(Ctx.BadSig(c.File(dat)));
                    Assert.True(c.AsCode(dat));   // asked again: still one

                    Assert.False(c.AsCode(text));   // data stays data
                    Assert.Equal("-", c.F(text).Status);
                    Assert.True(c.SignedOk(text));

                    Assert.False(c.AsCode(node));   // a known code type: left as it was (Electron apps' unsigned .node modules)
                    Assert.True(c.SignedOk(node));

                    Assert.False(c.AsCode(Path.Combine(dir, "gone.dat")));
                    Assert.False(c.AsCode(null));
                    Assert.False(c.AsCode("x135682.dat"));
                }
            }
            finally { try { Directory.Delete(dir, true); } catch { } }
        }

        [Fact]
        public void ASignedWindowsDllNamedDatKeepsItsSignature()
        {
            var src = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "printui.dll");
            if (!File.Exists(src)) return;
            var dir = TempDir();
            try
            {
                var dat = Path.Combine(dir, "x108588.dat");
                File.Copy(src, dat);
                using (var c = new Ctx(new Options()))
                {
                    Assert.True(c.AsCode(dat));
                    Assert.True(c.SignedOk(dat));   // the catalog knows its hash, whatever the name
                    Assert.False(Ctx.BadSig(c.File(dat)));
                }
            }
            finally { try { Directory.Delete(dir, true); } catch { } }
        }

        [Theory]
        [InlineData(@"C:\Users\anna\AppData\Local\Temp\x135682.dat,Start", @"C:\Users\anna\AppData\Local\Temp\x135682.dat")]
        [InlineData(@"/d ""C:\Program Files\App\a b.tmp"",#1", @"C:\Program Files\App\a b.tmp")]
        [InlineData(@"shell32.dll,Control_RunDLL", @"C:\Windows\System32\shell32.dll")]
        public void TheDllARundll32CommandLoads(string args, string dll) => Assert.Equal(dll, Persistence.RundllDll(args, @"C:\Windows"));

        [Theory]
        [InlineData("")]
        [InlineData(null)]
        [InlineData(@"C:\x\a.dat")]
        [InlineData(@",Start")]
        public void NoDllWithoutAnEntryPoint(string args) => Assert.Null(Persistence.RundllDll(args, @"C:\Windows"));

        [Fact]
        public void TheFlagIsInTheLegend() =>
            Assert.Contains(Rules.FlagLegend, l => l.StartsWith(Rules.DisguisedPeFlag + " = ", StringComparison.Ordinal));

        [Fact]
        public void TheFlagIsStrong() => Assert.Equal(new[] { Rules.DisguisedPeFlag }, Rules.Strong(new List<string> { Rules.DisguisedPeFlag }));

        // ---------------- XMRig's command lines ----------------

        // built from parts: a whole miner command line in a file is what Defender quarantines
        static readonly string Wallet = "4" + new string('A', 94);
        static readonly string O = "-" + "o ";

        [Fact]
        public void PumpbenchsMinerCommandLines()
        {
            Assert.True(Rules.Miner(null, "cmd.exe /c x986519.dat " + O + "pool.example.com:14444 -u " + Wallet + " --al" + "go=rx/0 --max-cpu" + "-usage=50"));
            Assert.True(Rules.Miner(null, "cmd.exe /c x108588.dat " + O + "pool.example.com:2222 -u " + Wallet + " --rig" + "-id=rig_00 --max-cpu" + "-usage=50"));
            Assert.True(Rules.Miner(null, "x.dat " + O + "pool.example.com:3333 -u " + Wallet + " -p x"));        // the wallet alone
            Assert.True(Rules.Miner(null, "x.dat --url=pool.example.com:3333 -" + "a rx/0"));                      // -a after the pool
        }

        [Theory]
        [InlineData(@"C:\x\curl.exe", "-o out.zip -a https://example.com/x.zip")]       // a file, not host:port
        [InlineData(@"C:\x\ssh.exe", "-o ServerAliveInterval=30 user@example.com")]
        [InlineData(@"C:\x\app.exe", "-o example.com:8080 -u anna")]                    // a short user name, no miner switch
        [InlineData(@"C:\x\proxy.exe", "--url example.com:443 --user anna --pass x")]
        [InlineData(@"C:\x\ssh.exe", "-o ProxyJump=jump.example.com:2222 -a -N user@example.com")]   // an option, -a without a value
        [InlineData(@"C:\x\cloudflared.exe", "tunnel --url localhost:8080 -a x")]                    // no dotted host
        public void NotAMinerEither(string program, string commandLine) => Assert.False(Rules.Miner(program, commandLine));

        [Theory]
        [InlineData(@"C:\Program Files\totalcmd\plugins\wcx\7zip.wcx64", false)]   // plugins have every extension
        [InlineData(@"C:\Ruby33-x64\lib\ruby\3.3.0\x64-mingw-ucrt\socket.so", false)]
        [InlineData(@"C:\Windows\System32\x135682.dat", true)]
        [InlineData(@"C:\Users\anna\AppData\Local\Temp\a.tmp", true)]
        [InlineData(@"C:\x\payload.PNG", true)]
        public void ModulesNamedLikeData(string path, bool data) => Assert.Equal(data, Rules.DataExt.IsMatch(path));

        [Fact]
        public void APeHeaderFarIntoTheFile()
        {
            var dir = TempDir();
            try
            {
                var bytes = new byte[0x2100];
                bytes[0] = (byte)'M'; bytes[1] = (byte)'Z';
                BitConverter.GetBytes(0x2000).CopyTo(bytes, 0x3C);
                bytes[0x2000] = (byte)'P'; bytes[0x2001] = (byte)'E';
                var far = Path.Combine(dir, "far.dat");
                File.WriteAllBytes(far, bytes);
                Assert.True(Pe.IsPeFile(far));
                Array.Resize(ref bytes, 0x2002);   // cut inside the signature
                File.WriteAllBytes(far, bytes);
                Assert.False(Pe.IsPeFile(far));
                Assert.False(Pe.IsPeFile(Path.Combine(dir, "gone.dat")));
            }
            finally { try { Directory.Delete(dir, true); } catch { } }
        }

        // ---------------- Autodetect ----------------

        [Theory]
        [InlineData("service", "x135682")]
        [InlineData("path", @"C:\Windows\System32\x135682.dat")]
        [InlineData("path", @"C:\WINDOWS\system32\x986519.dat")]
        [InlineData("task", @"\console_zero")]
        [InlineData("path", @"C:\Windows\System32\console_zero.exe")]
        [InlineData("path", @"E:\rootdir\x135682.bat")]
        [InlineData("path", @"C:\Windows\rootdir\x135682.vbs")]
        [InlineData("path", @"C:\Windows \System32\printui.exe")]
        [InlineData("path", @"C:\Windows \System32\printui.dll")]
        public void DirtyBulksTraces(string kind, string value) => Assert.Contains("DirtyBulk", Families(kind, value));

        [Theory]
        [InlineData("service", "x12345")]
        [InlineData("service", "xbox135682")]
        [InlineData("path", @"C:\Windows\System32\x135682.dll")]
        [InlineData("path", @"C:\Windows\System32\printui.exe")]
        [InlineData("path", @"D:\rootdir\setup.exe")]
        [InlineData("task", @"\console_zero_backup")]
        public void NotDirtyBulk(string kind, string value) => Assert.DoesNotContain("DirtyBulk", Families(kind, value));

        // ---------------- new folders right below Windows ----------------

        static readonly DateTime Since = new DateTime(2026, 11, 1, 0, 0, 0, DateTimeKind.Utc);
        static readonly HashSet<string> Own = new HashSet<string>(new[] { "SoftwareDistribution", "Logs", "SystemTemp" }, StringComparer.OrdinalIgnoreCase);

        [Fact]
        public void ANewFolderOfItsOwnIsRead() =>
            Assert.True(Files.NewWindowsFolder("rootdir", Since.AddDays(3), FileAttributes.Directory, Since, Since.AddDays(-200), Own));

        [Theory]
        [InlineData("rootdir", -1, FileAttributes.Directory)]                                  // older than the time window
        [InlineData("logs", 3, FileAttributes.Directory)]                                     // Windows' own (any case)
        [InlineData("en-US", 3, FileAttributes.Directory)]                                    // a language folder
        [InlineData("sr-Latn-RS", 3, FileAttributes.Directory)]
        [InlineData("rootdir", 3, FileAttributes.Directory | FileAttributes.ReparsePoint)]    // a junction
        [InlineData("qps-ploc", 3, FileAttributes.Directory)]
        public void NotRead(string name, int days, FileAttributes attr) =>
            Assert.False(Files.NewWindowsFolder(name, Since.AddDays(days), attr, Since, Since.AddDays(-200), Own));

        [Theory]
        [InlineData("xy-ZZ")]   // shaped like a language, but none
        [InlineData("abc")]
        public void NotALanguageFolder(string name) =>
            Assert.True(Files.NewWindowsFolder(name, Since.AddDays(3), FileAttributes.Directory, Since, Since.AddDays(-200), Own));

        [Fact]
        public void NotWhenWindowsWasUpgradedThen()
        {
            var upgrade = Since.AddDays(5);
            Assert.False(Files.NewWindowsFolder("Copilot", upgrade.AddMinutes(-20), FileAttributes.Directory, Since, upgrade, Own));
            Assert.False(Files.NewWindowsFolder("Copilot", upgrade.AddMinutes(50), FileAttributes.Directory, Since, upgrade, Own));
            Assert.True(Files.NewWindowsFolder("rootdir", upgrade.AddDays(2), FileAttributes.Directory, Since, upgrade, Own));
            Assert.True(Files.NewWindowsFolder("rootdir", upgrade.AddDays(2), FileAttributes.Directory, Since, null, Own));   // unknown install time
        }

        [Fact]
        public void TheWhitelistHasWindowsOwnFolders()
        {
            Assert.Contains("SoftwareDistribution", Whitelist.WindowsFolders);
            Assert.Contains("system32", Whitelist.WindowsFolders);
            Assert.DoesNotContain("rootdir", Whitelist.WindowsFolders);
        }
    }
}
