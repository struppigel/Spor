using System.Linq;
using Xunit;

namespace Spor.Tests
{
    /// <summary>
    /// Remote access tool settings (RmmConfigs), the known-bad signer list, ControlR's file markers and jump list AppIDs.
    /// Addresses are documentation ranges (203.0.113.0/24) and example.com.
    /// </summary>
    public class RmmConfigTests
    {
        [Fact]
        public void SimpleHelpServersAreTheConnectToLines()
        {
            var xml = "<?xml version=\"1.0\"?>\r\n<ServiceConfig>\r\n  <ConnectTo host=\"support.example.com\" port=\"443\"/>\r\n" +
                      "  <ConnectTo host=\"203.0.113.5\" port=\"80\"/>\r\n  <Other>ConnectTo</Other>\r\n</ServiceConfig>";
            Assert.Equal(new[] { "<ConnectTo host=\"support.example.com\" port=\"443\"/>", "<ConnectTo host=\"203.0.113.5\" port=\"80\"/>" },
                         RmmConfigs.SimpleHelpServers(xml));
            Assert.Empty(RmmConfigs.SimpleHelpServers("<ServiceConfig/>"));
        }

        [Fact]
        public void SimpleHelpUrlFileNamesHoldAddressAndPort()
        {
            Assert.Equal("http 203.0.113.5:443", RmmConfigs.SimpleHelpUrlName("http__203.0.113.5__443"));
            Assert.Equal("https 203.0.113.5:8443", RmmConfigs.SimpleHelpUrlName("HTTPS__203.0.113.5__8443"));
            Assert.Null(RmmConfigs.SimpleHelpUrlName("index.dat"));
            Assert.Null(RmmConfigs.SimpleHelpUrlName("http__203.0.113.5__port"));
        }

        [Fact]
        public void SgServersPlainAndHexEncoded()
        {
            Assert.Equal(new[] { "udp://203.0.113.7:5555" }, RmmConfigs.SgServers("name=gw\nsg_servers = udp://203.0.113.7:5555\n"));
            var hex = string.Concat(System.Text.Encoding.ASCII.GetBytes("udp://203.0.113.7:5555").Select(b => b.ToString("x2")));
            Assert.Equal(new[] { "udp://203.0.113.7:5555 (hex-decoded)" }, RmmConfigs.SgServers("sg_servers=" + hex));
            // the whole file in hex
            var file = string.Concat(System.Text.Encoding.ASCII.GetBytes("a=1\nsg_servers = udp://203.0.113.7:5555\n").Select(b => b.ToString("X2")));
            Assert.Equal(new[] { "udp://203.0.113.7:5555 (hex-decoded)" }, RmmConfigs.SgServers(file));
            Assert.Empty(RmmConfigs.SgServers("sg_servers =\n"));
            // hex that is not text stays as it is
            Assert.Equal(new[] { "00ff00ff" }, RmmConfigs.SgServers("sg_servers=00ff00ff"));
        }

        [Fact]
        public void DattoNewestServerIsLast()
        {
            var lines = new[]
            {
                "2026-11-01 10:00:00 INFO CsConnection: Logging in to CS old.example.com:443",
                "2026-11-02 10:00:00 INFO something else",
                "2026-11-03 10:00:00 INFO CsConnection: Logging in to CS concord.centrastage.net:443",
                "2026-11-04 10:00:00 INFO CsConnection: Logging in to CS old.example.com:443",
            };
            Assert.Equal(new[] { "concord.centrastage.net:443", "old.example.com:443" }, RmmConfigs.DattoServers(lines));
            Assert.Empty(RmmConfigs.DattoServers(new[] { "CsConnection: connected" }));
        }

        [Fact]
        public void Action1ScriptsAndInstallerUrl()
        {
            Assert.True(RmmConfigs.Action1Script("Run_Command_1712345678.cmd"));
            Assert.True(RmmConfigs.Action1Script("run_powershell_abc.ps1"));
            Assert.False(RmmConfigs.Action1Script("Deploy_App.ps1"));
            Assert.Equal(new[] { "https://app.action1.com/agent/1a2b3c4d-0000-1111-2222-333344445555/Windows/agent(My_Org).msi" },
                         RmmConfigs.Action1Urls("downloaded from https://app.action1.com/agent/1a2b3c4d-0000-1111-2222-333344445555/Windows/agent(My_Org).msi; referrer x"));
            Assert.Empty(RmmConfigs.Action1Urls("https://www.action1.com/documentation/"));
            Assert.Empty(RmmConfigs.Action1Urls("notapp.action1.com/agent/x"));
            // a download event's "from" has host and path only
            Assert.Equal(new[] { "app.action1.com/agent/1a2b3c4d/Windows/agent.msi" }, RmmConfigs.Action1Urls("app.action1.com/agent/1a2b3c4d/Windows/agent.msi"));
        }

        [Fact]
        public void UltraVncPasswordsAreOnlySetOrNot()
        {
            Assert.Equal(((bool?)true, (bool?)false), RmmConfigs.UltraVncPasswords("[ultravnc]\r\npasswd=0011223344556677AB\r\npasswd2=\r\n[admin]\r\nUseRegistry=0"));
            Assert.Equal(((bool?)true, (bool?)true), RmmConfigs.UltraVncPasswords("[ultravnc]\npasswd=00\npasswd2=11"));
            Assert.Equal(((bool?)null, (bool?)null), RmmConfigs.UltraVncPasswords("[admin]\nUseRegistry=0"));
            // [ultravnc] wins over another section
            Assert.Equal(((bool?)false, (bool?)null), RmmConfigs.UltraVncPasswords("[old]\npasswd=00\n[ultravnc]\npasswd=\n"));
        }

        [Fact]
        public void UltraViewerLogLines()
        {
            var c = RmmConfigs.UltraViewerConnection("18/08/25 11:14:31|in|304|123456789").Value;
            Assert.Equal(("18/08/25", "11:14:31", "in", "304", "123456789"), c);
            Assert.Equal("out", RmmConfigs.UltraViewerConnection("07/11/24 08:55:08|out|379|987654321").Value.Dir);
            Assert.Null(RmmConfigs.UltraViewerConnection("========= End of CMD: ========="));
            Assert.Null(RmmConfigs.UltraViewerConnection(""));

            var i = RmmConfigs.UltraViewerIn("7/9/2026 4:14:40 PM|123456789|DESKTOP-EXAMPLE|RandomPass|203.0.113.5").Value;
            Assert.Equal(new System.DateTime(2026, 7, 9, 16, 14, 40), i.Local);
            Assert.Equal(("7/9/2026 4:14:40 PM", "123456789", "DESKTOP-EXAMPLE", "RandomPass", "203.0.113.5"), (i.Time, i.RemoteId, i.Computer, i.Auth, i.Ip));
            // older versions write no IP
            Assert.Equal("", RmmConfigs.UltraViewerIn("3/28/2025 3:49:08 PM|111222333|EXAMPLE-PC|RandomPass").Value.Ip);
            Assert.Null(RmmConfigs.UltraViewerIn("   "));
            Assert.Null(RmmConfigs.UltraViewerIn("time|not an id|x"));
            Assert.Null(RmmConfigs.UltraViewerIn("45/45/2026 99:00|123|x").Value.Local);

            // ConnectionLog writes a 4 PM connection as 04:14:40: the IN line gives it its AM/PM
            var pm = RmmConfigs.UltraViewerConnection("09/07/26 04:14:40|in|207|123456789").Value;
            Assert.True(RmmConfigs.UltraViewerSame(pm, i.Local.Value, "123456789"));
            Assert.False(RmmConfigs.UltraViewerSame(pm, i.Local.Value, "999"));
            Assert.False(RmmConfigs.UltraViewerSame(pm, i.Local.Value.AddDays(1), "123456789"));
            Assert.False(RmmConfigs.UltraViewerSame(pm, i.Local.Value.AddSeconds(1), "123456789"));
        }

        [Fact]
        public void KnownBadSignersFromTheList()
        {
            Assert.NotNull(Rules.BadSigner("SOFTWARE AUTONOMY LLC", Rules.BadSigners));
            Assert.NotNull(Rules.BadSigner("software autonomy llc (catalog)", Rules.BadSigners));
            Assert.Null(Rules.BadSigner("SOFTWARE AUTONOMY", Rules.BadSigners));   // exact names only
            Assert.Null(Rules.BadSigner("Microsoft Windows", Rules.BadSigners));
            Assert.Null(Rules.BadSigner(null, Rules.BadSigners));
            var d = Rules.ParseBadSigners("# comment\nEvil Corp\tstolen\nOther Ltd\n");
            Assert.Equal("stolen", d["evil corp"]);
            Assert.Equal("", d["Other Ltd"]);
            Assert.Equal(2, d.Count);
        }

        [Fact]
        public void ControlRByItsOwnLibraries()
        {
            Assert.Equal("ControlR", Rmm.Fingerprint(new[] { "islass.exe", "MSCVC.Libraries.Signalr.Client.dll" }, null));
            Assert.Equal("ControlR", Rmm.Fingerprint(new[] { "islass.exe", "MSCVC.Agent.Common.dll" }, new[] { "Avalonia.Desktop.dll" }));
            Assert.Equal("ControlR", Rmm.Fingerprint(new[] { "islass.exe" }, new[] { "Bitbound.SimpleMessenger.dll" }));
            Assert.Null(Rmm.Fingerprint(new[] { "app.exe", "My.Agent.Common.dll" }, null));                        // Agent.Common alone
            Assert.Null(Rmm.Fingerprint(new[] { "app.exe", ".Libraries.Signalr.Client.dll" }, null));              // no prefix
        }

        [Fact]
        public void AppIdsMatchWindows()
        {
            // Hexacorn's published IDs (also in JLECmd's AppIDs.txt)
            Assert.Equal("9b9cdc69c1c24e2b", AppId.Of(AppId.System + @"\notepad.exe"));
            Assert.Equal("918e0ecb43d17e23", AppId.Of(AppId.SystemX86 + @"\notepad.exe"));
            Assert.Equal("28c8b86deab549a1", AppId.Of("Microsoft.InternetExplorer.Default"));
            var f = AppId.Folders(@"C:\Windows", @"C:\Program Files", @"C:\Program Files (x86)");
            Assert.Equal("9b9cdc69c1c24e2b", AppId.ForPath(@"C:\WINDOWS\system32\notepad.exe", f));
            // checked on a Windows 11 PC: these are the file names of the programs' jump lists
            Assert.Equal("1b4dd67f29cb1962", AppId.ForPath(@"C:\Windows\explorer.exe", f));
            Assert.Equal("70ffd305907c983b", AppId.ForPath(@"C:\Program Files\7-Zip\7zG.exe", f));
            Assert.Equal("baacb5294867b833", AppId.ForPath(@"C:\Program Files\Notepad++\notepad++.exe", f));
            Assert.Equal("13d57d9bec61a0b3", AppId.ForPath(@"C:\Program Files (x86)\Windows Kits\10\App Certification Kit\appcertui.exe", f));
            Assert.Equal("a8be7b13d2796b66", AppId.ForPath(@"C:\Windows\SysWOW64\appverif.exe", f));
            Assert.Equal(AppId.Of(@"C:\Users\anna\AppData\Local\Programs\Tool\tool.exe"), AppId.ForPath(@"C:\Users\anna\AppData\Local\Programs\Tool\tool.exe", f));
        }

        [Fact]
        public void AppIdListInJLECmdFormat()
        {
            var d = AppId.ParseList("\"9B9CDC69C1C24E2B\"|\"Notepad 64-bit\"\r\n6da48f37c95d6e1|Google Chrome\n# x|y\nnot-hex|z\n\"9b9cdc69c1c24e2b\"|\"dup\"");
            Assert.Equal("Notepad 64-bit", d["9b9cdc69c1c24e2b"]);
            Assert.Equal("Google Chrome", d["6DA48F37C95D6E1"]);
            Assert.Equal(2, d.Count);
            Assert.Empty(AppId.List);   // the built-in list holds comments only
            // Windows writes AppIDs without leading zeros (Chrome: 6da48f37c95d6e1); a list may pad them
            Assert.Equal("6da48f37c95d6e1", AppId.Norm("06DA48F37C95D6E1"));
            Assert.Equal("Google Chrome", AppId.ParseList("\"06da48f37c95d6e1\"|\"Google Chrome\"")["6da48f37c95d6e1"]);
            Assert.Equal("0", AppId.Norm("0000000000000000"));
            // Of never pads: an ID whose first hex digit would be 0 comes out shorter than 16
            var shortId = Enumerable.Range(0, 2000).Select(i => AppId.Of(@"C:\x\" + i + ".exe")).First(x => x.Length < 16);
            Assert.False(shortId.StartsWith("0"));
        }
    }
}
