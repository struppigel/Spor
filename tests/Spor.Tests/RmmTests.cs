using System;
using System.Linq;
using Xunit;

namespace Spor.Tests
{
    /// <summary>Remote access tools by signer, product and files (resources/rmm.txt, integration plan item 7).</summary>
    public class RmmTests
    {
        static RmmTool Tool(string signer, bool valid, string company, string product, string description = null) =>
            Rmm.Match(Rmm.Tools, signer, valid, company, product, description);

        [Fact]
        public void TheListLoadsWithItsCategories()
        {
            Assert.True(Rmm.Tools.Count >= 30);
            Assert.All(Rmm.Tools, t => Assert.Contains(t.Category, new[] { "remote", "device" }));
            Assert.All(Rmm.Tools.Where(t => t.Signer == "*"), t => Assert.NotNull(t.Product));   // "*" rows go by product alone
        }

        [Fact]
        public void ABrokenRowIsLeftOut()
        {
            var l = Rmm.Parse("# comment\nGood\tremote\tSigner\t\tgood\nBad\tremote\t*\t(unclosed\tbad\nShort\tremote\n");
            Assert.Equal("Good", Assert.Single(l).Tool);
        }

        [Theory]
        [InlineData("philandro Software GmbH", "AnyDesk Software GmbH", "AnyDesk", "AnyDesk")]   // its old signer name
        [InlineData("AnyDesk Software GmbH", "AnyDesk Software GmbH", "AnyDesk", "AnyDesk")]
        [InlineData("TeamViewer Germany GmbH", "TeamViewer Germany GmbH", "TeamViewer", "TeamViewer")]
        [InlineData("NetSupport Ltd", "NetSupport Ltd", "NetSupport Manager", "NetSupport Manager")]
        [InlineData("Famatech Corp.", "Famatech Corp.", "Radmin Server", "Radmin")]
        [InlineData("Element 5 Limited Liability Company", "ELTIMA Software", "USB Network Gate", "USB Network Gate")]
        [InlineData("Some Signer", "Bitbound", "ControlR", "ControlR")]
        public void ToolsBySignerOrProduct(string signer, string company, string product, string tool) =>
            Assert.Equal(tool, Tool(signer, true, company, product)?.Tool);

        [Theory]
        [InlineData("Famatech Corp.", true, "Radmin VPN")]          // a VPN by the same signer
        [InlineData("LogMeIn, Inc.", true, "LogMeIn Hamachi")]
        [InlineData("AnyDesk Software GmbH", false, "AnyDesk")]     // a signer name counts only with a valid signature
        [InlineData("Valve Corp.", true, "Steam")]
        public void NotTools(string signer, bool valid, string product) => Assert.Null(Tool(signer, valid, null, product));

        [Fact]
        public void UsbNetworkGateIsDeviceSharing() => Assert.False(Tool("Element 5 Limited Liability Company", true, "ELTIMA Software", "USB Network Gate").Remote);

        [Fact]
        public void RebrandedControlRByItsFiles()
        {
            // wintry-mirror: C:\Program Files\Microsoft\MSCVC\ with MSCVC.* files and a DesktopClient\ subfolder
            Assert.Equal("ControlR", Rmm.Fingerprint(new[] { "islass.exe", "Bitbound.SimpleMessenger.dll" }, null));
            Assert.Equal("ControlR", Rmm.Fingerprint(new[] { "islass.exe", "MSCVC.Agent.Common.dll", "Microsoft.AspNetCore.SignalR.Client.dll" }, null));
            Assert.Equal("ControlR", Rmm.Fingerprint(new[] { "islass.exe", "Microsoft.AspNetCore.SignalR.Client.dll" }, new[] { "Avalonia.Base.dll", "svrhost.exe" }));
            Assert.Null(Rmm.Fingerprint(new[] { "app.exe", "Microsoft.AspNetCore.SignalR.Client.dll" }, null));   // SignalR alone: many apps
            Assert.Null(Rmm.Fingerprint(new[] { "app.exe" }, new[] { "Avalonia.Base.dll" }));                     // Avalonia alone: many apps
        }

        [Fact]
        public void RenamedWhenItsNamesAreNowhere()
        {
            var controlR = Rmm.Tools.First(t => t.Tool == "ControlR");
            Assert.True(Rmm.Renamed(controlR, @"C:\Program Files\Microsoft\MSCVC\islass.exe", new[] { ".NETVC", "MSCVC Net" }));
            Assert.False(Rmm.Renamed(controlR, @"C:\Program Files\ControlR\ControlR.Agent.exe", new[] { "ControlR.Agent" }));
            var netSupport = Rmm.Tools.First(t => t.Tool == "NetSupport Manager");
            Assert.True(Rmm.Renamed(netSupport, @"C:\ProgramData\Prodclear\Packages\Network\client32.exe", null));   // a NetSupport RAT
            Assert.False(Rmm.Renamed(netSupport, @"C:\Program Files (x86)\NetSupport\NetSupport Manager\client32.exe", null));
            var ninja = Rmm.Tools.First(t => t.Tool == "NinjaOne");
            Assert.False(Rmm.Renamed(ninja, @"C:\ProgramData\NinjaRMMAgent\NinjaRMMAgent.exe", null));
            var teamViewer = Rmm.Tools.First(t => t.Tool == "TeamViewer");
            Assert.False(Rmm.Renamed(teamViewer, @"C:\Users\anna\AppData\Local\x\support.exe", new[] { "TeamViewer" }));   // its service says it
        }

        [Fact]
        public void StackedWithinADay()
        {
            var t = new DateTime(2026, 12, 1, 10, 0, 0, DateTimeKind.Utc);
            var s = Rmm.Stacked(new (string, DateTime?)[] { ("Tiflux", t), ("UltraVNC", t.AddHours(3)), ("Splashtop", t.AddHours(20)), ("AnyDesk", t.AddDays(-30)), ("TeamViewer", null) });
            Assert.Equal(new[] { "UltraVNC", "Splashtop" }, s["Tiflux"].Select(x => x.Tool));
            Assert.False(s.ContainsKey("AnyDesk"));
            Assert.False(s.ContainsKey("TeamViewer"));
        }

        [Fact]
        public void TheSameToolTwiceIsNoStack()
        {
            var t = new DateTime(2026, 12, 1, 10, 0, 0, DateTimeKind.Utc);
            Assert.Empty(Rmm.Stacked(new (string, DateTime?)[] { ("AnyDesk", t), ("AnyDesk", t.AddHours(1)) }));
        }
    }
}
