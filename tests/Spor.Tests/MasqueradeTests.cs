using Xunit;

namespace Spor.Tests
{
    /// <summary>
    /// !poses-as (Masquerade): every hit and miss of the measurement on 605 FRST logs that shaped the rules (December 2026), with the
    /// values those logs had. Hits were malware there; misses were the legitimate programs a broader rule flagged.
    /// </summary>
    public class MasqueradeTests
    {
        [Theory]
        [InlineData("sxhost.exe", null, false, "sihost.exe")]                         // in C:\Windows\SyncCenter, unsigned
        [InlineData("svrhost.exe", null, false, "svchost.exe")]
        [InlineData("dasHost.exe", null, false, "dllhost.exe")]                       // two letters off a 7-letter name, in a .tmp folder
        [InlineData("sdkhost.exe", null, false, "svchost.exe")]                       // in Windows\Tools\{GUID}
        [InlineData("aisvchost.exe", null, false, "svchost.exe")]                     // in a GUID folder
        [InlineData("RuntimeBrokerEx.exe", null, false, "RuntimeBroker.exe")]         // in a Startup folder
        public void LookalikeNames(string name, string signer, bool valid, string like) =>
            Assert.Equal("named close to Windows' " + like, Masquerade.Lookalike(name, signer, valid));

        [Theory]
        [InlineData("service.exe", null, false)]                 // NZXT CAM, Elytra, Autodesk: services.exe is no target
        [InlineData("uihost.exe", "McAfee, LLC", true)]          // validly signed: McAfee WebAdvisor (31 of 605 FRST logs)
        [InlineData("islass.exe", "SOFTWARE AUTONOMY LLC", true)]   // signed: FakeMicrosoft and VendorFolder catch ControlR
        [InlineData("class.exe", null, false)]                   // two letters off lsass, but a 5-letter name needs one
        [InlineData("lsass.exe", null, false)]                   // the exact name is Rules.SystemName's
        [InlineData("lsasss.exe", "Microsoft Windows", true)]    // signed by Microsoft
        [InlineData("taskhost.exe", "Microsoft Windows", true)]  // Windows 7's own
        [InlineData("steam.exe", "Valve Corp.", true)]
        [InlineData("slack.exe", "Slack Technologies, LLC", true)]
        [InlineData("chrome.exe", "Google LLC", true)]
        [InlineData("sxhost.dll", null, false)]                  // programs only
        public void NotLookalikes(string name, string signer, bool valid) => Assert.Null(Masquerade.Lookalike(name, signer, valid));

        [Fact]
        public void CompanyThatImitatesMicrosoft()
        {
            var r = Masquerade.FakeMicrosoft("SOFTWARE AUTONOMY LLC", true, "Micronsoft", "MSCVC", null, @"C:\Program Files\Microsoft\MSCVC\islass.exe");
            Assert.Equal("version information: company \"Micronsoft\" imitates Microsoft (Micronsoft); signed by SOFTWARE AUTONOMY LLC", r);
            Assert.NotNull(Masquerade.FakeMicrosoft(null, false, "Microsft Corporation", null, null, @"C:\x\a.exe"));   // unsigned too
        }

        [Fact]
        public void ClaimsMicrosoftOutsideItsSignersFolder() =>
            Assert.Equal("version information says Microsoft (company \"Microsoft Corporation\"), but signed by Realtek Semiconductor",
                         Masquerade.FakeMicrosoft("Realtek Semiconductor", true, "Microsoft Corporation", null, null,
                                                  @"C:\ProgramData\Microsoft\Windows\Caches\C6133A08\ClrBase1AE9.exe"));

        [Theory]
        [InlineData("Acer Incorporated", true, "Microsoft", @"C:\Program Files\Acer\StorPSCTL\StorPSCTL.exe")]           // OEM tool, own folder
        [InlineData("GIGA-BYTE TECHNOLOGY CO., LTD.", true, "Microsoft", @"C:\Program Files (x86)\GIGABYTE\GService\GCloud.exe")]
        [InlineData("Microsoft Windows", true, "Microsoft Corporation", @"C:\Users\anna\AppData\Local\x\a.exe")]
        [InlineData(null, false, "Microsoft Corporation", @"C:\Users\anna\AppData\Local\x\a.exe")]                         // unsigned redistributable
        [InlineData("Some Vendor", true, "Корпорация Майкрософт", @"C:\x\a.exe")]
        public void NotFakeMicrosoft(string signer, bool valid, string company, string path) =>
            Assert.Null(Masquerade.FakeMicrosoft(signer, valid, company, null, null, path));

        [Fact]
        public void UninstallEntryThatImitatesMicrosoft()
        {
            Assert.Equal("uninstall entry: publisher \"Micronsoft\" imitates Microsoft (Micronsoft)",
                         Masquerade.FakeMicrosoftEntry("Microsoft Visual C++ 2015-2025 Redistributable (x64)", "Micronsoft"));
            Assert.Null(Masquerade.FakeMicrosoftEntry("Microsoft Visual C++ 2013 Redistributable (x64) - 12.0.30501", "Корпорация Майкрософт"));
            Assert.Null(Masquerade.FakeMicrosoftEntry("Microsoft Windows Application Compatibility Fix Database", ""));
            Assert.Null(Masquerade.FakeMicrosoftEntry("Microsoft Teams (PWA)", @"Google\Chrome"));
        }

        [Fact]
        public void ProgramInAnotherVendorsFolder()
        {
            Assert.Equal(@"in Intel's folder (ProgramData\Intel), but signed by Element 5 Limited Liability Company",
                         Masquerade.VendorFolder(@"C:\ProgramData\Intel\_\UsbConfig.exe", "Element 5 Limited Liability Company", true, "ELTIMA Software"));
            Assert.Equal(@"in Intel's folder (ProgramData\Intel), but unsigned, company Pulse Systems",
                         Masquerade.VendorFolder(@"C:\ProgramData\Intel\CommonFiles\WebCache\2DAEE7B0\RealtekDisplayManager.exe", null, false, "Pulse Systems"));
            Assert.Equal(@"in Microsoft's folder (Program Files\Microsoft), but signed by SOFTWARE AUTONOMY LLC",
                         Masquerade.VendorFolder(@"C:\Program Files\Microsoft\MSCVC\islass.exe", "SOFTWARE AUTONOMY LLC", true, "Micronsoft"));
        }

        [Theory]
        [InlineData(@"C:\ProgramData\Intel\iumsvc.exe", "Intel Corporation", true, "Intel Corporation")]
        [InlineData(@"C:\ProgramData\Intel\x.exe", "Microsoft Windows Hardware Compatibility Publisher (catalog)", true, null)]
        [InlineData(@"C:\ProgramData\Lenovo\Vantage\Addins\x\LenovoDiagnosticsDriver.sys", null, false, null)]   // unsigned, no company
        [InlineData(@"C:\Program Files (x86)\Microsoft\Skype for Desktop\Skype.exe", "Skype Software Sarl", true, "Skype Technologies S.A.")]
        [InlineData(@"C:\Program Files\ASUS\ArmouryDevice\asus_framework.exe", null, false, null)]                // Program Files vendors are not checked
        [InlineData(@"C:\ProgramData\Adobe\ARM\x.exe", "Adobe Inc.", true, "Adobe")]
        [InlineData(@"C:\ProgramData\ASUS\FestsEffect\data\CountDown\CountDown.exe", "ASUSTeK COMPUTER INC.", true, null)]   // 4 of 605 FRST logs
        public void NotInAnotherVendorsFolder(string path, string signer, bool valid, string company) =>
            Assert.Null(Masquerade.VendorFolder(path, signer, valid, company));

        [Fact]
        public void ControlRGetsEveryReason() =>
            Assert.Equal(2, Masquerade.Reasons(@"C:\Program Files\Microsoft\MSCVC\islass.exe", "SOFTWARE AUTONOMY LLC", true, "Micronsoft", "MSCVC", null).Count);

        [Theory]
        [InlineData(@"C:\ProgramData\Intel\_\UsbConfig.exe", "_")]
        [InlineData(@"C:\ProgramData\-\a.exe", "-")]
        [InlineData(@"C:\Users\_\AppData\Local\DiscordPTB\DiscordPTB.exe", null)]   // a user called "_"
        [InlineData(@"C:\Windows\System32\..\SysWOW64\NahimicSvc32.exe", null)]
        [InlineData(@"C:\Program Files\_internal\a.exe", null)]
        public void PunctuationFolder(string path, string folder)
        {
            Assert.Equal(folder, Names.PunctuationFolder(path));
            Assert.Equal(folder != null, folder != null && Names.RandomFolder(path));
        }

        [Theory]
        [InlineData("microsoft", "Micronsoft", 1)]
        [InlineData("lsass", "lsasa", 1)]
        [InlineData("svchost", "svhcost", 1)]   // swapped letters
        [InlineData("abc", "abcdefg", 3)]       // capped at max + 1
        public void Distance(string a, string b, int d) => Assert.Equal(d, Masquerade.Distance(a, b));
    }
}
