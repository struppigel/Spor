using System.Linq;
using System.Text;
using System.Text.RegularExpressions;
using Xunit;

namespace Spor.Tests
{
    /// <summary>
    /// Integration plan 2b: WebDAV and network share traces of ClickFix with net use / rundll32 / regsvr32. MountPoints2 key names as
    /// share paths, the kind of host a share is on, files of the WebDAV client cache by content, !webdav-payload on share paths and
    /// the webdav-host whitelist (SharePoint, OneDrive).
    /// </summary>
    public class WebDavTests
    {
        // ---- MountPoints2 key names ----

        [Theory]
        [InlineData("##files.example.com@SSL#DavWWWRoot#x", @"\\files.example.com@SSL\DavWWWRoot\x")]
        [InlineData("##192.0.2.5#share", @"\\192.0.2.5\share")]
        [InlineData("##nas#photos", @"\\nas\photos")]
        [InlineData("{3f2a6c1e-0000-0000-0000-100000000000}", null)]
        [InlineData("E", null)]
        [InlineData("##", null)]
        [InlineData(null, null)]
        public void MountPointKeysAsShares(string key, string unc) => Assert.Equal(unc, WebDav.MountPointShare(key));

        // ---- share hosts ----

        [Fact]
        public void TheHostAndHowItIsReached()
        {
            var h = WebDav.ShareHost(@"\\files.example.com@SSL@443\DavWWWRoot\x").Value;
            Assert.Equal(("files.example.com", true, (int?)443, true), (h.Host, h.Ssl, h.Port, h.DavWwwRoot));
            h = WebDav.ShareHost(@"\DEVICE\MUP\FILES.EXAMPLE.COM@8080\X\Y.DLL").Value;
            Assert.Equal(("FILES.EXAMPLE.COM", false, (int?)8080, false), (h.Host, h.Ssl, h.Port, h.DavWwwRoot));
            Assert.Null(WebDav.ShareHost(@"C:\Users\anna\x.dll"));
        }

        [Theory]
        [InlineData(@"\\files.example.com@SSL\DavWWWRoot\x", "webdav")]
        [InlineData(@"\\files.example.com@8080\x", "webdav")]
        [InlineData(@"\\nas\DavWWWRoot\x", "webdav")]
        [InlineData(@"\\files.example.com\x", "internet host")]
        [InlineData(@"\\203.0.113.5\x", "public IP")]
        [InlineData(@"\\nas\x", null)]
        [InlineData(@"\\192.168.1.5\x", null)]
        [InlineData(@"\\10.0.0.2\x", null)]
        [InlineData(@"\\server.corp\x", null)]
        [InlineData(@"\\nas.local\backup", null)]
        [InlineData(@"\\fileserver.ad.contoso.lan\x", null)]
        [InlineData(@"C:\Users\anna", null)]
        public void ShareKinds(string unc, string kind) => Assert.Equal(kind, WebDav.Kind(unc));

        // ---- WebDAV client cache: what a file is by its content ----

        static byte[] Head(byte[] b) => b.Take(4096).ToArray();

        [Fact]
        public void ProgramsAndDllsByTheirHeader()
        {
            Assert.Equal("program", WebDav.ContentKind(Head(new PeBuilder().Build()), "A3F9C2D1"));
            Assert.Equal("DLL", WebDav.ContentKind(Head(new PeBuilder().Dll().Build()), "B7E04C11"));
        }

        [Theory]
        [InlineData("Set o = CreateObject(\"WScript.Shell\")\r\no.Run \"calc\"", "8F2C01AA")]
        [InlineData("<?xml version=\"1.0\"?><scriptlet><script language=\"JScript\">x</script></scriptlet>", "7D1E")]
        [InlineData("@echo off\r\nstart x.exe", "Q1W2E3")]
        [InlineData("#!/bin/sh\necho x", "C0FFEE")]
        [InlineData("Write-Output 1", "run.ps1")]
        public void ScriptsByContentOrName(string text, string name) => Assert.Equal("script", WebDav.ContentKind(Encoding.UTF8.GetBytes(text), name));

        [Fact]
        public void AUtf16ScriptIsAScript() =>
            Assert.Equal("script", WebDav.ContentKind(new byte[] { 0xFF, 0xFE }.Concat(Encoding.Unicode.GetBytes("powershell -c x")).ToArray(), "D41D8CD9"));

        [Fact]
        public void OtherFilesAreNot()
        {
            Assert.Null(WebDav.ContentKind(Encoding.UTF8.GetBytes("Meeting notes for Monday"), "4A5B6C"));
            Assert.Null(WebDav.ContentKind(new byte[] { 0x89, (byte)'P', (byte)'N', (byte)'G', 0x0D, 0x0A, 0x1A, 0x0A, 0, 0, 0, 0x0D }, "5E6F70"));
            Assert.Null(WebDav.ContentKind(new byte[0], "x"));
            Assert.Null(WebDav.ContentKind(null, null));
        }

        // ---- !webdav-payload on paths ----

        [Theory]
        [InlineData(@"\\files.example.com@SSL\DavWWWRoot\x.dll", true)]
        [InlineData(@"\DEVICE\MUP\FILES.EXAMPLE.COM@SSL\DAVWWWROOT\X.EXE", true)]
        [InlineData(@"\\files.example.com@SSL@443\tools\update.hta", true)]
        [InlineData(@"\\nas\share\setup.exe", false)]
        [InlineData(@"\\files.example.com@SSL\DavWWWRoot\readme.txt", false)]
        [InlineData(@"C:\Users\anna\Downloads\x.exe", false)]
        public void ProgramsOnAWebDavShare(string path, bool payload)
        {
            Assert.Equal(payload, WebDav.IsPayloadPath(path));
            Assert.Equal(payload, Rules.Flags(path).Contains(WebDav.PayloadFlag));
        }

        [Fact]
        public void TheFlagIsStrong() => Assert.Contains(WebDav.PayloadFlag, Rules.Strong(Rules.Flags(@"\\files.example.com@SSL\DavWWWRoot\x.dll")));

        // ---- webdav-host whitelist ----

        static readonly Regex Hosts = new Regex(Whitelist.Joined(Whitelist.Parse(Util.Embedded(Whitelist.OverrideFile)), "webdav-host"), Util.RX);

        [Theory]
        [InlineData("contoso.sharepoint.com", true)]
        [InlineData("contoso-my.sharepoint.com", true)]
        [InlineData("d.docs.live.net", true)]
        [InlineData("sharepoint.com.example.net", false)]
        [InlineData("evilsharepoint.com", false)]
        [InlineData("files.example.com", false)]
        public void SharePointAndOneDriveAreNormal(string host, bool normal) => Assert.Equal(normal, Hosts.IsMatch(host));
    }
}
