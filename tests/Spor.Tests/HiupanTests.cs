using System.IO;
using System.Linq;
using Spor.Modules;
using Xunit;

namespace Spor.Tests
{
    /// <summary>
    /// The HIUPAN USB worm (Trend Micro September 2024, MITRE S1230): UsbConfig.exe side-loads u2ec.dll from the drive's root, the user's
    /// files are in a hidden "_" folder and the worm's copy 15 "_" folders deep.
    /// </summary>
    public class HiupanTests
    {
        const FileAttributes Hidden = FileAttributes.Hidden | FileAttributes.Directory;
        static string Nested(int n) => @"E:\" + string.Join("\\", Enumerable.Repeat("_", n));

        [Fact]
        public void NestedNamelessFoldersAreFollowedBelowTheLimit()
        {
            for (int depth = 0; depth < 15; depth++) Assert.True(Usb.DepthOk(Nested(depth + 1), depth, 8));
            Assert.True(Usb.DepthOk(@"E:\a\b\c\d\e\f\g\h", 7, 8));
            Assert.False(Usb.DepthOk(@"E:\a\b\c\d\e\f\g\h\i", 8, 8));
            Assert.False(Usb.DepthOk(Nested(8) + @"\Photos", 8, 8));          // the user's folders keep the limit
            Assert.False(Usb.DepthOk(Nested(Usb.NamelessDepth + 1), Usb.NamelessDepth, 8));
        }

        [Theory]
        [InlineData("_", true)]
        [InlineData("_______________", true)]
        [InlineData("\u00A0", true)]
        [InlineData("\u206C\u206C", true)]
        [InlineData("_1", false)]
        [InlineData("Photos", false)]
        [InlineData("\u0444\u043E\u0442\u043E", false)]   // Cyrillic letters are letters
        [InlineData("", false)]
        [InlineData(null, false)]
        public void NamelessFolder(string name, bool nameless) => Assert.Equal(nameless, Usb.NamelessFolder(name));

        [Fact]
        public void AHiddenNamelessRootFolderIsAWormSignWithoutTheSystemAttribute()
        {
            Assert.True(Usb.HiddenNameless(true, 0, true, "_", Hidden));
            Assert.False(Usb.HiddenNameless(true, 0, true, "_", FileAttributes.Directory));   // visible
            Assert.False(Usb.HiddenNameless(true, 1, true, "_", Hidden));                     // not in the root
            Assert.False(Usb.HiddenNameless(false, 0, true, "_", Hidden));                    // a disk inside the PC
            Assert.False(Usb.HiddenNameless(true, 0, true, "photos", Hidden));
            Assert.False(Usb.HiddenNameless(true, 0, false, "_", FileAttributes.Hidden));     // a file
        }

        [Fact]
        public void SideloadingOnADriveIsFlaggedOnlyWhereWormsPutIt()
        {
            Assert.True(Usb.SideloadPlace(@"E:\UsbConfig.exe", 0, false));
            Assert.True(Usb.SideloadPlace(@"E:\RECYCLER.BIN\files\host.exe", 2, true));
            Assert.True(Usb.SideloadPlace(Nested(15) + @"\UsbConfig.exe", 15, false));
            Assert.True(Usb.SideloadPlace("E:\\\u00A0\\RECYCLER.BIN\\1\\host.exe", 3, false));
            Assert.True(Usb.SideloadPlace(@"E:\$RECYCLE.BIN\host.exe", 1, false));
            // a portable program the user deleted: its folder in the real Recycle Bin is hidden
            Assert.False(Usb.SideloadPlace(@"E:\$RECYCLE.BIN\S-1-5-21-1-2-3-1001\$RAB12CD\tool.exe", 3, true));
            Assert.False(Usb.SideloadPlace(@"E:\Recycle\tool.exe", 1, false));
            Assert.False(Usb.SideloadPlace(@"E:\PortableApps\Tool\tool.exe", 2, false));
            Assert.False(Usb.SideloadPlace(@"E:\_\PortableApps\Tool\tool.exe", 3, false));   // the user's program, moved by the worm
        }

        [Theory]
        [InlineData(@"C:\ProgramData\Intel\_\UsbConfig.exe", true)]
        [InlineData(@"C:\ProgramData\Intel\_\u2ec.dll", true)]
        [InlineData(@"E:\u2ec.dll", true)]
        [InlineData(@"E:\_\_\_\_\_\_\_\_\_\_\_\_\_\_\_\$.ini", true)]
        [InlineData(@"E:\_______________\u2ec.dll", true)]
        [InlineData(@"C:\Program Files\Electronic Team\USB Network Gate\u2ec.dll", false)]
        [InlineData(@"C:\ProgramData\Electronic Team\Cache\u2ec.dll", false)]
        [InlineData(@"C:\Users\anna\AppData\Local\Temp\is-AB12C.tmp\u2ec.dll", false)]   // the product's own setup
        [InlineData(@"C:\ProgramData\Intel\UsbConfig.exe", false)]
        [InlineData(@"E:\_\Photos\cat.jpg", false)]
        public void Autodetected(string path, bool hit) =>
            Assert.Equal(hit, Autodetect.Patterns.Match("path", path).Any(p => p.Family == "HIUPAN"));
    }
}
