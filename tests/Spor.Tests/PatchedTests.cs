using System;
using System.IO;
using System.Linq;
using Spor.Modules;
using Xunit;

namespace Spor.Tests
{
    /// <summary>PATCHED APPS: Discord's index.js (clean, client mods, patched).</summary>
    public class PatchedTests
    {
        const string Clean = "module.exports = require('./core.asar');";
        static readonly string[] Anna = { @"C:\Users\anna" };

        // ---- ClassifyIndex ----

        [Theory]
        [InlineData("module.exports = require('./core.asar');")]
        [InlineData("module.exports = require('./core.asar');\r\n")]
        [InlineData("module.exports = require(\"./core.asar\");\n")]
        [InlineData("module.exports=require('./core.asar')")]
        [InlineData("\uFEFFmodule.exports = require('./core.asar');\r\n\r\n\r\n")]
        [InlineData("  module . exports =\trequire( './core.asar' ) ;  ")]
        public void TheOneCoreAsarLineIsClean(string text) =>
            Assert.Equal(Patched.Kind.Clean, Patched.ClassifyIndex(text, Anna).Kind);

        [Theory]
        [InlineData("module.exports = require('./core.asar');\u200B")]                 // zero-width space
        [InlineData("module.exports =\u00A0require('./core.asar');")]                   // no-break space
        [InlineData("module.exports = require('./core.asar\");")]                       // mixed quotes
        [InlineData("module.exports = require('./Core.asar');")]                        // JavaScript is case-sensitive
        [InlineData("module.exports = require('./core.asar'); require('./x.js');")]     // an unknown second require
        [InlineData("const https = require('https');\nmodule.exports = require('./core.asar');")]
        public void AnythingMoreIsPatched(string text)
        {
            var r = Patched.ClassifyIndex(text, Anna);
            Assert.Equal(Patched.Kind.Patched, r.Kind);
            Assert.Equal("expected the one core.asar line", r.Why);
        }

        [Theory]
        [InlineData("")]
        [InlineData("\r\n  \n")]
        [InlineData("\uFEFF")]
        public void AnEmptyFileIsPatched(string text)
        {
            var r = Patched.ClassifyIndex(text, Anna);
            Assert.Equal(Patched.Kind.Patched, r.Kind);
            Assert.Equal("empty file", r.Why);
        }

        [Fact]
        public void AStealerShapedFileIsPatched()
        {
            var text = "const querystring = require('querystring');\nconst http = require('http');\n" +
                       "const send = d => http.request('http://127.0.0.1:61000/x', { method: 'POST' }).end(JSON.stringify(d));\n" +
                       "module.exports = require('./core.asar');\n";
            Assert.Equal(Patched.Kind.Patched, Patched.ClassifyIndex(text, Anna).Kind);
        }

        const string BdPath = @"C:\\Users\\anna\\AppData\\Roaming\\BetterDiscord\\data\\betterdiscord.asar";

        [Theory]
        [InlineData("require(\"" + BdPath + "\");\nmodule.exports = require(\"./core.asar\");")]
        [InlineData("module.exports = require('./core.asar');\r\nrequire('" + BdPath + "');\r\n")]
        [InlineData("require(\"C:/Users/anna/AppData/Roaming/BetterDiscord/data/betterdiscord.asar\")\nmodule.exports = require(\"./core.asar\");")]
        public void BetterDiscordsLoaderLineIsAClientMod(string text)
        {
            var r = Patched.ClassifyIndex(text, Anna);
            Assert.Equal(Patched.Kind.Mod, r.Kind);
            Assert.Equal("BetterDiscord", r.Mod);
            Assert.Equal(@"C:\Users\anna\AppData\Roaming\BetterDiscord\data\betterdiscord.asar", r.ModPath);
        }

        [Fact]
        public void BetterDiscordWithMoreCodeIsPatched()
        {
            var r = Patched.ClassifyIndex("require(\"" + BdPath + "\");\nrequire('https');\nmodule.exports = require(\"./core.asar\");", Anna);
            Assert.Equal(Patched.Kind.Patched, r.Kind);
            Assert.Contains("BetterDiscord loader line, has more code", r.Why);
        }

        [Theory]
        [InlineData(@"C:\\Users\\anna\\AppData\\Local\\Temp\\BetterDiscord\\data\\betterdiscord.asar")]   // not in Roaming
        [InlineData(@"C:\\Users\\anna\\AppData\\Roaming\\BetterDiscord\\data\\betterdiscord.asar.js")]
        [InlineData(@"betterdiscord.asar")]
        [InlineData(@"C:\\Users\\anna\\AppData\\Local\\Temp\\AppData\\Roaming\\BetterDiscord\\data\\betterdiscord.asar")]   // only ends like it
        [InlineData(@"C:\\Users\\bob\\AppData\\Roaming\\BetterDiscord\\data\\betterdiscord.asar")]                      // another profile
        [InlineData(@"C:\\Users\\anna\\AppData\\Roaming\\BetterDiscord\\data\\..\\data\\betterdiscord.asar")]
        public void ALoaderLineOutsideTheModsFolderIsPatched(string path) =>
            Assert.Equal(Patched.Kind.Patched, Patched.ClassifyIndex("require('" + path + "');\n" + Clean, Anna).Kind);

        // ---- Urls, Content, Lines ----

        [Fact]
        public void UrlsAreDistinctInOrderWithoutTrailingPunctuation()
        {
            var (shown, more) = Patched.Urls("a('http://127.0.0.1:61000/x'); b(\"https://example.com/api/v9/users/@me\"), " +
                                             "see https://example.com/x. and HTTP://127.0.0.1:61000/x again; wss://example.com/gw;");
            Assert.Equal(new[] { "http://127.0.0.1:61000/x", "https://example.com/api/v9/users/@me", "https://example.com/x", "wss://example.com/gw" }, shown);
            Assert.Equal(0, more);
        }

        [Fact]
        public void UrlsAreCapped()
        {
            var text = string.Join(" ", Enumerable.Range(1, 13).Select(i => $"'https://example.com/{i}'"));
            var (shown, more) = Patched.Urls(text);
            Assert.Equal(Patched.MaxUrls, shown.Count);
            Assert.Equal(3, more);
        }

        [Fact]
        public void UrlsEscapeInvisibleCharacters() =>
            Assert.Equal("https://exa<U+200B>mple.com/x", Patched.Urls("'https://exa\u200Bmple.com/x'").Shown.Single());

        [Fact]
        public void ContentIsOneLineCutAndEscaped()
        {
            var text = "const a = 1;\r\n    const b = 2;\u200B\n" + new string('x', 400);
            var s = Patched.Content(text);
            Assert.StartsWith("const a = 1; const b = 2;<U+200B> xxx", s);
            Assert.EndsWith("…", s);
            Assert.DoesNotContain("\n", s);
            Assert.True(s.Length <= Patched.ContentChars + 1 + "<U+200B>".Length);
        }

        [Theory]
        [InlineData("a", false, "1 line")]
        [InlineData("a\r\nb\r\n", false, "2 lines")]
        [InlineData("a\nb\nc", true, "3+ lines")]
        [InlineData("", false, "0 lines")]
        public void LineCounts(string text, bool cut, string expected) => Assert.Equal(expected, Patched.Lines(text, cut));

        // ---- IndexFiles: the layouts ----

        [Fact]
        public void IndexFilesFindsTheThreeLayoutsOnly()
        {
            var root = Path.Combine(Path.GetTempPath(), "spor_patched_" + Guid.NewGuid().ToString("N").Substring(0, 8));
            try
            {
                string Make(string rel) { var p = Path.Combine(root, rel); Directory.CreateDirectory(Path.GetDirectoryName(p)); File.WriteAllText(p, Clean); return p; }
                var a = Make(@"Discord\app-1.0.9270\modules\discord_desktop_core-1\discord_desktop_core\index.js");
                var b = Make(@"DiscordPTB\app-1.0.1100\modules\discord_desktop_core-2\index.js");
                var d = Make(@"DiscordCanary\app-1.0.500\modules\discord_desktop_core\index.js");
                Make(@"DiscordBot\app-1.0.1\modules\discord_desktop_core-1\discord_desktop_core\index.js");   // not a Discord folder
                Make(@"Discord\app-1.0.9270\modules\discord_voice-1\discord_voice\index.js");                // another module
                Make(@"Discord\packages\modules\discord_desktop_core-1\discord_desktop_core\index.js");      // not app-*
                var found = Patched.IndexFiles(root);
                Assert.Equal(new[] { a, d, b }.OrderBy(x => x, StringComparer.OrdinalIgnoreCase), found.OrderBy(x => x, StringComparer.OrdinalIgnoreCase));
                Assert.Single(Patched.IndexFiles(root, 1));
                Assert.Empty(Patched.IndexFiles(Path.Combine(root, "missing")));
            }
            finally { try { Directory.Delete(root, true); } catch { } }
        }

        [Fact]
        public void IndexFilesFindsTheRoamingLayoutOfOlderInstalls()
        {
            var root = Path.Combine(Path.GetTempPath(), "spor_patched_" + Guid.NewGuid().ToString("N").Substring(0, 8));
            try
            {
                string Make(string rel) { var p = Path.Combine(root, rel); Directory.CreateDirectory(Path.GetDirectoryName(p)); File.WriteAllText(p, Clean); return p; }
                var a = Make(@"discord\0.0.309\modules\discord_desktop_core\index.js");
                var b = Make(@"discordptb\0.0.59\modules\discord_desktop_core\index.js");
                var d = Make(@"discordcanary\0.0.283\modules\discord_desktop_core\index.js");
                var e = Make(@"discordcanary\1.0.40\modules\discord_desktop_core-1\discord_desktop_core\index.js");
                Make(@"discord\Local Storage\modules\discord_desktop_core\index.js");   // not a version folder
                Make(@"discord\0.0.309\modules\discord_voice\index.js");                // another module
                Make(@"discord\v0.0.309\modules\discord_desktop_core\index.js");        // not a version
                var found = Patched.IndexFiles(root);
                Assert.Equal(new[] { a, d, e, b }.OrderBy(x => x, StringComparer.OrdinalIgnoreCase), found.OrderBy(x => x, StringComparer.OrdinalIgnoreCase));
            }
            finally { try { Directory.Delete(root, true); } catch { } }
        }

        [Fact]
        public void TheSweepFindsTheRoamingFilesOfAProfile()
        {
            var profile = Path.Combine(Path.GetTempPath(), "spor_patched_" + Guid.NewGuid().ToString("N").Substring(0, 8));
            try
            {
                string Make(string rel) { var p = Path.Combine(profile, rel); Directory.CreateDirectory(Path.GetDirectoryName(p)); File.WriteAllText(p, Clean); return p; }
                var want = new[]
                {
                    Make(@"AppData\Roaming\discord\0.0.309\modules\discord_desktop_core\index.js"),
                    Make(@"AppData\Roaming\discordcanary\0.0.283\modules\discord_desktop_core\index.js"),
                    Make(@"AppData\Roaming\discordptb\0.0.59\modules\discord_desktop_core\index.js"),
                };
                var found = Patched.IndexRoots.SelectMany(r => Patched.IndexFiles(Path.Combine(profile, r))).ToList();
                Assert.Equal(want.OrderBy(x => x, StringComparer.OrdinalIgnoreCase), found.OrderBy(x => x, StringComparer.OrdinalIgnoreCase));
            }
            finally { try { Directory.Delete(profile, true); } catch { } }
        }

        [Fact]
        public void IndexRootsAreLocalAndRoaming() =>
            Assert.Equal(new[] { @"AppData\Local", @"AppData\Roaming" }, Patched.IndexRoots);

        [Theory]
        [InlineData(@"C:\Users\anna\AppData\Local\Discord\app-1.0.9270\modules\discord_desktop_core-1\discord_desktop_core\index.js", true)]
        [InlineData(@"C:\Users\anna\AppData\Roaming\discord\0.0.309\modules\discord_desktop_core\index.js", true)]
        [InlineData(@"C:\Users\anna\AppData\Roaming\discordcanary\0.0.283\modules\discord_desktop_core\index.js", true)]
        [InlineData(@"C:\Users\anna\AppData\Roaming\discordptb\0.0.59\modules\discord_desktop_core\index.js", true)]
        [InlineData(@"C:\Users\anna\AppData\Roaming\discord\Local Storage\modules\discord_desktop_core\index.js", false)]
        [InlineData(@"C:\Users\anna\AppData\Roaming\discord\0.0.309\modules\discord_voice\index.js", false)]
        public void DiscordIndexKnowsBothVersionFolders(string path, bool match) =>
            Assert.Equal(match, Spor.Rules.DiscordIndex.IsMatch(path));
    }
}
