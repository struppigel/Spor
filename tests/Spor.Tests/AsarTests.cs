using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using Spor.Modules;
using Xunit;

namespace Spor.Tests
{
    /// <summary>PATCHED APPS, Electron apps: ASAR headers, the ASAR integrity resource (Pe.Resource), the signs of a change, client mods.</summary>
    public class AsarTests
    {
        /// <summary>An ASAR archive as Electron writes it: 4, pickle size, pickle size - 4, JSON length, the JSON padded to 4, the files.</summary>
        static byte[] Archive(string json, byte[] files = null, uint? u0 = null, int pickleDelta = 0, int lenDelta = 0)
        {
            var j = Encoding.UTF8.GetBytes(json);
            int pad = (j.Length + 3) / 4 * 4;
            uint u2 = (uint)(4 + pad), u1 = u2 + 4;
            var b = new List<byte>();
            b.AddRange(BitConverter.GetBytes(u0 ?? 4u));
            b.AddRange(BitConverter.GetBytes((uint)(u1 + pickleDelta)));
            b.AddRange(BitConverter.GetBytes(u2 + (uint)pickleDelta));
            b.AddRange(BitConverter.GetBytes((uint)(j.Length + lenDelta)));
            b.AddRange(j);
            b.AddRange(new byte[pad - j.Length]);
            b.AddRange(files ?? new byte[0]);
            return b.ToArray();
        }

        static string Sha(byte[] b) { using (var s = SHA256.Create()) return string.Concat(s.ComputeHash(b).Select(x => x.ToString("x2"))); }

        const string Json = "{\"files\":{\"package.json\":{\"size\":2,\"offset\":\"0\"}}}";

        // ---- ReadHeader, HeaderSha256 ----

        [Fact]
        public void ReadsTheJsonHeader()
        {
            var h = Asar.ReadHeader(new MemoryStream(Archive(Json, Encoding.ASCII.GetBytes("{}"))));
            Assert.NotNull(h);
            Assert.Equal(Json, Encoding.UTF8.GetString(h.Json));
            Assert.Equal(16 + (Json.Length + 3) / 4 * 4, h.DataOffset);
        }

        [Fact]
        public void TheIntegrityHashIsOfTheJsonStringOnly()
        {
            var h = Asar.ReadHeader(new MemoryStream(Archive(Json)));
            Assert.Equal(Sha(Encoding.UTF8.GetBytes(Json)), Asar.HeaderSha256(h));
        }

        [Fact]
        public void MalformedHeadersAreNull()
        {
            Assert.Null(Asar.ReadHeader(new MemoryStream(Archive(Json, u0: 5))));                     // not an ASAR pickle
            Assert.Null(Asar.ReadHeader(new MemoryStream(Archive(Json, pickleDelta: 4000))));         // pickle past the end
            Assert.Null(Asar.ReadHeader(new MemoryStream(Archive(Json, lenDelta: 100))));             // string longer than its pickle
            Assert.Null(Asar.ReadHeader(new MemoryStream(Archive("[1,2,3]"))));                       // no JSON object
            Assert.Null(Asar.ReadHeader(new MemoryStream(Archive(Json)), maxHeader: 10));             // over the cap
            Assert.Null(Asar.ReadHeader(new MemoryStream(new byte[] { 4, 0, 0, 0, 8 })));             // too short
            Assert.Null(Asar.ReadHeader(new MemoryStream(new byte[0])));
        }

        // ---- ParseIntegrity ----

        const string Integrity = "[{\"file\":\"resources\\\\app.asar\",\"alg\":\"SHA256\",\"value\":\"07DC6EFDA5F51E4B97749A15ED788164848DD627AFBF6789B41DE324660B3166\"}]";

        [Fact]
        public void ParsesTheElectronAsarResource()
        {
            var e = Asar.ParseIntegrity(Integrity).Single();
            Assert.Equal(@"resources\app.asar", e.File);
            Assert.Equal("SHA256", e.Alg);
            Assert.Equal("07dc6efda5f51e4b97749a15ed788164848dd627afbf6789b41de324660b3166", e.Value);
        }

        [Fact]
        public void IntegrityAcceptsForwardSlashesAndOneObject() =>
            Assert.Equal(@"resources\app.asar", Asar.ParseIntegrity("{\"file\":\"resources/app.asar\",\"alg\":\"sha256\",\"value\":\"ab\"}").Single().File);

        [Theory]
        [InlineData("not json")]
        [InlineData("")]
        [InlineData("[{\"file\":\"..\\\\..\\\\x.asar\",\"alg\":\"SHA256\",\"value\":\"ab\"}]")]
        [InlineData("[{\"file\":\"C:\\\\x.asar\",\"alg\":\"SHA256\",\"value\":\"ab\"}]")]
        [InlineData("[{\"alg\":\"SHA256\",\"value\":\"ab\"}]")]
        [InlineData("[1, \"x\"]")]
        public void BadIntegrityEntriesAreLeftOut(string json) => Assert.Empty(Asar.ParseIntegrity(json));

        [Fact]
        public void IntegrityOverTheCapIsLeftOut() =>
            Assert.Empty(Asar.ParseIntegrity("[" + string.Join(",", Enumerable.Repeat(Integrity.Trim('[', ']'), 1000)) + "]"));

        // ---- Entry ----

        [Fact]
        public void ReadsAFileFromAnArchive()
        {
            var index = Encoding.UTF8.GetBytes("require('x');");
            var json = "{\"files\":{\"index.js\":{\"size\":" + index.Length + ",\"offset\":\"2\"},\"package.json\":{\"size\":2,\"offset\":\"0\"}," +
                       "\"big.js\":{\"size\":999999,\"offset\":\"0\"},\"native.node\":{\"size\":2,\"unpacked\":true}}}";
            var b = Archive(json, Encoding.UTF8.GetBytes("{}").Concat(index).ToArray());
            var s = new MemoryStream(b);
            var h = Asar.ReadHeader(s);
            Assert.Equal("require('x');", Encoding.UTF8.GetString(Asar.Entry(s, h, "index.js")));
            Assert.Null(Asar.Entry(s, h, "missing.js"));
            Assert.Null(Asar.Entry(s, h, "big.js"));        // over the cap
            Assert.Null(Asar.Entry(s, h, "native.node"));   // unpacked: not in the archive
        }

        // ---- Signs ----

        static readonly DateTime T0 = new DateTime(2026, 11, 1, 12, 0, 0, DateTimeKind.Utc);

        [Fact]
        public void AnAsarAsInstalledHasNoSigns()
        {
            Assert.Empty(Asar.Signs(T0, T0, T0, false, 0, null));
            Assert.Empty(Asar.Signs(T0.AddSeconds(3), T0, T0, false, 0, null));          // Squirrel: seconds apart
            Assert.Empty(Asar.Signs(T0.AddMinutes(9), T0, T0.AddMinutes(-1), false, 0, null));
            Assert.Empty(Asar.Signs(T0.AddDays(5), null, null, false, 0, null));           // nothing to compare with
        }

        [Fact]
        public void APatchedAsarHasTwoTimeSigns()
        {
            var s = Asar.Signs(T0.AddDays(41).AddMinutes(1), T0, T0.AddDays(10), false, 0, null);
            Assert.Equal(new[] { "modified 41 days after the program", "modified after the last install (2026-11-11 12:00:00)" }, s);
            Assert.True(Asar.Flagged(s));
        }

        [Fact]
        public void TheTenMinuteEdge()
        {
            Assert.Empty(Asar.Signs(T0.AddMinutes(10), T0, null, false, 0, null));
            Assert.Equal("modified 11 minutes after the program", Asar.Signs(T0.AddMinutes(11), T0, null, false, 0, null).Single());
            Assert.Equal("modified 3 hours after the program", Asar.Signs(T0.AddHours(3), T0, null, false, 0, null).Single());
        }

        [Fact]
        public void OtherSignsAndTheCount()
        {
            var one = Asar.Signs(T0, T0, T0, true, 0, null);
            Assert.Equal(@"a resources\app folder next to it (Electron loads it first)", one.Single());
            Assert.False(Asar.Flagged(one));
            var two = Asar.Signs(T0, T0, T0, false, 2, "_app.asar");
            Assert.Equal(new[] { "2 new .node files in app.asar.unpacked", "original kept as _app.asar" }, two);
            Assert.True(Asar.Flagged(two));
            Assert.False(Asar.Flagged(new List<string>()));
            Assert.False(Asar.Flagged(null));
        }

        // ---- client mods that replace app.asar ----

        [Theory]
        [InlineData("require(\"C:\\\\Users\\\\anna\\\\AppData\\\\Roaming\\\\Vencord\\\\dist\\\\patcher.js\");", "Vencord")]
        [InlineData("module.exports = require('C:/Users/anna/AppData/Roaming/Equicord/dist/patcher.js')\n", "Equicord")]
        public void AKnownModsLoaderIsAClientMod(string text, string mod)
        {
            var r = Patched.AsarModLoader(text, Anna);
            Assert.NotNull(r);
            Assert.Equal(mod, r.Value.Name);
            Assert.EndsWith(@"\dist\patcher.js", r.Value.Path);
        }

        [Theory]
        [InlineData("require('C:\\\\Users\\\\anna\\\\AppData\\\\Roaming\\\\Vencord\\\\dist\\\\patcher.js'); require('https');")]
        [InlineData("require('C:\\\\Users\\\\anna\\\\AppData\\\\Local\\\\Temp\\\\patcher.js');")]
        [InlineData("require('./patcher.js');")]
        [InlineData("require('C:\\\\Users\\\\anna\\\\AppData\\\\Local\\\\Temp\\\\AppData\\\\Roaming\\\\Vencord\\\\dist\\\\patcher.js');")]   // only ends like it
        [InlineData("require('C:\\\\Users\\\\bob\\\\AppData\\\\Roaming\\\\Vencord\\\\dist\\\\patcher.js');")]                                // another profile
        [InlineData("")]
        [InlineData(null)]
        public void AnythingElseIsNoClientMod(string text) => Assert.Null(Patched.AsarModLoader(text, Anna));

        static readonly string[] Anna = { @"C:\Users\anna" };

        // ---- Pe.Resource ----

        static readonly byte[] IntegrityBytes = Encoding.UTF8.GetBytes(Integrity);

        [Theory]
        [InlineData(false)]
        [InlineData(true)]
        public void FindsANamedResourceIgnoringCase(bool is64)
        {
            var pe = new PeBuilder(is64).Import("KERNEL32.dll").Resource("INTEGRITY", "ELECTRONASAR", IntegrityBytes).Build();
            Assert.Equal(IntegrityBytes, Pe.Resource(new MemoryStream(pe), "Integrity", "ElectronAsar"));
            Assert.Null(Pe.Resource(new MemoryStream(pe), "INTEGRITY", "OTHER"));
            Assert.Null(Pe.Resource(new MemoryStream(pe), "OTHER", "ELECTRONASAR"));
            Assert.Null(Pe.Resource(new MemoryStream(pe), "INTEGRITY", "ELECTRONASAR", maxData: 10));   // over the cap
        }

        [Fact]
        public void FindsANumericResource()
        {
            var pe = new PeBuilder().Resource("#10", "#7", new byte[] { 1, 2, 3 }).Build();
            Assert.Equal(new byte[] { 1, 2, 3 }, Pe.Resource(new MemoryStream(pe), "#10", "#7"));
            Assert.Null(Pe.Resource(new MemoryStream(pe), "#10", "#8"));
        }

        [Fact]
        public void BrokenOrMissingResourcesAreNull()
        {
            var corrupt = new PeBuilder().Resource("INTEGRITY", "ELECTRONASAR", IntegrityBytes).CorruptResource().Build();
            Assert.Null(Pe.Resource(new MemoryStream(corrupt), "INTEGRITY", "ELECTRONASAR"));
            Assert.Null(Pe.Resource(new MemoryStream(new PeBuilder().Import("KERNEL32.dll").Build()), "INTEGRITY", "ELECTRONASAR"));
            Assert.Null(Pe.Resource(new MemoryStream(Encoding.ASCII.GetBytes("not a program")), "INTEGRITY", "ELECTRONASAR"));
            Assert.Null(Pe.Resource((Stream)null, "INTEGRITY", "ELECTRONASAR"));
        }

        [Fact]
        public void AResourceChangesNothingElseParseReads()
        {
            var info = new PeBuilder().Import("KERNEL32.dll", "USER32.dll").Resource("INTEGRITY", "ELECTRONASAR", IntegrityBytes).Parse();
            Assert.True(info.Valid);
            Assert.Equal(new[] { "KERNEL32.dll", "USER32.dll" }, info.Imports);
        }

        // ---- AsarFiles: where the sweep looks ----

        [Fact]
        public void AsarFilesFindsElectronAppsWhereTheyAreInstalled()
        {
            var root = Path.Combine(Path.GetTempPath(), "spor_asar_" + Guid.NewGuid().ToString("N").Substring(0, 8));
            try
            {
                string Make(string rel) { var p = Path.Combine(root, rel); Directory.CreateDirectory(Path.GetDirectoryName(p)); File.WriteAllBytes(p, Archive(Json)); return p; }
                var profile = Path.Combine(root, "anna");
                var squirrel = Make(@"anna\AppData\Local\Discord\app-1.0.9270\resources\app.asar");
                var direct = Make(@"anna\AppData\Local\SomeApp\resources\app.asar");
                var programs = Make(@"anna\AppData\Local\Programs\atomic\resources\app.asar");
                Make(@"anna\AppData\Local\Temp\x\resources\app.asar");                      // Temp: not swept
                Make(@"anna\AppData\Local\Vendor\Deep\Deeper\resources\app.asar");          // too deep
                var pf = Make(@"PF\Vendor\App\resources\app.asar");
                var pf1 = Make(@"PF\Slack\resources\app.asar");
                var evidence = Make(@"elsewhere\Tool\resources\app.asar");
                var folder = Path.Combine(root, @"anna\AppData\Local\Discord\app-1.0.9271\resources\app.asar");
                Directory.CreateDirectory(folder);                                            // a client mod's loader folder
                var n = new Patched.Counter();
                var found = Patched.AsarFiles(new[] { profile }, new[] { Path.Combine(root, "PF"), Path.Combine(root, "PF"), null },
                                              new[] { Path.Combine(root, @"elsewhere\Tool"), Path.Combine(root, @"anna\AppData\Local\SomeApp") }, n);
                Assert.Equal(new[] { squirrel, folder, direct, programs, pf1, pf, evidence }.OrderBy(x => x, StringComparer.OrdinalIgnoreCase),
                             found.OrderBy(x => x, StringComparer.OrdinalIgnoreCase));
                Assert.False(n.Capped);
            }
            finally { try { Directory.Delete(root, true); } catch { } }
        }
    }
}
