using System;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using Xunit;

namespace Spor.Tests
{
    /// <summary>Ctx.HashAll hashes several files at a time: each file must get its own hashes, whatever finishes first.</summary>
    public class HashTests : IDisposable
    {
        readonly string dir = Path.Combine(Path.GetTempPath(), "spor_hash_" + Guid.NewGuid().ToString("N").Substring(0, 8));

        public HashTests() => Directory.CreateDirectory(dir);

        public void Dispose()
        {
            try { Directory.Delete(dir, true); } catch { }
        }

        static string Hex(HashAlgorithm a, byte[] b) { using (a) return BitConverter.ToString(a.ComputeHash(b)).Replace("-", ""); }

        [Fact]
        public void EveryFileGetsItsOwnHashes()
        {
            var rnd = new Random(7);
            // empty, small, exactly one buffer, more than one
            var data = new[] { 0, 1, 5000, 1 << 20, (1 << 20) + 1, 3 << 20, 10, 700000 }.Select(n => { var b = new byte[n]; rnd.NextBytes(b); return b; }).ToList();
            using (var c = new Ctx(new Options()))
            {
                for (int i = 0; i < data.Count; i++)
                {
                    var p = Path.Combine(dir, i + ".bin");
                    File.WriteAllBytes(p, data[i]);
                    c.ToHash["file" + i] = p;
                }
                c.ToHash["gone"] = Path.Combine(dir, "gone.bin");
                c.HashAll(c.ToHash.Keys.Concat(new[] { "never queued" }).ToList());
                for (int i = 0; i < data.Count; i++)
                {
                    Assert.Equal(Hex(SHA256.Create(), data[i]), c.Sha256["file" + i]);
                    Assert.Equal(Hex(MD5.Create(), data[i]), c.Md5["file" + i]);
                }
                Assert.Equal(data.Count, c.Sha256.Count);   // a file that is gone has no hash
                Assert.Equal(data.Sum(b => (long)b.Length), c.HashBytes);
            }
        }

        [Fact]
        public void Md5AsTheChosenAlgorithmIsNotWrittenTwice()
        {
            var p = Path.Combine(dir, "a.bin");
            File.WriteAllBytes(p, new byte[] { 1, 2, 3 });
            var r = Ctx.Hashes(p, "MD5");
            Assert.Equal(Hex(MD5.Create(), new byte[] { 1, 2, 3 }), r.Hash);
            Assert.Null(r.Md5);
        }
    }
}
