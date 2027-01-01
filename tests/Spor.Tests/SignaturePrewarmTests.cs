using System;
using System.IO;
using System.Linq;
using Xunit;

namespace Spor.Tests
{
    /// <summary>
    /// Signature.Prewarm checks files on several threads ahead of the serial code: it must give the same results as Check. Each file is
    /// copied twice (the cache is by path): one copy is prewarmed, the other checked one by one, with no cached result for either.
    /// </summary>
    public class SignaturePrewarmTests : IDisposable
    {
        readonly string dir = Path.Combine(Path.GetTempPath(), "spor_prewarm_" + Guid.NewGuid().ToString("N").Substring(0, 8));

        public SignaturePrewarmTests() => Directory.CreateDirectory(dir);

        public void Dispose()
        {
            try { Directory.Delete(dir, true); } catch { }
        }

        string Copy(string source, string name)
        {
            var p = Path.Combine(dir, name);
            File.Copy(source, p);
            return p;
        }

        string Junk(string name)
        {
            var p = Path.Combine(dir, name);
            var b = new byte[4096];
            new Random(42).NextBytes(b);
            b[0] = (byte)'M'; b[1] = (byte)'Z';
            File.WriteAllBytes(p, b);
            return p;
        }

        [Fact]
        public void PrewarmGivesTheSameResultsAsCheck()
        {
            // Windows files (catalog-signed: the copy's hash is still in the catalog) and unsigned junk
            var sources = new[] { "cmd.exe", "kernel32.dll", "ntdll.dll", "notepad.exe" }
                .Select(n => Path.Combine(Environment.SystemDirectory, n)).Where(File.Exists).ToList();
            Assert.NotEmpty(sources);
            var pairs = sources.Select((s, i) => (Warm: Copy(s, $"w{i}_" + Path.GetFileName(s)), Cold: Copy(s, $"c{i}_" + Path.GetFileName(s)))).ToList();
            pairs.Add((Junk("w_junk.exe"), Junk("c_junk.exe")));
            pairs.Add((Junk("w_junk.dll"), Junk("c_junk.dll")));

            int before = Signature.Checks;
            Signature.Prewarm(pairs.Select(p => p.Warm).ToList());
            Assert.True(Signature.Checks - before >= pairs.Count);   // other tests may check files at the same time

            foreach (var (warm, cold) in pairs)
            {
                var w = Signature.Check(warm);
                var c = Signature.Check(cold);
                Assert.Equal(c.Status, w.Status);
                Assert.Equal(c.Signer, w.Signer);
                Assert.Equal(c.Thumbprint, w.Thumbprint);
                Assert.Equal(c.Catalog, w.Catalog);
                Assert.Equal(c.Reason, w.Reason);
            }
            Assert.Equal("unsigned", Signature.Check(pairs.Last().Warm).Status);
        }

        /// <summary>The signer of a catalog is read once and kept: the next files of the same catalog must get it too.</summary>
        [Fact]
        public void FilesOfOneCatalogHaveTheSameSigner()
        {
            var source = new[] { "cmd.exe", "notepad.exe", "ntdll.dll", "kernel32.dll" }.Select(n => Path.Combine(Environment.SystemDirectory, n))
                .Where(File.Exists).Select((s, i) => Copy(s, $"s{i}_" + Path.GetFileName(s))).FirstOrDefault(p => Signature.Check(p).Catalog);
            Assert.NotNull(source);   // Windows signs at least one of them through a catalog
            var first = Signature.Check(source);
            Assert.EndsWith(" (catalog)", first.Signer);
            Assert.False(string.IsNullOrEmpty(first.Thumbprint));
            var more = Enumerable.Range(0, 6).Select(i => Copy(source, $"same{i}.exe")).ToList();
            Signature.Prewarm(more.Take(3));
            foreach (var p in more)
            {
                var r = Signature.Check(p);
                Assert.Equal((first.Status, first.Signer, first.Thumbprint, first.Reason, first.Catalog), (r.Status, r.Signer, r.Thumbprint, r.Reason, r.Catalog));
            }
        }

        [Fact]
        public void PrewarmSkipsWhatCheckWouldNotCheck()
        {
            var text = Path.Combine(dir, "notes.txt");
            File.WriteAllText(text, "x");
            // missing, empty, not signable: nothing to do, no exception
            Signature.Prewarm(new[] { Path.Combine(dir, "missing.exe"), null, "", text });
            Signature.Prewarm(null);
            Assert.Equal("file not found", Signature.Check(Path.Combine(dir, "missing.exe")).Reason);
        }
    }
}
