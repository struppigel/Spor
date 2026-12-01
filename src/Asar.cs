using System;
using System.Collections;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Web.Script.Serialization;

namespace Spor
{
    /// <summary>
    /// Electron's ASAR archives (resources\app.asar): the header and the ASAR integrity check, and the signs of an archive changed
    /// after install. Pure and never throws: archives and programs on the user's disk are untrusted input, so every read is capped.
    ///
    /// Layout: four uint32 (4, the header pickle's size, that size - 4, the JSON string's length), then the JSON header (the file
    /// tree with each file's offset and size), then the files from 8 + the pickle's size on.
    ///
    /// Integrity: electron-builder and Electron Forge embed a PE resource INTEGRITY / ELECTRONASAR in the program,
    /// [{"file":"resources\\app.asar","alg":"SHA256","value":"&lt;lower-case hex&gt;"}], the SHA256 of the JSON header string only
    /// (checked on a real install: MarkText). Electron enforces it only with the EnableEmbeddedAsarIntegrityValidation fuse; Spor
    /// compares it whatever the fuse says (a patcher that repacks the archive does not update the program).
    /// </summary>
    static class Asar
    {
        public const int MaxHeader = 16 << 20;         // bytes of a JSON header read
        public const int MaxIntegrity = 64 * 1024;     // bytes of the integrity resource
        public const int MaxEntry = 64 * 1024;         // bytes of one file read from an archive (a client mod's loader)
        public static readonly TimeSpan Slack = TimeSpan.FromMinutes(10);

        public sealed class Header
        {
            public byte[] Json;        // the JSON header string (UTF-8)
            public long DataOffset;    // where the files start
        }

        public sealed class IntegrityEntry
        {
            public string File, Alg, Value;
        }

        static byte[] Read(Stream s, long at, int n)
        {
            if (at < 0 || n < 0 || at + n > s.Length) return null;
            s.Position = at;
            var b = new byte[n];
            int r = 0;
            while (r < n) { int k = s.Read(b, r, n - r); if (k <= 0) break; r += k; }
            return r == n ? b : null;
        }

        public static Header ReadHeader(string path, int maxHeader = MaxHeader)
        {
            try
            {
                using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 4096))
                    return ReadHeader(fs, maxHeader);
            }
            catch { return null; }
        }

        /// <summary>(pure) The JSON header of an archive, or null when the size fields do not fit an ASAR file or the header is over the cap.</summary>
        public static Header ReadHeader(Stream s, int maxHeader = MaxHeader)
        {
            try
            {
                var p = Read(s, 0, 16);
                if (p == null) return null;
                uint u0 = BitConverter.ToUInt32(p, 0), pickle = BitConverter.ToUInt32(p, 4), u2 = BitConverter.ToUInt32(p, 8), len = BitConverter.ToUInt32(p, 12);
                if (u0 != 4 || pickle < 8 || u2 != pickle - 4 || len == 0 || len > pickle - 8 || len > maxHeader || 8L + pickle > s.Length) return null;
                var json = Read(s, 16, (int)len);
                if (json == null || json[0] != (byte)'{') return null;
                return new Header { Json = json, DataOffset = 8L + pickle };
            }
            catch { return null; }
        }

        /// <summary>(pure) What the integrity resource holds for the header: the lower-case hex SHA256 of the JSON string.</summary>
        public static string HeaderSha256(Header h)
        {
            using (var sha = SHA256.Create())
                return string.Concat(sha.ComputeHash(h.Json).Select(b => b.ToString("x2")));
        }

        /// <summary>
        /// (pure) The entries of an ELECTRONASAR resource; none when it is malformed or over the cap. Entries whose file is rooted or
        /// leaves the program's folder ("..") are left out: they are only ever read relative to the program.
        /// </summary>
        public static List<IntegrityEntry> ParseIntegrity(string json)
        {
            var res = new List<IntegrityEntry>();
            if (string.IsNullOrEmpty(json) || json.Length > MaxIntegrity) return res;
            object root;
            try { root = new JavaScriptSerializer { MaxJsonLength = MaxIntegrity, RecursionLimit = 10 }.DeserializeObject(json); }
            catch { return res; }
            var items = root is object[] arr ? arr : root is IDictionary ? new[] { root } : new object[0];
            foreach (var it in items)
            {
                if (!(it is IDictionary d)) continue;
                string Get(string k) => d.Contains(k) ? Convert.ToString(d[k]) : null;
                var file = Get("file")?.Replace('/', '\\');
                if (string.IsNullOrEmpty(file) || Path.IsPathRooted(file) || file.Split('\\').Contains("..") || file.IndexOfAny(Path.GetInvalidPathChars()) >= 0) continue;
                res.Add(new IntegrityEntry { File = file, Alg = Get("alg") ?? "", Value = (Get("value") ?? "").ToLowerInvariant() });
            }
            return res;
        }

        /// <summary>
        /// (pure) One file's bytes from an archive by its path inside it ("index.js"), or null: not in the header, packed outside the
        /// archive (unpacked), or over max. Parses the JSON header, so only for small archives (a client mod's loader archive).
        /// </summary>
        public static byte[] Entry(Stream s, Header h, string name, int max = MaxEntry)
        {
            try
            {
                if (h == null || h.Json.Length > MaxEntry) return null;
                var root = new JavaScriptSerializer { MaxJsonLength = MaxEntry, RecursionLimit = 50 }.DeserializeObject(Encoding.UTF8.GetString(h.Json)) as IDictionary;
                object node = root;
                foreach (var part in name.Split('/'))
                {
                    var files = (node as IDictionary)?["files"] as IDictionary;
                    if (files == null || !files.Contains(part)) return null;
                    node = files[part];
                }
                if (!(node is IDictionary e) || e.Contains("unpacked") && e["unpacked"] is bool u && u) return null;
                if (!long.TryParse(Convert.ToString(e["offset"]), out var off) || !long.TryParse(Convert.ToString(e["size"]), out var size)) return null;
                if (off < 0 || size < 0 || size > max) return null;
                return Read(s, h.DataOffset + off, (int)size);
            }
            catch { return null; }
        }

        /// <summary>"3 days", "5 hours", "40 minutes".</summary>
        static string Span(TimeSpan t) =>
            t.TotalDays >= 1 ? Util.Plural((int)t.TotalDays, "day", "days") : t.TotalHours >= 1 ? Util.Plural((int)t.TotalHours, "hour", "hours")
                                                                         : Util.Plural((int)t.TotalMinutes, "minute", "minutes");

        /// <summary>
        /// (pure) The signs that an app.asar was changed after install, with or without an integrity resource (it covers only the header:
        /// bytes changed inside a file at the same length keep it, and Electron loads a resources\app folder before the archive).
        /// Installers give the archive and the program the same time (NSIS) or times seconds apart (Squirrel); 10 minutes of slack.
        /// </summary>
        public static List<string> Signs(DateTime asarModified, DateTime? exeModified, DateTime? lastInstall, bool appFolder, int newNodeFiles, string keptOriginal)
        {
            var res = new List<string>();
            if (exeModified.HasValue && asarModified > exeModified.Value + Slack) res.Add("modified " + Span(asarModified - exeModified.Value) + " after the program");
            if (lastInstall.HasValue && asarModified > lastInstall.Value + Slack) res.Add("modified after the last install (" + Log.T(lastInstall) + ")");
            if (appFolder) res.Add(@"a resources\app folder next to it (Electron loads it first)");
            if (newNodeFiles > 0) res.Add(Util.Plural(newNodeFiles, "new .node file", "new .node files") + " in app.asar.unpacked");
            if (!string.IsNullOrEmpty(keptOriginal)) res.Add("original kept as " + keptOriginal);
            return res;
        }

        /// <summary>Two signs or more: !patched-app; one is a context line (a repair can make one). Both time signs come from one write.</summary>
        public static bool Flagged(List<string> signs) => signs != null && signs.Count >= 2;
    }
}
