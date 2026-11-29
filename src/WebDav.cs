using System;
using System.IO;
using System.Net;
using System.Text;
using System.Text.RegularExpressions;

namespace Spor
{
    /// <summary>
    /// (pure) WebDAV and network share traces (ClickFix with net use / rundll32 / regsvr32 from a share): share paths from MountPoints2
    /// key names, what kind of host a share is on, what a file in the WebDAV client cache is by its content, and program or script
    /// paths on a WebDAV share (!webdav-payload).
    /// </summary>
    static class WebDav
    {
        public const string PayloadFlag = "!webdav-payload";

        /// <summary>Top-level names of local networks: a dotted host under them is no Internet host.</summary>
        public const string LanTlds = "local|lan|home|corp|internal|intranet|localdomain";

        /// <summary>The WebDAV client (WebClient service) caches the files it fetches here; their names are random.</summary>
        public static string CacheFolder =>
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), @"ServiceProfiles\LocalService\AppData\Local\Temp\TfsStore\Tfs_DAV");

        /// <summary>
        /// (pure) A MountPoints2 key name of a share as a UNC path: "##files.example.com@SSL#DavWWWRoot#x" ->
        /// "\\files.example.com@SSL\DavWWWRoot\x"; null for volumes ({GUID}) and drive letters.
        /// </summary>
        public static string MountPointShare(string keyName)
        {
            if (string.IsNullOrEmpty(keyName) || !keyName.StartsWith("##", StringComparison.Ordinal) || keyName.Length < 3) return null;
            return @"\\" + keyName.Substring(2).Replace('#', '\\');
        }

        // \\host[@SSL][@port]\... or \Device\Mup\host[@SSL][@port]\... (Prefetch, BAM)
        static readonly Regex Unc = new Regex(@"^(?:\\\\|\\DEVICE\\MUP\\)([^\\@\s]+)((?:@[^\\@\s]+)*)(?:\\|$)", Util.RX);

        /// <summary>
        /// (pure) The host of a share path and how it is reached: "\\files.example.com@SSL@443\DavWWWRoot\x" -> ("files.example.com",
        /// ssl, 443, DavWWWRoot); also \Device\Mup\ paths. null when the path is no share path.
        /// </summary>
        public static (string Host, bool Ssl, int? Port, bool DavWwwRoot)? ShareHost(string unc)
        {
            var m = Unc.Match(unc ?? "");
            if (!m.Success) return null;
            bool ssl = false; int? port = null;
            foreach (var part in m.Groups[2].Value.Split(new[] { '@' }, StringSplitOptions.RemoveEmptyEntries))
            {
                if (part.Equals("SSL", StringComparison.OrdinalIgnoreCase)) ssl = true;
                else if (int.TryParse(part, out var p)) port = p;
            }
            bool dav = unc.IndexOf(@"\DavWWWRoot", StringComparison.OrdinalIgnoreCase) >= 0;
            return (m.Groups[1].Value, ssl, port, dav);
        }

        static readonly Regex Dotted = new Regex(@"^(?:[a-z0-9-]+\.)+[a-z][a-z0-9-]*[a-z0-9]$", Util.RX);
        static readonly Regex Lan = new Regex(@"\.(" + LanTlds + ")$", Util.RX);

        /// <summary>
        /// (pure) What kind of share a path is on: "webdav" (@SSL, @port or DavWWWRoot), "internet host" (a dotted name outside the
        /// local network names), "public IP"; null for a NAS or server name, a private IP or no share path (LAN shares are normal).
        /// </summary>
        public static string Kind(string unc)
        {
            var h = ShareHost(unc);
            if (h == null) return null;
            var (host, ssl, port, dav) = h.Value;
            if (ssl || port != null || dav) return "webdav";
            if (IPAddress.TryParse(host, out var ip)) return Modules.Network.Public(ip) ? "public IP" : null;
            return Dotted.IsMatch(host) && !Lan.IsMatch(host) ? "internet host" : null;
        }

        static readonly Regex ScriptName = new Regex(@"\.(ps1|psm1|vbs|vbe|js|jse|wsf|wsh|wsc|hta|sct|bat|cmd|py|pyw|jar|au3|a3x|ahk)$", Util.RX);
        static readonly Regex ScriptText = new Regex(@"<script|<scriptlet|\bwscript\.|createobject\s*\(|powershell|@echo\s+off|\bregsvr32\b|\brundll32\b", Util.RX);

        /// <summary>
        /// (pure) What a file is by its first bytes (head; 4 KB is enough) and its name: "program" or "DLL" (MZ), "script" (a script
        /// extension, a #! line or script text: &lt;script, WScript., CreateObject(, powershell, @echo off); null for anything else.
        /// The WebDAV cache's file names are random, so the content decides.
        /// </summary>
        public static string ContentKind(byte[] head, string name)
        {
            head = head ?? new byte[0];
            if (head.Length >= 2 && head[0] == 'M' && head[1] == 'Z')
                using (var ms = new MemoryStream(head)) return Pe.Parse(ms).IsDll ? "DLL" : "program";
            if (ScriptName.IsMatch(name ?? "")) return "script";
            if (head.Length >= 2 && head[0] == '#' && head[1] == '!') return "script";
            if (Binary(head)) return null;
            return ScriptText.IsMatch(Text(head)) ? "script" : null;
        }

        /// <summary>Text with NUL bytes that are not UTF-16 (images, archives, databases): no script.</summary>
        static bool Binary(byte[] b)
        {
            if (b.Length >= 2 && ((b[0] == 0xFF && b[1] == 0xFE) || (b[0] == 0xFE && b[1] == 0xFF))) return false;
            int nul = 0, n = Math.Min(b.Length, 512);
            for (int i = 0; i < n; i++) if (b[i] == 0) nul++;
            return nul > 0;
        }

        static string Text(byte[] b)
        {
            if (b.Length >= 2 && b[0] == 0xFF && b[1] == 0xFE) return Encoding.Unicode.GetString(b, 2, b.Length - 2);
            if (b.Length >= 2 && b[0] == 0xFE && b[1] == 0xFF) return Encoding.BigEndianUnicode.GetString(b, 2, b.Length - 2);
            return Encoding.UTF8.GetString(b);
        }

        static readonly Regex Code = new Regex(@"\.(exe|dll|scr|cpl|com|pif|ocx|sys|msi|lnk|bat|cmd|ps1|psm1|vbs|vbe|js|jse|wsf|wsh|wsc|hta|sct|py|pyw|jar|au3|a3x|ahk)$", Util.RX);

        /// <summary>
        /// (pure) A program or script on a WebDAV share (\\host@SSL\..., \\host@8080\..., ...\DavWWWRoot\..., \Device\Mup\host@SSL\...):
        /// what net use / rundll32 / regsvr32 ClickFix runs. Shares on the local network are not WebDAV and do not count.
        /// </summary>
        public static bool IsPayloadPath(string path) => Code.IsMatch(path ?? "") && Kind(path) == "webdav";
    }
}
