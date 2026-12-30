using System;
using System.Collections.Generic;
using System.Diagnostics.Eventing.Reader;
using System.IO;
using System.Linq;
using System.Text.RegularExpressions;
using Microsoft.Win32;

namespace Spor.Modules
{
    /// <summary>
    /// Defender: detections, actions, setting changes (exclusions, real-time protection off), tamper protection, history deleted;
    /// MPLog: files Defender looked up in the cloud (unknown files, usually right when they ran or were written), detection lines;
    /// event logs cleared.
    /// </summary>
    class Security : IModule
    {
        public string Id => "defender";
        public string Name => "DEFENDER";
        public string Description => "detections, setting changes, cloud lookups (MPLog), cleared event logs";

        const string DefLog = "Microsoft-Windows-Windows Defender/Operational";
        Ctx c;
        /// <summary>(time, threat) of the Defender detection events (Events): an MPLog line of the same detection is not a second timeline line.</summary>
        readonly List<(DateTime T, string Threat)> detected = new List<(DateTime, string)>();

        /// <summary>(pure) An MPLog detection line that names a threat of a Defender event within 5 minutes of it.</summary>
        internal static bool SameAsEvent(DateTime? t, string line, IEnumerable<(DateTime T, string Threat)> events) =>
            t.HasValue && events.Any(e => !string.IsNullOrEmpty(e.Threat) && Math.Abs((e.T - t.Value).TotalMinutes) <= 5
                                          && (line ?? "").IndexOf(e.Threat, StringComparison.OrdinalIgnoreCase) >= 0);

        // ---------------- Root certificates ----------------

        /// <summary>Added in the time window (up to 0.24.1 !root-cert, instead of !custom-root).</summary>
        public const string NewRootFlag = "!new-root";
        public const string CustomRootFlag = "!custom-root";

        /// <summary>
        /// (pure) The certificate in a SystemCertificates "Blob" value: a list of properties (DWORD id, DWORD reserved, DWORD length,
        /// data); id 32 is the encoded certificate. null when there is none.
        /// </summary>
        internal static byte[] CertFromBlob(byte[] blob)
        {
            if (blob == null) return null;
            for (int i = 0; i + 12 <= blob.Length;)
            {
                int id = BitConverter.ToInt32(blob, i), len = BitConverter.ToInt32(blob, i + 8);
                if (len < 0 || len > blob.Length - i - 12) return null;   // no int overflow on a crafted length
                if (id == 32) { var cert = new byte[len]; Array.Copy(blob, i + 12, cert, 0, len); return cert; }
                i += 12 + len;
            }
            return null;
        }

        /// <summary>
        /// (pure) The SHA1 thumbprints (hex, upper case) in Windows' list of trusted roots (EncodedCtl, a signed certificate trust list):
        /// each entry starts with its thumbprint as a 20-byte OCTET STRING (04 14). Other 20-byte strings in the list (key IDs) match no
        /// certificate's thumbprint. Empty when there is no list.
        /// </summary>
        internal static HashSet<string> CtlThumbprints(byte[] ctl)
        {
            var res = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            if (ctl == null) return res;
            for (int i = 0; i + 22 <= ctl.Length; i++)
                if (ctl[i] == 0x04 && ctl[i + 1] == 0x14)
                    res.Add(BitConverter.ToString(ctl, i + 2, 20).Replace("-", ""));
            return res;
        }

        /// <summary>(pure) One of Windows' own roots (Microsoft, old timestamping CAs): by name and only when old (before 2020), so a new
        /// self-signed "CN=Microsoft ..." root someone added is still reported.</summary>
        internal static bool WindowsOwnRoot(string subject, DateTime notBefore) => WindowsRoot.IsMatch(subject ?? "") && notBefore.Year < 2020;

        public const string FakeRootFlag = Rules.PosesAsFlag;

        /// <summary>
        /// (pure) The flags of a self-signed root that is not Windows' own. They add up, so one rule on the first finds every one: always
        /// the context flag !custom-root; !new-root when added in the time window; !poses-as when it uses a name of Windows' own roots
        /// ("CN=Microsoft Windows": made to sign malware so it looks like Windows), whenever it was added.
        /// </summary>
        internal static List<string> RootFlags(string subject, bool inWindow)
        {
            var fl = new List<string> { CustomRootFlag };
            if (inWindow) fl.Add(NewRootFlag);
            if (WindowsRootName.IsMatch(subject ?? "")) fl.Add(FakeRootFlag);
            return fl;
        }

        /// <summary>A CN or O that is exactly one of the names of Windows' own roots (not "O=Microsoft Partner", a developer's root).</summary>
        static readonly Regex WindowsRootName = new Regex(
            @"(^|,\s*)(CN|O)=Microsoft (Windows|Corporation|Root Authority|Root Certificate Authority( \d{4})?|Time-Stamp PCA|Code Signing PCA)\s*(,|$)", Util.RX);

        /// <summary>Roots Windows itself has in its Root store (not from the AuthRoot program): never custom.</summary>
        static readonly Regex WindowsRoot = new Regex(@"Microsoft|Thawte Timestamping|Symantec Enterprise Mobile Root|VeriSign Time Stamping|NO LIABILITY ACCEPTED", Util.RX);

        /// <summary>
        /// Root certificates someone added: in the machine's and every user's Root store (and their Group Policy / enterprise stores),
        /// self-signed and not in Windows' AuthRoot list. A man-in-the-middle proxy installs one to read HTTPS (WEEVILPROXY: certutil
        /// -addstore root); AV web shields, Fiddler and developer tools too. All get the context flag !custom-root (an infection
        /// can be older than the window), one added in the time window also !new-root (RootFlags).
        /// </summary>
        void Roots()
        {
            c.Out.Sub("Root certificates added (not Windows' own)", "time = when the store key was written; self-signed roots outside Windows' AuthRoot list");
            var t = new Table("@added", "[store", "<flags", "*subject", "=details");
            var authRoot = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            try { using (var k = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\SystemCertificates\AuthRoot\Certificates")) if (k != null) authRoot.UnionWith(k.GetSubKeyNames()); } catch { }
            // the whole program list (authroot.stl as Windows keeps it): roots Windows downloads when first needed are in ROOT, not AuthRoot
            try { using (var k = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\SystemCertificates\AuthRoot\AutoUpdate")) authRoot.UnionWith(CtlThumbprints(k?.GetValue("EncodedCtl") as byte[])); } catch { }
            var stores = new List<(string Name, RegistryKey Root, string Path)>
            {
                ("machine", Registry.LocalMachine, @"SOFTWARE\Microsoft\SystemCertificates\ROOT\Certificates"),
                ("machine policy", Registry.LocalMachine, @"SOFTWARE\Policies\Microsoft\SystemCertificates\Root\Certificates"),
                ("enterprise", Registry.LocalMachine, @"SOFTWARE\Microsoft\EnterpriseCertificates\Root\Certificates"),
            };
            foreach (var h in c.Hives) stores.Add(("user " + h.User, h.Root, @"Software\Microsoft\SystemCertificates\Root\Certificates"));
            foreach (var (name, root, path) in stores)
                try
                {
                    using (var k = root.OpenSubKey(path))
                    {
                        if (k == null) continue;
                        foreach (var thumb in k.GetSubKeyNames())
                        {
                            if (authRoot.Contains(thumb)) continue;
                            using (var ck = k.OpenSubKey(thumb))
                            {
                                var der = CertFromBlob(ck?.GetValue("Blob") as byte[]);
                                if (der == null) continue;
                                System.Security.Cryptography.X509Certificates.X509Certificate2 x;
                                try { x = new System.Security.Cryptography.X509Certificates.X509Certificate2(der); } catch { continue; }
                                // Windows' own roots by name only when old: a new self-signed "CN=Microsoft ..." root is someone's
                                if (x.Subject != x.Issuer || WindowsOwnRoot(x.Subject, x.NotBefore)) continue;
                                var when = Native.LastWrite(ck);
                                var fl = RootFlags(x.Subject, when.HasValue && when >= c.Since);
                                var details = $"thumbprint {thumb}; valid {x.NotBefore:yyyy-MM-dd} to {x.NotAfter:yyyy-MM-dd}";
                                if (fl.Contains(FakeRootFlag))
                                {
                                    var why = "root certificate named like one of Windows' own: made to sign malware so it looks like Windows";
                                    Why.Add(Rules.Fix(x.Subject), FakeRootFlag, why);
                                    Why.Add($"root certificate ({name}): {Rules.Fix(x.Subject)}", FakeRootFlag, why);
                                }
                                t.Add(Log.T(when), name, Rules.FlagCol(fl), Rules.Fix(x.Subject), details);
                                c.Find(when, $"root certificate ({name}): {Rules.Fix(x.Subject)}", details, fl);
                            }
                        }
                    }
                }
                catch (Exception e) { c.Err.Add($"root certificates ({name}): {e.Message}"); }
            t.WriteTo(c.Out);
        }

        // ---------------- Hidden Settings pages ----------------

        public const string SettingsHiddenFlag = HidingFlag;

        /// <summary>Something hidden from the user or the helper: Settings pages malware hides, an event log cleared, Explorer set so hidden files cannot be shown.</summary>
        public const string HidingFlag = "!hiding";

        /// <summary>Defender weakened: protection turned off, an exclusion added or changed, exclusions hidden from administrators, an application control policy that can block security software.</summary>
        public const string DefenderTamperedFlag = "!defender-tampered";

        /// <summary>Settings pages malware hides so the user cannot see or undo it (its proxy, Defender, the reset that would remove it).</summary>
        static readonly HashSet<string> EvidencePages = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "network-proxy", "recovery", "windowsdefender", "windowsupdate", "windowsupdate-action", "troubleshoot", "network-status",
        };

        /// <summary>(pure) The pages a SettingsPageVisibility value hides that malware hides (evidence), and its other pages. "showonly:"
        /// hides every other page: evidence.</summary>
        internal static (List<string> Evidence, List<string> Other) SettingsHidden(string value)
        {
            var v = (value ?? "").Trim();
            var ev = new List<string>(); var other = new List<string>();
            int colon = v.IndexOf(':');
            if (colon < 0) return (ev, other);
            var mode = v.Substring(0, colon).Trim().ToLowerInvariant();
            var pages = v.Substring(colon + 1).Split(';').Select(p => p.Trim()).Where(p => p.Length > 0).ToList();
            if (mode == "showonly") { ev.Add("everything but " + string.Join(", ", pages)); return (ev, other); }
            if (mode != "hide") return (ev, other);
            foreach (var p in pages) (EvidencePages.Contains(p) ? ev : other).Add(p);
            return (ev, other);
        }

        /// <summary>SettingsPageVisibility (machine and every user): hidden Settings pages.</summary>
        void SettingsPages()
        {
            const string Key = @"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer";
            c.Out.Sub("Hidden Settings pages (SettingsPageVisibility)", "time = key last changed");
            var t = new Table("@changed", "[scope", "<flags", "*value");
            var keys = new List<(string Name, RegistryKey Root)> { ("machine", Registry.LocalMachine) };
            foreach (var h in c.Hives) keys.Add(("user " + h.User, h.Root));
            foreach (var (name, root) in keys)
                try
                {
                    using (var k = root.OpenSubKey(Key))
                    {
                        var v = Convert.ToString(k?.GetValue("SettingsPageVisibility"));
                        if (string.IsNullOrWhiteSpace(v)) continue;
                        var (ev, other) = SettingsHidden(v);
                        var when = Native.LastWrite(k);
                        c.Observe("registry", @"Policies\Explorer\SettingsPageVisibility=" + v, when);
                        var fl = new List<string> { ev.Count > 0 ? SettingsHiddenFlag : "!settings-changed" };
                        t.Add(Log.T(when), name, Rules.FlagCol(fl), Rules.Fix(v));
                        c.Find(when, $"Settings pages hidden ({name}): {Rules.Fix(v)}", ev.Count > 0 ? "hides " + string.Join(", ", ev) : null, fl);
                    }
                }
                catch (Exception e) { c.Err.Add("SettingsPageVisibility " + name + ": " + e.Message); }
            t.WriteTo(c.Out);
        }

        public void Execute(Ctx ctx)
        {
            c = ctx;
            Events();
            MpLog();
            Exclusions();
            AppControlPolicy();
            Cleared();
            Roots();
            SettingsPages();
        }

        static string CleanPath(string p)
        {
            if (string.IsNullOrEmpty(p)) return p;
            var parts = p.Split(';').Select(x => Regex.Replace(x.Trim(), @"^(file|process|regkey|containerfile|amsi|behavior|startup|webfile):_", "", Util.RX)).Where(x => x.Length > 0).ToList();
            return string.Join("; ", parts);
        }

        /// <summary>
        /// (pure) The items of a detection's cleaned Path field ("a; b; process: C:\x.exe, pid:5:123; pid:5,ProcessStart:456"), one per sub-line:
        /// file: a file (also "x.zip->inner.exe"), process: a process (with its pid), resource: anything else (registry key, ...).
        /// A "pid:N,ProcessStart:M" piece of a process already listed is left out.
        /// </summary>
        internal static List<(string Key, string Value)> Resources(string paths)
        {
            var parts = (paths ?? "").Split(new[] { "; " }, StringSplitOptions.RemoveEmptyEntries).Select(x => x.Trim()).Where(x => x.Length > 0).ToList();
            var pids = new HashSet<string>(parts.Where(x => x.StartsWith("process: ", StringComparison.OrdinalIgnoreCase))
                                                .Select(x => Regex.Match(x, @"\bpid:(\d+)").Groups[1].Value).Where(x => x.Length > 0));
            var res = new List<(string, string)>();
            bool inCmd = false;
            foreach (var x in parts)
            {
                var pm = Regex.Match(x, @"^pid:(\d+)[,:]", Util.RX);
                // a command line (CmdLine:_...) can contain "; " itself: the parts after it belong to it until the next item
                bool newItem = pm.Success || x.StartsWith("process: ", StringComparison.OrdinalIgnoreCase) || Rules.DrivePath.IsMatch(x)
                               || x.StartsWith(@"\\", StringComparison.Ordinal) || Regex.IsMatch(x, @"^[a-z]+:_", Util.RX);
                if (inCmd && !newItem) { var last = res[res.Count - 1]; res[res.Count - 1] = (last.Item1, last.Item2 + "; " + x); continue; }
                inCmd = x.StartsWith("CmdLine:", StringComparison.OrdinalIgnoreCase);
                if (x.StartsWith("process: ", StringComparison.OrdinalIgnoreCase)) res.Add(("process", x.Substring("process: ".Length)));
                else if (pm.Success && pids.Contains(pm.Groups[1].Value)) continue;
                else if (pm.Success) res.Add(("process", x));
                else if (Rules.DrivePath.IsMatch(x) || x.StartsWith(@"\\", StringComparison.Ordinal)) res.Add(("file", x));
                else res.Add(("resource", x));
            }
            // Defender cuts long command lines in some records: a cut copy of a command line listed whole is left out (not an
            // archive, "a.zip" is not a cut "a.zip->x.exe")
            var d = res.Distinct().ToList();
            bool Cut((string Key, string Value) x) => x.Key == "resource" && x.Value.StartsWith("CmdLine:", StringComparison.OrdinalIgnoreCase)
                && d.Any(y => y.Item1 == "resource" && y.Item2.Length > x.Value.Length && y.Item2.StartsWith(x.Value, StringComparison.Ordinal));
            return d.Where(x => !Cut(x)).ToList();
        }

        /// <summary>
        /// (pure) A 5007 "New value" that turns protection off: a Disable* value set to non-zero, or TamperProtection set to 0x0 or 0x4
        /// (off; 0x1 and 0x5 are on, as a fresh install or an update writes them). Not the EcsConfigs / Features\Controls values.
        /// </summary>
        internal static bool DefenderOff(string nv)
        {
            nv = nv ?? "";
            if (Regex.IsMatch(nv, @"\\EcsConfigs\\|\\Features\\Controls\\", Util.RX)) return false;
            if (Regex.IsMatch(nv, @"\\TamperProtection\s*=\s*0x0*[04]\s*$", Util.RX)) return true;
            return Regex.IsMatch(nv, @"\\(DisableRealtimeMonitoring|DisableBehaviorMonitoring|DisableIOAVProtection|DisableOnAccessProtection|DisableScriptScanning|DisableAntiSpyware|DisableAntiVirus|DisableBlockAtFirstSeen|DisableArchiveScanning)\s*=\s*0x[1-9]", Util.RX);
        }

        /// <summary>(pure) The program of a 5007 "New value" that adds a process exclusion ("...\Exclusions\Processes\x.exe = 0x0"), or null.</summary>
        internal static string ExcludedProcess(string newValue)
        {
            var m = Regex.Match(newValue ?? "", @"\\Exclusions\\Processes\\(.+?)\s*=\s*\S*\s*$", Util.RX);
            return m.Success ? m.Groups[1].Value : null;
        }

        /// <summary>The fields of a detection event (1006-1119) and of a setting change (5007), by name: independent of the message.</summary>
        static readonly EventLogPropertySelector DetectionFields = Ev.Fields("Threat Name", "Path", "Action Name", "Process Name", "Action ID"),
                                                 ChangeFields = Ev.Fields("New Value", "Old Value");

        static string selfPath;
        static string SelfPath
        {
            get
            {
                if (selfPath != null) return selfPath;
                try { selfPath = System.Diagnostics.Process.GetCurrentProcess().MainModule?.FileName ?? ""; }
                catch (Exception) { selfPath = ""; }   // a restricted host: SporExe still knows Spor by its name
                return selfPath;
            }
        }

        static readonly Regex SporExe = new Regex(@"(^|\\)Spor( ?\(\d+\))?\.exe$", Util.RX);

        /// <summary>
        /// (pure) The "process X" part of a detection line. Spor itself (this run or another Spor.exe): Defender caught the file while
        /// Spor read it for its hash or signature, which a reader could take for Spor being the malware.
        /// </summary>
        internal static string ProcessPart(string proc, string self) =>
            "process " + proc + ((!string.IsNullOrEmpty(self) && proc.Equals(self, StringComparison.OrdinalIgnoreCase)) || SporExe.IsMatch(proc)
                ? " (Spor: Defender caught the file while Spor read it)" : "");

        /// <summary>
        /// (pure) A detection event's action for the line, or null when it says nothing: a detection has no action yet, which Windows
        /// writes in its own language ("Not Applicable", "Nicht verfügbar"), always with action ID 9.
        /// </summary>
        internal static string ActionPart(string action, string actionId, bool detection) =>
            string.IsNullOrEmpty(action) || action == "Not Applicable" || (detection && (actionId ?? "").Trim() == "9") ? null : "action " + action;

        const string NoName = "(name not readable)";

        /// <summary>The first value that is not empty, or null.</summary>
        static string First(params string[] values) => values.FirstOrDefault(v => !string.IsNullOrWhiteSpace(v))?.Trim();

        public const string DetectedFlag = "!defender-detected";
        public const string InExclusionFlag = "!in-defender-exclusion";

        /// <summary>A "\Device\HarddiskVolumeN\..." resource as the file on its drive, or null (not a device path, or no drive for it).</summary>
        string DeviceFile(string resource)
        {
            if (!Regex.IsMatch(resource ?? "", @"^\\Device\\HarddiskVolume\d+\\", Util.RX)) return null;
            var p = c.DevicePath(resource);
            return Rules.DrivePath.IsMatch(p ?? "") ? p : null;
        }

        /// <summary>(pure) The file of a detection's file: / process: item: "C:\a.zip->x.exe" is the archive, "C:\x.exe, pid:5:123" the program.</summary>
        internal static string DetectedPath(string item)
        {
            var p = item ?? "";
            int arrow = p.IndexOf("->", StringComparison.Ordinal);
            if (arrow > 0) p = p.Substring(0, arrow);
            int pid = p.IndexOf(", pid:", StringComparison.OrdinalIgnoreCase);
            if (pid > 0) p = p.Substring(0, pid);
            return p.Trim().Trim('"');
        }

        /// <summary>A process: item ("C:\x.exe, pid:5:123") is the process named (C:\x.exe).</summary>
        static bool SameProcess(string item, string proc) =>
            item.Equals(proc, StringComparison.OrdinalIgnoreCase) || item.StartsWith(proc + ",", StringComparison.OrdinalIgnoreCase);

        /// <summary>Files a detection names that still exist get hashed (listed in FILES); "x.zip->inner.exe" = the archive.</summary>
        void HashNamed(string paths)
        {
            foreach (var part in (paths ?? "").Split(new[] { "; " }, StringSplitOptions.RemoveEmptyEntries))
            {
                var p = part.Trim(); int arrow = p.IndexOf("->", StringComparison.Ordinal);
                if (arrow > 0) p = p.Substring(0, arrow);
                if (!Rules.DrivePath.IsMatch(p)) continue;
                try { if (File.Exists(p)) c.F(p); } catch { }
            }
        }

        void Events()
        {
            c.Out.Sub("Defender events (oldest first)");
            var ev = Ev.Query(DefLog, Ev.Ids(1006, 1007, 1008, 1013, 1015, 1116, 1117, 1118, 1119, 5001, 5004, 5007, 5010, 5012, 5013), c.Since, 5000, c.Err);
            ev.Reverse();   // the newest are read (up to the limit), listed oldest first
            int routine = 0; var purged = new List<DateTime>();
            var et = new Table("@time", "[event", "<flags", "*what");
            foreach (var e in ev)
            {
                var m = Ev.Msg(e); var t = e.TimeCreated?.ToUniversalTime();
                string text; var fl = new List<string>(); bool find = true;
                List<(string Key, string Value)> more = null;
                switch (e.Id)
                {
                    case 1006: case 1007: case 1008: case 1015: case 1116: case 1117: case 1118: case 1119:
                        {
                            find = e.Id != 1117 && e.Id != 1007;   // "action taken" repeats the detection
                            var what = e.Id == 1116 || e.Id == 1006 || e.Id == 1015 ? "detected" : e.Id == 1117 || e.Id == 1007 ? "action taken" : "action FAILED";
                            // the named fields first: the message is empty when Windows cannot format it (a missing or foreign-language
                            // message file), and its labels are translated on some Windows languages
                            var dv = Ev.Values(e, DetectionFields, 5);
                            var name = First(dv[0], Ev.Field(m, "Name")) ?? NoName;
                            var path = CleanPath(First(dv[1], Ev.Field(m, "Path")));
                            var act = First(dv[2], Ev.Field(m, "Action")); var proc = First(dv[3], Ev.Field(m, "Process Name"));
                            if (t.HasValue && name != NoName) detected.Add((t.Value, name));
                            // the line: the threat and what was done; every detected item on a sub-line of its own
                            // a resource on a volume device ("\Device\HarddiskVolume3\Users\x\a.exe") is the file on its drive
                            var items = Resources(path).Select(x => x.Key == "resource" && DeviceFile(x.Value) is string df ? (Key: "file", Value: df) : (Key: x.Key, Value: x.Value))
                                                       .Distinct().ToList();
                            more = items.Select(x => (x.Key, Rules.Fix(x.Value))).ToList();
                            // every timeline line of a detected file (and of a detected process) gets !defender-detected; not a signed
                            // program in Windows / Program Files a behavior detection names (svchost.exe: what ran in it was detected).
                            // The raw paths (more has them as the log shows them: <U+202E> for a bidi character), as the events have them.
                            foreach (var x in items.Where(x => x.Key == "file" || x.Key == "process"))
                            {
                                var dp = DetectedPath(x.Value);
                                if (x.Key == "process" && Rules.InTrustedLocation(dp) && c.SignedOk(dp)) continue;
                                c.MarkPath(dp, DetectedFlag);
                            }
                            var rest = new List<string>();
                            if (ActionPart(act, dv[4], what == "detected") is string ap) rest.Add(ap);
                            // the process that touched the file, unless it is the detected process itself
                            if (!string.IsNullOrEmpty(proc) && proc != "Unknown" && !more.Any(x => x.Key == "process" && SameProcess(x.Value, proc))) rest.Add(ProcessPart(proc, SelfPath));
                            text = $"Defender {what}: {name}" + (rest.Count > 0 ? " => " + string.Join("; ", rest) : "");
                            if (e.Id == 1118 || e.Id == 1119 || e.Id == 1008) fl.Add("!not-removed");
                            // a miner's command line Defender caught (CmdLine:_...WinShellHost32.exe --algo ... --url stratum://...)
                            if (items.Any(x => x.Key == "resource" && Rules.Miner(null, x.Value))) fl.Add(Rules.MinerFlag);
                            HashNamed(path);
                            break;
                        }
                    case 1013: text = "Defender detection history deleted"; find = false; if (t.HasValue) purged.Add(t.Value); break;
                    case 5001: text = "Defender real-time protection turned OFF"; fl.Add(DefenderTamperedFlag); break;
                    case 5010: text = "Defender antispyware scanning turned OFF"; fl.Add(DefenderTamperedFlag); break;
                    case 5012: text = "Defender antivirus scanning turned OFF"; fl.Add(DefenderTamperedFlag); break;
                    // something tried to turn Defender off (Tamper Protection stopped it): an attempt is as telling as success
                    case 5013: text = "Tamper protection blocked a change: " + Util.Clip(Ev.Field(m, "Changed Value") ?? Ev.Field(m, "Value") ?? m, 140); fl.Add(DefenderTamperedFlag); break;
                    case 5004: text = "Defender real-time protection configuration changed: " + Util.Clip(Ev.Field(m, "Feature Name") ?? "", 60) + " " + Util.Clip(Ev.Field(m, "Configuration") ?? "", 40); find = false; break;
                    default:   // 5007: only exclusions and protection turned off; signature/config hashes etc. are routine
                        {
                            var cv = Ev.Values(e, ChangeFields, 2);
                            var nv = First(cv[0], Ev.Field(m, "New value"), Ev.Field(m, "New Value")) ?? "";
                            var ov = First(cv[1], Ev.Field(m, "Old value"), Ev.Field(m, "Old Value")) ?? "";
                            if (Regex.IsMatch(nv + " " + ov, @"\\Exclusions\\", Util.RX))
                            {
                                fl.Add(DefenderTamperedFlag);
                                text = nv.Length > 0 ? "Defender exclusion added or changed: " + nv : "Defender exclusion removed: " + ov;
                                // when each exclusion came: the first event that adds it (oldest first), unless an older value shows it was
                                // there before (no limit then)
                                if (ExclusionKey(ov) is string ok && !exclusionAdded.ContainsKey(ok)) exclusionAdded[ok] = null;
                                if (ExclusionKey(nv) is string nk && t.HasValue && !exclusionAdded.ContainsKey(nk)) exclusionAdded[nk] = t.Value;
                                if (nv.Length > 0 && Rules.Miner(ExcludedProcess(nv), null)) fl.Add(Rules.MinerFlag);   // Processes\wildrig-ng.exe
                            }
                            else if (DefenderOff(nv))
                            {
                                fl.Add(DefenderTamperedFlag);
                                text = "Defender protection setting changed: " + nv;
                            }
                            else { routine++; e.Dispose(); continue; }
                            break;
                        }
                }
                text = Rules.Fix(text);
                et.Add(Log.T(t), e.Id.ToString(), Rules.FlagCol(fl), text);
                if (more != null) foreach (var x in more) et.More(x.Key, x.Value);
                var de = c.Event(t, "DEF", null, text: text, flags: fl, more: more);
                // late whitelist: each "detection history deleted" event (the SUMMARY line counts them, with the first and last time)
                const string purgeWhy = "Defender \"detection history deleted\" events (the SUMMARY counts them)";
                if (e.Id == 1013 && Aggr.On && fl.Count == 0) { et.Aggr(purgeWhy); if (de != null) de.Aggr = purgeWhy; }
                // flagged events are in the summary through the timeline; a detection is a finding with its flag
                if (find && fl.Count == 0)
                {
                    if (e.Id == 1006 || e.Id == 1015 || e.Id == 1116) c.Find(t, text, null, new List<string> { DetectedFlag }, more);
                    else c.Find(t, text, more);
                }
                e.Dispose();
            }
            if (purged.Count > 0)
                c.Find(purged.Max(), $"Defender detection history deleted {Util.Plural(purged.Count, "time", "times")} since {Log.T(purged.Min())} (Defender also does this by itself after the retention time, default 15 days)",
                       null, Rules.InfoFlag("!history-deleted"));
            if (routine > 0) c.Out.Comment($"{routine} routine setting changes not listed (signature and configuration updates)");
            et.WriteTo(c.Out, "no detections or important setting changes in the last " + c.Opt.Days + " days");
            Scans();
        }

        /// <summary>A Defender scan event: 1001 completed, 1002 stopped before the end, 1005 failed. The numbers do not depend on Windows' language.</summary>
        internal sealed class ScanEvent
        {
            public DateTime T;
            public int Id;
            public string Kind, KindText;        // Scan Parameters Index (1 quick, 2 full, 3 custom) and Windows' word for it
            public string Reason, ReasonText;    // Stop Reason Index and Windows' text
            public string User, Sid, Error, ErrorText;
            public TimeSpan? Took;
            public bool Quick => Kind == "1";
            public bool BySystem => Sid == "S-1-5-18";
        }

        static readonly EventLogPropertySelector ScanFields = Ev.Fields("Scan Parameters Index", "Scan Parameters", "Stop Reason Index", "Stop Reason",
            "Domain", "User", "SID", "Error Code", "Error Description", "Scan Time Hours", "Scan Time Minutes", "Scan Time Seconds");

        /// <summary>
        /// (pure) Windows' text, or null when it is unreadable: Defender often stores the stop reason as Microsoft's test text, words
        /// that mix Latin, Greek and Cyrillic letters.
        /// </summary>
        internal static string Readable(string text)
        {
            if (string.IsNullOrWhiteSpace(text)) return null;
            bool Foreign(char ch) => ch >= '\u0370' && ch <= '\u052F';
            bool mixed = Regex.Matches(text, @"\p{L}+").Cast<Match>().Any(m => m.Value.Any(Foreign) && m.Value.Any(ch => ch < '\u0250'));
            return mixed ? null : Util.Clip(text, 140);
        }

        /// <summary>(pure) A scan event in words: "Defender full scan aborted: reason 5 (text); started by PC\anna".</summary>
        internal static string ScanText(ScanEvent e)
        {
            var kind = e.Kind == "1" ? "quick scan" : e.Kind == "2" ? "full scan" : e.Kind == "3" ? "custom scan"
                     : "scan" + (Readable(e.KindText) is string k ? $" ({k})" : string.IsNullOrEmpty(e.Kind) ? "" : $" (type {e.Kind})");
            string Numbered(string label, string no, string text) =>
                string.IsNullOrEmpty(no) ? Readable(text) ?? label + " unknown" : $"{label} {no}" + (Readable(text) is string r ? $" ({r})" : "");
            string what;
            if (e.Id == 1001) what = "completed" + (e.Took.HasValue ? $" in {(int)e.Took.Value.TotalHours}:{e.Took.Value.Minutes:00}:{e.Took.Value.Seconds:00}" : "");
            else if (e.Id == 1005) what = "failed: " + Numbered("error", e.Error, e.ErrorText);
            else what = "aborted: " + (e.Reason == "3" ? "connection to Defender closed (RPC rundown)" : e.Reason == "4" ? "skipped, the last one was within 7 days"
                                     : Numbered("reason", e.Reason, e.ReasonText));
            var by = e.BySystem ? "SYSTEM" : e.User;
            return $"Defender {kind} {what}" + (string.IsNullOrEmpty(by) ? "" : $"; started by {by}");
        }

        /// <summary>
        /// (pure) The scans worth a line, oldest first: stopped and failed ones and completed full and custom scans. Only counted: scheduled
        /// scans Windows skipped (reason 4) and completed quick scans. A quick scan of SYSTEM that ends the same way again and again
        /// is one line at its last time.
        /// </summary>
        internal static (List<(DateTime T, int Id, string Text)> Lines, int Skipped, List<DateTime> Quick) ScanLines(IEnumerable<ScanEvent> events)
        {
            var all = events.OrderBy(e => e.T).ToList();
            bool Skipped(ScanEvent e) => e.Id == 1002 && e.Reason == "4";
            bool QuickDone(ScanEvent e) => e.Id == 1001 && e.Quick;
            var lines = new List<(DateTime T, int Id, string Text)>();
            foreach (var g in all.Where(e => !Skipped(e) && !QuickDone(e)).Select((e, i) => (E: e, I: i))
                                 .GroupBy(x => x.E.BySystem && x.E.Quick ? $"{x.E.Id}|{x.E.Reason}|{x.E.Error}" : "#" + x.I))
            {
                var last = g.Last().E;
                int more = g.Count() - 1;
                lines.Add((last.T, last.Id, ScanText(last) + (more > 0 ? $"; +{Util.Plural(more, "more time", "more times")} since {Log.T(g.First().E.T)}" : "")));
            }
            return (lines.OrderBy(l => l.T).ToList(), all.Count(Skipped), all.Where(QuickDone).Select(e => e.T).ToList());
        }

        /// <summary>Defender's scans (autumn-hawk: the user's full scan after a detection never finished). No flags: context for the detections.</summary>
        void Scans()
        {
            c.Out.Sub("Defender scans", "Aborted and failed scans, and completed full and custom scans (events 1001, 1002, 1005).");
            var events = new List<ScanEvent>();
            foreach (var e in Ev.Query(DefLog, Ev.Ids(1001, 1002, 1005), c.Since, 5000, c.Err))
            {
                if (e.TimeCreated.HasValue)
                {
                    var v = Ev.Values(e, ScanFields, 12);
                    TimeSpan? took = int.TryParse(v[9], out var h) && int.TryParse(v[10], out var mi) && int.TryParse(v[11], out var s) ? new TimeSpan(h, mi, s) : (TimeSpan?)null;
                    events.Add(new ScanEvent
                    {
                        T = e.TimeCreated.Value.ToUniversalTime(), Id = e.Id, Kind = v[0], KindText = v[1], Reason = v[2], ReasonText = v[3],
                        User = string.IsNullOrEmpty(v[5]) ? null : Rules.Fix(string.IsNullOrEmpty(v[4]) ? v[5] : v[4] + "\\" + v[5]),
                        Sid = v[6], Error = v[7], ErrorText = v[8], Took = took,
                    });
                }
                e.Dispose();
            }
            var (lines, skipped, quick) = ScanLines(events);
            if (skipped > 0) c.Out.Comment($"{Util.Plural(skipped, "scheduled scan", "scheduled scans")} skipped by Windows, as the last one was within 7 days: not listed.");
            if (quick.Count > 0) c.Out.Comment($"{Util.Plural(quick.Count, "completed quick scan", "completed quick scans")} not listed, the last one {Log.T(quick[quick.Count - 1])}.");
            var t = new Table("@time", "[event", "*scan");
            foreach (var l in lines)
            {
                t.Add(Log.T(l.T), l.Id.ToString(), l.Text);
                c.Event(l.T, "DEF", null, text: l.Text);
            }
            t.WriteTo(c.Out, "no aborted, failed or completed full scan in the last " + c.Opt.Days + " days");
        }

        static readonly Regex Sdn = new Regex(@"^(?<t>\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?Z?)\s.*?SDN:Issuing SDN query for (?<p>.+?) \(", Util.RX);
        static readonly Regex Det = new Regex(@"^(?<t>\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?Z?)\s+(?<r>.*\b(DETECTIONEVENT|DETECTION_ADD|DETECTION)\b(?! State).*)$", RegexOptions.CultureInvariant);   // upper case only: "Detection State" lines are routine
        static readonly Regex Sha2 = new Regex(@"sha2=([0-9a-f]{64})", Util.RX);

        /// <summary>An MPLog detection line: "DETECTIONEVENT MPSOURCE_REALTIME Trojan:Win64/X!MTB file:C:\a.exe;process:6976;".</summary>
        static readonly Regex DetEvent = new Regex(@"\bDETECTIONEVENT\s+\S+\s+(?<n>\S+)\s+(?<i>.*)$", RegexOptions.CultureInvariant);

        /// <summary>
        /// (pure) The threat and the files of an MPLog DETECTIONEVENT line (the text after its time); null for other lines (DETECTION_ADD
        /// repeats the event). Items are "key:value;" ("file:C:\a b\x.exe;process:6976;"); a file in an archive is the archive.
        /// </summary>
        internal static (string Threat, List<string> Files)? MpDetection(string line)
        {
            var m = DetEvent.Match(line ?? "");
            if (!m.Success) return null;
            var files = m.Groups["i"].Value.Split(';').Select(x => x.Trim())
                         .Where(x => x.StartsWith("file:", StringComparison.OrdinalIgnoreCase))
                         .Select(x => DetectedPath(x.Substring(5))).Where(x => x.Length > 0).Distinct(Util.IC).ToList();
            return (m.Groups["n"].Value, files);
        }

        /// <summary>
        /// A detection only MPLog has (its Defender event is gone: history deleted, the event log cleared or full; crisp-loot's ACR
        /// Stealer, brave-boulder's RenLoader MSIs): !defender-detected on the file's lines and a SUMMARY line, one per threat and file
        /// with how often.
        /// </summary>
        void MpLogFindings(IEnumerable<(DateTime T, string R)> lines)
        {
            var seen = new Dictionary<string, (DateTime First, DateTime Last, int N, string Threat, List<string> Files)>(Util.IC);
            foreach (var d in lines.OrderBy(x => x.T))
            {
                var md = SameAsEvent(d.T, d.R, detected) ? null : MpDetection(d.R);
                if (md == null) continue;
                var (threat, files) = md.Value;
                var key = threat + "|" + string.Join("|", files);
                seen[key] = seen.TryGetValue(key, out var s) ? (s.First, d.T, s.N + 1, threat, files) : (d.T, d.T, 1, threat, files);
            }
            foreach (var s in seen.Values.OrderBy(x => x.First))
            {
                foreach (var f in s.Files) c.MarkPath(f, DetectedFlag);
                // the item as a Defender event's ("Defender detected: <threat>", the files on file: sub-lines): readers of the log take the
                // threat from it; how Spor knows it goes to the details
                var details = "MPLog only, no Defender event of it (detection history deleted, the event log cleared or rolled over)"
                              + (s.N > 1 ? $"; +{s.N - 1} more times until {Log.T(s.Last)}" : "");
                c.Find(s.First, $"Defender detected: {Rules.Fix(s.Threat)}", details, new List<string> { DetectedFlag },
                       s.Files.Select(f => ("file", Rules.Fix(f))).ToList());
            }
        }

        void MpLog()
        {
            var dir = Path.Combine(Ctx.Env("ProgramData") ?? @"C:\ProgramData", @"Microsoft\Windows Defender\Support");
            c.Out.Sub("Defender support log (MPLog): unknown files Defender looked up in the cloud",
                "Usually when the file was run or written. Outside trusted locations; first and last time per file.");
            string[] logs;
            try { logs = Directory.GetFiles(dir, "MPLog-*.log"); } catch (Exception e) { c.Out.None("cannot read " + dir + ": " + e.Message); return; }
            var hits = new Dictionary<string, (DateTime First, DateTime Last, int N, string Sha)>(Util.IC);
            var det = new List<(DateTime T, string R)>();
            foreach (var f in logs)
            {
                try
                {
                    foreach (var l in Util.Lines(f))
                    {
                        var m = Sdn.Match(l);
                        if (m.Success)
                        {
                            var t = Time(m.Groups["t"].Value); if (t == null || t < c.Since) continue;
                            var p = c.Long(c.DevicePath(m.Groups["p"].Value.Trim()));   // MPLog writes \\?\C:\...
                            if (Rules.Whitelist && !Keep(p)) continue;
                            var sh = Sha2.Match(l);
                            hits[p] = hits.TryGetValue(p, out var h)
                                ? (t < h.First ? t.Value : h.First, t > h.Last ? t.Value : h.Last, h.N + 1, h.Sha ?? (sh.Success ? sh.Groups[1].Value : null))
                                : (t.Value, t.Value, 1, sh.Success ? sh.Groups[1].Value : null);
                            continue;
                        }
                        var d = Det.Match(l);
                        if (d.Success) { var t = Time(d.Groups["t"].Value); if (t != null && t >= c.Since) det.Add((t.Value, d.Groups["r"].Value.Trim())); }
                    }
                }
                catch (Exception e) { c.Err.Add("MPLog " + Path.GetFileName(f) + ": " + e.Message); }
            }
            var mt = new Table("@last seen", "first seen", "times", "!status", "<flags", "*file");
            foreach (var kv in hits.OrderBy(kv => kv.Value.Last))
            {
                var h = kv.Value; var f = c.F(kv.Key);
                mt.Add(Log.T(h.Last), Log.T(h.First), h.N.ToString(), f.Status, Rules.FlagCol(Rules.Flags(kv.Key)), f.Path);
                c.Event(h.First, "MPL", kv.Key);
                if (h.N > 1 && (h.Last - h.First).TotalMinutes > 2) c.Event(h.Last, "MPL", kv.Key);
            }
            mt.WriteTo(c.Out);
            if (det.Count > 0)
            {
                c.Out.Sub("MPLog detection lines");
                var dt = new Table("@time", "*line");
                foreach (var d in det.OrderBy(x => x.T))
                {
                    dt.Add(Log.T(d.T), d.R);
                    // the same detection as a Defender event (1116/1117, within 5 minutes, same threat) is on the timeline already
                    if (!SameAsEvent(d.T, d.R, detected)) c.Event(d.T, "DEF", null, text: "MPLog: " + d.R);
                }
                dt.WriteTo(c.Out);
                MpLogFindings(det);
            }
        }

        static DateTime? Time(string s) =>
            DateTime.TryParse(s, System.Globalization.CultureInfo.InvariantCulture, System.Globalization.DateTimeStyles.AdjustToUniversal | System.Globalization.DateTimeStyles.AssumeUniversal, out var t) ? t : (DateTime?)null;

        bool Keep(string p) => !c.TrustedFile(p);   // Defender asked the cloud about it: hide only signed files in Windows / Program Files

        void Exclusions()
        {
            c.Out.Sub("Defender exclusions (current)", "kind: Paths, Processes, ... ; (policy) = set through Group Policy / the Policies key, where malware also writes them");
            bool denied = false;
            broadExclusions = 0;
            var xt = new Table("@time", "[kind", "<flags", "*exclusion", "=folder");
            var flag = new List<string> { DefenderTamperedFlag };
            foreach (var (root, policy) in new[] { (@"SOFTWARE\Microsoft\Windows Defender\Exclusions\", false), (@"SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions\", true) })
            foreach (var kind in new[] { "Paths", "Extensions", "Processes", "IpAddresses", "TemporaryPaths" })
            {
                try
                {
                    using (var k = Registry.LocalMachine.OpenSubKey(root + kind))
                    {
                        if (k == null) continue;
                        var names = k.GetValueNames();
                        if (names.Length == 0) continue;
                        var t = Native.LastWrite(k);
                        var shown = kind + (policy ? " (policy)" : "");
                        foreach (var n in names)
                        {
                            var xfl = kind == "Processes" && Rules.Miner(n, null) ? flag.Concat(new[] { Rules.MinerFlag }).ToList() : flag;   // wildrig-ng.exe
                            // the files in an excluded folder, an excluded program: Defender does not look at them
                            var x = Environment.ExpandEnvironmentVariables(n.Trim().Trim('"'));
                            bool pathKind = (kind == "Paths" || kind == "TemporaryPaths") && Rules.DrivePath.IsMatch(x);
                            xt.Add(Log.T(t), shown, Rules.FlagCol(xfl), Rules.Fix(n), pathKind ? ExclusionState(x) : null);
                            if (t < c.Since) c.Find(t, $"Defender exclusion ({shown}): {Rules.Fix(n)}", null, xfl);   // time = key changed; newer changes: timeline DEF line
                            // a known family's folder matches even when the exclusion is all that is left of it (no walk: malware excludes
                            // Temp or a whole drive)
                            if (pathKind) c.Observe("path", ExcludedPathKey(x, File.Exists(x), Directory.Exists(x)), t, $"Defender exclusion ({shown}): {Rules.Fix(n)}");
                            // added in the time window: only lines from then on (files written before were scanned)
                            exclusionAdded.TryGetValue((root + kind + "\\" + n).ToLowerInvariant(), out var since);
                            // a broad one (C:\Users, a drive) is the finding itself: its files are every game and updater of the PC
                            if (kind == "Paths" && Rules.DrivePath.IsMatch(x) && !Rules.BroadExclusion(x))
                            {
                                c.MarkFolder(x, InExclusionFlag, unsigned: true, since: since);
                                if (File.Exists(x)) c.MarkPath(x, InExclusionFlag, since);   // a program excluded by its path (Paths\C:\...\python.exe)
                            }
                            else if (kind == "Paths" && Rules.BroadExclusion(x)) broadExclusions++;
                            else if (kind == "Processes" && Rules.DrivePath.IsMatch(x)) c.MarkPath(x, InExclusionFlag, since);
                        }
                        c.Event(t, "DEF", null, text: $"Defender {kind.ToLowerInvariant()} exclusions{(policy ? " (policy)" : "")} changed (now {names.Length}: {Util.Clip(string.Join(", ", names), 100)})", flags: flag);
                    }
                }
                catch (UnauthorizedAccessException) { denied = true; }
                catch (System.Security.SecurityException) { denied = true; }
            }
            // exclusions hidden from administrators by policy (Spor still reads them from the registry): on a home PC a sign of tampering
            foreach (var key in HideExclusionKeys)
                try
                {
                    using (var k = Registry.LocalMachine.OpenSubKey(key))
                    {
                        if (k == null || Convert.ToInt32(k.GetValue("HideExclusionsFromLocalAdmins") ?? 0) != 1) continue;
                        var t = Native.LastWrite(k);
                        var hfl = new List<string> { HiddenExclusionsFlag };
                        // FRST's shape of a registry value ("<key>: [<value>] <data>"): FenrisHub links the two logs' lines
                        var item = $@"HKLM\{key}: [HideExclusionsFromLocalAdmins] 1";
                        xt.Add(Log.T(t), "setting", Rules.FlagCol(hfl), item);
                        c.Observe("registry", $@"HKLM\{key}\HideExclusionsFromLocalAdmins", t);
                        c.Event(t, "DEF", null, text: "Defender exclusions hidden from administrators: " + item, flags: hfl);
                        c.Find(t, "Defender exclusions hidden from administrators", item, hfl);
                    }
                }
                catch (Exception e) when (e is UnauthorizedAccessException || e is System.Security.SecurityException) { }
                catch (Exception e) { c.Err.Add("HideExclusionsFromLocalAdmins: " + e.Message); }
            xt.WriteTo(c.Out, denied ? "the exclusion list is hidden from administrators on this Windows version (see the 5007 events above)" : null);
            if (broadExclusions > 0)
                c.Out.Comment($"{Util.Plural(broadExclusions, "path exclusion covers", "path exclusions cover")} a drive, Users, a profile, Windows, Program Files or ProgramData: their files do not get {InExclusionFlag}.");
        }

        int broadExclusions;

        /// <summary>
        /// "exists" or "gone" for a path exclusion: a gone folder that is still excluded is left from a cleaned or moved infection.
        /// Null when it cannot be checked.
        /// </summary>
        internal static string ExclusionState(string path)
        {
            try { return Directory.Exists(path) || File.Exists(path) ? "exists" : "gone"; }
            catch { return null; }
        }

        /// <summary>
        /// (pure) An excluded path as Autodetect gets it: a folder ends with "\" (its family rows match "...\folder\"), a file does not.
        /// Gone: a folder unless its last name has an extension.
        /// </summary>
        internal static string ExcludedPathKey(string path, bool isFile, bool isDir)
        {
            var p = (path ?? "").TrimEnd('\\');
            bool file = isFile || (!isDir && Regex.IsMatch(Util.Leaf(p), @"\.[A-Za-z0-9]{1,8}$"));
            return file ? p : p + "\\";
        }

        /// <summary>
        /// Exclusion key (ExclusionKey) -> when a 5007 event in the time window added it; null when it was there before. Missing: older
        /// than the events read.
        /// </summary>
        readonly Dictionary<string, DateTime?> exclusionAdded = new Dictionary<string, DateTime?>(StringComparer.OrdinalIgnoreCase);

        /// <summary>
        /// (pure) The exclusion a 5007 value names, without its hive and data, in lower case: "HKLM\SOFTWARE\Policies\Microsoft\Windows
        /// Defender\Exclusions\Paths\C:\x = 0x0" -> "software\policies\microsoft\windows defender\exclusions\paths\c:\x"; null for
        /// anything else. The same key as a registry value of the exclusion keys (root + kind + "\" + name).
        /// </summary>
        internal static string ExclusionKey(string value)
        {
            var m = Regex.Match(value ?? "", @"^(?:HKLM|HKEY_LOCAL_MACHINE)\\(.*?\\Exclusions\\[^\\]+\\.+?)(?: = [^\\]*)?$", Util.RX);
            return m.Success ? m.Groups[1].Value.Trim().ToLowerInvariant() : null;
        }

        public const string HiddenExclusionsFlag = DefenderTamperedFlag;

        /// <summary>Where HideExclusionsFromLocalAdmins is set: Group Policy, Intune / local settings.</summary>
        static readonly string[] HideExclusionKeys =
        {
            @"SOFTWARE\Policies\Microsoft\Windows Defender", @"SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions",
            @"SOFTWARE\Microsoft\Windows Defender", @"SOFTWARE\Microsoft\Windows Defender\Exclusions",
        };

        // ---------------- Application control policy ----------------

        public const string AppControlFlag = DefenderTamperedFlag;

        /// <summary>
        /// (pure) The flag of SiPolicy.p7b: created or changed in the time window, or hidden (the WDAC tools that block security
        /// software at boot write it hidden and timestomped); else none (listed only).
        /// </summary>
        internal static string AppControl(DateTime created, DateTime changed, bool hidden, DateTime since) =>
            created >= since || changed >= since || hidden ? AppControlFlag : null;

        /// <summary>
        /// System32\CodeIntegrity\SiPolicy.p7b: the single-policy file of Windows Defender Application Control. Windows 11 keeps its
        /// own policies as .cip files in CiPolicies\Active and updates them, a home PC has no SiPolicy.p7b; attackers (Krueger,
        /// DreamDemon) write one that keeps the antivirus' drivers and services from loading.
        /// </summary>
        void AppControlPolicy()
        {
            var f = Path.Combine(c.WinDir, @"System32\CodeIntegrity\SiPolicy.p7b");
            c.Out.Sub("Application control policy (SiPolicy.p7b)", "a Code Integrity policy can keep security software from loading; Windows' own policies are .cip files");
            var t = new Table("@changed", "created", "<flags", "*file", "=details");
            try
            {
                var fi = new FileInfo(f);
                if (fi.Exists)
                {
                    bool hidden = (fi.Attributes & FileAttributes.Hidden) != 0;
                    var flag = AppControl(fi.CreationTimeUtc, fi.LastWriteTimeUtc, hidden, c.Since);
                    var fl = flag != null ? new List<string> { flag } : new List<string>();
                    var details = $"{fi.Length} bytes; attributes {fi.Attributes}";
                    t.Add(Log.T(fi.LastWriteTimeUtc), Log.T(fi.CreationTimeUtc), Rules.FlagCol(fl), c.File(f), details);
                    c.Event(fi.CreationTimeUtc, "DEF", f, "Code Integrity policy file created", flags: fl.Count > 0 ? fl : null);
                    if (fl.Count > 0) c.Find(fi.LastWriteTimeUtc, "Code Integrity policy " + c.File(f), details, fl);
                }
            }
            catch (Exception e) { c.Err.Add(f + ": " + e.Message); }
            t.WriteTo(c.Out);
        }

        void Cleared()
        {
            c.Out.Sub("Event logs cleared");
            var ev = Ev.Query("System", "EventID=104", c.Since, 500, c.Err).Concat(Ev.Query("Security", "EventID=1102", c.Since, 500, c.Err)).ToList();
            var lt = new Table("@time", "<flags", "*log");
            foreach (var e in ev.OrderBy(e => e.TimeCreated))
            {
                var t = e.TimeCreated?.ToUniversalTime();
                var log = e.Id == 1102 ? "Security" : Ev.P(e, 2) is string s && s.Length > 0 ? s : Util.Clip(Ev.Msg(e), 80);
                var text = "event log cleared: " + log;
                var fl = new List<string> { HidingFlag };
                lt.Add(Log.T(t), Rules.FlagCol(fl), log);
                c.Event(t, "LOG", null, text: text, flags: fl);
                if (fl.Count == 0) c.Find(t, text);
                e.Dispose();
            }
            lt.WriteTo(c.Out);
        }
    }
}
