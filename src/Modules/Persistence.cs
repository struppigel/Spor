using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Management;
using System.Text.RegularExpressions;
using System.Xml;
using Microsoft.Win32;

namespace Spor.Modules
{
    /// <summary>
    /// Autostarts with the time they were created or changed: Run/RunOnce keys (key write time), services (key write time, install
    /// events 7045), scheduled tasks (task file times, Task Scheduler events), Startup folders, WMI event subscriptions.
    /// FRST lists autostarts in full; this puts them on the timeline.
    /// </summary>
    class Persistence : IModule
    {
        public string Id => "persistence";
        public string Name => "PERSISTENCE";
        public string Description => "Run keys, services, scheduled tasks, Startup folders, WMI, with times";

        Ctx c;

        /// <summary>A scheduled task set to hidden (not one of Windows') that runs a program that is not trusted.</summary>
        public const string HiddenTaskFlag = "!hidden-task";

        /// <summary>A scheduled task under \Microsoft\ or by Microsoft that runs a program without a valid signature.</summary>
        public const string FakeWindowsTaskFlag = Rules.PosesAsFlag;
        public const string FakeWindowsTaskReason = @"task under \Microsoft\ or with Microsoft as its author runs a program without a valid signature";

        /// <summary>(pure) A task that claims to be Microsoft's: in the \Microsoft\ folder or with Microsoft as its author.</summary>
        internal static bool PosesAsWindows(string name, string author) =>
            (name ?? "").StartsWith(@"\Microsoft\", StringComparison.OrdinalIgnoreCase) || Regex.IsMatch(author ?? "", @"^\s*Microsoft\b", Util.RX);

        public void Execute(Ctx ctx)
        {
            c = ctx;
            RunKeys();
            Services();
            Tasks();
            Startup();
            TypeLibs();
            PsProfiles();
            Wmi();
            Hooks();
        }

        // ---------------- TypeLib hijacking ----------------

        /// <summary>A type library path that runs code: a scriptlet, a URL or a script runs whenever a program loads the library.</summary>
        public const string TypeLibFlag = ComHijackFlag;

        /// <summary>A per-user COM registration that overrides the machine one, or a TypeLib entry that runs code (reason in Why).</summary>
        public const string ComHijackFlag = "!com-hijack";

        /// <summary>(pure) The Why reason of a COM handler registered outside HKLM (where = the hive that registers it).</summary>
        internal static string ComHijackReason(string clsid, string where) =>
            $"COM handler {clsid} registered in {where}, which overrides the machine registration (COM hijacking)";

        static readonly Regex ScriptTarget = new Regex(@"\.(sct|wsc|js|jse|vbs|vbe|wsf|ps1|hta)$", Util.RX);
        static readonly Regex UrlTarget = new Regex(@"^(https?|ftp)://|^\\\\", Util.RX);

        /// <summary>
        /// (pure) The file a TypeLib win32/win64 value points to: without a "script:" prefix, without the resource index of a type
        /// library inside a program ("x.dll\2"), environment variables expanded. A URL stays as it is.
        /// </summary>
        internal static string TypeLibTarget(string value)
        {
            var v = (value ?? "").Trim().Trim('"');
            v = Regex.Replace(v, @"^script:", "", Util.RX).Trim().Trim('"');
            // "\\?\C:\x.exe" is a local file in Windows' long-path form (McAfee's TypeLib), "\\?\UNC\server\x" stays a network path
            // (and "\\?\GLOBALROOT\...", "\\?\Volume{...}\..." stay as they are: no library is registered like that)
            v = Regex.Replace(v, @"^\\\\\?\\(?=[a-z]:\\)", "", Util.RX);
            if (UrlTarget.IsMatch(v)) return v;
            v = Regex.Replace(v, @"\\\d+$", "");
            try { v = Environment.ExpandEnvironmentVariables(v); } catch { }
            return v;
        }

        /// <summary>
        /// (pure) Why a TypeLib value is a hijack (empty: none): a "script:" moniker, a URL or network path, a script as the
        /// library, a per-user entry that overrides the machine's with another file.
        /// </summary>
        /// <summary>Installs of one service with this many different file names in one folder are folded (FoldRenamedInstalls).</summary>
        internal const int RenamedInstallsMin = 3;

        /// <summary>
        /// (pure) For each service install (oldest first: name, program): whether it is listed, and for the listed one of a fold how many
        /// others it stands for and the index of the first. A service installed at least RenamedInstallsMin times with different file
        /// names in one folder (the CPUID SDK's cpuz160 driver: a random .sys name in ProgramData\CPUID Software\sdk each time, 92 SUMMARY
        /// lines in silken-fawn, 298 in serene-vine) is one line: its newest install, which is the file there now.
        /// </summary>
        internal static List<(bool Shown, int Others, int First)> FoldRenamedInstalls(IList<(string Name, string Program)> installs)
        {
            var res = Enumerable.Range(0, installs.Count).Select(i => (Shown: true, Others: 0, First: i)).ToList();
            var groups = Enumerable.Range(0, installs.Count)
                .Where(i => Rules.DrivePath.IsMatch(installs[i].Program ?? "") && !string.IsNullOrEmpty(installs[i].Name))
                .GroupBy(i => installs[i].Name + "|" + Util.Folder(installs[i].Program), Util.IC);
            foreach (var g in groups)
            {
                var idx = g.ToList();
                if (idx.Select(i => Util.Leaf(installs[i].Program)).Distinct(Util.IC).Count() < RenamedInstallsMin) continue;
                foreach (var i in idx) res[i] = (false, 0, idx[0]);
                res[idx[idx.Count - 1]] = (true, idx.Count - 1, idx[0]);
            }
            return res;
        }

        /// <summary>(pure) The why: of a TypeLib target: the key and the reasons, or with several keys the first and how many more.</summary>
        internal static string TypeLibWhy(IList<string> keys, IEnumerable<string> reasons)
        {
            var why = string.Join("; ", reasons);
            if (keys == null || keys.Count == 0) return "TypeLib: " + why;
            return $"TypeLib {Rules.Fix(keys[0])}" + (keys.Count > 1 ? $" and {keys.Count - 1} more" : "") + ": " + why;
        }

        /// <summary>
        /// A per-user TypeLib target that only replaces the machine's with the same vendor's file: validly signed by a well-known
        /// publisher, and the machine's target gone (an older version) or signed by the same (Google's updater.exe per user and per
        /// machine). Not an override worth a flag.
        /// </summary>
        bool SameVendorOverride(string machineValue, string userValue)
        {
            var u = TypeLibTarget((userValue ?? "").Trim().Trim('"'));
            var m = TypeLibTarget((machineValue ?? "").Trim().Trim('"'));
            if (!Rules.DrivePath.IsMatch(u) || !File.Exists(u) || !c.ByTrustedSigner(u)) return false;
            if (!Rules.DrivePath.IsMatch(m) || !File.Exists(m)) return true;
            string Signer(string p) => (Signature.Check(p).Signer ?? "").Replace(" (catalog)", "");
            return c.SignedOk(m) && Signer(m).Equals(Signer(u), StringComparison.OrdinalIgnoreCase);
        }

        internal static List<string> TypeLibReasons(string value, bool perUser, bool overridesMachine)
        {
            var r = new List<string>();
            var v = (value ?? "").Trim().Trim('"');
            var target = TypeLibTarget(v);
            if (Regex.IsMatch(v, @"^script:", Util.RX)) r.Add("script: moniker (runs a scriptlet)");
            if (UrlTarget.IsMatch(target)) r.Add("a URL or network path");
            else if (ScriptTarget.IsMatch(target)) r.Add("a script, not a type library");
            // not: a per-user library in AppData by itself (per-user apps such as Zoom register theirs there)
            if (perUser && overridesMachine) r.Add("per-user entry overrides the machine one");
            return r;
        }

        /// <summary>
        /// TypeLib registrations ({GUID}\version\lcid\win32|win64) with a reason (TypeLibReasons), and per-user ones written in the
        /// time window (per-user COM wins over the machine's); older per-user ones without a reason are counted. CPU-Z / HWMonitor (2026) set IScriptControl's library to
        /// script:...\x.sct, so every program that uses it runs the scriptlet. The library file gets the flag on all its lines.
        /// </summary>
        void TypeLibs()
        {
            c.Out.Sub("TypeLib registrations: a script or URL, a per-user override, per-user ones written in the time window",
                      "time = key last changed; target: = the type library file (a scriptlet with script:)");
            var t = new Table("@changed", "[kind", "<flags", "*key");
            var machine = new Dictionary<string, string>(Util.IC);
            void Walk(RegistryKey root, string rootName, string path, Action<string, string, string, DateTime?> found)
            {
                using (var tl = root.OpenSubKey(path))
                {
                    if (tl == null) return;
                    foreach (var guid in tl.GetSubKeyNames())
                        try
                        {
                            using (var g = tl.OpenSubKey(guid))
                                foreach (var ver in g?.GetSubKeyNames() ?? new string[0])
                                    using (var vk = g.OpenSubKey(ver))
                                        foreach (var lcid in vk?.GetSubKeyNames() ?? new string[0])
                                        {
                                            if (!Regex.IsMatch(lcid, @"^[0-9a-f]+$", Util.RX)) continue;   // FLAGS, HELPDIR
                                            using (var lk = vk.OpenSubKey(lcid))
                                                foreach (var plat in new[] { "win32", "win64" })
                                                    using (var pk = lk?.OpenSubKey(plat))
                                                    {
                                                        var v = Convert.ToString(pk?.GetValue(""));
                                                        if (string.IsNullOrEmpty(v)) continue;
                                                        var rel = $@"{guid}\{ver}\{lcid}\{plat}";
                                                        found(rel, $@"{rootName}\{path}\{rel}", v, Native.LastWrite(pk));
                                                    }
                                        }
                        }
                        catch (Exception e) when (e is System.Security.SecurityException || e is UnauthorizedAccessException) { }
                        // a key an installer deletes during the walk ("marked for deletion"): only this library is lost
                        catch (Exception e) { c.Err.Add($@"TypeLib {rootName}\{path}\{guid}: {e.Message}"); }
                }
            }
            var rows = new List<(DateTime? T, string Key, string Value, List<string> Why)>();
            try
            {
                Walk(Registry.LocalMachine, "HKLM", @"SOFTWARE\Classes\TypeLib", (rel, key, v, when) =>
                {
                    machine[rel] = v;
                    var why = TypeLibReasons(v, false, false);
                    if (why.Count > 0) rows.Add((when, key, v, why));
                });
            }
            catch (Exception e) { c.Err.Add("TypeLib HKLM: " + e.Message); }
            foreach (var h in c.Hives)
                try
                {
                    Walk(h.Root, "HKU\\" + h.User, @"Software\Classes\TypeLib", (rel, key, v, when) =>
                        rows.Add((when, key, v, TypeLibReasons(v, true, machine.TryGetValue(rel, out var m) && !m.Equals(v, StringComparison.OrdinalIgnoreCase)
                                                                         && !SameVendorOverride(m, v)))));
                }
                catch (Exception e) { c.Err.Add("TypeLib " + h.User + ": " + e.Message); }
            // per-user entries without a reason: listed when written in the time window, else counted
            int older = rows.Count(r => r.Why.Count == 0 && !(r.T >= c.Since));
            if (older > 0) c.Out.Comment($"{Util.Plural(older, "per-user TypeLib entry", "per-user TypeLib entries")} without a reason, older than the time window, not listed (per-user apps register their own)");
            // the reason on the target's lines: once per target and reason, with how many keys point to it (warm-codec: 22 keys of
            // Google's updater.exe gave each of its lines 22 why: lines)
            var keysOf = rows.Where(r => r.Why.Count > 0).GroupBy(r => TypeLibTarget(r.Value) + "|" + string.Join("; ", r.Why), Util.IC)
                             .ToDictionary(g => g.Key, g => g.Select(r => r.Key).ToList(), Util.IC);
            foreach (var r in rows.Where(r => r.Why.Count > 0 || r.T >= c.Since).OrderBy(r => r.T))
            {
                var target = TypeLibTarget(r.Value);
                var fl = r.Why.Count > 0 ? new List<string> { TypeLibFlag } : new List<string>();
                bool file = Rules.DrivePath.IsMatch(target);
                var tf = file ? c.F(target) : (Path: Rules.Fix(target), Status: "-");
                var shown = Log.Item(tf.Path, tf.Status);
                // the key on the line (it names HKLM or the user), the file on target: with the flags, so its own line rates it
                t.Add(Log.T(r.T), "typelib", Rules.FlagCol(fl), Rules.Fix(r.Key));
                var asWritten = Rules.Fix(r.Value.Trim().Trim('"')) == Rules.Fix(target) ? null : "as written " + Rules.Fix(Util.Clip(r.Value, 200));
                t.More("target", Log.Item(tf.Path, tf.Status, asWritten, Rules.FlagCol(fl)));
                if (r.Why.Count > 0) t.More("why", string.Join("; ", r.Why));
                c.Observe("registry", r.Key, r.T);
                if (file) { c.Observe("path", target, r.T); c.Relate(r.Key, target); }
                c.Event(r.T, "AUT", null, text: $"TypeLib {Rules.Fix(r.Key)} changed: {Util.Clip(Rules.Fix(target), 120)}", flags: fl.Count > 0 ? fl : null);
                if (fl.Count > 0)
                {
                    if (file)
                    {
                        c.MarkPath(target, TypeLibFlag);
                        var keys = keysOf[target + "|" + string.Join("; ", r.Why)];
                        Why.Add(target, TypeLibFlag, TypeLibWhy(keys, r.Why));
                    }
                    c.Find(r.T, $"TypeLib {Rules.Fix(r.Key)} = {shown}", string.Join("; ", r.Why), fl);
                }
            }
            t.WriteTo(c.Out);
        }

        // ---------------- PowerShell profiles ----------------

        /// <summary>A PowerShell profile (runs at every PowerShell start) that downloads or runs code, or starts a file outside trusted locations.</summary>
        public const string PsProfileFlag = "!ps-profile";

        static readonly string[] ProfileNames = { "profile.ps1", "Microsoft.PowerShell_profile.ps1", "Microsoft.PowerShellISE_profile.ps1", "Microsoft.VSCode_profile.ps1" };

        /// <summary>
        /// Prompt, shell and CLI tools whose own init or completion output a profile pipes into Invoke-Expression (oh-my-posh, starship,
        /// zoxide, conda's hook, gh / uv completion, ...): the usual developer profile. Their names are also no file a profile "starts".
        /// </summary>
        const string ProfileTools = "oh-my-posh|starship|zoxide|fnm|mise|atuin|thefuck|direnv|pyenv|volta|conda|mamba|micromamba|gh|uv|rustup|kubectl|helm|winget|scoop|chezmoi|dotnet|deno|bun|pnpm|npm|az|op|jj";

        static readonly Regex ToolOutput = new Regex(
            @"\b(" + ProfileTools + @")(\.exe)?[""']?(\s+[^\s|;]+){0,6}?\s+[""']?(init|env|hook|activate|completions?|generate-shell-completion|shell\.powershell|--completion)\b", Util.RX);

        static readonly Regex KnownTool = new Regex(@"^(" + ProfileTools + @")\.exe$", Util.RX);

        /// <summary>Invoke-Expression of a tool's output: "... | Out-String | ?{$_} | Invoke-Expression", "Invoke-Expression (&amp;tool init ...)".</summary>
        static readonly Regex IexOfOutput = new Regex(
            @"\|\s*(out-string\s*\|\s*)?(\?\s*\{\s*\$_\s*\}\s*\|\s*)?(invoke-expression|iex)\b|\b(invoke-expression|iex)\s*(?=\()", Util.RX);

        static readonly Regex Fetches = new Regex(@"https?://|\.download(string|file|data)|frombase64|net\.webclient|\b(irm|iwr)\b|invoke-(webrequest|restmethod)", Util.RX);

        /// <summary>A statement that starts a program or script: the call operators, Start-Process, a script host, or a path itself.</summary>
        static readonly Regex RunVerb = new Regex(
            @"^[\s({]*(&|\.(?=\s)|start-process\b|saps\b|start\b|invoke-item\b|ii\b|(cmd|wscript|cscript|mshta|rundll32|regsvr32|powershell|pwsh)(\.exe)?\b|[""']?[a-z]:\\)", Util.RX);

        static readonly Regex RunsExt = new Regex(@"\.(exe|dll|scr|com|pif|bat|cmd|ps1|psm1|vbs|vbe|js|jse|wsf|hta|sct|py|pyw|jar)$", Util.RX);

        /// <summary>Profile lines are matched up to this length, blanks runs collapsed (the shared regexes backtrack on huge padded lines).</summary>
        const int ProfileLineMax = 2048;

        static string ProfileLine(string raw)
        {
            var l = Regex.Replace((raw ?? "").Trim(), @"\s{2,}", " ");
            return l.Length > ProfileLineMax ? l.Substring(0, ProfileLineMax) : l;
        }

        /// <summary>
        /// (pure) The files a profile statement starts (a call operator, Start-Process, a script host or a bare path) that lie in a drop
        /// location or a random-looking folder outside Windows and Program Files; not a known CLI tool (conda.exe in a profile folder).
        /// </summary>
        internal static List<string> ProfileStarts(string statement)
        {
            var found = new List<string>();
            if (!RunVerb.IsMatch(statement ?? "")) return found;
            foreach (Match m in Rules.ArgPath.Matches(statement))
            {
                var p = m.Groups[1].Value.Trim().Trim('\'', '"');
                try { p = Environment.ExpandEnvironmentVariables(p); } catch { }
                if (!Rules.DrivePath.IsMatch(p) || !RunsExt.IsMatch(p) || Rules.InTrustedLocation(p) || KnownTool.IsMatch(Util.Leaf(p))) continue;
                if (Rules.DropLocation(p) || Names.RandomFolder(p)) found.Add(p);
            }
            return found;
        }

        /// <summary>
        /// (pure) The indexes of profile lines with a statement that downloads or runs code (Rules.PsSus) or starts a file in a drop
        /// location (ProfileStarts). A known tool's init or completion piped into Invoke-Expression is no reason, unless the statement
        /// also downloads; statements after it on the same line are checked on their own. Comments skipped.
        /// </summary>
        internal static List<int> ProfileHits(IList<string> lines)
        {
            var hits = new List<int>();
            for (int i = 0; i < lines.Count; i++)
            {
                var l = ProfileLine(lines[i]);
                if (l.Length == 0 || l.StartsWith("#")) continue;
                foreach (var part in l.Split(';'))
                {
                    var s = part;
                    if (ToolOutput.IsMatch(s) && !Fetches.IsMatch(s)) s = IexOfOutput.Replace(s, " ");
                    if (Rules.PsSus.IsMatch(s) || ProfileStarts(s).Count > 0) { hits.Add(i); break; }
                }
            }
            return hits;
        }

        /// <summary>The folders PowerShell reads profiles from: each user's Documents (also OneDrive's, any language), $PSHOME of Windows PowerShell and PowerShell 7.</summary>
        IEnumerable<string> ProfileDirs()
        {
            foreach (var p in c.Profiles)
            {
                foreach (var sub in new[] { "WindowsPowerShell", "PowerShell" }) yield return Path.Combine(p.Path, "Documents", sub);
                IEnumerable<string> docs;
                try { docs = Directory.EnumerateDirectories(p.Path, "OneDrive*").SelectMany(o => { try { return Directory.EnumerateDirectories(o).ToList(); } catch { return new List<string>(); } }).ToList(); }
                catch { docs = Enumerable.Empty<string>(); }
                foreach (var d in docs)
                    foreach (var sub in new[] { "WindowsPowerShell", "PowerShell" }) yield return Path.Combine(d, sub);
            }
            yield return Path.Combine(c.WinDir, @"System32\WindowsPowerShell\v1.0");
            yield return Path.Combine(c.WinDir, @"SysWOW64\WindowsPowerShell\v1.0");
            var pf = Path.Combine(Ctx.Env("ProgramFiles") ?? @"C:\Program Files", "PowerShell");
            IEnumerable<string> vers;
            try { vers = Directory.Exists(pf) ? Directory.EnumerateDirectories(pf).ToList() : Enumerable.Empty<string>(); } catch { vers = Enumerable.Empty<string>(); }
            foreach (var v in vers) yield return v;
        }

        /// <summary>
        /// PowerShell profiles: code in them runs at every PowerShell start (the CPU-Z / HWMonitor sample of 2026 persisted so, MITRE
        /// T1546.013). Every profile is listed; !ps-profile when a line downloads or runs code or starts a file outside trusted
        /// locations. The files it names are listed in FILES and, when flagged, carry the flag on their lines.
        /// </summary>
        void PsProfiles()
        {
            c.Out.Sub("PowerShell profiles (run at every PowerShell start)", "time = file last changed; command: = lines that download or run code or start a file");
            var t = new Table("@changed", "[kind", "!status", "<flags", "*file");
            var seen = new HashSet<string>(Util.IC);
            foreach (var dir in ProfileDirs())
                foreach (var name in ProfileNames)
                {
                    var f = Path.Combine(dir, name);
                    try
                    {
                        if (!seen.Add(f) || !File.Exists(f)) continue;
                        var fi = new FileInfo(f);
                        // a OneDrive file that is only in the cloud: reading it downloads it or blocks
                        if (Util.Placeholder(fi)) { t.Add(Log.T(fi.LastWriteTimeUtc), "ps-profile", "-", "-", Rules.Fix(f)); t.More("info", "cloud placeholder, not read"); continue; }
                        var (text, tooBig) = ReadHook(f);
                        var lines = text.Split('\n').Select(l => l.TrimEnd('\r')).ToList();
                        var hits = ProfileHits(lines);
                        var fl = hits.Count > 0 ? new List<string> { PsProfileFlag } : new List<string>();
                        var st = c.F(f);
                        t.Add(Log.T(fi.LastWriteTimeUtc), "ps-profile", st.Status, Rules.FlagCol(fl), st.Path);
                        var cmds = hits.Select(i => Rules.Fix(Util.Cut(Util.Clip(lines[i]), 200))).Distinct().ToList();
                        foreach (var cmd in cmds.Take(5)) t.More("command", cmd);
                        if (cmds.Count > 5) t.More("info", $"+{cmds.Count - 5} more lines like these");
                        if (tooBig) t.More("info", $"larger than {ResetHooks.MaxText / 1024 / 1024} MB (padded?): only its start was read");
                        c.Observe("path", f, fi.LastWriteTimeUtc);
                        foreach (var l in ResetHooks.Commands(text).Take(200))
                            c.Observe("cmd", ProfileLine(l), fi.LastWriteTimeUtc, $"PowerShell profile {f}: {Rules.Fix(Util.Cut(Util.Clip(l), 200))}");
                        // the files the flagged lines start (not every path they name: Test-Path, Set-Alias): in FILES, with the flag on their lines
                        foreach (var i in hits)
                            foreach (var part in ProfileLine(lines[i]).Split(';'))
                                foreach (var p in ProfileStarts(part))
                                {
                                    if (!File.Exists(p)) continue;
                                    c.F(p); c.Relate(f, p); c.MarkPath(p, PsProfileFlag);
                                }
                        c.Event(fi.LastWriteTimeUtc, "AUT", f, "PowerShell profile changed", flags: fl.Count > 0 ? fl : null);
                        if (fl.Count > 0)
                            c.Find(fi.LastWriteTimeUtc, "PowerShell profile " + c.File(f), $"{Util.Plural(hits.Count, "line", "lines")} that run code",
                                   fl, cmds.Take(5).Select(x => ("command", x)).ToList());
                    }
                    catch (Exception e) { c.Err.Add("PowerShell profile " + f + ": " + e.Message); }
                }
            t.WriteTo(c.Out);
        }

        // ---------------- Reset and setup hooks ----------------

        static readonly Regex ScriptFile = new Regex(@"\.(cmd|bat|ps1|vbs|js)$", Util.RX);
        static readonly Regex AnswerName = new Regex(@"^(auto)?unattend\.xml$", Util.RX);

        /// <summary>
        /// What Windows runs by itself after "Reset this PC" (C:\Recovery\OEM: ResetConfig.xml and its scripts), at the end of Setup
        /// (Windows\Setup\Scripts) and from answer files (unattend.xml, autounattend.xml in Panther, Sysprep and the root of every
        /// drive): see ResetHooks. !reset-hook when a hook runs code or restores a task or registry values, a task copy or .reg file
        /// waits in C:\Recovery\OEM, or a hook was written in the time window; else the context flag !reset-config. Other files in
        /// C:\Recovery\OEM are listed; a program there that is not validly signed and new is a hook too.
        /// </summary>
        void Hooks()
        {
            var t = new Table("@changed", "[kind", "!status", "<flags", "*file");
            var files = new List<(string Path, string Kind)>();
            var oem = Path.Combine(c.SystemDrive + "\\", @"Recovery\OEM");
            try
            {
                // files directly in the folder first (where a dropped hook waits), then the PC maker's subfolders
                if (Directory.Exists(oem))
                    foreach (var f in Directory.EnumerateFiles(oem).Concat(Directory.EnumerateDirectories(oem).SelectMany(d => SafeFiles(d))).Take(MaxOemFiles))
                        files.Add((f, "recovery"));
            }
            catch (Exception e) { c.Err.Add(oem + ": " + e.Message); }
            int oemFiles = files.Count;
            var setup = Path.Combine(c.WinDir, @"Setup\Scripts");
            try { if (Directory.Exists(setup)) foreach (var f in Directory.EnumerateFiles(setup).Take(50)) files.Add((f, "setup")); }
            catch (Exception e) { c.Err.Add(setup + ": " + e.Message); }
            foreach (var dir in new[] { Path.Combine(c.WinDir, "Panther"), Path.Combine(c.WinDir, @"Panther\Unattend"), Path.Combine(c.WinDir, @"System32\Sysprep") })
                try { if (Directory.Exists(dir)) foreach (var f in Directory.EnumerateFiles(dir, "*.xml").Where(f => AnswerName.IsMatch(Path.GetFileName(f)))) files.Add((f, "answer")); }
                catch (Exception e) { c.Err.Add(dir + ": " + e.Message); }
            // answer files in the root of every drive (Windows Setup reads them there, a USB stick included)
            foreach (var d in DriveInfo.GetDrives())
                try
                {
                    if ((d.DriveType != DriveType.Fixed && d.DriveType != DriveType.Removable) || !d.IsReady) continue;
                    foreach (var f in Directory.EnumerateFiles(d.RootDirectory.FullName, "*.xml").Where(f => AnswerName.IsMatch(Path.GetFileName(f)))) files.Add((f, "answer"));
                }
                catch { }
            // first every file (what it is, what it runs), then the flags: a task copy is evidence when a hook names it
            var recs = new List<HookFile>();
            foreach (var (f, where) in files)
            {
                try { recs.Add(ReadHookFile(f, where, oem)); }
                catch (Exception e) { c.Err.Add(f + ": " + e.Message); }
            }
            var hookCommands = recs.Where(r => r.Script || r.Answer || r.ResetConfig).SelectMany(r => r.Commands).ToList();
            int unlisted = 0;
            DateTime newestUnlisted = DateTime.MinValue;
            foreach (var r in recs)
            {
                var f = r.Path;
                var fi = r.Info;
                try
                {
                    var (when, written) = HookTime(fi.CreationTimeUtc, fi.LastWriteTimeUtc, c.Since);
                    foreach (var cmd in r.Commands) c.Observe("cmd", cmd, when, $"{r.Kind} {f}: {Rules.Fix(Util.Clip(cmd))}");
                    c.Observe("path", f, when);
                    bool recent = when >= c.Since;

                    bool unsigned = r.Program && !(Signature.Applies(f) && c.SignedOk(f));
                    var outside = recent && r.Hook ? r.Commands.Select(cmd => Cmd.Program(cmd, c.WinDir)).FirstOrDefault(p => RunsOutside(p, oem)) : null;
                    var (fl, reasons, listed) = Judge(r.Hook, r.TaskCopy && NamedBy(fi.Name, hookCommands),
                        r.Reg && r.Where == "recovery" && ResetHooks.RestoresTask(r.Text), r.TooBig, recent, unsigned, outside, r.Commands, written);
                    if (!listed)
                    {
                        unlisted++;
                        if (fi.LastWriteTimeUtc > newestUnlisted) newestUnlisted = fi.LastWriteTimeUtc;
                        continue;
                    }
                    var st = c.F(f);
                    t.Add(Log.T(fi.LastWriteTimeUtc), r.Kind, st.Status, fl.Count > 0 ? Rules.FlagCol(fl) : "-", st.Path);
                    foreach (var m in r.More) t.More(m.Key, m.Value);
                    if (reasons.Count > 0) t.More("why", string.Join("; ", reasons));
                    c.Event(fi.CreationTimeUtc, "RST", f, $"{r.Kind} created");
                    if ((fi.LastWriteTimeUtc - fi.CreationTimeUtc).TotalMinutes > 2) c.Event(fi.LastWriteTimeUtc, "RST", f, $"{r.Kind} changed");
                    if (fl.Count > 0)
                        c.Find(when, $"{r.Kind}: {st.Path}" + (st.Status != "-" ? $" [{st.Status}]" : ""),
                               string.Join("; ", reasons), fl, r.More.Where(m => m.Key == "command" || m.Key == "decoded" || m.Key == "script").ToList());
                }
                catch (Exception e) { c.Err.Add(f + ": " + e.Message); }
            }
            var head = "what Windows runs by itself after \"Reset this PC\" (C:\\Recovery\\OEM), at the end of Setup (Setup\\Scripts) and from answer files\n" +
                       "(unattend.xml, autounattend.xml); time = file last changed; phase:/script: = ResetConfig.xml, command: = what a script or answer file runs";
            if (unlisted > 0)
                head += $"\n{unlisted} other files in {oem} not listed: older than the time window, programs validly signed (newest {newestUnlisted:yyyy-MM-dd})";
            if (oemFiles >= MaxOemFiles) head += $"\nonly the first {MaxOemFiles} files of {oem} read";
            // a machine ID kept for after a reinstall (MachineGuid changes; WEEVILPROXY keeps the old one to stay registered with its server)
            try
            {
                using (var k = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Cryptography"))
                    if (k?.GetValue("OldMachineGuid") is object old)
                    {
                        var when = Native.LastWrite(k);
                        c.Observe("registry", @"HKLM\SOFTWARE\Microsoft\Cryptography\OldMachineGuid", when);
                        var fl = new List<string> { ResetHooks.HookFlag };
                        t.Add(Log.T(when), "registry", "-", Rules.FlagCol(fl), @"HKLM\SOFTWARE\Microsoft\Cryptography: OldMachineGuid " + Rules.Fix(Convert.ToString(old)));
                        t.More("why", "a machine ID kept for after a reset or reinstall (Windows has no such value)");
                        c.Find(when, @"registry value HKLM\SOFTWARE\Microsoft\Cryptography\OldMachineGuid", "a machine ID kept for after a reset or reinstall", fl);
                    }
            }
            catch (Exception e) { c.Err.Add("OldMachineGuid: " + e.Message); }
            c.Out.Sub("Reset and setup hooks", head);
            t.WriteTo(c.Out, unlisted > 0 ? "none of them" : "none (no C:\\Recovery\\OEM files, setup scripts or answer files)");
        }

        /// <summary>The most files read from C:\Recovery\OEM (a PC maker's factory copy of C: has hundreds).</summary>
        const int MaxOemFiles = 5000;

        /// <summary>The files below a folder; none when it cannot be read (one locked subfolder must not end the walk).</summary>
        static IEnumerable<string> SafeFiles(string dir)
        {
            try { return Directory.EnumerateFiles(dir, "*", SearchOption.AllDirectories).ToList(); } catch { return Enumerable.Empty<string>(); }
        }

        /// <summary>A file of the reset and setup hooks: what it is and what it runs.</summary>
        sealed class HookFile
        {
            public string Path, Where, Kind, Text;
            public FileInfo Info;
            public bool ResetConfig, Script, Reg, Answer, Program, TaskCopy, TooBig;
            public bool Hook => ResetConfig || Script || Reg || Answer || TaskCopy;
            public List<string> Commands = new List<string>();
            public List<(string Key, string Value)> More = new List<(string, string)>();
        }

        /// <summary>A task's XML starts with its namespace: a few KB tell whether any file is one.</summary>
        const int TaskSniff = 4096;

        HookFile ReadHookFile(string f, string where, string oem)
        {
            var fi = new FileInfo(f);
            var name = fi.Name;
            var r = new HookFile { Path = f, Where = where, Info = fi };
            r.ResetConfig = name.Equals("ResetConfig.xml", StringComparison.OrdinalIgnoreCase);
            r.Script = ScriptFile.IsMatch(name);
            r.Reg = name.EndsWith(".reg", StringComparison.OrdinalIgnoreCase);
            // Unattend.xml in C:\Recovery\OEM is the answer file "Reset this PC" applies
            r.Answer = AnswerFile(where, name);
            r.Program = Spor.Modules.Files.Exec.IsMatch(name);
            if (r.ResetConfig || r.Script || r.Reg || r.Answer) (r.Text, r.TooBig) = ReadHook(f);
            else if (!r.Program && where == "recovery")
            {
                // any other file may be a task copy (WEEVILPROXY names it after the task, without an extension)
                var sniff = ReadHook(f, TaskSniff).Text;
                if (ResetHooks.IsTaskXml(sniff)) { r.Text = ReadHook(f).Text; r.TaskCopy = !r.ResetConfig && !r.Answer; }
            }
            r.Kind = r.ResetConfig ? "reset config" : r.Answer ? "answer file" : r.TaskCopy ? "task copy" : r.Reg ? "registry file"
                   : r.Script ? (where == "setup" ? "setup script" : "reset script") : r.Program ? "program" : "file";
            if (r.ResetConfig)
                foreach (var (phase, p) in ResetHooks.ResetRuns(r.Text))
                {
                    r.More.Add(("phase", phase));
                    // a path with characters a path cannot have is shown as written (one bad Run must not hide the others)
                    var full = ScriptPath(oem, p);
                    if (full == null) { r.More.Add(("script", Rules.Fix(p))); continue; }
                    bool there = false;
                    try { there = File.Exists(full); } catch { }
                    r.More.Add(("script", Log.Item(Rules.Fix(full), there ? null : "gone")));
                    c.Observe("path", full, fi.LastWriteTimeUtc);
                }
            if (r.Script) r.Commands.AddRange(ResetHooks.Commands(r.Text));
            // a .reg file: its keys (key:); RestoresTask decides, not its value lines (paths of a PC maker's settings)
            if (r.Reg) r.More.AddRange(ResetHooks.RegKeys(r.Text).Take(ResetHooks.MaxCommands).Select(k => ("key", k)));
            if (r.TaskCopy)
            {
                var doc = ResetHooks.Xml(r.Text);
                foreach (System.Xml.XmlNode ex in doc?.GetElementsByTagName("Exec").Cast<System.Xml.XmlNode>() ?? Enumerable.Empty<System.Xml.XmlNode>())
                {
                    var cmd = ex.SelectNodes("*").Cast<System.Xml.XmlNode>().Where(n => n.LocalName == "Command" || n.LocalName == "Arguments").Select(n => n.InnerText.Trim());
                    r.Commands.Add(string.Join(" ", cmd));
                }
            }
            bool autoLogon = false;
            if (r.Answer)
            {
                foreach (var (k, cmd) in ResetHooks.AnswerCommands(r.Text, out autoLogon)) r.Commands.Add(cmd);
                if (File.Exists(Path.Combine(Path.GetPathRoot(f) ?? "", @"sources\boot.wim"))) r.More.Add(("info", @"\sources\boot.wim on this drive: Windows Setup reads this answer file"));
            }
            // the commands that give a reason first: the few shown are the ones that matter
            var shown = ResetHooks.ShowOrder(r.Commands);
            foreach (var cmd in shown.Take(ResetHooks.MaxCommands))
            {
                r.More.Add(("command", Rules.Fix(Util.Cut(Util.Clip(cmd), 200))));
                if (ResetHooks.Decoded(cmd) is string dec) r.More.Add(("decoded", Rules.Fix(dec)));
            }
            if (shown.Count > ResetHooks.MaxCommands) r.More.Add(("info", $"+{shown.Count - ResetHooks.MaxCommands} more commands"));
            if (autoLogon) r.More.Add(("info", "AutoLogon password set (not shown)"));
            if ((fi.Attributes & FileAttributes.Hidden) != 0) r.More.Add(("info", "hidden"));
            return r;
        }

        /// <summary>
        /// (pure) When a hook was written, and how the log says it: its last change; its creation when only that is in the time window (a
        /// PC maker's update copies its files with their old modification times: Lenovo's udcdriver).
        /// </summary>
        internal static (DateTime When, string Text) HookTime(DateTime created, DateTime changed, DateTime since) =>
            changed < since && created >= since ? (created, $"created in the time window (file last changed {Log.T(changed)})") : (changed, "written in the time window");

        /// <summary>
        /// (pure) The flags, reasons and whether a file is listed. Evidence (!reset-hook): its commands run code or restore a task or
        /// registry values (ResetHooks.Reasons), a task copy a hook script uses, a .reg file that restores a task, a padded hook, a hook
        /// written in the time window that starts a program outside Windows and Program Files, a new program that is not validly signed.
        /// Context (!reset-config): any other hook written in the time window (a reset or reinstall writes them too). An older hook
        /// with none of these is the PC maker's: listed, no flag. Other files: listed only when new, programs also when not validly
        /// signed (a factory copy of C: holds hundreds of old, signed files).
        /// </summary>
        internal static (List<string> Flags, List<string> Reasons, bool Listed) Judge(bool hook, bool namedTaskCopy, bool regRestores,
            bool tooBig, bool recent, bool unsigned, string outsideProgram, IEnumerable<string> commands, string written = "written in the time window")
        {
            var reasons = ResetHooks.Reasons(commands);
            if (namedTaskCopy) reasons.Add("copy of a scheduled task that a reset or setup script uses");
            if (regRestores) reasons.Add("registry file that restores a scheduled task");
            // padded beyond what Spor reads: what follows the part read is unknown
            if (tooBig) reasons.Add($"larger than {ResetHooks.MaxText / 1024 / 1024} MB (padded?): only its start was read");
            if (recent && hook && !string.IsNullOrEmpty(outsideProgram)) reasons.Add(written + "; starts " + Rules.Fix(outsideProgram));
            if (recent && unsigned) reasons.Add("new program that is not validly signed");
            var fl = reasons.Count > 0 ? new List<string> { ResetHooks.HookFlag }
                   : recent && hook ? new List<string> { ResetHooks.ConfigFlag } : new List<string>();
            if (recent && hook && reasons.Count == 0) reasons.Add(written);
            return (fl, reasons, hook || recent || unsigned);
        }

        /// <summary>(pure) A hook command names the file (a task copy the script copies back or registers): its name, at least 4 characters.</summary>
        internal static bool NamedBy(string fileName, IEnumerable<string> commands) =>
            !string.IsNullOrEmpty(fileName) && fileName.Length >= 4 && (commands ?? Enumerable.Empty<string>()).Any(x => x.IndexOf(fileName, StringComparison.OrdinalIgnoreCase) >= 0);

        /// <summary>A program a hook starts that is outside Windows and Program Files and not the PC maker's own in C:\Recovery\OEM.</summary>
        static bool RunsOutside(string program, string oem) =>
            Rules.DrivePath.IsMatch(program ?? "") && !Rules.InTrustedLocation(program)
            && !program.StartsWith(oem + "\\", StringComparison.OrdinalIgnoreCase);

        /// <summary>(pure) An answer file: found where Setup reads them, or an (auto)unattend.xml in C:\Recovery\OEM (the one a reset applies).</summary>
        internal static bool AnswerFile(string where, string name) => where == "answer" || (where == "recovery" && AnswerName.IsMatch(name ?? ""));

        /// <summary>(pure) A ResetConfig.xml Run path as a full path (relative to C:\Recovery\OEM); null when it has characters no path has.</summary>
        internal static string ScriptPath(string oem, string p)
        {
            try { return Path.IsPathRooted(p) ? p : Path.Combine(oem, p); } catch (ArgumentException) { return null; }
        }

        /// <summary>The start of a hook file (at most ResetHooks.MaxText bytes) and whether it is bigger ('' when unreadable).</summary>
        static (string Text, bool TooBig) ReadHook(string f, int max = ResetHooks.MaxText)
        {
            try { return ResetHooks.Head(f, max); } catch { return ("", false); }
        }

        /// <summary>
        /// Program of a command: path, flags, [gone]/[unsigned]. Flags of the command: !suspicious for a Windows tool or script interpreter
        /// whose arguments download or run code (irm | iex, a script in ProgramData, -EncodedCommand, Add-MpPreference, ...),
        /// !interpreter-outside for an interpreter where none is installed, !renamed-persisted for a signed decoy in a random folder.
        /// </summary>
        /// <param name="loads">How Windows loads the program whatever its name: LoadsDll (a svchost ServiceDll, a COM handler: a PE file
        /// under a data file's name is !disguised-pe, signed or not), LoadsProgram (an own-process service, a task's action: its
        /// signature is checked by content, no flag: GameGuard's GameMon.des), null (a Run value: Explorer goes by the extension).</param>
        string Show(string cmd, out string prog, out List<string> fl, string loads = null)
        {
            prog = Cmd.Program(cmd, c.WinDir);
            fl = Rules.Flags(prog);
            if (Rules.Lol.IsMatch(prog) && !fl.Contains("!lolbin")) fl.Add("!lolbin");
            var real = c.RealCase(prog);
            // before c.File below: AsCode makes F check the signature of a PE file under a data file's name
            if (loads != null && c.AsCode(real) && loads == LoadsDll) Disguised(real, fl, "loaded as a DLL");
            if (Util.Leaf(prog ?? "").Equals("rundll32.exe", StringComparison.OrdinalIgnoreCase)
                && RundllDll(Cmd.Args(cmd), c.WinDir) is string rd && c.AsCode(rd))
                Disguised(c.RealCase(rd), fl, "the DLL rundll32 runs");
            if (Names.RenamedDetail(c, real) != null) fl.Add(Names.RenamedFlag);
            if ((Rules.Lol.IsMatch(prog) || Rules.Interpreter.IsMatch(prog)) && Rules.ArgsRunCode(Cmd.Args(cmd))
                && !(Util.Leaf(prog ?? "").Equals("cmd.exe", StringComparison.OrdinalIgnoreCase)
                     && Rules.CmdStarts(Cmd.Args(cmd)) is string started && c.ByTrustedSigner(started))) fl.Add("!suspicious");
            if (Rules.InterpreterOutside(real, c.WinDir, Rules.HasUninstaller))
            {
                fl.Add(Rules.InterpreterOutsideFlag);
                c.MarkPath(real, Rules.InterpreterOutsideFlag);
                Why.Add(real, Rules.InterpreterOutsideFlag, Rules.InterpreterOutsideReason);
            }
            if (Names.RenamedPersisted(c, real))
            {
                fl.Add(Names.RenamedPersistedFlag);
                c.MarkPath(real, Names.RenamedPersistedFlag);
            }
            // named like (or close to) Windows' own processes, version information that poses as Microsoft, another vendor's folder
            if (c.PosesAs(real) != null && !fl.Contains(Rules.PosesAsFlag)) fl.Add(Rules.PosesAsFlag);
            if (Rules.Miner(prog, cmd) && !fl.Contains(Rules.MinerFlag)) fl.Add(Rules.MinerFlag);
            if (Rules.HiddenVm(prog) && !fl.Contains(Rules.HiddenVmFlag)) fl.Add(Rules.HiddenVmFlag);
            return Rules.DrivePath.IsMatch(prog) ? c.File(prog) : Rules.Fix(prog);
        }

        /// <summary>
        /// A driver outside System32\drivers and the DriverStore gets !suspicious-driver (in `fl`, reason Rules.DriverOutside). True when
        /// that is all there is (no other flag, not a random-looking or vulnerable driver) and a well-known publisher signed the driver
        /// validly (anti-cheat, VPN): listed, but no SUMMARY line.
        /// </summary>
        bool DriverFlag(string kind, string prog, List<string> fl)
        {
            if (kind != "driver" || !Rules.DrivePath.IsMatch(prog ?? "") || Rules.DriverFolder.IsMatch(prog) || Rules.DefenderDriver.IsMatch(prog)) return false;
            if (!fl.Contains(Rules.SuspiciousDriverFlag)) fl.Add(Rules.SuspiciousDriverFlag);
            Why.Add(prog, Rules.SuspiciousDriverFlag, Rules.DriverOutside);
            // quiet only in an install folder (Program Files, ProgramData), with no other flag or reason (not a vulnerable or a
            // random-named driver): a signed driver from Temp or any other folder (C:\Only for\CH32\iqvw64.sys) stays a finding
            return Rules.Whitelist && Rules.Strong(fl).All(x => x == Rules.SuspiciousDriverFlag) && Rules.DriverFlags(prog, Rules.VulnerableDrivers).Count == 0
                   && Rules.InInstallFolder(prog) && c.ByTrustedSigner(prog);
        }

        /// <summary>A program without a valid signature: !unsigned; for a driver !suspicious-driver with the reason Rules.DriverUnsigned.</summary>
        static void Unsigned(string kind, string prog, List<string> fl)
        {
            if (kind == "driver")
            {
                if (!fl.Contains(Rules.SuspiciousDriverFlag)) fl.Add(Rules.SuspiciousDriverFlag);
                Why.Add(prog, Rules.SuspiciousDriverFlag, Rules.DriverUnsigned);
            }
            else if (!fl.Contains("!unsigned")) fl.Add("!unsigned");
        }

        /// <summary>Program of a command as (path, status) for a table. loads: see Show.</summary>
        (string Path, string Status) ProgF(string cmd, out string prog, out List<string> fl, string loads = null)
        {
            Show(cmd, out prog, out fl, loads);
            return Rules.DrivePath.IsMatch(prog) ? c.F(prog) : (Rules.Fix(prog), "-");
        }

        /// <summary>Show's `loads`: Windows loads the file as a DLL / as a service's program, whatever its name.</summary>
        const string LoadsDll = "dll", LoadsProgram = "program";

        /// <summary>
        /// !disguised-pe on `fl` and on every timeline line of the file, with the reason (Ctx.AsCode found a PE file under a data
        /// file's name).
        /// </summary>
        void Disguised(string path, List<string> fl, string how)
        {
            if (!fl.Contains(Rules.DisguisedPeFlag)) fl.Add(Rules.DisguisedPeFlag);
            c.MarkPath(path, Rules.DisguisedPeFlag);
            Why.Add(path, Rules.DisguisedPeFlag, $"a PE file named {Path.GetExtension(path)}, {how}");
        }

        /// <summary>
        /// (pure but for environment variables) The DLL a rundll32 command line loads: its arguments without "/d", up to the comma
        /// ("C:\x\a.dat,Start" -> "C:\x\a.dat"), unquoted; a name without a folder is in System32. Null without a comma.
        /// </summary>
        internal static string RundllDll(string args, string winDir)
        {
            var a = Regex.Replace((args ?? "").Trim(), @"^(/d\s+)", "", RegexOptions.IgnoreCase);
            int comma = a.IndexOf(',');
            if (comma <= 0) return null;
            var f = Environment.ExpandEnvironmentVariables(a.Substring(0, comma).Trim().Trim('"'));
            return f.Contains("\\") ? f : Path.Combine(winDir ?? @"C:\Windows", "System32", f);
        }

        /// <summary>
        /// "module:" sub-line values for the unsigned DLLs a persisted program side-loads (Sideload), with their timeline lines.
        /// Side-loading hosts are often persisted from AppData or ProgramData.
        /// </summary>
        List<string> Modules(string prog)
        {
            var hits = Sideload.For(c, prog, named: true);
            foreach (var h in hits) Sideload.Events(c, h);
            return hits.Select(h => Sideload.ModuleLine(c, h)).ToList();
        }

        static readonly Regex OwnFolder = new Regex(@"^[a-z]:\\(?:ProgramData|Users\\[^\\]+)\\([^\\]+)\\[^\\]+$", Util.RX);
        static readonly Regex NumberArgs = new Regex(@"^\d+(?:\s+\d+)?$", Util.RX);

        /// <summary>
        /// (pure) A Run entry whose folder is worth listing: a program outside Windows and Program Files with one or two numbers as its only
        /// arguments (PlugX: "WINWORD.exe 243 527"), or in a folder right below ProgramData or the user profile that is named like the
        /// Run value. A reason to list, no flag: a few normal programs have the name in common too.
        /// </summary>
        internal static bool ListsFolder(string prog, string args, string valueName)
        {
            if (string.IsNullOrEmpty(prog) || !Rules.DrivePath.IsMatch(prog) || Rules.InTrustedLocation(prog)) return false;
            var own = OwnFolder.Match(prog);
            if (own.Success && own.Groups[1].Value.Equals(valueName, StringComparison.OrdinalIgnoreCase)) return true;
            return NumberArgs.IsMatch((args ?? "").Trim()) && (own.Success || !Regex.IsMatch(prog, @"^[a-z]:\\(?:(?:ProgramData|Users\\[^\\]+)\\)?[^\\]+$", Util.RX));
        }

        internal const int FolderFilesMax = 20;

        /// <summary>
        /// "folder file:" sub-line values: the files next to a Run entry's program (ListsFolder), DLLs and programs first, so a side-loaded
        /// DLL and its encrypted payload are seen whatever the program does to load them. Says so when there is no DLL (removed, or never
        /// there) or the folder cannot be read. Every listed file goes to FILES (hash).
        /// </summary>
        List<string> FolderFiles(string prog)
        {
            var res = new List<string>();
            try
            {
                var real = c.RealCase(prog);
                var dir = new DirectoryInfo(Path.GetDirectoryName(real));
                if (!dir.Exists) return new List<string> { "folder gone" };
                bool Is(FileInfo f, string ext) => f.Extension.Equals(ext, StringComparison.OrdinalIgnoreCase);
                var files = dir.GetFiles().Where(f => !f.FullName.Equals(real, StringComparison.OrdinalIgnoreCase))
                               .OrderBy(f => Is(f, ".dll") ? 0 : Is(f, ".exe") ? 1 : 2).ThenBy(f => f.Name, StringComparer.OrdinalIgnoreCase).ToList();
                if (!files.Any(f => Is(f, ".dll"))) res.Add("no DLL in the folder");
                foreach (var f in files.Take(FolderFilesMax))
                {
                    var s = c.F(f.FullName);
                    res.Add(Log.Item(s.Path, s.Status, f.Length + " bytes" + ((f.Attributes & FileAttributes.Hidden) != 0 ? "; hidden" : "")));
                }
                if (files.Count > FolderFilesMax) res.Add($"+{files.Count - FolderFilesMax} more");
            }
            catch (UnauthorizedAccessException) { res.Add("no access"); }
            catch (Exception e) { c.Err.Add("folder of " + prog + ": " + e.Message); }
            return res;
        }

        /// <summary>Trusted program (location + valid signature, see Ctx.TrustedFile) with harmless arguments.</summary>
        bool Trusted(string prog, string args = null) => (c.TrustedFile(prog) && !Rules.ArgsSuspicious(args)) || LolOk(prog, args);

        /// <summary>
        /// A LOLBin in a service or task is fine only when what it runs is fine: signed and in System32/SysWOW64, and
        /// rundll32: the DLL is trusted (location + valid signature), cmd: it runs one trusted .cmd/.bat, others: switches only (msiexec /V).
        /// </summary>
        bool LolOk(string prog, string args)
        {
            var m = Rules.DrivePath.Match(prog ?? "");
            if (!m.Success || !Rules.Lol.IsMatch(prog) || !Regex.IsMatch(m.Groups[2].Value, @"^\\WINDOWS\\(SYSTEM32|SYSWOW64)\\[^\\]+$", Util.RX) || !c.SignedOk(prog)) return false;
            args = (args ?? "").Trim();
            var name = Path.GetFileNameWithoutExtension(prog).ToLowerInvariant();
            string Full(string f)
            {
                f = Environment.ExpandEnvironmentVariables(f.Trim().Trim('"'));
                return f.Contains("\\") ? f : Path.Combine(c.WinDir, "System32", f);
            }
            if (name == "rundll32")
            {
                var a = Regex.Replace(args, @"^(/d\s+)", "", RegexOptions.IgnoreCase);
                int comma = a.IndexOf(',');
                if (comma <= 0) return false;
                var dll = RundllDll(args, c.WinDir);
                c.AsCode(dll);   // a PE file under a data file's name: its signature decides, not its name
                return c.TrustedFile(dll) && !Rules.ArgsSuspicious(a.Substring(comma + 1));
            }
            if (name == "cmd")
            {
                var rest = Regex.Replace(args, @"^((/[a-z]\s+)*)", "", RegexOptions.IgnoreCase).Trim();
                if (!Regex.IsMatch(rest, @"^""?[^""&|<>^]+\.(cmd|bat)""?$", Util.RX)) return false;
                var script = Full(rest);
                return Rules.InTrustedLocation(script) && File.Exists(script);
            }
            return args.Length == 0 || args.Split(new[] { ' ' }, StringSplitOptions.RemoveEmptyEntries).All(t => Regex.IsMatch(t, @"^[-/][\w:-]*$"));
        }
        static readonly Regex BrowserExe = new Regex(@"\\(CHROME|MSEDGE|BRAVE|VIVALDI|OPERA|FIREFOX)\.EXE$", Util.RX);

        /// <summary>
        /// Late whitelist (Aggr): a program a Run value, task or Startup item starts that needs no line of its own: on disk, no
        /// flags, no side-loaded module, harmless arguments, not a browser (analysts delete Edge's AutoLaunch values), and a per-user
        /// app with its own signer (Aggr.Pair, scope user-app: OneDrive, Zoom, ...). Not any trusted program (Windows / Program Files,
        /// valid signature): in the -aggressive trial that hid signed PUPs and remote tools analysts remove (Web Companion's Run
        /// value, IObit's tasks, an AnyDesk Startup shortcut, UrbanVPN).
        /// </summary>
        internal static bool AggrProgram(Ctx c, string prog, string args, List<string> fl, int modules)
        {
            if (string.IsNullOrEmpty(prog) || !Rules.DrivePath.IsMatch(prog) || (fl != null && fl.Count > 0) || modules > 0) return false;
            if (BrowserExe.IsMatch(prog) || Aggr.StealerTarget(prog) || Rules.ArgsSuspicious(args)) return false;
            try
            {
                var real = c.RealCase(prog);
                if (!File.Exists(real)) return false;
                return Aggr.Pair(real);
            }
            catch { return false; }
        }

        const string AggrUserApp = "entries that start a known per-user app validly signed by its own signer";

        readonly HashSet<string> hiddenTasks = new HashSet<string>(Util.IC);
        readonly Dictionary<string, int> publisherTasks = new Dictionary<string, int>(Util.IC);
        int staleTasks, lockedTasks, scriptTasks;

        /// <summary>
        /// (pure) PowerShell arguments that run the one script and nothing else: the script's path (as written, with %windir%) is in
        /// them once, and around it only the switches Windows' own task uses (-ExecutionPolicy, -NonInteractive, -NoProfile,
        /// -WindowStyle Hidden, the script's -Scenario), quotes and the "&amp;" that calls it. No newline, no -EncodedCommand, nothing else.
        /// </summary>
        internal static bool ScriptTaskArgs(string args, string script)
        {
            if (string.IsNullOrEmpty(args) || string.IsNullOrEmpty(script) || args.IndexOfAny(new[] { '\r', '\n' }) >= 0) return false;
            int i = args.IndexOf(script, StringComparison.OrdinalIgnoreCase);
            if (i < 0) return false;
            var rest = args.Remove(i, script.Length);
            if (rest.IndexOf(script, StringComparison.OrdinalIgnoreCase) >= 0) return false;
            var tokens = rest.Replace("\"", " ").Split(new[] { ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries);
            for (int k = 0; k < tokens.Length; k++)
            {
                var tk = tokens[k];
                string next = k + 1 < tokens.Length ? tokens[k + 1] : "";
                if (tk == "&" || Regex.IsMatch(tk, @"^-(NonInteractive|NoProfile|NoLogo)$", Util.RX)) continue;
                if (Regex.IsMatch(tk, @"^-ExecutionPolicy$", Util.RX) && Regex.IsMatch(next, @"^(Unrestricted|Bypass|RemoteSigned)$", Util.RX)) { k++; continue; }
                if (Regex.IsMatch(tk, @"^-WindowStyle$", Util.RX) && Regex.IsMatch(next, @"^Hidden$", Util.RX)) { k++; continue; }
                if (Regex.IsMatch(tk, @"^-Scenario$", Util.RX) && Regex.IsMatch(next, @"^(Client|Server)$", Util.RX)) { k++; continue; }
                return false;
            }
            return true;
        }

        /// <summary>Windows tasks whose program feature updates remove (24H2+), with that program in System32.</summary>
        static Dictionary<string, string> StaleTasks => Whitelist.StaleTasks;   // resources/whitelist.txt, scope "stale-task"

        /// <summary>Windows tasks only SYSTEM can read: access denied there is normal for an admin.</summary>
        static HashSet<string> LockedTasks => Whitelist.LockedTasks;   // resources/whitelist.txt, scope "locked-task"

        /// <summary>
        /// The well-known publisher (resources/publishers.txt) whose validly signed programs every action runs, or null. The program is in
        /// Windows / Program Files, or in ProgramData (vendor folders like ProgramData\Lenovo, outside Windows and Program Files: then
        /// also no side-loaded DLL next to it); its arguments are harmless; no flags; actions of several publishers: null.
        /// </summary>
        string PublisherTask(List<(string Prog, string Args, List<string> Fl)> acts)
        {
            string who = null;
            foreach (var (prog, args, fl) in acts)
            {
                if (string.IsNullOrEmpty(prog) || !Rules.DrivePath.IsMatch(prog) || fl.Count > 0 || Rules.ArgsSuspicious(args)) return null;
                var inProgramData = prog.StartsWith(Path.Combine(c.SystemDrive + "\\", "ProgramData") + "\\", StringComparison.OrdinalIgnoreCase);
                if (!Rules.InTrustedLocation(prog) && !(inProgramData && Sideload.For(c, prog, named: true).Count == 0)) return null;
                if (!c.SignedOk(prog)) return null;
                var s = (Signature.Check(prog).Signer ?? "").Replace(" (catalog)", "");
                if (!Rules.TrustedSigners.Contains(s) || (who != null && !who.Equals(s, StringComparison.OrdinalIgnoreCase))) return null;
                who = s;
            }
            return who;
        }

        void RunKeys()
        {
            c.Out.Sub("Run keys (all entries)", "time = when the key was last changed (Windows stores no time per entry)\n" +
                      "program: = what the entry starts (with its status), arguments: = its arguments, value: = the value name when it has a backslash");
            var rt = new Table("@time", "[kind", "<flags", "*entry");
            var keys = new List<(string Name, RegistryKey Root, string Path)>();
            foreach (var sub in new[] { @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", @"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
                                        @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run", @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce",
                                        @"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run" })
                keys.Add(("HKLM\\" + sub, Registry.LocalMachine, sub));
            foreach (var h in c.Hives)
                foreach (var sub in new[] { @"Software\Microsoft\Windows\CurrentVersion\Run", @"Software\Microsoft\Windows\CurrentVersion\RunOnce",
                                            @"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run" })
                    keys.Add(("HKU\\" + h.User + "\\" + sub, h.Root, sub));
            bool any = false;
            foreach (var k in keys)
            {
                try
                {
                    using (var key = k.Root.OpenSubKey(k.Path))
                    {
                        if (key == null) continue;
                        var names = key.GetValueNames();
                        if (names.Length == 0) continue;
                        var t = Native.LastWrite(key);
                        any = true;
                        var kind = k.Path.EndsWith(@"Policies\Explorer\Run", StringComparison.OrdinalIgnoreCase) ? "policy-run"
                                 : k.Path.EndsWith("RunOnce", StringComparison.OrdinalIgnoreCase) ? "runonce" : "run";
                        var progs = new List<string>();
                        var same = new Dictionary<string, (int Row, List<string> Names)>(StringComparer.OrdinalIgnoreCase);   // late whitelist: one line per command
                        foreach (var n in names)
                        {
                            var cmd = Convert.ToString(key.GetValue(n)) ?? "";
                            var pf = ProgF(cmd, out var prog, out var fl);
                            var runItem = $"Run entry {Rules.Fix(n)} = {Log.Item(pf.Path, pf.Status)}";
                            c.Observe("run", n, t, runItem); c.Observe("cmd", cmd, t, runItem);
                            if (Rules.DrivePath.IsMatch(prog ?? "")) c.Observe("path", prog, t);
                            progs.Add(n);
                            // the entry on the line, what it starts below; the value name only when it has a backslash (then it cannot be cut
                            // from the entry reliably), else it is the entry's last part
                            rt.Add(Log.T(t), kind, Rules.FlagCol(fl), k.Name + "\\" + Rules.Fix(n));
                            rt.More("program", Log.Item(pf.Path, pf.Status));
                            rt.More("arguments", Rules.Fix(Cmd.Args(cmd)));
                            if (n.Contains("\\")) rt.More("value", Rules.Fix(n));
                            var mods = Modules(prog);
                            foreach (var m in mods) rt.More("module", m);
                            if (Aggr.On)
                            {
                                var norm = Regex.Replace(cmd.Trim(), @"\s+", " ");
                                if (same.TryGetValue(norm, out var first))
                                {
                                    rt.Aggr(Aggr.Dup("Run values that start the same command as a value listed in the same key"));
                                    if (rt.LastMarked) first.Names.Add(Rules.Fix(n));   // a flagged repeat stays listed itself
                                }
                                else
                                {
                                    same[norm] = (rt.Count - 1, new List<string>());
                                    if (AggrProgram(c, prog, Cmd.Args(cmd), fl, mods.Count)) rt.Aggr(AggrUserApp);
                                }
                            }
                            // not for an entry the late whitelist hides: its files would be checked and hashed for nothing
                            if (!(Aggr.Hide && rt.LastMarked) && ListsFolder(prog, Cmd.Args(cmd), n)) foreach (var f in FolderFiles(prog)) rt.More("folder file", f);
                            if (Rules.Strong(fl).Count > 0) c.Find(t, $"Run entry {Rules.Fix(n)} = {c.File(prog)}", FindingDetails(Rules.Fix(Cmd.Args(cmd)), false, null), fl);   // time = key changed
                        }
                        // late whitelist: the values a hidden same-command line had, on the line that stays (fixlists delete each value by name)
                        if (Aggr.Hide)
                            foreach (var kv in same.Values.Where(v => v.Names.Count > 0))
                                foreach (var chunk in Log.Chunks(kv.Names)) rt.MoreAt(kv.Row, "same command", chunk);
                        // the values it has now on now: sub-lines (a Run key can have dozens)
                        c.Event(t, "AUT", null, text: $"{k.Name} changed ({progs.Count} values now)", more: Log.Chunks(progs).Select(p => ("now", p)).ToList());
                    }
                }
                catch (Exception e) { c.Err.Add(k.Name + ": " + e.Message); }
            }
            rt.WriteTo(c.Out);
        }

        /// <summary>
        /// (pure) The details of a SUMMARY service, Run entry or Startup item line: "arguments ..." like a task's (what node.exe or cmd.exe runs), then `more`
        /// ("+N more installs ..."); null for none. No arguments when the line names the DLL of a svchost service ("-k netsvcs").
        /// </summary>
        internal static string FindingDetails(string arguments, bool namesDll, string more)
        {
            var parts = new[] { namesDll || string.IsNullOrEmpty(arguments) ? null : "arguments " + arguments, more };
            var details = string.Join("; ", parts.Where(p => !string.IsNullOrEmpty(p)));
            return details.Length > 0 ? details : null;
        }

        /// <summary>
        /// The signatures of the programs these commands start, checked on several threads (Signature.Prewarm) before the loop that asks
        /// for them one by one. A command or task that cannot be read is left to that loop, which reports it.
        /// </summary>
        void PrewarmPrograms(IEnumerable<string> commands) =>
            c.PrewarmSignatures(commands.Where(x => !string.IsNullOrEmpty(x)).Distinct().Select(x => { try { return Cmd.Program(x, c.WinDir); } catch { return null; } }).ToList());

        /// <summary>What a service runs: its ServiceDll when svchost hosts it, else its ImagePath; null without an ImagePath.</summary>
        static string ServiceCommand(RegistryKey k, out string imagePath, out string dll)
        {
            dll = null;
            imagePath = Convert.ToString(k.GetValue("ImagePath")) ?? "";
            if (imagePath.Length == 0) return null;
            using (var p = k.OpenSubKey("Parameters")) dll = Convert.ToString(p?.GetValue("ServiceDll"));
            return !string.IsNullOrEmpty(dll) && Regex.IsMatch(imagePath, @"svchost\.exe", Util.RX) ? dll : imagePath;
        }

        /// <summary>The commands of the services' programs and DLLs, for PrewarmPrograms.</summary>
        static List<string> ServiceCommands(RegistryKey svc)
        {
            var res = new List<string>();
            foreach (var n in svc.GetSubKeyNames())
                try { using (var k = svc.OpenSubKey(n)) if (k != null) res.Add(ServiceCommand(k, out _, out _)); }
                catch { }
            return res;
        }

        /// <summary>The commands and COM handler DLLs of the task files, for PrewarmPrograms.</summary>
        List<string> TaskCommands(IEnumerable<string> files)
        {
            var res = new List<string>();
            foreach (var f in files)
                try
                {
                    var x = new XmlDocument(); x.LoadXml(Util.ReadText(f));
                    var ns = new XmlNamespaceManager(x.NameTable); ns.AddNamespace("t", "http://schemas.microsoft.com/windows/2004/02/mit/task");
                    foreach (XmlNode n in x.SelectNodes("//t:Actions/t:Exec/t:Command", ns)) res.Add(n.InnerText);
                    foreach (XmlNode n in x.SelectNodes("//t:Actions/t:ComHandler/t:ClassId", ns)) res.Add(ComServer(n.InnerText).Dll);
                }
                catch { }
            return res;
        }

        void Services()
        {
            // the whitelist hides programs in Windows / Program Files with a valid signature by anyone, unless a strong flag says more
            // (!poses-as: ControlR as Program Files\Microsoft\MSCVC\islass.exe, signed by another company)
            c.Out.Sub(Rules.Whitelist ? "Services and drivers, except programs in trusted locations with a valid signature (by anyone) and no flag" : "Services and drivers",
                      "time = when the service key was last changed");
            var sv = new List<(DateTime? T, string[] F, List<(string Key, string Value)> More)>();
            try
            {
                using (var svc = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services"))
                {
                    PrewarmPrograms(ServiceCommands(svc));
                    foreach (var n in svc.GetSubKeyNames())
                        using (var k = svc.OpenSubKey(n))
                        {
                            if (k == null) continue;
                            var cmd = ServiceCommand(k, out var ip, out var dll);
                            if (cmd == null) continue;
                            var pf = ProgF(cmd, out var prog, out var fl, cmd == dll ? LoadsDll : LoadsProgram);
                            var disp = Log.Item(pf.Path, pf.Status);
                            // Autodetect sees every service, also the ones the whitelist hides (malware dressed as a Windows service)
                            var t = Native.LastWrite(k);
                            var svItem = $"service {Rules.Fix(n)}: {disp}";
                            c.Observe("service", n, t, svItem); c.Observe("cmd", ip, t, svItem);
                            if (Rules.DrivePath.IsMatch(prog ?? "")) c.Observe("path", prog, t);
                            if (Rules.Whitelist && Trusted(prog, cmd == dll ? null : Cmd.Args(ip)) && Rules.Strong(fl).Count == 0) continue;
                            var start = Convert.ToInt32(k.GetValue("Start") ?? -1);
                            var st = start == 0 ? "boot" : start == 1 ? "system" : start == 2 ? "auto" : start == 3 ? "manual" : start == 4 ? "disabled" : "?";
                            var type = Convert.ToInt32(k.GetValue("Type") ?? 0);
                            var kind = (type & 0xF) != 0 ? "driver" : "service";   // 1 kernel driver, 2 file system driver, 8 recognizer; 0x10/0x20 services
                            bool quietDriver = DriverFlag(kind, prog, fl);
                            // before the row is written: the table and the SUMMARY show the same flags
                            bool unsignedAuto = !Trusted(prog) && start <= 2 && Ctx.Unverified(prog, pf.Status);
                            if (unsignedAuto && Ctx.LockedDrop(prog, pf.Status)) Why.Add(prog, "!unsigned", Ctx.LockedReason(pf.Status));
                            if (unsignedAuto) Unsigned(kind, prog, fl);
                            // svchost-hosted: the DLL is what FRST lists and links; sub-line with its status (it is in FILES through ProgF)
                            var dllLine = cmd == dll ? Log.Item(pf.Path, pf.Status, null, Rules.FlagCol(fl)) : null;
                            var svMore = new List<(string Key, string Value)>();
                            if (dllLine != null) svMore.Add(("dll", dllLine));
                            // what the service runs, when the program is not all of it (as on the 7045 lines below)
                            var svArgs = Rules.Fix(Cmd.Args(ip));
                            if (dllLine == null && svArgs.Length > 0) svMore.Add(("arguments", svArgs));
                            foreach (var m in Modules(prog)) svMore.Add(("module", m));
                            sv.Add((t, new[] { Log.T(t), kind, st, pf.Status, Rules.FlagCol(fl), Rules.Fix(n), pf.Path + (dll != null && cmd == dll ? " (svchost DLL)" : "") }, svMore));
                            if (Rules.DrivePath.IsMatch(prog)) c.Event(t, "SVC", prog, $"service {n} ({st}) changed");
                            else c.Event(t, "SVC", null, text: $"service {n} ({st}) changed: {Util.Clip(Rules.Fix(ip), 120)}");
                            if ((Rules.Strong(fl).Count > 0 && !quietDriver) || unsignedAuto) c.Find(t, $"service {Rules.Fix(n)} ({st}): {disp}", FindingDetails(svArgs, dllLine != null, null), fl);   // time = key changed
                        }
                }
            }
            catch (Exception e) { c.Err.Add("Services: " + e.Message); }
            var svt = new Table("@time", "[kind", "start", "!status", "<flags", "*service", ">program");
            foreach (var r in sv.OrderBy(r => r.T)) { svt.Add(r.F); foreach (var m in r.More) svt.More(m.Key, m.Value); }
            svt.WriteTo(c.Out);

            var ev = Ev.Query("System", "EventID=7045", c.Since, 2000, c.Err);
            ev.Reverse();   // the newest are read (up to the limit), listed oldest first
            c.Out.Sub("Services installed in the last " + c.Opt.Days + " days (System event 7045)" + (Rules.Whitelist ? ", except signed programs in trusted locations" : ""));
            var it = new Table("@time", "[kind", "account", "!status", "<flags", "*service", ">program");
            var installs = new Dictionary<string, (int Row, int More, DateTime? Last)>(StringComparer.OrdinalIgnoreCase);   // late whitelist: repeats
            // one service installed again and again with a new file name in one folder: the newest install stands for them all
            var fold = FoldRenamedInstalls(ev.Select(e => (Ev.P(e, 0), Cmd.Program(Ev.P(e, 1), c.WinDir))).ToList());
            for (int i = 0; i < ev.Count; i++)
            {
                var e = ev[i];
                var t = e.TimeCreated?.ToUniversalTime();
                var name = Ev.P(e, 0); var ip = Ev.P(e, 1); var acct = Ev.P(e, 4);
                if (!fold[i].Shown)
                {
                    // Autodetect still sees each one
                    var folded = $"service installed: {Rules.Fix(name)}: {Rules.Fix(ip)}";
                    c.Observe("service", name, t, folded); c.Observe("cmd", ip, t, folded);
                    var fp = Cmd.Program(ip, c.WinDir);
                    if (Rules.DrivePath.IsMatch(fp)) c.Observe("path", fp, t);
                    e.Dispose(); continue;
                }
                var firstT = fold[i].Others > 0 ? ev[fold[i].First].TimeCreated?.ToUniversalTime() : null;
                var again = fold[i].Others > 0 ? $"+{fold[i].Others} more {(fold[i].Others == 1 ? "install" : "installs")} with other file names in this folder since {Log.T(firstT)}" : null;
                var kind = Regex.IsMatch(Ev.P(e, 2) ?? "", "driver", Util.RX) ? "driver" : "service";
                var pf = ProgF(ip, out var prog, out var fl, LoadsProgram);
                var disp = Log.Item(pf.Path, pf.Status);
                var instItem = $"service installed: {Rules.Fix(name)}: {disp}";
                c.Observe("service", name, t, instItem); c.Observe("cmd", ip, t, instItem);
                if (Rules.DrivePath.IsMatch(prog ?? "")) c.Observe("path", prog, t);
                // svchost-hosted: the event has no DLL; the service key (if it is still there) has it, and the DLL decides
                string dllLine = null; string dprog = null; List<string> dfl = null;
                if (Regex.IsMatch(prog ?? "", @"\\svchost\.exe$", Util.RX) && SvcDll(name) is string dll)
                {
                    var df = ProgF(dll, out dprog, out dfl, LoadsDll);
                    dllLine = Log.Item(df.Path, df.Status, null, Rules.FlagCol(dfl));
                }
                bool trusted = dprog != null ? Trusted(dprog) && Rules.Strong(dfl).Count == 0 : Trusted(prog, Cmd.Args(ip));
                if (Rules.Whitelist && trusted && Rules.Strong(fl).Count == 0) { e.Dispose(); continue; }
                bool quietDriver = DriverFlag(kind, prog, fl);
                it.Add(Log.T(t), kind, acct, pf.Status, Rules.FlagCol(fl), Rules.Fix(name), pf.Path);
                if (Aggr.On)
                {
                    var key = string.Join("|", kind, acct, pf.Status, Rules.FlagCol(fl), name, pf.Path, ip);
                    if (installs.TryGetValue(key, out var firstInstall))
                    {
                        it.Aggr(Aggr.Dup("repeated installs of the same service (the first one is listed)"));
                        if (it.LastMarked) installs[key] = (firstInstall.Row, firstInstall.More + 1, t);   // a flagged repeat stays listed itself
                    }
                    else installs[key] = (it.Count - 1, 0, t);
                }
                it.More("dll", dllLine);
                it.More("installed again", again);
                // what the service runs, when the program is not all of it (cmd.exe /c ..., a script host and its script)
                var ipArgs = Rules.Fix(Cmd.Args(ip));
                if (ipArgs.Length > 0) it.More("arguments", ipArgs);
                foreach (var m in Modules(prog)) it.More("module", m);
                if (Rules.DrivePath.IsMatch(prog)) c.Event(t, "SVC", prog, $"service {name} installed");
                else c.Event(t, "SVC", null, text: $"service {name} installed: {Util.Clip(Rules.Fix(ip), 120)}", flags: fl);
                // a SUMMARY line only with a reason: a strong flag or a signature that does not hold ([gone] alone is none: a security
                // product reinstalling its drivers again and again)
                bool badSig = Ctx.Unverified(prog, pf.Status) || (dllLine != null && Ctx.BadSig(dllLine));
                if (badSig && Ctx.LockedDrop(prog, pf.Status)) Why.Add(prog, "!unsigned", Ctx.LockedReason(pf.Status));
                if (!trusted && badSig) Unsigned(kind, prog, fl);
                // evidence (a strong flag, a signature that does not hold) or, else, context: a service the whitelist does not hide was
                // installed (a security product reinstalling its drivers is one line with "+N more times" in the SUMMARY)
                // a well-known publisher's driver in its install folder (quietDriver): context only, without !suspicious-driver
                var baseFl = quietDriver ? fl.Where(x => x != Rules.SuspiciousDriverFlag).ToList() : fl;
                // the svchost DLL's own strong flags (!disguised-pe) are the finding: the SUMMARY line names the DLL
                if (dfl != null) baseFl = baseFl.Concat(Rules.Strong(dfl).Where(x => !baseFl.Contains(x))).ToList();
                var sumFl =(Rules.Strong(baseFl).Count > 0) || (!trusted && badSig) ? baseFl : baseFl.Concat(new[] { "!new-service" }).ToList();
                c.Find(t, $"service installed: {Rules.Fix(name)}: {disp}" + (dllLine != null ? ", dll " + dllLine : ""), FindingDetails(ipArgs, dllLine != null, again), sumFl);
                e.Dispose();
            }
            if (Aggr.Hide)
                foreach (var r in installs.Values.Where(r => r.More > 0))
                    it.MoreAt(r.Row, "installed again", $"+{r.More} more times, last {Log.T(r.Last)}");
            it.WriteTo(c.Out);
        }

        /// <summary>ServiceDll of a service (Parameters key, else the service key), or null.</summary>
        static string SvcDll(string name)
        {
            if (string.IsNullOrEmpty(name)) return null;
            try
            {
                using (var k = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\" + name))
                {
                    if (k == null) return null;
                    using (var p = k.OpenSubKey("Parameters"))
                    {
                        var d = Convert.ToString(p?.GetValue("ServiceDll") ?? k.GetValue("ServiceDll"));
                        return string.IsNullOrEmpty(d) ? null : d;
                    }
                }
            }
            catch { return null; }
        }

        void Tasks()
        {
            var root = Path.Combine(c.WinDir, @"System32\Tasks");
            c.Out.Sub(Rules.Whitelist ? "Scheduled tasks, except Microsoft tasks that run trusted programs" : "Scheduled tasks",
                "created / changed = task file times; program: / arguments: = the task's first action, action: = further actions; info: hidden, author");
            var tt = new Table("@created", "[kind", "changed", "<flags", "*task");
            var trows = new List<(DateTime T, string[] F, List<string> More, string Aggr)>();
            IEnumerable<string> files;
            try { files = Directory.EnumerateFiles(root, "*", SearchOption.AllDirectories).ToList(); }
            catch (Exception e) { c.Out.None("cannot read " + root + ": " + e.Message); return; }
            // what the Task Scheduler service has registered: a task without its file or SD still runs (see TaskCache)
            var tree = TreeTasks();
            registryOnlyTrusted = 0; windowsLeftovers = 0;
            var fileNames = new HashSet<string>(Util.IC);
            PrewarmPrograms(TaskCommands(files));
            foreach (var f in files)
            {
                try
                {
                    var name = f.Substring(root.Length);
                    fileNames.Add(name);
                    var fi = new FileInfo(f);
                    var x = new XmlDocument(); x.LoadXml(Util.ReadText(f));
                    var ns = new XmlNamespaceManager(x.NameTable); ns.AddNamespace("t", "http://schemas.microsoft.com/windows/2004/02/mit/task");
                    var acts = new List<(string Prog, string Line, List<string> Fl, string Path, string Status, string Args)>();
                    foreach (XmlNode ex in x.SelectNodes("//t:Actions/t:Exec", ns))
                    {
                        var cmd = ex.SelectSingleNode("t:Command", ns)?.InnerText ?? "";
                        var args = ex.SelectSingleNode("t:Arguments", ns)?.InnerText ?? "";
                        // Task Scheduler starts the program with CreateProcess: a PE file runs whatever its name
                        var pf = ProgF(cmd, out var prog, out var fl, LoadsProgram);
                        // the task's arguments are not part of its command: what they run is checked here
                        if ((Rules.Lol.IsMatch(prog) || Rules.Interpreter.IsMatch(prog)) && Rules.ArgsRunCode(args) && !fl.Contains("!suspicious")) fl.Add("!suspicious");
                        if (Rules.Miner(prog, args) && !fl.Contains(Rules.MinerFlag)) fl.Add(Rules.MinerFlag);
                        var disp = Log.Item(pf.Path, pf.Status);
                        acts.Add((prog, disp + (args.Length > 0 ? "  " + Rules.Fix(args) : ""), fl, pf.Path, pf.Status, Rules.Fix(args)));
                    }
                    foreach (XmlNode ch in x.SelectNodes("//t:Actions/t:ComHandler/t:ClassId", ns))
                    {
                        // COM handler: the DLL comes from the registry; a per-user CLSID entry overrides the machine one (COM hijacking)
                        var (dll, where) = ComServer(ch.InnerText);
                        if (dll == null) { acts.Add(("", "COM handler " + ch.InnerText, new List<string>(), "COM handler " + ch.InnerText + " (not registered)", "-", "")); continue; }
                        var pf = ProgF(dll, out var prog, out var fl, LoadsDll);
                        if (where != "HKLM") { fl.Add(ComHijackFlag); Why.Add(prog, ComHijackFlag, ComHijackReason(ch.InnerText, where)); }
                        acts.Add((prog, Log.Item(pf.Path, pf.Status) + " (COM handler " + ch.InnerText + ", " + where + ")", fl, pf.Path + " (COM handler, " + where + ")", pf.Status, ""));
                    }
                    // Autodetect sees every task, also the ones the whitelist hides
                    var taskItem = $"task {Rules.Fix(name)}: {(acts.Count > 0 ? acts[0].Line : "(no action)")}";
                    c.Observe("task", name, fi.CreationTimeUtc, taskItem);
                    foreach (var a in acts)
                    {
                        if (Rules.DrivePath.IsMatch(a.Prog)) c.Observe("path", a.Prog, fi.CreationTimeUtc);
                        c.Observe("cmd", (a.Prog + " " + a.Args).Trim(), fi.CreationTimeUtc, taskItem);
                    }
                    bool ms = name.StartsWith(@"\Microsoft\", StringComparison.OrdinalIgnoreCase);
                    // hidden only if every action runs a trusted program (location + valid signature, not a LOLBin) with harmless arguments;
                    // older than the time window: any task name, else only \Microsoft\ tasks
                    // an unregistered COM handler runs nothing (a per-user registration would have been found first)
                    bool Unregistered((string Prog, string Line, List<string> Fl, string Path, string Status, string Args) a) => a.Prog.Length == 0 && a.Path.EndsWith("(not registered)");
                    bool allTrusted = acts.Count > 0 && acts.All(a => Unregistered(a)
                                                                     || (a.Prog.Length > 0 && Trusted(a.Prog, a.Args) && Rules.Strong(a.Fl).Count == 0 && !a.Fl.Contains(ComHijackFlag)));
                    if (Rules.Whitelist && allTrusted && (ms || fi.CreationTimeUtc < c.Since || acts.All(Unregistered))) { hiddenTasks.Add(name); continue; }
                    // Windows' own tasks whose program a feature update removed (normal on 24H2 and later): by exact name and program
                    if (Rules.Whitelist && StaleTasks.TryGetValue(name, out var staleExe) && acts.Count == 1
                        && acts[0].Prog.Equals(Path.Combine(c.WinDir, "System32", staleExe), StringComparison.OrdinalIgnoreCase) && !File.Exists(acts[0].Prog))
                    { hiddenTasks.Add(name); staleTasks++; continue; }
                    // Windows' own tasks that run PowerShell with one of its scripts (SMB1 removal): by exact name and script path in
                    // System32 (only TrustedInstaller writes there; the script may be gone once SMB1 is removed), the arguments around
                    // it only switches
                    if (Rules.Whitelist && Whitelist.ScriptTasks.TryGetValue(name, out var script) && acts.Count == 1
                        && acts[0].Prog.Equals(Path.Combine(c.WinDir, @"System32\WindowsPowerShell\v1.0\powershell.exe"), StringComparison.OrdinalIgnoreCase)
                        && c.SignedOk(acts[0].Prog) && ScriptTaskArgs(acts[0].Args, script)
                        && Environment.ExpandEnvironmentVariables(script).StartsWith(Path.Combine(c.WinDir, "System32") + "\\", StringComparison.OrdinalIgnoreCase))
                    { hiddenTasks.Add(name); scriptTasks++; continue; }
                    // tasks of well-known publishers (Lenovo, Google's updater, ...): every action a program validly signed by one, in
                    // Windows / Program Files or the publisher's ProgramData folder, with harmless arguments and no side-loaded DLL
                    if (Rules.Whitelist && acts.Count > 0 && PublisherTask(acts.Select(a => (a.Prog, a.Args, a.Fl)).ToList()) is string pub)
                    { hiddenTasks.Add(name); publisherTasks[pub] = (publisherTasks.TryGetValue(pub, out var pn) ? pn : 0) + 1; continue; }
                    var author = Native.IndirectString(x.SelectSingleNode("//t:RegistrationInfo/t:Author", ns)?.InnerText);   // a resource reference ("$(@...usosvc.dll,-103)") as its text
                    var hidden = x.SelectSingleNode("//t:Settings/t:Hidden", ns)?.InnerText == "true";
                    var first = acts.FirstOrDefault();
                    var changed = (fi.LastWriteTimeUtc - fi.CreationTimeUtc).TotalMinutes > 2;
                    // the first action on program: / arguments: lines (the line itself would get too long)
                    var more = new List<string> { "program: " + Log.Item(first.Path ?? "(no action)", first.Status) };
                    if (!string.IsNullOrEmpty(first.Args)) more.Add("arguments: " + first.Args);
                    more.AddRange(acts.Skip(1).Select(a => "action: " + Log.Item(a.Path, a.Status, a.Args.Length > 0 ? "arguments " + a.Args : null, Rules.FlagCol(a.Fl))));
                    // Tarrask: the SD value of its Tree key deleted, so Task Scheduler and schtasks do not show it (the file is still here)
                    string ghost = tree.TryGetValue(name, out var tk) && !tk.Sd && acts.Any(a => GhostRuns(a.Prog, a.Args, a.Fl))
                                   ? TaskCache.Hidden(true, false) : null;
                    var info = string.Join(", ", new[] { hidden ? "hidden" : null, string.IsNullOrEmpty(author) ? null : "author " + author, ghost }.Where(v => v != null));
                    if (info.Length > 0) more.Add("info: " + info);
                    foreach (var a in acts) more.AddRange(Modules(a.Prog).Select(m => "module: " + m));
                    // the task's flags: those of every action (a second action can be the one that downloads code); a program that is
                    // not trusted and not validly signed: !unsigned; a hidden task (not Windows') that runs one not trusted: !hidden-task
                    var taskFl = acts.SelectMany(a => a.Fl).Distinct().ToList();
                    if (ghost != null) { taskFl.Add(TaskCache.GhostFlag); Why.Add(name, TaskCache.GhostFlag, ghost); }
                    // posing as Windows' own: under \Microsoft\ or by "Microsoft Corporation", but a program without a valid signature
                    if (PosesAsWindows(name, author) && acts.Any(a => a.Prog.Length > 0 && Ctx.BadSig(a.Status)))
                    {
                        taskFl.Add(FakeWindowsTaskFlag);
                        Why.Add(name, FakeWindowsTaskFlag, FakeWindowsTaskReason);
                    }
                    if (acts.Any(a => a.Prog.Length > 0 && !Trusted(a.Prog) && Ctx.Unverified(a.Prog, a.Line)) && !taskFl.Contains("!unsigned")) taskFl.Add("!unsigned");
                    foreach (var a in acts.Where(a => Ctx.LockedDrop(a.Prog, a.Line)))
                    {
                        Why.Add(name, "!unsigned", Ctx.LockedReason(a.Line));
                        Why.Add(a.Prog, "!unsigned", Ctx.LockedReason(a.Line));
                    }
                    if (hidden && !ms && acts.Any(a => a.Prog.Length > 0 && !Trusted(a.Prog)))
                    {
                        if (!taskFl.Contains(HiddenTaskFlag)) taskFl.Add(HiddenTaskFlag);
                        Why.Add(name, HiddenTaskFlag, "task set to hidden, runs a program that is not trusted");
                    }
                    var strongFl = Rules.Strong(taskFl);
                    // late whitelist: a task (not hidden) whose every action starts a per-user app (updaters: OneDrive, Zoom, ...)
                    string taskAggr = Aggr.On && !hidden && acts.Count > 0 && taskFl.Count == 0 && !more.Any(m => m.StartsWith("module: ", StringComparison.Ordinal))
                                      && acts.All(a => AggrProgram(c, a.Prog, a.Args, a.Fl, 0)) ? AggrUserApp : null;
                    trows.Add((fi.CreationTimeUtc, new[] { Log.T(fi.CreationTimeUtc), "task", changed ? Log.T(fi.LastWriteTimeUtc) : "-", Rules.FlagCol(taskFl),
                                                           Rules.Fix(name) }, more, taskAggr));
                    // the events without the task's flags: its SUMMARY line is the finding below (one line, not two)
                    if (first.Prog != null && Rules.DrivePath.IsMatch(first.Prog))
                    {
                        c.Event(fi.CreationTimeUtc, "TSK", first.Prog, $"task {name} created");
                        if (changed) c.Event(fi.LastWriteTimeUtc, "TSK", first.Prog, $"task {name} changed");
                    }
                    else
                    {
                        c.Event(fi.CreationTimeUtc, "TSK", null, text: $"task {Rules.Fix(name)} created: {Util.Clip(first.Line ?? "", 120)}");
                        if (changed) c.Event(fi.LastWriteTimeUtc, "TSK", null, text: $"task {Rules.Fix(name)} changed");
                    }
                    if (strongFl.Count > 0 || acts.Any(a => a.Prog.Length > 0 && !Trusted(a.Prog) && Ctx.Unverified(a.Prog, a.Line)) || (hidden && !ms && acts.Any(a => a.Prog.Length > 0 && !Trusted(a.Prog))))
                        // "task \X: program [status] => arguments ..." like every item line (up to 0.8.0 the arguments came after a double blank)
                        c.Find(fi.CreationTimeUtc, $"task {Rules.Fix(name)}{(hidden ? " (hidden)" : "")}: {Log.Item(first.Path ?? "(no action)", first.Status)}",
                               string.IsNullOrEmpty(first.Args) ? null : "arguments " + first.Args, taskFl);   // time = task file created
                }
                catch (UnauthorizedAccessException) when (Rules.Whitelist && LockedTasks.Contains(f.Substring(root.Length))) { lockedTasks++; }
                catch (Exception e) { c.Err.Add("Task " + f + ": " + e.Message); }
            }
            foreach (var kv in tree.Where(kv => !fileNames.Contains(kv.Key)))
                try { RegistryOnlyTask(kv.Key, kv.Value.Id, kv.Value.Sd, kv.Value.T, trows); }
                catch (Exception e) { c.Err.Add("TaskCache " + kv.Key + ": " + e.Message); }
            var notes = new List<string>();
            if (publisherTasks.Count > 0)
                notes.Add($"{Util.Plural(publisherTasks.Values.Sum(), "task", "tasks")} of well-known publishers, validly signed (" +
                          string.Join(", ", publisherTasks.OrderByDescending(kv => kv.Value).Select(kv => $"{kv.Key} {kv.Value}")) + ")");
            if (scriptTasks > 0) notes.Add($"{Util.Plural(scriptTasks, "Windows task", "Windows tasks")} that run PowerShell with a script in System32 (SMB\\UninstallSMB1*)");
            if (staleTasks > 0) notes.Add($"{Util.Plural(staleTasks, "Windows task", "Windows tasks")} whose program a Windows update removed (Location\\Notifications, USO_UxBroker)");
            if (lockedTasks > 0) notes.Add($"{Util.Plural(lockedTasks, "Windows task", "Windows tasks")} only SYSTEM can read (Pwdless\\IntelligentPwdlessTask)");
            if (registryOnlyTrusted > 0) notes.Add($"{Util.Plural(registryOnlyTrusted, "task", "tasks")} only in the registry (no task file) that run trusted programs, programs that are gone, or nothing");
            if (windowsLeftovers > 0) notes.Add($"{Util.Plural(windowsLeftovers, "leftover", "leftovers")} of removed \\Microsoft\\ tasks older than the time window (a name in the registry, no task data: Windows upgrades leave them)");
            if (notes.Count > 0) c.Out.Comment("Hidden: " + string.Join("; ", notes) + "; -nowhitelist lists them.");
            foreach (var r in trows.OrderBy(r => r.T))
            {
                tt.Add(r.F);
                tt.Aggr(r.Aggr);
                foreach (var m in r.More) { int i = m.IndexOf(": "); tt.More(m.Substring(0, i), m.Substring(i + 2)); }
            }
            tt.WriteTo(c.Out);

            // Task Scheduler log: registered / updated / deleted (deleted tasks are only here)
            var ev = Ev.Query("Microsoft-Windows-TaskScheduler/Operational", Ev.Ids(106, 140, 141), c.Since, 3000, c.Err);
            ev.Reverse();   // the newest are read (up to the limit), listed oldest first
            var shown = ev.Where(e => !(Rules.Whitelist && hiddenTasks.Contains(Ev.P(e, 0)))).ToList();   // deleted tasks are always shown
            if (shown.Count > 0)
            {
                c.Out.Sub("Task Scheduler events (registered, updated, deleted)");
                var tet = new Table("@time", "[kind", "[event", "=change", "*task", "by");
                foreach (var e in shown)
                {
                    var t = e.TimeCreated?.ToUniversalTime();
                    var what = e.Id == 106 ? "registered" : e.Id == 140 ? "updated" : "DELETED";
                    var text = $"task {Rules.Fix(Ev.P(e, 0))} {what}{(Ev.P(e, 1).Length > 0 ? " by " + Ev.P(e, 1) : "")}";
                    tet.Add(Log.T(t), "task", e.Id.ToString(), what, Rules.Fix(Ev.P(e, 0)), Ev.P(e, 1));
                    c.Observe("task", Ev.P(e, 0), t, text);
                    c.Event(t, "TSK", null, text: text);
                    if (e.Id == 141) c.Find(t, text, null, Rules.InfoFlag(TaskCache.DeletedFlag));
                }
                tet.WriteTo(c.Out);
            }
            foreach (var e in ev) e.Dispose();
        }

        int registryOnlyTrusted, windowsLeftovers;

        /// <summary>
        /// An action that makes a hidden or registry-only task !ghost-task: a program on disk that is not trusted, or one with a strong flag
        /// (a LOLBin that runs code) or a hijacked COM handler. A program that is gone runs nothing: an app's leftover, counted.
        /// </summary>
        bool GhostRuns(string prog, string args, List<string> fl)
        {
            if (string.IsNullOrEmpty(prog)) return false;
            bool onDisk;
            try { onDisk = File.Exists(c.RealCase(prog)); } catch { onDisk = false; }
            return onDisk && (!Trusted(prog, args) || Rules.Strong(fl).Count > 0 || fl.Contains(ComHijackFlag));
        }

        /// <summary>Every task in TaskCache\Tree (a key with an Id): its name ("\x\y"), Id, whether it has an SD value, key write time.</summary>
        Dictionary<string, (string Id, bool Sd, DateTime? T)> TreeTasks()
        {
            var res = new Dictionary<string, (string Id, bool Sd, DateTime? T)>(Util.IC);
            void Walk(RegistryKey k, string name, int depth)
            {
                foreach (var sub in k.GetSubKeyNames())
                    try
                    {
                        using (var s = k.OpenSubKey(sub))
                        {
                            if (s == null) continue;
                            var n = name + "\\" + sub;
                            if (s.GetValue("Id") is string id && id.Length > 0) res[n] = (id, s.GetValue("SD") != null, Native.LastWrite(s));
                            if (depth < 12 && s.SubKeyCount > 0) Walk(s, n, depth + 1);
                        }
                    }
                    catch (Exception e) when (e is System.Security.SecurityException || e is UnauthorizedAccessException) { }
            }
            try { using (var k = Registry.LocalMachine.OpenSubKey(TaskCache.TreePath)) if (k != null) Walk(k, "", 0); }
            catch (Exception e) { c.Err.Add("TaskCache: " + e.Message); }
            return res;
        }

        /// <summary>
        /// A task the Task Scheduler has registered (TaskCache) without a file in System32\Tasks: what its Actions value runs. One that
        /// runs a program that is not trusted is !ghost-task; one that runs trusted programs, gone programs or nothing is counted. A name
        /// without its task data (Tasks\{Id}) is a removed task's leftover: listed with the context flag !task-leftover outside
        /// \Microsoft\ or when written in the time window (TaskCache.ListLeftover), else counted.
        /// </summary>
        void RegistryOnlyTask(string name, string id, bool sd, DateTime? t, List<(DateTime T, string[] F, List<string> More, string Aggr)> trows)
        {
            byte[] blob; bool hasData;
            using (var k = Registry.LocalMachine.OpenSubKey(TaskCache.TasksPath + "\\" + id)) { hasData = k != null; blob = k?.GetValue("Actions") as byte[]; }
            if (TaskCache.ListLeftover(name, hasData, t, c.Since) is bool list)
            {
                // Autodetect still sees the name: an empty leftover of a known family's task is known malware
                c.Observe("task", name, t, $"task {Rules.Fix(name)} (leftover in the registry, no task data)");
                if (Rules.Whitelist && !list) { hiddenTasks.Add(name); windowsLeftovers++; return; }
                var lfl = Rules.InfoFlag(TaskCache.LeftoverFlag);
                trows.Add((t ?? DateTime.MinValue, new[] { Log.T(t), "task", "-", Rules.FlagCol(lfl), Rules.Fix(name) },
                           new List<string> { "info: a removed task left its name behind (no task file, no task data: it cannot run); time = registry key written" }, null));
                c.Event(t, "TSK", null, text: $"task {Rules.Fix(name)} registered (now a leftover in the registry, no task data)");
                c.Find(t, $"task {Rules.Fix(name)}: leftover in the registry (no task file, no task data)", null, lfl);
                return;
            }
            var acts = new List<(string Prog, string Line, List<string> Fl, string Path, string Status, string Args)>();
            foreach (var a in TaskCache.ParseActions(blob))
            {
                if (a.Clsid != null)
                {
                    var (dll, where) = ComServer(a.Clsid);
                    if (dll == null) continue;   // an unregistered COM handler runs nothing
                    var cf = ProgF(dll, out var cprog, out var cfl, LoadsDll);
                    if (where != "HKLM") { cfl.Add(ComHijackFlag); Why.Add(cprog, ComHijackFlag, ComHijackReason(a.Clsid, where)); }
                    acts.Add((cprog, Log.Item(cf.Path, cf.Status), cfl, cf.Path + " (COM handler, " + where + ")", cf.Status, ""));
                    continue;
                }
                var pf = ProgF(a.Command, out var prog, out var fl, LoadsProgram);
                if ((Rules.Lol.IsMatch(prog) || Rules.Interpreter.IsMatch(prog)) && Rules.ArgsRunCode(a.Args) && !fl.Contains("!suspicious")) fl.Add("!suspicious");
                if (Rules.Miner(prog, a.Args) && !fl.Contains(Rules.MinerFlag)) fl.Add(Rules.MinerFlag);
                acts.Add((prog, Log.Item(pf.Path, pf.Status) + (a.Args.Length > 0 ? "  " + Rules.Fix(a.Args) : ""), fl, pf.Path, pf.Status, Rules.Fix(a.Args)));
            }
            var taskItem = $"task {Rules.Fix(name)}: {(acts.Count > 0 ? acts[0].Line : "(no action)")}";
            c.Observe("task", name, t, taskItem);
            foreach (var a in acts)
            {
                if (Rules.DrivePath.IsMatch(a.Prog)) c.Observe("path", a.Prog, t);
                c.Observe("cmd", (a.Prog + " " + a.Args).Trim(), t, taskItem);
            }
            bool untrusted = acts.Any(a => GhostRuns(a.Prog, a.Args, a.Fl));
            if (Rules.Whitelist && !untrusted) { hiddenTasks.Add(name); registryOnlyTrusted++; return; }
            var first = acts.FirstOrDefault();
            var more = new List<string> { "program: " + Log.Item(first.Path ?? "(no action)", first.Status) };
            if (!string.IsNullOrEmpty(first.Args)) more.Add("arguments: " + first.Args);
            more.AddRange(acts.Skip(1).Select(a => "action: " + Log.Item(a.Path, a.Status, a.Args.Length > 0 ? "arguments " + a.Args : null, Rules.FlagCol(a.Fl))));
            more.Add("info: " + TaskCache.Hidden(false, sd) + "; time = registry key written");
            var taskFl = acts.SelectMany(a => a.Fl).Distinct().ToList();
            if (acts.Any(a => a.Prog.Length > 0 && !Trusted(a.Prog) && Ctx.Unverified(a.Prog, a.Line)) && !taskFl.Contains("!unsigned")) taskFl.Add("!unsigned");
            if (untrusted) { taskFl.Add(TaskCache.GhostFlag); Why.Add(name, TaskCache.GhostFlag, TaskCache.Hidden(false, sd)); }
            trows.Add((t ?? DateTime.MinValue, new[] { Log.T(t), "task", "-", Rules.FlagCol(taskFl), Rules.Fix(name) }, more, null));
            if (first.Prog != null && Rules.DrivePath.IsMatch(first.Prog)) c.Event(t, "TSK", first.Prog, $"task {name} registered (only in the registry)");
            else c.Event(t, "TSK", null, text: $"task {Rules.Fix(name)} registered (only in the registry)");
            if (untrusted)
                c.Find(t, $"task {Rules.Fix(name)} (only in the registry): {Log.Item(first.Path ?? "(no action)", first.Status)}",
                       string.IsNullOrEmpty(first.Args) ? null : "arguments " + first.Args, taskFl);
        }

        void Startup()
        {
            c.Out.Sub("Startup folders (all items)", "time = item created; target: what a shortcut starts");
            var stt = new Table("@time", "[kind", "!status", "<flags", "*item");
            var dirs = new List<string> { Path.Combine(Ctx.Env("ProgramData") ?? "", @"Microsoft\Windows\Start Menu\Programs\Startup") };
            dirs.AddRange(c.Profiles.Select(p => Path.Combine(p.Path, @"AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup")));
            bool any = false;
            foreach (var d in dirs.Where(Directory.Exists))
            {
                foreach (var f in new DirectoryInfo(d).GetFiles().Where(f => !f.Name.Equals("desktop.ini", StringComparison.OrdinalIgnoreCase)))
                {
                    any = true;
                    var line = c.File(f.FullName) + Rules.FlagText(Rules.Flags(f.FullName));
                    string target = null;
                    if (f.Extension.Equals(".lnk", StringComparison.OrdinalIgnoreCase))
                        try { var l = Lnk.Parse(c.ReadLocked(f.FullName)); if (l?.Target != null) target = (l.Target.Contains(" ") ? "\"" + l.Target + "\"" : l.Target) + (string.IsNullOrEmpty(l.Args) ? "" : " " + l.Args); } catch { }
                    var sf = c.F(f.FullName);
                    stt.Add(Log.T(f.CreationTimeUtc), "startup", sf.Status, Rules.FlagCol(Rules.Flags(f.FullName)), sf.Path);
                    c.Observe("path", f.FullName, f.CreationTimeUtc);
                    if (target != null)
                    {
                        var pf = ProgF(target, out var prog, out var fl);
                        c.Observe("cmd", target, f.CreationTimeUtc, "Startup item " + line + " -> " + Log.Item(pf.Path, pf.Status));
                        if (Rules.DrivePath.IsMatch(prog ?? "")) { c.Observe("path", prog, f.CreationTimeUtc); c.Relate(f.FullName, prog); }
                        var ta = Cmd.Args(target);
                        stt.More("target", Log.Item(pf.Path, pf.Status, ta.Length > 0 ? "arguments " + Rules.Fix(ta) : null, Rules.FlagCol(fl)));
                        var mods = Modules(prog);
                        foreach (var m in mods) stt.More("module", m);
                        if (Aggr.On && Rules.Flags(f.FullName).Count == 0 && AggrProgram(c, prog, ta, fl, mods.Count)) stt.Aggr(AggrUserApp);
                        if (Rules.Strong(fl).Count > 0 || fl.Contains("!lolbin"))
                        {
                            // a shortcut that starts a Windows tool (mshta, rundll32, ...): at least context, when nothing else flags it
                            var stFl = Rules.Flags(f.FullName).Concat(fl).ToList();
                            if (Rules.Strong(stFl).Count == 0) stFl.Add("!startup-item");
                            c.Find(f.CreationTimeUtc, "Startup item " + c.File(f.FullName) + " -> " + c.File(prog), FindingDetails(Rules.Fix(ta), false, null), stFl);
                        }
                    }
                    else if (!f.Extension.Equals(".lnk", StringComparison.OrdinalIgnoreCase))
                    {
                        // a program or script right in a Startup folder runs at every sign-in
                        var sfl = Rules.Flags(f.FullName);
                        if (Rules.ProgramFile(f.FullName) && !sfl.Contains("!suspicious")) sfl.Add("!suspicious");
                        if (Rules.Strong(sfl).Count == 0) sfl.Add("!startup-item");   // a document or data file: context
                        c.Find(f.CreationTimeUtc, "Startup folder file (not a shortcut): " + c.File(f.FullName), null, sfl);
                    }
                    c.Event(f.CreationTimeUtc, "STA", f.FullName, target != null ? "-> " + target : null);
                }
            }
            stt.WriteTo(c.Out);
        }

        /// <summary>DLL of a COM class: per-user registration first (it wins), then the machine one. (dll, "HKLM" or "HKU user")</summary>
        (string Dll, string Where) ComServer(string clsid)
        {
            foreach (var h in c.Hives)
                try
                {
                    using (var k = h.Root.OpenSubKey(@"Software\Classes\CLSID\" + clsid + @"\InprocServer32"))
                    { var v = Convert.ToString(k?.GetValue("")); if (!string.IsNullOrEmpty(v)) return (Environment.ExpandEnvironmentVariables(v), "HKU " + h.User + " (per-user)"); }
                }
                catch { }
            try
            {
                using (var k = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Classes\CLSID\" + clsid + @"\InprocServer32"))
                { var v = Convert.ToString(k?.GetValue("")); if (!string.IsNullOrEmpty(v)) return (Environment.ExpandEnvironmentVariables(v), "HKLM"); }
            }
            catch { }
            return (null, null);
        }

        void Wmi()
        {
            c.Out.Sub("WMI event subscriptions (no times stored), except Windows' own");
            var defaults = new HashSet<string>(new[] { "SCM Event Log Consumer", "SCM Event Log Filter", "BVTFilter", "BVTConsumer" }, Util.IC);
            try
            {
                var scope = new ManagementScope(@"\\.\root\subscription"); scope.Connect();
                var filters = new Dictionary<string, string>(Util.IC);
                using (var s = new ManagementObjectSearcher(scope, new ObjectQuery("SELECT * FROM __EventFilter")))
                    foreach (ManagementObject o in s.Get()) filters[Convert.ToString(o["__RELPATH"])] = Convert.ToString(o["Query"]);
                var consumers = new Dictionary<string, string>(Util.IC);
                using (var s = new ManagementObjectSearcher(scope, new ObjectQuery("SELECT * FROM __EventConsumer")))
                    foreach (ManagementObject o in s.Get())
                    {
                        var cls = Convert.ToString(o["__CLASS"]);
                        string what = cls == "CommandLineEventConsumer" ? "runs " + (Convert.ToString(o["CommandLineTemplate"]) is string t && t.Length > 0 ? t : Convert.ToString(o["ExecutablePath"]))
                                    : cls == "ActiveScriptEventConsumer" ? "script " + (Convert.ToString(o["ScriptFileName"]) is string f && f.Length > 0 ? f : Util.Clip(Convert.ToString(o["ScriptText"]), 120))
                                    : cls;
                        consumers[Convert.ToString(o["__RELPATH"])] = Rules.Fix(Util.Clip(what, 200));
                    }
                var wt = new Table("[kind", "*filter", ">consumer", "consumer action", "filter query");
                using (var s = new ManagementObjectSearcher(scope, new ObjectQuery("SELECT * FROM __FilterToConsumerBinding")))
                    foreach (ManagementObject o in s.Get())
                    {
                        var fr = Convert.ToString(o["Filter"]); var cr = Convert.ToString(o["Consumer"]);
                        string Nm(string r) { var m = Regex.Match(r ?? "", @"Name=""([^""]*)"""); return m.Success ? m.Groups[1].Value : r; }
                        var fq = filters.FirstOrDefault(kv => fr != null && fr.EndsWith(kv.Key, StringComparison.OrdinalIgnoreCase)).Value;
                        var cw = consumers.FirstOrDefault(kv => cr != null && cr.EndsWith(kv.Key, StringComparison.OrdinalIgnoreCase)).Value ?? "";
                        // Windows' own subscriptions: the names AND what the consumer does must match (malware reuses the names)
                        bool own = defaults.Contains(Nm(fr)) && defaults.Contains(Nm(cr)) &&
                                   (cw == "NTEventLogEventConsumer" || Regex.IsMatch(cw, @"^runs cscript KernCap\.vbs$", Util.RX));
                        c.Observe("cmd", cw, null, $"WMI subscription {Nm(fr)} -> {Nm(cr)}: {cw}");
                        if (Rules.Whitelist && own) continue;
                        wt.Add("wmi", Nm(fr), Nm(cr), cw, fq);
                        c.Find(null, $"WMI subscription {Nm(fr)} -> {Nm(cr)}", cw, new List<string> { "!suspicious" });   // runs code on an event
                    }
                wt.WriteTo(c.Out);
            }
            catch (Exception e) { c.Out.None("cannot read WMI: " + e.Message); }
        }
    }
}
