using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Management;
using System.Text.RegularExpressions;

namespace Spor.Modules
{
    /// <summary>
    /// Programs running now: from user-writable folders, unsigned, a LOLBin or interpreter with suspicious arguments, or with an unsigned
    /// module from outside Windows and Program Files loaded (side-loading, DLLs injected from disk). With the parent chain and command line.
    /// Prefetch and BAM can miss a running program (Prefetch off or not written yet; BAM is written late). Spor only reads the process list.
    /// </summary>
    class Processes : IModule
    {
        public string Id => "processes";
        public string Name => "RUNNING PROCESSES";
        public string Description => "programs running now from user-writable folders, unsigned, or with unsigned modules";

        internal sealed class Proc
        {
            public int Pid, Ppid = -1;
            public string Name, Path, CommandLine;
            public DateTime? Created;
            public string Leaf => !string.IsNullOrEmpty(Path) ? Util.Leaf(Path) : Name ?? "?";
        }

        Ctx c;

        /// <summary>Chromium-based browsers, which start an extension's native-messaging host through cmd.exe.</summary>
        static readonly Regex Browser = new Regex(@"\\(chrome|msedge|brave|vivaldi|opera|chromium)\.exe$", Util.RX);
        static readonly Regex NativeMessaging = new Regex(
            @"^/d /s /c """"([a-z]:[\\/][^""]+\.exe)"" chrome-extension://[a-p]{32}/( --parent-window=\d+)?"" < \\\\\.\\pipe\\chrome\.nativeMessaging\.in\.[0-9a-f]+ > \\\\\.\\pipe\\chrome\.nativeMessaging\.out\.[0-9a-f]+$",
            Util.RX);

        /// <summary>
        /// (pure) The host program when this is cmd.exe as a Chromium browser starts an extension's native-messaging host, else null:
        /// cmd.exe /d /s /c ""C:\x\host.exe" chrome-extension://ID/ --parent-window=0" &lt; \\.\pipe\chrome.nativeMessaging.in.N &gt; \\.\pipe\chrome.nativeMessaging.out.N
        /// </summary>
        internal static string NativeMessagingHost(string program, string commandLine)
        {
            if (program == null || !program.EndsWith(@"\cmd.exe", StringComparison.OrdinalIgnoreCase)) return null;
            var m = NativeMessaging.Match(Cmd.Args(Util.Clip(commandLine)).Trim());
            // Chrome writes the host's path as its manifest has it: "C:/Users/x/.../wenativehost.exe" (Free Download Manager)
            return m.Success ? m.Groups[1].Value.Replace('/', '\\') : null;
        }

        static readonly Regex ElectronChild = new Regex(@"\s--type=(renderer|gpu-process|utility|crashpad-handler|broker)\b", Util.RX);

        public void Execute(Ctx ctx)
        {
            c = ctx;
            var procs = Snapshot(out bool wmi);
            var byPid = procs.GroupBy(p => p.Pid).ToDictionary(g => g.Key, g => g.First());
            int self = Process.GetCurrentProcess().Id;
            int checkedCount = 0, noAccess = 0, nativeHosts = 0;
            var hidden = new Dictionary<string, int>(Util.IC);
            var t = new Table("@started", "[pid", "*program", "!status", "=parent", "command line", "arguments", "<flags");
            // the programs and their modules outside trusted locations: their signatures on several threads first (Signature.Prewarm),
            // the loop below then finds them checked
            var modules = new Dictionary<int, List<string>>();
            var toCheck = new List<string>();
            foreach (var p in procs)
            {
                if (p.Pid == self || p.Pid <= 4 || string.IsNullOrEmpty(p.Path) || !Rules.DrivePath.IsMatch(p.Path)) continue;
                toCheck.Add(c.RealCase(c.Long(p.Path)));
                if (modules.ContainsKey(p.Pid)) continue;
                var ms = modules[p.Pid] = Native.ProcessModules(p.Pid);
                if (ms != null) toCheck.AddRange(ms.Skip(1).Select(m => c.RealCase(c.Long(m))).Where(m => Rules.DrivePath.IsMatch(m) && !Rules.InTrustedLocation(m)));
            }
            Signature.Prewarm(toCheck);
            foreach (var p in procs.OrderBy(p => p.Created ?? DateTime.MaxValue).ThenBy(p => p.Pid))
            {
                if (p.Pid == self || p.Pid <= 4 || string.IsNullOrEmpty(p.Path) || !Rules.DrivePath.IsMatch(p.Path)) continue;
                checkedCount++;
                var path = c.RealCase(c.Long(p.Path));
                bool outside = !Rules.InTrustedLocation(path);
                // a program under a data file's name (XMRig started as x986519.dat): its signature decides, not its name; no flag
                // (Inno Setup runs its setup.tmp from Temp)
                c.AsCode(path);
                bool signedOk = c.SignedOk(path);
                bool argsBad = (Rules.Lol.IsMatch(path) || Rules.Interpreter.IsMatch(path)) && Rules.ArgsSuspicious(Cmd.Args(p.CommandLine));
                modules.TryGetValue(p.Pid, out var mods);
                // unsigned modules from outside Windows and Program Files (the first module is the program itself), and unsigned DLLs
                // under a data file's name wherever they are (svchost.exe running DIRTYBULK's ServiceDll System32\x123456.dat)
                var disguised = new HashSet<string>(Util.IC);
                bool ModuleToCheck(string m)
                {
                    if (!Rules.DrivePath.IsMatch(m)) return false;
                    if (Rules.DataExt.IsMatch(m)) { if (!c.AsCode(m)) return false; disguised.Add(m); return true; }   // AsCode: on disk
                    return !Rules.InTrustedLocation(m) && Signature.Applies(m) && File.Exists(m);
                }
                var badMods = (mods ?? new List<string>()).Skip(1).Select(m => c.RealCase(c.Long(m))).Distinct(Util.IC)
                    .Where(m => ModuleToCheck(m) && !c.SignedOk(m)).ToList();
                c.Observe("path", path, p.Created);
                c.Observe("cmd", p.CommandLine, p.Created, $"running process {path} (pid {p.Pid}), command line {Rules.Fix(Util.Clip(p.CommandLine))}");
                foreach (var m in badMods) c.Observe("path", m, p.Created);
                var chain = Chain(p, byPid);
                if (chain.Count > 0 && chain[0].Proc != null && !string.IsNullOrEmpty(chain[0].Proc.Path))   // the direct parent only
                    c.Launches.Add((c.RealCase(c.Long(chain[0].Proc.Path)), path, p.CommandLine, p.Created));
                var extra = new List<string>();   // flags besides the name flags (Rules.Flags), which the timeline adds itself
                if (chain.Any(a => a.Proc != null && Rules.ProxyExec(a.Proc.Path ?? a.Proc.Name, a.Proc.CommandLine, path))) extra.Add("!proxy-exec");
                if (Names.RenamedDetail(c, path) != null) extra.Add(Names.RenamedFlag);
                // not cmd /c "<a program validly signed by a well-known publisher>" (Lenovo's LSB.exe updater), not the cmd.exe a browser
                // starts an extension's native-messaging host with (its exact shape; the host is a process of its own)
                if ((Rules.Lol.IsMatch(path) || Rules.Interpreter.IsMatch(path)) && Rules.ArgsRunCode(Cmd.Args(p.CommandLine))
                    && NativeMessagingHost(path, p.CommandLine) == null
                    && !(Util.Leaf(path).Equals("cmd.exe", StringComparison.OrdinalIgnoreCase)
                         && Rules.CmdStarts(Cmd.Args(p.CommandLine)) is string started && c.ByTrustedSigner(started))) extra.Add("!suspicious");
                if (Rules.HeadlessDebug(path, p.CommandLine) && !extra.Contains("!suspicious")) extra.Add("!suspicious");   // a browser run by another program
                if (Rules.InjectionHostArgs(path, p.CommandLine)) extra.Add(Rules.InjectionHostFlag);   // calc.exe tunnel --url ..., charmap.exe --wd
                if (Rules.InterpreterOutside(path, c.WinDir, Rules.HasUninstaller))
                {
                    extra.Add(Rules.InterpreterOutsideFlag);
                    c.MarkPath(path, Rules.InterpreterOutsideFlag);   // its other timeline lines (SRUM, PCA, network) too
                    Why.Add(path, Rules.InterpreterOutsideFlag, Rules.InterpreterOutsideReason);
                }
                if (c.PosesAs(path) != null) extra.Add(Rules.PosesAsFlag);   // RuntimeBroker.exe in C:\Recovery\OEM, islass.exe by "Micronsoft"
                if (Rules.Miner(path, p.CommandLine)) extra.Add(Rules.MinerFlag);   // --algo ... --url stratum://...
                var hits = Sideload.For(c, path, named: true);
                var flags = Rules.Flags(path).Concat(extra).Distinct().ToList();
                if (!(outside || !signedOk || argsBad || badMods.Count > 0 || hits.Count > 0 || Rules.Strong(flags).Count > 0)) continue;
                // whitelist: a browser extension's native-messaging host, which Chrome / Edge / Brave start through cmd.exe, validly
                // signed by a well-known publisher in Windows / Program Files (Malwarebytes' mbambgnativemsg.exe): counted, not listed
                if (Rules.Whitelist && signedOk && badMods.Count == 0 && hits.Count == 0 && Rules.Strong(flags).Count == 0
                    && NativeMessagingHost(path, p.CommandLine) is string host && chain.Count > 0 && chain[0].Proc != null
                    && Browser.IsMatch(chain[0].Proc.Path ?? "\\" + chain[0].Proc.Name) && Rules.InTrustedLocation(host) && c.SignedOk(host)
                    && Rules.TrustedSigners.Contains((Signature.Check(host).Signer ?? "").Replace(" (catalog)", "")))
                {
                    nativeHosts++;
                    continue;
                }
                // whitelist: a program installed per user (outside Windows and Program Files, not in a drop location or random-named folder), validly signed by a
                // well-known publisher, with nothing else to say: counted, not listed
                if (Rules.Whitelist && signedOk && !argsBad && badMods.Count == 0 && hits.Count == 0 && flags.All(x => x == "!lolbin")
                    && !Rules.DropLocation(path) && !Names.RandomFolder(path) && !Rules.Interpreter.IsMatch(path))
                {
                    var who = (Signature.Check(path).Signer ?? "").Replace(" (catalog)", "");
                    if (Rules.TrustedSigners.Contains(who)) { hidden[who] = (hidden.TryGetValue(who, out var n) ? n : 0) + 1; continue; }
                }
                var f = c.F(path);
                var (cl, args) = CommandOrArgs(new[] { p.Path, path }, Util.Clip(p.CommandLine));
                t.Add(Log.T(p.Created), p.Pid.ToString(), f.Path, f.Status, ChainText(chain, wmi, p.Created, c.ProcessStarts), Rules.Fix(cl), Rules.Fix(args), Rules.FlagCol(flags));
                // late whitelist: an app's own unsigned modules (plugins next to an unsigned program in its folder), an Electron
                // app's helper processes (the same program started by itself with --type=)
                bool plainApp = Aggr.On && flags.Count == 0 && hits.Count == 0 && !argsBad && !Rules.DropLocation(path) && !Names.RandomFolder(path)
                                && !Rules.Lol.IsMatch(path) && !Rules.Interpreter.IsMatch(path) && c.MarksOf(path).Count == 0;
                if (plainApp && badMods.Count == 0 && chain.Count > 0 && chain[0].Proc != null && ElectronChild.IsMatch(p.CommandLine ?? "")
                    && path.Equals(c.RealCase(c.Long(chain[0].Proc.Path ?? "")), StringComparison.OrdinalIgnoreCase))
                    t.Aggr("helper processes an app started from its own program (--type=)");
                foreach (var h in hits) { t.More("module", Sideload.ModuleLine(c, h)); Sideload.Events(c, h); }
                foreach (var m in badMods.Where(m => !hits.Any(h => h.Dll.Path.Equals(m, StringComparison.OrdinalIgnoreCase))))
                {
                    // an unsigned DLL under a data file's name: on the module line and in the SUMMARY, not on the process (svchost.exe
                    // itself is Windows')
                    if (disguised.Contains(m))
                    {
                        var df = c.F(m);
                        var why = $"a PE file named {Path.GetExtension(m)}, loaded as a module";
                        t.More("module", Log.Item(df.Path, df.Status, "loaded by " + Path.GetFileName(path) + "; " + why, Rules.DisguisedPeFlag));
                        c.MarkPath(m, Rules.DisguisedPeFlag);
                        Why.Add(m, Rules.DisguisedPeFlag, why);
                        c.Find(File.GetCreationTimeUtc(m), $"{Path.GetFileName(path)} (pid {p.Pid}) loaded {c.File(m)}", why, new List<string> { Rules.DisguisedPeFlag });
                        continue;
                    }
                    // a proxy of a Windows DLL, whatever loaded it (an unsigned host is no side-loading hit)
                    string proxy = null;
                    try { if (File.Exists(Path.Combine(c.WinDir, "System32", Path.GetFileName(m)))) proxy = Sideload.WindowsProxy(m, true, Pe.Read(m)); } catch { }
                    if (proxy != null)
                    {
                        var mf = c.F(m);
                        t.More("module", Log.Item(mf.Path, mf.Status, "loaded by " + Path.GetFileName(path) + "; " + proxy, Sideload.Flag));
                        c.MarkPath(m, Sideload.Flag);
                        c.Find(File.GetCreationTimeUtc(m), $"{Path.GetFileName(path)} (pid {p.Pid}) loaded {c.File(m)}", proxy, new List<string> { Sideload.Flag });
                        continue;
                    }
                    t.More("module", c.File(m), plainApp && m.StartsWith(Util.Folder(path) + "\\", StringComparison.OrdinalIgnoreCase) && Rules.Flags(m).Count == 0
                                                && c.MarksOf(m).Count == 0 ? "unsigned modules in the program's own folder" : null);
                }
                if (mods == null) { t.More("modules", "no access"); noAccess++; }
                var details = $"running, pid {p.Pid}" + (chain.Count > 0 && chain[0].Proc != null ? ", parent " + chain[0].Proc.Leaf : "");
                // why a Windows tool is !suspicious: its command line (the SUMMARY line has no other place for it)
                if (extra.Contains("!suspicious") && !string.IsNullOrEmpty(p.CommandLine)) details += "; command line " + Rules.Fix(Util.Clip(p.CommandLine));
                c.Event(p.Created, "PROC", path, details, extra.Count > 0 ? extra : null, pid: p.Pid);
                if (Rules.Strong(extra).Count > 0 && (!p.Created.HasValue || p.Created < c.Since))
                    c.Find(p.Created, $"running process {f.Path} (pid {p.Pid}), {ChainText(chain, wmi, p.Created, c.ProcessStarts)}", null, Rules.Strong(extra));
            }
            c.Out.Comment($"{checkedCount} processes checked" + (wmi ? "" : " (WMI not available: no parents and command lines)") +
                          (noAccess > 0 ? $"; {noAccess} listed ones without access to their modules (protected processes)" : "") + ".");
            c.Out.Comment("started = process start (UTC); parent = the parent chain, nearest first (exited = gone; \"was X\" from 4688/Sysmon);" +
                          " module: = an unsigned module from outside Windows and Program Files, or one named like data (.dat, .tmp, ...) anywhere.");
            if (hidden.Count > 0)
                c.Out.Comment($"Hidden: {hidden.Values.Sum()} programs installed per user, validly signed by well-known publishers (-nowhitelist lists them): " +
                              string.Join(", ", hidden.OrderByDescending(kv => kv.Value).Select(kv => $"{kv.Key} {kv.Value}")));
            if (nativeHosts > 0)
                c.Out.Comment($"Hidden: {Util.Plural(nativeHosts, "cmd.exe", "cmd.exe processes")} a browser started for an extension's native-messaging host, " +
                              "signed by a well-known publisher (-nowhitelist lists them).");
            t.WriteTo(c.Out);
        }

        /// <summary>
        /// (pure) (command line, arguments) for a process line, one of them null: the arguments alone when the command line starts with the
        /// program's own path (quoted or not, any case; it is the line's item already), both null when there are none; else the whole
        /// command line (another spelling of the path, "..\" in it, a different program).
        /// </summary>
        internal static (string CommandLine, string Arguments) CommandOrArgs(IEnumerable<string> programPaths, string cmd)
        {
            var s = (cmd ?? "").Trim();
            if (s.Length == 0) return (null, null);
            foreach (var p in programPaths.Where(p => !string.IsNullOrEmpty(p)))
            {
                string rest = null;
                if (s.StartsWith("\"" + p + "\"", StringComparison.OrdinalIgnoreCase)) rest = s.Substring(p.Length + 2);
                else if (s.StartsWith(p, StringComparison.OrdinalIgnoreCase) && (s.Length == p.Length || s[p.Length] == ' ')) rest = s.Substring(p.Length);
                if (rest == null || (rest.Length > 0 && rest[0] != ' ')) continue;
                rest = rest.Trim();
                return (null, rest.Length > 0 ? rest : null);
            }
            return (s, null);
        }

        /// <summary>The processes now: Win32_Process (with parents and command lines), else the bare process list.</summary>
        List<Proc> Snapshot(out bool wmi)
        {
            var res = new List<Proc>();
            wmi = true;
            try
            {
                using (var q = new ManagementObjectSearcher(@"\\.\root\cimv2", "SELECT ProcessId, ParentProcessId, Name, ExecutablePath, CommandLine, CreationDate FROM Win32_Process"))
                    foreach (ManagementObject o in q.Get())
                        using (o)
                        {
                            var p = new Proc
                            {
                                Pid = Convert.ToInt32(o["ProcessId"]), Ppid = Convert.ToInt32(o["ParentProcessId"]),
                                Name = o["Name"] as string, Path = o["ExecutablePath"] as string, CommandLine = o["CommandLine"] as string,
                            };
                            if (o["CreationDate"] is string cd) try { p.Created = ManagementDateTimeConverter.ToDateTime(cd).ToUniversalTime(); } catch { }
                            if (string.IsNullOrEmpty(p.Path) && p.Pid > 4) p.Path = Native.ProcessPath(p.Pid);
                            res.Add(p);
                        }
            }
            catch (Exception e) { c.Err.Add("Win32_Process: " + e.Message); res.Clear(); }
            if (res.Count > 0) return res;
            wmi = false;
            foreach (var pr in Process.GetProcesses())
                using (pr)
                {
                    var p = new Proc { Pid = pr.Id, Name = pr.ProcessName + ".exe", Path = pr.Id > 4 ? Native.ProcessPath(pr.Id) : null };
                    try { p.Created = pr.StartTime.ToUniversalTime(); } catch { }
                    res.Add(p);
                }
            return res;
        }

        /// <summary>
        /// The parents of a process, nearest first, up to depth levels. Proc null = exited: no such PID now, or the PID belongs to a
        /// process started after the child (Windows reuses PIDs).
        /// </summary>
        internal static List<(int Pid, Proc Proc)> Chain(Proc p, IDictionary<int, Proc> byPid, int depth = 4)
        {
            var res = new List<(int, Proc)>();
            var seen = new HashSet<int> { p.Pid };
            var cur = p;
            for (int i = 0; i < depth && cur.Ppid > 0; i++)
            {
                int pp = cur.Ppid;
                if (!seen.Add(pp)) break;
                byPid.TryGetValue(pp, out var parent);
                if (parent != null && parent.Created.HasValue && cur.Created.HasValue && parent.Created.Value > cur.Created.Value) parent = null;
                res.Add((pp, parent));
                if (parent == null) break;
                cur = parent;
            }
            return res;
        }

        /// <summary>
        /// "parent cmd.exe (4312) &lt; forfiles.exe (4100) &lt; pid 2200 (exited)". No status words in brackets (parsers).
        /// An exited parent is named ("pid 2200 (exited, was Setup.exe)") only from a 4688/Sysmon record of that PID (starts): the newest one
        /// that started before its child (started = the process's own start; Windows reuses PIDs). Never guessed from run times.
        /// </summary>
        internal static string ChainText(List<(int Pid, Proc Proc)> chain, bool known = true, DateTime? started = null,
                                         IList<(int Pid, DateTime T, string Image)> starts = null)
        {
            if (!known) return "parent unknown";
            if (chain.Count == 0) return "parent none";
            string Exited(int i)
            {
                var childStart = i == 0 ? started : chain[i - 1].Proc?.Created;
                var was = ExitedImage(starts, chain[i].Pid, childStart);
                return $"pid {chain[i].Pid} (exited" + (was != null ? ", was " + Util.Leaf(was) : "") + ")";
            }
            return "parent " + string.Join(" < ", chain.Select((a, i) => a.Proc == null ? Exited(i) : $"{a.Proc.Leaf} ({a.Pid})"));
        }

        /// <summary>The image of an exited PID: the newest 4688/Sysmon start of that PID at or before its child's start. Null if none or the child's start is unknown.</summary>
        internal static string ExitedImage(IList<(int Pid, DateTime T, string Image)> starts, int pid, DateTime? childStart)
        {
            if (starts == null || !childStart.HasValue) return null;
            // event times and process start times differ by milliseconds: a second of slack
            var limit = childStart.Value.AddSeconds(1);
            var hit = starts.Where(s => s.Pid == pid && s.T <= limit && !string.IsNullOrEmpty(s.Image)).OrderByDescending(s => s.T).FirstOrDefault();
            return hit.Image;
        }
    }
}
