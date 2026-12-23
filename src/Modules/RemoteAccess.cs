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
    /// RAT / remote access:
    ///  - Programs that used webcam or microphone (CapabilityAccessManager, all users): last use per program, newest Max programs
    ///  - Remote access tools (RMM): AnyDesk/TeamViewer/UltraViewer connection logs and AnyDesk file transfers, ScreenConnect relay + Application
    ///    log events, Splashtop event logs, Radmin log, Atera account, NetSupport/MeshAgent/RustDesk server found in configs by content
    ///    (also renamed ones), other RMM folders: newest log/config files with lines containing public IPs. Times as written by the tool.
    /// </summary>
    class RemoteAccess : IModule
    {
        public string Id => "remote";
        public string Name => "REMOTE ACCESS";
        public string Description => "webcam and microphone use, remote access tools (AnyDesk, TeamViewer, ...)";

        static readonly Regex PubIp = new Regex(@"\b(?!(10|127|0)\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.|2(2[4-9]|[3-5]\d)\.)\d{1,3}(\.\d{1,3}){3}\b", Util.RX);
        static readonly Regex Rmm = new Regex(@"anydesk|teamviewer|ultraviewer|zoho|screenconnect|connectwise|netsupport|rustdesk|splashtop|logmein|goto ?(assist|resolve|opener|mypc)|supremo|simplehelp|jwrapper|hoptodesk|awesun|aweray|dwagent|mesh ?agent|meshcentral|tactical ?rmm|atera|action1|ninjarmm|getscreen|ammyy|aeroadmin|remote ?utilities|vnc|radmin|rserver|rport|remotepc|syncro|pulseway|controlr", Util.RX);
        static readonly Regex CfgLine = new Regex(@"^\s*(GatewayAddress|SecondaryGateway|MeshName|MeshServer|rendezvous_server|custom-rendezvous-server|relay-server|api-server)\s*=", Util.RX);

        Ctx c;
        bool any;

        /// <summary>
        /// Remote access found (a tool, its logs, a camera in use): context for the case, in the SUMMARY with !remote-access. when: what
        /// the time is (file written, key changed), for the reader of this code only: like Ctx.Find(t, text, when), the line does not
        /// carry it (the SUMMARY's comment explains such times).
        /// </summary>
        void Found(DateTime? t, string text, string when = null) => c.Find(t, text, null, Rules.InfoFlag("!remote-access"));

        /// <summary>
        /// Late whitelist (Aggr) for a webcam / microphone use before the time window, or null: a program that is there and
        /// trusted (Windows / Program Files, validly signed; a known per-user app; a well-known publisher's program in an installed
        /// app's folder), or a program that is gone now outside drop locations and random-named folders (old games, uninstalled apps).
        /// </summary>
        string OldUseAggr(string p)
        {
            try
            {
                if (!Rules.DrivePath.IsMatch(p ?? "") || Rules.Flags(p).Count > 0 || c.MarksOf(p).Count > 0 || Rules.Lol.IsMatch(p) || Rules.Interpreter.IsMatch(p)) return null;
                if (Rules.DropLocation(p) || Names.RandomFolder(p) || Aggr.StealerTarget(p)) return null;
                var real = c.RealCase(p);
                if (!File.Exists(real)) return "webcam and microphone use before the time window by programs that are gone now";
                if (c.TrustedFile(real) || Aggr.Pair(real) || (c.ByTrustedSigner(real) && c.InInstalledFolder(real)))
                    return "webcam and microphone use before the time window by trusted programs";
            }
            catch { }
            return null;
        }

        public void Execute(Ctx ctx)
        {
            c = ctx;
            Webcam(c.Hives);
            Rmms();
            ByProgram();
        }

        void Webcam(List<Hive> hives)
        {
            int max = c.Opt.Max;
            c.Out.Sub("Webcam and microphone: last use per desktop program (oldest first)");
            var cam = new List<(DateTime T, DateTime? E, string Cap, string User, string P)>();
            var pkg = new SortedSet<string>(StringComparer.OrdinalIgnoreCase);
            var roots = new List<(string User, RegistryKey Root, string Sub)> { ("", Registry.LocalMachine, "SOFTWARE") };
            roots.AddRange(hives.Select(h => (h.User, h.Root, "Software")));
            foreach (var r in roots)
                foreach (var cap in new[] { "webcam", "microphone" })
                {
                    try
                    {
                        using (var b = r.Root.OpenSubKey(r.Sub + @"\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\" + cap))
                        {
                            if (b == null) continue;
                            foreach (var n in b.GetSubKeyNames())
                                using (var s = b.OpenSubKey(n))
                                {
                                    if (s == null) continue;
                                    if (!n.Equals("NonPackaged", StringComparison.OrdinalIgnoreCase))
                                    {
                                        if (s.GetValue("LastUsedTimeStart") != null) pkg.Add(Regex.Replace(n, "_[a-z0-9]{13}$", "", Util.RX));
                                        continue;
                                    }
                                    foreach (var a in s.GetSubKeyNames())
                                        using (var x = s.OpenSubKey(a))
                                        {
                                            var t1 = Util.FtTime(x?.GetValue("LastUsedTimeStart")); var t2 = Util.FtTime(x?.GetValue("LastUsedTimeStop"));
                                            if (t1 == null) continue;
                                            cam.Add((t1.Value, t2, cap, r.User, a.Replace('#', '\\')));
                                        }
                                }
                        }
                    }
                    catch (Exception e) { c.Err.Add("ConsentStore " + cap + " " + r.User + ": " + e.Message); }
                }

            // the last use per program and device, in the time window (or still in use): years of video calls are no evidence
            var cg = cam.GroupBy(x => Regex.Replace(x.P, @"\\app-[\d.]+\\", @"\app-*\", Util.RX) + "\u0001" + x.Cap, Util.IC)
                        .Select(g => g.OrderByDescending(x => x.T).First())
                        .Where(x => x.T >= c.Since || x.E == null || x.E < x.T).OrderBy(x => x.T).ToList();
            foreach (var g in cg)
            {
                bool open = g.E == null || g.E < g.T;
                var until = open ? "in use now or not stopped cleanly" : "until " + g.E.Value.ToString(g.E.Value.Date == g.T.Date ? "HH:mm:ss" : Log.TimeFmt);
                c.Event(g.T, g.Cap == "webcam" ? "CAM" : "MIC", g.P, until);
                if (open) Found(g.T, g.Cap + " " + until + ": " + c.File(g.P));
            }
            var wt = new Table("@last use", "until", "device", "[user", "!status", "*program");
            foreach (var g in cg)
            {
                bool open = g.E == null || g.E < g.T; var f = c.F(g.P);
                wt.Add(Log.T(g.T), open ? "in use now or not stopped cleanly" : Log.T(g.E), g.Cap, g.User, f.Status, f.Path);
                if (Aggr.On && g.T < c.Since) wt.Aggr(OldUseAggr(g.P));
            }
            if (pkg.Count > 0) c.Out.Wrap("Store apps that used them (any time): ", pkg);
            wt.WriteTo(c.Out);
        }

        Table rt;            // remote access findings: one record per log/config/folder, log lines as continuation lines
        readonly Log after = new Log();   // event tables, written after the findings table

        void Tail(string tool, string f, string what, int n)
        {
            var l = Util.Lines(f); any = true;
            rt.Add(Log.T(File.GetLastWriteTimeUtc(f)), tool, c.F(f, false).Path, $"{l.Count} lines{what}");
            foreach (var x in l.Skip(Math.Max(0, l.Count - n)))
                rt.More("line", Regex.Replace(x.Trim(), @"\s{2,}|\t", " "));
        }

        void Events(string log, string xpath, int n, string title, string tool)
        {
            var q = new EventLogQuery(log, PathType.LogName, xpath) { ReverseDirection = true };
            var list = new List<EventRecord>();
            int older = 0;
            using (var rd = new EventLogReader(q))
            {
                for (EventRecord e; list.Count < n && (e = rd.ReadEvent()) != null;) list.Add(e);
                for (EventRecord e; (e = rd.ReadEvent()) != null; older++) e.Dispose();
            }
            if (list.Count == 0) return;
            any = true;
            after.Sub(title + (older > 0 ? $" (newest {list.Count} of {list.Count + older}; the rest are in the {log} event log)" : ""));
            var et = new Table("@time", "[event", "*message");
            Found(list[0].TimeCreated?.ToUniversalTime(), tool + ": " + list.Count + " events in " + log);
            foreach (var e in list.OrderBy(e => e.TimeCreated))
            {
                string msg;
                try { msg = e.FormatDescription(); } catch { msg = null; }
                if (string.IsNullOrEmpty(msg)) msg = string.Join(" ", e.Properties.Select(p => Convert.ToString(p.Value)));
                var t = e.TimeCreated?.ToUniversalTime();
                et.Add(Log.T(t), e.Id.ToString(), msg);
                c.Event(t, "RMM", null, text: $"{tool} event {e.Id}: {msg}");
                e.Dispose();
            }
            et.WriteTo(after);
        }

        static DateTime? Local(string s, params string[] fmt) =>
            DateTime.TryParseExact(s.Trim(), fmt, System.Globalization.CultureInfo.InvariantCulture, System.Globalization.DateTimeStyles.AssumeLocal, out var t)
                ? t.ToUniversalTime() : (DateTime?)null;

        void Rmms()
        {
            int max = c.Opt.Max;
            string pd = Ctx.Env("ProgramData"), pf = Ctx.Env("ProgramFiles"), pf86 = Ctx.Env("ProgramFiles(x86)");
            var dirs = new[] { pd, pf, pf86, Path.Combine(c.WinDir, "Temp") }
                .Concat(c.Profiles.SelectMany(p => new[] { Path.Combine(p.Path, @"AppData\Roaming"), Path.Combine(p.Path, @"AppData\Local"), Path.Combine(p.Path, @"AppData\Local\Temp") }))
                .Where(d => !string.IsNullOrEmpty(d)).Distinct(Util.IC).ToList();
            c.Out.Sub("Remote access tools", $"Connection logs, file transfers and the server/account they report to (last {max} entries each).\n" +
                "time = file last written; line: = log line (times as the tool wrote them); setting: = server/account setting");
            rt = new Table("@time", "[tool", "*source", "=what");
            any = false;

            // AnyDesk: connection_trace = direction | time | auth (Passwd, Token = saved unattended access, User = accepted by the user) | remote ID
            var ad = new List<string> { Path.Combine(pd, "AnyDesk") };
            try { if (Directory.Exists(ad[0])) ad.AddRange(Directory.GetDirectories(ad[0], "ad_*")); } catch { }
            ad.AddRange(c.Profiles.Select(p => Path.Combine(p.Path, @"AppData\Roaming\AnyDesk")));
            foreach (var d in ad)
            {
                if (!Directory.Exists(d)) continue;
                var f = Path.Combine(d, "connection_trace.txt");
                if (File.Exists(f))
                    try
                    {
                        Tail("AnyDesk", f, "; direction | time | auth (Token = saved access) | remote ID", max);
                        int n = 0;
                        foreach (var l in Util.Lines(f))
                        {
                            var m = Regex.Match(l, @"^\s*(Incoming|Outgoing)\s+(\d{4}-\d{2}-\d{2}),?\s+(\d{1,2}:\d{2})\s+(\S+)\s+(\d+)", Util.RX);
                            if (!m.Success) continue;
                            n++;
                            c.Event(Local(m.Groups[2].Value + " " + m.Groups[3].Value, "yyyy-MM-dd H:mm"), "RMM", null,
                                text: $"AnyDesk {m.Groups[1].Value.ToLowerInvariant()} connection, remote ID {m.Groups[5].Value}, auth {m.Groups[4].Value}");
                        }
                        Found(File.GetLastWriteTimeUtc(f), $"AnyDesk connection log: {n} connections ({c.File(f, false)})", "file written");
                    }
                    catch (Exception e) { c.Err.Add("AnyDesk " + f + ": " + e.Message); }
                f = Path.Combine(d, "file_transfer_trace.txt");
                if (File.Exists(f))
                    try { Tail("AnyDesk", f, " (file transfers)", max); Found(File.GetLastWriteTimeUtc(f), "AnyDesk file transfer log: " + c.File(f, false), "file written"); }
                    catch (Exception e) { c.Err.Add("AnyDesk " + f + ": " + e.Message); }
                string[] traces = new string[0];
                try { traces = Directory.GetFiles(d, "*.trace"); } catch { }
                foreach (var tf in traces)
                {
                    try
                    {
                        var m = Util.Lines(tf).Where(x => Regex.IsMatch(x, "Logged in from|Incoming session request|Accepting from|Client-ID:")).ToList();
                        var id = m.Where(x => x.Contains("Client-ID:")).ToList(); m = m.Where(x => !x.Contains("Client-ID:")).ToList();
                        if (id.Count > 0) { any = true; rt.Add(Log.T(File.GetLastWriteTimeUtc(tf)), "AnyDesk", c.F(tf, false).Path, "own AnyDesk ID " + Regex.Replace(Regex.Replace(id[id.Count - 1], @".*Client-ID:\s*", ""), @"\D+$", "")); }
                        if (m.Count > 0)
                        {
                            any = true; rt.Add(Log.T(File.GetLastWriteTimeUtc(tf)), "AnyDesk", c.F(tf, false).Path, $"{m.Count} incoming connection lines");
                            foreach (var x in m.Skip(Math.Max(0, m.Count - max))) rt.More("line", Regex.Replace(x.Trim(), @"\s{2,}", " "));
                        }
                    }
                    catch (Exception e) { c.Err.Add("AnyDesk " + tf + ": " + e.Message); }
                }
            }

            // TeamViewer: remote ID | remote name | start | end | local user | type
            foreach (var d in new[] { pf, pf86 }.Where(x => !string.IsNullOrEmpty(x)).Distinct(Util.IC))
            {
                var f = Path.Combine(d, @"TeamViewer\Connections_incoming.txt");
                if (!File.Exists(f)) continue;
                try
                {
                    var l = Util.Lines(f); any = true;
                    rt.Add(Log.T(File.GetLastWriteTimeUtc(f)), "TeamViewer", c.F(f, false).Path, $"{l.Count} connections");
                    string[] tvn = { "remote ID", "name", "start", "end", "local user", "type" };
                    foreach (var x in l.Skip(Math.Max(0, l.Count - max)))
                        rt.More("connection", string.Join("; ", x.Trim().Split('\t').Take(6).Select((v, i) => tvn[i] + " " + (v.Trim().Length > 0 ? v.Trim() : "-"))));
                    foreach (var x in l)
                    {
                        var col = x.Trim().Split('\t');
                        if (col.Length < 3) continue;
                        c.Event(Local(col[2], "dd-MM-yyyy HH:mm:ss", "dd-MM-yyyy HH:mm"), "RMM", null,
                            text: $"TeamViewer incoming connection, remote ID {col[0]}{(col.Length > 1 && col[1].Trim().Length > 0 ? " (" + col[1].Trim() + ")" : "")}");
                    }
                    Found(File.GetLastWriteTimeUtc(f), $"TeamViewer: {l.Count} incoming connections ({c.File(f, false)})", "file written");
                }
                catch (Exception e) { c.Err.Add("TeamViewer: " + e.Message); }
            }

            try { UltraViewer(); } catch (Exception e) { c.Err.Add("UltraViewer: " + e.Message); }

            // ScreenConnect: relay host from the service command line (h=...&p=...), connections from the Application log (100 connected, 101 disconnected, 201 file transfer)
            try
            {
                using (var svc = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services"))
                    foreach (var n in svc.GetSubKeyNames().Where(x => x.IndexOf("ScreenConnect", StringComparison.OrdinalIgnoreCase) >= 0))
                        using (var k = svc.OpenSubKey(n))
                        {
                            var ip = Convert.ToString(k?.GetValue("ImagePath")) ?? ""; any = true;
                            var h = Regex.Match(ip, @"[?&]h=([^&""\s]+)"); var p = Regex.Match(ip, @"[?&]p=(\d+)");
                            var relay = $"relay {(h.Success ? h.Groups[1].Value : "?")}:{(p.Success ? p.Groups[1].Value : "?")}";
                            rt.Add(Log.T(Native.LastWrite(k)), "ScreenConnect", "service " + n, relay);
                            Found(Native.LastWrite(k), $"ScreenConnect service \"{n}\": {relay}", "key changed");
                        }
            }
            catch (Exception e) { c.Err.Add("ScreenConnect service: " + e.Message); }
            try
            {
                List<string> pn;
                using (var el = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\EventLog\Application"))
                    pn = el?.GetSubKeyNames().Where(x => x.StartsWith("ScreenConnect", StringComparison.OrdinalIgnoreCase)).ToList() ?? new List<string>();
                if (pn.Count > 0)
                {
                    var prov = string.Join(" or ", pn.Select(x => "@Name='" + x.Replace("'", "&apos;") + "'"));
                    Events("Application", $"*[System[Provider[{prov}] and (EventID=100 or EventID=101 or EventID=201)]]", max * 3, "ScreenConnect events (Application log)", "ScreenConnect");
                }
            }
            catch (Exception e) { c.Err.Add("ScreenConnect events: " + e.Message); }

            // Splashtop: own event logs
            foreach (var ln in new[] { "Splashtop-Splashtop Streamer-Remote Session/Operational", "Splashtop-Splashtop Streamer-Status/Operational" })
            {
                try { Events(ln, "*", max, "Splashtop: " + ln, "Splashtop"); } catch { }   // log missing = not installed
            }

            // Radmin server log (HTML)
            foreach (var f in new[] { Path.Combine(c.WinDir, @"System32\rserver30\Radm_log.htm"), Path.Combine(c.WinDir, @"SysWOW64\rserver30\Radm_log.htm") })
            {
                if (!File.Exists(f)) continue;
                try
                {
                    var t = Regex.Replace(Util.ReadText(f), "<[^>]*>", "\n").Replace("&lt;", "<").Replace("&gt;", ">").Replace("&amp;", "&");
                    var l = t.Split('\n').Select(x => x.Trim()).Where(x => x.Length > 0 && !Regex.IsMatch(x, "is started|Listening for incoming|Radmin Server Log", Util.RX)).ToList();
                    any = true; rt.Add(Log.T(File.GetLastWriteTimeUtc(f)), "Radmin", c.F(f, false).Path, $"{l.Count} lines without start messages");
                    foreach (var x in l.Skip(Math.Max(0, l.Count - max))) rt.More("line", x);
                    Found(File.GetLastWriteTimeUtc(f), "Radmin server log: " + c.File(f, false), "file written");
                }
                catch (Exception e) { c.Err.Add("Radmin: " + e.Message); }
            }

            // Atera: account the agent reports to
            try
            {
                using (var k = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\ATERA Networks\AlphaAgent"))
                    if (k != null)
                    {
                        any = true;
                        var line = $"account {k.GetValue("IntegratorLogin")}, AccountId {k.GetValue("AccountId")}, AgentId {k.GetValue("AgentId")}";
                        rt.Add(Log.T(Native.LastWrite(k)), "Atera", @"HKLM\SOFTWARE\ATERA Networks\AlphaAgent", line);
                        Found(Native.LastWrite(k), "Atera agent: " + line, "key changed");
                    }
            }
            catch { }

            // Server/account in configs, found by content (malware renames them): NetSupport *.ini with GatewayAddress, MeshAgent *.msh, RustDesk/HopToDesk *.toml
            var sw = System.Diagnostics.Stopwatch.StartNew(); int nchk = 0;
            var cfg = new HashSet<string>(Util.IC);
            foreach (var r in dirs.Concat(new[] { Path.Combine(c.WinDir, @"ServiceProfiles\LocalService\AppData\Roaming"), Ctx.Env("PUBLIC") }))
            {
                if (string.IsNullOrEmpty(r) || !Directory.Exists(r)) continue;
                foreach (var f in Util.Walk(r, 3, "*.ini", "*.msh", "*.toml").Where(x => Regex.IsMatch(x.Extension, @"^\.(ini|msh|toml)$", Util.RX) && x.Length < 200 * 1024))
                {
                    nchk++;
                    if (cfg.Contains(f.FullName)) continue;
                    try
                    {
                        var t = Util.ReadText(f.FullName);
                        var hit = Regex.Split(t, "\r?\n").Where(x => CfgLine.IsMatch(x)).ToList();
                        if (hit.Count == 0) continue;
                        cfg.Add(f.FullName); any = true;
                        var cf = c.F(f.FullName);
                        rt.Add(Log.T(f.LastWriteTimeUtc), "config", Log.Item(cf.Path, cf.Status), "server/account settings");
                        foreach (var x in hit) rt.More("setting", x.Trim());
                        bool silent = Regex.IsMatch(t, @"(?m)^\s*silent\s*=\s*1", Util.RX);
                        if (silent) rt.More("setting", "silent=1 (NetSupport client hidden from the user)");
                        c.Event(f.LastWriteTimeUtc, "RMM", f.FullName, "server config: " + Util.Clip(hit[0].Trim(), 80));
                        Found(f.LastWriteTimeUtc, "remote access config " + c.File(f.FullName) + ": " + Util.Clip(hit[0].Trim(), 100) + (silent ? ", silent=1" : ""), "file written");
                    }
                    catch { }
                }
            }
            double cfgsec = sw.Elapsed.TotalSeconds;

            // Other RMM tools: newest log/config files in their folders, with lines that contain public IP addresses
            foreach (var r in dirs)
            {
                string[] sub;
                try { sub = Directory.GetDirectories(r); } catch { continue; }
                foreach (var d in sub)
                {
                    var name = Path.GetFileName(d);
                    if (!Rmm.IsMatch(name) || Regex.IsMatch(name, "anydesk|teamviewer|ultraviewer", Util.RX)) continue;
                    try
                    {
                        if ((new DirectoryInfo(d).Attributes & FileAttributes.ReparsePoint) != 0) continue;
                        var all = Util.Walk(d, 3, "*.log", "*.txt", "*.trace", "*.htm", "*.xml", "*.json", "*.conf", "*.cfg", "*.ini", "*.toml", "*.exe", "*log*").ToList();
                        var fs = all.Where(x => !x.Extension.Equals(".exe", StringComparison.OrdinalIgnoreCase)).OrderByDescending(x => x.LastWriteTimeUtc).ToList();
                        var exe = all.Where(x => x.Extension.Equals(".exe", StringComparison.OrdinalIgnoreCase)).ToList();
                        if (fs.Count == 0 && exe.Count == 0) continue;
                        any = true;
                        rt.Add(fs.Count > 0 ? Log.T(fs[0].LastWriteTimeUtc) : "-", "RMM folder", c.RealCase(d) + "\\", $"{exe.Count} exe, {fs.Count} log/config files");
                        Found(fs.Count > 0 ? fs[0].LastWriteTimeUtc : (DateTime?)null, $"remote access tool folder {c.RealCase(d)}\\", "file written");
                        if (fs.Count > 0) c.Event(fs[0].LastWriteTimeUtc, "RMM", null, text: $"{c.RealCase(d)}\\: newest log/config written ({fs[0].Name})");
                        foreach (var x in exe) rt.More("exe", c.FF(x.FullName));
                        foreach (var f in fs.Skip(3)) rt.More("file", $"{Log.T(f.LastWriteTimeUtc)} {f.FullName}");
                        foreach (var f in fs.Take(3))
                        {
                            var ipl = Util.Lines(f.FullName).Where(x => PubIp.IsMatch(x)).ToList();
                            rt.More("file", $"{Log.T(f.LastWriteTimeUtc)} {f.FullName} => {ipl.Count} lines with public IPs");
                            foreach (var x in ipl.Skip(Math.Max(0, ipl.Count - 5))) rt.More("ip line", Regex.Replace(x.Trim(), @"\s{2,}", " "));
                        }
                    }
                    catch (Exception e) { c.Err.Add("RMM folder " + d + ": " + e.Message); }
                }
            }
            try { SimpleHelp(); } catch (Exception e) { c.Err.Add("SimpleHelp: " + e.Message); }
            try { Datto(); } catch (Exception e) { c.Err.Add("Datto RMM: " + e.Message); }
            try { Action1(); } catch (Exception e) { c.Err.Add("Action1: " + e.Message); }
            try { UltraVnc(); } catch (Exception e) { c.Err.Add("UltraVNC: " + e.Message); }
            c.Out.Comment($"Checked {nchk} .ini/.msh/.toml files for server settings ({cfgsec:N1} s; with the RMM folder scan {sw.Elapsed.TotalSeconds:N1} s).");
            rt.WriteTo(c.Out, "no connection logs, settings or folders of AnyDesk, TeamViewer, UltraViewer, ScreenConnect, Splashtop, Radmin, Atera, NetSupport, MeshAgent, RustDesk, SimpleHelp, Datto RMM, Action1, UltraVNC, ControlR or other RMM tools");
            c.Out.Lines.AddRange(after.Lines);
        }

        /// <summary>
        /// UltraViewer: each user's Roaming\UltraViewer\Connection_*_Log.txt (incoming: time, remote ID, computer, login, IP) and
        /// ConnectionLog.log in the install folder (every connection, in and out, with a 12-hour clock without AM/PM). Timeline
        /// events come from the IN log only: a ConnectionLog line cannot be placed alone, so it gets its time from the IN line of
        /// the same connection when there is one, and is in the table either way.
        /// </summary>
        void UltraViewer()
        {
            int max = c.Opt.Max;
            var ins = new List<(DateTime Local, string RemoteId)>();
            foreach (var p in c.Profiles)
            {
                var d = Path.Combine(p.Path, @"AppData\Roaming\UltraViewer");
                if (!Directory.Exists(d)) continue;
                string[] files;
                try { files = Directory.GetFiles(d, "Connection_*_Log.txt"); } catch { continue; }
                foreach (var f in files)
                    try
                    {
                        var l = Util.Lines(f).Select(RmmConfigs.UltraViewerIn).Where(x => x != null).Select(x => x.Value).ToList();
                        var word = Regex.IsMatch(Path.GetFileName(f), "_OUT_", Util.RX) ? "outgoing" : "incoming";
                        var t = File.GetLastWriteTimeUtc(f); any = true;
                        rt.Add(Log.T(t), "UltraViewer", c.F(f, false).Path, Util.Plural(l.Count, word + " connection", word + " connections"));
                        foreach (var x in l.Skip(Math.Max(0, l.Count - max)))
                            rt.More("connection", $"{x.Time}; remote ID {x.RemoteId}; computer {Dash(x.Computer)}; login {Dash(x.Auth)}; IP {Dash(x.Ip)}");
                        foreach (var x in l)
                        {
                            if (x.Local == null) continue;
                            if (word == "incoming") ins.Add((x.Local.Value, x.RemoteId));
                            c.Event(x.Local.Value.ToUniversalTime(), "RMM", null,
                                text: $"UltraViewer {word} connection, remote ID {x.RemoteId} ({Dash(x.Computer)}), IP {Dash(x.Ip)}, login {Dash(x.Auth)}");
                        }
                        var last = l.Count > 0 ? l[l.Count - 1] : default;
                        Found(t, $"UltraViewer: {Util.Plural(l.Count, word + " connection", word + " connections")}" +
                                 (l.Count > 0 ? $", newest from {Dash(last.Computer)} {last.Ip}".TrimEnd() : "") + $" ({c.File(f, false)})", "file written");
                    }
                    catch (Exception e) { c.Err.Add("UltraViewer " + f + ": " + e.Message); }
            }
            foreach (var pf in new[] { Ctx.Env("ProgramFiles"), Ctx.Env("ProgramFiles(x86)") }.Where(x => !string.IsNullOrEmpty(x)).Distinct(Util.IC))
            {
                var f = Path.Combine(pf, @"UltraViewer\ConnectionLog.log");
                if (!File.Exists(f)) continue;
                try
                {
                    var l = Util.Lines(f).Select(RmmConfigs.UltraViewerConnection).Where(x => x != null).Select(x => x.Value).ToList();
                    var t = File.GetLastWriteTimeUtc(f); any = true;
                    int nin = l.Count(x => x.Dir == "in"), nout = l.Count - nin;
                    rt.Add(Log.T(t), "UltraViewer", c.F(f, false).Path, $"{Util.Plural(l.Count, "connection", "connections")} ({nin} in, {nout} out); " +
                                                                         "time (12-hour, no AM/PM) | direction | number | remote ID");
                    foreach (var x in l.Skip(Math.Max(0, l.Count - max)))
                    {
                        var same = ins.Where(i => RmmConfigs.UltraViewerSame(x, i.Local, i.RemoteId)).Select(i => (DateTime?)i.Local).FirstOrDefault();
                        rt.More("connection", $"{x.Date} {x.Clock}{(same != null ? " (" + Log.T(same.Value.ToUniversalTime()) + " by the IN log)" : "")}; {x.Dir}; {Dash(x.Field3)}; remote ID {x.RemoteId}");
                    }
                    Found(t, $"UltraViewer connection log: {Util.Plural(l.Count, "connection", "connections")} ({nin} in, {nout} out) ({c.File(f, false)})", "file written");
                }
                catch (Exception e) { c.Err.Add("UltraViewer " + f + ": " + e.Message); }
            }
        }

        static string Dash(string s) => string.IsNullOrWhiteSpace(s) ? "-" : s;

        static DateTime? Written(string p) { try { return File.Exists(p) ? File.GetLastWriteTimeUtc(p) : Directory.Exists(p) ? Directory.GetLastWriteTimeUtc(p) : (DateTime?)null; } catch { return null; } }

        /// <summary>A service's registry key by its key name or display name (null when missing).</summary>
        static RegistryKey Service(string name)
        {
            using (var svc = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services"))
            {
                if (svc == null) return null;
                var k = svc.OpenSubKey(name);
                if (k != null) return k;
                foreach (var n in svc.GetSubKeyNames())
                {
                    var x = svc.OpenSubKey(n);
                    if (x != null && name.Equals(Convert.ToString(x.GetValue("DisplayName")), StringComparison.OrdinalIgnoreCase)) return x;
                    x?.Dispose();
                }
            }
            return null;
        }

        /// <summary>A service's program as a log item, plus the key's write time (null when the service is missing).</summary>
        (string Program, string Path, DateTime? T)? ServiceProgram(string name)
        {
            using (var k = Service(name))
            {
                if (k == null) return null;
                var prog = Cmd.Program(Convert.ToString(k.GetValue("ImagePath")) ?? "", c.WinDir);
                return (Rules.DrivePath.IsMatch(prog ?? "") ? c.FF(prog) : Rules.Fix(prog ?? "-"), prog, Native.LastWrite(k));
            }
        }

        /// <summary>
        /// SimpleHelp (the client is "JWrapper-Remote Access", in ProgramData for the service and in each user's Roaming folder): the
        /// servers in JWAppsSharedConfig\serviceconfig.xml (&lt;ConnectTo lines), the addresses it connected to (file names in
        /// hash.repository\urls\), sg_servers from simplegateway.service (abused builds, also hex-encoded), the "Remote Access Service"
        /// service and its Safe Mode entry (SafeBoot\Network: it runs in Safe Mode with Networking too).
        /// </summary>
        void SimpleHelp()
        {
            var roots = new[] { Path.Combine(Ctx.Env("ProgramData"), "JWrapper-Remote Access") }
                .Concat(c.Profiles.Select(p => Path.Combine(p.Path, @"AppData\Roaming\JWrapper-Remote Access"))).ToList();
            var gateways = new List<string>();
            var svc = ServiceProgram("Remote Access Service");
            // the service program's folder (not Windows' own folders: too big to walk)
            if (svc?.Path is string sp && Rules.DrivePath.IsMatch(sp) && !sp.StartsWith(c.WinDir, StringComparison.OrdinalIgnoreCase)) gateways.Add(Path.GetDirectoryName(sp));
            foreach (var r in roots.Where(Directory.Exists))
            {
                var shared = Path.Combine(r, "JWAppsSharedConfig");
                var cfg = Path.Combine(shared, "serviceconfig.xml");
                if (File.Exists(cfg))
                    try
                    {
                        var servers = RmmConfigs.SimpleHelpServers(Util.ReadText(cfg));
                        var t = Written(cfg); any = true;
                        rt.Add(Log.T(t), "SimpleHelp", c.F(cfg, false).Path, servers.Count == 0 ? "no <ConnectTo lines" : Util.Plural(servers.Count, "server line", "server lines") + " (<ConnectTo)");
                        foreach (var x in servers) rt.More("setting", x);
                        Found(t, "SimpleHelp client " + c.RealCase(r) + "\\: " + (servers.Count > 0 ? servers[servers.Count - 1] : "serviceconfig.xml without servers"), "file written");
                        if (servers.Count > 0) c.Event(t, "RMM", cfg, "SimpleHelp server config: " + Util.Clip(servers[0], 80));
                    }
                    catch (Exception e) { c.Err.Add("SimpleHelp " + cfg + ": " + e.Message); }
                var urls = Path.Combine(shared, @"hash.repository\urls");
                if (Directory.Exists(urls))
                    try
                    {
                        var l = new DirectoryInfo(urls).GetFiles().OrderBy(f => f.LastWriteTimeUtc)
                            .Select(f => (f.LastWriteTimeUtc, Addr: RmmConfigs.SimpleHelpUrlName(f.Name))).Where(x => x.Addr != null).ToList();
                        if (l.Count > 0)
                        {
                            any = true;
                            rt.Add(Log.T(l[l.Count - 1].LastWriteTimeUtc), "SimpleHelp", c.RealCase(urls) + "\\", Util.Plural(l.Count, "address", "addresses") + " it connected to (file names)");
                            foreach (var x in l.Skip(Math.Max(0, l.Count - c.Opt.Max))) rt.More("address", Log.T(x.LastWriteTimeUtc) + " " + x.Addr);
                            Found(l[l.Count - 1].LastWriteTimeUtc, "SimpleHelp client connected to " + l[l.Count - 1].Addr, "file written");
                        }
                    }
                    catch (Exception e) { c.Err.Add("SimpleHelp " + urls + ": " + e.Message); }
                gateways.Add(r);
            }
            foreach (var g in gateways.Distinct(Util.IC))
                foreach (var f in Util.Walk(g, 4, "simplegateway.service"))
                    try
                    {
                        var servers = RmmConfigs.SgServers(Util.ReadText(f.FullName)); any = true;
                        rt.Add(Log.T(f.LastWriteTimeUtc), "SimpleHelp", c.F(f.FullName, false).Path, servers.Count == 0 ? "gateway config without sg_servers" : "gateway servers (sg_servers; abused SimpleHelp builds)");
                        foreach (var x in servers) rt.More("setting", "sg_servers = " + x);
                        Found(f.LastWriteTimeUtc, "SimpleHelp gateway config " + c.File(f.FullName, false) + (servers.Count > 0 ? ": sg_servers = " + servers[0] : ""), "file written");
                        c.Event(f.LastWriteTimeUtc, "RMM", f.FullName, "SimpleHelp gateway config" + (servers.Count > 0 ? ": " + Util.Clip(servers[0], 80) : ""));
                    }
                    catch (Exception e) { c.Err.Add("SimpleHelp " + f.FullName + ": " + e.Message); }
            if (svc.HasValue)
            {
                any = true;
                rt.Add(Log.T(svc.Value.T), "SimpleHelp", "service Remote Access Service", "runs " + svc.Value.Program);
                Found(svc.Value.T, "SimpleHelp service \"Remote Access Service\": " + Rules.Fix(svc.Value.Path ?? "-"), "key changed");
            }
            using (var k = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\SafeBoot\Network\Remote Access Service"))
                if (k != null)
                {
                    any = true;
                    var t = Native.LastWrite(k);
                    rt.Add(Log.T(t), "SimpleHelp", @"HKLM\SYSTEM\CurrentControlSet\Control\SafeBoot\Network\Remote Access Service", "the service also starts in Safe Mode with Networking");
                    Found(t, "SimpleHelp \"Remote Access Service\" starts in Safe Mode with Networking (SafeBoot\\Network)", "key changed");
                    c.Event(t, "RMM", null, text: "SimpleHelp Remote Access Service added to Safe Mode with Networking (SafeBoot\\Network)");
                }
        }

        /// <summary>
        /// Datto RMM (folders named CentraStage): the server from "CsConnection: Logging in to CS host:port" in log.txt and its
        /// archives (newest last), the device UID (HKLM\SOFTWARE\CentraStage), and as presence only its config folders (a user's one
        /// holds saved RDP passwords: never read), the CentraStage Run entry and the cag: URL handler.
        /// </summary>
        void Datto()
        {
            var installs = new[] { Ctx.Env("ProgramFiles(x86)"), Ctx.Env("ProgramFiles") }.Where(x => !string.IsNullOrEmpty(x)).Distinct(Util.IC)
                .Select(x => Path.Combine(x, "CentraStage")).Where(Directory.Exists).ToList();
            foreach (var d in installs)
            {
                var logs = new List<FileInfo>();
                try { if (Directory.Exists(Path.Combine(d, "archives"))) logs.AddRange(new DirectoryInfo(Path.Combine(d, "archives")).GetFiles("log*.txt").OrderBy(f => f.LastWriteTimeUtc)); } catch { }
                if (File.Exists(Path.Combine(d, "log.txt"))) logs.Add(new FileInfo(Path.Combine(d, "log.txt")));
                var lines = new List<string>();
                foreach (var f in logs) try { lines.AddRange(Util.Lines(f.FullName)); } catch (Exception e) { c.Err.Add("Datto RMM " + f.FullName + ": " + e.Message); }
                var servers = RmmConfigs.DattoServers(lines);
                var t = logs.Count > 0 ? logs.Max(f => f.LastWriteTimeUtc) : Written(d);
                any = true;
                rt.Add(Log.T(t), "Datto RMM", c.RealCase(d) + "\\", servers.Count > 0 ? "server " + servers[servers.Count - 1] + " (newest CsConnection login)" : $"{logs.Count} log files, no CsConnection login");
                foreach (var x in servers.Take(servers.Count - 1).Reverse().Take(c.Opt.Max)) rt.More("older server", x);
                Found(t, "Datto RMM agent " + c.RealCase(d) + "\\" + (servers.Count > 0 ? ": server " + servers[servers.Count - 1] : ""), "file written");
                if (servers.Count > 0) c.Event(t, "RMM", null, text: "Datto RMM agent log: server " + servers[servers.Count - 1]);
            }
            foreach (var key in new[] { @"SOFTWARE\CentraStage", @"SOFTWARE\WOW6432Node\CentraStage" })
                using (var k = Registry.LocalMachine.OpenSubKey(key))
                {
                    if (k == null) continue;
                    var ids = k.GetValueNames().Where(n => n.IndexOf("uid", StringComparison.OrdinalIgnoreCase) >= 0)
                               .Select(n => n + " " + Util.Clip(Convert.ToString(k.GetValue(n)), 80)).ToList();
                    any = true;
                    rt.Add(Log.T(Native.LastWrite(k)), "Datto RMM", @"HKLM\" + key, ids.Count > 0 ? "device " + string.Join(", ", ids) : "key present");
                }
            var config = new[] { Path.Combine(c.WinDir, @"System32\config\systemprofile\AppData\Local\CentraStage"), Path.Combine(c.WinDir, @"SysWOW64\config\systemprofile\AppData\Local\CentraStage"),
                                 Path.Combine(Ctx.Env("ProgramData"), "CentraStage") }
                .Concat(c.Profiles.Select(p => Path.Combine(p.Path, @"AppData\Local\CentraStage")));
            foreach (var d in config.Where(Directory.Exists))
            {
                int n = 0; DateTime? newest = null;
                try { foreach (var f in Util.Walk(d, 3, "*")) { n++; if (newest == null || f.LastWriteTimeUtc > newest) newest = f.LastWriteTimeUtc; } } catch { }
                any = true;
                rt.Add(Log.T(newest ?? Written(d)), "Datto RMM", c.RealCase(d) + "\\", Util.Plural(n, "file", "files") + " (agent settings; not read, a user's may hold saved RDP passwords)");
                Found(newest ?? Written(d), "Datto RMM folder " + c.RealCase(d) + "\\", "file written");
            }
            foreach (var key in new[] { @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run" })
                using (var k = Registry.LocalMachine.OpenSubKey(key))
                    if (k?.GetValue("CentraStage") is object v)
                    {
                        any = true;
                        rt.Add(Log.T(Native.LastWrite(k)), "Datto RMM", @"HKLM\" + key + @"\CentraStage", "Run entry: " + Util.Clip(Convert.ToString(v), 150));
                    }
            using (var k = Registry.ClassesRoot.OpenSubKey("cag"))
                if (k != null)
                {
                    string cmd = null;
                    using (var o = k.OpenSubKey(@"shell\open\command")) cmd = Convert.ToString(o?.GetValue(""));
                    any = true;
                    rt.Add(Log.T(Native.LastWrite(k)), "Datto RMM", @"HKCR\cag", "URL handler cag:" + (string.IsNullOrEmpty(cmd) ? "" : " runs " + Util.Clip(cmd, 150)));
                }
        }

        /// <summary>
        /// (pure) The path's file name is `name`. Not Path.GetFileName: timeline paths can hold characters .NET Framework refuses in a
        /// path (Defender's container items "x.wsf-&gt;(SCRIPT0000)-&gt;[WSF]", "x.zip|https://..."), and its exception skipped the
        /// whole Action1 and UltraVNC checks (brave-boulder, eager-aspen, silken-fawn).
        /// </summary>
        internal static bool LeafIs(string path, string name) =>
            path != null && Util.Leaf(path).Equals(name, StringComparison.OrdinalIgnoreCase);

        /// <summary>
        /// Action1 (cloud only, no server in a config): its folder %WinDir%\Action1 and service "Action1 Agent", the scripts an admin
        /// ran (scripts\Run_Command_*, Run_PowerShell_*), the packages it deployed (package_downloads), remote sessions
        /// (agent1_remote.exe), and the installer URL with the organization ID (app.action1.com/agent/...) when a download shows it.
        /// </summary>
        void Action1()
        {
            var a1 = Path.Combine(c.WinDir, "Action1");
            var svc = ServiceProgram("Action1 Agent");
            var remote = new List<(DateTime? T, string Path)>();
            foreach (var e in c.Events.Where(e => LeafIs(e.Path, "agent1_remote.exe")))
                remote.Add((e.T, e.Path));
            foreach (var l in c.Launches.Where(l => LeafIs(l.Child, "agent1_remote.exe")))
                remote.Add((l.T, l.Child));
            var urls = new List<(DateTime T, string Url)>();
            foreach (var e in c.Events)
                foreach (var u in RmmConfigs.Action1Urls(string.Join(" ", new[] { e.Path, e.Text, e.Extra }.Concat(e.More?.Select(m => m.Value) ?? Enumerable.Empty<string>()))))
                    urls.Add((e.T, u));
            if (!Directory.Exists(a1) && svc == null && remote.Count == 0 && urls.Count == 0) return;
            any = true;
            if (Directory.Exists(a1))
            {
                rt.Add(Log.T(Written(a1)), "Action1", c.RealCase(a1) + "\\", svc.HasValue ? "agent folder; service Action1 Agent runs " + svc.Value.Program : "agent folder");
                Found(Written(a1), "Action1 agent " + c.RealCase(a1) + "\\", "folder written");
                var scripts = Path.Combine(a1, "scripts");
                if (Directory.Exists(scripts))
                {
                    var l = new DirectoryInfo(scripts).GetFiles().Where(f => RmmConfigs.Action1Script(f.Name)).OrderBy(f => f.CreationTimeUtc).ToList();
                    foreach (var f in l.Skip(Math.Max(0, l.Count - c.Opt.Max))) rt.More("script", $"{Log.T(f.CreationTimeUtc)} {c.File(f.FullName)}");
                    foreach (var f in l) c.Event(f.CreationTimeUtc, "RMM", f.FullName, "Action1 script written (run by an Action1 admin)");
                    if (l.Count > 0) Found(l[l.Count - 1].CreationTimeUtc, $"Action1 ran {Util.Plural(l.Count, "script", "scripts")} (newest {l[l.Count - 1].Name})", "file created");
                }
                var pk = Path.Combine(a1, "package_downloads");
                if (Directory.Exists(pk))
                {
                    var l = new DirectoryInfo(pk).GetFileSystemInfos().OrderBy(f => f.CreationTimeUtc).ToList();
                    foreach (var f in l.Skip(Math.Max(0, l.Count - c.Opt.Max))) rt.More("package", $"{Log.T(f.CreationTimeUtc)} {Rules.Fix(f.FullName)}{(f is DirectoryInfo ? "\\" : "")}");
                    foreach (var f in l) c.Event(f.CreationTimeUtc, "RMM", null, text: "Action1 package downloaded: " + Rules.Fix(f.FullName));
                }
                foreach (var f in Util.Walk(a1, 3, "agent1_remote.exe")) remote.Add((f.CreationTimeUtc, f.FullName));
            }
            else if (svc.HasValue) rt.Add(Log.T(svc.Value.T), "Action1", "service Action1 Agent", "runs " + svc.Value.Program);
            foreach (var g in remote.GroupBy(r => r.Path, Util.IC))
            {
                var t = g.Max(r => r.T);
                rt.Add(Log.T(t), "Action1", c.F(g.Key).Path, "remote session program (agent1_remote.exe)");
                Found(t, "Action1 remote session program " + c.File(g.Key), "last seen");
            }
            foreach (var u in urls.GroupBy(x => x.Url, Util.IC))
            {
                var t = u.Min(x => x.T);
                rt.Add(Log.T(t), "Action1", "installer download", Util.Clip(u.Key, 200) + " (the ID after /agent/ is the Action1 organization)");
                Found(t, "Action1 agent installer downloaded: " + Util.Clip(u.Key, 150));
            }
        }

        /// <summary>
        /// UltraVNC: whether the server has a full-control (passwd) and a view-only password (passwd2) in ultravnc.ini, never their
        /// values. The ini of the default install folders, any in ProgramData (1.5.0.4 moved it there), and the one next to every
        /// winvnc.exe Spor saw (services, Run entries, processes, Prefetch, Amcache: portable copies run from anywhere).
        /// </summary>
        void UltraVnc()
        {
            var inis = new List<string>();
            foreach (var pf in new[] { Ctx.Env("ProgramFiles"), Ctx.Env("ProgramFiles(x86)") }.Where(x => !string.IsNullOrEmpty(x)))
            {
                inis.Add(Path.Combine(pf, @"uvnc bvba\UltraVNC\ultravnc.ini"));
                inis.Add(Path.Combine(pf, @"UltraVNC\ultravnc.ini"));
            }
            inis.AddRange(Util.Walk(Ctx.Env("ProgramData"), 3, "ultravnc.ini").Select(f => f.FullName));
            var progs = c.Observed.Where(o => o.Kind == "path").Select(o => o.Value)
                .Concat(c.Observed.Where(o => o.Kind == "run" || o.Kind == "service" || o.Kind == "task").Select(o => Cmd.Program(o.Value, c.WinDir)))
                .Concat(c.Events.Select(e => e.Path)).Concat(c.Launches.Select(l => l.Child));
            inis.AddRange(progs.Where(p => Rules.DrivePath.IsMatch(p ?? "") && LeafIs(p, "winvnc.exe"))
                               .Select(p => Path.Combine(Path.GetDirectoryName(p), "ultravnc.ini")));
            foreach (var ini in inis.Select(c.RealCase).Distinct(Util.IC).Where(File.Exists))
                try
                {
                    var (full, view) = RmmConfigs.UltraVncPasswords(Util.ReadText(ini));
                    string S(bool? b) => b == true ? "set" : b == false ? "empty" : "not in the file";
                    var t = Written(ini); any = true;
                    rt.Add(Log.T(t), "UltraVNC", c.F(ini, false).Path, $"full-control password (passwd) {S(full)}, view-only password (passwd2) {S(view)}");
                    Found(t, $"UltraVNC server settings {c.File(ini, false)}: full-control password {S(full)}", "file written");
                }
                catch (Exception e) { c.Err.Add("UltraVNC " + ini + ": " + e.Message); }
        }

        /// <summary>File names in a folder (empty when it is missing or unreadable).</summary>
        static List<string> FileNames(string folder)
        {
            try { return Directory.Exists(folder) ? Directory.GetFiles(folder).Select(Path.GetFileName).ToList() : new List<string>(); }
            catch { return new List<string>(); }
        }

        /// <summary>
        /// Remote access and device sharing tools by their programs (Rmm, integration plan item 7): every program a service, task, Run
        /// entry, Startup item or running process starts (the other sections hide trusted ones), matched by signer and version
        /// information (resources/rmm.txt) or by the files in its folder (a rebranded tool). Context (!remote-access), and
        /// !suspicious-rmm when the tool runs under other names or two remote tools were installed within 24 hours.
        /// </summary>
        void ByProgram()
        {
            c.Out.Sub("Remote access tools by signer, product and files",
                "Programs that services, tasks, Run entries, Startup items and running processes start, by signer and version information\n" +
                "(resources/rmm.txt) or by the files in their folder (a rebranded tool). time = program file created (installed);\n" +
                "renamed = the tool's names are nowhere in its path or service names; stacked = another remote tool installed within 24 hours.\n" +
                "on disk = a program or installer in a drop location (Downloads, Temp, ...) that nothing starts: no proof that it was installed.");
            var services = new Dictionary<string, List<string>>(Util.IC);   // program -> services that run it
            try
            {
                using (var svc = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services"))
                    foreach (var n in svc?.GetSubKeyNames() ?? new string[0])
                        using (var k = svc.OpenSubKey(n))
                        {
                            var ip = Convert.ToString(k?.GetValue("ImagePath"));
                            if (string.IsNullOrWhiteSpace(ip)) continue;
                            var prog = Cmd.Program(ip, c.WinDir);
                            if (!Rules.DrivePath.IsMatch(prog ?? "")) continue;
                            var real = c.RealCase(prog);
                            if (!services.TryGetValue(real, out var l)) services[real] = l = new List<string>();
                            l.Add(n);
                        }
            }
            catch (Exception e) { c.Err.Add("Services (remote access tools): " + e.Message); }
            var progs = c.Observed.Where(o => o.Kind == "path").Select(o => o.Value).Concat(services.Keys).Concat(c.Launches.Select(l => l.Child))
                .Where(p => Rules.DrivePath.IsMatch(p ?? "") && p.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
                .Select(p => c.RealCase(p)).Distinct(Util.IC).ToList();
            Signature.Prewarm(progs.Where(File.Exists).ToList());   // on several threads; most are checked already
            var found = new List<(RmmTool Tool, string Path, DateTime? Installed, string How)>();
            var prints = new Dictionary<string, string>(Util.IC);   // folder -> tool its files show (null: none)
            string PrintOf(string folder)
            {
                if (string.IsNullOrEmpty(folder)) return null;
                if (prints.TryGetValue(folder, out var fp)) return fp;
                var names = FileNames(folder);
                fp = global::Spor.Rmm.Fingerprint(names, FileNames(Path.Combine(folder, "DesktopClient")));
                // a program in the DesktopClient folder: the markers are one level up
                if (fp == null && Path.GetFileName(folder).Equals("DesktopClient", StringComparison.OrdinalIgnoreCase))
                    fp = global::Spor.Rmm.Fingerprint(FileNames(Path.GetDirectoryName(folder)), names);
                return prints[folder] = fp;
            }
            foreach (var p in progs)
            {
                try
                {
                    if (!File.Exists(p)) continue;
                    var sg = Signature.Check(p);
                    var signer = (sg.Signer ?? "").Replace(" (catalog)", "").Replace(" (package)", "");
                    if (Masquerade.MicrosoftSigned(signer, sg.Valid)) continue;
                    var (company, product, desc) = Signature.Meta(p);
                    var tool = global::Spor.Rmm.Match(global::Spor.Rmm.Tools, signer, sg.Valid, company, product, desc);
                    string how = tool == null ? null : tool.Signer == "*" ? "product " + (product ?? desc ?? company) : "signer " + signer;
                    var folder = Path.GetDirectoryName(p);
                    if (tool == null && !folder.StartsWith(c.WinDir, StringComparison.OrdinalIgnoreCase) && PrintOf(folder) is string fp)
                    {
                        tool = global::Spor.Rmm.Tools.FirstOrDefault(r => r.Tool.Equals(fp, StringComparison.OrdinalIgnoreCase))
                               ?? new RmmTool { Tool = fp, Category = "remote", Names = new Regex(Regex.Escape(fp), Util.RX) };
                        how = $"its folder holds {fp}'s files (Bitbound.SimpleMessenger.dll, *.Libraries.Signalr.Client.dll, *.Agent.Common.dll, an Avalonia DesktopClient)";
                    }
                    if (tool == null) continue;
                    DateTime? installed = null;
                    try { installed = File.GetCreationTimeUtc(p); } catch { }
                    found.Add((tool, p, installed, how));
                }
                catch (Exception e) { c.Err.Add("remote access tool " + p + ": " + e.Message); }
            }
            var t = new Table("@installed", "[tool", "*program", "!status", "=kind", "=details", "<flags");
            var stacked = global::Spor.Rmm.Stacked(found.Where(f => f.Tool.Remote).Select(f => (f.Tool.Tool, f.Installed)));
            foreach (var g in found.GroupBy(f => f.Tool.Tool, Util.IC).OrderBy(g => g.Min(f => f.Installed ?? DateTime.MaxValue)))
            {
                var tool = g.First().Tool;
                // the program a service runs first (ControlR: the service program, then the ones it starts)
                var items = g.OrderBy(f => services.ContainsKey(f.Path) ? 0 : 1).ThenBy(f => f.Installed ?? DateTime.MaxValue).ToList();
                var main = items[0];
                var svcNames = items.SelectMany(f => services.TryGetValue(f.Path, out var l) ? l : new List<string>()).Distinct(Util.IC).ToList();
                var reasons = new List<string>();
                if (tool.Remote && items.All(f => global::Spor.Rmm.Renamed(tool, f.Path, svcNames)))
                    reasons.Add($"remote access tool {tool.Tool} under other names: {Rules.Fix(main.Path)}" + (svcNames.Count > 0 ? ", service " + string.Join(", ", svcNames) : ""));
                if (tool.Remote && stacked.TryGetValue(tool.Tool, out var others))
                    reasons.Add("installed within 24 hours of " + string.Join(", ", others.Select(o => $"{o.Tool} ({Log.T(o.T)})")));
                var fl = new List<string> { "!remote-access" };
                if (reasons.Count > 0) fl.Add(global::Spor.Rmm.SuspiciousFlag);
                var kind = tool.Remote ? "remote access" : "device sharing";
                var f0 = c.F(main.Path);
                var details = string.Join("; ", new[] { main.How, svcNames.Count > 0 ? "service " + string.Join(", ", svcNames) : null }.Where(x => x != null));
                t.Add(Log.T(main.Installed), tool.Tool, f0.Path, f0.Status, kind, details, Rules.FlagCol(fl));
                foreach (var f in items.Skip(1)) t.More("program", c.File(f.Path));
                var item = $"{kind} tool {tool.Tool}: {f0.Path}";
                foreach (var r in reasons)
                {
                    Why.Add(item, global::Spor.Rmm.SuspiciousFlag, r);
                    foreach (var f in items) Why.Add(f.Path, global::Spor.Rmm.SuspiciousFlag, r);
                }
                if (reasons.Count > 0) foreach (var f in items) c.MarkPath(f.Path, global::Spor.Rmm.SuspiciousFlag);
                c.Find(main.Installed, item, details, fl);
                c.Event(main.Installed, "RMM", main.Path, $"{kind} tool {tool.Tool}: program file created", reasons.Count > 0 ? new List<string> { global::Spor.Rmm.SuspiciousFlag } : null);
            }
            // installed programs of a tool whose program was not found (not running, no service): context from the Uninstall keys
            var shown = new HashSet<string>(found.Select(f => f.Tool.Tool), Util.IC);
            foreach (var o in c.Observed.Where(o => o.Kind == "software"))
            {
                var parts = o.Value.Split(new[] { " | " }, StringSplitOptions.None);
                if (parts.Length < 3) continue;
                var tool = global::Spor.Rmm.Tools.FirstOrDefault(r => r.Signer != "*" && parts[2].IndexOf(r.Signer, StringComparison.OrdinalIgnoreCase) >= 0
                                                        && (r.Product == null || r.Product.IsMatch(parts[0])));
                if (tool == null || !shown.Add(tool.Tool)) continue;
                var kind = tool.Remote ? "remote access" : "device sharing";
                t.Add(Log.T(o.T), tool.Tool, Rules.Fix(o.Item ?? parts[0]), "-", kind, "installed program (Uninstall key), no service or process of it found", Rules.FlagCol(new List<string> { "!remote-access" }));
                c.Find(o.T, $"{kind} tool {tool.Tool}: {Rules.Fix(o.Item ?? parts[0])}", null, Rules.InfoFlag("!remote-access"));
            }
            OnDisk(c, t, shown, new HashSet<string>(progs, Util.IC));
            t.WriteTo(c.Out, "none of the tools in resources/rmm.txt");
        }

        internal static readonly Regex Installer = new Regex(@"\.(exe|msi)$", Util.RX);

        /// <summary>
        /// Remote control tools that are only on disk: programs and installers the timeline or NEW FILES has in a drop location
        /// (autumn-hawk: Downloads\ScreenConnect.ClientSetup.exe), found by signer and version information, so also renamed ones. One line per tool
        /// that is not listed already (shown). Context (!remote-access) only: a download is no installation, so it is never
        /// !suspicious-rmm and does not count as stacked.
        /// </summary>
        internal static void OnDisk(Ctx c, Table t, HashSet<string> shown, HashSet<string> started)
        {
            var files = c.Events.Where(e => e.Path != null).Select(e => (e.Path, e.Src)).Concat(c.NewPrograms.Select(p => (Path: p, Src: "NEW")))
                                .Where(e => Installer.IsMatch(e.Path) && Rules.DrivePath.IsMatch(e.Path) && Rules.DropLocation(e.Path))
                                .GroupBy(e => c.RealCase(e.Path), Util.IC).Where(g => !started.Contains(g.Key) && File.Exists(g.Key)).ToList();
            Signature.Prewarm(files.Select(g => g.Key).ToList());
            var found = new List<(RmmTool Tool, string Path, DateTime? Created, string Traces)>();
            foreach (var g in files)
            {
                try
                {
                    var sg = Signature.Check(g.Key);
                    var signer = (sg.Signer ?? "").Replace(" (catalog)", "").Replace(" (package)", "");
                    if (Masquerade.MicrosoftSigned(signer, sg.Valid)) continue;
                    var (company, product, desc) = Signature.Meta(g.Key);
                    var tool = global::Spor.Rmm.OnDisk(global::Spor.Rmm.Tools, g.Key, signer, sg.Valid, company, product, desc);
                    if (tool == null || shown.Contains(tool.Tool)) continue;
                    found.Add((tool, g.Key, File.GetCreationTimeUtc(g.Key), global::Spor.Rmm.RunTraces(g.Select(e => e.Src))));
                }
                catch (Exception e) { c.Err.Add("remote access tool " + g.Key + ": " + e.Message); }
            }
            foreach (var g in found.GroupBy(f => f.Tool.Tool, Util.IC).OrderBy(g => g.Min(f => f.Created)))
            {
                var items = g.OrderBy(f => f.Created).ToList();
                var main = items[0];
                var fl = new List<string> { "!remote-access" };
                var f0 = c.F(main.Path);
                var details = "on disk, no service, task or process found; " + main.Traces;
                t.Add(Log.T(main.Created), main.Tool.Tool, f0.Path, f0.Status, "remote access", details, Rules.FlagCol(fl));
                foreach (var f in items.Skip(1)) t.More("program", c.File(f.Path) + " => " + f.Traces);
                shown.Add(main.Tool.Tool);
                c.Find(main.Created, $"remote access tool {main.Tool.Tool}: {f0.Path}", details, fl);
            }
        }
    }
}
