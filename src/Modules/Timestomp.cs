using System;
using System.Text.RegularExpressions;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace Spor.Modules
{
    /// <summary>
    /// Timestomping: files whose timestamps were set back to hide when they arrived. Reads the NTFS change journal (USN) of every
    /// fixed NTFS drive: files with a "basic info change" (timestamps or attributes set) in the time window are scored:
    ///   creation time before the journal's "file create" event by more than a day   +4
    ///   creation / modification time on an exact hour +3, exact minute +2, zero sub-seconds +2, only milliseconds +1
    ///   (SetFileTime-style values; real NTFS times have 100 ns precision)
    ///   both times more than 7 days before the change, without a create event in the journal   +1
    /// Files with a score of MinScore or more are listed. Archive extraction sets round modification times (zip stores 2-second
    /// times), so one round time alone is not enough.
    /// </summary>
    class Timestomp : IModule
    {
        public string Id => "timestomp";
        public string Name => "TIMESTOMPING";
        public string Description => "files with faked timestamps (NTFS change journal)";

        const int MinScore = 3;
        /// <summary>With the whitelist: only file types malware runs or hides in. Sync clients (Nextcloud, Dropbox, OneDrive), driver
        /// installs and media tools set round times on documents, pictures and .inf/.cat files all the time.</summary>
        static readonly Regex Types = new Regex(@"\.(exe|dll|sys|scr|com|pif|cpl|ocx|drv|efi|msi|msp|jar|ps1|psm1|bat|cmd|vbs|vbe|js|jse|wsf|wsh|wsc|sct|hta|py|pyw|au3|a3x|ahk|lnk|url|zip|rar|7z|cab|iso|img|vhdx?)$", Util.RX);
        Ctx c;

        // ---- NTFS change journal ----
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern SafeFileHandle CreateFile(string name, uint access, FileShare share, IntPtr sa, FileMode mode, uint flags, IntPtr template);
        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool DeviceIoControl(SafeFileHandle h, uint code, byte[] inBuf, int inSize, byte[] outBuf, int outSize, out int returned, IntPtr ov);
        [DllImport("kernel32.dll", SetLastError = true)]
        static extern SafeFileHandle OpenFileById(SafeFileHandle volume, ref FILE_ID_DESCRIPTOR id, uint access, FileShare share, IntPtr sa, uint flags);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern uint GetFinalPathNameByHandle(SafeFileHandle h, StringBuilder path, int size, uint flags);

        [StructLayout(LayoutKind.Sequential)]
        struct FILE_ID_DESCRIPTOR { public int Size; public int Type; public long FileId; public long Pad; }   // Type 0 = 64-bit file ID (union with 128-bit)

        const uint FSCTL_QUERY_USN_JOURNAL = 0x000900f4, FSCTL_READ_USN_JOURNAL = 0x000900bb;
        const uint USN_REASON_FILE_CREATE = 0x100, USN_REASON_FILE_DELETE = 0x200, USN_REASON_RENAME_OLD = 0x1000, USN_REASON_RENAME_NEW = 0x2000,
                   USN_REASON_BASIC_INFO_CHANGE = 0x8000;

        public void Execute(Ctx ctx)
        {
            c = ctx;
            c.Out.Comment($"Files whose timestamps were set in the last {c.Opt.Days} days (NTFS change journal), most suspicious first, from {MinScore} points: +4 creation time before the real creation,");
            c.Out.Comment("+3 round creation time, +1 millisecond-only creation time, +1 round modification time, +1 both times over 7 days old" +
                          (Rules.Whitelist ? "; only programs, scripts, shortcuts, archives and disk images." : "."));
            c.Out.Comment("B = creation (born) time, M = modification time, as the file has them now.");
            var t = new Table("@info changed", "!status", "B", "M", "*file");
            var found = new List<(DateTime Changed, int Score, string Path, string Status, DateTime Created, DateTime Modified, List<string> Signals)>();
            var gone = new List<(DateTime Created, DateTime Deleted, string Path)>();
            foreach (var d in DriveInfo.GetDrives())
            {
                try { if (d.DriveType != DriveType.Fixed || d.DriveFormat != "NTFS") continue; } catch { continue; }
                var drive = d.Name.TrimEnd('\\');
                try { Scan(drive, found, gone); }
                catch (Exception e) { c.Err.Add(drive + ": " + e.Message); }
            }
            // Windows Update's packages keep the times they were built with (Deployment.cab, ...): whitelist
            int wu = Rules.Whitelist ? found.RemoveAll(x => Rules.InWindowsUpdateFolder(x.Path)) : 0;
            if (wu > 0) c.Out.Comment($"Hidden: {Util.Plural(wu, "file", "files")} in Windows Update's download folder (SoftwareDistribution; -nowhitelist lists them).");
            // Windows' own staging and servicing folders (reset, upgrade, CBS logs) and files a well-known publisher signed validly keep the
            // times they were built with
            int win = Rules.Whitelist ? found.RemoveAll(x => WindowsStaging.IsMatch(x.Path) || c.ByTrustedSigner(x.Path)) : 0;
            if (win > 0) c.Out.Comment($"Hidden: {Util.Plural(win, "file", "files")} in Windows' reset / upgrade / servicing folders or validly signed by a well-known publisher (-nowhitelist lists them).");
            // an install's files keep the times of its package (an MSI writes LibreOffice's 465 .jar, .py and .dll files with the times
            // they were built): files of an installed program's folder written while it was installed are one comment per install
            var foldedPaths = new HashSet<string>(Util.IC);
            if (Rules.Whitelist)
            {
                var folded = found.Select(x => (x, In: c.InstallOf(x.Path))).Where(y => InstallFold(y.x.Path, y.x.Changed, y.In.Time)).ToList();
                foreach (var g in folded.GroupBy(y => y.In.Folder, Util.IC).OrderBy(g => g.Min(y => y.x.Changed)))
                {
                    var name = g.First().In.Name ?? "a program";
                    var examples = g.OrderByDescending(y => y.x.Score).Take(3).Select(y => Path.GetFileName(y.x.Path));
                    c.Out.Comment($"Hidden: {Util.Plural(g.Count(), "file", "files")} with package timestamps written during the install of {name} into {g.Key}, " +
                                  $"e.g. {string.Join(", ", examples)} (-nowhitelist lists them).");
                    c.Event(g.Max(y => y.x.Changed), "STP", null,
                            text: $"{Util.Plural(g.Count(), "file", "files")} with package timestamps written during the install of {name} into {g.Key} (see TIMESTOMPING)");
                    var paths = new HashSet<string>(g.Select(y => y.x.Path), Util.IC);
                    found.RemoveAll(x => paths.Contains(x.Path));
                    foldedPaths.UnionWith(paths);
                }
            }
            // an installer's files keep the times of the package: three or more files of one folder with the same creation second are one line
            var heads = new List<(DateTime Changed, string Path, string Status, DateTime Created, DateTime Modified, int Others)>();
            foreach (var g in Batches(found.Select(x => (x.Path, x.Created)).ToList())
                .Select(b => found.Where(x => b.Contains(x.Path)).OrderByDescending(x => x.Score).ThenByDescending(x => x.Changed).ToList())
                .OrderByDescending(g => g[0].Score).ThenByDescending(g => g[0].Changed))
            {
                var x = g[0];
                t.Add(Log.T(x.Changed), x.Status, Exact(x.Created), Exact(x.Modified), x.Path);
                foreach (var s in x.Signals) t.More("signal", s);
                var others = g.Skip(1).Select(o => Path.GetFileName(o.Path)).ToList();
                if (others.Count > 0) t.More("same times", Util.Plural(others.Count, "more file", "more files") + " in this folder: " + Util.Clip(string.Join(", ", others), 200));
                if (x.Score >= MinScore) heads.Add((x.Changed, x.Path, x.Status, x.Created, x.Modified, others.Count));
            }
            // bursts (10 or more such files under one install root within 5 minutes, chained while no pause is longer: a sync client, an unpacked game, a setup without an
            // Uninstall key) are one flagged timeline line, so they are one SUMMARY line; this section keeps every file. A file in a drop
            // location, with a strong flag of its own or an unsigned program stays a line of its own.
            var burst = Rules.Whitelist ? Bursts(heads.Select(h => (h.Path, h.Changed, 1 + h.Others, BurstKeeps(h.Path, h.Status))).ToList())
                                        : new Dictionary<string, (string Root, int More)>();
            foreach (var h in heads)
            {
                var fl = new List<string> { "!timestomped" };
                if (burst.TryGetValue(h.Path, out var b))
                {
                    if (b.Root == null) continue;   // folded into its burst's first line
                    c.Event(h.Changed, "STP", h.Path, StpDetail(h.Created, h.Modified) + $"; +{b.More} more files with set times under {b.Root}\\ in one burst ({BurstMin}+ within {BurstSpan.TotalMinutes:0} minutes, no longer pause; see TIMESTOMPING)", fl);
                    continue;
                }
                c.Event(h.Changed, "STP", h.Path, StpDetail(h.Created, h.Modified) + (h.Others > 0 ? $"; +{h.Others} more files in this folder with the same creation time" : ""), fl);
            }
            // the files NEW FILES found written in the window with older times (their timeline lines are written there)
            var listed = new HashSet<string>(found.Select(x => x.Path).Concat(foldedPaths), Util.IC);
            bool Hidden(string p) => Rules.Whitelist && (Rules.InWindowsUpdateFolder(p) || WindowsStaging.IsMatch(p) || c.ByTrustedSigner(p));   // as above
            foreach (var b in c.Backdated.Where(b => !Hidden(b.Path) && listed.Add(b.Path)))
            {
                var f = c.F(b.Path);
                t.Add(Log.T(b.Changed), f.Status, Exact(b.Created), Exact(b.Modified), f.Path);
                t.More("signal", "written in the time window with older times (NEW FILES)");
            }
            t.WriteTo(c.Out);
            ShortLivedFiles(gone);
        }

        /// <summary>At most this many created-and-deleted files are listed (and put on the timeline), the newest.</summary>
        const int ShortLivedMax = 40;

        /// <summary>PowerShell's AppLocker test scripts: created and deleted at every start of PowerShell.</summary>
        static readonly Regex PolicyTest = new Regex(@"\\__PSScriptPolicyTest_[^\\]*$", Util.RX);

        /// <summary>The Windows folder (Windows\Temp): Windows Update and installers running as SYSTEM create and delete scripts there all day.</summary>
        static readonly Regex InWindows = new Regex(@"^[a-z]:\\windows\\", Util.RX);

        /// <summary>
        /// Folders installers unpack into and delete again: Inno Setup's is-*.tmp, NSIS's ns*.tmp, PyInstaller's _MEI*, any *.tmp folder,
        /// WiX Burn's .be and .cr folders (Temp\{GUID}\.be\vc_redist.exe).
        /// </summary>
        static readonly Regex InstallerTemp = new Regex(@"\\([^\\]+\.tmp|_MEI\d+|~ns[a-z]+\.tmp|\.be|\.cr)\\", Util.RX);

        static readonly Regex ProgramExt = new Regex(@"\.(exe|dll|scr|com|pif|cpl)$", Util.RX);

        /// <summary>(pure) A name ShortLived can keep (a program or a script read for content): the cheap test before its folder is looked up.</summary>
        internal static bool ShortLivedName(string name) => ProgramExt.IsMatch(name ?? "") || Files.ContentTypes.IsMatch(name ?? "");

        /// <summary>
        /// (pure) A file created and deleted again in the time window worth listing: a script where NEW FILES reads scripts
        /// (Files.ReadsContent: cmd, PowerShell, WSH, HTA in a drop location or a random-named folder, in Temp at most one folder
        /// down), or a program in a drop location or a random-named folder; not in the Windows folder, not PowerShell's AppLocker test scripts, not in an
        /// installer's unpack folder. A ClickFix command's payload often deletes itself (retro-tile: AppData\Local\RVLTL3XHLZ91\HOST.BAT).
        /// </summary>
        internal static bool ShortLived(string path)
        {
            if (string.IsNullOrEmpty(path) || PolicyTest.IsMatch(path) || InstallerTemp.IsMatch(path) || InWindows.IsMatch(path)) return false;
            if (ProgramExt.IsMatch(path)) return (Rules.DropLocation(path) || Names.RandomFolder(path)) && Files.NotDeepInTemp(path);
            return Files.ReadsContent(path, 0);
        }

        /// <summary>Programs and scripts created and deleted again (ShortLived): a subsection, and USN timeline lines the ClickFix checks read.</summary>
        void ShortLivedFiles(List<(DateTime Created, DateTime Deleted, string Path)> gone)
        {
            var list = gone.Where(g => g.Created >= c.Since).GroupBy(g => g.Path + "|" + g.Created.Ticks, Util.IC).Select(g => g.First())
                           .OrderByDescending(g => g.Created).ToList();
            c.Out.Sub("Programs and scripts created and deleted again",
                "From the change journal: cmd, PowerShell, WSH and HTA scripts and programs in Temp (at most one folder down), Downloads, Desktop, the top of AppData or ProgramData, or a random-named folder.\n" +
                "A ClickFix payload often deletes itself. The Windows folder, installer unpack folders (*.tmp, _MEI*, .be, .cr) and PowerShell's test scripts are left out.\n" +
                "time = created");
            if (list.Count == 0) { c.Out.None(); return; }
            if (list.Count > ShortLivedMax) c.Out.Comment($"The newest {ShortLivedMax} of {list.Count}.");
            var t = new Table("@created", "!status", "deleted", "*file");
            foreach (var g in list.Take(ShortLivedMax).OrderBy(g => g.Created))
            {
                var f = c.F(g.Path, false);
                t.Add(Log.T(g.Created), f.Status, Log.T(g.Deleted), f.Path);   // "deleted <time>": a labeled column
                c.Event(g.Created, "USN", g.Path, $"deleted {Log.T(g.Deleted)} (change journal)", noHash: true);
            }
            t.WriteTo(c.Out);
        }

        /// <summary>How long before / after an Uninstall key was written an install writes its files (InstallFold).</summary>
        internal static readonly TimeSpan InstallBefore = TimeSpan.FromMinutes(30), InstallAfter = TimeSpan.FromMinutes(5);

        /// <summary>
        /// (pure) A file whose times were set while its program was installed (installed = the latest write of the Uninstall key whose
        /// folder holds it, Ctx.InstallOf): changed from InstallBefore before to InstallAfter after it. Never a file in a drop location
        /// or with a strong flag of its own (integration plan rule 7: nothing that could be malware is hidden).
        /// </summary>
        internal static bool InstallFold(string path, DateTime changed, DateTime? installed) =>
            installed.HasValue && changed >= installed.Value - InstallBefore && changed <= installed.Value + InstallAfter
            && !Rules.DropLocation(path) && Rules.Strong(Rules.Flags(path)).Count == 0;

        internal const int BurstMin = 10;
        internal static readonly TimeSpan BurstSpan = TimeSpan.FromMinutes(5);
        static readonly Regex Binary = new Regex(@"\.(exe|dll|sys|scr|com|cpl|ocx|drv|efi)$", Util.RX);

        /// <summary>
        /// (pure) A file that keeps its own timeline line (and SUMMARY line) in a burst: in a drop location, a strong flag of its own,
        /// or a program or library without a valid signature (status from Ctx.F).
        /// </summary>
        internal static bool BurstKeeps(string path, string status) =>
            Rules.DropLocation(path) || Rules.Strong(Rules.Flags(path)).Count > 0 || (Binary.IsMatch(path ?? "") && Ctx.BadSig(status));

        static readonly Regex[] BurstRoots =
        {
            new Regex(@"^(.*?\\AppData\\(Local|Roaming|LocalLow)\\[^\\]+)\\", Util.RX), new Regex(@"^([a-z]:\\ProgramData\\[^\\]+)\\", Util.RX),
            new Regex(@"^([a-z]:\\Program Files( \(x86\))?\\[^\\]+)\\", Util.RX), new Regex(@"^([a-z]:\\Users\\[^\\]+\\[^\\]+)\\", Util.RX),
            new Regex(@"^([a-z]:\\[^\\]+\\[^\\]+)\\", Util.RX),
        };

        /// <summary>
        /// (pure) The folder a burst of set times is counted in: one level below AppData\Local|Roaming|LocalLow, ProgramData, Program
        /// Files or a profile (OneDrive, Documents), else two levels below the drive (F:\Documents\Project), else the file's folder.
        /// </summary>
        internal static string BurstRoot(string p)
        {
            foreach (var rx in BurstRoots) { var m = rx.Match(p ?? ""); if (m.Success) return m.Groups[1].Value; }
            return Util.Folder(p);
        }

        /// <summary>
        /// (pure) Bursts of files with set times: BurstMin or more (count = the file and the files of its same-second batch) under one
        /// BurstRoot within BurstSpan of one file, files that keep their line (keep) left out. The burst is the whole chain of files
        /// under the root with no pause longer than BurstSpan around it (an app unpacking for half an hour is one line, not one per 5
        /// minutes, also when it slows down in the middle). Path -> (root, files more) for each burst's first file, (null, 0) for the
        /// others in it; files in no burst are not in the result.
        /// </summary>
        internal static Dictionary<string, (string Root, int More)> Bursts(List<(string Path, DateTime Changed, int Count, bool Keep)> files)
        {
            var res = new Dictionary<string, (string, int)>(Util.IC);
            foreach (var g in files.Where(f => !f.Keep).GroupBy(f => BurstRoot(f.Path), Util.IC))
            {
                var chain = new List<(string Path, DateTime Changed, int Count, bool Keep)>();
                bool Dense()   // a window of BurstSpan with BurstMin files, more than one line
                {
                    int sum = 0;
                    for (int i = 0, j = 0; i < chain.Count; sum -= chain[i].Count, i++)
                    {
                        while (j < chain.Count && chain[j].Changed - chain[i].Changed <= BurstSpan) sum += chain[j++].Count;
                        if (j - i > 1 && sum >= BurstMin) return true;
                    }
                    return false;
                }
                void Close()
                {
                    if (Dense())
                    {
                        res[chain[0].Path] = (g.Key, chain.Sum(r => r.Count) - 1);
                        foreach (var r in chain.Skip(1)) res[r.Path] = (null, 0);
                    }
                    chain.Clear();
                }
                foreach (var f in g.OrderBy(f => f.Changed))
                {
                    if (chain.Count > 0 && f.Changed - chain[chain.Count - 1].Changed > BurstSpan) Close();
                    chain.Add(f);
                }
                Close();
            }
            return res;
        }

        /// <summary>Windows' reset ($SysReset), upgrade ($WINDOWS.~BT) and servicing log (Logs\CBS) folders: their files keep build times.</summary>
        internal static readonly Regex WindowsStaging = new Regex(@"^[a-z]:\\(\$SysReset|\$WINDOWS\.~BT|Windows\\Logs\\CBS)\\", Util.RX);

        /// <summary>
        /// (pure) The files in groups: three or more files of one folder with the same creation second are one group (an installer's
        /// package times), every other file a group of its own. Paths in each group.
        /// </summary>
        internal static List<List<string>> Batches(List<(string Path, DateTime Created)> files)
        {
            var groups = files.GroupBy(f => (Folder: (Path.GetDirectoryName(f.Path) ?? "").ToLowerInvariant(), B: f.Created.ToString("yyyyMMddHHmmss", CultureInfo.InvariantCulture)))
                              .ToList();
            var result = new List<List<string>>();
            foreach (var g in groups)
            {
                if (g.Count() >= 3) result.Add(g.Select(f => f.Path).ToList());
                else result.AddRange(g.Select(f => new List<string> { f.Path }));
            }
            return result;
        }

        /// <summary>The timeline detail of a file whose timestamps were set: "set: B created, M modified", full 7-digit fractions (the evidence).</summary>
        internal static string StpDetail(DateTime created, DateTime modified) => $"set: B {Exact(created)}, M {Exact(modified)}";

        /// <summary>A file time with all 7 fraction digits ("2026-10-27 09:22:42.0000000"), whatever the PC's culture.</summary>
        static string Exact(DateTime t) => t.ToString("yyyy-MM-dd HH:mm:ss.fffffff", CultureInfo.InvariantCulture);

        void Scan(string drive, List<(DateTime, int, string, string, DateTime, DateTime, List<string>)> found, List<(DateTime, DateTime, string)> gone)
        {
            using (var vol = CreateFile(@"\\.\" + drive, 0x80000000, FileShare.ReadWrite | FileShare.Delete, IntPtr.Zero, FileMode.Open, 0, IntPtr.Zero))
            {
                if (vol.IsInvalid) throw new Exception("cannot open the volume (error " + Marshal.GetLastWin32Error() + ")");
                var jd = new byte[80];
                if (!DeviceIoControl(vol, FSCTL_QUERY_USN_JOURNAL, null, 0, jd, jd.Length, out _, IntPtr.Zero))
                    throw new Exception("no change journal (error " + Marshal.GetLastWin32Error() + ")");
                ulong journalId = BitConverter.ToUInt64(jd, 0);
                long firstUsn = BitConverter.ToInt64(jd, 8), nextUsn = BitConverter.ToInt64(jd, 16);

                var infoChange = new Dictionary<long, DateTime>();   // file ID -> newest basic info change
                var created = new Dictionary<long, DateTime>();      // file ID -> first create
                // NTFS tunneling: when a name disappears from a folder (delete, rename away) and a file gets that name again within 15 s,
                // NTFS gives it the old creation time. Safe-save (write temp, rename over the original) does this all the time.
                var vacated = new Dictionary<string, List<DateTime>>(StringComparer.OrdinalIgnoreCase);   // "parent|name" -> times
                var named = new Dictionary<long, List<(DateTime T, string Key)>>();                       // file ID -> (create / rename-to time, "parent|name")
                var dirs = new Dictionary<long, (long Parent, string Name)>();                            // folder ID -> parent and name (deleted folders too)
                var died = new Dictionary<long, (DateTime T, long Parent, string Name)>();                // file ID -> deleted, and its name then
                DateTime? earliest = null; long records = 0;
                var req = new byte[40];   // READ_USN_JOURNAL_DATA_V0
                var buf = new byte[1 << 20];
                long usn = firstUsn;
                while (usn < nextUsn)
                {
                    Array.Clear(req, 0, req.Length);
                    BitConverter.GetBytes(usn).CopyTo(req, 0);
                    BitConverter.GetBytes(USN_REASON_FILE_CREATE | USN_REASON_BASIC_INFO_CHANGE | USN_REASON_FILE_DELETE | USN_REASON_RENAME_OLD | USN_REASON_RENAME_NEW).CopyTo(req, 8);
                    BitConverter.GetBytes(journalId).CopyTo(req, 32);
                    if (!DeviceIoControl(vol, FSCTL_READ_USN_JOURNAL, req, req.Length, buf, buf.Length, out int n, IntPtr.Zero) || n <= 8) break;
                    long next = BitConverter.ToInt64(buf, 0);
                    for (int o = 8; o + 60 <= n;)
                    {
                        int len = BitConverter.ToInt32(buf, o);
                        if (len <= 0) break;
                        if (BitConverter.ToUInt16(buf, o + 4) == 2)   // USN_RECORD_V2
                        {
                            long id = BitConverter.ToInt64(buf, o + 8), parent = BitConverter.ToInt64(buf, o + 16);
                            var ts = DateTime.FromFileTimeUtc(BitConverter.ToInt64(buf, o + 32));
                            uint reason = BitConverter.ToUInt32(buf, o + 40), attr = BitConverter.ToUInt32(buf, o + 52);
                            int nl = BitConverter.ToUInt16(buf, o + 56), no = BitConverter.ToUInt16(buf, o + 58);
                            var name = o + no + nl <= n ? Encoding.Unicode.GetString(buf, o + no, nl) : "";
                            var key = parent + "|" + name;
                            records++;
                            if (earliest == null || ts < earliest) earliest = ts;
                            if ((attr & 0x10) != 0 && name.Length > 0) dirs[id] = (parent, name);   // a folder: its name for paths of deleted files
                            if ((attr & 0x10) == 0 && ts >= c.Since.AddMinutes(-1))   // not a directory
                            {
                                if ((reason & USN_REASON_FILE_DELETE) != 0) died[id] = (ts, parent, name);   // the name it had last (a rename before)
                                if ((reason & USN_REASON_BASIC_INFO_CHANGE) != 0 && (!infoChange.TryGetValue(id, out var x) || ts > x)) infoChange[id] = ts;
                                if ((reason & USN_REASON_FILE_CREATE) != 0 && (!created.TryGetValue(id, out var y) || ts < y)) created[id] = ts;
                                if ((reason & (USN_REASON_FILE_DELETE | USN_REASON_RENAME_OLD)) != 0)
                                { if (!vacated.TryGetValue(key, out var l)) vacated[key] = l = new List<DateTime>(); l.Add(ts); }
                                if ((reason & (USN_REASON_FILE_CREATE | USN_REASON_RENAME_NEW)) != 0)
                                { if (!named.TryGetValue(id, out var l)) named[id] = l = new List<(DateTime, string)>(); l.Add((ts, key)); }
                            }
                        }
                        o += len;
                    }
                    if (next <= usn) break;
                    usn = next;
                }
                c.Out.Comment($"{drive} change journal: {records} records{(earliest.HasValue ? " back to " + Log.T(earliest) : "")}, {infoChange.Count} files with changed timestamps");
                // created and deleted again in the window: the folder from the volume, or from the journal's folder records when it is gone too
                var folders = new Dictionary<long, string>();
                string Folder(long id, int depth)
                {
                    if (folders.TryGetValue(id, out var p)) return p;
                    p = PathOf(vol, id);
                    if (p == null && depth < 64 && dirs.TryGetValue(id, out var dd) && Folder(dd.Parent, depth + 1) is string up) p = up.TrimEnd('\\') + "\\" + dd.Name;
                    return folders[id] = p;
                }
                foreach (var kv in died)
                {
                    if (!created.TryGetValue(kv.Key, out var b) || b > kv.Value.T || !ShortLivedName(kv.Value.Name)) continue;
                    var dir = Folder(kv.Value.Parent, 0);
                    var path = dir == null ? null : dir.TrimEnd('\\') + "\\" + kv.Value.Name;
                    if (ShortLived(path)) gone.Add((b, kv.Value.T, path));
                }
                bool Tunneled(long id) => named.TryGetValue(id, out var l) && l.Any(x => vacated.TryGetValue(x.Key, out var v) && v.Any(t => t <= x.T.AddSeconds(1) && t >= x.T.AddSeconds(-16)));

                foreach (var kv in infoChange)
                {
                    var path = PathOf(vol, kv.Key);
                    if (path == null || !File.Exists(path)) continue;   // deleted since
                    if (Rules.Whitelist && (!Types.IsMatch(path) || (c.TrustedFile(path) && Signature.Applies(path)))) continue;   // data files, signed executables in Windows / Program Files
                    DateTime ct, mt;
                    try { ct = File.GetCreationTimeUtc(path); mt = File.GetLastWriteTimeUtc(path); } catch { continue; }
                    int score = 0; var sig = new List<string>();
                    Round(ct, "creation time", true, ref score, sig);
                    Round(mt, "modification time", false, ref score, sig);
                    if (created.TryGetValue(kv.Key, out var cr))
                    {
                        if (ct < cr.AddDays(-1))
                        {
                            // not when tunneled: safe-save replaced the name within 15 s, NTFS kept the old creation time
                            if (!Tunneled(kv.Key)) { score += 4; sig.Add($"creation time {Log.T(ct)} is before the file was actually created ({Log.T(cr)}, change journal)"); }
                        }
                    }
                    else if (score > 0 && ct < kv.Value.AddDays(-7) && mt < kv.Value.AddDays(-7))
                    {
                        score += 1; sig.Add("both times are more than 7 days before the timestamp change");
                    }
                    if (score < (Rules.Whitelist ? MinScore : 1)) continue;
                    if (Rules.Whitelist && FrstSqlite(path, kv.Value)) continue;   // FRST's own SQLite DLLs (C:\FRST\bin)
                    found.Add((kv.Value, score, c.F(path).Path, c.F(path).Status, ct, mt, sig));
                }
            }
        }

        /// <summary>
        /// Round values are what SetFileTime-based tools write; real NTFS times have 100 ns precision. Creation times count more:
        /// archive extraction and installers set round MODIFICATION times all the time (zip stores 2-second times), creation times rarely.
        /// </summary>
        internal static readonly Regex FrstExe = new Regex(@"\\FRST(64)?(English)?( ?\(\d+\))?\.exe$", RegexOptions.IgnoreCase);   // FRSTEnglish.exe too

        /// <summary>
        /// FRST unpacks its SQLite DLL to C:\FRST\bin with the file's original (old, whole-second) times every time it runs.
        /// Not counted only if it is exactly that file on the system drive and an FRST program ran within 15 minutes of the timestamp change.
        /// </summary>
        bool FrstSqlite(string path, DateTime changed)
        {
            if (!Regex.IsMatch(path, @"^[A-Z]:\\FRST\\bin\\sqlite3(_x64)?\.dll$", RegexOptions.IgnoreCase)
                || !path.Substring(0, 2).Equals(c.SystemDrive, StringComparison.OrdinalIgnoreCase)) return false;
            return c.Events.Any(e => e.Path != null && FrstExe.IsMatch(e.Path) && Math.Abs((e.T - changed).TotalMinutes) <= 15);
        }

        static void Round(DateTime t, string what, bool creation, ref int score, List<string> sig)
        {
            if (t.Ticks % 10000000 == 0)
            {
                var how = t.Minute == 0 && t.Second == 0 ? "on an exact hour" : t.Second == 0 ? "on an exact minute" : "with zero sub-seconds";
                score += creation ? 3 : 1;
                sig.Add($"{what} {how} ({t:yyyy-MM-dd HH:mm:ss.fffffff})");
            }
            else if (creation && t.Ticks % 10000 == 0) { score += 1; sig.Add($"{what} is only millisecond-precise ({t:yyyy-MM-dd HH:mm:ss.fffffff})"); }
        }

        static string PathOf(SafeFileHandle vol, long id)
        {
            var d = new FILE_ID_DESCRIPTOR { Size = Marshal.SizeOf(typeof(FILE_ID_DESCRIPTOR)), Type = 0, FileId = id };
            using (var h = OpenFileById(vol, ref d, 0x80 /* FILE_READ_ATTRIBUTES */, FileShare.ReadWrite | FileShare.Delete, IntPtr.Zero, 0x02000000 /* backup semantics */))
            {
                if (h.IsInvalid) return null;
                var sb = new StringBuilder(32768);
                uint n = GetFinalPathNameByHandle(h, sb, sb.Capacity, 0);
                if (n == 0 || n >= sb.Capacity) return null;
                var p = sb.ToString();
                return p.StartsWith(@"\\?\UNC\") ? @"\\" + p.Substring(8) : p.StartsWith(@"\\?\") ? p.Substring(4) : p;
            }
        }
    }
}
