using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.RegularExpressions;

namespace Spor
{
    /// <summary>
    /// Rules shared by all modules. Paths are matched without the drive letter ("\WINDOWS\...") unless noted.
    /// Whitelisting = Trusted locations, known-noise locations (per module), Windows servicing and inbox/Microsoft drivers.
    /// With -nowhitelist none of these hide anything; flags (!lolbin, !double-extension, ...) work the same either way.
    /// </summary>
    static class Rules
    {
        const RegexOptions O = Util.RX;

        public static bool Whitelist = true;

        /// <summary>User's own noise regex (-noise), appended to each module's noise list.</summary>
        public static string ExtraNoise = "";

        public static Regex Noise(string moduleNoise) =>
            new Regex(string.IsNullOrEmpty(ExtraNoise) ? moduleNoise : moduleNoise + "|" + ExtraNoise, O);

        /// <summary>Windows, Program Files, Windows upgrade/WinRE servicing folders, Defender platform.</summary>
        /// <remarks>Only on the system drive (see InTrustedLocation): users can create D:\Windows or D:\Program Files on other drives.
        /// $WINDOWS.~BT, $WINDOWS.~WS and $WinREAgent are not here: any user can create folders in C:\.</remarks>
        public static readonly Regex Trusted = new Regex(
            @"^\\(WINDOWS|PROGRAM FILES|PROGRAM FILES \(X86\)|PROGRAMDATA\\MICROSOFT\\WINDOWS DEFENDER\\PLATFORM)\\", O);

        /// <summary>Inside trusted folders, but where malware likes to sit.</summary>
        /// <remarks>Includes the folders inside Windows that normal users can write to (known from AppLocker bypasses).</remarks>
        public static readonly Regex Risky = new Regex(
            @"^\\WINDOWS\\(TEMP|TASKS|DEBUG|TRACING|SYSTEMTEMP|REGISTRATION\\CRMLOG|PLA\\(REPORTS|RULES|TEMPLATES)|SERVICEPROFILES\\[^\\]+\\APPDATA)\\" +
            @"|^\\WINDOWS\\(SYSTEM32|SYSWOW64)\\(TASKS|TASKS_MIGRATED|COM\\DMP|FXSTMP|SPOOL\\(DRIVERS\\COLOR|PRINTERS|SERVERS)|MICROSOFT\\CRYPTO\\RSA\\MACHINEKEYS|LOGFILES|WDI\\LOGFILES)\\" +
            // the SYSTEM account's profile: malware running as SYSTEM drops there (PavinLoader: ...\systemprofile\...\INetCache)
            @"|^\\WINDOWS\\(SYSTEM32|SYSWOW64)\\CONFIG\\SYSTEMPROFILE\\APPDATA\\" +
            @"|\\STARTUP\\", O);

        /// <summary>
        /// Windows Update's download and install folder (full path). Its packages and cabinets keep the times they were built with
        /// (whole seconds, older than the download), and its staged updaters are gone after the update: whitelist, not timestomping.
        /// </summary>
        /// <remarks>Only on the system drive: users can create D:\Windows\SoftwareDistribution.</remarks>
        public static bool InWindowsUpdateFolder(string p) =>
            p != null && p.StartsWith(SystemDrive + @"\Windows\SoftwareDistribution\", System.StringComparison.OrdinalIgnoreCase);

        static Regex Staging => global::Spor.Whitelist.Staging;   // resources/whitelist.txt, scope "staging"

        /// <summary>
        /// Where updaters stage their packages and delete them afterwards (Edge / Brave / Google Update Install\{GUID}, Windows Update,
        /// WinSxS servicing): known noise, also when the file is gone and its signature cannot be checked any more. Only in Windows and
        /// Program Files on the system drive (only admins write there); C:\$WinREAgent is not here, any user can create folders in C:\.
        /// </summary>
        public static bool InUpdaterStaging(string p) => InTrustedLocation(p) && Staging.IsMatch(DrivePath.Match(p).Groups[2].Value);

        /// <summary>The staging folder of a path InUpdaterStaging is true for ("C:\Windows\SoftwareDistribution\"), else null.</summary>
        public static string StagingRoot(string p)
        {
            if (!InUpdaterStaging(p)) return null;
            var m = DrivePath.Match(p);
            return m.Groups[1].Value + Staging.Match(m.Groups[2].Value).Value;
        }

        /// <summary>The system drive ("C:"); Windows and Program Files only count there.</summary>
        public static readonly string SystemDrive = (System.Environment.GetEnvironmentVariable("SystemDrive") ?? "C:").TrimEnd('\\');

        /// <summary>A full path in Windows / Program Files on the system drive, not in one of their user-writable folders.</summary>
        public static bool InTrustedLocation(string p)
        {
            var m = DrivePath.Match(p ?? "");
            return m.Success && m.Groups[1].Value.Equals(SystemDrive, System.StringComparison.OrdinalIgnoreCase)
                   && Trusted.IsMatch(m.Groups[2].Value) && !Risky.IsMatch(m.Groups[2].Value);
        }

        /// <summary>LOLBins: listed even in System32.</summary>
        public static readonly Regex Lol = new Regex(
            @"\\(REGASM|REGSVCS|MSBUILD|INSTALLUTIL|CSC|VBC|JSC|ADDINPROCESS(32)?|ASPNET_COMPILER|SCHTASKS|MSHTA|WSCRIPT|CSCRIPT|REGSVR32|RUNDLL32|CERTUTIL|CERTREQ|BITSADMIN|WMIC|POWERSHELL|POWERSHELL_ISE|PWSH|MSIEXEC|FORFILES|PCALUA|CMSTP|ODBCCONF|MSDT|HH|MAVINJECT|CONTROL|MSXSL|IEEXEC|PRESENTATIONHOST|SCRIPTRUNNER|SYNCAPPVPUBLISHINGSERVER|FINGER|EXTRAC32|EXPAND|DESKTOPIMGDOWNLOADER|WSL|BASH|CURL|INFDEFAULTINSTALL|REGINI|ATBROKER|DFSVC|MSCONFIG|WUAUCLT|XWIZARD|VERCLSID|CMD)\.EXE$", O);

        /// <summary>
        /// LOLBins whose copies malware runs from its own folders (PavinLoader's MSBuild.exe next to a .wsf, RegAsm.exe, ...), by
        /// original name, and the folders where Windows, the .NET Framework and Visual Studio keep them (path without the drive).
        /// </summary>
        static readonly (Regex Name, Regex Home)[] LolbinHomes =
        {
            (new Regex(@"^MSBUILD\.EXE$", O),
             new Regex(@"^\\WINDOWS\\(MICROSOFT\.NET\\FRAMEWORK(64|ARM64)?\\|WINSXS\\)|^\\PROGRAM FILES( \(X86\))?\\(MICROSOFT VISUAL STUDIO|MSBUILD)\\", O)),
            (new Regex(@"^(INSTALLUTIL|REGASM|REGSVCS|ADDINPROCESS(32)?|ASPNET_COMPILER)\.EXE$", O),
             new Regex(@"^\\WINDOWS\\(MICROSOFT\.NET\\FRAMEWORK(64|ARM64)?\\|WINSXS\\)", O)),
            // finger.exe: ClickFix copies it to Temp under another name and pipes what it fetches into cmd (CrashFix: ct.exe)
            (new Regex(@"^(WSCRIPT|CSCRIPT|MSHTA|FINGER)\.EXE$", O),
             new Regex(@"^\\WINDOWS\\(SYSTEM32|SYSWOW64|SYSARM32|WINSXS)\\", O)),
        };

        /// <summary>
        /// (pure) An original name without the ".mui" that Windows' own programs have in their version resource
        /// ("finger.exe.mui", "MSHTA.EXE.MUI" -> "finger.exe", "MSHTA.EXE").
        /// </summary>
        public static string WithoutMui(string name) => Regex.Replace((name ?? "").Trim(), @"\.mui$", "", O);

        /// <summary>True for a name LolbinCopy checks (MSBuild.exe, RegAsm.exe, wscript.exe, ...), in any case, also with ".mui".</summary>
        public static bool CopiedLolbin(string name) => LolbinHomes.Any(h => h.Name.IsMatch(WithoutMui(name)));

        /// <summary>
        /// The Windows folders PavinLoader drops its project folders into: in a profile (also the SYSTEM account's), and ProgramData's
        /// Caches. The drops module sweeps them (Modules/Drops.cs).
        /// </summary>
        public static readonly Regex WindowsCache = new Regex(
            @"\\APPDATA\\LOCAL\\MICROSOFT\\WINDOWS\\(WEBCACHE|EXPLORER|CACHES|INETCACHE|NOTIFICATIONS)\\" +
            @"|\\APPDATA\\ROAMING\\MICROSOFT\\(PROTECT|CRYPTO|WINDOWS\\THEMES|WINDOWS\\LIBRARIES)\\|^[A-Z]:\\PROGRAMDATA\\MICROSOFT\\WINDOWS\\CACHES\\", O);

        public const string LolbinCopyFlag = "!lolbin-copy";

        /// <summary>A Mono runtime's library folder (lib\mono\4.5\, lib\mono\4.7.1-api\): Mono ships its own installutil.exe, regasm.exe.</summary>
        static readonly Regex MonoLib = new Regex(@"\\LIB\\MONO\\[\d.]+(-API)?\\[^\\]+$", O);

        /// <summary>
        /// (pure) A copy of a LOLBin outside its usual folders (LolbinHomes), found by its original name (version resource) or else its
        /// file name: "copy of MSBuild.exe outside its usual folders; invalid signature; hidden; in a Windows cache folder", or null.
        /// A validly signed copy in Windows or Program Files is no finding (Visual Studio, build tools, bundled SDKs). sig = the signature
        /// status ("valid", "invalid", "unsigned", ...; null when unknown, e.g. the file is gone).
        /// </summary>
        public static string LolbinCopy(string path, string originalName, string sig, bool hidden)
        {
            var m = DrivePath.Match(path ?? "");
            if (!m.Success) return null;
            var leaf = path.Substring(path.LastIndexOf('\\') + 1);
            var name = CopiedLolbin(originalName) ? WithoutMui(originalName) : CopiedLolbin(leaf) ? leaf : null;
            if (name == null) return null;
            var home = LolbinHomes.First(h => h.Name.IsMatch(name)).Home;
            bool sysDrive = m.Groups[1].Value.Equals(SystemDrive, System.StringComparison.OrdinalIgnoreCase);
            // its own folder: on the system drive, or validly signed on another one (Visual Studio installed on D:)
            if (home.IsMatch(m.Groups[2].Value) && (sysDrive || sig == "valid")) return null;
            if (sig == "valid" && InTrustedLocation(path)) return null;
            // Mono's own builds of the .NET tools (Unity's MonoBleedingEdge\lib\mono\4.5\installutil.exe, version 0.0.0.0): not Windows' copy
            if (MonoLib.IsMatch(path) && InTrustedLocation(path)) return null;
            var parts = new List<string> { "copy of " + name + " outside its usual folders" };
            if (!string.Equals(name, leaf, System.StringComparison.OrdinalIgnoreCase)) parts[0] += " (named " + leaf + ")";
            if (sig != null && sig != "valid") parts.Add(sig == "unsigned" || sig == "no access" ? sig : sig + " signature");
            if (hidden) parts.Add("hidden");
            if (WindowsCache.IsMatch(path)) parts.Add("in a Windows cache folder");
            return string.Join("; ", parts);
        }

        /// <summary>
        /// Folders so broad that a Defender path exclusion of them covers most files of the PC: a drive, Windows, Program Files,
        /// ProgramData, Users, a whole profile or its AppData, WindowsApps (path without the drive, with or without a trailing "\").
        /// </summary>
        static readonly Regex Broad = new Regex(
            @"^\\?$|^\\(WINDOWS|PROGRAMDATA|USERS|PROGRAM FILES( \(X86\))?|PROGRAM FILES\\WINDOWSAPPS)\\?$|^\\USERS\\[^\\]+(\\APPDATA(\\(LOCAL|ROAMING|LOCALLOW))?)?\\?$", O);

        /// <summary>
        /// (pure) A Defender path exclusion so broad that marking every file under it (!in-defender-exclusion) would bury the findings
        /// (C:\Users excluded: every game and updater of the PC). The exclusion line itself keeps !defender-exclusion.
        /// </summary>
        public static bool BroadExclusion(string path)
        {
            var m = Regex.Match((path ?? "").Trim().Trim('"'), @"^([A-Z]:)(\\.*)?$", O);
            return m.Success && Broad.IsMatch(m.Groups[2].Value);
        }

        public const string MinerFlag = "!miner";

        /// <summary>A DLL under a data file's name that Windows loads as code (a svchost ServiceDll x123456.dat): Ctx.AsCode.</summary>
        public const string DisguisedPeFlag = "!disguised-pe";

        /// <summary>
        /// PE files that legitimately have no signature type of their own (Signature.Applies): DirectShow filters, codecs, IMEs, TAPI
        /// providers, resource DLLs, Node and Python modules, Excel, Photoshop and audio plugins, game mod loaders. Ctx.AsCode leaves them
        /// alone (no signature by content, no !disguised-pe): an unsigned .node module of an Electron app is no finding.
        /// </summary>
        public static readonly Regex KnownCodeExt = new Regex(
            @"\.(ax|acm|ime|tsp|rll|mui|mun|winmd|node|pyd|xll|bpl|8bf|asi|vst3?|aex|tlb|flt|ds|iec|uce|dlm|ppi)$", O);

        /// <summary>
        /// Names of data, never of code: a module of a running process under such a name is checked (Ctx.AsCode) and flagged. Plugins
        /// come with every extension there is (Total Commander's .wcx64, Ruby's .so, Photoshop's .8bi, ...), so for modules only these
        /// count; a ServiceDll, COM handler or rundll32 DLL is checked whatever its name (not KnownCodeExt).
        /// </summary>
        public static readonly Regex DataExt = new Regex(@"\.(dat|bin|tmp|log|txt|dmp|db|cfg|ini|jpe?g|png|gif|bmp|pdf)$", O);

        /// <summary>
        /// Command lines of a cryptominer: a mining pool address (stratum://), an algorithm with a pool, a donation level, or a pool as
        /// host:port (-o / --url / --pool) together with, in any order, a miner switch (--algo, -a, --coin, --rig-id, --max-cpu-usage,
        /// --cpu-max-threads-hint) or a wallet as user (-u with 40+ characters): DIRTYBULK's PUMPBENCH starts XMRig renamed to .dat
        /// with "-o pool:14444 -u wallet --algo=rx/0 --max-cpu-usage=50" and "-o pool:2222 -u wallet --rig-id=... --max-cpu-usage=50".
        /// </summary>
        static readonly Regex MinerArgs = new Regex(
            @"\bstratum(\+(tcp|ssl|tls))?://|(^|\s)--algo[\s=]\S+.*\s(--url|--pool|-o)[\s=]\S|(^|\s)--donate-level[\s=]\d" +
            // a dotted host or an IP with its port (not "localhost:8080", not ssh's "-o ProxyJump=host:22"), a switch with a value
            // (not ssh's "-a -N")
            @"|^(?=.*(^|\s)(-o|--url|--pool)[\s=][\w-]+(\.[\w-]+)+:\d{2,5}(\s|$))" +
            @"(?=.*(^|\s)((--algo|-a|--coin|--rig-id|--max-cpu-usage|--cpu-max-threads-hint)[\s=][^\s-]|(-u|--user)[\s=][\w.+-]{40,}(\s|$)))", O);

        /// <summary>Programs of well-known cryptominers (also excluded from Defender by name: Exclusions\Processes\wildrig-ng.exe).</summary>
        static readonly Regex MinerName = new Regex(
            @"(^|\\)(xmrig|wildrig(-ng)?|nbminer|lolminer|t-rex|gminer|nanominer|phoenixminer|srbminer(-multi)?|teamredminer|bzminer|onezerominer)\.exe$", O);

        /// <summary>(pure) A cryptominer: a program of a well-known miner, or a command line with a mining pool (!miner).</summary>
        public static bool Miner(string program, string commandLine) => MinerName.IsMatch((program ?? "").Trim().Trim('"')) || MinerArgs.IsMatch(commandLine ?? "");

        /// <summary>A hypervisor's launcher started by persistence from outside Windows and Program Files: a hidden VM (QEMU, VirtualBox, VMware).</summary>
        public const string HiddenVmFlag = "!hidden-vm";

        static readonly Regex Hypervisor = new Regex(@"\\(QEMU-SYSTEM-[\w-]+|VBOXHEADLESS|VMRUN)\.EXE$", O);

        /// <summary>(pure) A hypervisor launcher (qemu-system-x86_64.exe, VBoxHeadless.exe, vmrun.exe) outside Windows and Program Files.</summary>
        public static bool HiddenVm(string program)
        {
            var p = (program ?? "").Trim().Trim('"');
            return DrivePath.IsMatch(p) && Hypervisor.IsMatch(p) && !InTrustedLocation(p);
        }

        /// <summary>
        /// A file or entry that poses as Windows or a well-known vendor: named like Windows' own processes (SystemName) or close to
        /// them, version information that claims Microsoft or imitates its name, a file in another vendor's folder, a task posing as
        /// Windows' own, a root certificate named like Windows' own (Masquerade). The reason goes to Why.
        /// </summary>
        public const string PosesAsFlag = "!poses-as";
        public const string SystemNameFlag = PosesAsFlag;

        /// <summary>Windows' own processes that no other program ships under the same name (malware names its copy so: RuntimeBroker.exe).</summary>
        internal static readonly HashSet<string> SystemNames = new HashSet<string>(System.StringComparer.OrdinalIgnoreCase)
        {
            "svchost.exe", "csrss.exe", "lsass.exe", "smss.exe", "wininit.exe", "winlogon.exe", "services.exe", "RuntimeBroker.exe",
            "sihost.exe", "taskhostw.exe", "ShellHost.exe", "dllhost.exe", "ctfmon.exe", "fontdrvhost.exe", "dwm.exe", "spoolsv.exe",
            "WmiPrvSE.exe", "audiodg.exe", "lsaiso.exe", "SearchIndexer.exe", "SearchHost.exe", "StartMenuExperienceHost.exe",
            "ShellExperienceHost.exe", "TextInputHost.exe", "SgrmBroker.exe", "SecurityHealthService.exe", "explorer.exe", "userinit.exe",
            // the kernel's name on a program (lively-sky: a game cheat's ntoskrnl.exe on the Desktop), SmartScreen (not conhost.exe:
            // other programs ship one)
            "ntoskrnl.exe", "smartscreen.exe",
        };

        /// <summary>Where Windows keeps those programs (also in Windows.old and an offline Windows on another drive).</summary>
        static readonly Regex SystemNameHome = new Regex(@"\\WINDOWS\\(SYSTEM32|SYSWOW64|SYSARM32|WINSXS|SERVICING|SYSTEMAPPS)\\|\\WINDOWS\\EXPLORER\.EXE$", O);

        /// <summary>True for a file name SystemName checks (svchost.exe, RuntimeBroker.exe, ...), in any case.</summary>
        public static bool SystemNameCandidate(string leaf) => SystemNames.Contains(leaf ?? "");

        /// <summary>
        /// (pure) A program named like one of Windows' own processes outside Windows' folders, not validly signed: "named like Windows'
        /// RuntimeBroker.exe outside its folders; unsigned", or null. sig = the signature status ("valid", "unsigned", ...; null when
        /// unknown, e.g. the file is gone: still a finding, nothing else uses these names).
        /// </summary>
        public static string SystemName(string path, string sig)
        {
            if (!DrivePath.IsMatch(path ?? "")) return null;
            var leaf = path.Substring(path.LastIndexOf('\\') + 1);
            if (!SystemNameCandidate(leaf) || SystemNameHome.IsMatch(path) || sig == "valid") return null;
            var d = "named like Windows' " + leaf + " outside its folders";
            return sig == null ? d : d + "; " + (sig == "unsigned" || sig == "no access" ? sig : sig + " signature");
        }

        /// <summary>Path inside a folder named like a file, e.g. ab.exe\evil.dll or app.exe.local\x.dll (a name before the dot: not .local\).</summary>
        public static readonly Regex Disg = new Regex(@"(?<=[^\\])\.(EXE|DLL|SCR|LOCAL)\\", O);

        /// <summary>
        /// (pure) The extension of the folder named like a file a path is in (".exe", Disg), or null. Not a file in a folder of its own
        /// name: x.exe\x.exe is an archive (x.exe.zip) extracted into a folder named after it. Not a dot folder (~\.local\bin).
        /// </summary>
        public static string DisguisedFolder(string p)
        {
            if (string.IsNullOrEmpty(p)) return null;
            var leaf = p.Substring(p.LastIndexOf('\\') + 1);
            foreach (Match m in Disg.Matches(p))
            {
                var start = p.LastIndexOf('\\', m.Index) + 1;
                var folder = p.Substring(start, m.Index + m.Length - 1 - start);
                if (!folder.Equals(leaf, System.StringComparison.OrdinalIgnoreCase)) return m.Value.TrimEnd('\\');
            }
            return null;
        }

        /// <summary>(pure) In a folder named like a file (DisguisedFolder).</summary>
        public static bool InDisguisedFolder(string p) => DisguisedFolder(p) != null;

        /// <summary>Double extension, harmless then executable (name.pdf.exe, also padded with spaces).</summary>
        public static readonly Regex Dbl = new Regex(
            @"\.(PDF|DOCX?|DOTX?|XLSX?|XLSM|PPTX?|TXT|RTF|ODT|CSV|JPE?G|PNG|GIF|BMP|ICO|MP[34]|AVI|MKV|MOV|WAV|HTML?|INI|LOG)\s*\.(EXE|SCR|COM|BAT|CMD|PS1|VBS|VBE|JSE?|JSC|WSF|WSH|HTA|LNK|MSI|MSP|PIF|CPL|JAR|SCT|CHM|ISO|IMG)$", O);   // not DLL: nobody double-clicks one (Windows.Data.Pdf.dll, Dapplo.Log.dll)

        /// <summary>Folders where Windows and Office name shortcuts after the file they open (report.pdf.lnk), and the Start Menu.</summary>
        public static readonly Regex LnkNormal = new Regex(@"\\MICROSOFT\\(WINDOWS|OFFICE)\\RECENT\\|\\START MENU\\", O);

        /// <summary>A double extension (Dbl), except a shortcut x.pdf.lnk in Recent or the Start Menu, which is normal Windows behaviour.</summary>
        public static bool DoubleExt(string p) =>
            p != null && Dbl.IsMatch(p) && !(p.EndsWith(".lnk", System.StringComparison.OrdinalIgnoreCase) && LnkNormal.IsMatch(p));

        /// <summary>RTLO and other bidi override characters (shown as &lt;RLO&gt;).</summary>
        public static readonly Regex Bidi = new Regex("[\u202A-\u202E\u2066-\u2069]", O);

        /// <summary>
        /// Invisible or blank-looking characters (no-break and other spaces, zero-width characters, soft hyphen, Hangul fillers, the Braille
        /// blank, BOM, ...): names made of them look empty or like a normal name in Explorer. Shown as &lt;U+XXXX&gt;. Not the bidi
        /// characters (Bidi, shown as &lt;RLO&gt;).
        /// </summary>
        public static readonly Regex Invisible = new Regex(
            "[\u00A0\u00AD\u034F\u115F\u1160\u17B4\u17B5\u180E\u2000-\u200F\u2028\u2029\u202F\u205F-\u2064\u206A-\u206F\u2800\u3000\u3164\uFEFF\uFFA0\uFFF9-\uFFFB]", O);

        /// <summary>
        /// The invisible characters that never occur in normal names: zero-width space, word joiner and invisible operators, Hangul
        /// fillers, the Braille blank, BOM, Khmer / Mongolian invisible vowels and separators, interlinear annotation marks. Not the no-break
        /// space, ideographic space, zero-width (non-)joiner or the bidi marks: Persian, Japanese and web-page-titled names use them.
        /// Flagged !invisible-char everywhere; USB DRIVES flags every Invisible character.
        /// </summary>
        public static readonly Regex Hiding = new Regex("[ᅟᅠ឴឵᠎​⁠-⁤⠀ㅤ﻿ﾠ￹-￻]", O);

        /// <summary>A name hidden with characters: bidi override or characters that never occur in normal names (Hiding).</summary>
        public static bool OddChars(string s) => Bidi.IsMatch(s ?? "") || Hiding.IsMatch(s ?? "");

        /// <summary>
        /// (pure) The folder of a path, up to and with it, whose name has only invisible or blank characters ("E:\x\&lt;U+00A0&gt;"), on
        /// another drive than the system drive, or null: a USB worm (PlugX, ...) moves the user's files into such a folder. The path's
        /// last part counts too when folder is true (a browsed folder), else it is the file.
        /// </summary>
        public static string BlankFolder(string path, string systemDrive, bool folder)
        {
            if (string.IsNullOrEmpty(path) || !DrivePath.IsMatch(path) || path.StartsWith((systemDrive ?? "C:") + "\\", System.StringComparison.OrdinalIgnoreCase)) return null;
            var parts = path.Split('\\');
            for (int i = 1; i < parts.Length - (folder ? 0 : 1); i++)
                if (Invisible.IsMatch(parts[i]) && parts[i].All(ch => ch == ' ' || Invisible.IsMatch(ch.ToString())))
                    return string.Join("\\", parts.Take(i + 1));
            return null;
        }

        /// <summary>Strips the per-version part of WinSxS-like folder names so noise keys collapse.</summary>
        public static readonly Regex SxsVersion = new Regex(@"_[\d.]+_(X64|X86|ARM64|NEUTRAL)_+[A-Z0-9]+", O);

        public static readonly Regex DrivePath = new Regex(@"^([a-z]:)(\\.*)$", O);

        /// <summary>
        /// Well-known publishers (resources/publishers.txt, or Spor.publishers.txt next to Spor.exe): with the whitelist on, timeline lines
        /// of files with a VALID signature from one of these (and no flags) are hidden and only counted; Electron apps they sign get no
        /// !runtime-loader check. Revoked/invalid/expired signatures never count.
        /// </summary>
        public static HashSet<string> TrustedSigners => trusted ?? (trusted = Util.DataFile(PublishersFile, ParsePublishers, out publishersSource));
        static HashSet<string> trusted;
        static string publishersSource;
        public const string PublishersFile = "Spor.publishers.txt";

        /// <summary>Known vulnerable signed kernel drivers by file name (resources/vulndrivers.txt; Spor.vulndrivers.txt next to Spor.exe overrides).</summary>
        public static HashSet<string> VulnerableDrivers => vulnerable ?? (vulnerable = Util.DataFile(VulnerableDriversFile, ParsePublishers, out _));
        static HashSet<string> vulnerable;
        public const string VulnerableDriversFile = "Spor.vulndrivers.txt";
        public const string VulnerableDriverFlag = "!vulnerable-driver";
        public const string RandomNameFlag = SuspiciousDriverFlag;

        /// <summary>
        /// Known-bad signers (resources/badsigners.txt; Spor.badsigners.txt next to Spor.exe replaces it): signer -> note. A file they
        /// signed is !known-bad-signer whatever its signature status, and Ctx.SignedOk never counts it as signed.
        /// </summary>
        public static Dictionary<string, string> BadSigners => badSigners ?? (badSigners = Util.DataFile(BadSignersFile, ParseBadSigners, out _));
        static Dictionary<string, string> badSigners;
        public const string BadSignersFile = "Spor.badsigners.txt";
        public const string KnownBadSignerFlag = "!known-bad-signer";

        /// <summary>(pure) badsigners.txt: signer TAB note per line ('#' comments).</summary>
        internal static Dictionary<string, string> ParseBadSigners(string text)
        {
            var d = new Dictionary<string, string>(System.StringComparer.OrdinalIgnoreCase);
            foreach (var raw in (text ?? "").Split('\n'))
            {
                var line = raw.TrimEnd('\r');
                if (line.TrimStart().StartsWith("#")) continue;
                var f = line.Split('\t');
                var signer = f[0].Trim();
                if (signer.Length > 0) d[signer] = f.Length > 1 ? f[1].Trim() : "";
            }
            return d;
        }

        /// <summary>(pure) The note of a known-bad signer (a catalog's or package's signer too), or null.</summary>
        internal static string BadSigner(string signer, Dictionary<string, string> list)
        {
            var s = (signer ?? "").Replace(" (catalog)", "").Replace(" (package)", "").Trim();
            return s.Length > 0 && list != null && list.TryGetValue(s, out var note) ? note : null;
        }

        /// <summary>(pure) A file in a program's install folder: Program Files (x86) or a folder in ProgramData (C:\ProgramData\Vendor\...).</summary>
        public static bool InInstallFolder(string p)
        {
            var m = Regex.Match(p ?? "", @"^[a-z]:\\(Program Files( \(x86\))?|ProgramData)\\([^\\]+)\\", O);
            // a vendor's folder, not a random-looking one malware made (C:\ProgramData\kfjqzx\)
            return m.Success && !Names.IsRandom(m.Groups[3].Value) && !RandomLowerName(m.Groups[3].Value.ToLowerInvariant());
        }

        /// <summary>(pure) A driver file that is a known vulnerable one (by name) or has a random-looking name (ksllxnqs.sys).</summary>
        internal static List<string> DriverFlags(string p, HashSet<string> vulnerableNames) =>
            DriverFlagReasons(p, vulnerableNames).Select(x => x.Flag).Distinct().ToList();

        /// <summary>(pure) DriverFlags with reasons: !vulnerable-driver (none needed), !suspicious-driver with RandomDriverName.</summary>
        internal static List<(string Flag, string Reason)> DriverFlagReasons(string p, HashSet<string> vulnerableNames)
        {
            var f = new List<(string Flag, string Reason)>();
            if (string.IsNullOrEmpty(p) || !p.EndsWith(".sys", System.StringComparison.OrdinalIgnoreCase)) return f;
            var name = p.Substring(p.LastIndexOf('\\') + 1);
            if (vulnerableNames != null && vulnerableNames.Contains(name)) f.Add((VulnerableDriverFlag, null));
            // not Names.IsRandom: driver names are short codes with digits (rt640x64, e1d68x64, b57nd60a) that it takes for random
            if (RandomLowerName(System.IO.Path.GetFileNameWithoutExtension(name))) f.Add((SuspiciousDriverFlag, RandomDriverName));
            return f;
        }

        /// <summary>
        /// A driver that does not look like a real one: a random-looking file name, outside the driver folders, or without a valid
        /// signature (the reason texts below go to Why). A known vulnerable driver is !vulnerable-driver.
        /// </summary>
        public const string SuspiciousDriverFlag = "!suspicious-driver";
        public const string RandomDriverName = "random-looking driver file name";
        public const string DriverOutside = "driver loaded from outside System32\\drivers and the DriverStore";
        public const string DriverUnsigned = "driver without a valid signature";

        /// <summary>Letter pairs no real (English or technical) name has; q only before u.</summary>
        static readonly Regex RareBigram = new Regex(@"q(?!u)|vk|zk|kc|xn|jx|qx|fq|zx|vq|kz|wq|qk|jk|xj|zq|vz|gq|pq|xz", O);

        /// <summary>Four consonants in a row.</summary>
        static readonly Regex ConsonantRun = new Regex(@"[bcdfghjklmnpqrstvwxz]{4}", O);

        /// <summary>
        /// Real drivers whose name looks random once it is lower case, as Amcache stores it: SEGGER's JLinkCDC.sys (bold-volcano: 12
        /// SUMMARY lines). Without a valid signature they are still !suspicious-driver.
        /// </summary>
        static readonly HashSet<string> RealDriverNames = new HashSet<string> { "jlinkcdc" };

        /// <summary>
        /// (pure) An all-lowercase name of 7-9 letters as cheat loaders and rootkits give their drivers (ksllxnqs, aavkswsq, lktrozkc,
        /// qhemhlne): at most two vowels, four consonants in a row and a letter pair real names never have. Checked against the 2,099
        /// driver names of the FenrisHub logs (November 2026): only the random ones; not nvlddmkm, dxgkrnl, qwavedrv, athpexnt, storqosflt.
        /// </summary>
        internal static bool RandomLowerName(string stem)
        {
            if (string.IsNullOrEmpty(stem) || stem.Length < 7 || stem.Length > 9 || !stem.All(ch => ch >= 'a' && ch <= 'z')) return false;
            if (RealDriverNames.Contains(stem)) return false;
            return stem.Count(ch => "aeiouy".IndexOf(ch) >= 0) <= 2 && ConsonantRun.IsMatch(stem) && RareBigram.IsMatch(stem);
        }

        /// <summary>Where the publisher list comes from when it is not the built-in one (the override file's path), else null.</summary>
        public static string PublishersSource { get { var _ = TrustedSigners; return publishersSource; } }

        /// <summary>(pure) The signers of a publishers file: the first tab-separated column of each line; '#' lines are comments.</summary>
        internal static HashSet<string> ParsePublishers(string text)
        {
            var set = new HashSet<string>(System.StringComparer.OrdinalIgnoreCase);
            foreach (var raw in (text ?? "").Split('\n'))
            {
                var line = raw.TrimEnd('\r');
                if (line.TrimStart().StartsWith("#")) continue;
                var signer = line.Split('\t')[0].Trim();
                if (signer.Length > 0) set.Add(signer);
            }
            return set;
        }

        /// <summary>
        /// Defender definition update packages that Windows Update downloads and runs: C:\Windows\SoftwareDistribution\Download\Install\AM_Delta_Patch_1.2.3.4.exe.
        /// Only SYSTEM can write there, and they delete themselves, so a signature cannot be checked. Exact name and folder on the system drive.
        /// </summary>
        public static bool DefenderUpdate(string p) =>
            Regex.IsMatch(p ?? "", @"^([A-Z]:)\\WINDOWS\\SOFTWAREDISTRIBUTION\\DOWNLOAD\\INSTALL\\AM_DELTA_PATCH_\d+(\.\d+){3}\.EXE$", O)
            && p.Substring(0, 2).Equals(SystemDrive, System.StringComparison.OrdinalIgnoreCase);

        /// <summary>Interpreters and script hosts: signed by their publishers, but malware runs its scripts with them. Never hidden by signer.</summary>
        public static readonly Regex Interpreter = new Regex(
            @"\\(PYTHONW?|PYTHON3[\d.]*W?|PY|PYW|NODE|JAVAW?|JAVAWS|AUTOIT3(_X64)?|AUTOHOTKEY(U?(32|64))?|AUTOHOTKEY64|PERL|RUBYW?|PHP(-CGI)?|PWSH|BUN|DENO|TCLSH\d*|WISH\d*|LUAJIT|LUA\d*)\.EXE$", O);

        /// <summary>
        /// User-writable places where droppers put a signed decoy exe next to a malicious DLL (sideloading). Files there are never hidden by signer.
        /// Installed software lives deeper in AppData (AppData\Local\Programs\X\x.exe); the top two levels count as drop locations.
        /// </summary>
        public static bool DropLocation(string p)
        {
            var u = (p ?? "").ToUpperInvariant();
            if (Regex.IsMatch(u, @"\\(TEMP|TMP|DOWNLOADS|DESKTOP|USERS\\PUBLIC|PERFLOGS|RECYCLE\.BIN|\$RECYCLE\.BIN)\\") || u.Contains(@"\APPDATA\LOCAL\TEMP\")) return true;
            var m = Regex.Match(u, @"\\APPDATA\\(LOCAL|ROAMING|LOCALLOW)\\(.*)$");
            if (m.Success) return m.Groups[2].Value.Count(ch => ch == '\\') < 2;   // AppData\Roaming\x.exe or AppData\Roaming\Folder\x.exe
            m = Regex.Match(u, @"^[A-Z]:\\PROGRAMDATA\\(.*)$");
            if (m.Success) return m.Groups[1].Value.Count(ch => ch == '\\') < 2;
            if (Regex.IsMatch(u, @"^[A-Z]:\\RECOVERY\\")) return true;   // what Windows runs after a reset (C:\Recovery\OEM): no program lives there
            return Regex.IsMatch(u, @"^[A-Z]:\\[^\\]+$");   // root of a drive
        }

        /// <summary>
        /// A folder in AppData\Local\Packages named like one of Windows' own Store apps (Microsoft.Windows.*) with another publisher ID:
        /// Windows' own end in cw5n1h2txyewy or 8wekyb3d8bbwe (NWHStealer's miner in Microsoft.Windows.PeopleExperienceHost_gw1n1c2fhyeqy).
        /// Only Microsoft.Windows.*: Microsoft's other apps have other IDs (Microsoft.SkypeApp_kzf8qxf38zg5c). Groups: name, ID.
        /// </summary>
        public static readonly Regex FakeStorePackage = new Regex(
            @"\\AppData\\Local\\Packages\\(Microsoft\.Windows\.[^\\_]+)_(?!(?:cw5n1h2txyewy|8wekyb3d8bbwe)(?:\\|$))([a-z0-9]{13})(?=\\|$)", O);

        /// <summary>(pure) The !poses-as reason of a path in a fake Store app's folder (FakeStorePackage), or null.</summary>
        public static string FakeStoreReason(string p)
        {
            var m = FakeStorePackage.Match(p ?? "");
            return m.Success ? $"in a fake Store app folder: {m.Groups[1].Value} with publisher ID {m.Groups[2].Value} (Windows' own end in cw5n1h2txyewy or 8wekyb3d8bbwe)" : null;
        }

        // ClickFix without PowerShell (2026): finger.exe fetching a command from user@host (CrashFix), cmdkey storing a credential
        // for a remote host (then regsvr32 / rundll32 from its share), and a Windows program copied out of System32 to run under
        // another name (finger.exe as %temp%\ct.exe). Used by PsSus and by the ClickFix module's Run dialog check.
        public const string FingerAt = @"\bfinger(\.exe)?""?\s+[^\s@]+@[^\s@]+";
        public const string CmdkeyAdd = @"\bcmdkey(\.exe)?""?\s+/(add|generic)";
        public const string CopyOut = @"\bcopy(\s+/[a-z])*\s+""?(%(windir|systemroot)%|[a-z]:\\windows)\\(system32|syswow64|sysnative)\\[\w.-]+\.exe""?\s+""?" +
                                      @"(%(temp|tmp|appdata|localappdata|public|userprofile|programdata)%|[a-z]:\\(users|programdata)\\)";
        // nslookup whose answer (a TXT or Name record from the attacker's DNS server) is run
        const string NslookupRun = @"\bnslookup(\.exe)?""?\s.*\|\s*(cmd|iex|invoke-expression|powershell|pwsh)\b";
        // App-V's signed SyncAppvPublishingServer runs the PowerShell after "n;" (ClickFix pastes it into Win+R: Amatera, 2026)
        const string AppvProxy = @"\bsyncappvpublishingserver(\.vbs|\.exe)?[""']?\s+[""']?n\s*;";

        /// <summary>
        /// PowerShell and command text that downloads or runs code, and common obfuscation (backticks in words, 'a'+'b', [char] codes,
        /// reversed strings, gcm i*x, $pshome[4], any -EncodedCommand spelling, long Base64), Defender exclusions set by a command,
        /// and the ClickFix commands without PowerShell (finger user@host, cmdkey /add, a System32 program copied out, nslookup | cmd).
        /// The ClickFix module reads the PowerShell history with it; persistence (Run values, tasks, services) the arguments.
        /// </summary>
        public static readonly Regex PsSus = new Regex(FingerAt + "|" + CmdkeyAdd + "|" + CopyOut + "|" + NslookupRun + "|" + AppvProxy + "|" + @"(?<![|(])\b(iex|irm|iwr)\b(?![|)])|invoke-(webrequest|restmethod)|invoke-expression(?!\s+(""[^""$`(]*""|'[^'$`(]*')\s*$)|\.download(string|file|data)\s*\(|frombase64string\s*\(|net\.webclient|start-bitstransfer\s|\bbitsadmin(\.exe)?\s+/|certutil(\.exe)?\s.*-urlcache|certutil(\.exe)?\s.*-addstore\s.*\broot\b|\bmshta(\.exe)?\s+\S|(add|set)-mppreference|(curl|wget)(\.exe)?\s.*https?://(?!(?:localhost|127(?:\.\d{1,3}){3}|\[::1\])(?:[:/]|$))|(^|\s)[/\p{Pd}]e[a-z]{0,13}\s+['""]?[a-z0-9+/=]{20}|(^|\s)[/\p{Pd}]w[a-z]{0,10}\s+h[a-z]*\b|\w`\w[^`]*\w`\w|['""][^'""\s]{1,8}['""]\s*\+\s*['""][^'""\s]{1,8}['""]|(\[char\]\s*(0x)?[0-9a-f]+.*){3}|\[\s*-1\s*\.\.\s*-?\d|\b(gcm|get-command|gal|get-alias)\s+[^\s|;]*\*|\$(env:\w+|pshome|shellid)\s*\[\s*\d|\$verbosepreference\.tostring\(\)\s*\[|\$executioncontext\.invokecommand|\[scriptblock\]::create|[a-z0-9+/]{100,}", O);

        /// <summary>
        /// Arguments that make a trusted program untrusted: a file outside Windows/Program Files (or in Windows\Temp, Tasks, ...),
        /// a network path or URL, a script, encoded or hidden PowerShell. E.g. rundll32.exe C:\Users\x\AppData\evil.dll,Start.
        /// </summary>
        public static bool ArgsSuspicious(string args)
        {
            if (string.IsNullOrWhiteSpace(args)) return false;
            if (PsSus.IsMatch(args)) return true;   // irm | iex, [scriptblock]::Create, Add-MpPreference, -EncodedCommand, ...
            if (Regex.IsMatch(args, @"\\\\[^\\\s]+\\|https?://|ftp://|\.(ps1|psm1|vbs|vbe|js|jse|wsf|wsh|hta|bat|cmd|sct|py|pyw|au3|a3x|ahk|jar|scr|cpl|lnk|msi)\b|\s[-/]e(nc|ncodedcommand)?\s|frombase64|-w(indowstyle)?\s+h|iex\b|downloadstring|\bmshta\b", RegexOptions.IgnoreCase))
                return true;
            // a program or library outside Windows / Program Files (data paths like log files and folders are normal arguments)
            foreach (Match m in ArgPath.Matches(args))
            {
                var rel = m.Groups[1].Value.Substring(2);
                if (!InTrustedLocation(m.Groups[1].Value) && Regex.IsMatch(rel, @"\.(exe|dll|sys|scr|cpl|ocx|com|pif|drv|bat|cmd|ps1|psm1|vbs|vbe|js|jse|wsf|wsh|wsc|hta|sct|py|pyw|jar|msi|lnk|au3|a3x|ahk|tmp|dat|bin)$", RegexOptions.IgnoreCase)) return true;
            }
            return Regex.IsMatch(args, @"%(appdata|localappdata|temp|tmp|userprofile|public|programdata)%", RegexOptions.IgnoreCase);
        }

        /// <summary>
        /// (pure) Arguments of a Windows tool or script interpreter in persistence that make it !suspicious: PowerShell that downloads or
        /// runs code (PsSus: irm | iex, [scriptblock]::Create, -EncodedCommand, Add-MpPreference, ...), a URL or a network path, or a
        /// script or program outside Windows and Program Files ("pythonw.exe C:\ProgramData\x\x.py"). Stricter than ArgsSuspicious,
        /// which also distrusts a vendor's own script in Program Files.
        /// </summary>
        public static bool ArgsRunCode(string args)
        {
            if (string.IsNullOrWhiteSpace(args)) return false;
            if (PsSus.IsMatch(args)) return true;
            if (OnlyDeletes(args)) return false;   // after PsSus: what downloads or runs code is never "only deletes"
            if (Regex.IsMatch(args, @"\\\\[^\\\s]+\\|https?://|ftp://", RegexOptions.IgnoreCase)) return true;
            foreach (Match m in ArgPath.Matches(args))
                if (!InTrustedLocation(m.Groups[1].Value)
                    && Regex.IsMatch(m.Groups[1].Value, @"\.(exe|dll|scr|cpl|com|pif|bat|cmd|ps1|psm1|vbs|vbe|js|jse|wsf|wsh|hta|sct|py|pyw|jar|au3|a3x|ahk)$", RegexOptions.IgnoreCase))
                    return true;
            return false;
        }

        /// <summary>
        /// cmd's arguments up to /c (or /k), and what comes after them (group 1). Only cmd's "/" switches: PowerShell's "-c" runs a
        /// PowerShell command, where ";" separates statements. One line: a newline in the arguments is no cmd command line.
        /// </summary>
        static readonly Regex CmdC = new Regex(@"^[ \t]*(?:/[a-z](?::\S*)?[ \t]+)*/[ck][ \t]+([^\r\n]+)$", O);

        /// <summary>
        /// (pure) cmd arguments that only delete files or folders (or echo): "/q /c del /q "C:\...\OneDriveSetup.exe"", OneDrive's
        /// RunOnce values. No pipe, redirect, call or other command: they run no code.
        /// </summary>
        public static bool OnlyDeletes(string args)
        {
            var m = CmdC.Match(args ?? "");
            if (!m.Success || Regex.IsMatch(m.Groups[1].Value, @"[|<>^%!;`]|\$\(", O)) return false;
            var rest = m.Groups[1].Value.Trim();
            // cmd /c "del /q x & rd /s /q y": the quotes around the whole command line
            if (rest.Length > 1 && rest[rest.Length - 1] == '"' && Regex.IsMatch(rest, @"^""(del|erase|rd|rmdir|echo)\b", O))
                rest = rest.Substring(1, rest.Length - 2);
            var cmds = Regex.Split(rest, @"\s*&&?\s*");
            return cmds.All(x => Regex.IsMatch(x, @"^(del|erase|rd|rmdir)(\s+[/-][a-z])*\s+(""[^""]+""|[^\s""]+)(\s+(""[^""]+""|[^\s""/]+))*$|^echo(\s.*)?$", O));
        }

        /// <summary>
        /// (pure) The one program cmd's arguments start and nothing else ("/c "C:\...\LSB.exe" -tag x"), or null: no pipe, redirect,
        /// second command, variable or script. A launcher that wraps its updater in cmd /c is not running code, if that program is trusted.
        /// </summary>
        public static string CmdStarts(string args)
        {
            var m = CmdC.Match(args ?? "");
            if (!m.Success) return null;
            var rest = m.Groups[1].Value.Trim();
            // cmd /c ""C:\x\a.exe" -arg": the quotes around the whole command line
            if (rest.StartsWith("\"\"") && rest.EndsWith("\"")) rest = rest.Substring(1, rest.Length - 2);
            var p = Regex.Match(rest, @"^""([a-z]:\\[^""]+\.exe)""(\s+(.*))?$|^([a-z]:\\[^\s""]+\.exe)(\s+(.*))?$", O);
            if (!p.Success) return null;
            var tail = p.Groups[1].Success ? p.Groups[3].Value : p.Groups[6].Value;
            if (Regex.IsMatch(tail, @"[|<>&^%!`;]|\$\(|https?://|\\\\|[a-z]:\\", O) || PsSus.IsMatch(tail)) return null;
            return p.Groups[1].Success ? p.Groups[1].Value : p.Groups[4].Value;
        }

        static readonly Regex BrowserOrNode = new Regex(@"\\(msedge|chrome|brave|opera|vivaldi|node)\.exe$", O);

        /// <summary>
        /// (pure) A browser (or Node.js) driven by another program: remote debugging on and no window (--headless). Stealers and
        /// WEEVILPROXY (Puppeteer) read cookies and browse with the user's session this way; a developer's test run looks the same.
        /// </summary>
        public static bool HeadlessDebug(string program, string commandLine) =>
            BrowserOrNode.IsMatch(program ?? "") && Regex.IsMatch(commandLine ?? "", @"--remote-debugging-(port|pipe)\b", O)
            && Regex.IsMatch(commandLine ?? "", @"--headless\b", O);

        /// <summary>
        /// A drive path in arguments (group 1): up to a quote, a comma, the next option, a blank after a program or script name
        /// ("C:\x\a.exe arg1": the program, not its arguments) or the end.
        /// </summary>
        internal static readonly Regex ArgPath = new Regex(
            @"(?<![\w])([a-z]:\\[^""<>|*?\r\n]+?)(?=""|,|\s+[-/]|\s*$|(?<=\.(?:exe|com|scr|pif|cpl|dll|msi|bat|cmd|ps1|vbs|vbe|js|jse|wsf|hta|py|pyw|jar))\s)",
            RegexOptions.IgnoreCase);

        /// <summary>cmd's "/c call &lt;target&gt;" (group 1 quoted, group 2 bare): what call runs.</summary>
        static readonly Regex CmdCallTarget = new Regex(@"[/-]c\s+""?call\s+(?:""([^""]+)""|(\S+))", RegexOptions.IgnoreCase);

        /// <summary>
        /// (pure) A launcher's target that runs as a process of its own: a program, or a script another program runs (wscript,
        /// powershell, mshta, ...). Not a batch file run by cmd itself (cmd /c call build.bat starts no process).
        /// </summary>
        public static bool LaunchesProcess(string launcher, string target)
        {
            if (Regex.IsMatch(target ?? "", @"\.(exe|com|scr|pif)$", O)) return true;
            if (Regex.IsMatch(target ?? "", @"\.(bat|cmd)$", O)) return !(launcher ?? "").EndsWith("\\cmd.exe", System.StringComparison.OrdinalIgnoreCase);
            return Modules.Files.Script.IsMatch(target ?? "");
        }

        /// <summary>Programs, scripts and shortcuts: the files SmartScreen and the "open file" warning check for Mark of the Web.</summary>
        public static bool ProgramFile(string p) =>
            Modules.Files.Exec.IsMatch(p ?? "") || Modules.Files.Script.IsMatch(p ?? "") || Regex.IsMatch(p ?? "", @"\.(lnk|url)$", O);

        /// <summary>
        /// !motw-removed: a new program, script or shortcut in a drop location whose Zone.Identifier says zone 0-2 (this computer, intranet,
        /// trusted) and has no URL. Browsers and Windows write zone 3/4 with a URL for internet files; droppers and some archive tools write a
        /// low zone on purpose to turn off SmartScreen and the download warnings. A missing stream is not a signal: most local files have none.
        /// </summary>
        public static bool MotwRemoved(string p, Zone z) =>
            z != null && z.Id.HasValue && z.Id.Value >= 0 && z.Id.Value <= 2 && !z.HasUrl && ProgramFile(p) && DropLocation(p);

        /// <summary>
        /// The script runtime a program ships with, from files next to or below it (relPaths: relative to the program's folder, at most two
        /// folders deep): "Ren'Py (Python)", "Python", "AutoIt", "Node.js", "Electron", "Java", "Lua"; null for none. Malware ships a legitimate
        /// runtime and keeps its code in data files, so the launcher's signature says nothing. Interpreters themselves (python.exe, ...) are
        /// not launchers: they are never hidden anyway (Interpreter).
        /// </summary>
        public static string ScriptRuntime(string exePath, IEnumerable<string> relPaths)
        {
            if (string.IsNullOrEmpty(exePath) || Interpreter.IsMatch(exePath)) return null;
            var rel = relPaths.Select(r => r.Replace('/', '\\').TrimStart('\\')).Where(r => r.Count(ch => ch == '\\') <= 2).ToList();
            bool Has(string rx) => rel.Any(r => Regex.IsMatch(r, rx, O));
            if (Has(@"(^|\\)librenpython[^\\]*\.dll$")) return "Ren'Py (Python)";
            if (Has(@"(^|\\)(python3[\d]*|libpython3[\d.]*)\.dll$") && Has(@"^(lib|renpy)\\|(^|\\)base_library\.zip$")) return "Python";
            if (Has(@"(^|\\)autoit3[^\\]*\.exe$") || Has(@"^[^\\]+\.a3x$")) return "AutoIt";
            if (Has(@"(^|\\)node\.exe$")) return "Node.js";
            if (rel.Any(r => r.Equals(ElectronAsarRel, StringComparison.OrdinalIgnoreCase))) return "Electron";
            if (Has(@"(^|\\)jre\\bin\\javaw?\.exe$") || Has(@"(^|\\)jvm\.dll$")) return "Java";
            if (Has(@"(^|\\)lua(jit)?[\d.]*\.dll$")) return "Lua";
            return null;
        }

        /// <summary>Where an Electron program keeps its code, relative to the program's folder (ScriptRuntime, PATCHED APPS).</summary>
        public const string ElectronAsarRel = @"resources\app.asar";

        /// <summary>
        /// The app.asar of an Electron program in this folder (ScriptRuntime's "Electron" test on disk), or null. A folder of that name
        /// counts too: client mods put their loader there and keep the original archive as _app.asar.
        /// </summary>
        public static string ElectronAsar(string exeDir)
        {
            if (string.IsNullOrEmpty(exeDir)) return null;
            try
            {
                var p = System.IO.Path.Combine(exeDir, ElectronAsarRel);
                return System.IO.File.Exists(p) || System.IO.Directory.Exists(p) ? p : null;
            }
            catch { return null; }
        }

        /// <summary>Files that hold a runtime's script code (compiled or packed): what a launcher really runs.</summary>
        public static readonly Regex ScriptContainer = new Regex(@"\.(rpa|rpyc|pyc|pyz|a3x|au3|asar|jar|js)$", O);

        /// <summary>Folders of the runtime itself (its standard library), not the app's scripts.</summary>
        public static readonly Regex RuntimeLibFolder = new Regex(@"(^|\\)(renpy|lib|__pycache__|node_modules|jre|site-packages|locales)\\", O);

        /// <summary>
        /// Proxy-execution launchers: Windows programs that start another program for the caller, so the real parent is hidden and
        /// some application-control rules are bypassed. Name of the launcher, and its arguments that start a program.
        /// </summary>
        public static readonly (string Name, Regex Args)[] ProxyLaunchers =
        {
            ("forfiles.exe", new Regex(@"(^|\s)[/-]c(\s|$)", O)),
            ("pcalua.exe", new Regex(@"(^|\s)-a(\s|$)", O)),
            ("conhost.exe", new Regex(@"--headless", O)),
            ("explorer.exe", new Regex(@"(^|[\s""])([a-z]:\\|\\\\)", O)),        // explorer.exe "C:\...\x.exe" (the shell itself has no path argument)
            ("cmd.exe", new Regex(@"[/-]c\s+""?call\s", O)),
            ("rundll32.exe", new Regex(@"url\.dll\s*,\s*(FileProtocolHandler|OpenURL)", O)),
            ("scriptrunner.exe", new Regex(@"-appvscript", O)),
            ("wmic.exe", new Regex(@"process\s+call\s+create", O)),
            ("mshta.exe", new Regex(@"\S", O)),
        };

        /// <summary>
        /// !proxy-exec (pure): a launcher among a program's parents, with arguments that start a program, while the program runs from
        /// outside Windows and Program Files. launcherCommandLine is the whole command line (the program part is skipped).
        /// </summary>
        public static bool ProxyExec(string launcherPath, string launcherCommandLine, string childPath) =>
            DrivePath.IsMatch(childPath ?? "") && !InTrustedLocation(childPath) && ProxyLaunch(launcherPath, launcherCommandLine);

        /// <summary>(pure) A proxy-execution launcher (ProxyLaunchers) whose command line starts a program for someone else.</summary>
        public static bool ProxyLaunch(string launcherPath, string commandLine)
        {
            if (string.IsNullOrEmpty(launcherPath)) return false;
            var name = launcherPath.Substring(launcherPath.LastIndexOf('\\') + 1);
            var args = LauncherArgs(commandLine, name);
            return ProxyLaunchers.Any(l => l.Name.Equals(name, System.StringComparison.OrdinalIgnoreCase) && l.Args.IsMatch(args));
        }

        /// <summary>
        /// (pure) The first file or folder outside Windows and Program Files that a proxy-execution launcher (ProxyLaunch) is pointed at:
        /// forfiles /p &lt;folder in Temp&gt; /c ..., pcalua -a &lt;program in Downloads&gt;, conhost --headless &lt;path&gt;, cmd /c call &lt;program&gt;.
        /// For cmd only what call runs (the first token after it), not the arguments that program gets. Null if none. Not the shell
        /// (explorer.exe): its path arguments mostly open folders and documents ("show in folder"), and a program it starts is
        /// !proxy-exec on its own line.
        /// </summary>
        public static string ProxyLaunchTarget(string image, string commandLine)
        {
            if (!ProxyLaunch(image, commandLine) || image.EndsWith("\\explorer.exe", System.StringComparison.OrdinalIgnoreCase)) return null;
            var name = image.Substring(image.LastIndexOf('\\') + 1);
            var args = LauncherArgs(commandLine, name);
            if (name.Equals("cmd.exe", System.StringComparison.OrdinalIgnoreCase))
            {
                var m = CmdCallTarget.Match(args);
                var target = m.Success ? (m.Groups[1].Success ? m.Groups[1].Value : m.Groups[2].Value).Trim() : "";
                return DrivePath.IsMatch(target) && !InTrustedLocation(target) ? target : null;
            }
            foreach (Match m in ArgPath.Matches(args))
                if (!InTrustedLocation(m.Groups[1].Value)) return m.Groups[1].Value;
            return null;
        }

        /// <summary>
        /// A folder that many unrelated programs and downloads share: a profile's Downloads, Desktop, Documents, Temp, the roots of
        /// AppData, Public, ProgramData, Windows\Temp, a drive root. Files next to a program there do not belong to it.
        /// </summary>
        public static bool SharedFolder(string dir) =>
            Regex.IsMatch((dir ?? "").TrimEnd('\\'),
                @"^[a-z]:(\\users\\[^\\]+\\(downloads|desktop|documents|appdata\\(local|roaming|locallow)(\\temp)?)|\\users\\public(\\(downloads|desktop|documents))?|\\programdata|\\windows\\temp)?$", O);

        /// <summary>
        /// (pure) A process creation event (Security 4688, Sysmon 1) for the timeline: a proxy-execution launcher pointed at a path outside
        /// Windows and Program Files (ProxyLaunchTarget); or the program or its parent is a LOLBin or interpreter, and the command line
        /// is suspicious, it is proxy execution, or the program runs from outside Windows and Program Files.
        /// </summary>
        public static bool ProcessEventKept(string image, string parentImage, string commandLine, bool proxyExec)
        {
            bool Host(string p) => !string.IsNullOrEmpty(p) && (Lol.IsMatch(p) || Interpreter.IsMatch(p));
            if (string.IsNullOrEmpty(image)) return false;
            if (ProxyLaunchTarget(image, commandLine) != null) return true;
            if (!Host(image) && !Host(parentImage)) return false;
            return proxyExec || ArgsSuspicious(LauncherArgs(commandLine, image.Substring(image.LastIndexOf('\\') + 1)))
                   || (DrivePath.IsMatch(image) && !InTrustedLocation(image));
        }

        /// <summary>
        /// The arguments of a Windows program's command line: after the quoted program, else after its own name ("wmic process call
        /// create C:\x.exe": Cmd.Args would cut at the first ".exe" anywhere in the line). A command line that starts with an option
        /// has no program part (forfiles starts cmd with "/c call ...").
        /// </summary>
        static string LauncherArgs(string commandLine, string name)
        {
            var s = (commandLine ?? "").TrimStart();
            if (s.StartsWith("/") || s.StartsWith("-")) return s;
            if (s.StartsWith("\"")) { int e = s.IndexOf('"', 1); return e > 0 ? s.Substring(e + 1) : ""; }
            var stem = System.IO.Path.GetFileNameWithoutExtension(name);
            var m = Regex.Match(s, @"^\S*?" + Regex.Escape(stem) + @"(\.exe)?(?=\s|$)", O);
            if (m.Success) return s.Substring(m.Length);
            int sp = s.IndexOf(' ');
            return sp > 0 ? s.Substring(sp) : "";
        }

        /// <summary>For the log: bidi characters as &lt;RLO&gt;, invisible characters as &lt;U+XXXX&gt; (e.g. &lt;U+00A0&gt; for a no-break space).</summary>
        public static string Fix(string s) =>
            Invisible.Replace(Bidi.Replace(s ?? "", "<RLO>"), m => "<U+" + ((int)m.Value[0]).ToString("X4") + ">");

        public const string InvisibleFlag = DeceptiveNameFlag;

        /// <summary>Where Windows keeps drivers: a driver elsewhere gets !outside-driver-folders.</summary>
        public static readonly Regex DriverFolder = new Regex(@"^[a-z]:\\windows\\(system32|syswow64)\\(drivers|driverstore)\\", O);

        /// <summary>
        /// Defender's own scan driver, a new MpKsl&lt;hex&gt;.sys with each definition update and gone after the next (fierce-frame), or
        /// MpKslDrv.sys under a service name MpKsl&lt;hex&gt; (mellow-elk): a gone file has no signature to check, so the folder (only SYSTEM writes it) and the name decide.
        /// </summary>
        public static readonly Regex DefenderDriver = new Regex(
            @"^[a-z]:\\programdata\\microsoft\\windows defender\\definition updates\\[^\\]+\\mpksl(drv|[0-9a-f]+)\.sys$", O);

        /// <summary>
        /// (pure) The !runtime-loader reason of a program compiled with Bun (JavaScript in the program: payload = how Pe.BunPayload saw it)
        /// without a valid signature in a drop location or a random-named folder; null otherwise. Legitimate programs are built with Bun
        /// too: signed, or installed in their own folder.
        /// </summary>
        public static string BunLoader(string path, string payload, bool validSig)
        {
            if (string.IsNullOrEmpty(path) || payload == null || validSig) return null;
            bool drop = DropLocation(path);
            if (!drop && !Names.RandomFolder(path)) return null;
            return $"Bun-compiled JavaScript program ({payload}) without a valid signature in {(drop ? "a drop location" : "a random-named folder")}";
        }

        /// <summary>A script interpreter where none is installed is a script runtime used as a loader: !runtime-loader with this reason.</summary>
        public const string InterpreterOutsideFlag = Correlate.RuntimeFlag;
        public const string InterpreterOutsideReason =
            "script interpreter where none is installed (a Windows folder, or a drop location without an uninstaller), started by persistence or running";

        /// <summary>
        /// (pure) A script interpreter (Rules.Interpreter: Python, Node.js, AutoIt, Java, ...) where none is installed: anywhere under the
        /// Windows folder (C:\Windows\System32\HealthCheck\node.exe), or in a drop location (Temp, Downloads, the top of AppData or
        /// ProgramData, ...) without an uninstaller in its folder (an all-users Anaconda in C:\ProgramData\anaconda3 has one).
        /// hasUninstaller tells whether a folder holds unins*.exe / Uninstall*.exe.
        /// </summary>
        public static bool InterpreterOutside(string p, string winDir, Func<string, bool> hasUninstaller)
        {
            if (string.IsNullOrEmpty(p) || !Interpreter.IsMatch(p)) return false;
            if (!string.IsNullOrEmpty(winDir) && p.StartsWith(winDir.TrimEnd('\\') + "\\", StringComparison.OrdinalIgnoreCase))
            {
                // the Python launcher (C:\Windows\py.exe) and old Java copies sit right in Windows / System32: only a folder below counts
                var rel = p.Substring(winDir.TrimEnd('\\').Length + 1);
                return !Regex.IsMatch(rel, @"^((System32|SysWOW64)\\)?[^\\]+$", RegexOptions.IgnoreCase);
            }
            if (!DropLocation(p)) return false;
            var dir = System.IO.Path.GetDirectoryName(p);
            return dir == null || hasUninstaller == null || !hasUninstaller(dir);
        }

        /// <summary>A folder with an uninstaller (unins000.exe, Uninstall-Anaconda3.exe, uninstall.exe): a program was installed there.</summary>
        public static bool HasUninstaller(string dir)
        {
            try
            {
                return System.IO.Directory.Exists(dir) && (System.IO.Directory.EnumerateFiles(dir, "unins*.exe").Any()
                                                           || System.IO.Directory.EnumerateFiles(dir, "uninstall*.exe").Any());
            }
            catch { return false; }
        }

        /// <summary>(pure) A folder or file name in the path ending with a dot or a space: Windows' own APIs strip those, so only a program
        /// that bypasses them (\\?\ paths) makes one, and Explorer and many tools cannot open it (C:\ProgramData\prndata..\prn.exe).</summary>
        public static bool EdgePart(string p)
        {
            var m = DrivePath.Match(p ?? "");
            if (!m.Success) return false;
            // "." and ".." are the folder itself and its parent ("C:\Vendor\bin\..\app.exe" in a service's ImagePath), not names
            return m.Groups[2].Value.Split('\\').Any(part => part.Length > 0 && part != "." && part != ".." && (part.EndsWith(".") || part.EndsWith(" ")));
        }

        /// <summary>
        /// Flags from the path alone: !deceptive-name, the driver flags, !lolbin, !webdav-payload, !poses-as (a fake Store app's folder). name: also test this file name for
        /// LOLBins. The reasons of the flags that stand for several cases go to Why (see FlagReasons).
        /// </summary>
        public static List<string> Flags(string p, string name = null)
        {
            var hits = FlagReasons(p, name);
            if (hits.Any(h => h.Reason != null)) Why.Add(p, hits.Where(h => h.Reason != null));
            return hits.Select(h => h.Flag).Distinct().ToList();
        }

        /// <summary>
        /// (pure) The path flags with their reasons (null for a flag that needs none): !deceptive-name for a name made to mislead (bidi
        /// override, invisible character, double extension, a folder named like a file, log syntax), !suspicious-driver for a
        /// random-looking driver name, !vulnerable-driver, !lolbin, !webdav-payload, !poses-as for a fake Store app's folder (FakeStorePackage).
        /// </summary>
        public static List<(string Flag, string Reason)> FlagReasons(string p, string name = null)
        {
            var f = new List<(string Flag, string Reason)>();
            p = p ?? "";
            if (Bidi.IsMatch(p)) f.Add((DeceptiveNameFlag, "right-to-left override character in the name (shown as <RLO>)"));
            if (Hiding.IsMatch(p)) f.Add((DeceptiveNameFlag, "invisible character in the name (shown as <U+XXXX>)"));
            if (EdgePart(p)) f.Add((DeceptiveNameFlag, "a name that ends in a dot or a space (Explorer cannot open or delete it)"));
            if (LookAlikes(p) is string alike) f.Add((DeceptiveNameFlag, alike));
            f.AddRange(DriverFlagReasons(p, VulnerableDrivers));
            if (DoubleExt(p)) f.Add((DeceptiveNameFlag, "double extension (" + Dbl.Match(p).Value.Trim() + ")"));
            if (DisguisedFolder(p) is string disg) f.Add((DeceptiveNameFlag, "in a folder named like a file (" + disg + "\\)"));
            if (Lol.IsMatch(p) || (name != null && Lol.IsMatch("\\" + name))) f.Add(("!lolbin", null));
            if (LogSyntax.IsMatch(p)) f.Add((DeceptiveNameFlag, "the path contains \" => \" or a status in brackets, made to look like log text"));
            if (WebDav.IsPayloadPath(p)) f.Add((WebDav.PayloadFlag, null));
            if (FakeStoreReason(p) is string store) f.Add((PosesAsFlag, store));
            return f;
        }

        /// <summary>Cyrillic and Greek capitals that look like Latin letters (compared in upper case: Amcache stores paths in lower case).</summary>
        const string LatinLookAlikes = "\u0410\u0412\u0415\u0405\u0406\u0408\u041A\u041C\u041D\u041E\u0420\u0421\u0422\u0423\u0425\u04BA\u0500\u051A\u051C"
                                     + "\u0391\u0392\u0395\u0396\u0397\u0399\u039A\u039C\u039D\u039F\u03A1\u03A4\u03A5\u03A7";
        /// <summary>The Latin letter each of LatinLookAlikes looks like.</summary>
        const string LookLike = "ABESIJKMHOPCTYXHDQW" + "ABEZHIKMNOPTYX";

        /// <summary>Programs malware likes to be taken for, besides SystemNames (letters only: LookAlikes compares single words).</summary>
        static readonly HashSet<string> ImitatedNames = new HashSet<string>(SystemNames.Select(n => n.Substring(0, n.Length - 4)), System.StringComparer.OrdinalIgnoreCase)
        {
            "cmd", "conhost", "powershell", "pwsh", "wscript", "cscript", "mshta", "taskmgr", "regedit", "notepad", "chrome", "msedge", "firefox", "opera", "brave",
        };

        /// <summary>The profile folder of a path: the user's name, no name malware chose.</summary>
        static readonly Regex ProfileFolder = new Regex(@"^[a-z]:\\Users\\[^\\]+(?=\\)", O);

        static readonly Regex ForeignLetter = new Regex(@"[\u0370-\u052F]", RegexOptions.CultureInvariant);
        static readonly Regex LetterRun = new Regex(@"\p{L}+", RegexOptions.CultureInvariant);

        /// <summary>
        /// (pure) The !deceptive-name reason of a path with a word of Latin letters and Cyrillic or Greek ones that only look Latin
        /// (tiny-stack: BOOTSEXEC-64.EXE with five Cyrillic letters, so a search for the name finds nothing), or null. Only words
        /// that switch between the alphabets at least twice, have one such letter (not the last: a Russian ending, "Photoshopу") among at
        /// least three Latin ones, or read as a well-known program (ImitatedNames): "ТЕСТv2" is a Russian word with a version, µTorrent
        /// has no look-alike. Not the user's own folder.
        /// </summary>
        internal static string LookAlikes(string p)
        {
            if (string.IsNullOrEmpty(p) || !ForeignLetter.IsMatch(p)) return null;
            bool Foreign(char ch) => ch >= '\u0370' && ch <= '\u052F';
            foreach (Match m in LetterRun.Matches(ProfileFolder.Replace(p, "")))
            {
                var w = m.Value;
                var foreign = w.Where(Foreign).ToList();
                int latin = w.Count(ch => ch < '\u0250');
                if (foreign.Count == 0 || latin == 0 || latin + foreign.Count != w.Length) continue;
                // the small beta, epsilon, zeta, eta and mu look like no Latin letter (a \u03BCTorrent written with the Greek mu)
                if (foreign.Any(ch => LatinLookAlikes.IndexOf(char.ToUpperInvariant(ch)) < 0 || "\u03B2\u03B5\u03B6\u03B7\u03BC".IndexOf(ch) >= 0)) continue;
                int switches = Enumerable.Range(1, w.Length - 1).Count(i => Foreign(w[i]) != Foreign(w[i - 1]));
                var reads = string.Concat(w.Select(ch => Foreign(ch) ? LookLike[LatinLookAlikes.IndexOf(char.ToUpperInvariant(ch))] : ch));
                if (switches < 2 && !(foreign.Count == 1 && latin >= 3 && !Foreign(w[w.Length - 1])) && !ImitatedNames.Contains(reads)) continue;
                return "Cyrillic or Greek letters that look like Latin ones in \"" + w + "\" ("
                       + string.Join(", ", foreign.Distinct().Select(ch => "U+" + ((int)ch).ToString("X4"))) + ")";
            }
            return null;
        }

        /// <summary>A name made to mislead: bidi override, invisible characters, look-alike letters, double extension, a folder named like a file, log syntax.</summary>
        public const string DeceptiveNameFlag = "!deceptive-name";

        /// <summary>A name that imitates the log's own syntax (" => ", a status in brackets) to mislead a reader or a parser.</summary>
        public static readonly Regex LogSyntax = new Regex(@" => |\[(gone|no access|unsigned|invalid signature|revoked signature|expired signature|volume not mounted|valid)\]", O);

        public static string FlagText(List<string> f) => f != null && f.Count > 0 ? "  " + string.Join(" ", f) : "";

        /// <summary>Flags as a table field: "!a !b" or "-".</summary>
        public static string FlagCol(IEnumerable<string> f) { var s = f == null ? "" : string.Join(" ", f.Distinct()); return s.Length > 0 ? s : "-"; }

        /// <summary>
        /// Hints: weak flags. They go to the SUMMARY only together with a strong flag on the same file or in the same folder
        /// (a renamed signed program alone is often harmless; next to a side-loaded DLL it is the host).
        /// </summary>
        public static readonly HashSet<string> Hints = new HashSet<string> { "!renamed-program", AbusedTldFlag, RootProgramFlag };

        /// <summary>Hint: a program, script or shortcut in the root of a drive (USB worms put their copy and shortcuts there).</summary>
        public const string RootProgramFlag = "!root-program";

        /// <summary>A Windows accessory that loaded code from a user-writable folder or runs with arguments it never takes: malware runs in it.</summary>
        public const string InjectionHostFlag = "!injection-host";

        /// <summary>
        /// Windows programs malware starts and injects into (Akira Stealer: calc.exe as a Cloudflare tunnel, charmap.exe as a watchdog,
        /// dllhost.exe for its payload): in System32 / SysWOW64, or a bare name (a prefetch entry without its path).
        /// Not notepad: it opens any script a user edits, which its prefetch entry lists.
        /// </summary>
        static readonly Regex Accessory = new Regex(@"^(?:[A-Z]:\\WINDOWS\\(?:SYSTEM32|SYSWOW64)\\)?(CALC|CHARMAP|DLLHOST)\.EXE$", O);

        public static bool AccessoryHost(string p) => Accessory.IsMatch(p ?? "");

        /// <summary>Code an injected accessory loads from its malware's folder (a fake Python's library zip, a DLL).</summary>
        static readonly Regex InjectedCode = new Regex(@"\.(DLL|PYD|PYC|PY|PYW|ZIP|NODE|JS)$", O);

        /// <summary>Scripts an accessory runs for its malware: cmd, PowerShell and Windows Script Host files, HTML applications.</summary>
        static readonly Regex AccessoryScript = new Regex(@"\.(BAT|CMD|PS1|PSM1|VBS|VBE|JSE|WSF|HTA)$", O);

        /// <summary>
        /// (pure) A script an accessory loaded from a drop location or a random-named folder: dllhost.exe as the COM elevation surrogate
        /// (CMSTPLUA, a UAC bypass) runs a dropper's batch file elevated (retro-tile: AppData\Local\RVLTL3XHLZ91\HOST.BAT). Scripts
        /// carry no signature: the place decides.
        /// </summary>
        public static bool InjectedScript(string loaded) =>
            DrivePath.IsMatch(loaded ?? "") && !InTrustedLocation(loaded) && AccessoryScript.IsMatch(loaded)
            && (DropLocation(loaded) || Names.RandomFolder(loaded));

        /// <summary>
        /// (pure) A file a Windows accessory's prefetch entry loaded that shows code injected into it: a script from a drop location or
        /// a random-named folder (InjectedScript), or code (InjectedCode) outside
        /// Windows and Program Files, not validly signed (signedOk: false also for a file that is gone). For dllhost.exe a DLL only
        /// from a drop location: as COM surrogate it hosts shell extensions, some of them unsigned in AppData.
        /// </summary>
        public static bool InjectedFile(string program, string loaded, bool signedOk)
        {
            if (InjectedScript(loaded)) return true;
            if (!DrivePath.IsMatch(loaded ?? "") || InTrustedLocation(loaded) || !InjectedCode.IsMatch(loaded) || signedOk) return false;
            bool dllhost = (program ?? "").EndsWith("DLLHOST.EXE", System.StringComparison.OrdinalIgnoreCase);
            return !dllhost || !loaded.EndsWith(".DLL", System.StringComparison.OrdinalIgnoreCase) || DropLocation(loaded);
        }

        /// <summary>
        /// (pure) A running Windows accessory with arguments it never takes: calc.exe and charmap.exe take none, dllhost.exe only
        /// /Processid:{CLSID} (Akira Stealer: "calc.exe tunnel --url ...", "charmap.exe --wd", "dllhost.exe --obf-args").
        /// </summary>
        public static bool InjectionHostArgs(string path, string commandLine)
        {
            var m = Accessory.Match(path ?? "");
            if (!m.Success) return false;
            var args = Cmd.Args(commandLine ?? "").Trim();
            if (args.Length == 0) return false;
            return !m.Groups[1].Value.Equals("DLLHOST", System.StringComparison.OrdinalIgnoreCase)
                   || !Regex.IsMatch(args, @"^/Processid:\{[0-9A-F-]{36}\}\s*$", O);
        }

        /// <summary>A file whose signature was revoked or that was changed after signing (a patched or infected signed file).</summary>
        public const string InvalidSignatureFlag = "!invalid-signature";

        /// <summary>
        /// Discord's index.js (Discord, PTB, Canary, Development; three module layouts): token stealers patch it so the theft runs
        /// with every start of Discord. A clean one is the single line module.exports = require('./core.asar'); (PATCHED APPS).
        /// Version folders: app-* (LocalAppData, Squirrel installs) and 0.0.309 (RoamingAppData, older installs and their leftovers).
        /// </summary>
        public static readonly Regex DiscordIndex =
            new Regex(@"\\DISCORD[^\\]*\\(APP-[^\\]+|\d+(\.\d+)+)\\MODULES\\DISCORD_DESKTOP_CORE[^\\]*\\(DISCORD_DESKTOP_CORE\\)?INDEX\.JS$", O);

        /// <summary>A chat or wallet app whose code was changed after install (PATCHED APPS).</summary>
        public const string PatchedAppFlag = "!patched-app";

        /// <summary>Hint: downloaded from a host under a cheap TLD malware campaigns favour (HostNames.AbusedTlds).</summary>
        public const string AbusedTldFlag = "!abused-tld";

        /// <summary>Flags that go to the summary (a LOLBin run alone is normal on many PCs; hints only with a strong flag).</summary>
        public static List<string> Strong(List<string> f) => f.Where(x => x != "!lolbin" && !Hints.Contains(x) && !Info.Contains(x)).ToList();

        /// <summary>
        /// Context flags: not evidence of malware, but what a helper needs to know about the case (a remote access tool was used, an
        /// account was created, Defender's history wiped). They put a finding in the SUMMARY, in time order with the others, and are no
        /// reason for anything else (no hint counts next to them, nothing is shown or hidden because of them).
        /// </summary>
        public static readonly HashSet<string> Info = new HashSet<string>
        {
            "!remote-access", "!account-change", "!history-deleted", "!disk-image", "!upload", "!new-service", "!task-deleted", "!startup-item",
            "!drop-group", "!reset-config", "!proxy", "!dev-mode", "!custom-root", "!settings-changed",
        };

        /// <summary>A flag list for one context finding.</summary>
        public static List<string> InfoFlag(string flag) => new List<string> { flag };

        public static List<string> HintsOf(List<string> f) => f.Where(Hints.Contains).ToList();

        public static readonly string[] FlagLegend =
        {
            "!lolbin = Windows tool that malware likes to use (normal on many PCs)",
            "!deceptive-name = a name made to mislead (why: says which): a right-to-left override character (shown as <RLO>), an invisible character (shown as <U+XXXX>: anywhere one never used in names, on USB drives any, also a no-break space), a name ending in a dot or space, a double extension (invoice.pdf.exe), a folder named like a file (x.exe\\evil.dll), or \" => \" or a status in brackets made to look like log text",
            "!unsigned = program of an auto-start service or scheduled task outside trusted locations, without a valid signature, or locked so Spor could not check one in a drop location (a driver: !suspicious-driver)",
            "!vulnerable-driver = a signed kernel driver known to be vulnerable (BYOVD: kdmapper, Defender killers); also installed by some tools (MSI Afterburner)",
            "!suspicious-driver = a driver that does not look like a real one (why: says which): without a valid signature, loaded from outside System32\\drivers and the DriverStore (not one of a well-known publisher in its install folder), or with a random-looking file name (ksllxnqs.sys)",
            "!remote-access = context: remote access tool, its logs or configuration, camera or microphone in use, a remote access host in the DNS cache",
            "!suspicious-rmm = a remote access tool (by its signer, version information or files, resources/rmm.txt) that probably was not set up by the user (why: says which): it runs under other names (ControlR as MSCVC\\islass.exe), or another remote tool was installed within 24 hours of it (attackers stack them)",
            "!account-change = context: account created, put in a group, or an admin with a password that never signed in",
            "!history-deleted = context: Defender's detection history deleted",
            "!disk-image = context: disk image mounted, or a program opened from a CD/DVD or mounted ISO",
            "!upload = context: a program that is not validly signed sent 50 MB or more (SRUM)",
            "!new-service = context: a service or driver was installed (not one the whitelist hides)",
            "!task-deleted = context: a scheduled task was deleted, or a removed one left its name in the registry (TaskCache, no task file, no task data: it cannot run), outside \\Microsoft\\ or written in the time window; a trace of a past infection or its cleanup",
            "!startup-item = context: a file in a Startup folder that is no shortcut, program or script",
            "!drop-group = context: a folder created together with a flagged loader folder (same seconds or same file names)",
            "!reset-config = context: a reset or setup hook (C:\\Recovery\\OEM, Setup\\Scripts, unattend.xml) written in the time window that does nothing suspicious (a reset or reinstall writes them too)",
            "!proxy = context: a proxy is set for web traffic",
            "!dev-mode = context: browser extension developer mode is on",
            "!custom-root = context: a self-signed root certificate that is not Windows' own (AV web shields, developer tools, or a man-in-the-middle proxy); on every such certificate, !new-root and !poses-as are added to it",
            "!settings-changed = context: Settings pages hidden by policy (pages malware hides get !hiding)",
            "!reset-hook = what Windows runs after \"Reset this PC\", at the end of Setup or from an answer file runs code, restores a scheduled task or registry values, or (written in the time window) starts a program outside Windows; also a machine ID kept for after a reset (OldMachineGuid)",
            "!new-in-windows = in a folder new below System32 / SysWOW64, a program, module or script not validly signed by Microsoft; in a folder new directly below Windows (not one of Windows' own, not made by a Windows install or upgrade), a script or a program or module without a valid signature",
            "!local-proxy = web traffic goes through a proxy on this PC or the local network, or a proxy script (PAC): it can read and change everything (man-in-the-middle)",
            "!new-root = a root certificate that is not Windows' own (!custom-root) was added in the time window (lets a proxy read HTTPS)",
            "!hiding = something hidden from the user or the helper (the line says what): Settings pages malware hides (network-proxy, recovery, Windows Security, Windows Update, troubleshooting), an event log cleared, Explorer settings tampered so hidden files cannot be shown (SHOWALL CheckedValue, NoFolderOptions)",
            "!unpacked-extension = browser extension loaded unpacked or from the command line, not from a store (patched wallet extensions are loaded so)",
            "!hidden-task = scheduled task hidden from the user (why: says how) that runs a program that is not trusted: set to hidden (not one of Windows'), run from the registry (TaskCache) without its task file, or with its security descriptor deleted so Task Scheduler and schtasks do not show it",
            "!invalid-signature = file changed after signing or with a revoked certificate (why: says which): a patched or infected signed file, or a certificate the CA withdrew (stolen or abused); checked online, or with cached revocation lists when the PC is offline",
            "!known-bad-signer = signed by a certificate only malware uses (resources/badsigners.txt; why: says what it signed), whatever the signature's status; such a file is never hidden as trusted",
            "!patched-app = Discord's index.js holds more than its one core.asar line (a known client mod's one loader line is listed without the flag), or an Electron app's app.asar does not match the program's ASAR integrity resource or shows two signs of a change after install: stealers patch apps so the theft survives their removal",
            "!suspicious = command that downloads or runs code (Run dialog, address bar, PowerShell history, a new script's lines), or a ClickFix chain: a bare cmd / powershell from the Run dialog followed by a new script or a download tool",
            "!webdav-payload = program or script in the WebDAV client cache or run from a WebDAV share (ClickFix with net use, rundll32 or regsvr32)",
            "!kept-despite-warning = the browser warned, the user kept the file",
            "!defender-tampered = Defender weakened (the line says how): protection turned off, an exclusion added or changed, exclusions hidden from administrators (HideExclusionsFromLocalAdmins), or a Code Integrity policy (System32\\CodeIntegrity\\SiPolicy.p7b) created or changed in the time window, or hidden, which can stop security software from loading (WDAC abuse)",
            "!not-removed = Defender could not remove a detection",
            "!hidden-account = account hidden from the sign-in screen",
            "!timestomped = file timestamps probably faked",
            "!com-hijack = COM hijacking (why: says which): a per-user COM registration overrides the machine one, or a COM type library registered as a scriptlet (script:), a URL or a script, or a per-user one that overrides the machine one: every program that uses it runs it; the file gets the flag on all its lines",
            "!from-web = Store/MSIX app installed from a web page (App Installer / ms-appinstaller link), a known malware delivery",
            "!motw-removed = a program wrote Zone.Identifier with ZoneId 0-2 (local/intranet/trusted) and no URL on a new program file, which turns off SmartScreen and download warnings",
            "!sideload = unsigned DLL next to a validly signed program that imports it, or that is persisted or running and names it in its code (DLL side-loading); the line names the program and any proxy evidence",
            DisguisedPeFlag + " = DLL under a name that is not a code type (.dat, .tmp, .bin, ...) that Windows loads as code: a svchost service's ServiceDll, a rundll32 DLL or a task's COM handler (signed or not), or an unsigned module of a running process named like data (DIRTYBULK's PUMPBENCH: System32\\x123456.dat as ServiceDll); its signature is checked by content",
            "!proxy-exec = started through a Windows program that launches programs for others (forfiles /c, pcalua -a, conhost --headless, cmd /c call, ...), from outside Windows and Program Files; on the launcher's own 4688/SYSMON line: pointed at a program outside them that runs as its own process (not a batch file cmd runs)",
            "!padded = new file inflated with one repeated byte against scanner and sandbox size limits: a program (its overlay) or data next to a new program",
            Modules.Files.FakeImageFlag + " = new file right in AppData\\Local, AppData\\Roaming or ProgramData named like an image (.png, .jpg, .ico, ...) whose content is no image: a loader's key or encrypted data",
            "!runtime-loader = a script runtime (Python/Ren'Py, AutoIt, Node.js, Electron unless signed by a well-known publisher, Java, Lua) used as a loader: a new launcher with loader signs in its folder (padded or encrypted random-named data, a hidden file next to its scripts, a program it started, or a !motw-removed file near a run), or an interpreter in a Windows folder or a drop location without an uninstaller, started by persistence or running, or a program compiled with Bun (its JavaScript inside) without a valid signature in a drop location (why: says so)",
            "!known-malware = matches a pattern of a known malware family (Autodetect, resources/autodetect.txt); the line names the family",
            "!injection-host = Windows accessory (calc, charmap, dllhost) that loaded unsigned code from outside Windows and Program Files, or a script from a drop location or a random-named folder (Prefetch) or runs with arguments it never takes: malware injected into it",
            "!renamed-program = hint: a signed program under a random-looking or lure name that is not its original name (in SUMMARY only with a strong flag nearby)",
            "!abused-tld = hint: downloaded from a host under a cheap TLD malware campaigns favour (.lol, .top, .xyz, ...; in SUMMARY only with a strong flag nearby)",
            "!renamed-persisted = persistence starts a signed program under another name than its original, in a random-looking folder of a user profile or ProgramData (a loader's signed decoy)",
            "!defender-detected = Defender detected this file (or this process): every line of the file gets the flag",
            "!in-defender-exclusion = file without a valid signature in a folder Defender excludes, or an excluded program: Defender does not scan it",
            "!usb-worm = USB worm (why: says which): a shortcut on a drive that starts a script host, cmd, rundll32 or a file in a hidden folder, has no normal target, or is named like the drive or a hidden folder; an autorun.inf that starts something, or a MountPoints2 shell command; a hidden and system item on a removable drive or USB disk (not a Windows folder), e.g. a fake RECYCLER folder; a hidden folder in its root named without a letter or digit (_); without the USB scan: a folder on another drive than the system drive with an invisible name (<U+00A0>) in jump lists or ShellBags",
            "!disguised-icon = shortcut to a program or script that shows a folder, document or drive icon",
            "!clsid-folder = folder named x.{GUID} or with a desktop.ini that sets a CLSID: Explorer shows it as something else",
            "!ads = alternate data stream (other than Zone.Identifier) on a file of a drive",
            "!root-program = hint: program, script or shortcut in the root of a drive (USB worms put their copy and shortcuts there; in SUMMARY only with a strong flag nearby)",
            "!lolbin-copy = copy of MSBuild, InstallUtil, RegAsm, RegSvcs, AddInProcess, aspnet_compiler, wscript, cscript, mshta or finger (by original name) outside its usual folders, and not validly signed in Windows / Program Files; or a Windows tool under another name (Amcache)",
            "!msi-script-action = cached Windows Installer package that installs into a LocalAppData folder and runs a script host, cmd, PowerShell or a script it installs as a custom action",
            "!poses-as = poses as Windows or a well-known vendor (why: says how): a program named like one of Windows' own processes outside Windows' folders without a valid signature (RuntimeBroker.exe), or named close to one without a valid signature (sxhost.exe, aisvchost.exe, RuntimeBrokerEx.exe); version information that imitates Microsoft's name (Micronsoft), or says Microsoft while another company signed it outside that company's folder; a program in another vendor's folder (ProgramData\\Intel signed by someone else, Program Files\\Microsoft signed by another company); an uninstall entry whose publisher imitates Microsoft; a scheduled task under \\Microsoft\\ or with Microsoft as its author that runs a program without a valid signature; a self-signed root certificate named like one of Windows' own (made to sign malware so it looks like Windows)",
            "!miner = cryptominer: a command line with a mining pool (stratum://, --algo with --url/-o, --donate-level, a host:port pool with a miner switch or a wallet) or a well-known miner program (xmrig, wildrig, ...), running, persisted, excluded from Defender or caught by it",
            "!ps-profile = PowerShell profile (runs at every PowerShell start) with a line that downloads or runs code or starts a file in a drop location or random-looking folder; the files it starts get the flag too",
            "!hidden-vm = persistence starts a hypervisor (qemu-system-*, VBoxHeadless, vmrun) from outside Windows and Program Files: attackers run their tools in a small VM the antivirus cannot see"
        };
    }
}
