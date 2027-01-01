# What Spor scans

Every module writes its own section in the log. Everything with a time also goes into the timeline.
You can pick modules on the command line with `-modules`, e.g. `-modules prefetch,files,persistence`.

## Profiles

A profile is a set of modules. In the window, choose it in the "Profile" list (ticking boxes by hand makes it "Custom"); on the command line, use `-profile NAME`. `-modules` replaces the profile.

| Profile   | Modules                                                                 | For |
|-----------|-------------------------------------------------------------------------|-----|
| `default` | all modules except `usb`                                                | malware traces on the PC |
| `usb`     | `prefetch`, `exec`, `files`, `persistence`, `processes`, `usb`          | USB worms: the drives, the worm's copy on the PC, its autostart and process, programs run from USB volumes |
| `all`     | all modules                                                             | both |

## Overview

| Module        | Section in the log           | Sources                                                                 |
|---------------|------------------------------|-------------------------------------------------------------------------|
| `prefetch`    | PREFETCH                     | Prefetch files                                                          |
| `amcache`     | AMCACHE                      | `Amcache.hve`                                                           |
| `exec`        | EXECUTION EVIDENCE           | PCA, UserAssist, BAM, ShimCache, Compatibility Assistant, 4688, Sysmon  |
| `files`       | NEW FILES                    | file system, `Zone.Identifier`                                          |
| `timestomp`   | TIMESTOMPING                 | NTFS change journal                                                     |
| `downloads`   | DOWNLOADS AND OPENED FILES   | browser history, Recent folder, WebCache, VHDMP log, WinRAR and 7-Zip   |
| `software`    | SOFTWARE                     | Uninstall keys, Windows Installer log, AppX deployment log              |
| `persistence` | PERSISTENCE                  | Run keys, services, scheduled tasks, Startup folders, WMI               |
| `processes`   | RUNNING PROCESSES            | process list (WMI `Win32_Process`), loaded modules                      |
| `defender`    | DEFENDER                     | Defender event log, MPLog, Defender settings, cleared event logs        |
| `clickfix`    | CLICKFIX                     | Run dialog, Explorer address bar, PowerShell history, mapped drives, MountPoints2 shares, WebDAV client cache |
| `remote`      | REMOTE ACCESS                | capability store, remote access tool logs and configs                   |
| `network`     | NETWORK                      | SRUM, connections, DNS cache                                            |
| `accounts`    | ACCOUNTS                     | local accounts, Security log                                            |
| `drops`       | DROP FOLDERS                 | file system: Windows cache folders of every profile, LocalAppData vendor folders |
| `patched`     | PATCHED APPS                 | file system: Discord's `index.js`, Electron apps' `app.asar` and their program's ASAR integrity resource |
| `usb`         | USB DRIVES                   | drive contents, autorun.inf, shortcuts, Explorer settings, MountPoints2, USBSTOR, setupapi.dev.log, Partition/Diagnostic and Kernel-PnP events, Recent shortcuts |

## prefetch

Programs that ran, with the last 8 run times each. Also the files each program loaded, but only executables, scripts and archives outside Windows and Program Files.
Spor 0.20.0: a script (`.bat`, `.cmd`, `.ps1`, `.vbs`, `.hta`, ...) from a drop location or a random-named folder that calc, charmap or dllhost loaded makes the accessory `!injection-host`, and the script gets a SUMMARY line of its own: dllhost.exe as the COM elevation surrogate runs a dropper's batch file elevated (retro-tile: `AppData\Local\RVLTL3XHLZ91\HOST.BAT`).

## amcache

Files and drivers that Windows recorded in `Amcache.hve`, with their SHA1. Recorded does not mean executed.
The hive's transaction logs `Amcache.hve.LOG1` and `.LOG2` are copied with it, so Windows replays entries that are not in the hive file yet (the same for `NTUSER.DAT` and `UsrClass.dat` of users who are not signed in). They are not read on their own. A log that cannot be copied is reported (`Amcache.hve.LOG1 could not be copied (...): the newest entries may be missing`), and the hive is read without it.
When Windows recorded lots of files at once (an inventory scan), Spor collapses them to the top folders.
Unsigned drivers and drivers outside the driver folders are flagged.

## exec

PCA (Windows 11 22H2 and newer), UserAssist, BAM, ShimCache and the Compatibility Assistant store, for all users. Spor 0.21.0: a flagged file ShimCache saw modified before the time window keeps its SUMMARY line, now with the file's marks (`!in-defender-exclusion`, ...), and its path goes to Autodetect.
Process creation events, when the PC has them: Security event 4688 (process creation auditing) and Sysmon event 1. Launches by LOLBins or interpreters, or of programs outside Windows and Program Files, go to the timeline as `4688` / `SYSMON` with the parent and command line; proxy execution (`forfiles /c`, `cmd /c call`, ...) found through the creating processes gets `!proxy-exec`. A proxy-execution launcher whose arguments name a file or folder outside Windows and Program Files (`forfiles /p <folder in Temp>`, `pcalua -a <program>`, `conhost --headless <path>`, `cmd /c call <program>`) goes to the timeline too, flagged `!proxy-exec` when that runs as a process of its own (a program, or a script another program runs; not a batch file that cmd runs itself, and for `cmd /c call` only what call runs); so do the creators of every `!proxy-exec` event (up to 4 levels). Without either, the section says so: then program starts come only from Prefetch, BAM and Amcache. Spor does not turn auditing on.

## files

Executables, scripts, archives and disk images created in the time window. Spor searches Downloads, Desktop, Documents, AppData, Temp, ProgramData and Public, and folders new in the time window right below System32 and SysWOW64. Spor 0.19.0: also folders new right below the Windows folder (2 levels deep; DIRTYBULK copies its USB worm set to `C:\Windows\rootdir`), except Windows' own folder names (whitelist scope `windows-folder`, language folders like `en-US`) and folders made within an hour of the Windows install or feature upgrade (`InstallTime` in `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion`). Their scripts and their programs without a valid signature get `!new-in-windows` (below System32 / SysWOW64: everything not validly signed by Microsoft). Spor 0.21.0: Windows Store apps' own folders in `AppData\Local\Packages` are skipped, but not a folder named like one of Windows' own apps with another publisher ID (`!poses-as`, fake Store app folder).
Every file comes with its download URL and referrer if Windows saved them in `Zone.Identifier`.
A new program, script or shortcut in a drop location (Temp, Downloads, Desktop, the top of AppData and ProgramData, ...) whose `Zone.Identifier` says zone 0-2 without a URL gets the flag `!motw-removed`. Only a real URL counts as a download URL (not `about:internet`).
In a drop-location folder with new files, every validly signed program is checked for DLL side-loading: an unsigned DLL next to it that it imports (normal or delay-loaded imports, not API sets or KnownDLLs) gets `!sideload`, with proxy evidence when a signed copy of the original DLL sits in the folder under another name or most of its exports only forward or jump. Spor reads the PE headers as bytes; it never loads the files.
Every new file over 50 MB in a drop location (any type, up to three folders deep) is checked for padding: one repeated byte in 16 samples of 64 KB (`!padded`, see LOG-FORMAT.md). Padded files are not hashed.
Spor 0.23.0: right in `AppData\Local`, `AppData\Roaming` and `ProgramData` (not in the folders below), every new file is listed, whatever its type, with its size: malware keeps payloads and keys there (`ifwf.e4`, `jaw9Bytr4W.png` of the ClickFix cmd loader). The newest 30 (all with `-nowhitelist`), flagged ones and ones Autodetect knows always; known harmless names (whitelist scope `top-file`) are counted. An image name without an image in it gets `!fake-image`.
New folders right in these three places are listed when their name looks random, also empty ones (their files may be deleted already), without a flag (`!known-malware` when Autodetect knows the folder), unless a file in them has a line. The name test is FenrisHub's character model (`src/RandomName.cs`, tables in `resources/randomname.txt`), not the stricter `Names.RandomScore` that flags use: it also finds abbreviations, so the known products among them are in the whitelist (scope `top-folder`).
A validly signed program under a random-looking or lure name that differs from its original name gets the hint `!renamed-program` (also in `persistence`).
Spor 0.20.0: a new script (`.ps1`, `.bat`, `.cmd`, `.vbs`, `.js`, `.hta`, ...) up to 256 KB in a drop location or a random-named folder is read (in Temp at most one folder down: installers and package managers unpack theirs deeper). Lines that download or run code (the PowerShell history rules; comment lines skipped) make it `!suspicious`, the first two on `command: line N: text` sub-lines; every such line goes to Autodetect. A ClickFix command pasted into cmd leaves no text anywhere, but the script it drops does (retro-tile: `Temp\Z308.ps1`).
Old-looking programs with a recent NTFS change time (times set back) are `!timestomped` when one or two of them are not validly signed; three or more within a minute in one folder tree are an install or update (signed files count for that) and get one unflagged `STP` line. Windows Update's folder (`SoftwareDistribution`) and the empty marker files in .NET's `BreadcrumbStore` are left out (`-nowhitelist` lists them).

## timestomp

Files whose timestamps were set in the time window, read from the NTFS change journal of every fixed NTFS drive.
Every file gets a score and Spor lists files with a score of 3 or more, most suspicious first, with their signals (the score itself is not written; `B` and `M` are the creation and modification time):

* +4 if the creation time is more than a day before the journal says the file was created. Not counted if NTFS tunneling explains it: when a program saves a file by writing a new one and renaming it over the old name within 15 seconds, NTFS keeps the old creation time. Browsers and Electron apps do that all the time.
* +3 if the creation time is in whole seconds, which is what SetFileTime tools write
* +1 if the creation time has only millisecond precision
* +1 if the modification time is in whole seconds (archives and installers do this too)
* +1 if both times are more than 7 days before the change, only together with another signal

The journal is a ring buffer. On a busy PC it may only go back a few hours. The log says how far back it goes.
Spor 0.20.0, "Programs and scripts created and deleted again": from the same journal, files created and deleted in the time window: scripts where new scripts are read (see files), programs (`.exe`, `.dll`, `.scr`, ...) in a drop location or a random-named folder (in Temp at most one folder down, as for scripts: build tools and test runners churn deeper). The Windows folder (`Windows\Temp`), installer unpack folders (`*.tmp`, `_MEI*`, WiX's `.be` and `.cr`) and PowerShell's AppLocker test scripts are left out. The path of a deleted folder comes from the journal's folder records. They get timeline lines `USN` (not flagged; the ClickFix checks use them as drops).
Spor 0.23.0: more than 4 DLLs of one folder (`Temp\X`, else the folder tree) without a pause over an hour are one line, `folder\ => N DLLs created and deleted again, last deleted <time>`, with up to 20 names on `files:` lines (programs and scripts first). Programs and scripts keep their own line, unless a folder has more than 10 (an unpacked toolkit); the user's Recycle Bin is one line whatever the type. Loose files in Temp are never folded: they have nothing to do with each other. Neither is a DLL named like one of Windows' own (`version.dll`; not runtime libraries like `msvcp140.dll`), as DLLs for side-loading are: `named like a Windows DLL`, without a flag, because a deleted file's signature and imports cannot be checked. A file created again and again is one line at its last time, `+N more times since <first>`. The same file in folders that differ only in numbers or ids (`Temp\x_0839010c\setup.exe`, `Temp\x_36ed1bcf\setup.exe`: test and build runs, the timeline's rule), or such folders with the same file names, are one line too, the newest's: `also in N similar folders since <first>`, with the newest 10 of the others on `path:` lines. The newest 40 lines are listed; a comment says how many files are left out and from when. Files right in AppData\Local, Roaming or LocalLow, ProgramData, Downloads, Desktop or Users\Public, and files with a strong flag, always keep their own line (up to 200, not counted for the 40). Only counted: DISM's own files (`Temp\<GUID>\`, when `DismHost.exe` was among them; any other file there is listed) and Windows' upgrade, reset and container folders. Autodetect, Defender detections and the ClickFix checks see every file (the ClickFix checks not the counted ones): a file with a flag gets its own timeline line, also when it is folded, counted or left out (a flag that more than 4 of a folder's files share, like `!in-defender-exclusion`, is one line; files Defender detected keep their own). `-nowhitelist` lists every file.
Files in Windows Update's download folder (`C:\Windows\SoftwareDistribution`) are counted, not listed: its packages keep the times they were built with (`-nowhitelist` lists them).

Spor 0.16.0, installs and bursts (the whitelist on):

* **Install fold.** A file in an installed program's folder (an Uninstall key's `InstallLocation`, `DisplayIcon` or uninstaller folder, not under Windows) whose times were set from 30 minutes before to 5 minutes after the key was written is part of the install: an MSI writes its files with the times of the package (LibreOffice: 465 `.jar`, `.py` and `.dll` files). Such files are one comment per install, `Hidden: N files with package timestamps written during the install of <name> into <folder>, e.g. ...`, and one unflagged `STP` timeline line; `-nowhitelist` lists them. Never folded: a file in a drop location or with a strong flag of its own.
* **Burst fold.** 10 or more files with set times under one folder (one level below AppData\Local|Roaming, ProgramData, Program Files or a profile, else two below the drive) within 5 minutes are one flagged timeline line, `+N more files with set times under <folder> in one burst (10+ within 5 minutes, no longer pause; ...)`, so one SUMMARY line; the burst is the whole run of such files with no pause longer than 5 minutes (an app unpacking for half an hour is one line, also when it slows down in the middle); this section still lists every file. A file in a drop location, with a strong flag of its own, or a program or library without a valid signature keeps its own line.

## downloads

Browser download history of Chrome, Edge, Brave, Vivaldi, Opera, Yandex and Firefox, with the URL and the page the download came from.
Also files opened in Explorer (also from CD, ISO, USB and network drives), `file:///` entries in WebCache, mounted ISO, IMG and VHD files, and the WinRAR and 7-Zip history.
Browser extensions loaded unpacked or from the command line get `!unpacked-extension`; an NW.js app (a folder with `package.json` and no `manifest.json`, loaded from the command line: RPG Maker and other games keep a Chromium profile of their own) is counted, not listed (`-nowhitelist` lists it).
WebCache writes many entries at once (5 or more files of one user with the same second): such a time is marked `WebCache batch of N entries, not the open time`, and the timeline uses it only for a file without an open time of its own. Download URLs over 250 characters (signed links) are cut with `…`.

Spor 0.16.0 (integration plan items 8c and 8d):

* **Jump lists** (`AppData\Roaming\Microsoft\Windows\Recent\AutomaticDestinations`, `CustomDestinations` of every profile, written in the time window): the files programs opened, with the last time (DestList formats 1, 3, 4 and 6; format 6 is Windows 11's), how often, pinned, and the PC an entry was made on when it is another one. Listed like Explorer's Recent files: executables, scripts, archives, disk images, and anything on a CD/DVD, removable drive, network share or in an archive tool's temp folder; an app's own tasks (custom lists) only from a drop location or random-named folder. At most 30 per jump list. `app` is the program the jump list belongs to: Windows names a jump list by a CRC-64 of the program's path (its AppID; Hexacorn's calculation, with System32, SysWOW64, Windows, Program Files and Program Files (x86) as known-folder GUIDs), so Spor computes the AppIDs of the programs Prefetch, Amcache, BAM and ShimCache saw (also before the time window) and of the running ones, and names the jump lists they wrote. Windows writes the AppID without leading zeros (15 digits and fewer happen). Apps that set their own AppUserModelID (Store apps, browsers, Office) keep the AppID, unless `Spor.appids.txt` next to `Spor.exe` names it (`appid|description` per line, the format of Eric Zimmerman's `AppIDs.txt`). Timeline: `JMP` (a file with an `OPN` line at the same time is one line with both sources).
* **Open and Save dialogs** (`ComDlg32\OpenSavePidlMRU` per file type, `LastVisitedPidlMRU`): the files chosen, listed like the jump lists' files (only the newest one per type has a time), and the folder each program last used when it is one ShellBags list. Timeline: `DLG`.
* **ShellBags** (`BagMRU` in each user's `UsrClass.dat`): folders users browsed in Explorer, also deleted ones, when they are network shares or WebDAV, an archive tool's or Temp's extraction folders, or random-named or punctuation-only folders (not Downloads, Desktop or Documents themselves: everybody browses them). Folders below Windows' known folders by GUID (Downloads opened from the navigation pane) are not followed yet. At most 200, newest first. Timeline: `BAG`.

## software

Software installed, updated or removed in the time window:

* Uninstall keys of the machine and of every user: name, version, publisher, install date, folder, the program with its signature status, the registry key, and whether the entry is hidden
* Windows Installer events: installs, failed installs and removals with exact times, also for software that is gone now. With product name and MSI product code.
* Store and MSIX apps: added, registered, removed or failed, where the package came from, whether it runs with full trust, its signature now and its install folder
* Cached Windows Installer packages (`C:\Windows\Installer\*.msi`, opened read-only, whatever their age): a package whose Directory table installs into a LocalAppData folder and whose CustomAction table starts `wscript`, `cscript`, `cmd`, `powershell` or `mshta`, or a script file the package installs itself, is listed with its product name, version, publisher, product code, custom actions and install folder, and gets `!msi-script-action`. RenLoader's fake vendor apps (`Realtek\Card Reader Helper`, `NVIDIA\PhysX Runtime`) start PavinLoader this way, and removal tools delete the cached package, so it may only be in the first log. All other packages are counted.

Apps installed from a web page (App Installer, `ms-appinstaller:` links) get the flag `!from-web`, except from Microsoft's own hosts (also under its `.microsoft` TLD: Teams from `sb.teams.static.microsoft`) and Microsoft's packages (its publisher ID `8wekyb3d8bbwe` / `cw5n1h2txyewy`: no one else can sign one).
The timeline has one `INS` line per install: a Windows Installer event is left out when the Uninstall key of the same product code has a line within 5 minutes, a failed 1033 next to its 11708 too, and the operations of one Store install within 2 minutes (provision, add, register) are one line.

## persistence

Run keys, services, scheduled tasks, Startup folders and WMI subscriptions, each with the time it was created or changed.
TypeLib registrations that run a scriptlet, a URL or a script, or a per-user one that overrides the machine one (`!com-hijack` (TypeLib)); per-user ones written in the time window are listed, older ones counted.
PowerShell profiles (every one is listed; `!ps-profile` when a line downloads or runs code or starts a file in a drop location). A hypervisor launcher outside Windows and Program Files started by a Run value, service or task gets `!hidden-vm`.
Also service installs (System event 7045) and the Task Scheduler events, which still show deleted tasks.
Programs outside Windows and Program Files are checked for DLL side-loading like in `files`; the DLLs are listed as `module:` lines under the entry, flagged `!sideload`. Here and in `processes` a DLL counts too when the program does not import it but has its file name in its code (loaded with `LoadLibrary`), except in the folder of an installed program. A Run entry with only numbers as arguments, or whose folder is named like it, gets the files of that folder as `folder file:` lines.
Spor 0.19.0: a svchost service's `ServiceDll`, a task's COM handler and the DLL a rundll32 command runs are loaded as DLLs whatever their name. When one is a PE file under a data file's name (`.dat`, `.tmp`, ...; not `.ax`, `.ime`, `.mui`, `.node`, ...), its signature is checked by content and it gets `!disguised-pe`, signed or not (DIRTYBULK's PUMPBENCH: `svchost.exe -k DcomLaunch` with `ServiceDll` `System32\x123456.dat`, hidden as a System32 file before). The program of an own-process service and of a task action (Task Scheduler starts any PE file) gets the signature check by content without the flag (GameGuard's `GameMon.des`, Docker's `com.docker.service`).
Hidden from the task list (`-nowhitelist` lists them, the comment counts them): Microsoft tasks that run trusted programs; tasks whose every action runs a program validly signed by one well-known publisher (`resources/publishers.txt`) in Windows, Program Files or ProgramData, with harmless arguments and no side-loaded DLL; the Windows tasks `Location\Notifications` and `UpdateOrchestrator\USO_UxBroker` when their System32 program is gone (removed by feature updates); and `Security\Pwdless\IntelligentPwdlessTask`, which only SYSTEM can read; the Windows tasks `SMB\UninstallSMB1ClientTask` and `...ServerTask` when they run System32's PowerShell with exactly their script in System32 (scope `script-task`).
Tasks are also read from the Task Scheduler's registry cache (`HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache`): a task registered there without a file in `System32\Tasks` is listed from its `Actions` value (time = registry key written), and a task whose `Tree` key has no `SD` value is hidden from Task Scheduler and `schtasks` (Tarrask); both get `!hidden-task` (registry-only or descriptor deleted) when they run a program on disk that is not trusted (the others, also leftovers whose program is gone, are counted). A task name left without its task data (`Tasks\{Id}`) is a removed task's leftover that cannot run: listed with the context flag `!task-deleted` (leftover in the registry) when it is outside `\Microsoft\` or its key was written in the time window (a trace of a past infection or its cleanup), counted otherwise (Windows upgrades leave such `\Microsoft\` names); Autodetect sees every name, so a known family's leftover is still `!known-malware`. A task under `\Microsoft\` or by Microsoft that runs a program without a valid signature gets `!poses-as` (task posing as Windows'). Programs named like Windows' own processes outside Windows' folders get `!poses-as` (named like a Windows process), command lines of cryptominers `!miner`. A `cmd /c` that only deletes files (OneDrive's `Delete Cached Update Binary` RunOnce values) or starts one program validly signed by a well-known publisher is not `!suspicious`.

## processes

Programs running now that run from outside Windows and Program Files (or from a user-writable folder inside them), are not validly signed, are a LOLBin or interpreter with suspicious arguments, or have an unsigned module from outside Windows and Program Files loaded. Each with its parent chain (4 levels), its command line, and the unsigned modules as `module:` lines. The program is checked for DLL side-loading (`!sideload`) and renaming (`!renamed-program`). A program whose parent chain contains a proxy-execution launcher (`forfiles /c`, `pcalua -a`, `conhost --headless`, `cmd /c call`, ...) gets `!proxy-exec`. Programs installed per user and validly signed by a well-known publisher are counted, not listed (`-nowhitelist` lists them), and so is `cmd.exe` started by Chrome, Edge or Brave for an extension's native-messaging host (`cmd /d /s /c ""<host>" chrome-extension://..."` with the browser's pipes) validly signed by a well-known publisher in Windows or Program Files. Each listed process is also in the timeline (`PROC`) at its start time. An unsigned module from outside Windows and Program Files that is named like a DLL in System32 and forwards most of its exports (a proxy of Windows' `version.dll` planted in Downloads) gets `!sideload` whatever loaded it, with a SUMMARY line. A program named like one of Windows' processes outside Windows' folders gets `!poses-as` (named like a Windows process), a miner's command line `!miner`. Spor 0.19.0: an unsigned module that is a PE file named like data (`.dat`, `.bin`, `.tmp`, `.log`, `.txt`, `.db`, `.ini`, images; plugins come with every other extension) is listed wherever it is (also in System32: svchost.exe running DIRTYBULK's `System32\x123456.dat`) on a `module:` line with `!disguised-pe` and a SUMMARY line; the process itself gets no flag. A program under a data file's name (XMRig started as `x986519.dat`) gets its signature checked by content, without a flag (Inno Setup runs its `setup.tmp`). Spor only reads the process list and the module lists; it does not open the processes' memory.

## defender

Defender detections, actions, setting changes like exclusions or real-time protection turned off, and tamper protection events.
Files that Defender looked up in the cloud (MPLog), the current exclusions, and cleared event logs.
Spor 0.23.0, "Defender scans": aborted (1002) and failed (1005) scans and completed (1001) full and custom scans, with who started them, also as `DEF` timeline lines without a flag. A quick scan of SYSTEM that ends the same way again and again is one line. Only counted: completed quick scans (with the time of the last one) and scheduled scans Windows skipped because the last one was within 7 days. Type and reason come from the event's numbers, not from its text, which depends on Windows' language and is often stored as unreadable test text.
`HideExclusionsFromLocalAdmins` set gets `!defender-tampered` (hidden exclusions); a `System32\CodeIntegrity\SiPolicy.p7b` (a WDAC policy, not Windows' own `.cip` files) is listed, with `!defender-tampered` (application control policy) when new or hidden.
A detection's command line that Defender also recorded cut short is listed once, whole. A detection of a miner's command line and a process exclusion of a miner program get `!miner`. Files under a broad path exclusion (a drive, `Users`, a profile, `Windows`, `Program Files`, `ProgramData`) do not get `!in-defender-exclusion`; a comment counts such exclusions. An exclusion a 5007 event in the time window added marks only lines from an hour before that event on (files written earlier were scanned). A detection's name, path, action and process come from the event's named fields, the message text is the fallback; a name that neither has is `(name not readable)`. When the detecting process is Spor (`Spor.exe`, `Spor (1).exe`, or this run's program), the line says `(Spor: Defender caught the file while Spor read it)`. A self-signed root named like Windows' own gets `!poses-as` (root certificate named like Windows'). Spor 0.21.0: a path exclusion's line says whether the path `exists` or is `gone` (no walk through it: malware excludes Temp or a whole drive), and the excluded path goes to Autodetect, so a known family's folder is named even when the exclusion is all that is left.

## clickfix

The Run dialog history (RunMRU), the Explorer address bar (TypedPaths, also used by FileFix) and the PowerShell console history. Spor flags commands that download or run code and detects obfuscation. That includes the ClickFix variants without PowerShell: `finger user@host` piped into cmd (CrashFix), `nslookup` (a command in a DNS answer), `cmdkey /add` or `/generic`, `net use`, `pushd` and `explorer` to a share on an Internet host (WebDAV; not a NAS name, a private IP or a `.local` / `.lan` / `.corp` name), and a Windows program copied out of System32 to run under another name. In the PowerShell history only the ones that run code count (finger, cmdkey, the copy, nslookup piped into cmd or PowerShell): `nslookup` and `net use` on their own are everyday commands there. A Windows tool typed alone into the Run dialog or the address bar (`powershell`, `pwsh.exe`) opens it and runs nothing: not flagged. In the PowerShell history, `curl` or `iwr` with switches and one URL that saves, pipes and runs nothing (looking at a page) is not flagged either; `wget` is, `wget.exe` saves the file.
Spor 0.20.0: RunMRU keeps a time only for its newest entry. A bare `cmd` or `powershell` further down the history is checked at every run of the tool (prefetch, BAM): a new script or program in a drop location or a random-named folder (`NEW`, `USN`; not a browser download) within 2 minutes makes a `RUN` line `<tool>.exe run; Run dialog history has "<tool>" (entry N, typed at an unknown time)` with `!suspicious` and `then:` sub-lines. The `then:` lines also show LOLBin runs and a download tool's SRUM record within the hour after (`then: time [SRU] path => SRUM record: used in the hour before`), but these alone are not enough: runs of cmd and PowerShell are everyday. One cmd session with child runs is one line; at most 3 per tool, newest first. retro-tile: the user typed five more entries after the ClickFix, so `cmd` was entry 6.

**Network shares and WebDAV.** ClickFix with `net use`, `rundll32` or `regsvr32` runs its payload from a WebDAV share, and those traces stay after RunMRU is cleared. Per user: mapped drives (`HKCU\Network`, with the remote path and user name) and the shares Explorer opened (MountPoints2 keys `##host@SSL#DavWWWRoot#...`), each with its key time. Listed are WebDAV shares (`@SSL`, a port, `DavWWWRoot`), shares on Internet hosts and on public IPs; shares on the local network (a NAS name, a private IP, `.local` / `.lan` / `.corp`) are counted, and so are SharePoint and OneDrive (whitelist scope `webdav-host`; `-nowhitelist` lists them). Listed shares go to the timeline (`DAV`), not to SUMMARY: they are context for the Run dialog line. Then the WebDAV client cache (`TfsStore\Tfs_DAV` in the LocalService profile): its files have random names, so Spor reads the first 4 KB of each (up to 2000 files, 4 folder levels) and lists programs, DLLs and scripts by content with hash and signature, flagged `!webdav-payload` (SUMMARY). The WebClient service empties the cache when it stops, so an empty cache proves nothing. A program or script path on a WebDAV share gets `!webdav-payload` in every module (Prefetch, BAM, ShimCache, shortcuts).

## remote

Webcam and microphone use per program.
Traces of remote access tools: AnyDesk, TeamViewer, UltraViewer, ScreenConnect, Splashtop, Radmin and Atera. NetSupport, MeshAgent and RustDesk configs are found by their content, so renamed copies are found too.

Spor 0.24.0, **UltraViewer** (common in support scams): each user's `AppData\Roaming\UltraViewer\Connection_IN_Log.txt` (time, remote ID, remote computer, login such as `RandomPass` = the session password the user read out, remote IP; older versions write no IP), and `ConnectionLog.log` in the install folder (`dd/MM/yy` date and time, `in` or `out`, a number of unknown meaning, remote ID). ConnectionLog's clock is 12-hour without AM/PM, so its lines get no timeline entry; when the IN log has the same connection (same remote ID, day and clock), its time is shown next to the line. Timeline (`RMM`) entries come from the IN log.

Spor 0.16.0, "Remote access tools by signer, product and files": every program a service, task, Run entry, Startup item or running process starts, also the trusted ones other sections hide, is matched against `resources/rmm.txt` (signer and version information; `Spor.rmm.txt` next to `Spor.exe` replaces it): remote control and RMM tools (ConnectWise, SimpleHelp, Action1, Datto, NinjaOne, UltraVNC, ...) and tools that share USB or serial devices over the network (USB Network Gate, FlexiHub, VirtualHere, ...). A rebranded tool is found by the files in its folder (ControlR: `Bitbound.SimpleMessenger.dll` or its own `*.Libraries.Signalr.Client.dll`, or `*.Agent.Common.dll` or an Avalonia `DesktopClient\` together with a SignalR client; not by signer: ControlR's own builds are signed with a DigiCert certificate, rebranded kits with anything). Each tool is one line with the context flag `!remote-access`; `!suspicious-rmm` when a remote tool runs under other names (none of its names in its path or service names, like ControlR as `C:\Program Files\Microsoft\MSCVC\islass.exe`, or a NetSupport `client32.exe` in `ProgramData\<word>\Packages\`) or when two different remote tools were installed within 24 hours (attackers stack them). An installed program of a tool (Uninstall key) whose program was not found is listed too.
Spor 0.23.0: a remote control tool that is only on disk is listed too: a program or `.msi` the timeline has in a drop location (Downloads, Desktop, Temp, the top of AppData, ...), found by signer and version information (an `.msi` by signer and file name), so also when it was renamed: `on disk, no service, task or process found; run traces: PF, BAM` or `no run trace in the time window`. It gets `!remote-access` (so it is in the SUMMARY), never `!suspicious-rmm`: a download is no installation.

Spor 0.16.0, settings and traces of RMM tools attackers install (in "Remote access tools", context `!remote-access`):

* **SimpleHelp** (`JWrapper-Remote Access` in ProgramData and in each user's Roaming folder): the server lines of `JWAppsSharedConfig\serviceconfig.xml` (`<ConnectTo ...`), the addresses the client connected to (file names in `JWAppsSharedConfig\hash.repository\urls\`, `http__<address>__<port>`), `sg_servers` from a `simplegateway.service` file (abused builds; hex-encoded values decoded), the service `Remote Access Service` and its Safe Mode entry `SafeBoot\Network\Remote Access Service`.
* **Datto RMM** (`CentraStage`): the newest server from `CsConnection: Logging in to CS <host>:<port>` lines in `CentraStage\log.txt` and `archives\`, the device UID (`HKLM\SOFTWARE\CentraStage`, values named `*uid*`); as presence only (not read; a user's folder holds saved RDP passwords): the config folders in the system profile, each user's `AppData\Local` and ProgramData, the `CentraStage` Run entry, the `cag:` URL handler.
* **Action1** (`%WinDir%\Action1`, service `Action1 Agent`): the scripts an Action1 admin ran (`scripts\Run_Command_*`, `Run_PowerShell_*`) and the deployed packages (`package_downloads`) with their times (timeline `RMM`), remote sessions (`agent1_remote.exe`), and the installer URL with the organization ID (`app.action1.com/agent/<id>/...`) when a download on the timeline shows it. Action1 keeps no server or account in a config file.
* **UltraVNC**: whether `ultravnc.ini` sets a full-control (`passwd`) and a view-only password (`passwd2`), never their values; the ini of the default install folders, any in ProgramData, and the one next to every `winvnc.exe` Spor saw (portable copies).

## network

* SRUM: data sent and received per program, usually 30 to 60 days back. Packages staged by Edge, Brave, Google and Windows Update are counted, not listed (`-nowhitelist` lists them). Spor 0.20.0: Windows' download tools that received data (curl, wget, PowerShell, mshta, bitsadmin, certutil) always get their `SRU` timeline line, with what they received. When the hour of the first record of Windows' own curl, mshta, bitsadmin or certutil (System32, SysWOW64; not Git's curl) holds a new script or program in a drop location or a random-named folder (`NEW`, `USN`; not a browser download), the line gets `!suspicious` and the files on `near:` sub-lines.
* Connections and listening ports now, with the program and its signature
* DNS cache entries of remote access, tunnel, paste and file sharing, bot API and IP lookup services
* DNS cache entries with a victim ID in the name (`victim ID in name`: the first label of `<id>.<domain>.<tld>` is a MAC address, 32 hex digits, a GUID or a long base32/base64 ID; not under CDN and cloud domains; also in SUMMARY) and names under TLDs campaigns favour (`abused TLD`: .click, .top, .xyz, ...; listed only)

## accounts

Local accounts (admin or not, enabled, password set, last sign-in, hidden from the sign-in screen), the members of Administrators, and account changes from the Security log, e.g. an account was created or added to a group. The hidden accounts an installed app makes for itself (Codex's `CodexSandboxOffline` / `CodexSandboxOnline`, with its `CodexSandboxService*` service) get no `!hidden-account` (`-nowhitelist`: they do).

## drops

A sweep that needs no evidence. PavinLoader drops identical **project folders** into Windows cache and system folders: a copied `MSBuild.exe` (its signature broken), a `.wsf` that a scheduled task starts with `wscript`, a 20-30 MB `Resources.resx` (the payload) and dummy developer files (`.sln`, `.csproj`, `.targets`, `.props`, `README.md`, ...). A copy that never ran is named by no evidence source, so every scan lists these folders:

* down to 2 folder levels below `WebCache`, `Explorer`, `Caches`, `INetCache` and `Notifications` (`AppData\Local\Microsoft\Windows`), `Protect`, `Crypto`, `Windows\Themes` and `Windows\Libraries` (`AppData\Roaming\Microsoft`) of every profile, also the SYSTEM account's (`System32\config\systemprofile`), and `ProgramData\Microsoft\Windows\Caches`. There any project file, an `MSBuild.exe` (by name or original name), a `.wsf` / `.vbs` or a `build.cmd` makes the folder a match: no developer project lives there.
* the vendor folders 1 and 2 levels below `AppData\Local` (not `Temp` and `Packages`), where RenLoader's MSI apps put their copy (`Realtek\Card Reader Helper`). There the layout must be complete: `MSBuild.exe` with a `.wsf`, or project files with a `.resx` over 5 MB, an `MSBuild.exe`, a `.wsf` or a `.cmd` / `.bat`.

Hidden and system items are read, reparse points are not entered. Matches get `!known-malware` (family PavinLoader). Matches created within 10 seconds of each other are one group, and two more kinds of folder join it: folders of the sweep with at least 4 of its file names (one of them a developer, script or program file), and folders in `AppData\Local`, `Roaming` and `LocalLow` (4 levels, not `Packages`) created within 10 seconds of a match, which finds copies outside the swept folders. Every member but the first has a `group:` line naming the first. Programs, scripts and `.resx` files are on `entry:` lines and in FILES; LOLBin copies among them get `!lolbin-copy`. Matches, folders with the same names and time-found folders that hold a developer, script or program file go to SUMMARY (and to the timeline as `DRP` when created in the time window); other time-found folders (a browser cache of the same seconds) are listed in the section only. Nothing is hidden by the whitelist.

## patched

A sweep that needs no evidence. Token and wallet stealers patch Electron apps so the theft runs with every start of the app and survives the stealer's removal; a patched app never runs anything new, so no other source names it.

- **Discord index.js.** `AppData\Local\Discord*\app-*\modules\discord_desktop_core*\(discord_desktop_core\)index.js` of every profile (Discord, PTB, Canary, Development), and the same below `AppData\Roaming\discord*\0.0.309\modules\` (older installs and their leftovers). A clean one is the single line `module.exports = require('./core.asar');` (only spaces, tabs and line breaks around it: a no-break or zero-width space is "more"). Anything more is `!patched-app`, with the first 200 characters on a `content:` line and the web addresses in it on `urls:` lines (their hosts go to Autodetect). The clean line and one loader line of a known client mod (BetterDiscord's `betterdiscord.asar` in the profile's Roaming folder) is listed without a flag. Clean files are only counted.
- **Electron apps.** Every `resources\app.asar` in `AppData\Local\*\` (and Squirrel's `app-*` folders below it), `AppData\Local\Programs\*\`, Program Files `*\` and `*\*\`, and next to every program on the timeline; no exception for well-known publishers (Discord, Slack and the wallets are the targets). When the program (the folder's biggest `.exe`) has an ASAR integrity resource (`INTEGRITY` / `ELECTRONASAR`, written by electron-builder and Electron Forge), the SHA256 of the archive's JSON header must match it, whatever Electron's integrity fuse says; a mismatch is `!patched-app`. Otherwise the signs of a change after install count: the archive modified more than 10 minutes after the program or after the last install (the Uninstall key's write time, the version folder's and the program's creation), a `resources\app` folder next to it (Electron loads it first), new `.node` files in `app.asar.unpacked`, the original kept as `_app.asar` (or `app.orig.asar`, `app.asar.bak`), `app.asar` a folder. Two signs are `!patched-app`, one is listed without a flag. The signs count with a matching integrity resource too: it covers only the header. An app that updates only its `app.asar` itself gets both time signs. A known client mod (Vencord, Equicord: the original kept and a loader that only requires the mod's `patcher.js` in the profile's Roaming folder; BetterDiscord's file must be there too) is listed without a flag, unless two signs remain that the mod does not explain (a `resources\app` folder, new `.node` files).

A flagged file gets `!patched-app` on all its timeline lines (a prefetch `loaded:` line too). Times are the files' modification times (`PAT` on the timeline when in the time window, else straight into SUMMARY). Nothing is hidden by the whitelist.

## usb

Not in the default profile; run it with the `usb` or `all` profile. For USB worms, which hide the user's files in a hidden folder (often named with a no-break space or another invisible character) and put a shortcut with a folder icon in their place.

* **Drives**: every drive with type, bus (USB hard disks report as fixed drives; the bus tells them apart), vendor and product, label, file system, volume serial and size
* **Contents**: removable and USB drives are listed in full (up to 2000 items and 8 folder levels per drive; Spor 0.23.0: folders named without a letter or digit, such as `_`, are listed first and followed down to 40 levels while every folder above them is named so too, as HIUPAN keeps its copy 15 `_` folders deep), network drives their root only, without hashes and streams (reading files would go over the network; a share that does not answer in 15 s is "not reachable"), other drives their root and the root folders that are hidden, system or oddly named (not Windows' own, such as `$Recycle.Bin` or `ProgramData`). A USB disk over 256 GB (media and backup disks) gets that root listing too, but is checked like a USB drive: `!usb-worm` (hidden system item) (except Windows' own root folders, as it may have been a PC's system disk), and timeline lines of its files say `on USB drive`. The system drive lists only its flagged root items (programs, scripts and shortcuts get `!root-program`) and the contents of root folders with invisible or oddly edged names: its hidden root folders are a PC maker's or a tool's own (`C:\OEM`, `C:\Intel`) and would fill the 2000 items with log files. Each item with its attributes in words, created and modified times and its alternate data streams. Invisible characters are shown as `<U+XXXX>`, also spaces at the start or end of a name and dots at its end. Every file goes to FILES (hash, signature, version). New flagged files go to the timeline (`NEW`), other flagged items to SUMMARY. Spor 0.23.0: a hidden folder in the root of a USB drive named without a letter or digit is `!usb-worm` also without the system attribute; every signed program on a USB drive is checked for DLL side-loading like in `files` (`side-loads x.dll`, `loaded by x.exe`), flagged `!sideload` only in the root, next to or in something hidden, right in a folder named like `_`, or in a (fake) recycle bin, as portable programs with unsigned DLLs of their own are common elsewhere; and all files on USB drives are compared with the Autodetect patterns, whatever their age.
* **autorun.inf** on every drive root: each `[section] key=value` line, and the files that `open`, `shellexecute`, `shell\<verb>\command` and `icon` name (hashed). ANSI files keep their no-break spaces. A folder named autorun.inf is shown as an autorun "vaccine".
* **Shortcuts** (.lnk, .url) found in the listing: target with status, arguments, icon (path,index, with "folder icon" / "document icon" / "drive icon"), working folder, window state, description, the PC the shortcut was made on (tracker block), the target's volume, and where the target was read: link info, environment block, item list (shell items, as crafted worm shortcuts have it) or relative path. Files named in the arguments are hashed.
* **Explorer settings**: per user Hidden, HideFileExt, ShowSuperHidden; the Explorer policies NoDriveTypeAutoRun, NoAutorun, NoFolderOptions, HonorAutorunSetting; `SHOWALL\CheckedValue`
* **MountPoints2**: per user, the volumes Explorer saw (USB ones always, others in the time window) with the device from MountedDevices (a USB hard disk's volume through its disk signature, see below) and any `Shell\<verb>\command`
* **USB storage devices**: USBSTOR with friendly name, serial, first installed (device properties, or setupapi.dev.log and the older logs Windows rotated it into, `setupapi.dev.YYYYMMDD_HHMMSS.log`), last connected and removed (device properties when readable, which needs SYSTEM rights; else the newest Partition/Diagnostic 1006 connect and removal of the device, of any age the event log keeps; else the key time), labels from Windows Portable Devices and ReadyBoost (EMDMgmt), the last drive letter from MountedDevices. A removable drive's MountedDevices value names its USBSTOR device; a USB hard disk is a fixed disk, whose value holds its MBR disk signature or GPT partition GUID, matched with the partition layout in the disk's 1006 events. Bridges that give many disks one serial are told apart by model.
* **Connects** in the time window from Partition/Diagnostic event 1006 (vendor, model, serial, size; size 0 = removed), else Kernel-PnP 410. Timeline: `USB`.
* **Files opened from removable drives**: Recent and Office Recent shortcuts whose target was on a removable drive, with the volume serial and label

The volume serials and drive letters of USB drives (now mounted, from ReadyBoost, from Recent shortcuts) are used after all modules: timeline lines of files on them get `on USB drive <label> (serial <serial>)`. By volume serial always (also Prefetch paths of volumes that are not mounted, `\VOLUME{...-SERIAL}`); by drive letter (`on USB drive E: <label>`) only for events at or after the last connect of the device that has the letter now (USBSTOR, 2 minutes slack), because before that the letter may have been another stick or a DVD. Without a known connect time there is no note.

## LOLBin copies (all modules)

Copies of `MSBuild.exe`, `InstallUtil.exe`, `RegAsm.exe`, `RegSvcs.exe`, `AddInProcess.exe`, `aspnet_compiler.exe`, `wscript.exe`, `cscript.exe`, `mshta.exe` and `finger.exe` outside their usual folders get `!lolbin-copy`, wherever a file is shown on the timeline, in ShimCache, in Amcache (also by the original name Amcache recorded) and in DROP FOLDERS. They are found by the original name in the version resource, so a renamed copy is found too. A validly signed copy in Windows or Program Files is not flagged; the line says what makes a copy stronger (a signature that does not hold, the Hidden attribute, a Windows cache folder). Such a copy is never hidden by the signer whitelist.

A copied file keeps the original's modification time, which ShimCache records. When another source saw the file and it was created after that time, the ShimCache time becomes a `shimcache:` detail of that source's line instead of a line (or a SUMMARY line) of its own at the old time.

## Script-runtime launchers (all modules)

After the modules ran, Spor looks at every program on the timeline outside Windows and Program Files: does it ship a script runtime (Ren'Py/Python, AutoIt, Node.js, Electron, Java, Lua)? Malware ships a legitimate runtime and keeps its code in data files, so the launcher's signature says nothing. Such a launcher is never hidden by the signer whitelist (except Electron apps validly signed by a well-known publisher, `resources/publishers.txt`: they are not checked at all), its first timeline line says `script runtime <kind>` and lists the script containers and hidden files as `script:` lines. A new launcher folder with loader signs gets `!runtime-loader` (see LOG-FORMAT.md).

Spor 0.21.0: a program on the timeline in a drop location or a random-named folder that was compiled with Bun (`bun build --compile`: a `.bun`, `.bundata` or `.buncode` section, or older builds' `---- Bun! ----` trailer) and has no valid signature gets `!runtime-loader` (Bun program) on every timeline line. Spor reads only its PE headers and last 64 bytes; legitimate programs are built with Bun too, so signed ones and those installed in their own folders are left alone.

## Autodetect (all modules)

After the modules ran, Spor matches what they collected against `resources/autodetect.txt`, a curated database of **known malware families** (RenLoader, PavinLoader, CountLoader, Vidar, TamperedChef, ...) built from FenrisHub's malware rules and rewritten for what Spor sees. This is the only family-specific part of Spor: all other rules stay generic. A file on the timeline gets `!known-malware` on its timeline line, with `known malware <family>: <note>` first in the details; that line goes to SUMMARY. Every other hit goes to SUMMARY as `[Autodetect] <item> => <family>: <note> <==== !known-malware`.

What is matched (no extra file or registry reads): file paths (timeline, persistence targets, running programs and their unsigned modules, Startup items, install folders, Defender path exclusions, flagged files ShimCache saw before the time window), task names, Run value names, service names, command lines (tasks, Run entries, services, running processes, Run dialog, PowerShell history), installed programs (`name | version | publisher`, all Uninstall entries, not only recent ones), signers and version-resource companies of the files Spor checked, and DNS cache names. Persistence entries hidden by the whitelist are matched too. One pass after all modules, before the timeline is built (signers of files that only the timeline checks: a second pass after it): an Aho-Corasick automaton over the literals finds the candidate rows, a regex runs only when its key is in the value (100 ms timeout). The time is in the end line (`autodetect N s`).

Since 0.12.0 also the files each prefetch entry loaded, quietly: a hit marks the file's own timeline lines and the program that loaded it (`known malware <family>: loaded NODE.EXE`), when that program is outside Windows and Program Files or is a Windows accessory (calc, charmap, dllhost: `!injection-host`); an archiver in Program Files that unpacked the files is not marked. Outside a drop location, a validly signed program that loaded the file from another folder is not marked either (a file manager reads a payload for its icon); unsigned and gone programs and interpreters (python, node, AutoIt, ...) are. The loaded files get no SUMMARY lines of their own (a fake Python's library files would fill it). PowerShell history lines that only read (Test-Path, Get-ItemProperty, Get-Content, Get-ChildItem, Get-CimInstance, ... and Select-Object, Where-Object, Format-*) are not matched: helpers paste such checks for a family's files; a comment after the history listing names them. Identical history lines are one value (`line 19 (also 31, 39, 57)`).

Rows: `kind <TAB> match <TAB> family <TAB> note <TAB> example <TAB> FenrisHub rule ids`. `match` is `=text` (the whole value), `*text` (part of it) or `/regex/ key=text`. Every row must match its example (tests). The build embeds the database encrypted (AES-256-CBC with an HMAC-SHA256, `src/PatternCrypt.cs`, target `EncryptPatterns` in `Spor.csproj`): no plain malware paths or command lines in `Spor.exe` for antivirus engines and strings dumps. The key is in the exe, so this hides the patterns, it keeps nothing secret; `resources/autodetect.txt` stays the plain source. To try new rows without a new build, put `Spor.autodetect.txt` (plain) or `Spor.autodetect.bin` (encrypted, the build's `obj\<configuration>\net48\autodetect.bin`) next to `Spor.exe`: it replaces the built-in database (the header's Options line says so); the plain file wins when both are there, and one that cannot be read or decrypted is skipped with an error. The well-known publishers (`resources/publishers.txt`, one signer per line, an optional tab-separated note, `#` for comments) work the same way: a `Spor.publishers.txt` next to `Spor.exe` replaces them, and the Options line says `publishers from <path>`.

## Flags by module

What each flag means: LOG-FORMAT.md. Flags from the file name are set wherever a file is shown.

| Flag | Set by |
|---|---|
| `!lolbin`, `!deceptive-name` (double extension, folder named like a file, log syntax in the name, right-to-left override, invisible character, look-alike letters) | every module, from the file name |
| `!usb-worm` (invisible folder name) | `downloads` |
| `!usb-worm` (shortcut, autorun, hidden system item), `!disguised-icon`, `!clsid-folder`, `!ads`, `!hiding` (Explorer settings) | `usb` |
| `!lolbin-copy` (a Windows tool under another name) | `amcache` |
| `!suspicious-driver` (unsigned, outside the driver folders) | `amcache`, `persistence` (driver services) |
| `!unsigned` | `amcache` (drivers), `persistence` (auto-start services, scheduled tasks) |
| `!renamed-persisted`, `!hidden-task` (also registry-only or descriptor deleted), `!poses-as` (task posing as Windows'), `!new-service`, `!task-deleted` (also leftover in the registry), `!startup-item` | `persistence` |
| `!poses-as` (named like a Windows process) | timeline, `persistence`, `processes`, `exec` (ShimCache), `network`, `drops` |
| `!poses-as` (fake Store app folder) | every module that flags paths (`Rules.Flags`): timeline, `files`, `amcache`, `exec`, `prefetch`, ... |
| `!poses-as` (root certificate named like Windows') | `defender` |
| `!miner` | `processes`, `persistence`, `defender` (exclusions, detections) |
| `!vulnerable-driver`, `!suspicious-driver` (random-looking name) | every module, from a driver's file name (`amcache`, `persistence`, timeline) |
| `!remote-access` | `remote`, `network` (DNS cache) |
| `!suspicious-rmm` | `remote` |
| `!account-change` | `accounts` |
| `!history-deleted` | `defender` |
| `!disk-image` | `downloads` |
| `!upload` | `network` (SRUM) |
| `!reset-hook`, `!reset-config` | `persistence` (Reset and setup hooks) |
| `!new-in-windows` | `files` |
| `!local-proxy`, `!proxy` | `network` (Proxy settings) |
| `!custom-root`, `!new-root`, `!hiding` (Settings pages), `!settings-changed` | `defender` |
| `!unpacked-extension`, `!dev-mode` | `downloads` (Browser extensions) |
| `!drop-group` | `drops` |
| `!invalid-signature`, `!known-bad-signer` | every module, when a file's signature is checked (the `[Signature]` SUMMARY lines) |
| `!patched-app` | `patched` |
| `!runtime-loader` (interpreter outside) | `persistence`, `processes` |
| `!runtime-loader` (Bun program) | after all modules (timeline programs) |
| `!abused-tld` (hint) | `downloads` |
| `!root-program` (hint) | `usb` |
| `!defender-detected`, `!in-defender-exclusion` | `defender` (on every timeline line of the file); `exec` (SUMMARY line of a flagged file ShimCache saw before the time window) |
| `!lolbin-copy` | timeline, `exec` (ShimCache), `amcache`, `drops` |
| `!timestomped` | `files`, `timestomp` |
| `!motw-removed`, `!padded` | `files` |
| `!fake-image` | `files` |
| `!sideload` | `files`, `persistence`, `processes`, `usb` |
| `!disguised-pe` | `persistence` (service DLLs, COM handlers, rundll32 DLLs), `processes` (modules) |
| `!renamed-program` (hint) | `files`, `persistence`, `processes` |
| `!proxy-exec` | `processes`, `exec` (process creation events) |
| `!runtime-loader` | after all modules (script-runtime launchers) |
| `!known-malware` | after all modules (Autodetect), `drops` (loader project folders) |
| `!injection-host` | `prefetch`, `processes` |
| `!kept-despite-warning` | `downloads` |
| `!from-web`, `!msi-script-action` | `software` |
| `!com-hijack` (also TypeLib), `!ps-profile`, `!hidden-vm` | `persistence` |
| `!defender-tampered` (hidden exclusions, application control policy) | `defender` |
| `!defender-tampered` (protection off, exclusion), `!not-removed`, `!hiding` (event log cleared) | `defender` |
| `!suspicious` | `clickfix`, `persistence`, `processes` |
| `!webdav-payload` | `clickfix` (WebDAV client cache), every module from a path on a WebDAV share |
| `!hidden-account` | `accounts` |

## Signatures

Spor checks the signature of every program file it shows, also with `-nohash`:

1. WinVerifyTrust with a revocation check
2. The Windows catalogs. The catalog that contains the file's hash must have a valid signature itself.
3. For Store and MSIX apps the package signature. The certificate must be a code signing certificate that chains to a trusted root, the signature must cover the block map, and the file must match the block map.

The result is `valid`, `invalid` (with the reason, e.g. the file was changed after signing), `revoked`, `expired` or `unsigned`, plus the signer and the certificate thumbprint.
A file that Spor cannot read is `no access`, not `unsigned`.

The FILES section also lists the version information: file version, description, product, company and original file name.
With the whitelist on, it lists only the files the log shows: a validly signed file that a module checked and then hid (the program of a trusted service or driver) is counted, not listed, and not hashed (hashes are computed when FILES is written).

The known-noise locations and names the modules use (noise folders, updater staging folders, folders NEW FILES does not search, stale and locked Windows tasks) are in `resources/whitelist.txt`; a `Spor.whitelist.txt` next to `Spor.exe` replaces it.

## Locked files

SRUM, WebCache, Amcache and browser databases are often locked while Windows runs. Spor reads them through a shadow copy of the system drive. It creates the shadow copy only when needed and deletes it at the end. If that fails, it uses `esentutl /vss`.

SRUM and WebCache are ESE databases. Spor reads them with Windows' own `esent.dll` after replaying their logs into the copy with `esentutl /r`.
