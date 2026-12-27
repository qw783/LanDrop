using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.IO.Compression;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace LanDrop
{
    public enum RiskLevel { None, Caution, Dangerous }

    public enum DefenderScanResult { Clean, Threat, Unavailable, Timeout, Failed }

    public enum AuthenticodeStatus { NotPe, Unsigned, Valid, Invalid }

    /// <summary>One concrete safety observation about a file (name or content based).</summary>
    public class SafetyFinding
    {
        public string Path { get; set; }
        public RiskLevel Level { get; set; }
        public string Reason { get; set; }
    }

    /// <summary>Collects findings and notes of an inspection pass. Findings are warnings, never proof that a file is safe or unsafe.</summary>
    public class SafetyReport
    {
        public const int MaxFindingsKept = 12;
        public readonly List<SafetyFinding> Findings = new List<SafetyFinding>();
        public readonly List<string> Notes = new List<string>();
        public int TotalFindings;
        private RiskLevel _maxLevel;

        public RiskLevel Level { get { return _maxLevel; } }

        public void Add(string path, RiskLevel level, string reason)
        {
            if (level == RiskLevel.None) return;
            TotalFindings++;
            if (level > _maxLevel) _maxLevel = level;
            if (Findings.Count >= MaxFindingsKept) return;
            Findings.Add(new SafetyFinding { Path = path ?? "", Level = level, Reason = reason ?? "" });
        }

        public void AddNote(string note)
        {
            if (!string.IsNullOrEmpty(note) && !Notes.Contains(note)) Notes.Add(note);
        }

        public void Merge(SafetyReport other)
        {
            if (other == null) return;
            for (int i = 0; i < other.Findings.Count; i++)
            {
                SafetyFinding f = other.Findings[i];
                Add(f.Path, f.Level, f.Reason);
            }
            // other may have dropped findings beyond its keep limit; account for them in the total.
            if (other.TotalFindings > other.Findings.Count)
            {
                TotalFindings += other.TotalFindings - other.Findings.Count;
                if (other.Level > _maxLevel) _maxLevel = other.Level;
            }
            for (int i = 0; i < other.Notes.Count; i++) AddNote(other.Notes[i]);
        }

        public bool HasFindings { get { return TotalFindings > 0; } }

        /// <summary>Short single-line text for banners, toasts and the task warning.</summary>
        public string WarningText
        {
            get
            {
                if (TotalFindings == 0) return "";
                StringBuilder sb = new StringBuilder();
                for (int i = 0; i < Findings.Count && i < 3; i++)
                {
                    SafetyFinding f = Findings[i];
                    if (sb.Length > 0) sb.Append("；");
                    string name = ShortName(f.Path);
                    if (name.Length > 0) sb.Append("「").Append(name).Append("」");
                    sb.Append(f.Reason);
                }
                if (TotalFindings > 3) sb.Append(" 等 ").Append(TotalFindings).Append(" 项");
                return sb.ToString();
            }
        }

        public string NotesText { get { return Notes.Count == 0 ? "" : string.Join(" ", Notes.ToArray()); } }

        private static string ShortName(string path)
        {
            if (string.IsNullOrEmpty(path)) return "";
            string s = path.Replace('\\', '/');
            int slash = s.LastIndexOf('/');
            if (slash >= 0) s = s.Substring(slash + 1);
            return s.Length > 40 ? "…" + s.Substring(s.Length - 39) : s;
        }
    }

    /// <summary>Thrown by the receiver when content inspection refuses a batch; nothing is committed to disk.</summary>
    public class FileBlockedException : Exception
    {
        public string Reason { get; private set; }
        public FileBlockedException(string reason) : base(reason) { Reason = reason ?? ""; }
    }

    /// <summary>
    /// Heuristic safety checks for incoming files. They are an early warning, not an antivirus:
    /// name rules catch executables / double extensions / macro documents, content rules catch PE or macro
    /// payloads hiding behind the wrong extension, Authenticode reports unsigned or tampered programs, and
    /// Windows Defender (MpCmdRun.exe, if installed and working) scans the temporary file before it is committed.
    /// </summary>
    public static class FileSafety
    {
        public const int DefenderPerFileTimeoutMs = 30 * 1000;
        public const int DefenderBatchBudgetMs = 120 * 1000;
        private const int MaxZipEntries = 4000;
        private const int MaxZipSamples = 6;

        private static readonly string[] ExecutableExts = {
            ".exe", ".scr", ".com", ".pif", ".bat", ".cmd", ".msi", ".msp", ".mst", ".cpl", ".hta",
            ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".ps1", ".psm1", ".psd1", ".lnk", ".reg",
            ".jar", ".msc", ".scf", ".url", ".inf", ".application", ".appref-ms", ".gadget", ".vb", ".vba", ".ws"
        };

        private static readonly string[] MacroExts = {
            ".docm", ".dotm", ".xlsm", ".xltm", ".xlam", ".pptm", ".potm", ".ppam", ".xlsb"
        };

        private static readonly string[] OoxmlExts = {
            ".docx", ".docm", ".dotx", ".dotm", ".xlsx", ".xlsm", ".xltx", ".xltm", ".xlsb", ".xlam",
            ".pptx", ".pptm", ".potx", ".potm", ".ppsx", ".ppsm", ".ppam"
        };

        private static readonly string[] ArchiveExts = {
            ".zip", ".rar", ".7z", ".cab", ".iso", ".img", ".vhd", ".vhdx", ".tar", ".gz", ".tgz", ".bz2",
            ".xz", ".arj", ".lzh", ".wim", ".chm", ".jar", ".apk"
        };

        private static readonly string[] DisguiseExts = {
            ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".txt", ".rtf", ".csv", ".jpg", ".jpeg",
            ".png", ".gif", ".bmp", ".webp", ".mp3", ".mp4", ".avi", ".mkv", ".mov", ".wav", ".zip", ".rar",
            ".7z", ".json", ".xml", ".html", ".htm", ".eml", ".msg", ".dwg", ".psd", ".epub"
        };

        // Formats that are legitimately ZIP containers but never run code themselves; their interior is not enumerated.
        private static readonly string[] NonCodeZipExts = {
            ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".webp", ".mp3", ".mp4", ".m4a", ".avi", ".mkv", ".mov", ".wav",
            ".flac", ".ogg", ".woff", ".woff2", ".ttf", ".otf", ".eot", ".odt", ".ods", ".odp", ".epub"
        };

        // ------------------------------------------------------------------ names

        /// <summary>Unicode bidirectional formatting characters (e.g. RLO) that can make "invoice_&lt;RLO&gt;fdp.exe" appear as "invoiceexe.pdf".</summary>
        public static bool IsBidiControl(char c)
        {
            return (c >= '\u202A' && c <= '\u202E') || (c >= '\u2066' && c <= '\u2069') ||
                   c == '\u200E' || c == '\u200F' || c == '\u061C';
        }

        public static bool ContainsBidiControl(string s)
        {
            if (string.IsNullOrEmpty(s)) return false;
            for (int i = 0; i < s.Length; i++) if (IsBidiControl(s[i])) return true;
            return false;
        }

        private static string LastSegment(string relativePath)
        {
            if (string.IsNullOrEmpty(relativePath)) return "";
            string s = relativePath.Replace('\\', '/');
            int slash = s.LastIndexOf('/');
            if (slash >= 0) s = s.Substring(slash + 1);
            return s;
        }

        private static string GetExt(string fileName)
        {
            try { return (Path.GetExtension(fileName) ?? "").ToLowerInvariant(); }
            catch { return ""; }
        }

        private static bool In(string ext, string[] list)
        {
            if (string.IsNullOrEmpty(ext)) return false;
            for (int i = 0; i < list.Length; i++) if (string.Equals(list[i], ext, StringComparison.OrdinalIgnoreCase)) return true;
            return false;
        }

        public static bool IsExecutableExt(string ext) { return In(ext, ExecutableExts); }
        public static bool IsMacroExt(string ext) { return In(ext, MacroExts); }
        public static bool IsArchiveExt(string ext) { return In(ext, ArchiveExts); }
        public static bool IsOoxmlExt(string ext) { return In(ext, OoxmlExts); }

        /// <summary>
        /// Pure name-based classification: dangerous extensions, double-extension disguises, hidden bidi
        /// characters, macro-enabled documents and archives that can not be inspected before download.
        /// </summary>
        public static RiskLevel ClassifyName(string relativePath, out string reason)
        {
            reason = "";
            string name = LastSegment(relativePath);
            if (name.Length == 0) return RiskLevel.None;

            if (ContainsBidiControl(name))
            {
                reason = "文件名包含隐藏的 Unicode 方向控制字符，真实扩展名可能被伪装";
                return RiskLevel.Dangerous;
            }

            string ext = GetExt(name);
            string stem = ext.Length > 0 && name.Length > ext.Length ? name.Substring(0, name.Length - ext.Length) : "";

            if (IsExecutableExt(ext))
            {
                string stemExt = stem.Length > 0 ? GetExt(stem) : "";
                if (stemExt.Length > 0 && stemExt != ext && In(stemExt, DisguiseExts))
                {
                    reason = "双扩展名伪装：看起来是 " + stemExt.Substring(1).ToUpperInvariant() + " 文件，实际是 " + ext.Substring(1).ToUpperInvariant() + " 可执行文件或脚本";
                    return RiskLevel.Dangerous;
                }
                if (ext == ".lnk" || ext == ".url" || ext == ".scf" || ext == ".appref-ms" || ext == ".gadget")
                {
                    reason = "快捷方式类文件（" + ext + "），可能指向外部程序、脚本或网络位置";
                    return RiskLevel.Dangerous;
                }
                reason = "可执行文件或脚本（" + ext + "），运行后可能修改系统、安装软件或窃取数据";
                return RiskLevel.Dangerous;
            }

            if (IsMacroExt(ext))
            {
                reason = "启用宏的 Office 文档（" + ext + "），打开后可能自动运行宏代码";
                return RiskLevel.Caution;
            }

            if (IsArchiveExt(ext))
            {
                if (ext == ".chm") reason = "已编译的 HTML 帮助文件，可能包含可执行内容或脚本";
                else if (ext == ".iso" || ext == ".img" || ext == ".vhd" || ext == ".vhdx" || ext == ".wim") reason = "磁盘镜像文件（" + ext + "），内部文件在接收前无法检查";
                else reason = "压缩包（" + ext + "），内部文件在接收前无法完全检查";
                return RiskLevel.Caution;
            }

            return RiskLevel.None;
        }

        /// <summary>Name-based inspection of every file in an offer. Used by the receive dialog and when a task is created.</summary>
        public static SafetyReport InspectOfferNames(Offer offer)
        {
            SafetyReport report = new SafetyReport();
            if (offer == null || offer.Files == null) return report;
            for (int i = 0; i < offer.Files.Count; i++)
            {
                OfferFile f = offer.Files[i];
                if (f == null) continue;
                string reason;
                RiskLevel level = ClassifyName(f.Path, out reason);
                if (level != RiskLevel.None) report.Add(f.Path, level, reason);
            }
            return report;
        }

        // ------------------------------------------------------------------ content (local, no Defender)

        private static bool IsZipMagic(byte[] head, int n)
        {
            return n >= 4 && head[0] == 0x50 && head[1] == 0x4B &&
                   (head[2] == 3 || head[2] == 5 || head[2] == 7) && (head[3] == 4 || head[3] == 6 || head[3] == 8);
        }

        /// <summary>Local content checks on a received (temporary) file: PE behind the wrong extension, ZIP payloads, OOXML macros.</summary>
        public static SafetyReport InspectFileContent(string filePath, string relativePath)
        {
            SafetyReport report = new SafetyReport();
            string name = LastSegment(relativePath ?? filePath);
            string ext = GetExt(name);
            bool pe = false, zipMagic = false;
            try
            {
                using (FileStream fs = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.Read))
                {
                    byte[] head = new byte[8];
                    int n = fs.Read(head, 0, head.Length);
                    if (n >= 2 && head[0] == (byte)'M' && head[1] == (byte)'Z') pe = true;
                    zipMagic = IsZipMagic(head, n);
                    fs.Position = 0;
                    if (pe && !IsExecutableExt(ext) && ext != ".dll" && ext != ".sys" && ext != ".ocx" && ext != ".mui" && ext != ".node" && ext != ".efi")
                    {
                        report.Add(relativePath, RiskLevel.Dangerous, "文件内容是 Windows 可执行程序（PE），却使用「" + (ext.Length == 0 ? "无扩展名" : ext) + "」扩展名，疑似伪装");
                    }
                    if (zipMagic)
                    {
                        if (IsOoxmlExt(ext)) InspectOoxml(fs, ext, relativePath, report);
                        else if (!In(ext, NonCodeZipExts) && ext != ".doc" && ext != ".xls" && ext != ".ppt") InspectZipEntries(fs, relativePath, report);
                    }
                }
            }
            catch (IOException ex) { report.AddNote("无法读取文件内容进行检查（" + AppLog.Describe(ex) + "）：" + name); }
            catch (UnauthorizedAccessException ex) { report.AddNote("无法读取文件内容进行检查（" + AppLog.Describe(ex) + "）：" + name); }
            catch (Exception ex) { report.AddNote("内容检查出错（" + AppLog.Describe(ex) + "）：" + name); }
            return report;
        }

        private static string LeafName(string entryName)
        {
            string s = (entryName ?? "").Replace('\\', '/');
            int slash = s.LastIndexOf('/');
            return slash >= 0 ? s.Substring(slash + 1) : s;
        }

        private static void InspectOoxml(FileStream fs, string ext, string relativePath, SafetyReport report)
        {
            bool hasMacro = false, hasExe = false;
            string exeName = "";
            try
            {
                using (ZipArchive archive = new ZipArchive(fs, ZipArchiveMode.Read, true))
                {
                    int inspected = 0;
                    foreach (ZipArchiveEntry entry in archive.Entries)
                    {
                        if (++inspected > MaxZipEntries) { report.AddNote("Office 文档条目过多，仅检查了前 " + MaxZipEntries + " 项：" + LastSegment(relativePath)); break; }
                        string leaf = LeafName(entry.FullName);
                        if (leaf.Length == 0) continue;
                        if (string.Equals(leaf, "vbaProject.bin", StringComparison.OrdinalIgnoreCase)) hasMacro = true;
                        if (!hasExe && IsExecutableExt(GetExt(leaf))) { hasExe = true; exeName = leaf; }
                    }
                }
            }
            catch (InvalidDataException) { report.AddNote("Office 文档结构损坏或无法读取，未能检查内部宏：" + LastSegment(relativePath)); return; }
            catch (IOException) { report.AddNote("Office 文档无法读取，未能检查内部宏：" + LastSegment(relativePath)); return; }

            if (hasExe) report.Add(relativePath, RiskLevel.Dangerous, "Office 文档内嵌可执行文件或脚本（" + exeName + "）");
            if (hasMacro)
            {
                if (IsMacroExt(ext)) report.Add(relativePath, RiskLevel.Caution, "Office 文档包含 VBA 宏（vbaProject.bin），打开后可能自动运行宏代码");
                else report.Add(relativePath, RiskLevel.Dangerous, "扩展名为 " + ext + " 的普通文档内藏 VBA 宏（vbaProject.bin），疑似伪装成普通文档的宏文件");
            }
        }

        private static void InspectZipEntries(FileStream fs, string relativePath, SafetyReport report)
        {
            int dangerous = 0, caution = 0, checkedCount = 0;
            string dangerousSample = "", cautionSample = "";
            bool truncated = false, stoppedEarly = false, unreadable = false;
            try
            {
                using (ZipArchive archive = new ZipArchive(fs, ZipArchiveMode.Read, true))
                {
                    foreach (ZipArchiveEntry entry in archive.Entries)
                    {
                        string entryName = (entry.FullName ?? "").Replace('\\', '/');
                        if (entryName.Length == 0 || entryName.EndsWith("/")) continue;
                        if (checkedCount >= MaxZipEntries) { truncated = true; break; }
                        string leaf = LeafName(entryName);
                        if (leaf.Length == 0) continue;
                        checkedCount++;
                        string reason;
                        RiskLevel lv = ClassifyName(leaf, out reason);
                        if (lv == RiskLevel.Dangerous)
                        {
                            dangerous++;
                            if (dangerousSample.Length == 0) dangerousSample = leaf + "（" + reason + "）";
                        }
                        else if (lv == RiskLevel.Caution)
                        {
                            caution++;
                            if (cautionSample.Length == 0) cautionSample = leaf + "（" + reason + "）";
                        }
                        if (dangerous >= MaxZipSamples) { stoppedEarly = true; break; }
                    }
                }
            }
            catch (InvalidDataException) { unreadable = true; }
            catch (IOException) { unreadable = true; }
            catch (Exception) { unreadable = true; }

            if (unreadable) { report.AddNote("压缩包已损坏或无法读取，未能检查内部文件：" + LastSegment(relativePath)); return; }
            if (dangerous > 0) report.Add(relativePath, RiskLevel.Dangerous, "压缩包内藏有可执行文件或脚本：" + dangerousSample + (dangerous > 1 || stoppedEarly ? " 等" : ""));
            if (caution > 0) report.Add(relativePath, RiskLevel.Caution, "压缩包内含有需要警惕的文件：" + cautionSample + (caution > 1 ? " 等" : ""));
            if (truncated) report.Add(relativePath, RiskLevel.Caution, "压缩包内文件数量超过 " + MaxZipEntries + " 项，未能全部检查");
            if (checkedCount == 0 && !truncated && dangerous == 0 && caution == 0) report.AddNote("压缩包为空或没有可检查的文件：" + LastSegment(relativePath));
        }

        // ------------------------------------------------------------------ Authenticode

        public static bool HasMzHeader(string filePath)
        {
            try
            {
                using (FileStream fs = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.Read))
                {
                    int b0 = fs.ReadByte(), b1 = fs.ReadByte();
                    return b0 == 'M' && b1 == 'Z';
                }
            }
            catch { return false; }
        }

        /// <summary>
        /// Offline Authenticode check (WinVerifyTrust, cache-only, no UI, no network revocation). Only meaningful for PE files;
        /// Valid means the signature chains to a trusted root on this machine, Unsigned means no embedded signature at all.
        /// </summary>
        public static AuthenticodeStatus CheckAuthenticode(string filePath)
        {
            if (!HasMzHeader(filePath)) return AuthenticodeStatus.NotPe;
            try
            {
                int hr = VerifyAuthenticode(filePath);
                if (hr == 0) return AuthenticodeStatus.Valid;
                if (hr == unchecked((int)0x800B0100) || hr == unchecked((int)0x800B0003) || hr == unchecked((int)0x800B0001)) return AuthenticodeStatus.Unsigned;
                return AuthenticodeStatus.Invalid;
            }
            catch { return AuthenticodeStatus.Unsigned; }
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct WinTrustFileInfo
        {
            public uint cbStruct;
            public IntPtr pcwszFilePath;
            public IntPtr hFile;
            public IntPtr pgKnownSubject;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct WinTrustData
        {
            public uint cbStruct;
            public IntPtr pPolicyCallbackData;
            public IntPtr pSIPClientData;
            public uint dwUIChoice;
            public uint fdwRevocationChecks;
            public uint dwUnionChoice;
            public IntPtr pFile;
            public uint dwStateAction;
            public IntPtr hWVTStateData;
            public IntPtr pwszURLReference;
            public uint dwProvFlags;
            public uint dwUIContext;
        }

        [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = true)]
        private static extern int WinVerifyTrust(IntPtr hwnd, ref Guid pgActionID, ref WinTrustData pWVTData);

        private static int VerifyAuthenticode(string filePath)
        {
            IntPtr filePathPtr = Marshal.StringToHGlobalUni(filePath);
            IntPtr fileInfoPtr = IntPtr.Zero;
            try
            {
                WinTrustFileInfo fi = new WinTrustFileInfo();
                fi.cbStruct = (uint)Marshal.SizeOf(typeof(WinTrustFileInfo));
                fi.pcwszFilePath = filePathPtr;
                fi.hFile = IntPtr.Zero;
                fi.pgKnownSubject = IntPtr.Zero;
                fileInfoPtr = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(WinTrustFileInfo)));
                Marshal.StructureToPtr(fi, fileInfoPtr, false);

                Guid action = new Guid("00AAC56B-CD44-11d0-8CC2-00C04FC295EE"); // WINTRUST_ACTION_GENERIC_VERIFY_V2
                WinTrustData data = new WinTrustData();
                data.cbStruct = (uint)Marshal.SizeOf(typeof(WinTrustData));
                data.dwUIChoice = 2;              // WTD_UI_NONE
                data.fdwRevocationChecks = 0;     // WTD_REVOKE_NONE
                data.dwUnionChoice = 1;           // WTD_CHOICE_FILE
                data.pFile = fileInfoPtr;
                data.dwStateAction = 0x10;        // WTD_STATEACTION_VERIFY
                data.dwProvFlags = 0x1000;        // WTD_CACHE_ONLY_URL_RETRIEVAL
                data.dwUIContext = 0;
                int hr = WinVerifyTrust(IntPtr.Zero, ref action, ref data);
                data.dwStateAction = 0x02;        // WTD_STATEACTION_CLOSE
                try { WinVerifyTrust(IntPtr.Zero, ref action, ref data); } catch { }
                return hr;
            }
            finally
            {
                if (fileInfoPtr != IntPtr.Zero) Marshal.FreeHGlobal(fileInfoPtr);
                if (filePathPtr != IntPtr.Zero) Marshal.FreeHGlobal(filePathPtr);
            }
        }

        // ------------------------------------------------------------------ Windows Defender

        /// <summary>Locates MpCmdRun.exe in the newest versioned Platform folder, then in the legacy Program Files location.</summary>
        public static string FindDefender()
        {
            try
            {
                string programData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
                if (!string.IsNullOrEmpty(programData))
                {
                    string platform = Path.Combine(Path.Combine(Path.Combine(programData, "Microsoft"), "Windows Defender"), "Platform");
                    string[] dirs = null;
                    try { dirs = Directory.GetDirectories(platform); } catch { dirs = null; }
                    if (dirs != null && dirs.Length > 0)
                    {
                        Array.Sort(dirs, delegate(string a, string b)
                        {
                            return ParseVersion(Path.GetFileName(b)).CompareTo(ParseVersion(Path.GetFileName(a)));
                        });
                        for (int i = 0; i < dirs.Length; i++)
                        {
                            string candidate = Path.Combine(dirs[i], "MpCmdRun.exe");
                            try { if (File.Exists(candidate)) return candidate; } catch { }
                        }
                    }
                }
            }
            catch { }
            string[] roots = {
                Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
                Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86)
            };
            for (int i = 0; i < roots.Length; i++)
            {
                if (string.IsNullOrEmpty(roots[i])) continue;
                string candidate = Path.Combine(Path.Combine(roots[i], "Windows Defender"), "MpCmdRun.exe");
                try { if (File.Exists(candidate)) return candidate; } catch { }
            }
            return null;
        }

        private static Version ParseVersion(string text)
        {
            Version v;
            if (!string.IsNullOrEmpty(text) && Version.TryParse(text, out v)) return v;
            return new Version(0, 0, 0, 0);
        }

        /// <summary>
        /// Runs "MpCmdRun.exe -Scan -ScanType 3 -File &lt;file&gt; -DisableRemediation". Exit code 0 = clean, 2 = threat,
        /// but only when the output is not a CmdTool failure: some machines return 2 together with
        /// "CmdTool: Failed with hr = 0x80004005" when the Defender service is not running.
        /// Unavailable / Failed / Timeout are never treated as clean.
        /// </summary>
        public static DefenderScanResult ScanWithDefender(string mpCmdRun, string filePath, int timeoutMs)
        {
            Process p = null;
            try
            {
                if (string.IsNullOrEmpty(mpCmdRun) || !File.Exists(mpCmdRun)) return DefenderScanResult.Unavailable;
                ProcessStartInfo psi = new ProcessStartInfo();
                psi.FileName = mpCmdRun;
                psi.Arguments = "-Scan -ScanType 3 -File \"" + filePath + "\" -DisableRemediation";
                psi.UseShellExecute = false;
                psi.CreateNoWindow = true;
                psi.WindowStyle = ProcessWindowStyle.Hidden;
                psi.RedirectStandardOutput = true;
                psi.RedirectStandardError = true;
                p = Process.Start(psi);
                if (p == null) return DefenderScanResult.Failed;
                Task<string> outTask = p.StandardOutput.ReadToEndAsync();
                Task<string> errTask = p.StandardError.ReadToEndAsync();
                if (timeoutMs < 1) timeoutMs = 1;
                if (!p.WaitForExit(timeoutMs))
                {
                    try { p.Kill(); } catch { }
                    return DefenderScanResult.Timeout;
                }
                p.WaitForExit();
                string stdout = "";
                try { stdout = outTask.Result ?? ""; } catch { }
                try { errTask.Wait(500); } catch { }
                return InterpretDefenderResult(p.ExitCode, stdout);
            }
            catch
            {
                return DefenderScanResult.Failed;
            }
            finally
            {
                if (p != null) { try { p.Dispose(); } catch { } }
            }
        }

        /// <summary>Pure interpretation of MpCmdRun's exit code and stdout, kept separate for unit tests.</summary>
        public static DefenderScanResult InterpretDefenderResult(int exitCode, string stdout)
        {
            string lower = (stdout ?? "").ToLowerInvariant();
            bool failure = lower.IndexOf("failed with hr", StringComparison.Ordinal) >= 0 ||
                           lower.IndexOf("cmdtool: failed", StringComparison.Ordinal) >= 0 ||
                           lower.IndexOf("0x800", StringComparison.Ordinal) >= 0;
            if (failure) return DefenderScanResult.Unavailable;
            if (exitCode == 0) return DefenderScanResult.Clean;
            if (exitCode == 2)
            {
                bool marker = lower.IndexOf("found", StringComparison.Ordinal) >= 0 ||
                              lower.IndexOf("threat", StringComparison.Ordinal) >= 0 ||
                              lower.IndexOf("virus", StringComparison.Ordinal) >= 0 ||
                              lower.IndexOf("malware", StringComparison.Ordinal) >= 0;
                return marker ? DefenderScanResult.Threat : DefenderScanResult.Failed;
            }
            return DefenderScanResult.Failed;
        }

        // ------------------------------------------------------------------ batch scan for receive

        /// <summary>
        /// Inspects the temporary files of a receive plan before they are committed. Content findings are added to
        /// <paramref name="report"/>; returns a non-null reason when the batch must be blocked (nothing committed).
        /// Defender is only called when <paramref name="useDefender"/> is true and MpCmdRun.exe works.
        /// </summary>
        public static string ScanReceivedFiles(IList<string> tempPaths, IList<string> relativePaths, SafetyReport report, bool useDefender, CancellationToken ct)
        {
            if (report == null) report = new SafetyReport();
            string blockReason = null;
            string defender = null;
            if (useDefender)
            {
                defender = FindDefender();
                if (string.IsNullOrEmpty(defender))
                    report.AddNote("未找到 Windows Defender（MpCmdRun.exe），本批文件未做病毒扫描，仅完成格式、扩展名与数字签名检查。");
            }
            Stopwatch budget = Stopwatch.StartNew();
            bool defenderUsable = !string.IsNullOrEmpty(defender);
            for (int i = 0; i < tempPaths.Count && blockReason == null; i++)
            {
                ct.ThrowIfCancellationRequested();
                string rel = i < relativePaths.Count ? relativePaths[i] : "";
                SafetyReport local = InspectFileContent(tempPaths[i], rel);
                report.Merge(local);

                if (HasMzHeader(tempPaths[i]))
                {
                    AuthenticodeStatus sig = CheckAuthenticode(tempPaths[i]);
                    if (sig == AuthenticodeStatus.Invalid)
                        report.Add(rel, RiskLevel.Dangerous, "程序数字签名无效或文件已被篡改");
                    else if (sig == AuthenticodeStatus.Unsigned)
                        report.Add(rel, RiskLevel.Caution, "程序没有数字签名，无法验证发布者");
                }

                if (report.Level >= RiskLevel.Dangerous)
                {
                    blockReason = FirstDangerousReason(report);
                    break;
                }

                if (useDefender && defenderUsable)
                {
                    long left = DefenderBatchBudgetMs - budget.ElapsedMilliseconds;
                    if (left < 1000)
                    {
                        report.AddNote("Windows Defender 检查超出本批时间预算，部分文件未扫描。");
                        break;
                    }
                    int timeout = (int)Math.Min(DefenderPerFileTimeoutMs, left);
                    DefenderScanResult r = ScanWithDefender(defender, tempPaths[i], timeout);
                    if (r == DefenderScanResult.Threat)
                    {
                        string name = LastSegment(rel);
                        report.Add(rel, RiskLevel.Dangerous, "Windows Defender 检出威胁（病毒或恶意软件）");
                        blockReason = "「" + name + "」被 Windows Defender 检出为病毒或恶意软件";
                    }
                    else if (r == DefenderScanResult.Clean) { }
                    else if (r == DefenderScanResult.Timeout)
                        report.AddNote("Windows Defender 扫描超时，未能完成检查：" + LastSegment(rel));
                    else if (r == DefenderScanResult.Unavailable)
                    {
                        defenderUsable = false;
                        report.AddNote("Windows Defender 无法使用（服务未运行或组件不可用），本批文件未做病毒扫描，仅完成格式、扩展名与数字签名检查。");
                    }
                    else
                        report.AddNote("Windows Defender 扫描失败，未能完成检查：" + LastSegment(rel));
                }
            }
            return blockReason;
        }

        private static string FirstDangerousReason(SafetyReport report)
        {
            for (int i = 0; i < report.Findings.Count; i++)
            {
                SafetyFinding f = report.Findings[i];
                if (f.Level != RiskLevel.Dangerous) continue;
                string name = LeafName(f.Path ?? "");
                if (name.IndexOf('/') >= 0) name = LastSegment(name);
                return (name.Length > 0 ? "「" + name + "」" : "") + f.Reason;
            }
            return "文件中包含危险内容";
        }
    }
}
