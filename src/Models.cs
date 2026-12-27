using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text;
using System.Web.Script.Serialization;

namespace LanDrop
{
    public static class AppInfo
    {
        public const string Name = "闪传";
        public const string EnglishName = "LanDrop";
        public const string Version = "2.0.0";
        public const string DiscoveryMagic = "LANDROP_DISCOVERY_V1";
        public const int UpnpLeaseSeconds = 7200;
        public const int DiscoveryPort = 45820;
        public const int DefaultTransferPort = 45821;
        public const long MaxTransferBytes = 1073741824L; // 1 GB
        public const int MaxFilesPerBatch = 2000;
        public const string AppUserModelId = "LanDrop.FileTransfer.App";
    }

    public static class AppPaths
    {
        public static string DataDir;
        public static string ConfigFile { get { return Path.Combine(DataDir, "config.json"); } }

        public static void Initialize(string overrideDir)
        {
            if (!string.IsNullOrWhiteSpace(overrideDir))
            {
                DataDir = Path.GetFullPath(overrideDir);
            }
            else
            {
                string appData = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
                DataDir = Path.Combine(appData, "LanDrop");
            }
            try { Directory.CreateDirectory(DataDir); } catch { }
        }

        public static string DefaultDownloadDir
        {
            get
            {
                string profile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
                if (string.IsNullOrEmpty(profile)) profile = Environment.CurrentDirectory;
                return Path.Combine(profile, "Downloads", "LanDrop");
            }
        }
    }

    public class AppConfig
    {
        public string DeviceName { get; set; }
        public string DownloadDir { get; set; }
        public List<string> ManualPeers { get; set; }

        /// <summary>When true, connections from outside the local network are accepted after the access password is verified.</summary>
        public bool AllowRemote { get; set; }

        /// <summary>When true, received temp files are also scanned with Windows Defender (MpCmdRun.exe) when it is available.</summary>
        public bool ScanWithDefender { get; set; }

        /// <summary>Access password required for connections from outside the local network.</summary>
        public string AccessPassword { get; set; }

        /// <summary>Local date (yyyy-MM-dd) on which the startup disclaimer was last acknowledged; empty when never shown.</summary>
        public string DisclaimerDate { get; set; }

        public AppConfig()
        {
            DeviceName = Environment.MachineName;
            DownloadDir = AppPaths.DefaultDownloadDir;
            ManualPeers = new List<string>();
            AllowRemote = false;
            AccessPassword = null;
            ScanWithDefender = true;
            DisclaimerDate = "";
        }

        public static AppConfig Load()
        {
            AppConfig cfg = null;
            try
            {
                if (File.Exists(AppPaths.ConfigFile))
                {
                    string json = File.ReadAllText(AppPaths.ConfigFile, Encoding.UTF8);
                    cfg = Wire.Deserialize<AppConfig>(Encoding.UTF8.GetBytes(json));
                }
            }
            catch { cfg = null; }
            if (cfg == null) cfg = new AppConfig();
            cfg.Normalize();
            return cfg;
        }

        public void Normalize()
        {
            if (string.IsNullOrWhiteSpace(DeviceName)) DeviceName = Environment.MachineName;
            DeviceName = SanitizeDeviceName(DeviceName);
            if (string.IsNullOrWhiteSpace(DownloadDir)) DownloadDir = AppPaths.DefaultDownloadDir;
            try { DownloadDir = Path.GetFullPath(DownloadDir); } catch { DownloadDir = AppPaths.DefaultDownloadDir; }
            if (ManualPeers == null) ManualPeers = new List<string>();
            List<string> clean = new List<string>();
            HashSet<string> seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (string raw in ManualPeers)
            {
                string address; int port;
                if (PeerAddress.TryParse(raw, out address, out port))
                {
                    string value = PeerAddress.Format(address, port);
                    if (seen.Add(value)) clean.Add(value);
                }
            }
            ManualPeers = clean;
            AccessPassword = RemoteSecurity.NormalizePassword(AccessPassword);
        }

        /// <summary>Replaces the access password with a fresh random one and returns it.</summary>
        public string ResetAccessPassword()
        {
            AccessPassword = RemoteSecurity.GeneratePassword();
            return AccessPassword;
        }

        /// <summary>
        /// Remote access is opt-in for the current session only: it is never restored from config.json on the
        /// next start, so a crash, power loss or killed process can not leave this machine accepting connections
        /// from outside the local network while the user believes it is off. Returns true when a stale flag was cleared.
        /// </summary>
        public bool ClearRemoteAccessOnStartup()
        {
            if (!AllowRemote) return false;
            AllowRemote = false;
            Save();
            return true;
        }

        public static string SanitizeDeviceName(string value)
        {
            if (value == null) return Environment.MachineName;
            StringBuilder sb = new StringBuilder();
            foreach (char c in value.Trim())
            {
                if (char.IsControl(c)) continue;
                sb.Append(c);
                if (sb.Length >= 24) break;
            }
            string result = sb.ToString().Trim();
            return result.Length == 0 ? Environment.MachineName : result;
        }

        /// <summary>Formats a local timestamp as the yyyy-MM-dd key used to remember the daily disclaimer.</summary>
        public static string LocalDateKey(DateTime time)
        {
            return time.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
        }

        /// <summary>True when the startup disclaimer has not been acknowledged on the local calendar day of <paramref name="now"/>.</summary>
        public bool NeedsDisclaimer(DateTime now)
        {
            return !string.Equals(DisclaimerDate ?? "", LocalDateKey(now), StringComparison.Ordinal);
        }

        /// <summary>Remembers that the disclaimer was acknowledged on the local calendar day of <paramref name="now"/> and saves the config.</summary>
        public void MarkDisclaimerShown(DateTime now)
        {
            DisclaimerDate = LocalDateKey(now);
            Save();
        }

        public void Save()
        {
            try
            {
                Normalize();
                Directory.CreateDirectory(AppPaths.DataDir);
                string json = Wire.Json.Serialize(this);
                string tmp = AppPaths.ConfigFile + ".tmp";
                File.WriteAllText(tmp, json, new UTF8Encoding(false));
                if (File.Exists(AppPaths.ConfigFile))
                {
                    // Atomic replace keeps the old config intact if the process dies mid-write.
                    try { File.Replace(tmp, AppPaths.ConfigFile, null); return; }
                    catch { }
                    File.Delete(AppPaths.ConfigFile);
                }
                File.Move(tmp, AppPaths.ConfigFile);
            }
            catch { }
        }
    }

    /// <summary>Validation for local paths that are handed to explorer.exe by the UI.</summary>
    public static class LocalPathSafety
    {
        /// <summary>
        /// True only for a rooted local path with no quotes or control characters. UNC and device paths are
        /// refused so a path can never trigger an SMB connection or inject extra explorer arguments.
        /// </summary>
        public static bool IsSafeLocalPath(string path)
        {
            if (string.IsNullOrEmpty(path)) return false;
            if (path.Length > 2 && ((path[0] == '\\' && path[1] == '\\') || (path[0] == '/' && path[1] == '/'))) return false;
            foreach (char c in path)
            {
                if (c == '"' || c < ' ') return false;
            }
            try { return Path.IsPathRooted(path); }
            catch { return false; }
        }
    }

    /// <summary>
    /// Parses endpoints such as "192.168.1.20:45821", "[2408:8207::1]:45821", "2408:8207::1",
    /// "example.com:45821" or "[fe80::1]". Rejects unspecified, broadcast, multicast and reserved addresses.
    /// </summary>
    public static class PeerAddress
    {
        public static bool TryParse(string text, out string address, out int port)
        {
            address = null; port = AppInfo.DefaultTransferPort;
            if (string.IsNullOrWhiteSpace(text)) return false;
            string s = text.Trim();
            if (s.Length == 0 || s.Length > 300) return false;

            if (s[0] == '[')
            {
                int close = s.IndexOf(']');
                if (close < 3) return false;
                string inner = s.Substring(1, close - 1);
                string rest = s.Substring(close + 1);
                if (rest.Length > 0)
                {
                    if (rest[0] != ':') return false;
                    int p;
                    if (!TryParsePort(rest.Substring(1), out p)) return false;
                    port = p;
                }
                System.Net.IPAddress v6;
                if (!TryParseIp(inner, out v6) || v6.AddressFamily != System.Net.Sockets.AddressFamily.InterNetworkV6) return false;
                if (!IsConnectableAddress(v6)) return false;
                address = v6.ToString();
                return true;
            }

            int colons = 0;
            for (int i = 0; i < s.Length; i++) if (s[i] == ':') colons++;
            if (colons > 1)
            {
                // Bare IPv6 literal without brackets: the whole string is the address (no port).
                System.Net.IPAddress v6;
                if (!TryParseIp(s, out v6) || v6.AddressFamily != System.Net.Sockets.AddressFamily.InterNetworkV6) return false;
                if (!IsConnectableAddress(v6)) return false;
                address = v6.ToString();
                return true;
            }
            string host = s;
            if (colons == 1)
            {
                int idx = s.IndexOf(':');
                host = s.Substring(0, idx).Trim();
                int p;
                if (!TryParsePort(s.Substring(idx + 1), out p)) return false;
                port = p;
            }
            return TryNormalizeHost(host, out address);
        }

        /// <summary>Formats an endpoint; IPv6 literals are wrapped in brackets.</summary>
        public static string Format(string address, int port)
        {
            string a = address ?? "";
            if (a.IndexOf(':') >= 0 && !a.StartsWith("[")) return "[" + a + "]:" + port.ToString();
            return a + ":" + port.ToString();
        }

        public static string ManualPeerId(string address, int port)
        {
            return "manual:" + Format(address, port);
        }

        private static bool TryParsePort(string text, out int port)
        {
            port = 0;
            if (string.IsNullOrEmpty(text) || text.Length > 5) return false;
            for (int i = 0; i < text.Length; i++) if (text[i] < '0' || text[i] > '9') return false;
            int p;
            if (!int.TryParse(text, out p) || p < 1 || p > 65535) return false;
            port = p;
            return true;
        }

        private static bool TryParseIp(string host, out System.Net.IPAddress ip)
        {
            ip = null;
            if (string.IsNullOrEmpty(host)) return false;
            // IPAddress.TryParse also accepts shorthand such as "192.168.1" or "12345"; only canonical literals are allowed.
            if (!System.Net.IPAddress.TryParse(host, out ip)) return false;
            if (!string.Equals(ip.ToString(), host, StringComparison.OrdinalIgnoreCase)) { ip = null; return false; }
            return true;
        }

        private static bool TryNormalizeHost(string host, out string address)
        {
            address = null;
            if (string.IsNullOrEmpty(host) || host.Length > 253) return false;
            System.Net.IPAddress ip;
            if (TryParseIp(host, out ip))
            {
                if (ip.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork) return false;
                if (!IsConnectableAddress(ip)) return false;
                address = ip.ToString();
                return true;
            }
            // Any all-numeric / dotted-numeric string that failed strict IP parsing is an invalid shorthand address, not a host name.
            bool digitsOrDotsOnly = true;
            for (int i = 0; i < host.Length; i++)
            {
                char c = host[i];
                if ((c < '0' || c > '9') && c != '.') { digitsOrDotsOnly = false; break; }
            }
            if (digitsOrDotsOnly) return false;
            if (host.EndsWith(".")) return false;
            string[] labels = host.Split('.');
            for (int i = 0; i < labels.Length; i++)
            {
                string label = labels[i];
                if (label.Length < 1 || label.Length > 63) return false;
                if (label[0] == '-' || label[label.Length - 1] == '-') return false;
                for (int j = 0; j < label.Length; j++)
                {
                    char c = label[j];
                    bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-';
                    if (!ok) return false;
                }
            }
            address = host.ToLowerInvariant();
            return true;
        }

        private static bool IsConnectableAddress(System.Net.IPAddress ip)
        {
            if (ip == null) return false;
            if (ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)
            {
                byte[] b = ip.GetAddressBytes();
                if (b.Length != 4) return false;
                if (b[0] == 0) return false;                       // 0.0.0.0/8 "this network"
                if (b[0] >= 224) return false;                     // multicast 224-239 + reserved 240-255 (incl. 255.255.255.255)
                return true;
            }
            if (ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6)
            {
                if (ip.Equals(System.Net.IPAddress.IPv6Any)) return false;      // ::
                if (ip.IsIPv4MappedToIPv6) return false;
                byte[] b = ip.GetAddressBytes();
                if (b.Length == 16 && b[0] == 0xFF) return false;               // ff00::/8 multicast
                return true;
            }
            return false;
        }
    }

    public class DiscoveryPacket
    {
        public string Magic { get; set; }
        public string InstanceId { get; set; }
        public string Name { get; set; }
        public int Port { get; set; }
        public string App { get; set; }
    }

    public class PeerInfo
    {
        public string Id { get; set; }
        public string Name { get; set; }
        public string Address { get; set; }
        public int Port { get; set; }
        public bool Manual { get; set; }
        public DateTime LastSeenUtc { get; set; }
        public bool IsOnline { get; set; }

        public string Endpoint { get { return PeerAddress.Format(Address, Port); } }
        public string Initial
        {
            get
            {
                string n = string.IsNullOrWhiteSpace(Name) ? "?" : Name.Trim();
                return n.Substring(0, 1).ToUpperInvariant();
            }
        }

        public PeerInfo Clone()
        {
            return new PeerInfo { Id = Id, Name = Name, Address = Address, Port = Port, Manual = Manual, LastSeenUtc = LastSeenUtc, IsOnline = IsOnline };
        }
    }

    public class OfferFile
    {
        public string Path { get; set; }
        public long Size { get; set; }

        /// <summary>Absolute local source path. Never serialized or sent to the receiver.</summary>
        [ScriptIgnore]
        public string LocalPath { get; set; }
    }

    public class Offer
    {
        public string BatchId { get; set; }
        public string SenderName { get; set; }
        public string FolderName { get; set; }
        public bool IsFolder { get; set; }
        public List<OfferFile> Files { get; set; }
        public long TotalSize { get; set; }

        public Offer()
        {
            Files = new List<OfferFile>();
        }
    }

    public class Response
    {
        public bool Accept { get; set; }
        public string Reason { get; set; }
    }

    public class FileDigest
    {
        public string Path { get; set; }
        public string Sha256 { get; set; }
    }

    public class Completion
    {
        public string BatchId { get; set; }
        public List<FileDigest> Hashes { get; set; }
        public Completion() { Hashes = new List<FileDigest>(); }
    }

    public class Result
    {
        public bool Ok { get; set; }
        public string Error { get; set; }
        public string SavedTo { get; set; }
    }

    public class AuthRequest
    {
        public string Token { get; set; }
        public string SenderName { get; set; }
        /// <summary>2.0 capability bits (see Wire.Feature*). Absent/0 from 1.1.0 clients.</summary>
        public int Features { get; set; }
        public string ClientVersion { get; set; }
    }

    public class AuthResult
    {
        public bool Ok { get; set; }
        public string Error { get; set; }
        /// <summary>Capability bits supported by the receiver; the sender only uses features present in both.</summary>
        public int Features { get; set; }
    }

    /// <summary>2.0: sent in-band (framed mode only) when the sender cannot continue the current batch.</summary>
    public class AbortNotice
    {
        public string BatchId { get; set; }
        public string Error { get; set; }
        public bool Cancelled { get; set; }
    }

    /// <summary>Local source file could not be read while sending (missing, locked, truncated...).</summary>
    public class SendSourceException : Exception
    {
        public SendSourceException(string message) : base(message) { }
        public SendSourceException(string message, Exception inner) : base(message, inner) { }
    }

    /// <summary>The sender explicitly aborted the transfer via a TypeAbort frame.</summary>
    public class RemoteAbortException : Exception
    {
        public bool Cancelled { get; private set; }
        public RemoteAbortException(string message, bool cancelled) : base(message) { Cancelled = cancelled; }
    }

    public class IncomingOffer
    {
        public string PeerAddress { get; set; }
        public bool RemoteNetwork { get; set; }
        public Offer Offer { get; set; }
    }

    public class IncomingDecision
    {
        public bool Accept { get; set; }
        public string DownloadDir { get; set; }
        public string Reason { get; set; }
    }

    public class OfferException : Exception
    {
        public OfferException(string message) : base(message) { }
    }

    public static class FileCollector
    {
        /// <summary>Builds an offer from selected files or a single folder. Enforces the 1 GB batch limit locally.</summary>
        public static Offer BuildOffer(string[] rawPaths, string senderName)
        {
            if (rawPaths == null || rawPaths.Length == 0) throw new OfferException("请选择要发送的文件或文件夹。");
            List<string> paths = new List<string>();
            HashSet<string> seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (string raw in rawPaths)
            {
                if (string.IsNullOrWhiteSpace(raw)) continue;
                string full;
                try { full = Path.GetFullPath(raw); } catch { throw new OfferException("所选路径无效：" + raw); }
                if (!File.Exists(full) && !Directory.Exists(full)) throw new OfferException("找不到文件或文件夹：" + full);
                if (seen.Add(full.TrimEnd('\\', '/'))) paths.Add(full);
            }
            if (paths.Count == 0) throw new OfferException("请选择要发送的文件或文件夹。");
            bool hasDir = paths.Any(p => Directory.Exists(p));
            if (hasDir && paths.Count > 1) throw new OfferException("文件夹请单独发送；可以一次选择多个文件，或发送一个文件夹。");
            if (hasDir) return BuildFolderOffer(paths[0], senderName);
            return BuildFilesOffer(paths, senderName);
        }

        private static Offer BuildFilesOffer(List<string> paths, string senderName)
        {
            Offer offer = NewOffer(senderName, false, "");
            foreach (string path in paths)
            {
                FileInfo fi = new FileInfo(path);
                CheckSingleFile(fi);
                offer.Files.Add(new OfferFile { Path = fi.Name, Size = fi.Length, LocalPath = fi.FullName });
                offer.TotalSize += fi.Length;
                CheckBatchLimits(offer);
            }
            offer.BatchId = Guid.NewGuid().ToString("N");
            return offer;
        }

        private static Offer BuildFolderOffer(string dir, string senderName)
        {
            DirectoryInfo root = new DirectoryInfo(dir);
            string folderName = root.Name;
            if (string.IsNullOrWhiteSpace(folderName) || folderName.IndexOfAny(Path.GetInvalidFileNameChars()) >= 0 ||
                folderName.EndsWith(".") || folderName.EndsWith(" ") || IsReservedName(folderName))
                folderName = "发送的文件夹";

            Offer offer = NewOffer(senderName, true, folderName);
            string rootFull = root.FullName.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar) + Path.DirectorySeparatorChar;
            Stack<string> pending = new Stack<string>();
            pending.Push(root.FullName);
            List<string> allFiles = new List<string>();
            while (pending.Count > 0)
            {
                string current = pending.Pop();
                string[] files;
                string[] dirs;
                try
                {
                    files = Directory.GetFiles(current);
                    dirs = Directory.GetDirectories(current);
                }
                catch (UnauthorizedAccessException)
                {
                    if (current == root.FullName && allFiles.Count == 0) throw new OfferException("没有权限读取这个文件夹：" + root.FullName);
                    continue;
                }
                catch (IOException)
                {
                    if (current == root.FullName && allFiles.Count == 0) throw new OfferException("无法读取这个文件夹：" + root.FullName);
                    continue;
                }
                foreach (string file in files) allFiles.Add(file);
                foreach (string d in dirs)
                {
                    try
                    {
                        FileAttributes attr = File.GetAttributes(d);
                        if ((attr & FileAttributes.ReparsePoint) != 0) continue; // do not follow junctions / symlinks
                    }
                    catch { continue; }
                    pending.Push(d);
                }
            }
            allFiles.Sort(StringComparer.OrdinalIgnoreCase);
            if (allFiles.Count == 0) throw new OfferException("这个文件夹里没有可发送的文件。");
            foreach (string file in allFiles)
            {
                FileInfo fi = new FileInfo(file);
                CheckSingleFile(fi);
                string rel = fi.FullName.Substring(rootFull.Length).Replace('\\', '/');
                offer.Files.Add(new OfferFile { Path = rel, Size = fi.Length, LocalPath = fi.FullName });
                offer.TotalSize += fi.Length;
                CheckBatchLimits(offer);
            }
            offer.BatchId = Guid.NewGuid().ToString("N");
            return offer;
        }

        private static Offer NewOffer(string senderName, bool isFolder, string folderName)
        {
            return new Offer { SenderName = string.IsNullOrWhiteSpace(senderName) ? Environment.MachineName : senderName, IsFolder = isFolder, FolderName = folderName };
        }

        private static void CheckSingleFile(FileInfo fi)
        {
            if (!fi.Exists) throw new OfferException("文件不存在或已被移动：" + fi.Name);
            if (fi.Length > AppInfo.MaxTransferBytes)
                throw new OfferException("单个文件不能超过 1 GB：“" + fi.Name + "” 大小为 " + FormatSize(fi.Length) + "。");
        }

        private static void CheckBatchLimits(Offer offer)
        {
            if (offer.Files.Count > AppInfo.MaxFilesPerBatch)
                throw new OfferException("一次最多发送 " + AppInfo.MaxFilesPerBatch + " 个文件，请减少文件数量后重试。");
            if (offer.TotalSize > AppInfo.MaxTransferBytes)
                throw new OfferException("一次最多发送 1 GB，当前所选内容共 " + FormatSize(offer.TotalSize) + "。");
        }

        public static bool IsReservedName(string name)
        {
            if (string.IsNullOrEmpty(name)) return true;
            string stem = name;
            int dot = stem.IndexOf('.');
            if (dot >= 0) stem = stem.Substring(0, dot);
            stem = stem.TrimEnd(' ').ToUpperInvariant();
            if (stem == "CON" || stem == "PRN" || stem == "AUX" || stem == "NUL" || stem == "CONIN$" || stem == "CONOUT$") return true;
            if (stem.Length == 4 && (stem.StartsWith("COM") || stem.StartsWith("LPT")))
            {
                char c = stem[3];
                if (c >= '1' && c <= '9') return true;
            }
            return false;
        }

        public static string FormatSize(long bytes)
        {
            double v = bytes;
            string[] units = { "B", "KB", "MB", "GB", "TB" };
            int u = 0;
            while (v >= 1024 && u < units.Length - 1) { v /= 1024; u++; }
            if (u == 0) return bytes.ToString("N0") + " B";
            if (v >= 100) return v.ToString("0") + " " + units[u];
            if (v >= 10) return v.ToString("0.0") + " " + units[u];
            return v.ToString("0.00") + " " + units[u];
        }
    }

    public enum TransferDirection { Send, Receive }
    public enum TransferStatus { Queued, WaitingForAcceptance, Connecting, Transferring, Verifying, Scanning, Completed, Failed, Declined, Cancelled, Blocked }

    public class TransferTask
    {
        public string Id { get; set; }
        public TransferDirection Direction { get; set; }
        public string PeerName { get; set; }
        public string PeerAddress { get; set; }
        public int PeerPort { get; set; }
        public string Title { get; set; }
        public int FileCount { get; set; }
        public long TotalBytes { get; set; }
        public long TransferredBytes { get; set; }
        public double BytesPerSecond { get; set; }
        public TransferStatus Status { get; set; }
        public string StatusText { get; set; }
        public string Error { get; set; }

        /// <summary>Non-blocking safety warnings for a received batch (dangerous-looking names, macros, unsigned programs, unscanned notes).</summary>
        public string Warning { get; set; }
        public string SavedTo { get; set; }
        public DateTime CreatedUtc { get; set; }
        public DateTime LastUpdateUtc { get; set; }

        [ScriptIgnore]
        public System.Threading.CancellationTokenSource Cts { get; set; }

        /// <summary>2.0: original offer of a send task, kept so the user can retry a failed / cancelled / declined send.</summary>
        [ScriptIgnore]
        public Offer SendOffer { get; set; }

        /// <summary>2.0: remote access token used for the original send, reused on retry. Never serialized.</summary>
        [ScriptIgnore]
        public string SendToken { get; set; }

        public TransferTask()
        {
            Cts = new System.Threading.CancellationTokenSource();
            CreatedUtc = DateTime.UtcNow;
            LastUpdateUtc = CreatedUtc;
            Title = "";
            StatusText = "";
            Error = "";
            Warning = "";
            SavedTo = "";
        }

        public double Progress
        {
            get
            {
                if (TotalBytes <= 0) return Status == TransferStatus.Completed ? 1.0 : 0.0;
                double p = (double)TransferredBytes / (double)TotalBytes;
                if (p < 0) return 0; if (p > 1) return 1; return p;
            }
        }

        public bool IsActive
        {
            get
            {
                return Status == TransferStatus.Queued || Status == TransferStatus.Connecting || Status == TransferStatus.WaitingForAcceptance ||
                       Status == TransferStatus.Transferring || Status == TransferStatus.Verifying || Status == TransferStatus.Scanning;
            }
        }

        public string DirectionText { get { return Direction == TransferDirection.Send ? "发送" : "接收"; } }

        public string PeerLine
        {
            get
            {
                string who = string.IsNullOrWhiteSpace(PeerName) ? "未知设备" : PeerName;
                string verb = Direction == TransferDirection.Send ? "发送给 " : "来自 ";
                return verb + who + " · " + FileCount + " 个文件 · " + FileCollector.FormatSize(TotalBytes);
            }
        }
    }
}