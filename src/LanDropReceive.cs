using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace LanDrop
{
    public partial class LanDropService
    {
        private const int CommitWaitTimeoutMs = 8000;

        // ------------------------------------------------------------------ validation

        /// <summary>Accepts only safe relative paths below the download root (forward-slash separated).</summary>
        public static bool TryNormalizeRelativePath(string raw, bool isFolder, out string normalized, out string error)
        {
            normalized = null;
            error = null;
            if (string.IsNullOrEmpty(raw)) { error = "文件名不能为空。"; return false; }
            if (raw.Length > 1000) { error = "文件路径过长。"; return false; }
            string s = raw.Replace('\\', '/');
            if (s.StartsWith("/")) { error = "文件路径不能是绝对路径。"; return false; }
            string[] parts = s.Split('/');
            List<string> kept = new List<string>();
            for (int p = 0; p < parts.Length; p++)
            {
                string seg = parts[p];
                if (seg.Length == 0) { error = "文件路径格式无效。"; return false; }
                if (seg == "." || seg == "..") { error = "文件路径不能包含上级目录。"; return false; }
                if (seg.Length > 255) { error = "文件名过长。"; return false; }
                if (seg.EndsWith(".") || seg.EndsWith(" ")) { error = "文件名不能以空格或点结尾：" + seg.Trim(); return false; }
                foreach (char c in seg)
                {
                    if (FileSafety.IsBidiControl(c)) { error = "文件名包含 Unicode 方向控制字符。"; return false; }
                    if (c < 32 || c == 127) { error = "文件名包含控制字符。"; return false; }
                    if ("<>:\"/\\|?*".IndexOf(c) >= 0) { error = "文件名包含非法字符：" + c; return false; }
                }
                if (FileCollector.IsReservedName(seg)) { error = "文件名是系统保留名称：" + seg; return false; }
                kept.Add(seg);
            }
            if (kept.Count == 0) { error = "文件名不能为空。"; return false; }
            if (!isFolder && kept.Count != 1) { error = "普通文件传输只能包含文件名，不能带目录。"; return false; }
            normalized = string.Join("/", kept.ToArray());
            if (normalized.Length > 800) { error = "文件路径过长。"; return false; }
            return true;
        }

        private static bool IsValidFolderName(string name)
        {
            string dummy, err;
            if (string.IsNullOrEmpty(name)) return false;
            return TryNormalizeRelativePath(name, false, out dummy, out err);
        }

        /// <summary>Validates an incoming offer and rewrites each Path to its normalized form.</summary>
        public static bool ValidateOffer(Offer offer, out string error)
        {
            error = null;
            if (offer == null) { error = "文件信息无法识别。"; return false; }
            if (string.IsNullOrEmpty(offer.BatchId) || offer.BatchId.Length > 64) { error = "传输标识无效。"; return false; }
            if (offer.Files == null || offer.Files.Count == 0) { error = "对方没有选择任何文件。"; return false; }
            if (offer.Files.Count > AppInfo.MaxFilesPerBatch) { error = "一次发送的文件数量过多。"; return false; }

            string sender = offer.SenderName ?? "";
            StringBuilder sb = new StringBuilder();
            foreach (char c in sender.Trim())
            {
                if (char.IsControl(c)) continue;
                sb.Append(c);
                if (sb.Length >= 32) break;
            }
            offer.SenderName = sb.ToString().Trim().Length == 0 ? "未知设备" : sb.ToString().Trim();

            if (offer.IsFolder)
            {
                if (!IsValidFolderName(offer.FolderName)) { error = "文件夹名称无效。"; return false; }
            }
            else
            {
                offer.FolderName = "";
            }

            long total = 0;
            HashSet<string> fileSet = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            HashSet<string> dirSet = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            for (int i = 0; i < offer.Files.Count; i++)
            {
                OfferFile f = offer.Files[i];
                if (f == null) { error = "文件信息无法识别。"; return false; }
                string normalized;
                if (!TryNormalizeRelativePath(f.Path, offer.IsFolder, out normalized, out error)) return false;
                if (f.Size < 0) { error = "文件大小无效。"; return false; }
                if (f.Size > AppInfo.MaxTransferBytes) { error = "单个文件超过 1 GB 上限：" + normalized; return false; }
                if (total > AppInfo.MaxTransferBytes - f.Size) { error = "本次传输超过 1 GB 上限。"; return false; }
                total += f.Size;
                if (offer.IsFolder)
                {
                    if (!fileSet.Add(normalized)) { error = "文件夹中存在重名文件：" + normalized; return false; }
                    int slash = -1;
                    while ((slash = normalized.IndexOf('/', slash + 1)) >= 0)
                    {
                        string parent = normalized.Substring(0, slash);
                        if (parent.Length > 0) dirSet.Add(parent);
                    }
                }
                f.Path = normalized;
            }
            if (offer.IsFolder)
            {
                foreach (string d in dirSet)
                {
                    if (fileSet.Contains(d)) { error = "文件与文件夹路径冲突：" + d; return false; }
                }
            }
            offer.TotalSize = total;
            return true;
        }

        // ------------------------------------------------------------------ receive plan

        private class ReceivedFile
        {
            public OfferFile Offer;
            public string RelativePath;
            public string FinalPath;
            public string TempPath;
            public long ReceivedBytes;
            public string ActualSha256;
        }

        private class ReceivePlan
        {
            public bool IsFolder;
            public string DownloadDir;
            public string RootDir;
            public readonly List<ReceivedFile> Files = new List<ReceivedFile>();
        }

        private static void SplitName(string name, out string stem, out string ext)
        {
            ext = Path.GetExtension(name) ?? "";
            stem = name.Substring(0, name.Length - ext.Length);
            if (stem.Length == 0) { stem = name; ext = ""; }
        }

        public static string UniqueFilePath(string dir, string name)
        {
            string stem, ext;
            SplitName(name, out stem, out ext);
            for (int i = 1; i <= 100000; i++)
            {
                string candidateName = i == 1 ? name : stem + " (" + i + ")" + ext;
                string candidate = Path.Combine(dir, candidateName);
                if (!File.Exists(candidate) && !Directory.Exists(candidate)) return candidate;
            }
            throw new IOException("无法为文件生成不重复的名称：" + name);
        }

        public static string UniqueDirectoryPath(string dir, string name)
        {
            for (int i = 1; i <= 100000; i++)
            {
                string candidateName = i == 1 ? name : name + " (" + i + ")";
                string candidate = Path.Combine(dir, candidateName);
                if (!File.Exists(candidate) && !Directory.Exists(candidate)) return candidate;
            }
            throw new IOException("无法为文件夹生成不重复的名称：" + name);
        }

        public static bool IsUnderDirectory(string root, string path)
        {
            if (string.IsNullOrEmpty(root) || string.IsNullOrEmpty(path)) return false;
            string r = Path.GetFullPath(root).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar) + Path.DirectorySeparatorChar;
            string p = Path.GetFullPath(path);
            return p.StartsWith(r, StringComparison.OrdinalIgnoreCase);
        }

        private static ReceivePlan BuildReceivePlan(Offer offer, string downloadDir)
        {
            // Validate every relative path before creating anything on disk.
            List<string> normalizedPaths = new List<string>();
            for (int i = 0; i < offer.Files.Count; i++)
            {
                string normalized, err;
                if (!TryNormalizeRelativePath(offer.Files[i].Path, offer.IsFolder, out normalized, out err)) throw new InvalidOperationException(err);
                normalizedPaths.Add(normalized);
            }
            if (offer.IsFolder && !IsValidFolderName(offer.FolderName)) throw new InvalidOperationException("文件夹名称无效。");
            string dir = Path.GetFullPath(downloadDir);
            Directory.CreateDirectory(dir);

            ReceivePlan plan = new ReceivePlan { IsFolder = offer.IsFolder, DownloadDir = dir };
            string root = dir;
            if (offer.IsFolder)
            {
                root = UniqueDirectoryPath(dir, offer.FolderName);
                Directory.CreateDirectory(root);
            }
            plan.RootDir = root;

            string tag = Guid.NewGuid().ToString("N").Substring(0, 12);
            for (int i = 0; i < offer.Files.Count; i++)
            {
                string normalized = normalizedPaths[i];
                string finalPath = offer.IsFolder ? Path.Combine(root, normalized.Replace('/', Path.DirectorySeparatorChar)) : UniqueFilePath(dir, normalized);
                if (offer.IsFolder && !IsUnderDirectory(root, finalPath))
                {
                    TryDeleteDirectory(root);
                    throw new InvalidOperationException("文件路径超出了目标文件夹。");
                }
                string tempPath = Path.Combine(root, ".landrop-" + tag + "-" + i.ToString() + ".part");
                plan.Files.Add(new ReceivedFile { Offer = offer.Files[i], RelativePath = normalized, FinalPath = finalPath, TempPath = tempPath });
            }
            return plan;
        }

        private static void TryDeleteDirectory(string dir)
        {
            try { if (Directory.Exists(dir)) Directory.Delete(dir, true); } catch { }
        }

        /// <summary>Removes temporary files. When the plan was not committed, also removes the partial destination folder.</summary>
        private static void CleanupPlan(ReceivePlan plan, bool committed)
        {
            if (plan == null) return;
            foreach (ReceivedFile f in plan.Files)
            {
                try { if (File.Exists(f.TempPath)) File.Delete(f.TempPath); } catch { }
            }
            if (!committed && plan.IsFolder) TryDeleteDirectory(plan.RootDir);
        }

        private static void CommitPlan(ReceivePlan plan)
        {
            List<string> created = new List<string>();
            try
            {
                for (int i = 0; i < plan.Files.Count; i++)
                {
                    ReceivedFile f = plan.Files[i];
                    string parent = Path.GetDirectoryName(f.FinalPath);
                    if (!string.IsNullOrEmpty(parent) && !Directory.Exists(parent)) Directory.CreateDirectory(parent);
                    string target = f.FinalPath;
                    int attempts = 0;
                    while (true)
                    {
                        try
                        {
                            File.Move(f.TempPath, target);
                            break;
                        }
                        catch (IOException)
                        {
                            // Another transfer may have claimed the same loose file name in the meantime; pick a fresh name.
                            if (plan.IsFolder || !File.Exists(target) || attempts >= 30) throw;
                            attempts++;
                            target = UniqueFilePath(Path.GetDirectoryName(target), Path.GetFileName(target));
                        }
                    }
                    created.Add(target);
                    f.FinalPath = target;
                }
            }
            catch
            {
                foreach (string p in created) { try { if (File.Exists(p)) File.Delete(p); } catch { } }
                if (plan.IsFolder) TryDeleteDirectory(plan.RootDir);
                throw;
            }
        }

        // ------------------------------------------------------------------ incoming connection

        private static string GetRemoteAddress(TcpClient client)
        {
            try
            {
                IPEndPoint ep = client.Client.RemoteEndPoint as IPEndPoint;
                if (ep == null) return "";
                IPAddress a = ep.Address;
                if (a.IsIPv4MappedToIPv6) a = a.MapToIPv4();
                return a.ToString();
            }
            catch { return ""; }
        }

        /// <summary>
        /// Validates the first frame. LAN clients are accepted immediately; clients from outside the local network
        /// need AllowRemote plus the correct access password, and repeated failures lock that IP temporarily.
        /// </summary>
        private AuthResult AuthorizeConnection(Frame authFrame, string remote, out bool remoteNetwork)
        {
            AuthRequest ignored;
            return AuthorizeConnection(authFrame, remote, out remoteNetwork, out ignored);
        }

        /// <summary>
        /// 2.0: on success the reply advertises FeatureFramedData, and request carries the decoded AuthRequest
        /// (Features / ClientVersion, defaulting to 0 / null for 1.1.0 clients) so the caller can negotiate the
        /// data framing mode.
        /// </summary>
        private AuthResult AuthorizeConnection(Frame authFrame, string remote, out bool remoteNetwork, out AuthRequest request)
        {
            remoteNetwork = string.IsNullOrEmpty(remote) || RemoteSecurity.IsRemoteHost(remote);
            request = null;
            if (authFrame == null || authFrame.Type != Wire.TypeAuth)
                return new AuthResult { Ok = false, Error = "协议错误。" };
            AuthRequest req = null;
            try { req = Wire.Deserialize<AuthRequest>(authFrame.Payload); } catch { }
            if (req == null) return new AuthResult { Ok = false, Error = "协议错误。" };
            request = req;
            if (!remoteNetwork) return new AuthResult { Ok = true, Features = Wire.FeatureFramedData };

            if (!_config.AllowRemote)
                return new AuthResult { Ok = false, Error = "对方未开启外网访问（或不在同一局域网）。" };
            if (_authThrottle.IsLocked(remote))
                return new AuthResult { Ok = false, Error = "尝试次数过多，请稍后再试。" };
            // Count the attempt before comparing: parallel connections can then not all slip past the lockout
            // while the first comparisons are still in flight. A successful login clears the counter again.
            _authThrottle.RecordFailure(remote);
            string expected = _config.AccessPassword;
            string supplied = RemoteSecurity.CleanPassword(req.Token);
            if (string.IsNullOrEmpty(expected) || supplied.Length == 0 || !RemoteSecurity.FixedTimeEquals(supplied, expected))
            {
                return new AuthResult { Ok = false, Error = "对方要求访问口令，或口令不正确。" };
            }
            _authThrottle.Reset(remote);
            return new AuthResult { Ok = true, Features = Wire.FeatureFramedData };
        }

        public const long DiskReserveBytes = 64L * 1024 * 1024;

        /// <summary>2.0: keeps a safety margin on the target volume before an incoming batch is accepted.</summary>
        public static bool HasEnoughSpaceFor(long requiredBytes, long availableFreeBytes, out string error)
        {
            error = null;
            if (requiredBytes < 0) requiredBytes = 0;
            long needed = requiredBytes + DiskReserveBytes;
            if (availableFreeBytes >= needed) return true;
            error = "接收方磁盘空间不足：需要约 " + FileCollector.FormatSize(requiredBytes) +
                    "（另需保留 " + FileCollector.FormatSize(DiskReserveBytes) + " 余量），当前可用 " +
                    FileCollector.FormatSize(Math.Max(0, availableFreeBytes)) + "。";
            return false;
        }

        private static bool CheckDiskSpace(Offer offer, string downloadDir, out string error)
        {
            error = null;
            try
            {
                string full = Path.GetFullPath(downloadDir);
                string root = Path.GetPathRoot(full);
                if (string.IsNullOrEmpty(root)) return true;
                DriveInfo drive = new DriveInfo(root);
                if (!drive.IsReady) return true;
                return HasEnoughSpaceFor(offer.TotalSize, drive.AvailableFreeSpace, out error);
            }
            catch { return true; }
        }

        private static async Task TrySendFrameAsync(Stream stream, byte type, object payload)
        {
            try
            {
                using (CancellationTokenSource cts = new CancellationTokenSource(5000))
                {
                    await Wire.WriteFrameAsync(stream, type, payload, cts.Token).ConfigureAwait(false);
                }
            }
            catch { }
        }

        private static AbortNotice ParseAbort(Frame frame)
        {
            AbortNotice notice = null;
            if (frame != null)
            {
                try { notice = Wire.Deserialize<AbortNotice>(frame.Payload); } catch { }
            }
            if (notice == null) notice = new AbortNotice();
            if (string.IsNullOrWhiteSpace(notice.Error)) notice.Error = "发送方中止了传输。";
            return notice;
        }

        /// <summary>2.0: recognises socket-level "peer went away" texts so the receive task can explain what happened.</summary>
        private static bool IsDisconnectMessage(string detail)
        {
            if (string.IsNullOrEmpty(detail)) return false;
            string lower = detail.ToLowerInvariant();
            return detail.IndexOf("已断开连接", StringComparison.Ordinal) >= 0
                || detail.IndexOf("连接已中断", StringComparison.Ordinal) >= 0
                || detail.IndexOf("传输连接", StringComparison.Ordinal) >= 0
                || detail.IndexOf("远程主机强迫关闭", StringComparison.Ordinal) >= 0
                || lower.IndexOf("forcibly closed", StringComparison.Ordinal) >= 0
                || lower.IndexOf("aborted", StringComparison.Ordinal) >= 0;
        }

        private async Task HandleIncomingClientAsync(TcpClient client)
        {
            ReceivePlan plan = null;
            TransferTask task = null;
            bool planCommitted = false;
            bool remoteNetwork = false;
            string remote = "";
            string stage = "accept";
            SslStream stream = null;
            try
            {
                using (client)
                {
                    try { client.NoDelay = true; client.ReceiveBufferSize = 256 * 1024; client.SendBufferSize = 256 * 1024; } catch { }
                    remote = GetRemoteAddress(client);
                    CancellationToken stop = _stopCts.Token;

                    X509Certificate2 certificate = EnsureServerCertificate();
                    try { stream = await SecureChannel.AcceptAsync(client, certificate, HandshakeTimeoutMs, stop).ConfigureAwait(false); }
                    catch (Exception ex)
                    {
                        AppLog.Warn("recv tls handshake failed remote=" + remote + " detail=" + AppLog.Describe(ex));
                        return;
                    }

                    stage = "auth";
                    Frame authFrame;
                    try { authFrame = await Wire.ReadFrameAsync(stream, client.Client, HandshakeTimeoutMs, stop).ConfigureAwait(false); }
                    catch (Exception ex)
                    {
                        AppLog.Warn("recv auth read failed remote=" + remote + " detail=" + AppLog.Describe(ex));
                        return;
                    }
                    if (authFrame == null)
                    {
                        AppLog.Warn("recv auth closed remote=" + remote);
                        return;
                    }
                    AuthRequest authRequest = null;
                    AuthResult authReply = AuthorizeConnection(authFrame, remote, out remoteNetwork, out authRequest);
                    await TrySendFrameAsync(stream, Wire.TypeAuthResult, authReply).ConfigureAwait(false);
                    int clientFeatures = authRequest == null ? 0 : authRequest.Features;
                    string clientVersion = authRequest == null || string.IsNullOrEmpty(authRequest.ClientVersion) ? "1.x" : authRequest.ClientVersion;
                    AppLog.Info("recv auth remote=" + remote + " remoteNetwork=" + remoteNetwork + " client=" + clientVersion + " clientFeatures=" + clientFeatures +
                                " ok=" + authReply.Ok + (authReply.Ok ? "" : " reason=" + authReply.Error));
                    if (!authReply.Ok) return;
                    bool framed = (clientFeatures & Wire.FeatureFramedData) != 0;

                    stage = "offer";
                    Frame frame;
                    try { frame = await Wire.ReadFrameAsync(stream, client.Client, HandshakeTimeoutMs, stop).ConfigureAwait(false); }
                    catch (Exception ex)
                    {
                        AppLog.Warn("recv offer read failed remote=" + remote + " detail=" + AppLog.Describe(ex));
                        return;
                    }
                    if (frame == null)
                    {
                        AppLog.Warn("recv offer closed remote=" + remote);
                        return;
                    }
                    if (frame.Type != Wire.TypeOffer)
                    {
                        AppLog.Warn("recv unexpected frame remote=" + remote + " type=" + frame.Type);
                        await TrySendFrameAsync(stream, Wire.TypeResult, new Result { Ok = false, Error = "协议错误。" }).ConfigureAwait(false);
                        return;
                    }

                    Offer offer = null;
                    string error = null;
                    try
                    {
                        offer = Wire.Deserialize<Offer>(frame.Payload);
                        if (!ValidateOffer(offer, out error)) offer = null;
                    }
                    catch (Exception ex) { offer = null; error = "文件信息无法解析：" + ex.Message; }
                    if (offer == null)
                    {
                        AppLog.Warn("recv invalid offer remote=" + remote + " reason=" + (error ?? "文件信息无效。"));
                        await TrySendFrameAsync(stream, Wire.TypeResponse, new Response { Accept = false, Reason = error ?? "文件信息无效。" }).ConfigureAwait(false);
                        return;
                    }
                    AppLog.Info("recv offer remote=" + remote + " sender=" + offer.SenderName + " files=" + offer.Files.Count + " bytes=" + offer.TotalSize +
                                " folder=" + offer.IsFolder + " mode=" + (framed ? "framed-data" : "raw-stream"));
                    SafetyReport nameReport = FileSafety.InspectOfferNames(offer);
                    if (nameReport.HasFindings)
                        AppLog.Info("recv safety name warnings remote=" + remote + " sender=" + offer.SenderName + " warnings=" + nameReport.WarningText);

                    stage = "confirm";
                    IncomingDecision decision = null;
                    Func<IncomingOffer, Task<IncomingDecision>> handler = IncomingOfferHandler;
                    if (handler == null)
                    {
                        decision = new IncomingDecision { Accept = false, Reason = "接收方当前无法确认接收。" };
                    }
                    else
                    {
                        try
                        {
                            decision = await handler(new IncomingOffer { PeerAddress = remote, RemoteNetwork = remoteNetwork, Offer = offer }).ConfigureAwait(false);
                        }
                        catch { decision = new IncomingDecision { Accept = false, Reason = "接收方取消了接收。" }; }
                    }
                    stop.ThrowIfCancellationRequested();
                    if (decision == null || !decision.Accept)
                    {
                        string reason = decision != null && !string.IsNullOrWhiteSpace(decision.Reason) ? decision.Reason : "对方拒绝了接收。";
                        AppLog.Info("recv offer declined remote=" + remote + " reason=" + reason);
                        await TrySendFrameAsync(stream, Wire.TypeResponse, new Response { Accept = false, Reason = reason }).ConfigureAwait(false);
                        return;
                    }

                    stage = "plan";
                    string downloadDir = string.IsNullOrWhiteSpace(decision.DownloadDir) ? _config.DownloadDir : decision.DownloadDir;
                    string diskError;
                    if (!CheckDiskSpace(offer, downloadDir, out diskError))
                    {
                        AppLog.Warn("recv rejected insufficient disk remote=" + remote + " bytes=" + offer.TotalSize + " reason=" + diskError);
                        await TrySendFrameAsync(stream, Wire.TypeResponse, new Response { Accept = false, Reason = diskError }).ConfigureAwait(false);
                        return;
                    }
                    string planError = null;
                    try { plan = BuildReceivePlan(offer, downloadDir); }
                    catch (Exception ex) { plan = null; planError = "无法准备保存位置：" + ex.Message; }
                    if (plan == null)
                    {
                        AppLog.Warn("recv plan failed remote=" + remote + " reason=" + (planError ?? "无法准备保存位置。"));
                        await TrySendFrameAsync(stream, Wire.TypeResponse, new Response { Accept = false, Reason = planError ?? "无法准备保存位置。" }).ConfigureAwait(false);
                        return;
                    }

                    await Wire.WriteFrameAsync(stream, Wire.TypeResponse, new Response { Accept = true }, stop).ConfigureAwait(false);
                    AppLog.Info("recv offer accepted remote=" + remote + " sender=" + offer.SenderName + " files=" + offer.Files.Count + " bytes=" + offer.TotalSize +
                                " folder=" + offer.IsFolder + " mode=" + (framed ? "framed-data" : "raw-stream"));

                    string title;
                    if (offer.IsFolder) title = offer.FolderName;
                    else if (offer.Files.Count == 1) title = offer.Files[0].Path;
                    else title = offer.Files[0].Path + " 等 " + offer.Files.Count + " 个文件";
                    task = new TransferTask
                    {
                        Id = Guid.NewGuid().ToString("N"),
                        Direction = TransferDirection.Receive,
                        PeerName = offer.SenderName,
                        PeerAddress = remote,
                        PeerPort = client.Client.RemoteEndPoint is IPEndPoint ? ((IPEndPoint)client.Client.RemoteEndPoint).Port : 0,
                        Title = title,
                        FileCount = offer.Files.Count,
                        TotalBytes = offer.TotalSize,
                        Warning = nameReport.WarningText,
                        Status = TransferStatus.Transferring,
                        StatusText = "正在接收…"
                    };
                    CancellationTokenSource linked = CancellationTokenSource.CreateLinkedTokenSource(stop, task.Cts.Token);
                    task.Cts = linked;
                    AddTask(task);
                    AppLog.Info("recv start task=" + task.Id + " remote=" + remote + " mode=" + (framed ? "framed-data" : "raw-stream") +
                                " bytes=" + offer.TotalSize + " files=" + offer.Files.Count);

                    using (linked.Token.Register(delegate { try { client.Close(); } catch { } }))
                    {
                        stage = "data";
                        Result reply = null;
                        try
                        {
                            await ReceiveFilesAsync(stream, client, offer, plan, task, framed, linked.Token).ConfigureAwait(false);
                            planCommitted = true;
                            task.SavedTo = plan.RootDir;
                            task.TransferredBytes = task.TotalBytes;
                            task.BytesPerSecond = 0;
                            task.Status = TransferStatus.Completed;
                            task.StatusText = "已接收 · 校验通过";
                            task.LastUpdateUtc = DateTime.UtcNow;
                            RaiseTaskChanged(task);
                            AppLog.Info("recv completed task=" + task.Id + " remote=" + remote + " mode=" + (framed ? "framed-data" : "raw-stream") +
                                        " bytes=" + offer.TotalSize + " files=" + offer.Files.Count);
                            reply = new Result { Ok = true, SavedTo = plan.RootDir };
                        }
                        catch (OperationCanceledException)
                        {
                            AppLog.Info("recv cancelled task=" + task.Id + " remote=" + remote + " bytes=" + task.TransferredBytes + "/" + task.TotalBytes);
                            if (task.Status != TransferStatus.Completed) CancelTaskInternal(task);
                        }
                        catch (RemoteAbortException ex)
                        {
                            if (ex.Cancelled)
                            {
                                AppLog.Info("recv remote abort task=" + task.Id + " remote=" + remote + " cancelled=True bytes=" + task.TransferredBytes + "/" + task.TotalBytes);
                                task.Error = "发送方已取消发送。";
                                CancelTaskInternal(task);
                                task.StatusText = "发送方已取消发送";
                                task.LastUpdateUtc = DateTime.UtcNow;
                                RaiseTaskChanged(task);
                                reply = new Result { Ok = false, Error = "发送方已取消发送。" };
                            }
                            else
                            {
                                string abortMsg = "发送方中止：" + ex.Message;
                                AppLog.Warn("recv remote abort task=" + task.Id + " remote=" + remote + " cancelled=False bytes=" + task.TransferredBytes + "/" + task.TotalBytes + " reason=" + ex.Message);
                                FailTask(task, abortMsg);
                                reply = new Result { Ok = false, Error = abortMsg };
                            }
                        }
                        catch (TimeoutException ex)
                        {
                            AppLog.Warn("recv timeout task=" + task.Id + " remote=" + remote + " stage=" + stage + " bytes=" + task.TransferredBytes + "/" + task.TotalBytes + " detail=" + AppLog.Describe(ex));
                            FailTask(task, "接收超时：" + ex.Message);
                            reply = new Result { Ok = false, Error = "接收超时。" };
                        }
                        catch (InvalidDataException ex)
                        {
                            AppLog.Warn("recv invalid data task=" + task.Id + " remote=" + remote + " stage=" + stage + " bytes=" + task.TransferredBytes + "/" + task.TotalBytes + " reason=" + ex.Message);
                            FailTask(task, ex.Message);
                            reply = new Result { Ok = false, Error = ex.Message };
                        }
                        catch (IOException ex)
                        {
                            if (linked.IsCancellationRequested) CancelTaskInternal(task);
                            else
                            {
                                string detail = ex.Message;
                                if (IsDisconnectMessage(detail))
                                {
                                    detail = "发送端在传输途中关闭了连接，已接收 " + FileCollector.FormatSize(task.TransferredBytes) + " / " +
                                             FileCollector.FormatSize(task.TotalBytes) + "。请让发送端查看失败原因后重试。";
                                }
                                string ioMsg = "接收中断：" + detail;
                                AppLog.Warn("recv interrupted task=" + task.Id + " remote=" + remote + " stage=" + stage + " mode=" + (framed ? "framed-data" : "raw-stream") +
                                            " bytes=" + task.TransferredBytes + "/" + task.TotalBytes + " detail=" + AppLog.Describe(ex));
                                FailTask(task, ioMsg);
                                reply = new Result { Ok = false, Error = ioMsg };
                            }
                        }
                        catch (FileBlockedException ex)
                        {
                            string replyText = "接收方安全检查未通过，已拦截：" + ex.Reason;
                            task.Status = TransferStatus.Blocked;
                            task.StatusText = "已拦截 · 疑似病毒或恶意软件";
                            task.Error = ex.Reason;
                            task.BytesPerSecond = 0;
                            task.LastUpdateUtc = DateTime.UtcNow;
                            RaiseTaskChanged(task);
                            RaiseNotice("已拦截来自「" + task.PeerName + "」的文件：" + ex.Reason);
                            reply = new Result { Ok = false, Error = replyText };
                        }
                        catch (Exception ex)
                        {
                            if (linked.IsCancellationRequested) CancelTaskInternal(task);
                            else
                            {
                                string msg = "保存文件失败：" + ex.Message;
                                AppLog.Error("recv save failure task=" + task.Id + " remote=" + remote + " stage=" + stage, ex);
                                FailTask(task, msg);
                                reply = new Result { Ok = false, Error = msg };
                            }
                        }
                        if (reply != null)
                        {
                            try { await TrySendFrameAsync(stream, Wire.TypeResult, reply).ConfigureAwait(false); } catch { }
                        }
                    }
                }
            }
            catch (Exception ex)
            {
                AppLog.Error("recv connection failure remote=" + remote + " task=" + (task == null ? "-" : task.Id) + " stage=" + stage, ex);
                if (task != null && task.Status != TransferStatus.Completed && task.Status != TransferStatus.Blocked)
                {
                    if ((task.Cts != null && task.Cts.IsCancellationRequested) || _stopCts.IsCancellationRequested) CancelTaskInternal(task);
                    else FailTask(task, "接收失败：" + ex.Message);
                }
            }
            finally
            {
                if (stream != null) { try { stream.Dispose(); } catch { } }
                CleanupPlan(plan, planCommitted);
            }
        }

        private async Task ReceiveFilesAsync(Stream stream, TcpClient client, Offer offer, ReceivePlan plan, TransferTask task, bool framed, CancellationToken ct)
        {
            byte[] buffer = new byte[IoBufferSize];
            Stopwatch sw = Stopwatch.StartNew();
            long lastBytes = 0, lastTick = 0;

            for (int i = 0; i < plan.Files.Count; i++)
            {
                ct.ThrowIfCancellationRequested();
                ReceivedFile rf = plan.Files[i];
                using (FileStream fs = new FileStream(rf.TempPath, FileMode.CreateNew, FileAccess.Write, FileShare.None, 64 * 1024, FileOptions.SequentialScan))
                using (SHA256 sha = SHA256.Create())
                {
                    long remaining = rf.Offer.Size;
                    while (remaining > 0)
                    {
                        ct.ThrowIfCancellationRequested();
                        if (framed)
                        {
                            // 2.0: chunks arrive as TypeData frames, so an in-band TypeAbort can be told apart from a dead socket.
                            Frame dataFrame = await Wire.ReadFrameAsync(stream, client.Client, IoTimeoutMs, ct).ConfigureAwait(false);
                            if (dataFrame == null) throw new IOException("对方已断开连接。");
                            if (dataFrame.Type == Wire.TypeAbort)
                            {
                                AbortNotice notice = ParseAbort(dataFrame);
                                throw new RemoteAbortException(notice.Error, notice.Cancelled);
                            }
                            if (dataFrame.Type == Wire.TypeComplete) throw new InvalidDataException("发送方提前结束了文件传输，文件不完整。");
                            if (dataFrame.Type != Wire.TypeData) throw new InvalidDataException("收到无法识别的数据帧。");
                            byte[] payload = dataFrame.Payload;
                            if (payload == null || payload.Length == 0) throw new InvalidDataException("收到空的数据帧。");
                            if (payload.Length > remaining) throw new InvalidDataException("接收到的数据超出了文件大小，已中止。");
                            await fs.WriteAsync(payload, 0, payload.Length, ct).ConfigureAwait(false);
                            sha.TransformBlock(payload, 0, payload.Length, null, 0);
                            remaining -= payload.Length;
                            rf.ReceivedBytes += payload.Length;
                            task.TransferredBytes += payload.Length;
                            UpdateSpeed(task, sw, ref lastBytes, ref lastTick);
                        }
                        else
                        {
                            int want = (int)Math.Min(buffer.Length, remaining);
                            int n = await Wire.ReadExactAsync(stream, buffer, 0, want, client.Client, IoTimeoutMs, ct).ConfigureAwait(false);
                            await fs.WriteAsync(buffer, 0, n, ct).ConfigureAwait(false);
                            sha.TransformBlock(buffer, 0, n, null, 0);
                            remaining -= n;
                            rf.ReceivedBytes += n;
                            task.TransferredBytes += n;
                            UpdateSpeed(task, sw, ref lastBytes, ref lastTick);
                        }
                    }
                    sha.TransformFinalBlock(new byte[0], 0, 0);
                    await fs.FlushAsync(ct).ConfigureAwait(false);
                    rf.ActualSha256 = ToHex(sha.Hash);
                }
            }

            task.TransferredBytes = task.TotalBytes;
            task.BytesPerSecond = 0;
            ChangeStatus(task, TransferStatus.Verifying, "正在校验文件…");

            Frame frame;
            try { frame = await Wire.ReadFrameAsync(stream, client.Client, IoTimeoutMs, ct).ConfigureAwait(false); }
            catch (TimeoutException) { throw new InvalidDataException("等待发送端校验信息超时。"); }
            catch (IOException) { if (ct.IsCancellationRequested) throw new OperationCanceledException(ct); throw; }
            if (frame == null) throw new IOException("对方已断开连接。");
            if (framed && frame.Type == Wire.TypeAbort)
            {
                AbortNotice notice = ParseAbort(frame);
                throw new RemoteAbortException(notice.Error, notice.Cancelled);
            }
            if (frame.Type != Wire.TypeComplete) throw new InvalidDataException("没有收到文件校验信息。");
            Completion completion = null;
            try { completion = Wire.Deserialize<Completion>(frame.Payload); } catch { }
            if (completion == null || completion.BatchId != offer.BatchId || completion.Hashes == null || completion.Hashes.Count != plan.Files.Count)
                throw new InvalidDataException("文件校验信息与发送内容不一致。");
            for (int i = 0; i < plan.Files.Count; i++)
            {
                FileDigest digest = completion.Hashes[i];
                ReceivedFile rf = plan.Files[i];
                if (digest == null || !string.Equals(digest.Path, rf.Offer.Path, StringComparison.Ordinal))
                    throw new InvalidDataException("文件校验顺序与发送内容不一致。");
                if (string.IsNullOrEmpty(digest.Sha256) || !string.Equals(digest.Sha256, rf.ActualSha256, StringComparison.OrdinalIgnoreCase))
                    throw new InvalidDataException("文件校验失败（内容不完整或已损坏）：" + rf.RelativePath);
            }

            // Safety inspection runs on the verified temporary files, before anything is committed to disk.
            ct.ThrowIfCancellationRequested();
            ChangeStatus(task, TransferStatus.Scanning, "正在安全检查…");
            List<string> tempPaths = new List<string>();
            List<string> relativePaths = new List<string>();
            for (int i = 0; i < plan.Files.Count; i++)
            {
                tempPaths.Add(plan.Files[i].TempPath);
                relativePaths.Add(plan.Files[i].RelativePath);
            }
            SafetyReport contentReport = new SafetyReport();
            string blockReason = FileSafety.ScanReceivedFiles(tempPaths, relativePaths, contentReport, _config.ScanWithDefender, ct);
            if (!string.IsNullOrEmpty(contentReport.NotesText))
                AppLog.Info("recv safety notes task=" + task.Id + " notes=" + contentReport.NotesText);
            if (!string.IsNullOrEmpty(blockReason))
            {
                AppLog.Warn("recv blocked task=" + task.Id + " reason=" + blockReason);
                throw new FileBlockedException(blockReason);
            }
            if (contentReport.HasFindings)
            {
                string merged = CombineWarnings(task.Warning, contentReport.WarningText);
                if (!string.IsNullOrEmpty(merged))
                {
                    task.Warning = merged;
                    task.LastUpdateUtc = DateTime.UtcNow;
                    RaiseTaskChanged(task);
                }
            }
            CommitPlan(plan);
        }

        private static string CombineWarnings(string existing, string added)
        {
            if (string.IsNullOrEmpty(existing)) return added ?? "";
            if (string.IsNullOrEmpty(added) || existing.IndexOf(added, StringComparison.Ordinal) >= 0) return existing;
            return existing + "；" + added;
        }
    }
}
