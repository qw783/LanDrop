using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace LanDrop
{
    /// <summary>
    /// Networking and file-transfer logic. No WinForms dependency, so tests can drive it directly.
    /// </summary>
    public partial class LanDropService : IDisposable
    {
        public const int IoBufferSize = 512 * 1024;
        public const int HandshakeTimeoutMs = 30000;
        public const int AcceptWaitTimeoutMs = 10 * 60 * 1000;
        public const int IoTimeoutMs = 90000;
        public const int ResultWaitTimeoutMs = 3 * 60 * 1000;
        public const int DiscoveryIntervalMs = 2000;
        public const int PeerExpiryMs = 7500;

        private readonly AppConfig _config;
        private readonly string _instanceId = Guid.NewGuid().ToString("N");
        private readonly object _peerLock = new object();
        private readonly Dictionary<string, PeerInfo> _peers = new Dictionary<string, PeerInfo>();
        private readonly object _taskLock = new object();
        private readonly List<TransferTask> _tasks = new List<TransferTask>();
        private readonly object _udpSendLock = new object();
        private readonly CancellationTokenSource _stopCts = new CancellationTokenSource();
        private readonly AuthThrottle _authThrottle = new AuthThrottle();
        private readonly object _certLock = new object();

        private TcpListener _listener;
        private UdpClient _udp;
        private bool _started;
        private bool _discoveryAvailable;
        private X509Certificate2 _serverCert;

        /// <summary>Cap on simultaneous incoming connections (TLS handshakes included) so remote peers can not exhaust CPU or threads.</summary>
        public const int MaxIncomingConnections = 64;
        private int _incomingConnections;

        /// <summary>Failed remote-password attempts, bucketed by source IP.</summary>
        public AuthThrottle AuthThrottle { get { return _authThrottle; } }

        public int TransferPort { get; private set; }
        public string InstanceId { get { return _instanceId; } }
        public bool DiscoveryAvailable { get { return _discoveryAvailable; } }
        public AppConfig Config { get { return _config; } }

        /// <summary>Called on a background thread for every valid incoming offer. Return null or Accept=false to decline.</summary>
        public Func<IncomingOffer, Task<IncomingDecision>> IncomingOfferHandler { get; set; }

        public event Action PeersChanged;
        public event Action<TransferTask> TaskAdded;
        public event Action<TransferTask> TaskChanged;
        public event Action<string> Notice;

        public LanDropService(AppConfig config)
        {
            if (config == null) throw new ArgumentNullException("config");
            _config = config;
        }

        // ------------------------------------------------------------------ lifecycle

        public void Start()
        {
            if (_started) return;
            _started = true;
            StartServer();
            LoadManualPeers();
            StartDiscovery();
        }

        private void StartServer()
        {
            int preferred = AppInfo.DefaultTransferPort;
            int boundPort;
            TcpListener listener = TryStartListener(preferred, out boundPort);
            if (listener == null) listener = TryStartListener(0, out boundPort);
            if (listener == null)
            {
                _listener = null;
                TransferPort = 0;
                RaiseNotice("无法启动文件接收服务，请检查本机防火墙或端口占用情况。");
                return;
            }
            _listener = listener;
            TransferPort = boundPort;
            Task.Run(new Func<Task>(AcceptLoop));
        }

        /// <summary>
        /// Binds dual-stack IPv6 (with IPv4-mapped clients) when available, otherwise IPv4 only.
        /// ExclusiveAddressUse is required: without it Windows lets a dual-mode socket and an IPv4 socket
        /// bind the same port, so a second instance would "succeed" on 45821 and silently split traffic.
        /// </summary>
        private static TcpListener TryStartListener(int port, out int boundPort)
        {
            boundPort = 0;
            TcpListener listener = null;
            SocketException v6Error = null;
            try
            {
                listener = new TcpListener(IPAddress.IPv6Any, port);
                listener.Server.DualMode = true;
                listener.Server.ExclusiveAddressUse = true;
                listener.Start(64);
                boundPort = ((IPEndPoint)listener.LocalEndpoint).Port;
                return listener;
            }
            catch (SocketException ex) { v6Error = ex; }
            catch { }
            if (listener != null) { try { listener.Stop(); } catch { } }

            // A port that is already taken (IPv4 or IPv6) is reported as busy; only fall back to IPv4 when IPv6 is unavailable.
            if (v6Error != null && (v6Error.SocketErrorCode == SocketError.AddressAlreadyInUse || v6Error.SocketErrorCode == SocketError.AccessDenied))
                return null;
            try
            {
                listener = new TcpListener(IPAddress.Any, port);
                listener.Server.ExclusiveAddressUse = true;
                listener.Start(64);
                boundPort = ((IPEndPoint)listener.LocalEndpoint).Port;
                return listener;
            }
            catch
            {
                if (listener != null) { try { listener.Stop(); } catch { } }
                return null;
            }
        }

        private X509Certificate2 EnsureServerCertificate()
        {
            lock (_certLock)
            {
                if (_serverCert == null) _serverCert = SecureChannel.CreateServerCertificate(_config.DeviceName);
                return _serverCert;
            }
        }

        private async Task AcceptLoop()
        {
            CancellationToken ct = _stopCts.Token;
            while (!ct.IsCancellationRequested && _listener != null)
            {
                TcpClient client;
                try
                {
                    client = await _listener.AcceptTcpClientAsync().ConfigureAwait(false);
                }
                catch (ObjectDisposedException) { break; }
                catch (SocketException) { if (ct.IsCancellationRequested) break; continue; }
                catch (InvalidOperationException) { break; }
                catch (Exception) { if (ct.IsCancellationRequested) break; client = null; }
                if (client == null)
                {
                    try { await Task.Delay(100, ct).ConfigureAwait(false); } catch (OperationCanceledException) { break; }
                    continue;
                }
                if (Interlocked.Increment(ref _incomingConnections) > MaxIncomingConnections)
                {
                    // Over the limit: drop the socket immediately, before any TLS work is done for it.
                    Interlocked.Decrement(ref _incomingConnections);
                    try { client.Close(); } catch { }
                    continue;
                }
                Task ignoredClient = Task.Run(() => RunIncomingClientAsync(client));
                GC.KeepAlive(ignoredClient);
            }
        }

        private async Task RunIncomingClientAsync(TcpClient client)
        {
            try { await HandleIncomingClientAsync(client).ConfigureAwait(false); }
            finally { Interlocked.Decrement(ref _incomingConnections); }
        }

        public void Stop()
        {
            try { _stopCts.Cancel(); } catch { }
            try { if (_listener != null) _listener.Stop(); } catch { }
            try { if (_udp != null) _udp.Close(); } catch { }
            lock (_taskLock)
            {
                foreach (TransferTask task in _tasks)
                {
                    if (task.IsActive)
                    {
                        try { task.Cts.Cancel(); } catch { }
                    }
                }
            }
        }

        public void Dispose()
        {
            Stop();
            try { _stopCts.Dispose(); } catch { }
        }

        // ------------------------------------------------------------------ discovery / peers

        private void StartDiscovery()
        {
            try
            {
                UdpClient udp = new UdpClient(AddressFamily.InterNetwork);
                udp.ExclusiveAddressUse = false;
                udp.Client.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
                udp.EnableBroadcast = true;
                udp.Client.ReceiveBufferSize = 64 * 1024;
                udp.Client.Bind(new IPEndPoint(IPAddress.Any, AppInfo.DiscoveryPort));
                _udp = udp;
                _discoveryAvailable = true;
                Task.Run(new Func<Task>(DiscoveryReceiveLoop));
                Task.Run(new Func<Task>(DiscoveryAnnounceLoop));
            }
            catch (Exception ex)
            {
                _discoveryAvailable = false;
                _udp = null;
                RaiseNotice("自动发现不可用（" + ex.Message + "），仍可通过“手动连接”使用。");
            }
        }

        private async Task DiscoveryAnnounceLoop()
        {
            CancellationToken ct = _stopCts.Token;
            while (!ct.IsCancellationRequested)
            {
                try
                {
                    SendAnnouncement(null);
                    ExpirePeers();
                }
                catch { }
                try { await Task.Delay(DiscoveryIntervalMs, ct).ConfigureAwait(false); }
                catch (OperationCanceledException) { break; }
            }
        }

        private async Task DiscoveryReceiveLoop()
        {
            CancellationToken ct = _stopCts.Token;
            while (!ct.IsCancellationRequested && _udp != null)
            {
                UdpReceiveResult result;
                try
                {
                    result = await _udp.ReceiveAsync().ConfigureAwait(false);
                }
                catch (ObjectDisposedException) { break; }
                catch (SocketException) { if (ct.IsCancellationRequested) break; continue; }
                catch (Exception) { if (ct.IsCancellationRequested) break; continue; }
                try { HandleDiscoveryPacket(result.Buffer, result.RemoteEndPoint); } catch { }
            }
        }

        private DiscoveryPacket BuildDiscoveryPacket()
        {
            return new DiscoveryPacket
            {
                Magic = AppInfo.DiscoveryMagic,
                InstanceId = _instanceId,
                Name = AppConfig.SanitizeDeviceName(_config.DeviceName),
                Port = TransferPort,
                App = AppInfo.Version
            };
        }

        private void SendAnnouncement(IPEndPoint onlyTarget)
        {
            if (_udp == null || TransferPort <= 0) return;
            byte[] bytes = Encoding.UTF8.GetBytes(Wire.Json.Serialize(BuildDiscoveryPacket()));
            List<IPEndPoint> targets = new List<IPEndPoint>();
            if (onlyTarget != null)
            {
                targets.Add(new IPEndPoint(onlyTarget.Address, AppInfo.DiscoveryPort));
            }
            else
            {
                HashSet<string> seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                Action<string> add = delegate(string ip)
                {
                    if (string.IsNullOrEmpty(ip)) return;
                    IPAddress parsed;
                    // Only IPv4 literals can receive the IPv4 UDP announcement; host names and IPv6 are skipped here.
                    if (!IPAddress.TryParse(ip, out parsed) || parsed.AddressFamily != AddressFamily.InterNetwork) return;
                    string key = parsed.ToString();
                    if (seen.Add(key)) targets.Add(new IPEndPoint(parsed, AppInfo.DiscoveryPort));
                };
                add("255.255.255.255");
                add("127.0.0.1");
                foreach (string b in GetBroadcastAddresses()) add(b);
                List<string> manualIps = new List<string>();
                lock (_peerLock)
                {
                    foreach (PeerInfo p in _peers.Values)
                    {
                        if (p.Manual) manualIps.Add(p.Address);
                    }
                }
                foreach (string ip in manualIps) add(ip);
            }
            lock (_udpSendLock)
            {
                if (_udp == null) return;
                foreach (IPEndPoint ep in targets)
                {
                    try { _udp.Send(bytes, bytes.Length, ep); } catch { }
                }
            }
        }

        private void HandleDiscoveryPacket(byte[] data, IPEndPoint remote)
        {
            if (data == null || data.Length == 0 || data.Length > 4096) return;
            DiscoveryPacket packet;
            try { packet = Wire.Deserialize<DiscoveryPacket>(data); } catch { return; }
            if (packet == null || packet.Magic != AppInfo.DiscoveryMagic) return;
            if (string.IsNullOrEmpty(packet.InstanceId) || packet.InstanceId.Length > 64) return;
            if (packet.InstanceId == _instanceId) return;
            if (packet.Port < 1 || packet.Port > 65535) return;
            IPAddress address = remote.Address;
            if (address.IsIPv4MappedToIPv6) address = address.MapToIPv4();
            if (address.AddressFamily != AddressFamily.InterNetwork) return;
            string addr = address.ToString();
            string name = AppConfig.SanitizeDeviceName(packet.Name);
            bool peersEvent = false;
            bool isNew = false;
            bool manualRemoved = false;

            lock (_peerLock)
            {
                List<string> stale = new List<string>();
                foreach (KeyValuePair<string, PeerInfo> kv in _peers)
                {
                    if (kv.Value.Manual && kv.Value.Address == addr && kv.Value.Port == packet.Port) stale.Add(kv.Key);
                }
                foreach (string key in stale) { _peers.Remove(key); peersEvent = true; manualRemoved = true; }

                if (!_peers.ContainsKey(packet.InstanceId)) { isNew = true; peersEvent = true; }
                _peers[packet.InstanceId] = new PeerInfo
                {
                    Id = packet.InstanceId,
                    Name = name,
                    Address = addr,
                    Port = packet.Port,
                    Manual = false,
                    LastSeenUtc = DateTime.UtcNow,
                    IsOnline = true
                };
                if (manualRemoved) PersistManualPeersLocked();
            }
            if (peersEvent) RaisePeersChanged();
            if (isNew) SendAnnouncement(remote);
        }

        private void ExpirePeers()
        {
            bool changed = false;
            DateTime now = DateTime.UtcNow;
            lock (_peerLock)
            {
                List<string> dead = new List<string>();
                foreach (KeyValuePair<string, PeerInfo> kv in _peers)
                {
                    if (!kv.Value.Manual && (now - kv.Value.LastSeenUtc).TotalMilliseconds > PeerExpiryMs) dead.Add(kv.Key);
                }
                foreach (string id in dead) { _peers.Remove(id); changed = true; }
            }
            if (changed) RaisePeersChanged();
        }

        private void LoadManualPeers()
        {
            bool changed = false;
            lock (_peerLock)
            {
                foreach (string raw in _config.ManualPeers)
                {
                    string address; int port;
                    if (!PeerAddress.TryParse(raw, out address, out port)) continue;
                    bool exists = _peers.Values.Any(p => p.Address == address && p.Port == port);
                    if (exists) continue;
                    string id = PeerAddress.ManualPeerId(address, port);
                    _peers[id] = new PeerInfo { Id = id, Name = "手动设备", Address = address, Port = port, Manual = true, LastSeenUtc = DateTime.MaxValue, IsOnline = true };
                    changed = true;
                }
            }
            if (changed) RaisePeersChanged();
        }

        private void PersistManualPeersLocked()
        {
            List<string> list = new List<string>();
            foreach (PeerInfo p in _peers.Values)
            {
                if (p.Manual) list.Add(PeerAddress.Format(p.Address, p.Port));
            }
            _config.ManualPeers = list;
            _config.Save();
        }

        public bool AddManualPeer(string text, out string error)
        {
            error = null;
            string address; int port;
            if (!PeerAddress.TryParse(text, out address, out port))
            {
                error = "请输入正确的地址，例如 192.168.1.20:45821、[IPv6]:端口 或 域名:端口。";
                return false;
            }
            lock (_peerLock)
            {
                if (_peers.Values.Any(p => p.Address == address && p.Port == port))
                {
                    error = "这个地址已经在设备列表中了。";
                    return false;
                }
                string id = PeerAddress.ManualPeerId(address, port);
                _peers[id] = new PeerInfo { Id = id, Name = "手动设备", Address = address, Port = port, Manual = true, LastSeenUtc = DateTime.MaxValue, IsOnline = true };
                PersistManualPeersLocked();
            }
            RaisePeersChanged();
            return true;
        }

        public void RemoveManualPeer(string id)
        {
            bool removed = false;
            lock (_peerLock)
            {
                PeerInfo p;
                if (_peers.TryGetValue(id, out p) && p.Manual)
                {
                    _peers.Remove(id);
                    PersistManualPeersLocked();
                    removed = true;
                }
            }
            if (removed) RaisePeersChanged();
        }

        public List<PeerInfo> GetPeers()
        {
            lock (_peerLock)
            {
                return _peers.Values.Select(p => p.Clone()).OrderBy(p => p.Manual ? 1 : 0).ThenBy(p => p.Name, StringComparer.CurrentCultureIgnoreCase).ThenBy(p => p.Address).ToList();
            }
        }

        public List<string> GetLocalAddresses()
        {
            List<string> list = new List<string>();
            try
            {
                foreach (NetworkInterface ni in NetworkInterface.GetAllNetworkInterfaces())
                {
                    if (ni.OperationalStatus != OperationalStatus.Up) continue;
                    if (ni.NetworkInterfaceType == NetworkInterfaceType.Loopback || ni.NetworkInterfaceType == NetworkInterfaceType.Tunnel) continue;
                    foreach (UnicastIPAddressInformation ua in ni.GetIPProperties().UnicastAddresses)
                    {
                        if (ua.Address.AddressFamily != AddressFamily.InterNetwork) continue;
                        if (IPAddress.IsLoopback(ua.Address)) continue;
                        string s = ua.Address.ToString();
                        if (s.StartsWith("169.254.")) continue;
                        if (!list.Contains(s)) list.Add(s);
                    }
                }
            }
            catch { }
            if (list.Count == 0) list.Add("127.0.0.1");
            return list;
        }

        public static List<string> GetBroadcastAddresses()
        {
            List<string> result = new List<string>();
            try
            {
                foreach (NetworkInterface ni in NetworkInterface.GetAllNetworkInterfaces())
                {
                    if (ni.OperationalStatus != OperationalStatus.Up) continue;
                    if (ni.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;
                    foreach (UnicastIPAddressInformation ua in ni.GetIPProperties().UnicastAddresses)
                    {
                        if (ua.Address.AddressFamily != AddressFamily.InterNetwork || ua.IPv4Mask == null) continue;
                        try
                        {
                            byte[] addr = ua.Address.GetAddressBytes();
                            byte[] mask = ua.IPv4Mask.GetAddressBytes();
                            if (addr.Length != 4 || mask.Length != 4) continue;
                            byte[] b = new byte[4];
                            for (int i = 0; i < 4; i++) b[i] = (byte)(addr[i] | (mask[i] ^ 255));
                            string s = new IPAddress(b).ToString();
                            if (!result.Contains(s)) result.Add(s);
                        }
                        catch { }
                    }
                }
            }
            catch { }
            return result;
        }

        // ------------------------------------------------------------------ tasks / events

        private void AddTask(TransferTask task)
        {
            lock (_taskLock)
            {
                _tasks.Insert(0, task);
                while (_tasks.Count > 60) _tasks.RemoveAt(_tasks.Count - 1);
            }
            Action<TransferTask> h = TaskAdded;
            if (h != null) { try { h(task); } catch { } }
        }

        public List<TransferTask> GetTasks()
        {
            lock (_taskLock) return new List<TransferTask>(_tasks);
        }

        public void CancelTask(string id)
        {
            TransferTask task = null;
            lock (_taskLock) task = _tasks.FirstOrDefault(t => t.Id == id);
            if (task == null || !task.IsActive) return;
            task.StatusText = "正在取消…";
            task.LastUpdateUtc = DateTime.UtcNow;
            try { task.Cts.Cancel(); } catch { }
            RaiseTaskChanged(task);
        }

        private void ChangeStatus(TransferTask task, TransferStatus status, string text)
        {
            task.Status = status;
            task.StatusText = text;
            task.LastUpdateUtc = DateTime.UtcNow;
            RaiseTaskChanged(task);
        }

        private void FailTask(TransferTask task, string message)
        {
            task.Error = message ?? "";
            task.BytesPerSecond = 0;
            task.Status = TransferStatus.Failed;
            task.StatusText = task.Direction == TransferDirection.Receive ? "接收失败" : "发送失败";
            task.LastUpdateUtc = DateTime.UtcNow;
            RaiseTaskChanged(task);
        }

        private void CancelTaskInternal(TransferTask task)
        {
            task.BytesPerSecond = 0;
            task.Status = TransferStatus.Cancelled;
            task.StatusText = "已取消";
            task.LastUpdateUtc = DateTime.UtcNow;
            RaiseTaskChanged(task);
        }

        private void RaisePeersChanged()
        {
            Action h = PeersChanged;
            if (h != null) { try { h(); } catch { } }
        }

        private void RaiseTaskChanged(TransferTask task)
        {
            Action<TransferTask> h = TaskChanged;
            if (h != null) { try { h(task); } catch { } }
        }

        private void RaiseNotice(string message)
        {
            Action<string> h = Notice;
            if (h != null) { try { h(message); } catch { } }
        }

        public TransferTask CreateSendTask(PeerInfo peer, Offer offer)
        {
            string title;
            if (offer.IsFolder) title = offer.FolderName;
            else if (offer.Files.Count == 1) title = offer.Files[0].Path;
            else title = offer.Files[0].Path + " 等 " + offer.Files.Count + " 个文件";
            return new TransferTask
            {
                Id = Guid.NewGuid().ToString("N"),
                Direction = TransferDirection.Send,
                PeerName = peer.Name,
                PeerAddress = peer.Address,
                PeerPort = peer.Port,
                Title = title,
                FileCount = offer.Files.Count,
                TotalBytes = offer.TotalSize,
                Status = TransferStatus.Queued,
                StatusText = "准备发送…"
            };
        }

        private static string GetLocalSourceFolder(Offer offer)
        {
            if (offer == null || offer.Files == null) return "";
            foreach (OfferFile f in offer.Files)
            {
                if (f == null || string.IsNullOrEmpty(f.LocalPath)) continue;
                try
                {
                    string dir = Path.GetDirectoryName(Path.GetFullPath(f.LocalPath));
                    if (!string.IsNullOrEmpty(dir)) return dir;
                }
                catch { }
            }
            return "";
        }

        // ------------------------------------------------------------------ sending

        public Task<TransferTask> SendAsync(PeerInfo peer, Offer offer, TransferTask existingTask)
        {
            return SendAsync(peer, offer, existingTask, null);
        }

        /// <summary>
        /// Sends an offer over TLS. accessToken is only sent (as part of the TLS-protected auth frame) when the
        /// destination is outside the local network; LAN peers are accepted without a password.
        /// </summary>
        public async Task<TransferTask> SendAsync(PeerInfo peer, Offer offer, TransferTask existingTask, string accessToken)
        {
            TransferTask task = existingTask ?? CreateSendTask(peer, offer);
            if (string.IsNullOrEmpty(task.Id)) task.Id = Guid.NewGuid().ToString("N");
            task.SendOffer = offer;
            task.SendToken = accessToken;
            AddTask(task);
            CancellationToken ct = task.Cts.Token;
            string endpoint = peer.Address + ":" + peer.Port.ToString();
            string stage = "preflight";
            bool framed = false;
            AppLog.Info("send start task=" + task.Id + " peer=" + peer.Name + " endpoint=" + endpoint + " files=" + offer.Files.Count + " bytes=" + offer.TotalSize + " version=" + AppInfo.Version);

            // 2.0: verify every source file is readable before the receiver is bothered with an offer.
            string sourceError;
            if (!CheckSendSources(offer, out sourceError))
            {
                AppLog.Warn("send preflight failed task=" + task.Id + " endpoint=" + endpoint + " reason=" + sourceError);
                FailTask(task, sourceError);
                return task;
            }

            AddressFamily family = AddressFamily.InterNetwork;
            IPAddress parsedPeer;
            if (IPAddress.TryParse(peer.Address, out parsedPeer) && parsedPeer.AddressFamily == AddressFamily.InterNetworkV6) family = AddressFamily.InterNetworkV6;
            TcpClient client = new TcpClient(family);
            SslStream sslStream = null;
            try
            {
                stage = "connect";
                ChangeStatus(task, TransferStatus.Connecting, "正在连接对方…");
                await ConnectAsync(client, peer.Address, peer.Port, 6000, ct).ConfigureAwait(false);
                try { client.NoDelay = true; client.ReceiveBufferSize = 256 * 1024; client.SendBufferSize = 256 * 1024; } catch { }
                using (ct.Register(delegate { try { client.Close(); } catch { } }))
                {
                    ChangeStatus(task, TransferStatus.Connecting, "正在建立加密连接…");
                    sslStream = await SecureChannel.ConnectAsync(client, peer.Address, 12000, ct).ConfigureAwait(false);
                    SslStream stream = sslStream;

                    stage = "auth";
                    bool remoteTarget = RemoteSecurity.IsRemoteHost(peer.Address);
                    AuthRequest auth = new AuthRequest
                    {
                        Token = remoteTarget ? (accessToken ?? "") : "",
                        SenderName = _config.DeviceName,
                        Features = Wire.FeatureFramedData,
                        ClientVersion = AppInfo.Version
                    };
                    await Wire.WriteFrameAsync(stream, Wire.TypeAuth, auth, ct).ConfigureAwait(false);
                    Frame authFrame = await Wire.ReadFrameAsync(stream, client.Client, HandshakeTimeoutMs, ct).ConfigureAwait(false);
                    if (authFrame == null) throw new IOException("对方在安全校验阶段关闭了连接。");
                    if (authFrame.Type != Wire.TypeAuthResult) throw new InvalidDataException("对方的安全校验响应无法识别，请确认双方都是最新版本。");
                    AuthResult authResult = null;
                    try { authResult = Wire.Deserialize<AuthResult>(authFrame.Payload); } catch { }
                    if (authResult == null) throw new InvalidDataException("对方的安全校验响应无法识别，请确认双方都是最新版本。");
                    if (!authResult.Ok)
                    {
                        string rejected = string.IsNullOrWhiteSpace(authResult.Error) ? "对方拒绝了连接。" : authResult.Error;
                        AppLog.Warn("send auth rejected task=" + task.Id + " endpoint=" + endpoint + " remote=" + remoteTarget + " reason=" + rejected);
                        FailTask(task, rejected);
                        return task;
                    }
                    framed = (authResult.Features & Wire.FeatureFramedData) != 0;
                    AppLog.Info("send auth ok task=" + task.Id + " endpoint=" + endpoint + " remote=" + remoteTarget + " remoteFeatures=" + authResult.Features +
                                " mode=" + (framed ? "framed-data" : "raw-stream"));

                    stage = "offer";
                    ChangeStatus(task, TransferStatus.WaitingForAcceptance, "等待对方确认接收…");
                    await Wire.WriteFrameAsync(stream, Wire.TypeOffer, offer, ct).ConfigureAwait(false);
                    Frame respFrame = await Wire.ReadFrameAsync(stream, client.Client, AcceptWaitTimeoutMs, ct).ConfigureAwait(false);
                    if (respFrame == null) throw new IOException("对方在确认接收前关闭了连接。");
                    if (respFrame.Type != Wire.TypeResponse) throw new InvalidDataException("对方的响应无法识别。");
                    Response resp = null;
                    try { resp = Wire.Deserialize<Response>(respFrame.Payload); } catch { }
                    if (resp == null) throw new InvalidDataException("对方的响应无法识别。");
                    if (!resp.Accept)
                    {
                        task.BytesPerSecond = 0;
                        task.Status = TransferStatus.Declined;
                        string declineReason = string.IsNullOrWhiteSpace(resp.Reason) ? "" : resp.Reason.Trim();
                        task.StatusText = declineReason.Length == 0 ? "对方拒绝了接收" : (declineReason.IndexOf("拒绝", StringComparison.Ordinal) >= 0 ? declineReason : "对方拒绝：" + declineReason);
                        task.LastUpdateUtc = DateTime.UtcNow;
                        RaiseTaskChanged(task);
                        AppLog.Info("send declined task=" + task.Id + " endpoint=" + endpoint + " reason=" + (resp.Reason ?? ""));
                        return task;
                    }

                    stage = "data";
                    task.TransferredBytes = 0;
                    task.BytesPerSecond = 0;
                    ChangeStatus(task, TransferStatus.Transferring, "正在发送…");
                    Stopwatch sw = Stopwatch.StartNew();
                    Completion completion = new Completion { BatchId = offer.BatchId };
                    string localSourceFailure = null;
                    try
                    {
                        await SendFileDataAsync(stream, offer, task, completion, framed, ct).ConfigureAwait(false);
                    }
                    catch (SendSourceException ex)
                    {
                        localSourceFailure = ex.Message;
                        AppLog.Warn("send source failure task=" + task.Id + " endpoint=" + endpoint + " mode=" + (framed ? "framed-data" : "raw-stream") +
                                    " bytes=" + task.TransferredBytes + "/" + task.TotalBytes + " reason=" + ex.Message +
                                    (ex.InnerException == null ? "" : " inner=" + AppLog.Describe(ex.InnerException)));
                    }
                    if (localSourceFailure != null)
                    {
                        // 2.0: in framed mode the receiver is told exactly why the stream stops. Raw-stream peers (1.1.0)
                        // cannot be told in-band, so closing the connection is all that is possible for them.
                        if (framed)
                        {
                            AbortNotice notice = new AbortNotice { BatchId = offer.BatchId, Error = localSourceFailure, Cancelled = false };
                            bool delivered = await TrySendAbortAsync(stream, client, notice).ConfigureAwait(false);
                            AppLog.Info("send abort frame task=" + task.Id + " endpoint=" + endpoint + " delivered=" + delivered);
                        }
                        FailTask(task, "发送失败：" + localSourceFailure);
                        AppLog.Info("send failed task=" + task.Id + " endpoint=" + endpoint + " stage=data-source mode=" + (framed ? "framed-data" : "raw-stream") + " ms=" + sw.ElapsedMilliseconds);
                        return task;
                    }

                    task.TransferredBytes = task.TotalBytes;
                    task.BytesPerSecond = 0;
                    stage = "verify";
                    ChangeStatus(task, TransferStatus.Verifying, "等待对方校验文件…");
                    await Wire.WriteFrameAsync(stream, Wire.TypeComplete, completion, ct).ConfigureAwait(false);
                    Frame resultFrame = await Wire.ReadFrameAsync(stream, client.Client, ResultWaitTimeoutMs, ct).ConfigureAwait(false);
                    if (resultFrame == null) throw new IOException("对方没有确认接收结果就关闭了连接。");
                    if (resultFrame.Type != Wire.TypeResult) throw new InvalidDataException("对方的确认信息无法识别。");
                    Result result = null;
                    try { result = Wire.Deserialize<Result>(resultFrame.Payload); } catch { }
                    if (result == null) throw new InvalidDataException("对方的确认信息无法识别。");
                    if (!result.Ok)
                    {
                        string saveError = string.IsNullOrWhiteSpace(result.Error) ? "对方保存文件失败。" : result.Error;
                        AppLog.Warn("send rejected by receiver task=" + task.Id + " endpoint=" + endpoint + " mode=" + (framed ? "framed-data" : "raw-stream") + " reason=" + saveError);
                        FailTask(task, saveError);
                        return task;
                    }
                    // Never store or open a path supplied by the remote peer: a malicious receiver could return a
                    // UNC share (leaking NTLM credentials) or crafted explorer arguments. Outgoing tasks always
                    // point "open folder" at the local source location instead.
                    task.SavedTo = GetLocalSourceFolder(offer);
                    task.TransferredBytes = task.TotalBytes;
                    task.BytesPerSecond = 0;
                    task.Status = TransferStatus.Completed;
                    task.StatusText = "已发送 · 对方已校验保存";
                    task.LastUpdateUtc = DateTime.UtcNow;
                    RaiseTaskChanged(task);
                    AppLog.Info("send completed task=" + task.Id + " endpoint=" + endpoint + " mode=" + (framed ? "framed-data" : "raw-stream") +
                                " bytes=" + task.TotalBytes + " files=" + offer.Files.Count + " ms=" + sw.ElapsedMilliseconds);
                    return task;
                }
            }
            catch (OperationCanceledException)
            {
                AppLog.Info("send cancelled task=" + task.Id + " endpoint=" + endpoint + " stage=" + stage + " bytes=" + task.TransferredBytes + "/" + task.TotalBytes);
                CancelTaskInternal(task);
                return task;
            }
            catch (TimeoutException ex)
            {
                AppLog.Warn("send timeout task=" + task.Id + " endpoint=" + endpoint + " stage=" + stage + " bytes=" + task.TransferredBytes + "/" + task.TotalBytes + " detail=" + AppLog.Describe(ex));
                FailTask(task, ex.Message + " 请确认对方仍打开闪传且网络稳定后重试。");
                return task;
            }
            catch (SocketException ex)
            {
                if (ct.IsCancellationRequested) { CancelTaskInternal(task); return task; }
                AppLog.Error("send socket failure task=" + task.Id + " endpoint=" + endpoint + " stage=" + stage + " bytes=" + task.TransferredBytes + "/" + task.TotalBytes, ex);
                if (task.Status == TransferStatus.Connecting)
                    FailTask(task, "无法连接对方。请确认对方已打开闪传、与您在同一网络，并已放行防火墙。");
                else
                    FailTask(task, "网络连接中断，请检查网络后重试。");
                return task;
            }
            catch (IOException ex)
            {
                if (ct.IsCancellationRequested) { CancelTaskInternal(task); return task; }
                AppLog.Error("send io failure task=" + task.Id + " endpoint=" + endpoint + " stage=" + stage + " bytes=" + task.TransferredBytes + "/" + task.TotalBytes, ex);
                if (task.Status == TransferStatus.Connecting) FailTask(task, "无法连接对方：" + ex.Message);
                else FailTask(task, "传输中断：" + ex.Message);
                return task;
            }
            catch (Exception ex)
            {
                if (ct.IsCancellationRequested) { CancelTaskInternal(task); return task; }
                AppLog.Error("send failure task=" + task.Id + " endpoint=" + endpoint + " stage=" + stage + " bytes=" + task.TransferredBytes + "/" + task.TotalBytes, ex);
                FailTask(task, "发送失败：" + ex.Message);
                return task;
            }
            finally
            {
                if (sslStream != null) { try { sslStream.Dispose(); } catch { } }
                try { client.Close(); } catch { }
            }
        }

        // ------------------------------------------------------------------ 2.0 sending helpers

        /// <summary>
        /// Streams every offered file and fills the SHA-256 completion list. framed=true wraps chunks in TypeData frames
        /// so the receiver can distinguish an intentional abort (TypeAbort) from a lost connection. Source problems are
        /// reported as SendSourceException with a user-facing explanation.
        /// </summary>
        private static async Task SendFileDataAsync(Stream stream, Offer offer, TransferTask task, Completion completion, bool framed, CancellationToken ct)
        {
            Stopwatch sw = Stopwatch.StartNew();
            long lastBytes = 0, lastTick = 0;
            byte[] buffer = new byte[framed ? Wire.DataChunkSize : IoBufferSize];
            foreach (OfferFile file in offer.Files)
            {
                ct.ThrowIfCancellationRequested();
                string name = string.IsNullOrEmpty(file.Path) ? "文件" : file.Path;
                if (string.IsNullOrEmpty(file.LocalPath)) throw new SendSourceException("无法读取“" + name + "”：源文件路径无效。");
                FileStream fs;
                try
                {
                    // Generous sharing: files open in Excel / WPS / editors can still be read.
                    fs = new FileStream(file.LocalPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 64 * 1024, FileOptions.SequentialScan);
                }
                catch (FileNotFoundException ex) { throw new SendSourceException("找不到“" + name + "”，它可能已被移动或删除。", ex); }
                catch (DirectoryNotFoundException ex) { throw new SendSourceException("找不到“" + name + "”所在的文件夹，它可能已被移动或删除。", ex); }
                catch (UnauthorizedAccessException ex) { throw new SendSourceException("无法读取“" + name + "”：没有读取权限，或文件被其他程序独占打开。", ex); }
                catch (IOException ex) { throw new SendSourceException(DescribeSourceIoError(name, ex), ex); }
                using (fs)
                using (SHA256 sha = SHA256.Create())
                {
                    long length;
                    try { length = fs.Length; }
                    catch (IOException ex) { throw new SendSourceException(DescribeSourceIoError(name, ex), ex); }
                    if (length != file.Size)
                    {
                        throw new SendSourceException("“" + name + "”在开始发送前发生了变化（选择时 " + FileCollector.FormatSize(file.Size) +
                                                      "，当前 " + FileCollector.FormatSize(length) + "）。请重新发送。");
                    }
                    long remaining = file.Size;
                    while (remaining > 0)
                    {
                        ct.ThrowIfCancellationRequested();
                        int want = (int)Math.Min(buffer.Length, remaining);
                        int read;
                        try { read = await fs.ReadAsync(buffer, 0, want, ct).ConfigureAwait(false); }
                        catch (OperationCanceledException) { throw; }
                        catch (IOException ex) { throw new SendSourceException("读取“" + name + "”时出错：" + ex.Message, ex); }
                        catch (UnauthorizedAccessException ex) { throw new SendSourceException("读取“" + name + "”时被拒绝：" + ex.Message, ex); }
                        if (read <= 0)
                            throw new SendSourceException("“" + name + "”在发送途中被截断或修改，读取提前结束。请重新发送。");
                        if (framed) await Wire.WriteFrameAsync(stream, Wire.TypeData, buffer, 0, read, ct).ConfigureAwait(false);
                        else await stream.WriteAsync(buffer, 0, read, ct).ConfigureAwait(false);
                        sha.TransformBlock(buffer, 0, read, null, 0);
                        remaining -= read;
                        task.TransferredBytes += read;
                        UpdateSpeed(task, sw, ref lastBytes, ref lastTick);
                    }
                    sha.TransformFinalBlock(new byte[0], 0, 0);
                    completion.Hashes.Add(new FileDigest { Path = file.Path, Sha256 = ToHex(sha.Hash) });
                }
            }
        }

        private static string DescribeSourceIoError(string name, IOException ex)
        {
            int code = ex.HResult & 0xFFFF;
            if (code == 32 || code == 33) return "“" + name + "”正被其他程序独占打开，无法读取。请关闭该文件后重试。";
            return "无法读取“" + name + "”：" + ex.Message;
        }

        private static bool CheckSendSources(Offer offer, out string error)
        {
            error = null;
            if (offer == null || offer.Files == null || offer.Files.Count == 0) { error = "无法发送：没有可发送的文件。"; return false; }
            foreach (OfferFile file in offer.Files)
            {
                if (!CheckSendSource(file, out error)) return false;
            }
            return true;
        }

        private static bool CheckSendSource(OfferFile file, out string error)
        {
            error = null;
            string name = string.IsNullOrEmpty(file.Path) ? "文件" : file.Path;
            if (string.IsNullOrEmpty(file.LocalPath)) { error = "无法发送“" + name + "”：源文件路径无效。"; return false; }
            try
            {
                using (FileStream fs = new FileStream(file.LocalPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 4096, FileOptions.None))
                {
                    long length = fs.Length;
                    if (length != file.Size)
                    {
                        error = "无法发送“" + name + "”：文件大小已变化（选择时 " + FileCollector.FormatSize(file.Size) +
                                "，现在 " + FileCollector.FormatSize(length) + "）。请重新选择文件发送。";
                        return false;
                    }
                }
                return true;
            }
            catch (FileNotFoundException) { error = "无法发送“" + name + "”：文件不存在或已被移动。"; return false; }
            catch (DirectoryNotFoundException) { error = "无法发送“" + name + "”：文件不存在或已被移动。"; return false; }
            catch (UnauthorizedAccessException) { error = "无法发送“" + name + "”：没有读取权限。"; return false; }
            catch (IOException ex)
            {
                int code = ex.HResult & 0xFFFF;
                if (code == 32 || code == 33) error = "无法发送“" + name + "”：文件正被其他程序独占打开，请关闭该文件后重试。";
                else error = "无法发送“" + name + "”：" + ex.Message;
                return false;
            }
        }

        /// <summary>Sends an in-band abort notice with its own short timeout. Failures are swallowed (returns false).</summary>
        private static async Task<bool> TrySendAbortAsync(Stream stream, TcpClient client, AbortNotice notice)
        {
            try
            {
                using (CancellationTokenSource cts = new CancellationTokenSource(5000))
                using (cts.Token.Register(delegate { try { client.Close(); } catch { } }))
                {
                    await Wire.WriteFrameAsync(stream, Wire.TypeAbort, notice, cts.Token).ConfigureAwait(false);
                }
                return true;
            }
            catch { return false; }
        }

        private static Offer CloneOfferForRetry(Offer original, out string error)
        {
            error = null;
            Offer offer = new Offer
            {
                BatchId = Guid.NewGuid().ToString("N"),
                SenderName = original.SenderName,
                IsFolder = original.IsFolder,
                FolderName = original.FolderName,
                TotalSize = 0
            };
            foreach (OfferFile f in original.Files)
            {
                if (string.IsNullOrEmpty(f.LocalPath)) { error = "无法重试“" + f.Path + "”：源文件路径无效，请重新选择文件发送。"; return null; }
                long size = f.Size;
                try { FileInfo fi = new FileInfo(f.LocalPath); if (fi.Exists) size = fi.Length; } catch { }
                if (size > AppInfo.MaxTransferBytes) { error = "无法重试：“" + f.Path + "”已超过 1 GB 的限制，请重新选择文件发送。"; return null; }
                offer.Files.Add(new OfferFile { Path = f.Path, Size = size, LocalPath = f.LocalPath });
                offer.TotalSize += size;
            }
            if (offer.Files.Count == 0) { error = "无法重试：没有可发送的文件。"; return null; }
            if (offer.Files.Count > AppInfo.MaxFilesPerBatch || offer.TotalSize > AppInfo.MaxTransferBytes)
            {
                error = "无法重试：当前文件合计 " + FileCollector.FormatSize(offer.TotalSize) + "，超过单次 1 GB 上限，请重新选择文件发送。";
                return null;
            }
            return offer;
        }

        /// <summary>
        /// 2.0: re-sends a failed, cancelled or declined outgoing batch as a new task. Returns null when the task cannot
        /// be retried (receive task, still active, already completed, or 1.1.0 task without a stored offer).
        /// </summary>
        public Task<TransferTask> RetrySendAsync(string taskId)
        {
            if (string.IsNullOrEmpty(taskId)) return null;
            TransferTask old = null;
            lock (_taskLock) old = _tasks.FirstOrDefault(t => t.Id == taskId);
            if (old == null) return null;
            if (old.Direction != TransferDirection.Send) return null;
            if (old.Status != TransferStatus.Failed && old.Status != TransferStatus.Cancelled && old.Status != TransferStatus.Declined) return null;
            if (old.SendOffer == null) return null;

            string cloneError;
            Offer offer = CloneOfferForRetry(old.SendOffer, out cloneError);
            if (offer == null)
            {
                AppLog.Warn("send retry refused task=" + old.Id + " reason=" + cloneError);
                RaiseNotice(cloneError);
                return null;
            }
            PeerInfo peer = new PeerInfo
            {
                Id = "retry:" + old.PeerAddress + ":" + old.PeerPort.ToString(),
                Name = old.PeerName,
                Address = old.PeerAddress,
                Port = old.PeerPort,
                Manual = false,
                LastSeenUtc = DateTime.UtcNow,
                IsOnline = true
            };
            TransferTask task = CreateSendTask(peer, offer);
            task.SendOffer = offer;
            task.SendToken = old.SendToken;
            AppLog.Info("send retry newTask=" + task.Id + " previous=" + old.Id + " peer=" + old.PeerName + " endpoint=" + old.PeerAddress + ":" + old.PeerPort.ToString() + " bytes=" + offer.TotalSize);
            return SendAsync(peer, offer, task, old.SendToken);
        }

        private static async Task ConnectAsync(TcpClient client, string host, int port, int timeoutMs, CancellationToken ct)
        {
            ct.ThrowIfCancellationRequested();
            Task connect = client.ConnectAsync(host, port);
            Task delay = Task.Delay(timeoutMs, ct);
            Task done = await Task.WhenAny(connect, delay).ConfigureAwait(false);
            if (done != connect)
            {
                try { client.Close(); } catch { }
                if (ct.IsCancellationRequested) throw new OperationCanceledException(ct);
                throw new TimeoutException("连接超时。");
            }
            await connect.ConfigureAwait(false);
        }

        private static void UpdateSpeed(TransferTask task, Stopwatch sw, ref long lastBytes, ref long lastTick)
        {
            long now = sw.ElapsedMilliseconds;
            if (now - lastTick >= 250)
            {
                double seconds = (now - lastTick) / 1000.0;
                if (seconds > 0.05)
                {
                    double instant = (task.TransferredBytes - lastBytes) / seconds;
                    task.BytesPerSecond = task.BytesPerSecond <= 0 ? instant : task.BytesPerSecond * 0.6 + instant * 0.4;
                    lastBytes = task.TransferredBytes;
                    lastTick = now;
                }
            }
        }

        private static string ToHex(byte[] bytes)
        {
            StringBuilder sb = new StringBuilder(bytes.Length * 2);
            for (int i = 0; i < bytes.Length; i++) sb.Append(bytes[i].ToString("x2"));
            return sb.ToString();
        }
    }
}