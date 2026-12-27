using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Net;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace LanDrop
{
    public partial class MainForm
    {
        private ToolTip _tips;
        private string _lastSendDir;
        private readonly HashSet<string> _retriedTasks = new HashSet<string>();

        // ------------------------------------------------------------------ service wiring

        private void WireService()
        {
            _service.PeersChanged += delegate { PostToUi(delegate { RebuildPeers(); }); };
            _service.TaskAdded += delegate(TransferTask t) { PostToUi(delegate { AddTaskRow(t); }); };
            _service.TaskChanged += delegate(TransferTask t) { PostToUi(delegate { UpdateTaskRow(t); }); };
            _service.Notice += delegate(string msg) { PostToUi(delegate { ShowToast(msg); }); };

            _service.IncomingOfferHandler = delegate(IncomingOffer incoming)
            {
                TaskCompletionSource<IncomingDecision> tcs = new TaskCompletionSource<IncomingDecision>();
                try
                {
                    PostToUi(delegate { HandleIncomingOfferOnUi(incoming, tcs); });
                }
                catch
                {
                    tcs.TrySetResult(new IncomingDecision { Accept = false, Reason = "接收方当前无法确认接收。" });
                }
                return tcs.Task;
            };
        }

        private void HandleIncomingOfferOnUi(IncomingOffer incoming, TaskCompletionSource<IncomingDecision> tcs)
        {
            try
            {
                if (IsDisposed || Disposing)
                {
                    tcs.TrySetResult(new IncomingDecision { Accept = false, Reason = "接收方正在关闭程序。" });
                    return;
                }
                if (WindowState == FormWindowState.Minimized) WindowState = FormWindowState.Normal;
                IWin32Window owner = IncomingDialog.Active != null ? (IWin32Window)IncomingDialog.Active : (Visible ? (IWin32Window)this : null);
                IncomingDecision decision;
                using (IncomingDialog dlg = new IncomingDialog(incoming, _config.DownloadDir))
                {
                    dlg.ShowDialog(owner);
                    decision = dlg.Decision ?? new IncomingDecision { Accept = false, Reason = "对方取消了接收。" };
                }
                if (decision.Accept && !string.IsNullOrWhiteSpace(decision.DownloadDir))
                {
                    string newDir = decision.DownloadDir;
                    if (!string.Equals(newDir, _config.DownloadDir, StringComparison.OrdinalIgnoreCase))
                    {
                        _config.DownloadDir = newDir;
                        _config.Save();
                        UpdateSidebarInfo();
                    }
                }
                tcs.TrySetResult(decision);
            }
            catch (Exception ex)
            {
                tcs.TrySetResult(new IncomingDecision { Accept = false, Reason = "接收方出错：" + ex.Message });
            }
        }

        private void UpdateSidebarInfo()
        {
            if (_tips == null) _tips = new ToolTip();
            _nameLabel.Text = _config.DeviceName;
            _nameLabel.Font = _config.DeviceName.Length > 11 ? Theme.FontH3 : Theme.FontH2;
            List<string> ips = _service.GetLocalAddresses();
            string ipText = ips.Count > 0 ? ips[0] + (ips.Count > 1 ? " 等 " + ips.Count + " 个地址" : "") : "127.0.0.1";
            _ipLabel.Text = "IP " + ipText + ( _service.TransferPort > 0 ? " · 端口 " + _service.TransferPort : "");
            _saveLabel.Text = Theme.ShortenPath(_config.DownloadDir, 18);
            _tips.SetToolTip(_nameLabel, "本机名称：" + _config.DeviceName);
            _tips.SetToolTip(_ipLabel, string.Join("  ", ips.ToArray()) + (_service.TransferPort > 0 ? "  端口 " + _service.TransferPort : ""));
            _tips.SetToolTip(_saveLabel, _config.DownloadDir);
            _tips.SetToolTip(_fwHint, "点击上方按钮后，Windows 会请求管理员权限，并为 LanDrop.exe 添加入站放行规则（专用/公用网络）。");
            _tips.SetToolTip(_remoteBtn, "开启后，不在同一局域网的电脑可凭访问口令向本机发送文件；程序会尝试通过 UPnP 自动在路由器上建立端口映射。");
            if (!_service.DiscoveryAvailable) _subLbl.Text = "自动发现不可用（端口可能被占用）；仍可通过右上角「＋ 手动连接」输入对方 IP。";
        }

        // ------------------------------------------------------------------ peers

        private void RebuildPeers()
        {
            if (IsDisposed) return;
            List<PeerInfo> peers = _service.GetPeers();
            _devicePanel.SuspendLayout();
            List<Control> old = new List<Control>();
            foreach (Control c in _devicePanel.Controls) old.Add(c);
            _devicePanel.Controls.Clear();
            foreach (Control c in old) { try { c.Dispose(); } catch { } }
            foreach (PeerInfo p in peers)
            {
                PeerInfo peer = p;
                DeviceCard card = new DeviceCard(peer);
                card.Margin = new Padding(0, 0, S(16), S(12));
                card.SendFilesRequested += delegate(PeerInfo pi) { ChooseAndSendFiles(pi); };
                card.SendFolderRequested += delegate(PeerInfo pi) { ChooseAndSendFolder(pi); };
                card.RemoveRequested += delegate(PeerInfo pi) { _service.RemoveManualPeer(pi.Id); };
                card.FilesDropped += delegate(PeerInfo pi, string[] paths) { SendPaths(pi, paths); };
                _devicePanel.Controls.Add(card);
            }
            _devicePanel.ResumeLayout();
            bool empty = peers.Count == 0;
            _devicePanel.Visible = !empty;
            _emptyPanel.Visible = empty;
        }

        private void ChooseAndSendFiles(PeerInfo peer)
        {
            using (OpenFileDialog ofd = new OpenFileDialog())
            {
                ofd.Title = "选择要发送给「" + peer.Name + "」的文件（可多选，单次合计不超过 1 GB）";
                ofd.Multiselect = true;
                ofd.CheckFileExists = true;
                ofd.Filter = "所有文件 (*.*)|*.*";
                try
                {
                    string dir = !string.IsNullOrEmpty(_lastSendDir) && Directory.Exists(_lastSendDir) ? _lastSendDir : Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory);
                    if (!string.IsNullOrEmpty(dir)) ofd.InitialDirectory = dir;
                }
                catch { }
                if (ofd.ShowDialog(this) != DialogResult.OK) return;
                try { _lastSendDir = Path.GetDirectoryName(ofd.FileNames[0]); } catch { }
                SendPaths(peer, ofd.FileNames);
            }
        }

        private void ChooseAndSendFolder(PeerInfo peer)
        {
            using (FolderBrowserDialog fbd = new FolderBrowserDialog())
            {
                fbd.Description = "选择要发送给「" + peer.Name + "」的文件夹（整个文件夹，合计不超过 1 GB）";
                fbd.ShowNewFolderButton = false;
                try { if (!string.IsNullOrEmpty(_lastSendDir) && Directory.Exists(_lastSendDir)) fbd.SelectedPath = _lastSendDir; } catch { }
                if (fbd.ShowDialog(this) != DialogResult.OK) return;
                if (string.IsNullOrEmpty(fbd.SelectedPath)) return;
                try { _lastSendDir = Path.GetDirectoryName(fbd.SelectedPath); } catch { }
                SendPaths(peer, new string[] { fbd.SelectedPath });
            }
        }

        private void SendPaths(PeerInfo peer, string[] paths)
        {
            if (paths == null || paths.Length == 0) return;
            Offer offer;
            try
            {
                offer = FileCollector.BuildOffer(paths, _config.DeviceName);
            }
            catch (OfferException ex)
            {
                MessageBox.Show(this, ex.Message, "无法发送", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }
            catch (Exception ex)
            {
                MessageBox.Show(this, "读取文件时出错：" + ex.Message, "无法发送", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }
            string accessToken = null;
            if (RemoteSecurity.IsRemoteHost(peer.Address))
            {
                // Targets outside the local network must present the receiver's access password.
                string token = InputDialog.Ask(this, "输入访问口令",
                    "「" + peer.Name + "」不在同一局域网内，需要对方电脑上显示的访问口令（10 位字母数字，可带连字符）。连续输错 5 次会暂时锁定本机 IP 10 分钟。",
                    "访问口令", "", 32, delegate(string v)
                {
                    if (string.IsNullOrWhiteSpace(RemoteSecurity.CleanPassword(v))) return "请输入对方电脑上显示的访问口令。";
                    return null;
                }, true);
                if (token == null) return;
                accessToken = token;
            }
            TransferTask task = _service.CreateSendTask(peer, offer);
            Task ignored = _service.SendAsync(peer, offer, task, accessToken);
            GC.KeepAlive(ignored);
        }

        // ------------------------------------------------------------------ remote access

        private string PickLocalIpForUpnp()
        {
            // Prefer a private LAN IPv4 address; GetLocalAddresses already skips loopback/APIPA when possible.
            string fallback = null;
            foreach (string s in _service.GetLocalAddresses())
            {
                IPAddress addr;
                if (!IPAddress.TryParse(s, out addr) || addr.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork) continue;
                if (IPAddress.IsLoopback(addr)) continue;
                if (RemoteSecurity.IsPrivateAddress(addr)) return s;
                if (fallback == null) fallback = s;
            }
            return fallback;
        }

        private void OnRemoteAccessClick()
        {
            string localIp = PickLocalIpForUpnp();
            if (localIp == null)
            {
                ShowToast("未检测到可用的局域网地址，请先连接网络后再开启外网访问。");
                return;
            }
            using (RemoteAccessDialog dlg = new RemoteAccessDialog(_config, _remote, _service.TransferPort, localIp))
            {
                dlg.ShowDialog(this);
            }
        }

        // ------------------------------------------------------------------ tasks

        private void AddTaskRow(TransferTask t)
        {
            if (IsDisposed) return;
            if (_rows.ContainsKey(t.Id)) { UpdateTaskRow(t); return; }
            TaskRow row = new TaskRow(t);
            row.CancelRequested += delegate(TransferTask task) { _service.CancelTask(task.Id); };
            row.OpenRequested += delegate(TransferTask task) { OpenSavedFolder(task); };
            row.RetryRequested += delegate(TransferTask task) { RetryTask(task); };
            _rows[t.Id] = row;
            _rowOrder.Insert(0, row);
            _taskInner.Controls.Add(row);
            while (_rowOrder.Count > 60)
            {
                TaskRow last = _rowOrder[_rowOrder.Count - 1];
                _rowOrder.RemoveAt(_rowOrder.Count - 1);
                _rows.Remove(last.Task.Id);
                _taskInner.Controls.Remove(last);
                last.Dispose();
            }
            LayoutRows();
            row.Sync();
            RefreshTaskHeaderCount();
        }

        private void UpdateTaskRow(TransferTask t)
        {
            if (t == null || IsDisposed) return;
            TaskRow row;
            if (!_rows.TryGetValue(t.Id, out row)) { AddTaskRow(t); return; }
            row.Sync();
        }

        /// <summary>2.0: one-click retry for failed / cancelled / declined outgoing batches. Each row can be retried once.</summary>
        private void RetryTask(TransferTask task)
        {
            if (task == null || IsDisposed) return;
            if (_retriedTasks.Contains(task.Id))
            {
                ShowToast("该任务已经重试过，请在传输记录中查看新任务。");
                return;
            }
            Task<TransferTask> retry = null;
            try { retry = _service.RetrySendAsync(task.Id); }
            catch (Exception ex)
            {
                AppLog.Error("retry click failed task=" + task.Id, ex);
                ShowToast("无法重试：" + ex.Message);
                return;
            }
            if (retry == null)
            {
                // Either the row is no longer retryable, or RetrySendAsync already raised a specific Notice (shown as a toast).
                UpdateTaskRow(task);
                return;
            }
            _retriedTasks.Add(task.Id);
            TaskRow row;
            if (_rows.TryGetValue(task.Id, out row)) { row.RetryConsumed = true; row.Sync(); }
            GC.KeepAlive(retry);
        }

        private void OpenLogFile()
        {
            try
            {
                string path = AppLog.LogFilePath;
                if (string.IsNullOrEmpty(path) || !File.Exists(path))
                {
                    ShowToast("暂无日志文件：开始传输或重新启动程序后会自动生成。");
                    return;
                }
                AppLog.Info("user opened log from sidebar");
                Process.Start(new ProcessStartInfo(path) { UseShellExecute = true });
            }
            catch (Exception ex)
            {
                AppLog.Error("open log file failed", ex);
                ShowToast("无法打开日志文件：" + ex.Message);
            }
        }

        private void OpenSavedFolder(TransferTask task)
        {
            try
            {
                string dir = task.SavedTo;
                if (string.IsNullOrEmpty(dir)) return;
                if (!LocalPathSafety.IsSafeLocalPath(dir))
                {
                    AppLog.Warn("refused to open unsafe path from task=" + task.Id);
                    ShowToast("保存位置无效，已拒绝打开。");
                    return;
                }
                if (Directory.Exists(dir)) Process.Start("explorer.exe", "\"" + dir + "\"");
                else if (File.Exists(dir)) Process.Start("explorer.exe", "/select,\"" + dir + "\"");
                else ShowToast("保存位置已不存在：" + dir);
            }
            catch (Exception ex) { ShowToast("无法打开文件夹：" + ex.Message); }
        }

        // ------------------------------------------------------------------ sidebar actions

        private void OnRenameClick()
        {
            string name = InputDialog.Ask(this, "重命名本机", "其他电脑会在「附近设备」里看到这个名称。", "本机名称", _config.DeviceName, 24, delegate(string v)
            {
                if (string.IsNullOrWhiteSpace(v)) return "名称不能为空。";
                if (v.Trim().Length > 24) return "名称最多 24 个字符。";
                return null;
            });
            if (name == null) return;
            _config.DeviceName = AppConfig.SanitizeDeviceName(name);
            _config.Save();
            UpdateSidebarInfo();
            ShowToast("已重命名为「" + _config.DeviceName + "」");
        }

        private void OnChangeDirClick()
        {
            using (FolderBrowserDialog fbd = new FolderBrowserDialog())
            {
                fbd.Description = "选择接收文件的默认保存位置";
                fbd.ShowNewFolderButton = true;
                try { if (Directory.Exists(_config.DownloadDir)) fbd.SelectedPath = _config.DownloadDir; } catch { }
                if (fbd.ShowDialog(this) != DialogResult.OK) return;
                if (string.IsNullOrWhiteSpace(fbd.SelectedPath)) return;
                _config.DownloadDir = fbd.SelectedPath;
                _config.Save();
                UpdateSidebarInfo();
                ShowToast("默认保存位置已更改为：" + _config.DownloadDir);
            }
        }

        private void OnManualConnectClick()
        {
            string text = InputDialog.Ask(this, "手动连接", "输入对方电脑「外网访问」或左侧「本机设备」中显示的地址，可带端口（默认 45821）。支持局域网 IP、IPv6（如 [2408:…]:45821）和域名；连接外网设备时对方需已开启「外网访问」，发送时会要求输入访问口令。", "对方地址", "", 128, delegate(string v)
            {
                string addr; int port;
                if (!PeerAddress.TryParse(v, out addr, out port)) return "地址格式不正确。示例：192.168.1.20、192.168.1.20:45821、[2408:8207::1]:45821 或 example.com。";
                return null;
            });
            if (text == null) return;
            string err;
            if (!_service.AddManualPeer(text, out err))
            {
                if (!string.IsNullOrEmpty(err)) ShowToast(err);
                return;
            }
            ShowToast("已添加手动设备，现在可以向它发送文件了。");
        }

        private void OnFirewallClick()
        {
            string exe = Application.ExecutablePath;
            if (exe.IndexOf('"') >= 0)
            {
                ShowToast("程序路径包含特殊字符，无法自动添加防火墙规则。");
                return;
            }
            try
            {
                string args = "/c \"netsh advfirewall firewall delete rule name=LanDrop >nul 2>&1 & netsh advfirewall firewall add rule name=LanDrop dir=in action=allow program=\"" + exe + "\" enable=yes profile=any\"";
                ProcessStartInfo psi = new ProcessStartInfo("cmd.exe", args);
                psi.UseShellExecute = true;
                psi.Verb = "runas";
                psi.WindowStyle = ProcessWindowStyle.Hidden;
                using (Process p = Process.Start(psi))
                {
                    if (p == null) { AppLog.Warn("firewall rule: could not start elevated process"); ShowToast("未能启动管理员进程，防火墙规则未添加。"); return; }
                    bool exited = p.WaitForExit(20000);
                    if (exited && p.ExitCode == 0)
                    {
                        AppLog.Info("firewall rule added");
                        ShowToast("已放行 Windows 防火墙：其他电脑现在可以连接本机。");
                    }
                    else
                    {
                        AppLog.Warn("firewall rule failed exited=" + exited + " code=" + (exited ? p.ExitCode : -1));
                        ShowToast("防火墙规则未添加成功，请检查系统提示后重试。");
                    }
                }
            }
            catch (Win32Exception ex)
            {
                AppLog.Warn("firewall rule: elevation cancelled or denied (" + ex.NativeErrorCode + ")");
                ShowToast("未获得管理员权限，未添加防火墙规则。");
            }
            catch (Exception ex)
            {
                AppLog.Error("firewall rule failure", ex);
                ShowToast("无法添加防火墙规则：" + ex.Message);
            }
        }

        protected override void OnFormClosing(FormClosingEventArgs e)
        {
            int active = 0;
            foreach (TransferTask t in _service.GetTasks()) { if (t.IsActive) active++; }
            if (active > 0)
            {
                DialogResult r = MessageBox.Show(this, "还有 " + active + " 个传输正在进行，退出会中断它们，并且未完成的文件不会保留。\r\n\r\n确定要退出吗？", "闪传", MessageBoxButtons.YesNo, MessageBoxIcon.Question, MessageBoxDefaultButton.Button2);
                if (r != DialogResult.Yes) { e.Cancel = true; return; }
            }
            try
            {
                // Clearing the UPnP mapping talks to the router over HTTP (blocking); bound the wait so exit never hangs.
                Task cleanup = Task.Run(delegate { try { _remote.Disable(); } catch { } });
                cleanup.Wait(6000);
            }
            catch { }
            try { _service.Stop(); } catch { }
            base.OnFormClosing(e);
        }
    }
}