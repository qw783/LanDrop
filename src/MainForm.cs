using System;
using System.Collections.Generic;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Text;
using System.IO;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace LanDrop
{
    public class SidebarPanel : Panel
    {
        public SidebarPanel()
        {
            SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw, true);
            BackColor = Theme.SideTop;
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            Graphics g = e.Graphics;
            Theme.HighQuality(g);
            int W = ClientSize.Width, H = ClientSize.Height;
            using (LinearGradientBrush lb = new LinearGradientBrush(new Rectangle(0, 0, W + 1, H + 1), Theme.SideTop, Theme.SideBottom, 66f))
                g.FillRectangle(lb, 0, 0, W, H);
            using (SolidBrush b = new SolidBrush(Color.FromArgb(10, 255, 255, 255)))
            {
                g.FillEllipse(b, S(-90), S(-100), S(270), S(270));
                g.FillEllipse(b, S(140), H - S(280), S(260), S(260));
            }

            // logo + title
            RectangleF logo = new RectangleF(S(22), S(26), S(42), S(42));
            using (LinearGradientBrush lb = new LinearGradientBrush(logo, Color.FromArgb(104, 168, 255), Color.FromArgb(47, 107, 255), 45f))
            using (GraphicsPath gp = Theme.RoundRect(logo, S(12)))
                g.FillPath(lb, gp);
            using (Font gf = new Font("Segoe UI Symbol", 15f, FontStyle.Bold))
                Theme.DrawTextCenter(g, "⇄", gf, Color.White, Rectangle.Round(logo));
            using (SolidBrush wb = new SolidBrush(Color.White))
            {
                using (StringFormat sf = new StringFormat(StringFormatFlags.NoWrap))
                {
                    sf.Trimming = StringTrimming.EllipsisCharacter;
                    sf.LineAlignment = StringAlignment.Center;
                    g.DrawString("闪传", Theme.FontTitle, wb, new RectangleF(S(76), S(20), S(150), S(36)), sf);
                    using (SolidBrush sb = new SolidBrush(Color.FromArgb(165, 255, 255, 255)))
                        g.DrawString("LanDrop · 加密快传", Theme.FontTiny, sb, new RectangleF(S(78), S(55), S(170), S(20)), sf);
                }
            }

            // device card background
            RectangleF dc = new RectangleF(S(20), S(108), S(232), S(152));
            Theme.FillRound(g, dc, S(14), Color.FromArgb(24, 255, 255, 255));
            Theme.DrawRound(g, dc, S(14), Color.FromArgb(50, 255, 255, 255), 1f);
            Theme.DrawTextEllipsis(g, "本机设备", Theme.FontTiny, Color.FromArgb(170, 255, 255, 255), new Rectangle(S(38), S(117), S(110), S(20)), StringAlignment.Near);
            using (Pen pen = new Pen(Color.FromArgb(36, 255, 255, 255))) g.DrawLine(pen, S(38), S(200), S(234), S(200));
            Theme.DrawTextEllipsis(g, "保存到", Theme.FontTiny, Color.FromArgb(150, 255, 255, 255), new Rectangle(S(38), S(204), S(110), S(18)), StringAlignment.Near);

            // steps
            int y = S(284);
            Theme.DrawTextEllipsis(g, "怎么用", Theme.FontSmallBold, Color.FromArgb(165, 255, 255, 255), new Rectangle(S(24), y, S(150), S(20)), StringAlignment.Near);
            y += S(28);
            string[] titles = { "选择设备", "对方确认", "自动校验" };
            string[] descs = { "拖入文件，或点击「发文件」", "对方在弹窗中点击「接收」", "传完自动校验，保存到文件夹" };
            for (int i = 0; i < 3; i++)
            {
                RectangleF circle = new RectangleF(S(24), y, S(22), S(22));
                using (SolidBrush cb = new SolidBrush(Color.FromArgb(30, 255, 255, 255))) g.FillEllipse(cb, circle);
                using (Pen cp = new Pen(Color.FromArgb(70, 255, 255, 255))) g.DrawEllipse(cp, circle);
                Theme.DrawTextCenter(g, (i + 1).ToString(), Theme.FontTiny, Color.White, Rectangle.Round(circle));
                Theme.DrawTextEllipsis(g, titles[i], Theme.FontSmallBold, Color.White, new Rectangle(S(54), y - S(2), S(190), S(20)), StringAlignment.Near);
                using (SolidBrush db = new SolidBrush(Color.FromArgb(160, 255, 255, 255)))
                using (StringFormat sf = new StringFormat(StringFormatFlags.NoWrap))
                {
                    sf.Trimming = StringTrimming.EllipsisCharacter;
                    sf.LineAlignment = StringAlignment.Center;
                    g.DrawString(descs[i], Theme.FontTiny, db, new RectangleF(S(54), y + S(16), S(198), S(18)), sf);
                }
                y += S(46);
            }

            // limit card
            RectangleF lc = new RectangleF(S(20), H - S(226), S(232), S(62));
            Theme.FillRound(g, lc, S(12), Color.FromArgb(26, 120, 170, 255));
            Theme.DrawRound(g, lc, S(12), Color.FromArgb(64, 130, 180, 255), 1f);
            Theme.DrawTextEllipsis(g, "单次最大 1 GB", Theme.FontSmallBold, Color.White, new Rectangle(S(38), H - S(217), S(196), S(20)), StringAlignment.Near);
            Theme.DrawTextEllipsis(g, "传输全程 TLS 加密，接收前需对方确认", Theme.FontTiny, Color.FromArgb(170, 255, 255, 255), new Rectangle(S(38), H - S(197), S(204), S(18)), StringAlignment.Near);
        }

        private static int S(int v) { return Theme.S(v); }
    }

    public partial class MainForm : Form
    {
        private readonly LanDropService _service;
        private readonly AppConfig _config;
        private readonly RemoteAccessManager _remote;
        private readonly int _sidebarW;

        private SidebarPanel _sidebar;
        private Label _nameLabel, _ipLabel, _saveLabel, _fwHint, _verLabel;
        private FlatButton _renameBtn, _changeDirBtn, _fwBtn, _logBtn;

        private Label _titleLbl, _subLbl, _taskHeaderLbl, _taskCountLbl, _emptyTasks;
        private FlatButton _manualBtn, _remoteBtn;
        private FlowLayoutPanel _devicePanel;
        private Panel _emptyPanel;
        private Panel _taskScroll, _taskInner;
        private Label _toast;

        private readonly Dictionary<string, TaskRow> _rows = new Dictionary<string, TaskRow>();
        private readonly List<TaskRow> _rowOrder = new List<TaskRow>();
        private Timer _tick, _toastTimer;
        private int _layoutTick;

        public MainForm(LanDropService service, AppConfig config)
        {
            _service = service;
            _config = config;
            _remote = new RemoteAccessManager();
            _sidebarW = Theme.S(272);

            Text = "闪传 LanDrop";
            Font = Theme.FontBody;
            BackColor = Theme.Bg;
            ForeColor = Theme.TextPrimary;
            AutoScaleMode = AutoScaleMode.None;
            StartPosition = FormStartPosition.CenterScreen;
            ClientSize = new Size(Theme.S(1120), Theme.S(720));
            MinimumSize = new Size(Theme.S(940), Theme.S(640));
            DoubleBuffered = true;
            KeyPreview = true;
            try { Icon = Icon.ExtractAssociatedIcon(Application.ExecutablePath); } catch { }

            BuildUi();
            WireService();
            LayoutAll();

            _tick = new Timer();
            _tick.Interval = 140;
            _tick.Tick += delegate { OnTick(); };
            _tick.Start();

            _toastTimer = new Timer();
            _toastTimer.Interval = 4500;
            _toastTimer.Tick += delegate { _toastTimer.Stop(); _toast.Visible = false; };
        }

        // ------------------------------------------------------------------ building

        private Label MakeLabel(Control parent, string text, Font font, Color color, int x, int y, int w, int h, ContentAlignment align)
        {
            Label l = new Label();
            l.Text = text;
            l.Font = font;
            l.ForeColor = color;
            l.BackColor = Color.Transparent;
            l.AutoSize = false;
            l.AutoEllipsis = true;
            l.Location = new Point(x, y);
            l.Size = new Size(w, h);
            l.TextAlign = align;
            l.UseMnemonic = false;
            parent.Controls.Add(l);
            return l;
        }

        private void BuildUi()
        {

            // ---------------- sidebar
            _sidebar = new SidebarPanel();
            _sidebar.SetBounds(0, 0, _sidebarW, ClientSize.Height);
            Controls.Add(_sidebar);

            _renameBtn = new FlatButton("重命名", FlatButtonStyle.Side, 66, 26);
            _renameBtn.Font = Theme.FontTiny;
            _renameBtn.Location = new Point(S(166), S(114));
            _renameBtn.Click += delegate { OnRenameClick(); };
            _sidebar.Controls.Add(_renameBtn);

            _nameLabel = MakeLabel(_sidebar, "", Theme.FontH2, Color.White, S(38), S(140), S(196), S(28), ContentAlignment.MiddleLeft);
            _ipLabel = MakeLabel(_sidebar, "", Theme.FontTiny, Color.FromArgb(200, 255, 255, 255), S(38), S(168), S(200), S(20), ContentAlignment.MiddleLeft);
            _saveLabel = MakeLabel(_sidebar, "", Theme.FontTiny, Color.FromArgb(210, 255, 255, 255), S(38), S(221), S(144), S(18), ContentAlignment.MiddleLeft);

            _changeDirBtn = new FlatButton("更改", FlatButtonStyle.Side, 50, 24);
            _changeDirBtn.Font = Theme.FontTiny;
            _changeDirBtn.Location = new Point(S(184), S(218));
            _changeDirBtn.Click += delegate { OnChangeDirClick(); };
            _sidebar.Controls.Add(_changeDirBtn);

            _fwBtn = new FlatButton("放行 Windows 防火墙", FlatButtonStyle.Side, 232, 38);
            _fwBtn.Font = Theme.FontSmallBold;
            _fwBtn.Click += delegate { OnFirewallClick(); };
            _sidebar.Controls.Add(_fwBtn);

            _fwHint = MakeLabel(_sidebar, "若其他电脑找不到本机或无法连接，请点击上方按钮并允许管理员权限。", Theme.FontTiny, Color.FromArgb(150, 255, 255, 255), S(24), 0, S(228), S(38), ContentAlignment.TopLeft);

            _logBtn = new FlatButton("打开日志", FlatButtonStyle.Side, 232, 28);
            _logBtn.Font = Theme.FontTiny;
            _logBtn.Click += delegate { OpenLogFile(); };
            _sidebar.Controls.Add(_logBtn);
            _verLabel = MakeLabel(_sidebar, "闪传 " + AppInfo.Version + " · 局域网与外网加密传输", Theme.FontTiny, Color.FromArgb(110, 255, 255, 255), 0, 0, _sidebarW, S(18), ContentAlignment.MiddleCenter);

            // ---------------- right side header
            _titleLbl = MakeLabel(this, "附近设备", Theme.FontBig, Theme.TextPrimary, 0, 0, S(300), S(34), ContentAlignment.MiddleLeft);
            _subLbl = MakeLabel(this, "同一局域网内的电脑会自动出现在这里；外网设备需对方开启「外网访问」后手动连接。", Theme.FontSmall, Theme.TextSecondary, 0, 0, S(500), S(22), ContentAlignment.MiddleLeft);

            _remoteBtn = new FlatButton("外网访问", FlatButtonStyle.Outline, 118, 36);
            _remoteBtn.Click += delegate { OnRemoteAccessClick(); };
            Controls.Add(_remoteBtn);

            _manualBtn = new FlatButton("＋ 手动连接", FlatButtonStyle.Outline, 118, 36);
            _manualBtn.Click += delegate { OnManualConnectClick(); };
            Controls.Add(_manualBtn);

            // ---------------- devices
            _devicePanel = new FlowLayoutPanel();
            _devicePanel.BackColor = Theme.Bg;
            _devicePanel.WrapContents = true;
            _devicePanel.AutoScroll = true;
            _devicePanel.FlowDirection = FlowDirection.LeftToRight;
            _devicePanel.Padding = new Padding(0);
            _devicePanel.Margin = new Padding(0);
            Controls.Add(_devicePanel);

            _emptyPanel = new Panel();
            _emptyPanel.BackColor = Theme.Bg;
            _emptyPanel.Paint += OnEmptyPanelPaint;
            _emptyPanel.Resize += delegate { _emptyPanel.Invalidate(); };
            Controls.Add(_emptyPanel);

            // ---------------- tasks
            _taskHeaderLbl = MakeLabel(this, "传输记录", Theme.FontH2, Theme.TextPrimary, 0, 0, S(200), S(26), ContentAlignment.MiddleLeft);
            _taskCountLbl = MakeLabel(this, "", Theme.FontSmall, Theme.TextMuted, 0, 0, S(300), S(22), ContentAlignment.MiddleLeft);

            _taskScroll = new Panel();
            _taskScroll.BackColor = Theme.Bg;
            _taskScroll.AutoScroll = true;
            _taskScroll.Resize += delegate { LayoutRows(); };
            Controls.Add(_taskScroll);

            _taskInner = new Panel();
            _taskInner.BackColor = Theme.Bg;
            _taskScroll.Controls.Add(_taskInner);

            _emptyTasks = new Label();
            _emptyTasks.Text = "还没有传输记录\r\n拖拽文件到设备卡片，或点击「发文件」开始发送；收到文件时会弹出确认窗口。";
            _emptyTasks.Font = Theme.FontSmall;
            _emptyTasks.ForeColor = Theme.TextSecondary;
            _emptyTasks.BackColor = Color.Transparent;
            _emptyTasks.AutoSize = false;
            _emptyTasks.TextAlign = ContentAlignment.MiddleCenter;
            _taskScroll.Controls.Add(_emptyTasks);

            _toast = new Label();
            _toast.Visible = false;
            _toast.AutoSize = false;
            _toast.BackColor = Color.FromArgb(31, 42, 68);
            _toast.ForeColor = Color.White;
            _toast.Font = Theme.FontSmallBold;
            _toast.TextAlign = ContentAlignment.MiddleCenter;
            _toast.Padding = new Padding(S(14), 0, S(14), 0);
            Controls.Add(_toast);
            _toast.BringToFront();
        }

        private static int S(int v) { return Theme.S(v); }

        // ------------------------------------------------------------------ layout

        private void LayoutAll()
        {
            if (_sidebar == null) return;
            _sidebar.SetBounds(0, 0, _sidebarW, ClientSize.Height);
            int sh = _sidebar.ClientSize.Height;
            _fwBtn.Location = new Point(S(20), sh - S(150));
            _fwHint.Location = new Point(S(26), sh - S(106));
            _logBtn.Location = new Point(S(20), sh - S(60));
            _verLabel.Location = new Point(0, sh - S(24));
            _sidebar.Invalidate();
            LayoutRight();
        }

        private void LayoutRight()
        {
            if (_taskScroll == null) return;
            int x = _sidebarW + S(28);
            int w = Math.Max(S(420), ClientSize.Width - x - S(28));
            _titleLbl.SetBounds(x, S(22), S(240), S(34));
            _subLbl.SetBounds(x + 2, S(58), w - S(270), S(22));
            _manualBtn.Location = new Point(ClientSize.Width - S(28) - _manualBtn.Width, S(24));
            _remoteBtn.Location = new Point(_manualBtn.Left - S(10) - _remoteBtn.Width, S(24));

            int devY = S(94), devH = S(258);
            _devicePanel.SetBounds(x, devY, w, devH);
            _emptyPanel.SetBounds(x, devY, w, S(200));

            int ty = devY + devH + S(6);
            _taskHeaderLbl.Location = new Point(x, ty);
            using (Graphics g = CreateGraphics())
            {
                int tw = TextRenderer.MeasureText(g, _taskHeaderLbl.Text, _taskHeaderLbl.Font).Width;
                _taskCountLbl.Location = new Point(x + tw + S(6), ty + S(4));
            }
            int listY = ty + S(32);
            int listH = Math.Max(S(90), ClientSize.Height - listY - S(18));
            _taskScroll.SetBounds(x, listY, w, listH);
            _emptyTasks.SetBounds(S(0), S(34), Math.Max(S(200), _taskScroll.ClientSize.Width - S(18)), S(70));
            LayoutRows();
            PositionToast();
        }

        private void LayoutRows()
        {
            if (_taskScroll == null || _taskInner == null) return;
            int w = _taskScroll.ClientSize.Width;
            if (w < S(200)) w = Math.Max(S(200), _taskScroll.Width);
            int y = 0;
            int gap = S(10);
            _taskInner.SuspendLayout();
            for (int i = 0; i < _rowOrder.Count; i++)
            {
                TaskRow row = _rowOrder[i];
                row.SetBounds(0, y, w, row.Height);
                y += row.Height + gap;
            }
            _taskInner.ResumeLayout();
            _taskInner.Location = new Point(0, _taskScroll.AutoScrollPosition.Y);
            _taskInner.Size = new Size(w, Math.Max(1, y));
            _taskScroll.AutoScrollMinSize = new Size(0, y);

            bool hasRows = _rowOrder.Count > 0;
            _taskInner.Visible = hasRows;
            _emptyTasks.Visible = !hasRows;
            _emptyTasks.SetBounds(S(0), S(34), w, S(70));
            _taskCountLbl.Text = hasRows ? "共 " + _rowOrder.Count + " 条" : "";
        }

        private void PositionToast()
        {
            if (_toast == null) return;
            int w = _toast.Width, h = _toast.Height;
            int left = _sidebarW, right = ClientSize.Width;
            _toast.Location = new Point(left + Math.Max(8, (right - left - w) / 2), ClientSize.Height - h - S(22));
        }

        private void RefreshTaskHeaderCount()
        {
            if (_taskCountLbl == null) return;
            _taskCountLbl.Text = _rowOrder.Count > 0 ? "共 " + _rowOrder.Count + " 条" : "";
            using (Graphics g = CreateGraphics())
            {
                int tw = TextRenderer.MeasureText(g, _taskHeaderLbl.Text, _taskHeaderLbl.Font).Width;
                _taskCountLbl.Location = new Point(_taskHeaderLbl.Left + tw + S(6), _taskHeaderLbl.Top + S(4));
            }
        }

        protected override void OnResize(EventArgs e)
        {
            base.OnResize(e);
            if (_layoutTick == 0) { _layoutTick = 1; }
            LayoutAll();
        }

        protected override void OnShown(EventArgs e)
        {
            base.OnShown(e);
            UpdateSidebarInfo();
            RebuildPeers();
        }

        // ------------------------------------------------------------------ empty state paint

        private void OnEmptyPanelPaint(object sender, PaintEventArgs e)
        {
            Graphics g = e.Graphics;
            Theme.HighQuality(g);
            RectangleF r = new RectangleF(0.5f, 0.5f, _emptyPanel.Width - 1.5f, _emptyPanel.Height - 1.5f);
            Theme.FillRound(g, r, S(16), Color.FromArgb(250, 251, 254));
            using (GraphicsPath p = Theme.RoundRect(new RectangleF(1f, 1f, _emptyPanel.Width - 2.5f, _emptyPanel.Height - 2.5f), S(16)))
            using (Pen pen = new Pen(Color.FromArgb(196, 207, 228), 1.2f))
            {
                pen.DashStyle = DashStyle.Dash;
                pen.DashPattern = new float[] { 5f, 4f };
                g.DrawPath(pen, p);
            }
            int cx = _emptyPanel.Width / 2;
            RectangleF ic = new RectangleF(cx - S(28), S(30), S(56), S(56));
            using (SolidBrush b = new SolidBrush(Theme.AccentSoft)) g.FillEllipse(b, ic);
            using (Font gf = new Font("Segoe UI Symbol", 16f, FontStyle.Bold))
                Theme.DrawTextCenter(g, "⇅", gf, Theme.Accent, Rectangle.Round(ic));
            Theme.DrawTextCenter(g, "正在搜索同一网络中的设备…", Theme.FontH3, Theme.TextPrimary, new Rectangle(0, S(96), _emptyPanel.Width, S(24)));
            using (SolidBrush b = new SolidBrush(Theme.TextSecondary))
            using (StringFormat sf = new StringFormat())
            {
                sf.Alignment = StringAlignment.Center;
                sf.LineAlignment = StringAlignment.Near;
                g.DrawString("请确认对方电脑已打开闪传，并连接同一个 Wi-Fi 或局域网。\r\n找不到时点右上角「＋ 手动连接」输入对方 IP；外网设备需对方先开启「外网访问」。", Theme.FontSmall, b, new RectangleF(0, S(124), _emptyPanel.Width, S(54)), sf);
            }
        }

        // ------------------------------------------------------------------ timer / toast

        private void OnTick()
        {
            for (int i = 0; i < _rowOrder.Count; i++)
            {
                TaskRow row = _rowOrder[i];
                if (row.Task.IsActive) row.Sync();
            }
        }

        public void ShowToast(string message)
        {
            if (string.IsNullOrEmpty(message)) return;
            if (InvokeRequired) { PostToUi(delegate { ShowToast(message); }); return; }
            using (Graphics g = CreateGraphics())
            {
                Size sz = TextRenderer.MeasureText(g, message, _toast.Font);
                int maxW = Math.Max(S(260), ClientSize.Width - _sidebarW - S(80));
                int w = Math.Min(maxW, sz.Width + S(36));
                int h = S(38);
                _toast.Size = new Size(w, h);
            }
            _toast.Text = message;
            _toast.Visible = true;
            _toast.BringToFront();
            PositionToast();
            _toastTimer.Stop();
            _toastTimer.Start();
        }

        private void PostToUi(Action action)
        {
            if (IsDisposed || Disposing) return;
            try
            {
                if (!IsHandleCreated) return;
                if (InvokeRequired) BeginInvoke(action);
                else action();
            }
            catch (ObjectDisposedException) { }
            catch (InvalidOperationException) { }
        }

        protected override void OnFormClosed(FormClosedEventArgs e)
        {
            try { _tick.Stop(); _tick.Dispose(); } catch { }
            try { _toastTimer.Stop(); _toastTimer.Dispose(); } catch { }
            base.OnFormClosed(e);
        }
    }
}