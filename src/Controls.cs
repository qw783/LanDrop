using System;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Text;
using System.IO;
using System.Windows.Forms;

namespace LanDrop
{
    public enum FlatButtonStyle { Primary, Outline, Soft, Side, Link, DangerSoft }

    public class FlatButton : Control
    {
        private readonly FlatButtonStyle _style;
        private bool _hover, _down;
        public int Radius = 8;

        public FlatButton(string text, FlatButtonStyle style, int width, int height)
        {
            Text = text;
            _style = style;
            SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw | ControlStyles.SupportsTransparentBackColor, true);
            BackColor = Color.Transparent;
            Font = Theme.FontSmallBold;
            Cursor = Cursors.Hand;
            TabStop = false;
            Radius = Theme.S(8);
            Size = new Size(Theme.S(width), Theme.S(height));
        }

        public void SetText(string text)
        {
            if (Text == text) return;
            Text = text;
            Invalidate();
        }

        protected override void OnEnabledChanged(EventArgs e) { base.OnEnabledChanged(e); Invalidate(); }
        protected override void OnMouseEnter(EventArgs e) { base.OnMouseEnter(e); _hover = true; Invalidate(); }
        protected override void OnMouseLeave(EventArgs e) { base.OnMouseLeave(e); _hover = false; _down = false; Invalidate(); }
        protected override void OnMouseDown(MouseEventArgs e)
        {
            base.OnMouseDown(e);
            if (e.Button == MouseButtons.Left) { _down = true; Invalidate(); }
            Focus();
        }
        protected override void OnMouseUp(MouseEventArgs e)
        {
            base.OnMouseUp(e);
            bool fire = _down && e.Button == MouseButtons.Left && ClientRectangle.Contains(e.Location);
            _down = false;
            Invalidate();
            if (fire) OnClick(EventArgs.Empty);
        }
        protected override void OnKeyDown(KeyEventArgs e)
        {
            base.OnKeyDown(e);
            if (e.KeyCode == Keys.Enter || e.KeyCode == Keys.Space) { OnClick(EventArgs.Empty); e.Handled = true; }
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            Graphics g = e.Graphics;
            Theme.HighQuality(g);
            RectangleF r = new RectangleF(0.5f, 0.5f, Width - 1.5f, Height - 1.5f);
            Color bg, border, fg;
            bool drawBorder = true;
            switch (_style)
            {
                case FlatButtonStyle.Primary:
                    bg = !Enabled ? Color.FromArgb(186, 201, 234) : (_down ? Theme.AccentDown : (_hover ? Theme.AccentHover : Theme.Accent));
                    border = bg; fg = Color.White; break;
                case FlatButtonStyle.Outline:
                    bg = _down ? Theme.AccentSoft : (_hover ? Color.FromArgb(244, 247, 255) : Theme.Card);
                    border = !Enabled ? Theme.CardBorder : (_hover || _down ? Theme.Accent : Color.FromArgb(212, 220, 235));
                    fg = !Enabled ? Theme.TextMuted : (_hover || _down ? Theme.Accent : Theme.TextPrimary); break;
                case FlatButtonStyle.Soft:
                    bg = _down ? Color.FromArgb(208, 223, 255) : (_hover ? Color.FromArgb(218, 231, 255) : Theme.AccentSoft);
                    border = bg; fg = !Enabled ? Theme.TextMuted : Theme.Accent; break;
                case FlatButtonStyle.DangerSoft:
                    bg = _down ? Color.FromArgb(249, 215, 215) : (_hover ? Color.FromArgb(252, 224, 224) : Theme.DangerSoft);
                    border = bg; fg = Theme.Danger; break;
                case FlatButtonStyle.Side:
                    bg = _down ? Color.FromArgb(60, 255, 255, 255) : (_hover ? Color.FromArgb(42, 255, 255, 255) : Color.FromArgb(26, 255, 255, 255));
                    border = _hover ? Color.FromArgb(130, 255, 255, 255) : Color.FromArgb(70, 255, 255, 255);
                    fg = Color.White; break;
                default: // Link
                    bg = Color.Transparent; border = Color.Transparent; fg = _hover ? Theme.AccentHover : Theme.Accent; drawBorder = false; break;
            }
            if (bg != Color.Transparent) Theme.FillRound(g, r, Radius, bg);
            if (drawBorder) Theme.DrawRound(g, r, Radius, border, 1f);
            Theme.DrawTextCenter(g, Text, Font, fg, new Rectangle(0, 0, Width, Height - Theme.S(1)));
        }
    }

    public class DeviceCard : Control
    {
        public readonly PeerInfo Peer;
        public event Action<PeerInfo> SendFilesRequested;
        public event Action<PeerInfo> SendFolderRequested;
        public event Action<PeerInfo> RemoveRequested;
        public event Action<PeerInfo, string[]> FilesDropped;

        private readonly FlatButton _filesBtn, _folderBtn, _removeBtn;
        private bool _hover, _dragOver;

        public DeviceCard(PeerInfo peer)
        {
            Peer = peer;
            SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw, true);
            Size = new Size(Theme.S(344), Theme.S(116));
            BackColor = Theme.Bg;
            AllowDrop = true;

            _filesBtn = new FlatButton("发文件", FlatButtonStyle.Primary, 78, 30);
            _filesBtn.Location = new Point(Theme.S(72), Theme.S(70));
            _filesBtn.Click += delegate { Action<PeerInfo> h = SendFilesRequested; if (h != null) h(Peer); };

            _folderBtn = new FlatButton("发文件夹", FlatButtonStyle.Outline, 88, 30);
            _folderBtn.Location = new Point(Theme.S(158), Theme.S(70));
            _folderBtn.Click += delegate { Action<PeerInfo> h = SendFolderRequested; if (h != null) h(Peer); };

            Controls.Add(_filesBtn);
            Controls.Add(_folderBtn);
            _removeBtn = null;
            if (peer.Manual)
            {
                _removeBtn = new FlatButton("移除", FlatButtonStyle.Link, 40, 24);
                _removeBtn.Font = Theme.FontTiny;
                _removeBtn.Location = new Point(Width - Theme.S(18 + 40), Theme.S(12));
                _removeBtn.Click += delegate { Action<PeerInfo> h = RemoveRequested; if (h != null) h(Peer); };
                Controls.Add(_removeBtn);
            }

            Control[] droppables = _removeBtn == null ? new Control[] { this, _filesBtn, _folderBtn } : new Control[] { this, _filesBtn, _folderBtn, _removeBtn };
            foreach (Control c in droppables)
            {
                if (c != this) c.AllowDrop = true;
                c.DragEnter += HandleDragEnter;
                c.DragOver += HandleDragOver;
                c.DragLeave += HandleDragLeave;
                c.DragDrop += HandleDragDrop;
            }
        }

        public void SetButtonsEnabled(bool enabled)
        {
            _filesBtn.Enabled = enabled;
            _folderBtn.Enabled = enabled;
        }

        protected override void OnMouseEnter(EventArgs e) { base.OnMouseEnter(e); _hover = true; Invalidate(); }
        protected override void OnMouseLeave(EventArgs e) { base.OnMouseLeave(e); _hover = false; Invalidate(); }

        private void HandleDragEnter(object sender, DragEventArgs e)
        {
            if (e.Data != null && e.Data.GetDataPresent(DataFormats.FileDrop)) { _dragOver = true; e.Effect = DragDropEffects.Copy; Invalidate(); }
            else e.Effect = DragDropEffects.None;
        }
        private void HandleDragOver(object sender, DragEventArgs e)
        {
            if (e.Data != null && e.Data.GetDataPresent(DataFormats.FileDrop)) { if (!_dragOver) { _dragOver = true; Invalidate(); } e.Effect = DragDropEffects.Copy; }
            else e.Effect = DragDropEffects.None;
        }
        private void HandleDragLeave(object sender, EventArgs e)
        {
            Point p = PointToClient(Cursor.Position);
            if (!ClientRectangle.Contains(p)) { _dragOver = false; Invalidate(); }
        }
        private void HandleDragDrop(object sender, DragEventArgs e)
        {
            _dragOver = false;
            Invalidate();
            if (e.Data == null || !e.Data.GetDataPresent(DataFormats.FileDrop)) return;
            string[] paths = e.Data.GetData(DataFormats.FileDrop) as string[];
            if (paths == null || paths.Length == 0) return;
            e.Effect = DragDropEffects.Copy;
            Action<PeerInfo, string[]> h = FilesDropped;
            if (h != null) h(Peer, paths);
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            Graphics g = e.Graphics;
            Theme.HighQuality(g);
            RectangleF r = new RectangleF(0.5f, 0.5f, Width - 1.5f, Height - 1.5f);
            Color bg = _dragOver ? Color.FromArgb(238, 244, 255) : (_hover ? Color.FromArgb(251, 252, 255) : Theme.Card);
            Color border = _dragOver ? Theme.Accent : (_hover ? Color.FromArgb(190, 206, 242) : Theme.CardBorder);
            float bw = _dragOver ? 2f : 1f;
            if (_dragOver) r = new RectangleF(1f, 1f, Width - 2.5f, Height - 2.5f);
            Theme.FillRound(g, r, Theme.S(14), bg);
            Theme.DrawRound(g, r, Theme.S(14), border, bw);

            // avatar
            RectangleF av = new RectangleF(Theme.S(16), Theme.S(20), Theme.S(44), Theme.S(44));
            using (LinearGradientBrush lb = new LinearGradientBrush(av, Color.FromArgb(80, 136, 255), Color.FromArgb(40, 96, 240), 45f))
            using (GraphicsPath gp = Theme.RoundRect(av, Theme.S(22)))
                g.FillPath(lb, gp);
            Theme.DrawTextCenter(g, Peer.Initial, Theme.FontAvatar, Color.White, Rectangle.Round(av));

            // name
            Rectangle nameRect = new Rectangle(Theme.S(72), Theme.S(14), Width - Theme.S(72 + (Peer.Manual ? 66 : 16)), Theme.S(26));
            Theme.DrawTextEllipsis(g, Peer.Name, Theme.FontH3, Theme.TextPrimary, nameRect, StringAlignment.Near);

            // endpoint with status dot
            int dotX = Theme.S(78), dotY = Theme.S(49), dotR = Theme.S(3);
            using (SolidBrush db = new SolidBrush(Peer.Manual ? Theme.Warn : Theme.Success))
                g.FillEllipse(db, dotX - dotR, dotY - dotR, dotR * 2, dotR * 2);
            string endpoint = Peer.Endpoint + (Peer.Manual ? " · 手动连接" : "");
            Rectangle epRect = new Rectangle(Theme.S(88), Theme.S(38), Width - Theme.S(88 + 14), Theme.S(22));
            Theme.DrawTextEllipsis(g, endpoint, Theme.FontSmall, Theme.TextSecondary, epRect, StringAlignment.Near);

            if (_dragOver)
            {
                Rectangle hint = new Rectangle(Width - Theme.S(132), Theme.S(16), Theme.S(118), Theme.S(24));
                Theme.DrawTextEllipsis(g, "松开即可发送", Theme.FontSmallBold, Theme.Accent, hint, StringAlignment.Far);
            }
        }
    }

    public class TaskRow : Control
    {
        public readonly TransferTask Task;
        public event Action<TransferTask> CancelRequested;
        public event Action<TransferTask> OpenRequested;
        public event Action<TransferTask> RetryRequested;
        private Rectangle _btnRect = Rectangle.Empty;
        private string _btnText = "";
        private FlatButtonStyle _btnStyle = FlatButtonStyle.Soft;
        private bool _btnHot, _btnDown, _hover;

        /// <summary>2.0: set after this row has been retried once, so the "重试" button disappears.</summary>
        public bool RetryConsumed;

        public TaskRow(TransferTask task)
        {
            Task = task;
            SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw, true);
            Height = Theme.S(92);
            BackColor = Theme.Bg;
        }

        public void Sync()
        {
            string text; Rectangle rect; FlatButtonStyle style;
            ComputeButton(out text, out rect, out style);
            if (text != _btnText || rect != _btnRect)
            {
                _btnText = text; _btnRect = rect; _btnStyle = style;
                _btnHot = false; _btnDown = false;
            }
            Invalidate();
        }

        private void ComputeButton(out string text, out Rectangle rect, out FlatButtonStyle style)
        {
            text = ""; rect = Rectangle.Empty; style = FlatButtonStyle.Soft;
            if (Task.IsActive)
            {
                text = "取消"; style = FlatButtonStyle.Soft;
                rect = new Rectangle(Width - Theme.S(18 + 74), Theme.S(32), Theme.S(74), Theme.S(30));
            }
            else if (Task.Status == TransferStatus.Completed && !string.IsNullOrEmpty(Task.SavedTo))
            {
                text = "打开文件夹"; style = FlatButtonStyle.Soft;
                rect = new Rectangle(Width - Theme.S(18 + 96), Theme.S(32), Theme.S(96), Theme.S(30));
            }
            else if (CanRetry)
            {
                // 2.0: failed / cancelled / declined outgoing batches can be sent again with one click.
                text = "重试"; style = FlatButtonStyle.Soft;
                rect = new Rectangle(Width - Theme.S(18 + 74), Theme.S(32), Theme.S(74), Theme.S(30));
            }
        }

        public bool CanRetry
        {
            get
            {
                return !RetryConsumed && Task.Direction == TransferDirection.Send && Task.SendOffer != null &&
                       (Task.Status == TransferStatus.Failed || Task.Status == TransferStatus.Cancelled || Task.Status == TransferStatus.Declined);
            }
        }

        protected override void OnMouseMove(MouseEventArgs e)
        {
            base.OnMouseMove(e);
            bool hot = _btnRect.Contains(e.Location);
            if (hot != _btnHot) { _btnHot = hot; Invalidate(); }
            Cursor = hot ? Cursors.Hand : Cursors.Default;
        }
        protected override void OnMouseLeave(EventArgs e)
        {
            base.OnMouseLeave(e);
            _btnHot = false; _btnDown = false; _hover = false;
            Cursor = Cursors.Default;
            Invalidate();
        }
        protected override void OnMouseEnter(EventArgs e) { base.OnMouseEnter(e); _hover = true; Invalidate(); }
        protected override void OnMouseDown(MouseEventArgs e)
        {
            base.OnMouseDown(e);
            if (e.Button == MouseButtons.Left && _btnRect.Contains(e.Location)) { _btnDown = true; Invalidate(); }
        }
        protected override void OnMouseUp(MouseEventArgs e)
        {
            base.OnMouseUp(e);
            bool fire = _btnDown && e.Button == MouseButtons.Left && _btnRect.Contains(e.Location);
            _btnDown = false;
            Invalidate();
            if (!fire) return;
            if (Task.IsActive) { Action<TransferTask> h = CancelRequested; if (h != null) h(Task); }
            else if (Task.Status == TransferStatus.Completed && !string.IsNullOrEmpty(Task.SavedTo)) { Action<TransferTask> h = OpenRequested; if (h != null) h(Task); }
            else if (CanRetry) { Action<TransferTask> h = RetryRequested; if (h != null) h(Task); }
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            Graphics g = e.Graphics;
            Theme.HighQuality(g);
            int W = Width, H = Height;
            RectangleF cardRect = new RectangleF(0.5f, 0.5f, W - 1.5f, H - 1.5f);
            Theme.FillRound(g, cardRect, Theme.S(12), _hover ? Color.FromArgb(251, 252, 255) : Theme.Card);
            Theme.DrawRound(g, cardRect, Theme.S(12), _hover ? Color.FromArgb(196, 210, 240) : Theme.CardBorder, 1f);

            bool send = Task.Direction == TransferDirection.Send;
            Color accent = send ? Theme.Accent : Color.FromArgb(22, 163, 106);
            Color accentSoft = send ? Theme.AccentSoft : Theme.SuccessSoft;
            if (Task.Status == TransferStatus.Failed || Task.Status == TransferStatus.Blocked) { accent = Theme.Danger; accentSoft = Theme.DangerSoft; }
            else if (Task.Status == TransferStatus.Cancelled || Task.Status == TransferStatus.Declined) { accent = Color.FromArgb(150, 160, 178); accentSoft = Color.FromArgb(238, 241, 246); }
            Color iconColor = accent;

            // icon
            RectangleF ic = new RectangleF(Theme.S(18), Theme.S(26), Theme.S(40), Theme.S(40));
            using (SolidBrush b = new SolidBrush(accentSoft)) g.FillEllipse(b, ic);
            string glyph = send ? "↑" : "↓";
            if (Task.Status == TransferStatus.Completed) glyph = send ? "✓" : "✓";
            else if (Task.Status == TransferStatus.Blocked) glyph = "!";
            using (Font gf = new Font("Segoe UI Symbol", Theme.S(12) > 13 ? 11f : 11f, FontStyle.Bold))
                Theme.DrawTextCenter(g, glyph, gf, iconColor, Rectangle.Round(ic));

            int rightReserve = Theme.S(124);
            int textW = W - Theme.S(72) - rightReserve;
            if (textW < Theme.S(80)) textW = Theme.S(80);
            Rectangle titleRect = new Rectangle(Theme.S(72), Theme.S(14), textW, Theme.S(24));
            Theme.DrawTextEllipsis(g, Task.Title, Theme.FontH3, Theme.TextPrimary, titleRect, StringAlignment.Near);
            Rectangle subRect = new Rectangle(Theme.S(72), Theme.S(38), textW, Theme.S(20));
            Theme.DrawTextEllipsis(g, Task.PeerLine, Theme.FontSmall, Theme.TextSecondary, subRect, StringAlignment.Near);

            // progress bar
            int barX = Theme.S(72), barY = Theme.S(63), barW = W - Theme.S(72) - Theme.S(178), barH = Theme.S(6);
            if (barW < Theme.S(60)) barW = Theme.S(60);
            Theme.FillRound(g, new RectangleF(barX, barY, barW, barH), barH / 2f, Theme.ProgressTrack);
            double p = Task.Progress;
            if (Task.Status == TransferStatus.Completed) p = 1.0;
            int fillW = (int)Math.Round(barW * p);
            if (fillW > 0)
            {
                if (fillW < barH) fillW = barH;
                Theme.FillRound(g, new RectangleF(barX, barY, fillW, barH), barH / 2f, accent);
            }

            // status + progress text
            Rectangle lineRect = new Rectangle(barX, Theme.S(72), barW, Theme.S(18));
            string status = Task.StatusText ?? "";
            Color statusColor = Theme.TextSecondary;
            bool hasWarning = !string.IsNullOrEmpty(Task.Warning);
            if (Task.Status == TransferStatus.Completed)
            {
                statusColor = hasWarning ? Theme.Warn : Theme.Success;
                if (hasWarning) status = (send ? "已发送 · 对方已校验保存" : "已接收 · 校验通过") + " · 有安全提示";
            }
            else if (Task.Status == TransferStatus.Failed) { statusColor = Theme.Danger; status = string.IsNullOrEmpty(Task.Error) ? status : "失败：" + Task.Error; }
            else if (Task.Status == TransferStatus.Blocked)
            {
                statusColor = Theme.Danger;
                status = string.IsNullOrEmpty(Task.StatusText) ? "已拦截 · 疑似病毒或恶意软件" : Task.StatusText;
                if (!string.IsNullOrEmpty(Task.Error)) status += "：" + Task.Error;
            }
            else if (Task.Status == TransferStatus.Declined) { statusColor = Theme.Warn; }
            else if (Task.Status == TransferStatus.Cancelled) { statusColor = Theme.TextMuted; }
            else if (Task.Status == TransferStatus.Verifying) { statusColor = Theme.Accent; status = "正在校验文件完整性…"; }
            else if (Task.Status == TransferStatus.Scanning) { statusColor = Theme.Accent; status = string.IsNullOrEmpty(Task.StatusText) ? "正在安全检查…" : Task.StatusText; }
            else if (hasWarning) { statusColor = Theme.Warn; status = string.IsNullOrEmpty(status) ? "有安全提示" : status + " · 有安全提示"; }
            statusColor = alphaBlend(statusColor, 0.92);

            string sizeText = "";
            if (Task.IsActive)
            {
                sizeText = ((int)Math.Round(p * 100)) + "% · " + FileCollector.FormatSize(Task.TransferredBytes) + " / " + FileCollector.FormatSize(Task.TotalBytes);
                if (Task.BytesPerSecond > 0) sizeText += " · " + FileCollector.FormatSize((long)Task.BytesPerSecond) + "/s";
            }
            else if (Task.Status == TransferStatus.Completed)
            {
                sizeText = FileCollector.FormatSize(Task.TotalBytes);
            }
            if (Task.Status == TransferStatus.Completed && !string.IsNullOrEmpty(Task.SavedTo))
            {
                using (SolidBrush b = new SolidBrush(hasWarning ? Theme.Warn : Theme.TextMuted)) g.DrawString(status, Theme.FontTiny, b, new PointF(barX, Theme.S(72)));
                string saved = (send ? "源文件：" : "已保存到 ") + Theme.ShortenPath(Task.SavedTo, 28);
                Rectangle sr = new Rectangle(barX, Theme.S(72), barW, Theme.S(18));
                Theme.DrawTextEllipsis(g, saved, Theme.FontTiny, Theme.TextSecondary, sr, StringAlignment.Far);
            }
            else
            {
                using (SolidBrush b = new SolidBrush(statusColor))
                using (StringFormat sf = new StringFormat(StringFormatFlags.NoWrap))
                {
                    sf.Trimming = StringTrimming.EllipsisCharacter;
                    sf.LineAlignment = StringAlignment.Center;
                    g.DrawString(status, Theme.FontTiny, b, lineRect, sf);
                }
            }

            // right side: percent / size and action button
            Rectangle infoRect = new Rectangle(W - Theme.S(18 + 122), Theme.S(12), Theme.S(122), Theme.S(20));
            if (sizeText.Length > 0)
            {
                string compact = Task.Status == TransferStatus.Completed ? sizeText : sizeText;
                Theme.DrawTextEllipsis(g, compact, Theme.FontTiny, Theme.TextMuted, infoRect, StringAlignment.Far);
            }

            if (_btnText.Length > 0 && !_btnRect.IsEmpty)
            {
                Color bb, bf, bc;
                if (_btnStyle == FlatButtonStyle.Soft)
                {
                    bb = Task.IsActive ? (_btnDown ? Color.FromArgb(249, 215, 215) : (_btnHot ? Theme.DangerSoft : Color.FromArgb(241, 244, 249))) : (_btnDown ? Theme.AccentSoft : (_btnHot ? Color.FromArgb(218, 231, 255) : Theme.AccentSoft));
                    bf = Task.IsActive ? (_btnHot ? Theme.Danger : Theme.TextSecondary) : Theme.Accent;
                    bc = bb;
                }
                else { bb = Theme.Card; bf = Theme.TextPrimary; bc = Theme.CardBorder; }
                RectangleF br = new RectangleF(_btnRect.X + 0.5f, _btnRect.Y + 0.5f, _btnRect.Width - 1f, _btnRect.Height - 1f);
                Theme.FillRound(g, br, Theme.S(8), bb);
                Theme.DrawRound(g, br, Theme.S(8), bc, 1f);
                Theme.DrawTextCenter(g, _btnText, Theme.FontSmallBold, bf, _btnRect);
            }
        }

        private static Color alphaBlend(Color c, double a)
        {
            return Color.FromArgb((int)Math.Round(255 * a), c.R, c.G, c.B);
        }
    }
}