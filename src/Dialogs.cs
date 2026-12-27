using System;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.IO;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace LanDrop
{
    public class CardPanel : Panel
    {
        public Color Fill = Color.White;
        public Color Border = Theme.CardBorder;
        public int Radius = 14;
        public float BorderWidth = 1f;

        public CardPanel()
        {
            SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw | ControlStyles.SupportsTransparentBackColor, true);
            BackColor = Color.Transparent;
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            Graphics g = e.Graphics;
            Theme.HighQuality(g);
            if (Parent != null)
            {
                using (SolidBrush pb = new SolidBrush(Parent.BackColor)) g.FillRectangle(pb, ClientRectangle);
            }
            RectangleF r = new RectangleF(0.5f, 0.5f, Width - 1.5f, Height - 1.5f);
            Theme.FillRound(g, r, Theme.S(Radius), Fill);
            if (BorderWidth > 0 && Border.A > 0) Theme.DrawRound(g, r, Theme.S(Radius), Border, BorderWidth);
        }
    }

    public class InputDialog : Form
    {
        private readonly TextBox _box;
        private readonly Label _error;
        private readonly Func<string, string> _validator;
        private bool _accepted;

        public string Value { get { return _box.Text.Trim(); } }

        public InputDialog(string title, string caption, string prompt, string initial, int maxLength, Func<string, string> validator, bool secret = false)
        {
            _validator = validator;
            Text = title;
            Font = Theme.FontBody;
            BackColor = Theme.Bg;
            ForeColor = Theme.TextPrimary;
            FormBorderStyle = FormBorderStyle.FixedDialog;
            MaximizeBox = false;
            MinimizeBox = false;
            ShowInTaskbar = false;
            StartPosition = FormStartPosition.CenterParent;
            ClientSize = new Size(Theme.S(440), Theme.S(246));
            KeyPreview = true;

            Label lbl = new Label();
            lbl.Text = prompt;
            lbl.Font = Theme.FontBody;
            lbl.ForeColor = Theme.TextSecondary;
            lbl.AutoSize = false;
            lbl.Location = new Point(Theme.S(24), Theme.S(20));
            lbl.Size = new Size(Theme.S(392), Theme.S(24));
            lbl.BackColor = Color.Transparent;
            Controls.Add(lbl);

            _box = new TextBox();
            _box.Text = initial ?? "";
            _box.MaxLength = maxLength;
            _box.Font = Theme.FontBody;
            _box.BorderStyle = BorderStyle.FixedSingle;
            _box.Location = new Point(Theme.S(24), Theme.S(50));
            _box.Size = new Size(Theme.S(392), Theme.S(30));
            if (secret) _box.UseSystemPasswordChar = true;
            _box.TextChanged += delegate { _error.Text = ""; };
            Controls.Add(_box);

            _error = new Label();
            _error.Text = "";
            _error.Font = Theme.FontSmall;
            _error.ForeColor = Theme.Danger;
            _error.AutoSize = false;
            _error.Location = new Point(Theme.S(24), Theme.S(90));
            _error.Size = new Size(Theme.S(392), Theme.S(22));
            _error.BackColor = Color.Transparent;
            Controls.Add(_error);

            Label cap = new Label();
            cap.Text = caption ?? "";
            cap.Font = Theme.FontSmall;
            cap.ForeColor = Theme.TextMuted;
            cap.AutoSize = false;
            cap.Location = new Point(Theme.S(24), Theme.S(120));
            cap.Size = new Size(Theme.S(392), Theme.S(40));
            cap.BackColor = Color.Transparent;
            Controls.Add(cap);

            FlatButton cancel = new FlatButton("取消", FlatButtonStyle.Outline, 92, 36);
            cancel.Location = new Point(Theme.S(440 - 24 - 92 - 12 - 112), Theme.S(190));
            cancel.Click += delegate { _accepted = false; Close(); };
            Controls.Add(cancel);

            FlatButton ok = new FlatButton("确定", FlatButtonStyle.Primary, 112, 36);
            ok.Location = new Point(Theme.S(440 - 24 - 112), Theme.S(190));
            ok.Click += delegate { TryAccept(); };
            Controls.Add(ok);

            Shown += delegate { _box.Focus(); _box.SelectAll(); };
        }

        private void TryAccept()
        {
            string value = _box.Text.Trim();
            string err = null;
            if (_validator != null) err = _validator(value);
            if (!string.IsNullOrEmpty(err))
            {
                _error.Text = err;
                _box.Focus();
                return;
            }
            _accepted = true;
            Close();
        }

        protected override void OnKeyDown(KeyEventArgs e)
        {
            base.OnKeyDown(e);
            if (e.KeyCode == Keys.Enter) { TryAccept(); e.SuppressKeyPress = true; }
            else if (e.KeyCode == Keys.Escape) { _accepted = false; Close(); }
        }

        /// <summary>Shows the dialog and returns the trimmed value, or null when cancelled.</summary>
        public static string Ask(IWin32Window owner, string title, string caption, string prompt, string initial, int maxLength, Func<string, string> validator, bool secret = false)
        {
            using (InputDialog dlg = new InputDialog(title, caption, prompt, initial, maxLength, validator, secret))
            {
                if (owner != null) dlg.ShowDialog(owner); else dlg.ShowDialog();
                return dlg._accepted ? dlg.Value : null;
            }
        }
    }

    public class IncomingDialog : Form
    {
        public static IncomingDialog Active;
        private readonly IncomingOffer _incoming;
        private readonly Label _dirLabel;
        private string _downloadDir;
        private FlatButton _acceptBtn, _declineBtn, _changeBtn;
        private CardPanel _card, _pathCard;
        private Label _titleLabel, _subLabel, _fileTitle, _fileMeta, _fileExtra, _hint, _saveLabel;
        private Color _cardBg;
        private SafetyReport _nameReport;
        private ToolTip _warningTip;

        public IncomingDecision Decision { get; private set; }

        public IncomingDialog(IncomingOffer incoming, string defaultDir)
        {
            _incoming = incoming;
            _downloadDir = defaultDir;
            Offer offer = incoming.Offer;
            _nameReport = FileSafety.InspectOfferNames(offer);
            bool hasWarning = _nameReport.HasFindings;
            int shift = hasWarning ? Theme.S(78) : 0;
            Font = Theme.FontBody;
            Text = "收到文件 · 闪传";
            BackColor = Theme.Bg;
            ForeColor = Theme.TextPrimary;
            FormBorderStyle = FormBorderStyle.FixedDialog;
            MaximizeBox = false;
            MinimizeBox = false;
            ShowInTaskbar = false;
            StartPosition = FormStartPosition.CenterParent;
            KeyPreview = true;
            ClientSize = new Size(Theme.S(540), Theme.S(452) + shift);
            AutoScaleMode = AutoScaleMode.None;

            string sender = string.IsNullOrWhiteSpace(offer.SenderName) ? "未知设备" : offer.SenderName;
            _titleLabel = MakeLabel("收到来自「" + sender + "」的文件", Theme.FontBig, Theme.TextPrimary, 104, 26, 420, 30);
            if (incoming.RemoteNetwork)
            {
                _subLabel = MakeLabel("来自外网 · 已通过访问口令验证 · 请确认是否接收", Theme.FontSmall, Theme.TextSecondary, 104, 58, 420, 22);
                ToolTip remoteTip = new ToolTip();
                remoteTip.SetToolTip(_subLabel, "来源地址：" + (incoming.PeerAddress ?? "未知") + "（外网连接，已验证访问口令）");
            }
            else
            {
                _subLabel = MakeLabel(string.IsNullOrEmpty(incoming.PeerAddress) ? "对方正在等待你确认是否接收。" : "来自 " + incoming.PeerAddress + " · 请确认是否接收", Theme.FontSmall, Theme.TextSecondary, 104, 58, 420, 22);
            }

            _cardBg = Theme.Card;
            _card = new CardPanel();
            _card.Fill = Color.White;
            _card.Border = Theme.CardBorder;
            _card.Location = new Point(Theme.S(24), Theme.S(102));
            _card.Size = new Size(Theme.S(492), Theme.S(134));
            Controls.Add(_card);

            if (hasWarning)
            {
                bool dangerous = _nameReport.Level >= RiskLevel.Dangerous;
                CardPanel warnCard = new CardPanel();
                warnCard.Fill = dangerous ? Theme.DangerSoft : Color.FromArgb(255, 246, 230);
                warnCard.Border = dangerous ? Color.FromArgb(246, 198, 198) : Color.FromArgb(244, 218, 173);
                warnCard.Radius = 10;
                warnCard.Location = new Point(Theme.S(24), Theme.S(248));
                warnCard.Size = new Size(Theme.S(492), Theme.S(66));
                Controls.Add(warnCard);

                Label warnTitle = new Label();
                warnTitle.Text = dangerous ? "安全提示：此文件可能是可执行程序或高风险文件" : "安全提示：此文件需要谨慎打开";
                warnTitle.Font = Theme.FontSmallBold;
                warnTitle.ForeColor = dangerous ? Theme.Danger : Theme.Warn;
                warnTitle.AutoSize = false;
                warnTitle.AutoEllipsis = true;
                warnTitle.BackColor = Color.Transparent;
                warnTitle.Location = new Point(Theme.S(14), Theme.S(9));
                warnTitle.Size = new Size(Theme.S(464), Theme.S(20));
                warnCard.Controls.Add(warnTitle);

                Label warnBody = new Label();
                warnBody.Text = _nameReport.WarningText;
                warnBody.Font = Theme.FontTiny;
                warnBody.ForeColor = Theme.TextSecondary;
                warnBody.AutoSize = false;
                warnBody.AutoEllipsis = true;
                warnBody.BackColor = Color.Transparent;
                warnBody.Location = new Point(Theme.S(14), Theme.S(30));
                warnBody.Size = new Size(Theme.S(464), Theme.S(30));
                warnCard.Controls.Add(warnBody);

                _warningTip = new ToolTip();
                _warningTip.SetToolTip(warnTitle, _nameReport.WarningText);
                _warningTip.SetToolTip(warnBody, _nameReport.WarningText);
            }

            string title;
            if (offer.IsFolder) title = offer.FolderName;
            else if (offer.Files.Count == 1) title = offer.Files[0].Path;
            else title = offer.Files[0].Path + " 等 " + offer.Files.Count + " 个文件";
            _fileTitle = new Label();
            _fileTitle.Text = title;
            _fileTitle.Font = Theme.FontH3;
            _fileTitle.ForeColor = Theme.TextPrimary;
            _fileTitle.AutoSize = false;
            _fileTitle.AutoEllipsis = true;
            _fileTitle.BackColor = Color.Transparent;
            _fileTitle.Location = new Point(Theme.S(22), Theme.S(18));
            _fileTitle.Size = new Size(Theme.S(448), Theme.S(26));
            _card.Controls.Add(_fileTitle);

            string meta = (offer.IsFolder ? "文件夹 · " : "") + offer.Files.Count + " 个文件 · 共 " + FileCollector.FormatSize(offer.TotalSize);
            _fileMeta = new Label();
            _fileMeta.Text = meta;
            _fileMeta.Font = Theme.FontSmall;
            _fileMeta.ForeColor = Theme.TextSecondary;
            _fileMeta.AutoSize = false;
            _fileMeta.BackColor = Color.Transparent;
            _fileMeta.Location = new Point(Theme.S(22), Theme.S(48));
            _fileMeta.Size = new Size(Theme.S(448), Theme.S(22));
            _card.Controls.Add(_fileMeta);

            string extra = "";
            int shown = 0;
            for (int i = 0; i < offer.Files.Count && shown < 3; i++)
            {
                string name = offer.Files[i].Path;
                if (name.Length > 34) name = "…" + name.Substring(name.Length - 33);
                extra += (shown == 0 ? "" : "   ·   ") + name;
                shown++;
            }
            if (offer.Files.Count > shown) extra += "   …";
            _fileExtra = new Label();
            _fileExtra.Text = extra;
            _fileExtra.Font = Theme.FontTiny;
            _fileExtra.ForeColor = Theme.TextMuted;
            _fileExtra.AutoSize = false;
            _fileExtra.AutoEllipsis = true;
            _fileExtra.BackColor = Color.Transparent;
            _fileExtra.Location = new Point(Theme.S(22), Theme.S(80));
            _fileExtra.Size = new Size(Theme.S(448), Theme.S(36));
            _card.Controls.Add(_fileExtra);

            _saveLabel = MakeLabel("保存到", Theme.FontSmallBold, Theme.TextSecondary, 28, 248 + shift, 200, 20);

            _pathCard = new CardPanel();
            _pathCard.Fill = Color.White;
            _pathCard.Border = Theme.CardBorder;
            _pathCard.Radius = 10;
            _pathCard.Location = new Point(Theme.S(24), Theme.S(274) + shift);
            _pathCard.Size = new Size(Theme.S(492), Theme.S(46));
            Controls.Add(_pathCard);

            _dirLabel = new Label();
            _dirLabel.Text = _downloadDir;
            _dirLabel.Font = Theme.FontSmall;
            _dirLabel.ForeColor = Theme.TextSecondary;
            _dirLabel.AutoSize = false;
            _dirLabel.AutoEllipsis = true;
            _dirLabel.BackColor = Color.Transparent;
            _dirLabel.Location = new Point(Theme.S(16), Theme.S(0));
            _dirLabel.Size = new Size(Theme.S(380), Theme.S(45));
            _dirLabel.TextAlign = ContentAlignment.MiddleLeft;
            _pathCard.Controls.Add(_dirLabel);

            _changeBtn = new FlatButton("更改…", FlatButtonStyle.Outline, 76, 30);
            _changeBtn.Location = new Point(Theme.S(398), Theme.S(8));
            _changeBtn.Click += delegate { ChangeFolder(); };
            _pathCard.Controls.Add(_changeBtn);

            _hint = MakeLabel("重名文件不会覆盖，会自动添加 (2)、(3) 等序号。单次最多接收 1 GB。", Theme.FontTiny, Theme.TextMuted, 28, 330 + shift, 480, 20);

            _declineBtn = new FlatButton("拒绝", FlatButtonStyle.DangerSoft, 100, 42);
            _declineBtn.Font = Theme.FontBodyBold;
            _declineBtn.Location = new Point(Theme.S(540 - 24 - 100 - 12 - 132), Theme.S(392) + shift);
            _declineBtn.Click += delegate { Finish(false, null); };
            Controls.Add(_declineBtn);

            _acceptBtn = new FlatButton("接收", FlatButtonStyle.Primary, 132, 42);
            _acceptBtn.Font = Theme.FontBodyBold;
            _acceptBtn.Location = new Point(Theme.S(540 - 24 - 132), Theme.S(392) + shift);
            _acceptBtn.Click += delegate
            {
                if (!ConfirmSafety()) return;
                Finish(true, _downloadDir);
            };
            Controls.Add(_acceptBtn);

            FormClosing += delegate(object s, FormClosingEventArgs e)
            {
                if (Decision == null) Decision = new IncomingDecision { Accept = false, Reason = "对方取消了接收。" };
            };
            Shown += delegate { _acceptBtn.Focus(); };
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            base.OnPaint(e);
            Graphics g = e.Graphics;
            Theme.HighQuality(g);
            RectangleF ic = new RectangleF(Theme.S(28), Theme.S(26), Theme.S(56), Theme.S(56));
            using (SolidBrush b = new SolidBrush(Theme.AccentSoft)) g.FillEllipse(b, ic);
            using (Font gf = new Font("Segoe UI Symbol", 17f, FontStyle.Bold))
                Theme.DrawTextCenter(g, "↓", gf, Theme.Accent, Rectangle.Round(ic));
        }

        private Label MakeLabel(string text, Font font, Color color, int x, int y, int w, int h)
        {
            Label l = new Label();
            l.Text = text;
            l.Font = font;
            l.ForeColor = color;
            l.AutoSize = false;
            l.AutoEllipsis = true;
            l.BackColor = Color.Transparent;
            l.Location = new Point(Theme.S(x), Theme.S(y));
            l.Size = new Size(Theme.S(w), Theme.S(h));
            Controls.Add(l);
            return l;
        }

        private void ChangeFolder()
        {
            using (FolderBrowserDialog fbd = new FolderBrowserDialog())
            {
                fbd.Description = "选择接收文件的保存位置";
                fbd.ShowNewFolderButton = true;
                try { if (Directory.Exists(_downloadDir)) fbd.SelectedPath = _downloadDir; } catch { }
                if (fbd.ShowDialog(this) == DialogResult.OK && !string.IsNullOrWhiteSpace(fbd.SelectedPath))
                {
                    _downloadDir = fbd.SelectedPath;
                    _dirLabel.Text = _downloadDir;
                }
            }
        }

        private bool ConfirmSafety()
        {
            if (_nameReport == null || !_nameReport.HasFindings) return true;
            bool dangerous = _nameReport.Level >= RiskLevel.Dangerous;
            string prompt = (dangerous ? "该文件存在较高安全风险：" : "该文件需要谨慎处理：") + "\r\n\r\n" + _nameReport.WarningText +
                            "\r\n\r\n如果不是你信任的人发送，建议点击「否」拒绝接收。确定仍要接收吗？";
            return MessageBox.Show(this, prompt, "安全提示 · 闪传", MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2) == DialogResult.Yes;
        }

        private void Finish(bool accept, string dir)
        {
            Decision = new IncomingDecision { Accept = accept, DownloadDir = dir, Reason = accept ? null : "对方拒绝了接收。" };
            Close();
        }

        protected override void OnKeyDown(KeyEventArgs e)
        {
            base.OnKeyDown(e);
            if (e.KeyCode == Keys.Escape) { Finish(false, null); e.SuppressKeyPress = true; }
        }

        protected override void OnShown(EventArgs e)
        {
            base.OnShown(e);
            Active = this;
            Activate();
        }

        protected override void OnFormClosed(FormClosedEventArgs e)
        {
            if (Active == this) Active = null;
            base.OnFormClosed(e);
        }
    }

    /// <summary>
    /// Startup disclaimer shown once per local calendar day before the main window is used. Closing it in any
    /// way (button, Esc, Enter, title bar X) counts as acknowledgement; Program.Main records the date.
    /// </summary>
    public class DisclaimerDialog : Form
    {
        public const string BodyText =
            "1. 本软件按「现状」免费提供，不作任何明示或暗示的担保。\r\n" +
            "2. 请仅与你信任的设备互传文件，并对发送、接收和打开的内容自行负责；不得传播违法违规或侵害他人权益的信息。\r\n" +
            "3. 「文件安全检查」仅依据文件名、内容特征和 Windows Defender 做辅助提示，不能替代杀毒软件，也无法保证识别全部恶意文件。\r\n" +
            "4. 因使用或无法使用本软件导致的文件损坏、数据丢失、隐私泄露或其他损失，作者不承担责任。\r\n" +
            "5. 继续使用即表示你已阅读并同意上述内容。源码与开源许可见 github.com/qw783/LanDrop。";

        public DisclaimerDialog()
        {
            Font = Theme.FontBody;
            Text = "免责声明 · 闪传";
            BackColor = Theme.Bg;
            ForeColor = Theme.TextPrimary;
            FormBorderStyle = FormBorderStyle.FixedDialog;
            MaximizeBox = false;
            MinimizeBox = false;
            ShowInTaskbar = false;
            StartPosition = FormStartPosition.CenterParent;
            KeyPreview = true;
            AutoScaleMode = AutoScaleMode.None;

            int cardW = Theme.S(512);
            int textW = cardW - Theme.S(44);
            int textH = TextRenderer.MeasureText(BodyText, Theme.FontSmall, new Size(textW, 4000), TextFormatFlags.WordBreak | TextFormatFlags.TextBoxControl).Height + Theme.S(6);
            int cardH = textH + Theme.S(36);
            int cardY = Theme.S(106);
            int clientW = Theme.S(560);
            ClientSize = new Size(clientW, cardY + cardH + Theme.S(12 + 18 + 18 + 42 + 24));

            Label title = new Label();
            title.Text = "免责声明";
            title.Font = Theme.FontBig;
            title.ForeColor = Theme.TextPrimary;
            title.AutoSize = false;
            title.AutoEllipsis = true;
            title.BackColor = Color.Transparent;
            title.Location = new Point(Theme.S(104), Theme.S(26));
            title.Size = new Size(Theme.S(420), Theme.S(30));
            Controls.Add(title);

            Label sub = new Label();
            sub.Text = "请在使用前阅读以下内容，关闭本窗口即表示你已知晓。";
            sub.Font = Theme.FontSmall;
            sub.ForeColor = Theme.TextSecondary;
            sub.AutoSize = false;
            sub.AutoEllipsis = true;
            sub.BackColor = Color.Transparent;
            sub.Location = new Point(Theme.S(104), Theme.S(58));
            sub.Size = new Size(Theme.S(420), Theme.S(22));
            Controls.Add(sub);

            CardPanel card = new CardPanel();
            card.Fill = Color.White;
            card.Border = Theme.CardBorder;
            card.Radius = 14;
            card.Location = new Point(Theme.S(24), cardY);
            card.Size = new Size(cardW, cardH);
            Controls.Add(card);

            Label body = new Label();
            body.Text = BodyText;
            body.Font = Theme.FontSmall;
            body.ForeColor = Theme.TextSecondary;
            body.AutoSize = false;
            body.AutoEllipsis = false;
            body.BackColor = Color.Transparent;
            body.Location = new Point(Theme.S(22), Theme.S(18));
            body.Size = new Size(textW, textH);
            card.Controls.Add(body);

            Label note = new Label();
            note.Text = "此提示每天首次打开软件时显示一次。";
            note.Font = Theme.FontTiny;
            note.ForeColor = Theme.TextMuted;
            note.AutoSize = false;
            note.AutoEllipsis = true;
            note.BackColor = Color.Transparent;
            note.Location = new Point(Theme.S(28), cardY + cardH + Theme.S(12));
            note.Size = new Size(Theme.S(330), Theme.S(18));
            Controls.Add(note);

            FlatButton ok = new FlatButton("我已知晓并继续", FlatButtonStyle.Primary, 156, 42);
            ok.Font = Theme.FontBodyBold;
            ok.Location = new Point(clientW - Theme.S(24 + 156), cardY + cardH + Theme.S(12 + 18 + 18));
            ok.Click += delegate { Close(); };
            Controls.Add(ok);
            Shown += delegate { ok.Focus(); };
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            base.OnPaint(e);
            Graphics g = e.Graphics;
            Theme.HighQuality(g);
            RectangleF ic = new RectangleF(Theme.S(28), Theme.S(26), Theme.S(56), Theme.S(56));
            using (SolidBrush b = new SolidBrush(Color.FromArgb(255, 244, 226))) g.FillEllipse(b, ic);
            using (Font gf = new Font("Segoe UI Symbol", 17f, FontStyle.Bold))
                Theme.DrawTextCenter(g, "!", gf, Theme.Warn, Rectangle.Round(ic));
        }

        protected override void OnKeyDown(KeyEventArgs e)
        {
            base.OnKeyDown(e);
            if (e.KeyCode == Keys.Escape || e.KeyCode == Keys.Enter)
            {
                e.SuppressKeyPress = true;
                Close();
            }
        }
    }

    /// <summary>
    /// "Remote access" dialog: turns AllowRemote on/off, asks RemoteAccessManager (UPnP) for a port mapping
    /// on a worker thread, and shows the shareable address + access password.
    /// </summary>
    public class RemoteAccessDialog : Form
    {
        private readonly AppConfig _config;
        private readonly RemoteAccessManager _remote;
        private readonly int _port;
        private readonly string _localIp;

        private Label _stateValue, _addrValue, _pwdValue, _msg;
        private FlatButton _toggleBtn, _retryBtn, _copyAddrBtn, _copyPwdBtn, _resetPwdBtn, _closeBtn;
        private bool _busy;
        private string _note;

        public RemoteAccessDialog(AppConfig config, RemoteAccessManager remote, int internalPort, string localIp)
        {
            _config = config;
            _remote = remote;
            _port = internalPort;
            _localIp = localIp ?? "";

            Text = "外网访问 · 闪传";
            Font = Theme.FontBody;
            BackColor = Theme.Bg;
            ForeColor = Theme.TextPrimary;
            FormBorderStyle = FormBorderStyle.FixedDialog;
            MaximizeBox = false;
            MinimizeBox = false;
            ShowInTaskbar = false;
            StartPosition = FormStartPosition.CenterParent;
            KeyPreview = true;
            AutoScaleMode = AutoScaleMode.None;
            ClientSize = new Size(Theme.S(580), Theme.S(566));

            MakeLabel("外网访问", Theme.FontBig, Theme.TextPrimary, 28, 20, 320, 32);
            Label desc = MakeLabel("开启后，不在同一局域网的电脑也能通过下方地址向本机发送文件。外网连接必须验证访问口令，传输全程使用 TLS 加密。", Theme.FontSmall, Theme.TextSecondary, 28, 56, 524, 40);
            desc.AutoEllipsis = false;

            // ---------------- status card
            CardPanel status = new CardPanel();
            status.Fill = Color.White;
            status.Border = Theme.CardBorder;
            status.Location = new Point(Theme.S(24), Theme.S(104));
            status.Size = new Size(Theme.S(532), Theme.S(134));
            Controls.Add(status);

            MakeLabel(status, "连接状态", Theme.FontTiny, Theme.TextMuted, 22, 14, 200, 18);
            _stateValue = MakeLabel(status, "", Theme.FontH3, Theme.TextSecondary, 22, 34, 488, 24);
            MakeLabel(status, "分享地址（对方在「＋ 手动连接」中输入）", Theme.FontTiny, Theme.TextMuted, 22, 68, 360, 18);
            _addrValue = MakeLabel(status, "", Theme.FontBodyBold, Theme.TextPrimary, 22, 88, 356, 26);
            _copyAddrBtn = new FlatButton("复制地址", FlatButtonStyle.Outline, 92, 30);
            _copyAddrBtn.Location = new Point(Theme.S(532 - 22 - 92), Theme.S(85));
            _copyAddrBtn.Click += delegate { CopyToClipboard(_remote.GetStatus().ExternalAddress, "分享地址"); };
            status.Controls.Add(_copyAddrBtn);

            // ---------------- password card
            CardPanel pwd = new CardPanel();
            pwd.Fill = Color.White;
            pwd.Border = Theme.CardBorder;
            pwd.Location = new Point(Theme.S(24), Theme.S(250));
            pwd.Size = new Size(Theme.S(532), Theme.S(108));
            Controls.Add(pwd);

            MakeLabel(pwd, "访问口令（对方连接本机时需要输入）", Theme.FontTiny, Theme.TextMuted, 22, 12, 320, 18);
            _pwdValue = MakeLabel(pwd, "", Theme.FontBig, Theme.TextPrimary, 22, 34, 270, 36);
            _copyPwdBtn = new FlatButton("复制口令", FlatButtonStyle.Outline, 92, 32);
            _copyPwdBtn.Location = new Point(Theme.S(532 - 22 - 92 - 8 - 92), Theme.S(38));
            _copyPwdBtn.Click += delegate { CopyToClipboard(RemoteSecurity.FormatPassword(_config.AccessPassword), "访问口令"); };
            pwd.Controls.Add(_copyPwdBtn);
            _resetPwdBtn = new FlatButton("重置口令", FlatButtonStyle.Outline, 92, 32);
            _resetPwdBtn.Location = new Point(Theme.S(532 - 22 - 92), Theme.S(38));
            _resetPwdBtn.Click += delegate { OnResetPassword(); };
            pwd.Controls.Add(_resetPwdBtn);
            MakeLabel(pwd, "连续输错 5 次会锁定该来源 IP 10 分钟；重置口令后旧口令立即失效。", Theme.FontTiny, Theme.TextMuted, 22, 76, 490, 20);

            // ---------------- message + safety hints
            _msg = MakeLabel("", Theme.FontSmall, Theme.TextSecondary, 28, 368, 524, 58);
            _msg.AutoEllipsis = false;
            Label tips = MakeLabel("安全提示：开启前请先点击主界面左下角「放行 Windows 防火墙」，否则外网连接会被系统拦截。口令只发给信任的人；不用时请关闭外网访问；公共或共享网络下请勿开启。", Theme.FontTiny, Theme.TextMuted, 28, 430, 524, 44);
            tips.AutoEllipsis = false;

            // ---------------- buttons
            _toggleBtn = new FlatButton("开启外网访问", FlatButtonStyle.Primary, 150, 42);
            _toggleBtn.Font = Theme.FontBodyBold;
            _toggleBtn.Location = new Point(Theme.S(24), Theme.S(500));
            _toggleBtn.Click += delegate { OnToggle(); };
            Controls.Add(_toggleBtn);

            _retryBtn = new FlatButton("重试端口映射", FlatButtonStyle.Outline, 122, 42);
            _retryBtn.Location = new Point(Theme.S(184), Theme.S(500));
            _retryBtn.Click += delegate { if (!_busy && _config.AllowRemote) StartEnable(); };
            Controls.Add(_retryBtn);

            _closeBtn = new FlatButton("关闭", FlatButtonStyle.Outline, 92, 42);
            _closeBtn.Location = new Point(Theme.S(580 - 24 - 92), Theme.S(500));
            _closeBtn.Click += delegate { Close(); };
            Controls.Add(_closeBtn);

            FormClosing += delegate(object s, FormClosingEventArgs e)
            {
                if (_busy)
                {
                    // Never close mid-operation: the mapping worker holds the manager lock and the main window
                    // would otherwise block while tearing down.
                    e.Cancel = true;
                    _msg.Text = "正在与路由器通信，请稍候再关闭…";
                    _msg.ForeColor = Theme.TextSecondary;
                }
            };
            Shown += delegate { RefreshState(); _closeBtn.Focus(); };
        }

        private Label MakeLabel(string text, Font font, Color color, int x, int y, int w, int h)
        {
            return MakeLabel(this, text, font, color, x, y, w, h);
        }

        private static Label MakeLabel(Control parent, string text, Font font, Color color, int x, int y, int w, int h)
        {
            Label l = new Label();
            l.Text = text;
            l.Font = font;
            l.ForeColor = color;
            l.AutoSize = false;
            l.AutoEllipsis = true;
            l.BackColor = Color.Transparent;
            l.UseMnemonic = false;
            l.Location = new Point(Theme.S(x), Theme.S(y));
            l.Size = new Size(Theme.S(w), Theme.S(h));
            parent.Controls.Add(l);
            return l;
        }

        // ------------------------------------------------------------------ state

        private void RefreshState()
        {
            if (IsDisposed) return;
            RemoteAccessStatus st = _remote.GetStatus();
            bool on = _config.AllowRemote;
            bool mapped = on && st.Mapped;
            string addr = st.ExternalAddress ?? "";

            _pwdValue.Text = RemoteSecurity.FormatPassword(_config.AccessPassword);

            if (!on)
            {
                _stateValue.Text = "未开启 · 外网设备无法连接本机";
                _stateValue.ForeColor = Theme.TextSecondary;
            }
            else if (mapped)
            {
                _stateValue.Text = string.IsNullOrEmpty(st.GatewayName) ? "已开启 · 已建立端口映射" : "已开启 · 已建立端口映射（" + st.GatewayName + "）";
                _stateValue.ForeColor = Theme.Success;
            }
            else
            {
                _stateValue.Text = "已开启 · 未自动建立端口映射";
                _stateValue.ForeColor = Theme.Warn;
            }

            if (on && addr.Length > 0)
            {
                _addrValue.Text = mapped ? addr : addr + "（可能需手动转发）";
                _addrValue.ForeColor = Theme.TextPrimary;
                _copyAddrBtn.Enabled = !_busy;
            }
            else
            {
                _addrValue.Text = on ? "未能获取公网地址，请查看下方说明" : "开启后显示在这里";
                _addrValue.ForeColor = Theme.TextMuted;
                _copyAddrBtn.Enabled = false;
            }

            _retryBtn.Visible = on;
            _toggleBtn.SetText(on ? "关闭外网访问" : "开启外网访问");
            _toggleBtn.Enabled = !_busy;
            _retryBtn.Enabled = !_busy;
            _resetPwdBtn.Enabled = !_busy;

            string msg;
            if (_note != null) msg = _note;
            else if (!on) msg = "尚未开启。点击「开启外网访问」后，程序会尝试自动在路由器上建立端口映射；若路由器不支持 UPnP，请按提示手动设置端口转发。";
            else msg = st.Message ?? "";

            _msg.Text = msg;
            _msg.ForeColor = (on && !mapped) ? Theme.Warn : Theme.TextSecondary;
        }

        private void SetBusy(bool busy, string note)
        {
            _busy = busy;
            _note = note;
            RefreshState();
        }

        // ------------------------------------------------------------------ actions

        private void OnToggle()
        {
            if (_busy) return;
            if (_config.AllowRemote)
            {
                _config.AllowRemote = false;
                _config.Save();
                SetBusy(true, "正在关闭外网访问并清除端口映射…");
                RunWork(delegate { _remote.Disable(); return _remote.GetStatus(); }, "外网访问已关闭，端口映射已清除。");
            }
            else
            {
                StartEnable();
            }
        }

        private void StartEnable()
        {
            if (_busy) return;
            if (CannotEnable())
            {
                _note = "本机没有可用的网络地址或端口，无法开启外网访问。请检查网络连接后重启闪传。";
                RefreshState();
                return;
            }
            // Persist the switch first: even when UPnP fails, the user can finish with a manual port-forward.
            string pwd = RemoteSecurity.NormalizePassword(_config.AccessPassword);
            if (!string.Equals(pwd, _config.AccessPassword, StringComparison.Ordinal))
            {
                _config.AccessPassword = pwd;
                _config.Save();
            }
            _config.AllowRemote = true;
            _config.Save();
            SetBusy(true, "正在查找路由器并建立端口映射，通常需要几秒钟…");

            int port = _port;
            string ip = _localIp;
            RunWork(delegate { return _remote.Enable(port, ip); }, null);
        }

        private bool CannotEnable()
        {
            return _port < 1 || _port > 65535 || string.IsNullOrWhiteSpace(_localIp);
        }

        private void RunWork(Func<RemoteAccessStatus> work, string doneNote)
        {
            Task.Run(delegate
            {
                RemoteAccessStatus st = null;
                string err = null;
                try { st = work(); }
                catch (Exception ex) { err = ex.Message; }
                try
                {
                    if (!IsDisposed && IsHandleCreated) BeginInvoke((Action)delegate { OnWorkDone(err, doneNote); });
                }
                catch (ObjectDisposedException) { }
                catch (InvalidOperationException) { }
            });
        }

        private void OnWorkDone(string err, string doneNote)
        {
            if (IsDisposed) return;
            _busy = false;
            if (err != null)
            {
                _config.AllowRemote = false;
                _config.Save();
                _note = "操作失败：" + err + "。请稍后重试；若路由器不支持 UPnP，请手动添加端口转发：外部端口 " + AppInfo.DefaultTransferPort + "（TCP）→ " + PeerAddress.Format(_localIp, _port) + "。";
            }
            else
            {
                _note = doneNote;
            }
            RefreshState();
        }

        private void OnResetPassword()
        {
            if (_busy) return;
            _config.ResetAccessPassword();
            _config.Save();
            _pwdValue.Text = RemoteSecurity.FormatPassword(_config.AccessPassword);
            _msg.Text = "已生成新口令。旧口令不能再用于新连接，已建立的连接不受影响；如需立即断开，请关闭外网访问。";
            _msg.ForeColor = Theme.Warn;
        }

        private void CopyToClipboard(string text, string what)
        {
            if (string.IsNullOrEmpty(text))
            {
                _msg.Text = "暂无可复制的" + what + "。";
                _msg.ForeColor = Theme.TextSecondary;
                return;
            }
            try
            {
                Clipboard.SetText(text);
                _msg.Text = what + "已复制到剪贴板：" + text;
                _msg.ForeColor = Theme.Success;
            }
            catch (Exception ex)
            {
                _msg.Text = "复制失败：" + ex.Message;
                _msg.ForeColor = Theme.Danger;
            }
        }

        protected override void OnKeyDown(KeyEventArgs e)
        {
            base.OnKeyDown(e);
            if (e.KeyCode == Keys.Escape && !_busy) { Close(); e.SuppressKeyPress = true; }
        }
    }
}
