using System;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Text;
using System.Windows.Forms;

namespace LanDrop
{
    public static class Theme
    {
        public static float Scale = 1f;

        public static readonly Color Bg = Color.FromArgb(244, 246, 251);
        public static readonly Color Card = Color.White;
        public static readonly Color CardBorder = Color.FromArgb(226, 231, 241);
        public static readonly Color Accent = Color.FromArgb(47, 107, 255);
        public static readonly Color AccentHover = Color.FromArgb(74, 128, 255);
        public static readonly Color AccentDown = Color.FromArgb(37, 88, 214);
        public static readonly Color AccentSoft = Color.FromArgb(232, 240, 255);
        public static readonly Color TextPrimary = Color.FromArgb(24, 32, 47);
        public static readonly Color TextSecondary = Color.FromArgb(99, 112, 138);
        public static readonly Color TextMuted = Color.FromArgb(147, 160, 181);
        public static readonly Color Success = Color.FromArgb(22, 163, 106);
        public static readonly Color SuccessSoft = Color.FromArgb(228, 247, 238);
        public static readonly Color Danger = Color.FromArgb(224, 74, 74);
        public static readonly Color DangerSoft = Color.FromArgb(253, 236, 236);
        public static readonly Color Warn = Color.FromArgb(214, 143, 34);
        public static readonly Color ProgressTrack = Color.FromArgb(233, 238, 247);
        public static readonly Color SideTop = Color.FromArgb(14, 26, 52);
        public static readonly Color SideBottom = Color.FromArgb(27, 63, 119);

        public static Font FontTitle, FontH2, FontH3, FontBody, FontBodyBold, FontSmall, FontSmallBold, FontTiny, FontAvatar, FontIcon, FontBig;

        static Theme()
        {
            InitFonts();
        }

        public static int S(int v) { return (int)Math.Round(v * Scale); }

        public static void InitScale()
        {
            try
            {
                using (Graphics g = Graphics.FromHwnd(IntPtr.Zero)) Scale = g.DpiX / 96f;
            }
            catch { Scale = 1f; }
            if (Scale < 0.99f) Scale = 1f;
            if (Scale > 3f) Scale = 3f;
        }

        private static Font MakeFont(string family, float size, FontStyle style)
        {
            try { return new Font(family, size, style, GraphicsUnit.Point); }
            catch { return new Font(FontFamily.GenericSansSerif, size, style, GraphicsUnit.Point); }
        }

        public static void InitFonts()
        {
            string ui = "Microsoft YaHei UI";
            FontTitle = MakeFont(ui, 21f, FontStyle.Bold);
            FontBig = MakeFont(ui, 17f, FontStyle.Bold);
            FontH2 = MakeFont(ui, 13f, FontStyle.Bold);
            FontH3 = MakeFont(ui, 10.5f, FontStyle.Bold);
            FontBody = MakeFont(ui, 9.5f, FontStyle.Regular);
            FontBodyBold = MakeFont(ui, 9.5f, FontStyle.Bold);
            FontSmall = MakeFont(ui, 8.5f, FontStyle.Regular);
            FontSmallBold = MakeFont(ui, 8.5f, FontStyle.Bold);
            FontTiny = MakeFont(ui, 8f, FontStyle.Regular);
            FontAvatar = MakeFont(ui, 15f, FontStyle.Bold);
            FontIcon = MakeFont("Segoe UI Symbol", 12f, FontStyle.Bold);
        }

        public static GraphicsPath RoundRect(RectangleF r, float radius)
        {
            GraphicsPath path = new GraphicsPath();
            float d = radius * 2f;
            if (d <= 0) { path.AddRectangle(r); return path; }
            if (d > r.Width) d = r.Width;
            if (d > r.Height) d = r.Height;
            path.AddArc(r.X, r.Y, d, d, 180, 90);
            path.AddArc(r.Right - d, r.Y, d, d, 270, 90);
            path.AddArc(r.Right - d, r.Bottom - d, d, d, 0, 90);
            path.AddArc(r.X, r.Bottom - d, d, d, 90, 90);
            path.CloseFigure();
            return path;
        }

        public static void FillRound(Graphics g, RectangleF r, float radius, Color color)
        {
            using (GraphicsPath p = RoundRect(r, radius))
            using (SolidBrush b = new SolidBrush(color)) g.FillPath(b, p);
        }

        public static void DrawRound(Graphics g, RectangleF r, float radius, Color color, float width)
        {
            using (GraphicsPath p = RoundRect(r, radius))
            using (Pen pen = new Pen(color, width)) g.DrawPath(pen, p);
        }

        public static void HighQuality(Graphics g)
        {
            g.SmoothingMode = SmoothingMode.AntiAlias;
            g.PixelOffsetMode = PixelOffsetMode.HighQuality;
            g.TextRenderingHint = TextRenderingHint.ClearTypeGridFit;
            g.InterpolationMode = InterpolationMode.HighQualityBicubic;
        }

        public static void DrawTextEllipsis(Graphics g, string text, Font font, Color color, Rectangle bounds, StringAlignment hAlign)
        {
            if (string.IsNullOrEmpty(text)) return;
            using (StringFormat sf = new StringFormat(StringFormatFlags.NoWrap))
            {
                sf.Trimming = StringTrimming.EllipsisCharacter;
                sf.Alignment = hAlign;
                sf.LineAlignment = StringAlignment.Center;
                sf.FormatFlags |= StringFormatFlags.NoClip;
                using (SolidBrush b = new SolidBrush(color)) g.DrawString(text, font, b, bounds, sf);
            }
        }

        public static void DrawTextCenter(Graphics g, string text, Font font, Color color, Rectangle bounds)
        {
            using (StringFormat sf = new StringFormat())
            {
                sf.Alignment = StringAlignment.Center;
                sf.LineAlignment = StringAlignment.Center;
                using (SolidBrush b = new SolidBrush(color)) g.DrawString(text, font, b, bounds, sf);
            }
        }

        public static string ShortenPath(string path, int maxChars)
        {
            if (string.IsNullOrEmpty(path) || path.Length <= maxChars) return path ?? "";
            return "…" + path.Substring(path.Length - maxChars + 1);
        }
    }
}