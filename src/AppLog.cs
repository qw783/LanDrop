using System;
using System.IO;
using System.Text;

namespace LanDrop
{
    /// <summary>
    /// Rolling diagnostic log stored next to config.json (landrop.log, rotated to landrop.old.log at 2 MB).
    /// Every method swallows its own failures and never logs passwords or access tokens.
    /// </summary>
    public static class AppLog
    {
        public const long MaxBytes = 2 * 1024 * 1024;
        private const int MaxLineLength = 1500;
        private static readonly object Sync = new object();
        private static readonly UTF8Encoding Utf8 = new UTF8Encoding(false);

        public static string LogFilePath
        {
            get
            {
                if (string.IsNullOrEmpty(AppPaths.DataDir)) return null;
                try { return Path.Combine(AppPaths.DataDir, "landrop.log"); } catch { return null; }
            }
        }

        public static string OldLogFilePath
        {
            get
            {
                if (string.IsNullOrEmpty(AppPaths.DataDir)) return null;
                try { return Path.Combine(AppPaths.DataDir, "landrop.old.log"); } catch { return null; }
            }
        }

        public static void Write(string line) { Append("INFO", line); }
        public static void Info(string line) { Append("INFO", line); }
        public static void Warn(string line) { Append("WARN", line); }

        public static void Error(string context, Exception ex)
        {
            Append("ERROR", (context ?? "") + (ex == null ? "" : " | " + Describe(ex)));
        }

        /// <summary>Formats an exception chain (type, message, inner exceptions) in a single log line.</summary>
        public static string Describe(Exception ex)
        {
            if (ex == null) return "";
            string text = ex.GetType().Name + ": " + ex.Message;
            Exception inner = ex.InnerException;
            int depth = 0;
            while (inner != null && depth < 4)
            {
                text += " <- " + inner.GetType().Name + ": " + inner.Message;
                inner = inner.InnerException;
                depth++;
            }
            return text;
        }

        /// <summary>Replaces line breaks and control characters so one event always stays on one log line.</summary>
        public static string Clean(string text)
        {
            if (text == null) return "";
            StringBuilder sb = new StringBuilder(Math.Min(text.Length, MaxLineLength) + 16);
            for (int i = 0; i < text.Length; i++)
            {
                char c = text[i];
                if (c == '\r' || c == '\n') sb.Append(" / ");
                else if (c == '\t') sb.Append(' ');
                else if (char.IsControl(c)) sb.Append(' ');
                else sb.Append(c);
                if (sb.Length >= MaxLineLength) { sb.Append("...(truncated)"); break; }
            }
            return sb.ToString();
        }

        private static void Append(string level, string message)
        {
            try
            {
                string file = LogFilePath;
                if (file == null) return;
                string line = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss.fff") + " [" + level + "] " + Clean(message) + "\r\n";
                byte[] bytes = Utf8.GetBytes(line);
                lock (Sync)
                {
                    Directory.CreateDirectory(AppPaths.DataDir);
                    RollIfNeeded(file, bytes.Length);
                    using (FileStream fs = new FileStream(file, FileMode.Append, FileAccess.Write, FileShare.ReadWrite | FileShare.Delete))
                    {
                        fs.Write(bytes, 0, bytes.Length);
                    }
                }
            }
            catch { }
        }

        private static void RollIfNeeded(string file, int incoming)
        {
            try
            {
                if (!File.Exists(file)) return;
                FileInfo fi = new FileInfo(file);
                if (fi.Length + incoming <= MaxBytes) return;
                string old = OldLogFilePath;
                if (string.IsNullOrEmpty(old)) return;
                try { if (File.Exists(old)) File.Delete(old); } catch { }
                try { File.Move(file, old); }
                catch { try { File.Delete(file); } catch { } }
            }
            catch { }
        }
    }
}
