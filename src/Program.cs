using System;
using System.IO;
using System.Net;
using System.Runtime.InteropServices;
using System.Threading;
using System.Windows.Forms;

[assembly: System.Reflection.AssemblyTitle("闪传 LanDrop")]
[assembly: System.Reflection.AssemblyDescription("局域网与外网文件快传 · TLS 加密 · 单次最大 1 GB")]
[assembly: System.Reflection.AssemblyProduct("闪传 LanDrop")]
[assembly: System.Reflection.AssemblyCompany("LanDrop")]
[assembly: System.Reflection.AssemblyCopyright("Copyright © 2026 LanDrop")]
[assembly: System.Reflection.AssemblyVersion("2.0.0.0")]
[assembly: System.Reflection.AssemblyFileVersion("2.0.0.0")]
[assembly: System.Runtime.Versioning.TargetFramework(".NETFramework,Version=v4.8", FrameworkDisplayName = ".NET Framework 4.8")]

namespace LanDrop
{
    internal static class Program
    {
        [DllImport("shell32.dll", CharSet = CharSet.Unicode)]
        private static extern int SetCurrentProcessExplicitAppUserModelID(string appId);

        private static Mutex _mutex;

        [STAThread]
        private static int Main(string[] args)
        {
            string dataDir = null;
            bool allowMulti = false;
            string overrideName = null;
            for (int i = 0; i < args.Length; i++)
            {
                string a = args[i];
                if (string.Equals(a, "--allow-multi", StringComparison.OrdinalIgnoreCase)) allowMulti = true;
                else if (string.Equals(a, "--data-dir", StringComparison.OrdinalIgnoreCase) && i + 1 < args.Length) { dataDir = args[++i]; }
                else if (string.Equals(a, "--name", StringComparison.OrdinalIgnoreCase) && i + 1 < args.Length) { overrideName = args[++i]; }
            }

            try { SetCurrentProcessExplicitAppUserModelID(AppInfo.AppUserModelId); } catch { }
            try { ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12; } catch { }

            bool createdNew = true;
            if (!allowMulti)
            {
                try
                {
                    _mutex = new Mutex(true, @"Local\LanDrop.SingleInstance", out createdNew);
                }
                catch { createdNew = true; }
                if (!createdNew)
                {
                    MessageBox.Show("闪传已经在运行了。请切换到已打开的窗口；如果看不到，请检查任务栏通知区域。", "闪传 LanDrop", MessageBoxButtons.OK, MessageBoxIcon.Information);
                    return 0;
                }
            }

            try
            {
                Application.EnableVisualStyles();
                Application.SetCompatibleTextRenderingDefault(false);

                Theme.InitScale();
                Theme.InitFonts();

                AppPaths.Initialize(dataDir);
                AppConfig config;
                try { config = AppConfig.Load(); }
                catch { config = new AppConfig(); config.Normalize(); }
                // Remote access must be switched on again by hand after every start; an unclean exit must not leave it open.
                if (config.ClearRemoteAccessOnStartup())
                    AppLog.Warn("remote access was still enabled at startup; reset to disabled (enable it again in the app if needed)");
                if (!string.IsNullOrWhiteSpace(overrideName)) config.DeviceName = AppConfig.SanitizeDeviceName(overrideName);

                Application.SetUnhandledExceptionMode(UnhandledExceptionMode.CatchException);
                Application.ThreadException += delegate(object s, ThreadExceptionEventArgs e)
                {
                    AppLog.Error("UI exception", e.Exception);
                    MessageBox.Show("发生了一个错误：" + e.Exception.Message + "\r\n\r\n程序会继续运行，你可以重试刚才的操作。", "闪传 LanDrop", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                };
                AppDomain.CurrentDomain.UnhandledException += delegate(object s, UnhandledExceptionEventArgs e)
                {
                    AppLog.Error("fatal unhandled exception", e.ExceptionObject as Exception ?? new Exception(Convert.ToString(e.ExceptionObject)));
                };

                AppLog.Info("app starting version=" + AppInfo.Version + " os=" + Environment.OSVersion.VersionString + " clr=" + Environment.Version +
                            " device=" + config.DeviceName + " dataDir=" + AppPaths.DataDir + " allowRemote=" + config.AllowRemote +
                            " downloadDir=" + config.DownloadDir);
                using (LanDropService service = new LanDropService(config))
                {
                    service.Start();
                    using (MainForm form = new MainForm(service, config))
                    {
                        // Daily startup disclaimer: shown once per local calendar day, after the main window appears.
                        // Closing it in any way (button, Esc, Enter, X) counts as acknowledgement for that day.
                        if (config.NeedsDisclaimer(DateTime.Now))
                        {
                            form.Shown += delegate
                            {
                                try
                                {
                                    using (DisclaimerDialog d = new DisclaimerDialog()) d.ShowDialog(form);
                                    config.MarkDisclaimerShown(DateTime.Now);
                                    AppLog.Info("startup disclaimer acknowledged date=" + config.DisclaimerDate);
                                }
                                catch (Exception ex) { AppLog.Error("startup disclaimer failed", ex); }
                            };
                        }
                        Application.Run(form);
                    }
                }
                AppLog.Info("app exited normally");
                return 0;
            }
            catch (Exception ex)
            {
                AppLog.Error("startup failure", ex);
                try { MessageBox.Show("闪传启动失败：" + ex.Message + "\r\n\r\n" + ex.StackTrace, "闪传 LanDrop", MessageBoxButtons.OK, MessageBoxIcon.Error); } catch { }
                return 1;
            }
            finally
            {
                if (_mutex != null)
                {
                    try { _mutex.ReleaseMutex(); } catch { }
                    try { _mutex.Dispose(); } catch { }
                }
            }
        }
    }
}
