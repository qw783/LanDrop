using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Reflection;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using LanDrop;

/// <summary>
/// 2.0 regression tests: diagnostic log, disk reserve, retry eligibility, framed-data negotiation, legacy interop,
/// in-band abort handling, preflight checks and truncated-source handling. Run from TestRunner.RunAll().
/// </summary>
internal static partial class TestRunner
{
    private const long BigFileSize = 512L * 1024 * 1024;
    private static string _srcV2;

    // ------------------------------------------------------------------ helpers

    private static string LogText()
    {
        string path = AppLog.LogFilePath;
        if (string.IsNullOrEmpty(path)) return "";
        try
        {
            using (FileStream fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
            using (StreamReader sr = new StreamReader(fs, Encoding.UTF8))
                return sr.ReadToEnd();
        }
        catch { return ""; }
    }

    private static string LogLine(string needle)
    {
        if (string.IsNullOrEmpty(needle)) return null;
        string text = LogText();
        if (text.Length == 0) return null;
        string[] lines = text.Split(new string[] { "\r\n", "\n" }, StringSplitOptions.None);
        for (int i = 0; i < lines.Length; i++)
        {
            if (lines[i].IndexOf(needle, StringComparison.Ordinal) >= 0) return lines[i];
        }
        return null;
    }

    private static bool WaitLog(string needle)
    {
        return WaitFor(delegate { return LogLine(needle) != null; }, 3000);
    }

    /// <summary>Waits until no ".landrop-*" temp file is left below dir.</summary>
    private static bool NoTemp(string dir)
    {
        return WaitFor(delegate
        {
            try { return Directory.GetFiles(dir, ".landrop-*", SearchOption.AllDirectories).Length == 0; }
            catch { return false; }
        }, 5000);
    }

    /// <summary>Waits until no temp file and no committed file with this name exist below dir (failed transfer cleanup).</summary>
    private static bool WaitClean(string dir, string fileName)
    {
        return WaitFor(delegate
        {
            try
            {
                if (File.Exists(Path.Combine(dir, fileName))) return false;
                return Directory.GetFiles(dir, ".landrop-*", SearchOption.AllDirectories).Length == 0;
            }
            catch { return false; }
        }, 5000);
    }

    private static string ShaBytes(byte[] data)
    {
        using (SHA256 sha = SHA256.Create())
            return BitConverter.ToString(sha.ComputeHash(data)).Replace("-", "").ToLowerInvariant();
    }

    private static void MakeBigFile(string path, long size)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(path));
        using (FileStream fs = new FileStream(path, FileMode.Create, FileAccess.ReadWrite, FileShare.ReadWrite | FileShare.Delete))
            fs.SetLength(size);
    }

    private static void SetFileLength(string path, long size)
    {
        using (FileStream fs = new FileStream(path, FileMode.Open, FileAccess.ReadWrite, FileShare.ReadWrite | FileShare.Delete))
            fs.SetLength(size);
    }

    private static string DescribeResult(Result r)
    {
        if (r == null) return "result=null";
        return "ok=" + r.Ok + " error=" + (r.Error ?? "");
    }

    private static string DescribeTask(TransferTask t)
    {
        if (t == null) return " task=null";
        return " taskStatus=" + t.Status + " error=" + (t.Error ?? "") + " bytes=" + t.TransferredBytes + "/" + t.TotalBytes + " text=" + t.StatusText;
    }

    // ------------------------------------------------------------------ raw protocol clients

    /// <summary>Connects like a 1.1.0 client: TCP + TLS + legacy auth JSON (no Features / ClientVersion fields).</summary>
    private static SslStream RawOpenLegacy(out TcpClient c, out AuthResult authReply)
    {
        c = new TcpClient();
        c.Connect("127.0.0.1", _b.TransferPort);
        SslStream s = SecureChannel.ConnectAsync(c, "127.0.0.1", 8000, CancellationToken.None).GetAwaiter().GetResult();
        byte[] legacyAuth = Encoding.UTF8.GetBytes("{\"Token\":\"\",\"SenderName\":\"OldClient\"}");
        Wire.WriteFrameAsync(s, Wire.TypeAuth, legacyAuth, CancellationToken.None).GetAwaiter().GetResult();
        Frame fr = Wire.ReadFrameAsync(s, c.Client, 8000, CancellationToken.None).GetAwaiter().GetResult();
        authReply = fr != null && fr.Type == Wire.TypeAuthResult ? Wire.Deserialize<AuthResult>(fr.Payload) : null;
        return s;
    }

    /// <summary>Full 1.1.0-style transfer: raw bytes followed by a TypeComplete frame, expects a TypeResult reply.</summary>
    private static string RawLegacySend(byte[] data, string name, out int serverFeatures, out string detail)
    {
        serverFeatures = -1;
        detail = "";
        TcpClient c = null;
        SslStream s = null;
        try
        {
            AuthResult ar;
            s = RawOpenLegacy(out c, out ar);
            if (ar == null || !ar.Ok) { detail = "no auth reply"; return "NOAUTH"; }
            serverFeatures = ar.Features;
            Offer o = new Offer { BatchId = Guid.NewGuid().ToString("N"), SenderName = "RawSender", IsFolder = false, TotalSize = data.Length };
            o.Files.Add(new OfferFile { Path = name, Size = data.Length });
            Wire.WriteFrameAsync(s, Wire.TypeOffer, o, CancellationToken.None).GetAwaiter().GetResult();
            Frame fr = Wire.ReadFrameAsync(s, c.Client, 8000, CancellationToken.None).GetAwaiter().GetResult();
            Response r = fr != null && fr.Type == Wire.TypeResponse ? Wire.Deserialize<Response>(fr.Payload) : null;
            if (r == null) return "NORESULT";
            if (!r.Accept) { detail = r.Reason ?? ""; return "DECLINED " + detail; }
            s.Write(data, 0, data.Length);
            s.Flush();
            Completion comp = new Completion { BatchId = o.BatchId };
            comp.Hashes.Add(new FileDigest { Path = name, Sha256 = ShaBytes(data) });
            Wire.WriteFrameAsync(s, Wire.TypeComplete, comp, CancellationToken.None).GetAwaiter().GetResult();
            fr = Wire.ReadFrameAsync(s, c.Client, 15000, CancellationToken.None).GetAwaiter().GetResult();
            Result res = fr != null && fr.Type == Wire.TypeResult ? Wire.Deserialize<Result>(fr.Payload) : null;
            if (res == null) return "NORESULT";
            detail = res.Error ?? "";
            return res.Ok ? "OK" : "FAILED " + detail;
        }
        catch (Exception ex)
        {
            detail = ex.GetType().Name + ": " + ex.Message;
            return "EX " + detail;
        }
        finally
        {
            try { if (s != null) s.Dispose(); } catch { }
            try { if (c != null) c.Close(); } catch { }
        }
    }

    private sealed class FramedRawSession : IDisposable
    {
        public TcpClient C;
        public SslStream S;
        public Offer Offer;
        public TransferTask Recv;

        public void Dispose()
        {
            try { if (S != null) S.Dispose(); } catch { }
            try { if (C != null) C.Close(); } catch { }
        }
    }

    /// <summary>Opens a 2.0 raw session (Features=FeatureFramedData), sends one offer and returns after it is accepted.</summary>
    private static FramedRawSession OpenFramedOffer(string name, long size, out Response resp)
    {
        resp = null;
        TcpClient c = new TcpClient();
        c.Connect("127.0.0.1", _b.TransferPort);
        SslStream s = SecureChannel.ConnectAsync(c, "127.0.0.1", 8000, CancellationToken.None).GetAwaiter().GetResult();
        FramedRawSession sess = new FramedRawSession();
        sess.C = c;
        sess.S = s;
        try
        {
            AuthRequest auth = new AuthRequest { Token = "", SenderName = "RawV2", Features = Wire.FeatureFramedData, ClientVersion = "2.0-test" };
            Wire.WriteFrameAsync(s, Wire.TypeAuth, auth, CancellationToken.None).GetAwaiter().GetResult();
            Frame fr = Wire.ReadFrameAsync(s, c.Client, 8000, CancellationToken.None).GetAwaiter().GetResult();
            AuthResult ar = fr != null && fr.Type == Wire.TypeAuthResult ? Wire.Deserialize<AuthResult>(fr.Payload) : null;
            if (ar == null || !ar.Ok || (ar.Features & Wire.FeatureFramedData) == 0)
                throw new InvalidOperationException("framed raw auth failed: " + (ar == null ? "no reply" : ar.Ok + "/" + ar.Features + "/" + ar.Error));
            Offer o = new Offer { BatchId = Guid.NewGuid().ToString("N"), SenderName = "RawSender", IsFolder = false, TotalSize = size };
            o.Files.Add(new OfferFile { Path = name, Size = size });
            sess.Offer = o;
            Wire.WriteFrameAsync(s, Wire.TypeOffer, o, CancellationToken.None).GetAwaiter().GetResult();
            fr = Wire.ReadFrameAsync(s, c.Client, 8000, CancellationToken.None).GetAwaiter().GetResult();
            resp = fr != null && fr.Type == Wire.TypeResponse ? Wire.Deserialize<Response>(fr.Payload) : null;
            if (resp == null || !resp.Accept)
                throw new InvalidOperationException("framed raw offer not accepted: " + (resp == null ? "no reply" : resp.Reason));
            TransferTask t = null;
            WaitFor(delegate
            {
                t = _b.GetTasks().FirstOrDefault(x => x.Direction == TransferDirection.Receive && x.Title == name);
                return t != null;
            }, 5000);
            sess.Recv = t;
            return sess;
        }
        catch
        {
            sess.Dispose();
            throw;
        }
    }

    private static void SendChunk(FramedRawSession sess, byte[] chunk)
    {
        Wire.WriteFrameAsync(sess.S, Wire.TypeData, chunk, 0, chunk.Length, CancellationToken.None).GetAwaiter().GetResult();
    }

    private static Result ReadRawResult(FramedRawSession sess)
    {
        try
        {
            Frame rf = Wire.ReadFrameAsync(sess.S, sess.C.Client, 8000, CancellationToken.None).GetAwaiter().GetResult();
            if (rf == null || rf.Type != Wire.TypeResult) return null;
            return Wire.Deserialize<Result>(rf.Payload);
        }
        catch { return null; }
    }

    /// <summary>A receiver frozen at the 1.1.0 protocol level: advertises no features, expects raw bytes after the offer.</summary>
    private sealed class FakeLegacyReceiver : IDisposable
    {
        private readonly TcpListener _listener;
        private readonly Thread _thread;
        private readonly X509Certificate2 _cert;
        private readonly ManualResetEvent _done = new ManualResetEvent(false);
        private volatile TcpClient _client;
        public int Port { get; private set; }
        public volatile string Phase = "init";
        public volatile string Error = "";
        public long ReceivedBytes;
        public volatile string CompletionSha = "";
        public volatile bool CompletionHashMatched;
        public volatile bool SawAuthRequest;

        public FakeLegacyReceiver()
        {
            _cert = SecureChannel.CreateServerCertificate("Legacy Fake");
            _listener = new TcpListener(IPAddress.Loopback, 0);
            _listener.Start();
            Port = ((IPEndPoint)_listener.LocalEndpoint).Port;
            _thread = new Thread(Run);
            _thread.IsBackground = true;
            _thread.Start();
        }

        public bool WaitDone(int ms) { return _done.WaitOne(ms); }

        private void Run()
        {
            try
            {
                TcpClient client = _listener.AcceptTcpClient();
                _client = client;
                try { client.NoDelay = true; client.ReceiveTimeout = 15000; client.SendTimeout = 15000; } catch { }
                Phase = "tls";
                SslStream s = SecureChannel.AcceptAsync(client, _cert, 8000, CancellationToken.None).GetAwaiter().GetResult();
                using (s)
                {
                    Phase = "auth";
                    Frame f = Wire.ReadFrameAsync(s, client.Client, 8000, CancellationToken.None).GetAwaiter().GetResult();
                    AuthRequest ar = f != null && f.Type == Wire.TypeAuth ? Wire.Deserialize<AuthRequest>(f.Payload) : null;
                    SawAuthRequest = ar != null;
                    Wire.WriteFrameAsync(s, Wire.TypeAuthResult, new AuthResult { Ok = true, Features = 0 }, CancellationToken.None).GetAwaiter().GetResult();
                    Phase = "offer";
                    f = Wire.ReadFrameAsync(s, client.Client, 8000, CancellationToken.None).GetAwaiter().GetResult();
                    Offer offer = f != null && f.Type == Wire.TypeOffer ? Wire.Deserialize<Offer>(f.Payload) : null;
                    if (offer == null || offer.Files == null || offer.Files.Count != 1 || offer.TotalSize <= 0)
                    {
                        Error = "no-offer";
                        Phase = "error";
                        return;
                    }
                    Wire.WriteFrameAsync(s, Wire.TypeResponse, new Response { Accept = true }, CancellationToken.None).GetAwaiter().GetResult();
                    Phase = "data";
                    byte[] buf = new byte[64 * 1024];
                    long total = offer.TotalSize;
                    long got = 0;
                    string shaHex;
                    using (SHA256 sha = SHA256.Create())
                    {
                        while (got < total)
                        {
                            int want = (int)Math.Min((long)buf.Length, total - got);
                            int n;
                            try { n = s.Read(buf, 0, want); }
                            catch (IOException) { n = 0; }
                            if (n <= 0)
                            {
                                Error = "eof-at-" + got;
                                Phase = "closed-early";
                                return;
                            }
                            sha.TransformBlock(buf, 0, n, null, 0);
                            got += n;
                            ReceivedBytes = got;
                        }
                        sha.TransformFinalBlock(new byte[0], 0, 0);
                        shaHex = BitConverter.ToString(sha.Hash).Replace("-", "").ToLowerInvariant();
                    }
                    Phase = "complete";
                    f = Wire.ReadFrameAsync(s, client.Client, 8000, CancellationToken.None).GetAwaiter().GetResult();
                    Completion comp = f != null && f.Type == Wire.TypeComplete ? Wire.Deserialize<Completion>(f.Payload) : null;
                    if (comp == null)
                    {
                        Error = "no-complete";
                        Phase = "error";
                        return;
                    }
                    string reported = comp.Hashes != null && comp.Hashes.Count == 1 && comp.Hashes[0] != null ? comp.Hashes[0].Sha256 : null;
                    CompletionSha = reported ?? "";
                    CompletionHashMatched = comp.BatchId == offer.BatchId && string.Equals(reported, shaHex, StringComparison.OrdinalIgnoreCase);
                    Result result = new Result();
                    result.Ok = CompletionHashMatched;
                    result.Error = CompletionHashMatched ? null : "hash mismatch";
                    result.SavedTo = CompletionHashMatched ? "legacy-fake" : null;
                    Wire.WriteFrameAsync(s, Wire.TypeResult, result, CancellationToken.None).GetAwaiter().GetResult();
                    Phase = "done";
                }
            }
            catch (Exception ex)
            {
                if (Phase != "closed-early")
                {
                    Error = ex.GetType().Name + ": " + ex.Message;
                    Phase = "error";
                }
            }
            finally { _done.Set(); }
        }

        public void Dispose()
        {
            try { _listener.Stop(); } catch { }
            TcpClient c = _client;
            if (c != null) { try { c.Close(); } catch { } }
            try { _thread.Join(1500); } catch { }
            try { _cert.Dispose(); } catch { }
        }
    }

    // ------------------------------------------------------------------ test suite

    private static void RunV2Tests()
    {
        _srcV2 = Path.Combine(_root, "srcV2");
        Directory.CreateDirectory(_srcV2);
        SetBAccept();

        TestV2Unit();
        TestFramedEndToEnd();
        TestLegacyRawClient();
        TestNewSenderToLegacyReceiver();
        TestPreflightLockedSource();
        TestFramedAbortCases();
        TestRawClientMidStreamClose();
        TestFramedTruncatedSource();
        TestRawSenderTruncatedSource();
        TestRetry();
        TestSecurityHardening();
    }

    private static void TestSecurityHardening()
    {
        Console.WriteLine("== security: outgoing tasks never adopt a remote-supplied SavedTo");
        string name = "hardening.bin";
        string srcDir = Path.Combine(_srcV2, "hardening");
        Directory.CreateDirectory(srcDir);
        string path = Path.Combine(srcDir, name);
        WriteBytes(path, Pattern(256 * 1024 + 3, 51));
        SetBAccept();
        TransferTask sent = SendAndWait(MakeOffer("TestA", path), 15000);
        Check(sent.Status == TransferStatus.Completed, "hardening send completed (" + sent.Status + " " + sent.Error + ")");
        Check(string.Equals(sent.SavedTo, srcDir, StringComparison.OrdinalIgnoreCase), "sender SavedTo is the local source folder, not the receiver's path (savedTo=" + sent.SavedTo + ")");
        Check(!string.Equals(sent.SavedTo, _dirB, StringComparison.OrdinalIgnoreCase), "sender SavedTo is not the receiver download dir");
        Check(LocalPathSafety.IsSafeLocalPath(sent.SavedTo), "sender SavedTo passes local path validation");
        TransferTask recv = _b.GetTasks().FirstOrDefault(x => x.Direction == TransferDirection.Receive && x.Title == name);
        Check(recv != null && string.Equals(recv.SavedTo, _dirB, StringComparison.OrdinalIgnoreCase), "receiver SavedTo stays its own download dir (savedTo=" + (recv == null ? "null" : recv.SavedTo) + ")");
        Check(recv != null && LocalPathSafety.IsSafeLocalPath(recv.SavedTo), "receiver SavedTo passes local path validation");

        Console.WriteLine("== security: LocalPathSafety (explorer argument injection / UNC / device paths)");
        string[] badPaths = { null, "", "relative\\dir", "C:\\dl\\evil\" /e,hack", "C:\\dl\\bad\nname", "C:\\dl\\bad\tname", "\\\\attacker\\share\\x", "//attacker/share/x", "\\\\?\\C:\\dl", "." };
        int badOk = 0; string badSample = "";
        foreach (string b in badPaths) { if (LocalPathSafety.IsSafeLocalPath(b)) { badOk++; badSample = b; } }
        Check(badOk == 0, "unsafe paths rejected (" + badOk + " accepted, sample=" + badSample + ")");
        Check(LocalPathSafety.IsSafeLocalPath("C:\\Users\\me\\Downloads"), "normal drive path accepted");
        Check(LocalPathSafety.IsSafeLocalPath("D:\\photo 2026\\trip"), "unicode/space path accepted");

        Console.WriteLine("== security: password attempt is counted before it is verified");
        MethodInfo authMethod = typeof(LanDropService).GetMethod("AuthorizeConnection", BindingFlags.Instance | BindingFlags.NonPublic, null,
            new Type[] { typeof(Frame), typeof(string), typeof(bool).MakeByRefType(), typeof(AuthRequest).MakeByRefType() }, null);
        bool savedAllow = _b.Config.AllowRemote; string savedPwd = _b.Config.AccessPassword;
        string ip = "203.0.113.201"; string ip2 = "203.0.113.202";
        try
        {
            _b.Config.AllowRemote = true;
            _b.Config.AccessPassword = RemoteSecurity.NormalizePassword("K7M2QX9PAB");
            _b.AuthThrottle.Reset(ip); _b.AuthThrottle.Reset(ip2);
            Frame wrong = new Frame { Type = Wire.TypeAuth, Payload = Wire.Serialize(new AuthRequest { Token = "AAAAA-BBBBB", SenderName = "x" }) };
            Frame ok = new Frame { Type = Wire.TypeAuth, Payload = Wire.Serialize(new AuthRequest { Token = "K7M2-QX9PAB", SenderName = "x" }) };
            Func<Frame, string, AuthResult> authorize = delegate(Frame fr, string source)
            {
                object[] a = new object[] { fr, source, null, null };
                return (AuthResult)authMethod.Invoke(_b, a);
            };
            bool allGood = true;
            for (int round = 0; round < 3; round++)
            {
                for (int i = 0; i < AuthThrottle.MaxFailures - 1; i++) { if (authorize(wrong, ip).Ok) allGood = false; }
                if (!authorize(ok, ip).Ok) allGood = false;
                if (_b.AuthThrottle.IsLocked(ip)) allGood = false;
            }
            Check(allGood, "4 wrong + 1 correct repeated 3 times: correct login still accepted each time, never locked");
            for (int i = 0; i < AuthThrottle.MaxFailures; i++) authorize(wrong, ip);
            Check(_b.AuthThrottle.IsLocked(ip) && !authorize(ok, ip).Ok, "5 consecutive wrong attempts lock the IP");

            const int burst = 20;
            ManualResetEventSlim gate = new ManualResetEventSlim(false);
            List<Thread> threads = new List<Thread>();
            for (int i = 0; i < burst; i++)
            {
                Thread th = new Thread(delegate() { gate.Wait(); try { authorize(wrong, ip2); } catch { } });
                th.IsBackground = true; th.Start(); threads.Add(th);
            }
            gate.Set();
            foreach (Thread th in threads) th.Join(5000);
            Check(_b.AuthThrottle.IsLocked(ip2) && !authorize(ok, ip2).Ok, "parallel wrong-password burst ends locked (" + burst + " concurrent attempts)");
        }
        finally
        {
            _b.Config.AllowRemote = savedAllow;
            _b.Config.AccessPassword = savedPwd;
            _b.AuthThrottle.Reset(ip); _b.AuthThrottle.Reset(ip2);
        }

        Console.WriteLine("== security: incoming connection cap");
        Check(LanDropService.MaxIncomingConnections == 64, "incoming connection cap is 64");
        List<TcpClient> idle = new List<TcpClient>();
        for (int i = 0; i < LanDropService.MaxIncomingConnections + 8; i++)
        {
            TcpClient c = new TcpClient();
            try { c.Connect("127.0.0.1", _b.TransferPort); idle.Add(c); }
            catch { try { c.Close(); } catch { } }
        }
        Check(idle.Count >= LanDropService.MaxIncomingConnections + 8, "opened " + idle.Count + " idle connections (TLS handshake never starts)");
        Thread.Sleep(400);
        foreach (TcpClient c in idle) { try { c.Close(); } catch { } }
        FieldInfo connField = typeof(LanDropService).GetField("_incomingConnections", BindingFlags.Instance | BindingFlags.NonPublic);
        bool drained = WaitFor(delegate { return connField != null && (int)connField.GetValue(_b) == 0; }, 8000);
        Check(drained, "incoming connection counter returns to 0 after burst clients close (value=" + (connField == null ? "n/a" : Convert.ToString(connField.GetValue(_b))) + ")");
        string capName = "cap-after.bin";
        string capPath = Path.Combine(_srcV2, capName);
        WriteBytes(capPath, Pattern(64 * 1024 + 1, 53));
        TransferTask after = SendAndWait(MakeOffer("TestA", capPath), 15000);
        Check(after.Status == TransferStatus.Completed, "service still accepts a normal transfer after an idle-connection burst (" + after.Status + " " + after.Error + ")");

        Console.WriteLine("== security: remote access is off after every restart");
        AppPaths.Initialize(Path.Combine(_root, "dataCfg"));
        AppConfig cfg = new AppConfig();
        cfg.DeviceName = "CfgTest";
        cfg.DownloadDir = _dirA;
        cfg.AllowRemote = true;
        cfg.AccessPassword = RemoteSecurity.NormalizePassword("K7M2QX9PAB");
        cfg.Save();
        AppConfig reloaded = AppConfig.Load();
        Check(reloaded.AllowRemote, "AllowRemote is persisted while running");
        Check(reloaded.ClearRemoteAccessOnStartup(), "stale AllowRemote flag is reported and cleared on startup");
        Check(!reloaded.AllowRemote, "AllowRemote is false after startup reset");
        Check(!AppConfig.Load().AllowRemote, "startup reset is written to config.json");
        Check(!AppConfig.Load().ClearRemoteAccessOnStartup(), "second startup reset is a no-op");
        Check(AppConfig.Load().AccessPassword == "K7M2QX9PAB", "password survives startup reset");
        AppConfig again = AppConfig.Load();
        again.DeviceName = "CfgTest2";
        again.Save();
        Check(AppConfig.Load().DeviceName == "CfgTest2", "repeated atomic save keeps the latest config");
        Check(!File.Exists(AppPaths.ConfigFile + ".tmp"), "no temp config file left behind");
        AppPaths.Initialize(Path.Combine(_root, "dataB"));
    }
    private static void TestV2Unit()
    {
        Console.WriteLine("== v2 unit: AppLog");
        string cleaned = AppLog.Clean("line1\r\nline2\tcol\0end");
        Check(cleaned.IndexOf('\r') < 0 && cleaned.IndexOf('\n') < 0 && cleaned.IndexOf('\0') < 0, "AppLog.Clean removes CR/LF/NUL: [" + cleaned + "]");
        Check(cleaned == "line1 /  / line2 col end", "AppLog.Clean maps line breaks to \" / \" and tabs/controls to spaces: [" + cleaned + "]");
        string longLine = AppLog.Clean(new string('x', 4000));
        Check(longLine.Length == 1514 && longLine.EndsWith("...(truncated)"), "AppLog.Clean truncates long lines to 1500 chars + marker (len=" + longLine.Length + ")");
        Check(AppLog.Clean(null) == "", "AppLog.Clean(null) is empty");
        Check(AppLog.MaxBytes == 2L * 1024 * 1024, "log rotates at 2 MB");
        Check(AppLog.OldLogFilePath != null && Path.GetFileName(AppLog.OldLogFilePath) == "landrop.old.log" && AppLog.LogFilePath != null && Path.GetFileName(AppLog.LogFilePath) == "landrop.log", "log files are landrop.log / landrop.old.log");
        Check(File.Exists(AppLog.LogFilePath), "diagnostic log file is being written (" + AppLog.LogFilePath + ")");

        Console.WriteLine("== v2 unit: receiver disk reserve");
        long reserve = LanDropService.DiskReserveBytes;
        Check(reserve == 64L * 1024 * 1024, "disk reserve is 64 MB");
        string diskErr;
        Check(LanDropService.HasEnoughSpaceFor(1000, 1000 + reserve, out diskErr) && diskErr == null, "exact free space (need + reserve) accepted");
        Check(!LanDropService.HasEnoughSpaceFor(1000, 1000 + reserve - 1, out diskErr) && diskErr != null &&
              diskErr.StartsWith("接收方磁盘空间不足：需要约 ") && diskErr.Contains("另需保留"), "one byte short of reserve rejected: " + diskErr);
        Check(LanDropService.HasEnoughSpaceFor(-5, reserve, out diskErr), "negative requirement treated as zero");
        Check(!LanDropService.HasEnoughSpaceFor(3L * 1024 * 1024 * 1024, 3L * 1024 * 1024 * 1024, out diskErr), "3 GB batch into 3 GB free rejected because of the reserve");

        Console.WriteLine("== v2 unit: retry eligibility (TaskRow.CanRetry)");
        Offer dummy = new Offer();
        Check(new TaskRow(new TransferTask { Direction = TransferDirection.Send, Status = TransferStatus.Failed, SendOffer = dummy }).CanRetry, "send + Failed + offer -> retryable");
        Check(new TaskRow(new TransferTask { Direction = TransferDirection.Send, Status = TransferStatus.Cancelled, SendOffer = dummy }).CanRetry, "send + Cancelled + offer -> retryable");
        Check(new TaskRow(new TransferTask { Direction = TransferDirection.Send, Status = TransferStatus.Declined, SendOffer = dummy }).CanRetry, "send + Declined + offer -> retryable");
        Check(!new TaskRow(new TransferTask { Direction = TransferDirection.Send, Status = TransferStatus.Completed, SendOffer = dummy }).CanRetry, "send + Completed -> not retryable");
        Check(!new TaskRow(new TransferTask { Direction = TransferDirection.Send, Status = TransferStatus.Failed, SendOffer = null }).CanRetry, "send + Failed without stored offer -> not retryable");
        Check(!new TaskRow(new TransferTask { Direction = TransferDirection.Send, Status = TransferStatus.Transferring, SendOffer = dummy }).CanRetry, "send + Transferring -> not retryable");
        Check(!new TaskRow(new TransferTask { Direction = TransferDirection.Receive, Status = TransferStatus.Failed, SendOffer = dummy }).CanRetry, "receive + Failed -> not retryable");
    }

    private static void TestFramedEndToEnd()
    {
        Console.WriteLine("== v2 e2e: 2.0 sender -> 2.0 receiver negotiates framed data");
        string name = "framed.bin";
        string path = Path.Combine(_srcV2, name);
        byte[] data = Pattern(3 * 1024 * 1024 + 123, 21);
        WriteBytes(path, data);
        TransferTask t = SendAndWait(MakeOffer("TestA", path), 15000);
        Check(t.Status == TransferStatus.Completed, "framed 2.0 send completed (" + t.Status + " " + t.Error + ")");
        Check(File.Exists(Path.Combine(_dirB, name)) && Sha(Path.Combine(_dirB, name)) == Sha(path), "framed 2.0 receive content matches");
        TransferTask recv = _b.GetTasks().FirstOrDefault(x => x.Direction == TransferDirection.Receive && x.Title == name);
        Check(recv != null && recv.Status == TransferStatus.Completed, "framed 2.0 receive task completed" + DescribeTask(recv));
        Check(recv != null && LogLine("recv start task=" + recv.Id + " remote=127.0.0.1 mode=framed-data bytes=" + data.Length + " files=1") != null, "log: receiver uses framed-data");
        Check(LogLine("send start task=" + t.Id) != null, "log: send start recorded");
        Check(LogLine("send auth ok task=" + t.Id + " endpoint=127.0.0.1:" + _b.TransferPort + " remote=False remoteFeatures=1 mode=framed-data") != null, "log: sender negotiated framed-data");
        Check(recv != null && LogLine("recv completed task=" + recv.Id + " remote=127.0.0.1 mode=framed-data bytes=" + data.Length + " files=1") != null, "log: receive completed in framed-data mode");
        Check(LogLine("send completed task=" + t.Id + " endpoint=127.0.0.1:" + _b.TransferPort + " mode=framed-data bytes=" + data.Length + " files=1") != null, "log: send completed in framed-data mode");
        Check(NoTemp(_dirB), "no temp files left after framed receive");
    }

    private static void TestLegacyRawClient()
    {
        Console.WriteLine("== v2 compat: 1.1.0-style raw client -> 2.0 receiver");
        string name = "legacy.bin";
        byte[] data = Pattern(600 * 1024 + 5, 23);
        int features = -1;
        string detail;
        string outcome = RawLegacySend(data, name, out features, out detail);
        Check(outcome == "OK", "legacy raw send accepted and verified (" + outcome + " " + detail + ")");
        Check(features == Wire.FeatureFramedData, "receiver advertises FeatureFramedData in AuthResult (features=" + features + ")");
        Check(File.Exists(Path.Combine(_dirB, name)) && Sha(Path.Combine(_dirB, name)) == ShaBytes(data), "legacy raw receive content matches");
        TransferTask recv = _b.GetTasks().FirstOrDefault(x => x.Direction == TransferDirection.Receive && x.Title == name);
        Check(recv != null && recv.Status == TransferStatus.Completed, "legacy raw receive task completed" + DescribeTask(recv));
        Check(LogLine("recv auth remote=127.0.0.1 remoteNetwork=False client=1.x clientFeatures=0 ok=True") != null, "log: legacy client detected as 1.x / 0 features");
        Check(recv != null && LogLine("recv start task=" + recv.Id + " remote=127.0.0.1 mode=raw-stream bytes=" + data.Length + " files=1") != null, "log: legacy client served in raw-stream mode");
        Check(recv != null && LogLine("recv completed task=" + recv.Id + " remote=127.0.0.1 mode=raw-stream bytes=" + data.Length + " files=1") != null, "log: raw-stream receive completed");
        Check(NoTemp(_dirB), "no temp files left after raw receive");
    }

    private static void TestNewSenderToLegacyReceiver()
    {
        Console.WriteLine("== v2 compat: 2.0 sender -> legacy raw receiver");
        string name = "tolegacy.bin";
        string path = Path.Combine(_srcV2, name);
        byte[] data = Pattern(700 * 1024 + 9, 27);
        WriteBytes(path, data);
        int bBefore = _b.GetTasks().Count;
        using (FakeLegacyReceiver fake = new FakeLegacyReceiver())
        {
            PeerInfo peer = new PeerInfo { Id = "fake:127.0.0.1", Name = "LegacyFake", Address = "127.0.0.1", Port = fake.Port, IsOnline = true, Manual = true };
            TransferTask t = _a.SendAsync(peer, MakeOffer("TestA", path), null).GetAwaiter().GetResult();
            Check(t.Status == TransferStatus.Completed && string.Equals(t.SavedTo, _srcV2, StringComparison.OrdinalIgnoreCase), "2.0 sender completed against legacy receiver; remote-supplied SavedTo (legacy-fake) is ignored, local source folder is stored (" + t.Status + " " + t.Error + " savedTo=" + t.SavedTo + ")");
            bool done = fake.WaitDone(5000);
            Check(done && fake.Phase == "done", "fake legacy receiver finished (done=" + done + " phase=" + fake.Phase + " error=" + fake.Error + ")");
            Check(fake.SawAuthRequest, "legacy receiver saw the AuthRequest");
            Check(fake.ReceivedBytes == data.Length, "legacy receiver got every byte (" + fake.ReceivedBytes + "/" + data.Length + ")");
            Check(fake.CompletionHashMatched && fake.CompletionSha == ShaBytes(data), "legacy receiver verified the SHA-256 completion");
            Check(_b.GetTasks().Count == bBefore, "no 2.0 receiver task was involved");
            string authLine = LogLine("send auth ok task=" + t.Id);
            Check(authLine != null && authLine.Contains("remoteFeatures=0 mode=raw-stream"), "log: sender fell back to raw-stream for legacy receiver");
            Check(LogLine("send completed task=" + t.Id + " endpoint=127.0.0.1:" + fake.Port + " mode=raw-stream bytes=" + data.Length + " files=1") != null, "log: raw-stream send completed");
            Check(LogLine("send abort frame task=" + t.Id) == null, "log: no abort frame was needed");
        }
    }

    private static void TestPreflightLockedSource()
    {
        Console.WriteLine("== v2 source: locked file fails in preflight before contacting the receiver; retry works after unlock");
        string name = "locked.bin";
        string path = Path.Combine(_srcV2, name);
        byte[] data = Pattern(5000, 29);
        WriteBytes(path, data);
        Offer offer = MakeOffer("TestA", path);
        int bBefore = _b.GetTasks().Count;
        TransferTask t = null;
        using (FileStream hold = new FileStream(path, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
        {
            t = _a.SendAsync(GivePeer(), offer, null).GetAwaiter().GetResult();
            Check(t.Status == TransferStatus.Failed && t.Error.StartsWith("无法发送“" + name + "”") && t.Error.Contains("独占"), "exclusively locked source rejected in preflight: " + t.Error);
            Check(t.Error.IndexOf("断开连接", StringComparison.Ordinal) < 0, "locked source error is not a connection error");
            Check(_b.GetTasks().Count == bBefore, "locked source: receiver was never contacted");
            Check(LogLine("send preflight failed task=" + t.Id + " endpoint=127.0.0.1:" + _b.TransferPort + " reason=无法发送“" + name + "”：文件正被其他程序独占打开") != null, "log: preflight failure recorded");
            Check(t.SendOffer != null, "failed preflight task keeps its offer for retry");
            Task<TransferTask> stillLockedCall = _a.RetrySendAsync(t.Id);
            TransferTask stillLocked = stillLockedCall == null ? null : stillLockedCall.GetAwaiter().GetResult();
            Check(stillLocked != null && stillLocked.Status == TransferStatus.Failed && stillLocked.Error.Contains("独占"), "retry while still locked fails again with the same explanation" + DescribeTask(stillLocked));
            Check(_b.GetTasks().Count == bBefore, "locked retry: receiver still not contacted");
        }
        Task<TransferTask> retryCall = _a.RetrySendAsync(t.Id);
        TransferTask retried = retryCall == null ? null : retryCall.GetAwaiter().GetResult();
        Check(retried != null && retried.Status == TransferStatus.Completed, "retry after unlock completed (" + (retried == null ? "null" : retried.Status + " " + retried.Error) + ")");
        Check(File.Exists(Path.Combine(_dirB, name)) && Sha(Path.Combine(_dirB, name)) == ShaBytes(data), "retried file received with matching content");
        Check(t.Status == TransferStatus.Failed, "original task stays Failed after the retry");
        Check(NoTemp(_dirB), "no temp files left after retried receive");
    }

    private static void TestFramedAbortCases()
    {
        Console.WriteLine("== v2 framed: in-band abort and malformed data frames");
        byte[] chunk = Pattern(65536, 51);

        // (a) sender cancelled explicitly
        {
            Response resp;
            using (FramedRawSession sa = OpenFramedOffer("abort-a.bin", 400000, out resp))
            {
                SendChunk(sa, chunk);
                Wire.WriteFrameAsync(sa.S, Wire.TypeAbort, new AbortNotice { BatchId = sa.Offer.BatchId, Error = "", Cancelled = true }, CancellationToken.None).GetAwaiter().GetResult();
                Result ra = ReadRawResult(sa);
                Check(ra != null && !ra.Ok && ra.Error == "发送方已取消发送。", "(a) cancel reply: " + DescribeResult(ra));
                TransferTask ta = sa.Recv;
                Check(ta != null && ta.Status == TransferStatus.Cancelled && ta.Error == "发送方已取消发送。" && ta.StatusText == "发送方已取消发送", "(a) cancel: receive task marked cancelled" + DescribeTask(ta));
                Check(ta != null && LogLine("recv remote abort task=" + ta.Id + " remote=127.0.0.1 cancelled=True bytes=65536/400000") != null, "(a) cancel: log line");
            }
            Check(WaitClean(_dirB, "abort-a.bin"), "(a) cancel: partial file removed");
        }

        // (b) sender-side failure aborted the batch with a reason
        {
            Response resp;
            using (FramedRawSession sb = OpenFramedOffer("abort-b.bin", 400000, out resp))
            {
                SendChunk(sb, chunk);
                Wire.WriteFrameAsync(sb.S, Wire.TypeAbort, new AbortNotice { BatchId = sb.Offer.BatchId, Error = "磁盘错误", Cancelled = false }, CancellationToken.None).GetAwaiter().GetResult();
                Result rb = ReadRawResult(sb);
                Check(rb != null && !rb.Ok && rb.Error == "发送方中止：磁盘错误", "(b) sender abort reply: " + DescribeResult(rb));
                TransferTask tb = sb.Recv;
                Check(tb != null && tb.Status == TransferStatus.Failed && tb.Error == "发送方中止：磁盘错误", "(b) sender abort: receive task failed with reason" + DescribeTask(tb));
                Check(tb != null && LogLine("recv remote abort task=" + tb.Id + " remote=127.0.0.1 cancelled=False bytes=65536/400000 reason=磁盘错误") != null, "(b) sender abort: log line");
            }
            Check(WaitClean(_dirB, "abort-b.bin"), "(b) sender abort: partial file removed");
        }

        // (c) TypeComplete before all bytes arrived
        {
            const string earlyMsg = "发送方提前结束了文件传输，文件不完整。";
            Response resp;
            using (FramedRawSession sc = OpenFramedOffer("abort-c.bin", 400000, out resp))
            {
                SendChunk(sc, chunk);
                Completion early = new Completion { BatchId = sc.Offer.BatchId };
                early.Hashes.Add(new FileDigest { Path = "abort-c.bin", Sha256 = new string('0', 64) });
                Wire.WriteFrameAsync(sc.S, Wire.TypeComplete, early, CancellationToken.None).GetAwaiter().GetResult();
                Result rc = ReadRawResult(sc);
                Check(rc != null && !rc.Ok && rc.Error == earlyMsg, "(c) early complete reply: " + DescribeResult(rc));
                TransferTask tc = sc.Recv;
                Check(tc != null && tc.Status == TransferStatus.Failed && tc.Error == earlyMsg, "(c) early complete: receive task failed" + DescribeTask(tc));
                Check(tc != null && LogLine("recv invalid data task=" + tc.Id + " remote=127.0.0.1 stage=data bytes=65536/400000 reason=" + earlyMsg) != null, "(c) early complete: log line");
            }
            Check(WaitClean(_dirB, "abort-c.bin"), "(c) early complete: partial file removed");
        }

        // (d) data frame larger than the declared file size
        {
            const string overMsg = "接收到的数据超出了文件大小，已中止。";
            Response resp;
            using (FramedRawSession sd = OpenFramedOffer("abort-d.bin", 1000, out resp))
            {
                byte[] over = Pattern(2000, 61);
                Wire.WriteFrameAsync(sd.S, Wire.TypeData, over, 0, over.Length, CancellationToken.None).GetAwaiter().GetResult();
                Result rd = ReadRawResult(sd);
                Check(rd != null && !rd.Ok && rd.Error == overMsg, "(d) oversized chunk reply: " + DescribeResult(rd));
                TransferTask td = sd.Recv;
                Check(td != null && td.Status == TransferStatus.Failed && td.Error == overMsg, "(d) oversized chunk: receive task failed" + DescribeTask(td));
                Check(td != null && LogLine("recv invalid data task=" + td.Id + " remote=127.0.0.1 stage=data bytes=0/1000 reason=" + overMsg) != null, "(d) oversized chunk: log line");
            }
            Check(WaitClean(_dirB, "abort-d.bin"), "(d) oversized chunk: partial file removed");
        }

        // (e) abort notice without a reason falls back to the generic text
        {
            const string generic = "发送方中止了传输。";
            Response resp;
            using (FramedRawSession se = OpenFramedOffer("abort-e.bin", 400000, out resp))
            {
                SendChunk(se, chunk);
                Wire.WriteFrameAsync(se.S, Wire.TypeAbort, new AbortNotice { BatchId = se.Offer.BatchId, Cancelled = false }, CancellationToken.None).GetAwaiter().GetResult();
                Result re = ReadRawResult(se);
                Check(re != null && !re.Ok && re.Error == "发送方中止：" + generic, "(e) empty-reason abort reply: " + DescribeResult(re));
                TransferTask te = se.Recv;
                Check(te != null && te.Status == TransferStatus.Failed && te.Error == "发送方中止：" + generic, "(e) empty-reason abort: receive task failed" + DescribeTask(te));
                Check(te != null && LogLine("recv remote abort task=" + te.Id + " remote=127.0.0.1 cancelled=False bytes=65536/400000 reason=" + generic) != null, "(e) empty-reason abort: log line");
            }
            Check(WaitClean(_dirB, "abort-e.bin"), "(e) empty-reason abort: partial file removed");
        }

        // (f) unexpected frame type in the middle of the data stream
        {
            const string unknownMsg = "收到无法识别的数据帧。";
            Response resp;
            using (FramedRawSession sf = OpenFramedOffer("abort-f.bin", 400000, out resp))
            {
                SendChunk(sf, chunk);
                Offer junk = new Offer { BatchId = sf.Offer.BatchId, SenderName = "x", TotalSize = 1 };
                junk.Files.Add(new OfferFile { Path = "x.bin", Size = 1 });
                Wire.WriteFrameAsync(sf.S, Wire.TypeOffer, junk, CancellationToken.None).GetAwaiter().GetResult();
                Result rf = ReadRawResult(sf);
                Check(rf != null && !rf.Ok && rf.Error == unknownMsg, "(f) unknown frame reply: " + DescribeResult(rf));
                TransferTask tf = sf.Recv;
                Check(tf != null && tf.Status == TransferStatus.Failed && tf.Error == unknownMsg, "(f) unknown frame: receive task failed" + DescribeTask(tf));
                Check(tf != null && LogLine("recv invalid data task=" + tf.Id + " remote=127.0.0.1 stage=data bytes=65536/400000 reason=" + unknownMsg) != null, "(f) unknown frame: log line");
            }
            Check(WaitClean(_dirB, "abort-f.bin"), "(f) unknown frame: partial file removed");
        }

        // (g) empty data frame
        {
            const string emptyMsg = "收到空的数据帧。";
            Response resp;
            using (FramedRawSession sg = OpenFramedOffer("abort-g.bin", 400000, out resp))
            {
                Wire.WriteFrameAsync(sg.S, Wire.TypeData, new byte[0], 0, 0, CancellationToken.None).GetAwaiter().GetResult();
                Result rg = ReadRawResult(sg);
                Check(rg != null && !rg.Ok && rg.Error == emptyMsg, "(g) empty data frame reply: " + DescribeResult(rg));
                TransferTask tg = sg.Recv;
                Check(tg != null && tg.Status == TransferStatus.Failed && tg.Error == emptyMsg, "(g) empty data frame: receive task failed" + DescribeTask(tg));
                Check(tg != null && LogLine("recv invalid data task=" + tg.Id + " remote=127.0.0.1 stage=data bytes=0/400000 reason=" + emptyMsg) != null, "(g) empty data frame: log line");
            }
            Check(WaitClean(_dirB, "abort-g.bin"), "(g) empty data frame: partial file removed");
        }
    }

    private static void TestRawClientMidStreamClose()
    {
        Console.WriteLine("== v2 raw: legacy client drops the connection mid-file");
        string name = "halfway.bin";
        long total = 1572864;
        int sent = 700 * 1024;
        byte[] part = Pattern(sent, 71);
        TcpClient c = null;
        SslStream s = null;
        try
        {
            AuthResult ar;
            s = RawOpenLegacy(out c, out ar);
            Check(ar != null && ar.Ok, "raw client authenticated");
            Offer o = new Offer { BatchId = Guid.NewGuid().ToString("N"), SenderName = "RawSender", IsFolder = false, TotalSize = total };
            o.Files.Add(new OfferFile { Path = name, Size = total });
            Wire.WriteFrameAsync(s, Wire.TypeOffer, o, CancellationToken.None).GetAwaiter().GetResult();
            Frame fr = Wire.ReadFrameAsync(s, c.Client, 8000, CancellationToken.None).GetAwaiter().GetResult();
            Response r = fr != null && fr.Type == Wire.TypeResponse ? Wire.Deserialize<Response>(fr.Payload) : null;
            Check(r != null && r.Accept, "raw offer accepted");
            s.Write(part, 0, part.Length);
            s.Flush();
        }
        finally
        {
            try { if (s != null) s.Dispose(); } catch { }
            try { if (c != null) c.Close(); } catch { }
        }
        TransferTask recv = null;
        bool settled = WaitFor(delegate
        {
            recv = _b.GetTasks().FirstOrDefault(x => x.Direction == TransferDirection.Receive && x.Title == name);
            return recv != null && !recv.IsActive;
        }, 10000);
        Check(settled, "receive task settled after the raw client vanished" + DescribeTask(recv));
        string expected = "接收中断：发送端在传输途中关闭了连接，已接收 " + FileCollector.FormatSize(512 * 1024) + " / " + FileCollector.FormatSize(total) + "。请让发送端查看失败原因后重试。";
        Check(recv != null && recv.Status == TransferStatus.Failed && recv.Error == expected, "raw mid-stream close reports bytes received (expected: " + expected + ")" + DescribeTask(recv));
        Check(recv != null && recv.TransferredBytes == 512 * 1024, "only whole 512 KB blocks count as received (bytes=" + (recv == null ? -1 : recv.TransferredBytes) + ")");
        Check(recv != null && LogLine("recv interrupted task=" + recv.Id + " remote=127.0.0.1 stage=data mode=raw-stream bytes=524288/1572864") != null, "log: raw interruption recorded with byte counts");
        Check(WaitClean(_dirB, name), "raw interruption: partial file removed");
    }

    private static void TestFramedTruncatedSource()
    {
        Console.WriteLine("== v2 source: framed sender detects source truncation mid-transfer");
        string name = "trunc.bin";
        string path = Path.Combine(_srcV2, name);
        MakeBigFile(path, BigFileSize);
        Offer offer = MakeOffer("TestA", path);
        int bBefore = _b.GetTasks().Count;
        PeerInfo peer = GivePeer();
        TransferTask st = _a.CreateSendTask(peer, offer);
        Task<TransferTask> sending = _a.SendAsync(peer, offer, st);
        bool started = WaitFor(delegate { return st.TransferredBytes > 0 || !st.IsActive; }, 15000);
        Check(started && st.IsActive, "framed send started before truncation (bytes=" + st.TransferredBytes + " status=" + st.Status + ")");
        SetFileLength(path, 64 * 1024);
        TransferTask final = sending.GetAwaiter().GetResult();
        Check(final.Status == TransferStatus.Failed, "truncated framed send failed (" + final.Status + " " + final.Error + ")");
        Check(final.Error.StartsWith("发送失败：") && final.Error.Contains("截断或修改，读取提前结束"), "truncated framed send explains the source failure: " + final.Error);
        TransferTask recv = null;
        WaitFor(delegate
        {
            recv = _b.GetTasks().FirstOrDefault(x => x.Direction == TransferDirection.Receive && x.Title == name);
            return recv != null && !recv.IsActive;
        }, 8000);
        Check(recv != null && recv.Status == TransferStatus.Failed && recv.Error.StartsWith("发送方中止："), "receiver reports the sender-side abort instead of a dropped connection" + DescribeTask(recv));
        Check(recv != null && recv.Error.Contains("截断或修改"), "receiver shows the sender's actual reason: " + (recv == null ? "" : recv.Error));
        string srcLine = LogLine("send source failure task=" + st.Id + " endpoint=127.0.0.1:" + _b.TransferPort + " mode=framed-data");
        Check(srcLine != null && srcLine.Contains("截断或修改"), "log: send source failure recorded");
        string abortLine = LogLine("send abort frame task=" + st.Id + " endpoint=127.0.0.1:" + _b.TransferPort);
        Check(abortLine != null && abortLine.Contains("delivered=True"), "log: abort frame delivered to receiver");
        Check(LogLine("send failed task=" + st.Id + " endpoint=127.0.0.1:" + _b.TransferPort + " stage=data-source mode=framed-data") != null, "log: send failed at stage=data-source");
        Check(recv != null && LogLine("recv remote abort task=" + recv.Id + " remote=127.0.0.1 cancelled=False bytes=" + recv.TransferredBytes + "/" + BigFileSize + " reason=") != null, "log: receiver recorded a remote abort with the byte count");
        Check(_b.GetTasks().Count == bBefore + 1, "receiver created exactly one task for the truncated send");
        Check(WaitClean(_dirB, name), "truncated framed receive left no partial file");
    }

    private static void TestRawSenderTruncatedSource()
    {
        Console.WriteLine("== v2 source: raw-stream sender (legacy peer) detects source truncation mid-transfer");
        string name = "trunc.bin";
        string path = Path.Combine(_srcV2, name);
        try
        {
            SetFileLength(path, BigFileSize);
            using (FakeLegacyReceiver fake = new FakeLegacyReceiver())
            {
                Offer offer = MakeOffer("TestA", path);
                PeerInfo peer = new PeerInfo { Id = "fake:127.0.0.1", Name = "LegacyFake", Address = "127.0.0.1", Port = fake.Port, IsOnline = true, Manual = true };
                TransferTask st = _a.CreateSendTask(peer, offer);
                Task<TransferTask> sending = _a.SendAsync(peer, offer, st);
                bool started = WaitFor(delegate { return (fake.Phase == "data" && st.TransferredBytes > 0) || !st.IsActive; }, 20000);
                Check(started && st.IsActive, "raw send reached data phase before truncation (bytes=" + st.TransferredBytes + " phase=" + fake.Phase + " fakeError=" + fake.Error + ")");
                SetFileLength(path, 64 * 1024);
                TransferTask final = sending.GetAwaiter().GetResult();
                Check(final.Status == TransferStatus.Failed, "truncated raw send failed (" + final.Status + " " + final.Error + ")");
                Check(final.Error.StartsWith("发送失败：") && final.Error.Contains("截断或修改，读取提前结束"), "truncated raw send explains the source failure: " + final.Error);
                bool done = fake.WaitDone(6000);
                Check(done && fake.Phase == "closed-early", "legacy receiver saw the stream end early (done=" + done + " phase=" + fake.Phase + " error=" + fake.Error + ")");
                Check(fake.ReceivedBytes < BigFileSize && fake.ReceivedBytes > 0, "legacy receiver got only part of the file (" + fake.ReceivedBytes + "/" + BigFileSize + ")");
                Check(fake.CompletionSha == "", "no completion frame reached the legacy receiver");
                string authLine = LogLine("send auth ok task=" + st.Id);
                Check(authLine != null && authLine.Contains("remoteFeatures=0 mode=raw-stream"), "log: raw-stream mode negotiated");
                string srcLine = LogLine("send source failure task=" + st.Id + " endpoint=127.0.0.1:" + fake.Port + " mode=raw-stream");
                Check(srcLine != null && srcLine.Contains("截断或修改"), "log: raw send source failure recorded");
                Check(LogLine("send failed task=" + st.Id + " endpoint=127.0.0.1:" + fake.Port + " stage=data-source mode=raw-stream") != null, "log: raw send failed at stage=data-source");
                Check(LogLine("send abort frame task=" + st.Id) == null, "log: raw-stream peers get no in-band abort frame");
            }
        }
        finally
        {
            try { File.Delete(path); } catch { }
        }
    }

    private static void TestRetry()
    {
        Console.WriteLine("== v2 retry: declined send -> one-click retry -> new completed task");
        SetBPolicy(delegate(IncomingOffer inc) { return new IncomingDecision { Accept = false, Reason = "对方拒绝了接收。" }; });
        string retryPath = Path.Combine(_srcV2, "retry.bin");
        byte[] retryData = Pattern(900 * 1024 + 7, 31);
        WriteBytes(retryPath, retryData);
        TransferTask declined = SendAndWait(MakeOffer("TestA", retryPath), 10000);
        Check(declined.Status == TransferStatus.Declined, "declined send recorded as Declined (" + declined.Status + " " + declined.Error + ")");
        Check(declined.StatusText == "对方拒绝了接收。", "declined wording is not duplicated (" + declined.StatusText + ")");
        Check(declined.SendOffer != null, "declined task keeps the offer for retry");
        Check(!File.Exists(Path.Combine(_dirB, "retry.bin")), "declined send wrote no file");

        SetBAccept();
        HashSet<string> bIdsBefore = new HashSet<string>(_b.GetTasks().Select(x => x.Id));
        Task<TransferTask> retryCall = _a.RetrySendAsync(declined.Id);
        Check(retryCall != null, "RetrySendAsync returns a task for a declined send");
        TransferTask retried = retryCall == null ? null : retryCall.GetAwaiter().GetResult();
        Check(retried != null && retried.Id != declined.Id, "retry created a new task");
        Check(retried != null && retried.Status == TransferStatus.Completed, "retried send completed (" + (retried == null ? "null" : retried.Status + " " + retried.Error) + ")");
        Check(retried != null && declined.SendOffer != null && retried.SendOffer != null && !ReferenceEquals(retried.SendOffer, declined.SendOffer) && retried.SendOffer.BatchId != declined.SendOffer.BatchId, "retry uses a fresh offer and batch id");
        Check(declined.Status == TransferStatus.Declined, "original declined task is left unchanged");
        Check(File.Exists(Path.Combine(_dirB, "retry.bin")) && Sha(Path.Combine(_dirB, "retry.bin")) == ShaBytes(retryData), "retried file received with matching content");
        Check(_b.GetTasks().Count(x => !bIdsBefore.Contains(x.Id) && x.Direction == TransferDirection.Receive && x.Title == "retry.bin" && x.Status == TransferStatus.Completed) == 1, "receiver recorded exactly one new completed task");
        Check(retried != null && LogLine("send retry newTask=" + retried.Id + " previous=" + declined.Id + " peer=TestB endpoint=127.0.0.1:" + _b.TransferPort + " bytes=" + retryData.Length) != null, "log: retry recorded with new and previous task ids");
        Check(retried != null && LogLine("send completed task=" + retried.Id + " endpoint=127.0.0.1:" + _b.TransferPort + " mode=framed-data bytes=" + retryData.Length + " files=1") != null, "log: retried send completed");
        Check(NoTemp(_dirB), "no temp files left after retried receive");

        // (3) tasks that must never be retried
        MethodInfo addTask = typeof(LanDropService).GetMethod("AddTask", BindingFlags.Instance | BindingFlags.NonPublic);
        Check(addTask != null, "reflection: LanDropService.AddTask found");
        int aBefore = _a.GetTasks().Count;
        TransferTask rcvTask = new TransferTask { Direction = TransferDirection.Receive, Status = TransferStatus.Failed, SendOffer = new Offer(), Title = "rcv-injected" };
        if (addTask != null) addTask.Invoke(_a, new object[] { rcvTask });
        Check(_a.RetrySendAsync(rcvTask.Id) == null && _a.GetTasks().Count == aBefore + 1, "receive task is not retryable");
        TransferTask noOffer = new TransferTask { Direction = TransferDirection.Send, Status = TransferStatus.Failed, SendOffer = null, Title = "nooffer-injected" };
        if (addTask != null) addTask.Invoke(_a, new object[] { noOffer });
        Check(_a.RetrySendAsync(noOffer.Id) == null && _a.GetTasks().Count == aBefore + 2, "send task without stored offer is not retryable");
        int aNow = _a.GetTasks().Count;
        Check(_a.RetrySendAsync(retried == null ? "" : retried.Id) == null, "completed send task is not retryable");
        Check(_a.RetrySendAsync("does-not-exist") == null, "unknown task id -> null");
        Check(_a.RetrySendAsync(null) == null && _a.RetrySendAsync("") == null, "null / empty task id -> null");
        Check(_a.GetTasks().Count == aNow, "refused retries do not add tasks");

        // active task: peer accepts TCP but never completes the TLS handshake
        string stallPath = Path.Combine(_srcV2, "stall.bin");
        WriteBytes(stallPath, Pattern(4096, 47));
        TcpListener stall = new TcpListener(IPAddress.Loopback, 0);
        stall.Start();
        try
        {
            int stallPort = ((IPEndPoint)stall.LocalEndpoint).Port;
            PeerInfo stallPeer = new PeerInfo { Id = "stall:127.0.0.1", Name = "Stall", Address = "127.0.0.1", Port = stallPort, IsOnline = true, Manual = true };
            Offer stallOffer = MakeOffer("TestA", stallPath);
            TransferTask st = _a.CreateSendTask(stallPeer, stallOffer);
            Task<TransferTask> pending = _a.SendAsync(stallPeer, stallOffer, st);
            bool active = WaitFor(delegate { return st.Status == TransferStatus.Connecting || st.Status == TransferStatus.WaitingForAcceptance || !st.IsActive; }, 6000);
            Check(active && st.IsActive, "stalled send is still active (status=" + st.Status + ")");
            int aCount = _a.GetTasks().Count;
            Check(_a.RetrySendAsync(st.Id) == null && _a.GetTasks().Count == aCount, "active send task is not retryable");
            _a.CancelTask(st.Id);
            Check(WaitFor(delegate { return !st.IsActive; }, 6000) && st.Status == TransferStatus.Cancelled, "stalled send cancelled by user (status=" + st.Status + ")");
            TransferTask finished = pending.GetAwaiter().GetResult();
            Check(finished.Status == TransferStatus.Cancelled, "stalled SendAsync returned a Cancelled task");
        }
        finally
        {
            try { stall.Stop(); } catch { }
        }

        // (4) source file disappeared after the decline
        SetBPolicy(delegate(IncomingOffer inc) { return new IncomingDecision { Accept = false, Reason = "对方拒绝了接收。" }; });
        string gonePath = Path.Combine(_srcV2, "gone.bin");
        WriteBytes(gonePath, Pattern(2048, 41));
        TransferTask gone = SendAndWait(MakeOffer("TestA", gonePath), 10000);
        Check(gone.Status == TransferStatus.Declined, "gone.bin send declined first (" + gone.Status + ")");
        File.Delete(gonePath);
        int bCount = _b.GetTasks().Count;
        Task<TransferTask> goneRetryCall = _a.RetrySendAsync(gone.Id);
        TransferTask goneRetry = goneRetryCall == null ? null : goneRetryCall.GetAwaiter().GetResult();
        Check(goneRetry != null && goneRetry.Status == TransferStatus.Failed && goneRetry.Error.StartsWith("无法发送“gone.bin”：") && goneRetry.Error.Contains("文件不存在或已被移动"), "retry with missing source fails in preflight: " + (goneRetry == null ? "null" : goneRetry.Error));
        Check(_b.GetTasks().Count == bCount, "missing-source retry never contacted the receiver");

        // (5) source file grew beyond 1 GB after the decline
        string bigPath = Path.Combine(_srcV2, "big.bin");
        try
        {
            WriteBytes(bigPath, Pattern(4096, 43));
            TransferTask big = SendAndWait(MakeOffer("TestA", bigPath), 10000);
            Check(big.Status == TransferStatus.Declined, "big.bin send declined first (" + big.Status + ")");
            SetFileLength(bigPath, 1073741825L);
            string notice = null;
            Action<string> capture = delegate(string m) { notice = m; };
            _a.Notice += capture;
            Task<TransferTask> bigRetryCall;
            try { bigRetryCall = _a.RetrySendAsync(big.Id); }
            finally { _a.Notice -= capture; }
            Check(bigRetryCall == null, "retry refused when the source grew beyond 1 GB");
            Check(notice != null && notice.Contains("big.bin") && notice.Contains("已超过 1 GB 的限制") && notice.Contains("请重新选择文件发送"), "oversize retry shows a specific notice: " + (notice ?? "null"));
            string refusedLine = LogLine("send retry refused task=" + big.Id);
            Check(refusedLine != null && refusedLine.Contains("reason=无法重试：“big.bin”已超过 1 GB 的限制"), "log: refused retry recorded (" + (refusedLine ?? "null") + ")");
        }
        finally
        {
            try { File.Delete(bigPath); } catch { }
        }
        Console.WriteLine("  info: retry suite done, A tasks=" + _a.GetTasks().Count + ", B tasks=" + _b.GetTasks().Count);
    }
}
