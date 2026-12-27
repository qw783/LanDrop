using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Reflection;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using LanDrop;

internal static partial class TestRunner
{
    private static int _pass, _fail;
    private static string _root;
    private static LanDropService _a, _b;
    private static string _dirA, _dirB;
    private static Func<IncomingOffer, IncomingDecision> _bPolicy;

    private static void Check(bool ok, string name)
    {
        if (ok) { _pass++; Console.WriteLine("  PASS " + name); }
        else { _fail++; Console.WriteLine("  FAIL " + name); }
    }

    private static bool WaitFor(Func<bool> cond, int ms)
    {
        Stopwatch sw = Stopwatch.StartNew();
        while (sw.ElapsedMilliseconds < ms)
        {
            if (cond()) return true;
            Thread.Sleep(25);
        }
        return cond();
    }

    private static string Sha(string path)
    {
        using (SHA256 s = SHA256.Create())
        using (FileStream fs = File.OpenRead(path))
            return BitConverter.ToString(s.ComputeHash(fs)).Replace("-", "").ToLowerInvariant();
    }

    private static void WriteBytes(string path, byte[] data)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(path));
        File.WriteAllBytes(path, data);
    }

    private static byte[] Pattern(int length, int seed)
    {
        byte[] b = new byte[length];
        new Random(seed).NextBytes(b);
        return b;
    }

    private static Offer MakeOffer(string sender, params string[] paths)
    {
        return FileCollector.BuildOffer(paths, sender);
    }

    private static TransferTask LastTask(LanDropService svc)
    {
        List<TransferTask> tasks = svc.GetTasks();
        return tasks.Count == 0 ? null : tasks[0];
    }

    private static TransferTask WaitTask(LanDropService svc, string id, int ms)
    {
        TransferTask t = null;
        WaitFor(delegate { t = svc.GetTasks().FirstOrDefault(x => x.Id == id); return t != null && !t.IsActive; }, ms);
        return t;
    }

    private static TransferTask SendAndWait(Offer offer, int ms)
    {
        TransferTask task = _a.SendAsync(GivePeer(), offer, null).GetAwaiter().GetResult();
        return task;
    }

    private static PeerInfo GivePeer()
    {
        return new PeerInfo { Id = "manual:127.0.0.1", Name = "TestB", Address = "127.0.0.1", Port = _b.TransferPort, IsOnline = true, Manual = true };
    }

    private static void SetBPolicy(Func<IncomingOffer, IncomingDecision> policy)
    {
        _bPolicy = policy;
    }

    private static int Main(string[] args)
    {
        Console.OutputEncoding = Encoding.UTF8;
        _root = Path.Combine(Path.GetTempPath(), "landrop-test-" + Guid.NewGuid().ToString("N").Substring(0, 8));
        _dirA = Path.Combine(_root, "downloadsA");
        _dirB = Path.Combine(_root, "downloadsB");
        Directory.CreateDirectory(_dirA);
        Directory.CreateDirectory(_dirB);
        try
        {
            RunAll();
        }
        catch (Exception ex)
        {
            _fail++;
            Console.WriteLine("FATAL: " + ex);
        }
        finally
        {
            try { if (_a != null) _a.Dispose(); } catch { }
            try { if (_b != null) _b.Dispose(); } catch { }
            Console.WriteLine();
            Console.WriteLine("RESULT pass=" + _pass + " fail=" + _fail);
            try { if (_fail == 0 && Directory.Exists(_root)) Directory.Delete(_root, true); } catch { }
        }
        return _fail == 0 ? 0 : 1;
    }

    private static void RunAll()
    {
        Console.WriteLine("== unit: size format & limits");
        Check(AppInfo.MaxTransferBytes == 1073741824L, "limit is 1 GiB (1073741824)");
        Check(FileCollector.FormatSize(0) == "0 B", "format 0 B -> " + FileCollector.FormatSize(0));
        Check(FileCollector.FormatSize(1073741824L).Contains("1"), "format 1GB -> " + FileCollector.FormatSize(1073741824L));
        Console.WriteLine("  size examples: " + FileCollector.FormatSize(1536) + " / " + FileCollector.FormatSize(5 * 1024 * 1024) + " / " + FileCollector.FormatSize(1073741824L));

        Console.WriteLine("== unit: relative path validation");
        string norm, err;
        Check(LanDropService.TryNormalizeRelativePath("a.txt", false, out norm, out err) && norm == "a.txt", "plain file ok");
        Check(LanDropService.TryNormalizeRelativePath("sub\\b.txt", true, out norm, out err) && norm == "sub/b.txt", "folder path normalized to slash");
        Check(!LanDropService.TryNormalizeRelativePath("sub/b.txt", false, out norm, out err), "plain file rejects subdir");
        Check(!LanDropService.TryNormalizeRelativePath("../evil.txt", false, out norm, out err), "rejects ../");
        Check(!LanDropService.TryNormalizeRelativePath("a/../../evil.txt", true, out norm, out err), "rejects nested ../");
        Check(!LanDropService.TryNormalizeRelativePath("sub/../evil.txt", true, out norm, out err), "rejects inner ..");
        Check(!LanDropService.TryNormalizeRelativePath("C:\\Windows\\evil.txt", false, out norm, out err), "rejects drive letter / colon");
        Check(!LanDropService.TryNormalizeRelativePath("\\\\server\\share\\x.txt", true, out norm, out err), "rejects UNC");
        Check(!LanDropService.TryNormalizeRelativePath("/etc/passwd", false, out norm, out err), "rejects leading slash");
        Check(!LanDropService.TryNormalizeRelativePath("CON", false, out norm, out err), "rejects reserved CON");
        Check(!LanDropService.TryNormalizeRelativePath("sub/nul.txt", true, out norm, out err), "rejects reserved nul.txt");
        Check(!LanDropService.TryNormalizeRelativePath("bad:name.txt", false, out norm, out err), "rejects colon in name");
        Check(!LanDropService.TryNormalizeRelativePath("trail.", false, out norm, out err), "rejects trailing dot");
        Check(!LanDropService.TryNormalizeRelativePath("trail ", false, out norm, out err), "rejects trailing space");
        Check(!LanDropService.TryNormalizeRelativePath("", false, out norm, out err), "rejects empty");
        Check(!LanDropService.TryNormalizeRelativePath("a//b.txt", true, out norm, out err), "rejects empty segment");
        Check(!LanDropService.TryNormalizeRelativePath("tab\tname.txt", false, out norm, out err), "rejects control chars");
        Check(!LanDropService.TryNormalizeRelativePath(".", true, out norm, out err), "rejects dot");
        Check(LanDropService.TryNormalizeRelativePath("正常 文件名 (1).txt", false, out norm, out err), "accepts unicode + space + parens");
        Check(!LanDropService.TryNormalizeRelativePath("CON.txt", false, out norm, out err), "rejects CON.txt reserved");

        Console.WriteLine("== unit: offer validation");
        string batch = Guid.NewGuid().ToString("N");
        Offer o1 = new Offer { BatchId = batch, SenderName = "X", IsFolder = false, Files = new List<OfferFile> { new OfferFile { Path = "../evil.txt", Size = 1 } }, TotalSize = 1 };
        Check(!LanDropService.ValidateOffer(o1, out err), "offer with ../ rejected: " + err);
        Offer o2 = new Offer { BatchId = batch, SenderName = "X", IsFolder = false, Files = new List<OfferFile> { new OfferFile { Path = "a.bin", Size = 1073741825L } }, TotalSize = 1073741825L };
        Check(!LanDropService.ValidateOffer(o2, out err), "offer with single file > 1GB rejected: " + err);
        Offer o3 = new Offer { BatchId = batch, SenderName = "X", IsFolder = false, Files = new List<OfferFile> { new OfferFile { Path = "a.bin", Size = 600000000L }, new OfferFile { Path = "b.bin", Size = 600000000L } }, TotalSize = 1200000000L };
        Check(!LanDropService.ValidateOffer(o3, out err), "offer with batch > 1GB rejected: " + err);
        Offer o4 = new Offer { BatchId = batch, SenderName = "X", IsFolder = false, Files = new List<OfferFile> { new OfferFile { Path = "a.txt", Size = 5 }, new OfferFile { Path = "A.txt", Size = 5 } }, TotalSize = 10 };
        Check(LanDropService.ValidateOffer(o4, out err), "duplicate names in flat batch allowed (will be renamed)");
        Offer o5 = new Offer { BatchId = batch, SenderName = "X", IsFolder = true, FolderName = "..", Files = new List<OfferFile> { new OfferFile { Path = "a.txt", Size = 1 } }, TotalSize = 1 };
        Check(!LanDropService.ValidateOffer(o5, out err), "folder offer with bad folder name rejected");
        Offer o6 = new Offer { BatchId = batch, SenderName = "X", IsFolder = true, FolderName = "doc", Files = new List<OfferFile> { new OfferFile { Path = "a", Size = 1 }, new OfferFile { Path = "a/b", Size = 1 } }, TotalSize = 2 };
        Check(!LanDropService.ValidateOffer(o6, out err), "folder offer file/dir conflict rejected");
        Offer o7 = new Offer { BatchId = batch, SenderName = "", IsFolder = false, Files = new List<OfferFile> { new OfferFile { Path = "x.txt", Size = 1 } } };
        Check(LanDropService.ValidateOffer(o7, out err) && o7.SenderName == "未知设备", "empty sender normalized");
        Offer o8 = new Offer { BatchId = batch, SenderName = "X", IsFolder = false, Files = new List<OfferFile>() };
        Check(!LanDropService.ValidateOffer(o8, out err), "empty file list rejected");

        Console.WriteLine("== unit: unique names");
        string ud = Path.Combine(_root, "uniq");
        Directory.CreateDirectory(ud);
        File.WriteAllText(Path.Combine(ud, "report.txt"), "x");
        string u1 = LanDropService.UniqueFilePath(ud, "report.txt");
        Check(Path.GetFileName(u1) == "report (2).txt", "UniqueFilePath -> " + Path.GetFileName(u1));
        File.WriteAllText(Path.Combine(ud, "report (2).txt"), "x");
        string u2 = LanDropService.UniqueFilePath(ud, "report.txt");
        Check(Path.GetFileName(u2) == "report (3).txt", "UniqueFilePath next -> " + Path.GetFileName(u2));
        Directory.CreateDirectory(Path.Combine(ud, "docs"));
        string d1 = LanDropService.UniqueDirectoryPath(ud, "docs");
        Check(Path.GetFileName(d1) == "docs (2)", "UniqueDirectoryPath -> " + Path.GetFileName(d1));
        Check(LanDropService.IsUnderDirectory(ud, Path.Combine(ud, "sub", "x.txt")), "IsUnderDirectory true");
        Check(!LanDropService.IsUnderDirectory(ud, ud + "2\\x.txt"), "IsUnderDirectory rejects sibling prefix");
        Check(!LanDropService.IsUnderDirectory(ud, Path.Combine(ud, "..", "x.txt")), "IsUnderDirectory rejects parent");

        StartServices();

        Console.WriteLine("== transfer: single file");
        string src = Path.Combine(_root, "src");
        byte[] data1 = Pattern(300 * 1024 + 17, 1);
        string f1 = Path.Combine(src, "hello 世界.txt");
        // unicode file name with bytes
        WriteBytes(f1, data1);
        Offer offer1 = MakeOffer("TestA", f1);
        TransferTask t1 = SendAndWait(offer1, 20000);
        Check(t1 != null && t1.Status == TransferStatus.Completed, "single file send completed (status=" + (t1 == null ? "null" : t1.Status.ToString()) + ", " + (t1 == null ? "" : t1.StatusText) + ", err=" + (t1 == null ? "" : t1.Error) + ")");
        string got1 = Path.Combine(_dirB, "hello 世界.txt");
        Check(File.Exists(got1) && Sha(got1) == Sha(f1), "received file content identical");
        Check(!File.Exists(Path.Combine(_dirA, "hello 世界.txt")), "nothing written into wrong dir");

        Console.WriteLine("== transfer: multiple files incl. empty + duplicates");
        string fa = Path.Combine(src, "multi", "a.txt");
        string fb = Path.Combine(src, "multi", "empty.bin");
        string fc = Path.Combine(src, "multi", "a.txt.dup");
        WriteBytes(fa, Encoding.UTF8.GetBytes("alpha"));
        WriteBytes(fb, new byte[0]);
        WriteBytes(fc, Encoding.UTF8.GetBytes("dup-content"));
        // two different source files both offered under name a.txt -> duplicate in flat batch
        Offer offer2 = new Offer { BatchId = Guid.NewGuid().ToString("N"), SenderName = "TestA", IsFolder = false, TotalSize = 0 };
        offer2.Files.Add(new OfferFile { Path = "a.txt", Size = 5, LocalPath = fa });
        offer2.Files.Add(new OfferFile { Path = "empty.bin", Size = 0, LocalPath = fb });
        offer2.Files.Add(new OfferFile { Path = "a.txt", Size = 11, LocalPath = fc });
        TransferTask t2 = SendAndWait(offer2, 20000);
        Check(t2 != null && t2.Status == TransferStatus.Completed, "multi-file batch completed (" + (t2 == null ? "" : t2.StatusText) + ")");
        Check(File.Exists(Path.Combine(_dirB, "a.txt")) && File.ReadAllText(Path.Combine(_dirB, "a.txt")) == "alpha", "first a.txt written");
        Check(File.Exists(Path.Combine(_dirB, "empty.bin")) && new FileInfo(Path.Combine(_dirB, "empty.bin")).Length == 0, "empty file written");
        bool dupOk = File.Exists(Path.Combine(_dirB, "a (2).txt")) && File.ReadAllText(Path.Combine(_dirB, "a (2).txt")) == "dup-content";
        Check(dupOk, "duplicate renamed to 'a (2).txt' with correct content");

        Console.WriteLine("== transfer: folder with nested dirs");
        string folder = Path.Combine(src, "Project");
        WriteBytes(Path.Combine(folder, "readme.md"), Encoding.UTF8.GetBytes("# readme"));
        WriteBytes(Path.Combine(folder, "data", "numbers.bin"), Pattern(4 * 1024 * 1024 + 3, 7));
        WriteBytes(Path.Combine(folder, "data", "deep", "more", "note.txt"), Encoding.UTF8.GetBytes("deep note"));
        WriteBytes(Path.Combine(folder, "中文目录", "文件.txt"), Encoding.UTF8.GetBytes("中文内容"));
        Offer offer3 = MakeOffer("TestA", folder);
        Check(offer3.IsFolder && offer3.FolderName == "Project", "folder offer built (" + offer3.Files.Count + " files, " + FileCollector.FormatSize(offer3.TotalSize) + ")");
        TransferTask t3 = SendAndWait(offer3, 30000);
        Check(t3 != null && t3.Status == TransferStatus.Completed, "folder send completed (" + (t3 == null ? "" : t3.StatusText) + ")");
        string gotFolder = Path.Combine(_dirB, "Project");
        Check(Sha(Path.Combine(gotFolder, "data", "numbers.bin")) == Sha(Path.Combine(folder, "data", "numbers.bin")), "nested binary matches");
        Check(File.ReadAllText(Path.Combine(gotFolder, "data", "deep", "more", "note.txt")) == "deep note", "deep nested file ok");
        Check(File.Exists(Path.Combine(gotFolder, "中文目录", "文件.txt")), "unicode dir/file ok");
        Check(t3 != null && Directory.Exists(t3.SavedTo), "task.SavedTo points to saved folder (" + (t3 == null ? "" : t3.SavedTo) + ")");
        // second folder with same name -> "Project (2)"
        TransferTask t3b = SendAndWait(MakeOffer("TestA", folder), 30000);
        Check(t3b != null && t3b.Status == TransferStatus.Completed && Directory.Exists(Path.Combine(_dirB, "Project (2)")), "second identical folder saved as 'Project (2)'");

        Console.WriteLine("== transfer: receiver declines");
        SetBPolicy(delegate(IncomingOffer inc) { return new IncomingDecision { Accept = false, Reason = "对方拒绝了接收。" }; });
        TransferTask t4 = SendAndWait(MakeOffer("TestA", f1), 15000);
        Check(t4 != null && t4.Status == TransferStatus.Declined, "declined status (" + (t4 == null ? "" : t4.Status.ToString() + " / " + t4.StatusText) + ")");
        Check(!File.Exists(Path.Combine(_dirB, "hello 世界 (2).txt")), "declined transfer leaves no file");
        SetBAccept();

        Console.WriteLine("== transfer: receiver-side oversized offer (raw client)");
        string respErr = RawOversize();
        Check(respErr != null && respErr.Contains("1 GB"), "receiver rejects >1GB offer: " + respErr);

        Console.WriteLine("== transfer: corrupt hash (raw client)");
        byte[] junk = Pattern(200000, 3);
        string corrupt = RawCorruptHash(junk);
        Check(corrupt != null && corrupt.StartsWith("OKFALSE"), "receiver rejects wrong hash: " + corrupt);
        string badDir = Path.Combine(_dirB, "corrupt.bin");
        Check(!File.Exists(badDir), "corrupt file not kept in download dir");
        Check(Directory.GetFiles(_dirB, ".landrop-*", SearchOption.AllDirectories).Length == 0, "no temp .part files left after hash failure");

        Console.WriteLine("== transfer: canceled mid-transfer");
        string big = Path.Combine(src, "big.bin");
        byte[] bigData = Pattern(96 * 1024 * 1024, 11);
        File.WriteAllBytes(big, bigData);
        Offer offer5 = MakeOffer("TestA", big);
        TransferTask t5 = _a.CreateSendTask(GivePeer(), offer5);
        Task send5 = _a.SendAsync(GivePeer(), offer5, t5);
        WaitFor(delegate { return t5.Status == TransferStatus.Transferring; }, 8000);
        _a.CancelTask(t5.Id);
        send5.Wait(15000);
        Check(t5.Status == TransferStatus.Cancelled, "cancel during transfer -> Cancelled (" + t5.Status + " / " + t5.StatusText + ")");
        Thread.Sleep(600);
        Check(!File.Exists(Path.Combine(_dirB, "big.bin")), "canceled transfer leaves no final file");
        Check(Directory.GetFiles(_dirB, ".landrop-*", SearchOption.AllDirectories).Length == 0, "canceled transfer cleans temp .part files");
        File.Delete(big);

        Console.WriteLine("== transfer: 1 GiB boundary on sender (sparse file)");
        string tooBig = Path.Combine(src, "over1g.bin");
        using (FileStream fs = new FileStream(tooBig, FileMode.Create, FileAccess.Write))
        {
            fs.SetLength(1073741825L);
        }
        bool rejected = false;
        string rejMsg = "";
        try { FileCollector.BuildOffer(new string[] { tooBig }, "TestA"); }
        catch (OfferException ex) { rejected = true; rejMsg = ex.Message; }
        Check(rejected, "sender rejects file > 1 GiB: " + rejMsg);
        File.Delete(tooBig);
        string exact = Path.Combine(src, "exact1g.bin");
        using (FileStream fs = new FileStream(exact, FileMode.Create, FileAccess.Write)) { fs.SetLength(1073741824L); }
        bool acceptedExact = false;
        try { Offer oe = FileCollector.BuildOffer(new string[] { exact }, "TestA"); acceptedExact = oe.TotalSize == 1073741824L; }
        catch (Exception ex) { rejMsg = ex.Message; }
        Check(acceptedExact, "sender accepts exactly 1 GiB file " + (acceptedExact ? "" : "(" + rejMsg + ")"));
        File.Delete(exact);

        Console.WriteLine("== transfer: over-limit second file in same batch");
        string two = Path.Combine(src, "two");
        WriteBytes(Path.Combine(two, "one.bin"), new byte[1024]);
        using (FileStream fs = new FileStream(Path.Combine(two, "huge.bin"), FileMode.Create, FileAccess.Write)) { fs.SetLength(1073741824L); }
        bool batchRejected = false;
        try { FileCollector.BuildOffer(new string[] { Path.Combine(two, "one.bin"), Path.Combine(two, "huge.bin") }, "TestA"); }
        catch (OfferException ex) { batchRejected = true; rejMsg = ex.Message; }
        Check(batchRejected, "sender rejects batch over 1 GiB: " + rejMsg);
        File.Delete(Path.Combine(two, "huge.bin"));

        Console.WriteLine("== service: manual peer add/remove + config persistence");
        string addr = "127.0.0.1:" + _b.TransferPort;
        bool added = _b.AddManualPeer("10.1.2.3:45821", out err);
        Check(added, "manual peer added");
        Check(_b.GetPeers().Any(p => p.Address == "10.1.2.3" && p.Port == 45821 && p.Manual), "manual peer listed");
        Check(!_b.AddManualPeer("10.1.2.3:45821", out err), "duplicate manual peer refused");
        Check(!_b.AddManualPeer("not a host!", out err), "invalid manual peer refused");
        Check(!_b.AddManualPeer("bad_host", out err), "host with underscore refused");
        Check(!_b.AddManualPeer("0.0.0.0", out err), "0.0.0.0 refused");
        Check(_b.AddManualPeer("[2408:8207::1]:45821", out err), "IPv6 manual peer accepted");
        Check(_b.AddManualPeer("example.com:45821", out err), "domain manual peer accepted");
        Check(_b.GetPeers().Any(p => p.Address == "2408:8207::1" && p.Port == 45821 && p.Id == "manual:[2408:8207::1]:45821"), "IPv6 peer id formatted with brackets");
        Check(!_b.AddManualPeer("[::]:45821", out err), "unspecified IPv6 refused");
        Check(!_b.AddManualPeer("example.com", out err), "duplicate host refused (case/port normalized)");
        AppPaths.Initialize(Path.Combine(_root, "dataB"));
        _b.RemoveManualPeer("manual:10.1.2.3:45821");
        Check(!_b.GetPeers().Any(p => p.Address == "10.1.2.3"), "manual peer removed");
        _b.RemoveManualPeer("manual:[2408:8207::1]:45821");
        _b.RemoveManualPeer("manual:example.com:45821");
        Check(!_b.GetPeers().Any(p => p.Manual), "all manual peers removed");
        Check(AppConfig.Load().ManualPeers.Count == 0, "manual peer removal persisted");

        Console.WriteLine("== unit: peer address parsing");
        string pa; int pp;
        Check(PeerAddress.TryParse("192.168.1.20:45821", out pa, out pp) && pa == "192.168.1.20" && pp == 45821, "IPv4 with port");
        Check(PeerAddress.TryParse("192.168.1.20", out pa, out pp) && pa == "192.168.1.20" && pp == AppInfo.DefaultTransferPort, "IPv4 default port");
        Check(PeerAddress.TryParse("[2408:8207::1]:45822", out pa, out pp) && pa == "2408:8207::1" && pp == 45822, "bracketed IPv6 with port");
        Check(PeerAddress.TryParse("2408:8207::1", out pa, out pp) && pa == "2408:8207::1" && pp == AppInfo.DefaultTransferPort, "bare IPv6 default port");
        Check(PeerAddress.TryParse("[2408:8207::1]", out pa, out pp) && pa == "2408:8207::1", "bracketed IPv6 without port");
        Check(PeerAddress.Format("2408:8207::1", 45821) == "[2408:8207::1]:45821", "IPv6 formatted with brackets");
        Check(PeerAddress.ManualPeerId("2408:8207::1", 45821) == "manual:[2408:8207::1]:45821", "manual id for IPv6");
        Check(PeerAddress.TryParse("Example.COM:45821", out pa, out pp) && pa == "example.com" && pp == 45821, "domain lower-cased");
        Check(PeerAddress.TryParse("localhost:45821", out pa, out pp) && pa == "localhost", "localhost accepted");
        Check(PeerAddress.TryParse("my-host-1.lan", out pa, out pp) && pa == "my-host-1.lan", "hyphenated host label accepted");
        string[] badPeers = { null, "", "   ", "0.0.0.0", "0.1.2.3", "255.255.255.255", "224.1.1.1", "240.1.1.1", "::", "ff02::1", "[::]:45821", "[::ffff:192.168.1.5]:45821", "192.168.1", "01.2.3.4", "12345", "1.2.3.4.5", "-bad.com", "bad-.com", "bad..com", "example.com.", "bad host.com", "http://example.com", "192.168.1.20:", "192.168.1.20:0", "192.168.1.20:65536", "192.168.1.20:abc", "192.168.1.20:12 3", "[2408:8207::1", "[2408:8207::1]45821", "[192.168.1.1]:45821", "host:123456", "user@host.com" };
        int badAccepted = 0; string badSample = "";
        foreach (string s in badPeers)
        {
            string xa; int xp;
            if (PeerAddress.TryParse(s, out xa, out xp)) { badAccepted++; if (badSample.Length == 0) badSample = " [" + s + " -> " + xa + ":" + xp + "]"; }
        }
        Check(badAccepted == 0, "all " + badPeers.Length + " malformed/unsafe endpoints rejected" + badSample);

        Console.WriteLine("== security: access password rules");
        string pwd = RemoteSecurity.GeneratePassword();
        Check(pwd.Length == 11 && pwd[5] == '-', "generated password formatted XXXXX-XXXXX (" + pwd + ")");
        string pwdClean = RemoteSecurity.CleanPassword(pwd);
        Check(RemoteSecurity.IsValidPassword(pwdClean) && pwdClean.Length == 10, "generated password is valid after cleaning");
        Check(RemoteSecurity.FormatPassword(pwdClean) == pwd, "FormatPassword round-trips");
        HashSet<string> seenPwds = new HashSet<string>();
        bool allValid = true;
        for (int i = 0; i < 200; i++)
        {
            string gl = RemoteSecurity.GeneratePassword();
            string cl = RemoteSecurity.CleanPassword(gl);
            if (!RemoteSecurity.IsValidPassword(cl)) allValid = false;
            seenPwds.Add(cl);
        }
        Check(allValid, "200 generated passwords all valid");
        Check(seenPwds.Count == 200, "200 generated passwords all unique");
        Check(RemoteSecurity.CleanPassword(" abcd-efgh jk ") == "ABCDEFGHJK", "CleanPassword strips whitespace/dashes and upper-cases");
        Check(RemoteSecurity.CleanPassword(null) == "", "CleanPassword(null) -> empty");
        Check(!RemoteSecurity.IsValidPassword("ABCDEFGHJI") && !RemoteSecurity.IsValidPassword("ABCDEFGHJ0") && !RemoteSecurity.IsValidPassword("SHORT"), "ambiguous chars I/0 and short strings rejected");
        Check(RemoteSecurity.NormalizePassword(pwdClean.ToLowerInvariant()) == pwdClean, "NormalizePassword keeps valid password (upper-cased)");
        string rePwd = RemoteSecurity.NormalizePassword("bad");
        Check(rePwd.Length == 10 && RemoteSecurity.IsValidPassword(rePwd) && rePwd != "BAD", "NormalizePassword regenerates malformed value");
        Check(RemoteSecurity.FixedTimeEquals(pwdClean, pwdClean) && !RemoteSecurity.FixedTimeEquals(pwdClean, pwdClean.Substring(0, 9) + "Z") && !RemoteSecurity.FixedTimeEquals(pwdClean, pwdClean.ToLowerInvariant()) && !RemoteSecurity.FixedTimeEquals(null, "x") && !RemoteSecurity.FixedTimeEquals("x", "") && RemoteSecurity.FixedTimeEquals("", ""), "FixedTimeEquals compares exactly");

        Console.WriteLine("== security: local vs remote address classification");
        Check(RemoteSecurity.IsPrivateAddress(IPAddress.Parse("10.1.2.3")) && RemoteSecurity.IsPrivateAddress(IPAddress.Parse("172.16.0.1")) && RemoteSecurity.IsPrivateAddress(IPAddress.Parse("172.31.255.255")) && RemoteSecurity.IsPrivateAddress(IPAddress.Parse("192.168.1.1")) && RemoteSecurity.IsPrivateAddress(IPAddress.Parse("169.254.1.1")) && RemoteSecurity.IsPrivateAddress(IPAddress.Parse("127.0.0.1")), "RFC1918 / link-local / loopback are private");
        Check(!RemoteSecurity.IsPrivateAddress(IPAddress.Parse("172.32.0.1")) && !RemoteSecurity.IsPrivateAddress(IPAddress.Parse("172.15.0.1")) && !RemoteSecurity.IsPrivateAddress(IPAddress.Parse("192.169.1.1")) && !RemoteSecurity.IsPrivateAddress(IPAddress.Parse("8.8.8.8")) && !RemoteSecurity.IsPrivateAddress(IPAddress.Parse("100.64.0.1")) && !RemoteSecurity.IsPrivateAddress(IPAddress.Parse("203.0.113.5")), "public / CGNAT / boundary addresses are remote");
        Check(!RemoteSecurity.IsPrivateAddress(IPAddress.Parse("0.0.0.0")), "0.0.0.0 is not treated as private");
        Check(RemoteSecurity.IsPrivateAddress(IPAddress.Parse("::1")) && RemoteSecurity.IsPrivateAddress(IPAddress.Parse("fc00::1")) && RemoteSecurity.IsPrivateAddress(IPAddress.Parse("fd12:3456::1")) && RemoteSecurity.IsPrivateAddress(IPAddress.Parse("fe80::1")), "IPv6 loopback / ULA / link-local are private");
        Check(!RemoteSecurity.IsPrivateAddress(IPAddress.Parse("2408:8207::1")) && !RemoteSecurity.IsPrivateAddress(IPAddress.Parse("2001:4860:4860::8888")), "global IPv6 is remote");
        Check(RemoteSecurity.IsPrivateAddress(IPAddress.Parse("::ffff:192.168.1.5")) && !RemoteSecurity.IsPrivateAddress(IPAddress.Parse("::ffff:8.8.8.8")), "IPv4-mapped IPv6 classified by IPv4 value");
        Check(!RemoteSecurity.IsRemoteHost("192.168.1.20") && !RemoteSecurity.IsRemoteHost("10.0.0.8") && !RemoteSecurity.IsRemoteHost("127.0.0.1") && !RemoteSecurity.IsRemoteHost("localhost") && !RemoteSecurity.IsRemoteHost("LOCALHOST") && !RemoteSecurity.IsRemoteHost("fe80::1") && !RemoteSecurity.IsRemoteHost("[::1]"), "LAN hosts are not remote");
        Check(RemoteSecurity.IsRemoteHost("8.8.8.8") && RemoteSecurity.IsRemoteHost("example.com") && RemoteSecurity.IsRemoteHost("2408:8207::1") && RemoteSecurity.IsRemoteHost("") && RemoteSecurity.IsRemoteHost(null), "public IP / domain / empty are remote (fail closed)");

        Console.WriteLine("== security: password throttle (fake clock)");
        DateTime fakeNow = new DateTime(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc);
        AuthThrottle throttle = new AuthThrottle(delegate { return fakeNow; });
        for (int i = 0; i < AuthThrottle.MaxFailures - 1; i++) throttle.RecordFailure("198.51.100.1");
        Check(!throttle.IsLocked("198.51.100.1"), "not locked after " + (AuthThrottle.MaxFailures - 1) + " failures");
        Check(!throttle.IsLocked("198.51.100.2"), "other addresses unaffected");
        throttle.RecordFailure("198.51.100.1");
        Check(throttle.IsLocked("198.51.100.1"), "locked after " + AuthThrottle.MaxFailures + " failures");
        fakeNow = fakeNow.AddMinutes(9).AddSeconds(59);
        Check(throttle.IsLocked("198.51.100.1"), "still locked at 9m59s");
        throttle.RecordFailure("198.51.100.1");
        fakeNow = fakeNow.AddSeconds(1);
        Check(!throttle.IsLocked("198.51.100.1"), "lock expires after 10 minutes");
        throttle.RecordFailure("198.51.100.1");
        Check(!throttle.IsLocked("198.51.100.1"), "single failure after expiry does not re-lock");
        throttle.RecordFailure("198.51.100.3"); throttle.RecordFailure("198.51.100.3"); throttle.RecordFailure("198.51.100.3"); throttle.RecordFailure("198.51.100.3");
        throttle.Reset("198.51.100.3");
        throttle.RecordFailure("198.51.100.3");
        Check(!throttle.IsLocked("198.51.100.3"), "Reset clears failure count");

        Console.WriteLine("== security: TLS via SecureChannel (loopback)");
        X509Certificate2 cert = SecureChannel.CreateServerCertificate("Test Device");
        Check(cert != null && cert.HasPrivateKey && cert.Subject.Contains("CN=Test Device"), "self-signed certificate created with private key (" + cert.Subject + ")");
        Check(SecureChannel.EnabledProtocols == SslProtocols.Tls12, "only TLS 1.2 is enabled by SecureChannel");
        string tlsError = null; string tlsProto = null; bool tlsEcho = false;
        TcpListener tlsListener = new TcpListener(IPAddress.Loopback, 0);
        tlsListener.Start();
        int tlsPort = ((IPEndPoint)tlsListener.LocalEndpoint).Port;
        Task tlsServer = Task.Run(delegate
        {
            try
            {
                using (TcpClient sc = tlsListener.AcceptTcpClient())
                {
                    SslStream ss = SecureChannel.AcceptAsync(sc, cert, 8000, CancellationToken.None).GetAwaiter().GetResult();
                    using (ss)
                    {
                        Frame f = Wire.ReadFrameAsync(ss, sc.Client, 8000, CancellationToken.None).GetAwaiter().GetResult();
                        Wire.WriteFrameAsync(ss, Wire.TypeAuthResult, new AuthResult { Ok = true, Error = "echo" }, CancellationToken.None).GetAwaiter().GetResult();
                    }
                }
            }
            catch (Exception ex) { tlsError = ex.Message; }
        });
        try
        {
            using (TcpClient cc = new TcpClient())
            {
                cc.Connect(IPAddress.Loopback, tlsPort);
                using (SslStream cs = SecureChannel.ConnectAsync(cc, "127.0.0.1", 8000, CancellationToken.None).GetAwaiter().GetResult())
                {
                    tlsProto = cs.SslProtocol.ToString();
                    Wire.WriteFrameAsync(cs, Wire.TypeAuth, new AuthRequest { Token = "", SenderName = "tls-test" }, CancellationToken.None).GetAwaiter().GetResult();
                    Frame rf = Wire.ReadFrameAsync(cs, cc.Client, 8000, CancellationToken.None).GetAwaiter().GetResult();
                    AuthResult rr = rf == null ? null : Wire.Deserialize<AuthResult>(rf.Payload);
                    tlsEcho = rr != null && rr.Ok && rr.Error == "echo";
                }
            }
        }
        catch (Exception ex) { tlsError = ex.Message; }
        tlsServer.Wait(9000);
        Check(tlsEcho && tlsProto == "Tls12", "TLS 1.2 handshake + framed message round-trip (proto=" + (tlsProto ?? "null") + ", err=" + (tlsError ?? "none") + ")");
        tlsListener.Stop();

        // A plaintext client must not get through the TLS handshake.
        TcpListener plainListener = new TcpListener(IPAddress.Loopback, 0);
        plainListener.Start();
        int plainPort = ((IPEndPoint)plainListener.LocalEndpoint).Port;
        Task<bool> plainServer = Task.Run(delegate
        {
            try
            {
                using (TcpClient sc = plainListener.AcceptTcpClient())
                {
                    SslStream ss = SecureChannel.AcceptAsync(sc, cert, 5000, CancellationToken.None).GetAwaiter().GetResult();
                    ss.Dispose();
                    return true;
                }
            }
            catch { return false; }
        });
        try
        {
            using (TcpClient cc = new TcpClient())
            {
                cc.Connect(IPAddress.Loopback, plainPort);
                byte[] plainReq = Encoding.ASCII.GetBytes("GET / HTTP/1.1\r\nHost: x\r\n\r\n");
                cc.GetStream().Write(plainReq, 0, plainReq.Length);
                cc.GetStream().Flush();
                Thread.Sleep(300);
            }
        }
        catch { }
        bool plainAccepted = true;
        try { plainAccepted = plainServer.Result; } catch { plainAccepted = true; }
        plainListener.Stop();
        Check(!plainAccepted, "plaintext client is rejected by the TLS server");

        Console.WriteLine("== security: AuthorizeConnection (LAN open, remote needs AllowRemote + password, lockout)");
        // 2.0: two overloads exist (3-arg wrapper + 4-arg with AuthRequest out); select the 4-arg one explicitly.
        MethodInfo authMethod = typeof(LanDropService).GetMethod("AuthorizeConnection", BindingFlags.Instance | BindingFlags.NonPublic, null,
            new Type[] { typeof(Frame), typeof(string), typeof(bool).MakeByRefType(), typeof(AuthRequest).MakeByRefType() }, null);
        Check(authMethod != null, "AuthorizeConnection located");
        bool savedAllow = _b.Config.AllowRemote; string savedPwd = _b.Config.AccessPassword;
        try
        {
            _b.Config.AllowRemote = false;
            _b.AuthThrottle.Reset("203.0.113.9"); _b.AuthThrottle.Reset("203.0.113.77");
            Func<Frame, string, AuthResult> authorize = delegate(Frame fr, string ip)
            {
                object[] a = new object[] { fr, ip, null, null };
                AuthResult res = (AuthResult)authMethod.Invoke(_b, a);
                return res;
            };
            Frame goodAuth = new Frame { Type = Wire.TypeAuth, Payload = Wire.Serialize(new AuthRequest { Token = "", SenderName = "x" }) };
            AuthResult r1 = authorize(goodAuth, "192.168.1.50");
            Check(r1.Ok, "LAN client accepted without password even when AllowRemote=false");
            Frame protoBad = new Frame { Type = Wire.TypeOffer, Payload = Wire.Serialize(new AuthRequest()) };
            AuthResult r2 = authorize(protoBad, "192.168.1.50");
            Check(!r2.Ok && r2.Error == "协议错误。", "non-auth first frame rejected as protocol error");
            Frame junkAuth = new Frame { Type = Wire.TypeAuth, Payload = Encoding.UTF8.GetBytes("not-json") };
            AuthResult r2b = authorize(junkAuth, "192.168.1.50");
            Check(!r2b.Ok && r2b.Error == "协议错误。", "malformed auth payload rejected as protocol error");
            AuthResult r3 = authorize(goodAuth, "203.0.113.9");
            Check(!r3.Ok && r3.Error.Contains("未开启外网访问"), "remote client rejected while AllowRemote=false (" + r3.Error + ")");
            AuthResult r3b = authorize(goodAuth, "");
            Check(!r3b.Ok && r3b.Error.Contains("未开启外网访问"), "unknown remote address treated as remote (fail closed)");

            _b.Config.AllowRemote = true;
            _b.Config.AccessPassword = RemoteSecurity.NormalizePassword("K7M2QX9PAB");
            Frame wrongAuth = new Frame { Type = Wire.TypeAuth, Payload = Wire.Serialize(new AuthRequest { Token = "AAAAA-BBBBB", SenderName = "x" }) };
            Frame emptyAuth = new Frame { Type = Wire.TypeAuth, Payload = Wire.Serialize(new AuthRequest { Token = "   ", SenderName = "x" }) };
            Frame okAuth = new Frame { Type = Wire.TypeAuth, Payload = Wire.Serialize(new AuthRequest { Token = "k7m2-qx9p ab", SenderName = "x" }) };
            AuthResult r4 = authorize(wrongAuth, "203.0.113.9");
            Check(!r4.Ok && r4.Error.Contains("访问口令"), "remote wrong password rejected (" + r4.Error + ")");
            AuthResult r5 = authorize(emptyAuth, "203.0.113.9");
            Check(!r5.Ok && r5.Error.Contains("访问口令"), "remote empty password rejected");
            AuthResult r6 = authorize(okAuth, "203.0.113.9");
            Check(r6.Ok, "remote correct password accepted (dash/space/case-insensitive)");
            Check(authorize(goodAuth, "192.168.1.50").Ok, "LAN client still accepted when AllowRemote=true");

            // 2.0 capability negotiation
            Frame featureAuth = new Frame { Type = Wire.TypeAuth, Payload = Wire.Serialize(new AuthRequest { Token = "", SenderName = "x", Features = Wire.FeatureFramedData, ClientVersion = "2.0.0" }) };
            object[] featureArgs = new object[] { featureAuth, "192.168.1.50", null, null };
            AuthResult rf1 = (AuthResult)authMethod.Invoke(_b, featureArgs);
            Check(rf1.Ok && (rf1.Features & Wire.FeatureFramedData) != 0, "successful auth advertises FeatureFramedData (features=" + (rf1 == null ? -1 : rf1.Features) + ")");
            AuthRequest decoded = featureArgs[3] as AuthRequest;
            Check(decoded != null && decoded.Features == Wire.FeatureFramedData && decoded.ClientVersion == "2.0.0", "decoded AuthRequest returned via out parameter (features/version)");
            Frame legacyAuth = new Frame { Type = Wire.TypeAuth, Payload = Encoding.UTF8.GetBytes("{\"Token\":\"\",\"SenderName\":\"old\"}") };
            object[] legacyArgs = new object[] { legacyAuth, "192.168.1.50", null, null };
            AuthResult rf2 = (AuthResult)authMethod.Invoke(_b, legacyArgs);
            AuthRequest legacyDecoded = legacyArgs[3] as AuthRequest;
            Check(rf2 != null && rf2.Ok && legacyDecoded != null && legacyDecoded.Features == 0 && string.IsNullOrEmpty(legacyDecoded.ClientVersion), "1.x auth without Features/ClientVersion decodes to 0/null");
            object[] remoteArgs = new object[] { okAuth, "203.0.113.9", null, null };
            AuthResult rf3 = (AuthResult)authMethod.Invoke(_b, remoteArgs);
            Check(rf3 != null && rf3.Ok && (rf3.Features & Wire.FeatureFramedData) != 0 && remoteArgs[2] is bool && (bool)remoteArgs[2], "remote auth also advertises FeatureFramedData and reports remoteNetwork=true (ok=" + (rf3 == null ? "null" : rf3.Ok + " features=" + rf3.Features + " err=" + rf3.Error) + " remoteNetwork=" + remoteArgs[2] + ")");

            int authRejected = 0;
            for (int i = 0; i < AuthThrottle.MaxFailures; i++)
            {
                if (!authorize(wrongAuth, "203.0.113.77").Ok) authRejected++;
            }
            Check(authRejected == AuthThrottle.MaxFailures && _b.AuthThrottle.IsLocked("203.0.113.77"), "5 wrong passwords lock the source IP");
            AuthResult r7 = authorize(okAuth, "203.0.113.77");
            Check(!r7.Ok && r7.Error.Contains("尝试次数过多"), "locked IP rejected even with correct password (" + r7.Error + ")");
            Check(authorize(okAuth, "203.0.113.9").Ok, "other remote IPs are not affected by the lock");
        }
        finally
        {
            _b.Config.AllowRemote = savedAllow;
            _b.Config.AccessPassword = savedPwd;
            _b.AuthThrottle.Reset("203.0.113.9"); _b.AuthThrottle.Reset("203.0.113.77");
        }

        Console.WriteLine("== remote access: UPnP SOAP against a local fake gateway");
        using (FakeUpnpGateway gw = new FakeUpnpGateway())
        {
            string descUrl = gw.DescriptionUrl;
            UpnpDevice dev = UpnpClient.LoadDevice(descUrl);
            Check(dev != null && dev.FriendlyName == "FakeRouter" && dev.ControlUrl == "http://127.0.0.1:" + gw.Port + "/control" && dev.ServiceType == "urn:schemas-upnp-org:service:WANIPConnection:1", "LoadDevice resolves WANIPConnection control URL (" + (dev == null ? "null" : dev.ControlUrl) + ")");
            Check(UpnpClient.GetExternalIPAddress(dev) == "203.0.113.10", "GetExternalIPAddress parsed");
            UpnpClient.AddPortMapping(dev, 45821, "192.168.1.10", 45822, 7200, "LanDrop");
            Check(gw.LastRequest == "AddPortMapping:45822:7200:45821:192.168.1.10", "AddPortMapping sends external/internal/lease (" + gw.LastRequest + ")");
            gw.RequirePermanentLease = true;
            UpnpClient.AddPortMapping(dev, 45821, "192.168.1.10", 45823, 7200, "LanDrop");
            Check(gw.LastRequest == "AddPortMapping:45823:0:45821:192.168.1.10", "error 725 retried once with lease 0 (" + gw.LastRequest + ")");
            gw.RequirePermanentLease = false;
            gw.ConflictPorts.Add(45821); gw.ConflictPorts.Add(45822);
            int conflictCode = 0;
            try { UpnpClient.AddPortMapping(dev, 45821, "192.168.1.10", 45821, 7200, "LanDrop"); }
            catch (UpnpException ux) { conflictCode = ux.Code; }
            Check(conflictCode == 718, "error 718 surfaced as UpnpException(718) (code=" + conflictCode + ")");
            UpnpClient.AddPortMapping(dev, 45821, "192.168.1.10", 45823, 7200, "LanDrop");
            Check(gw.LastRequest == "AddPortMapping:45823:7200:45821:192.168.1.10", "next free external port succeeds after 718");
            gw.ConflictPorts.Clear();
            gw.OtherError = true;
            int otherCode = 0;
            try { UpnpClient.AddPortMapping(dev, 45821, "192.168.1.10", 45824, 7200, "LanDrop"); }
            catch (UpnpException ux) { otherCode = ux.Code; }
            Check(otherCode == 501, "other SOAP errors surfaced with router error code (" + otherCode + ")");
            gw.OtherError = false;
            UpnpClient.DeletePortMapping(dev, 45823);
            Check(gw.LastRequest == "DeletePortMapping:45823", "DeletePortMapping sends external port (" + gw.LastRequest + ")");
            gw.FailDescription = true;
            string descErr = null;
            try { UpnpClient.LoadDevice(descUrl); } catch (UpnpException ux) { descErr = ux.Message; }
            Check(descErr != null, "failed description fetch throws UpnpException (" + descErr + ")");
            gw.FailDescription = false; gw.PlainDevice = true;
            string noWan = null;
            try { UpnpClient.LoadDevice(descUrl); } catch (UpnpException ux) { noWan = ux.Message; }
            Check(noWan != null && noWan.Contains("WAN"), "device without WAN connection service rejected (" + noWan + ")");
            gw.PlainDevice = false;
            string[] badUrls = { null, "", "not a url", "ftp://127.0.0.1/desc.xml" };
            int badUrlRejected = 0;
            foreach (string bu in badUrls)
            {
                try { UpnpClient.LoadDevice(bu); } catch (UpnpException) { badUrlRejected++; } catch (Exception) { }
            }
            Check(badUrlRejected == badUrls.Length, "invalid description URLs rejected (" + badUrlRejected + "/" + badUrls.Length + ")");
        }
        RemoteAccessManager manager = new RemoteAccessManager();
        manager.Disable();
        RemoteAccessStatus ms = manager.GetStatus();
        Check(!ms.Enabled && !ms.Mapped && !manager.IsMapped && manager.ExternalAddress == null, "RemoteAccessManager starts and stays disabled when no mapping exists");
        bool badPortRejected = false;
        try { manager.Enable(0, "192.168.1.10"); } catch (ArgumentOutOfRangeException) { badPortRejected = true; }
        Check(badPortRejected, "RemoteAccessManager.Enable rejects invalid internal port before any network work");
        Console.WriteLine("  info: public IP lookup (network dependent, not asserted): " + (PublicIpLookup.Fetch(3000) ?? "unavailable"));

        Console.WriteLine("== discovery: two instances see each other");
        bool seen = WaitFor(delegate { return _a.GetPeers().Any(p => p.Port == _b.TransferPort && !p.Manual) && _b.GetPeers().Any(p => p.Port == _a.TransferPort && !p.Manual); }, 7000);
        Check(seen, "UDP discovery found the other instance on loopback (" + _a.GetPeers().Count + "/" + _b.GetPeers().Count + " peers)");
        Check(_a.DiscoveryAvailable && _b.DiscoveryAvailable, "discovery sockets available on both");

        RunV2Tests();
    }

    private static void SetBAccept()
    {
        SetBPolicy(delegate(IncomingOffer inc)
        {
            return new IncomingDecision { Accept = true, DownloadDir = _dirB };
        });
    }

    private static void StartServices()
    {
        AppPaths.Initialize(Path.Combine(_root, "dataA"));
        AppConfig cfgA = new AppConfig();
        cfgA.DeviceName = "TestA";
        cfgA.DownloadDir = _dirA;
        cfgA.ScanWithDefender = false;
        cfgA.Save();
        AppPaths.Initialize(Path.Combine(_root, "dataB"));
        AppConfig cfgB = new AppConfig();
        cfgB.DeviceName = "TestB";
        cfgB.DownloadDir = _dirB;
        cfgB.ScanWithDefender = false;
        cfgB.Save();

        _a = new LanDropService(cfgA);
        _b = new LanDropService(cfgB);
        SetBAccept();
        _b.IncomingOfferHandler = delegate(IncomingOffer inc)
        {
            return Task.FromResult(_bPolicy(inc));
        };
        _a.Notice += delegate(string m) { Console.WriteLine("  [A notice] " + m); };
        _b.Notice += delegate(string m) { Console.WriteLine("  [B notice] " + m); };
        _a.Start();
        _b.Start();
        Check(_a.TransferPort > 0 && _b.TransferPort > 0 && _a.TransferPort != _b.TransferPort, "both listening (A=" + _a.TransferPort + ", B=" + _b.TransferPort + ")");
    }

    /// <summary>Connects like a well-behaved LAN client: TCP + TLS + empty-token auth frame.</summary>
    private static SslStream RawConnect(out TcpClient c)
    {
        c = new TcpClient();
        c.Connect("127.0.0.1", _b.TransferPort);
        SslStream s = SecureChannel.ConnectAsync(c, "127.0.0.1", 8000, CancellationToken.None).GetAwaiter().GetResult();
        Wire.WriteFrameAsync(s, Wire.TypeAuth, new AuthRequest { Token = "", SenderName = "Evil" }, CancellationToken.None).GetAwaiter().GetResult();
        Frame fr = Wire.ReadFrameAsync(s, c.Client, 8000, CancellationToken.None).GetAwaiter().GetResult();
        AuthResult ar = fr != null && fr.Type == Wire.TypeAuthResult ? Wire.Deserialize<AuthResult>(fr.Payload) : null;
        if (ar == null || !ar.Ok) throw new InvalidOperationException("raw client auth failed");
        return s;
    }

    private static string RawOversize()
    {
        TcpClient c;
        using (SslStream s = RawConnect(out c))
        {
            try
            {
            Offer o = new Offer { BatchId = Guid.NewGuid().ToString("N"), SenderName = "Evil", IsFolder = false, TotalSize = 0 };
            o.Files.Add(new OfferFile { Path = "huge.bin", Size = 1073741825L });
            o.TotalSize = 1073741825L;
            Wire.WriteFrameAsync(s, Wire.TypeOffer, o, CancellationToken.None).GetAwaiter().GetResult();
            Frame fr = Wire.ReadFrameAsync(s, c.Client, 8000, CancellationToken.None).GetAwaiter().GetResult();
            if (fr == null || fr.Type != Wire.TypeResponse) return null;
            Response r = Wire.Deserialize<Response>(fr.Payload);
            return r.Accept ? null : r.Reason;
            }
            finally { try { c.Close(); } catch { } }
        }
    }

    private static string RawCorruptHash(byte[] data)
    {
        TcpClient c;
        using (SslStream s = RawConnect(out c))
        {
            try
            {
            Offer o = new Offer { BatchId = Guid.NewGuid().ToString("N"), SenderName = "Evil", IsFolder = false, TotalSize = data.Length };
            o.Files.Add(new OfferFile { Path = "corrupt.bin", Size = data.Length });
            Wire.WriteFrameAsync(s, Wire.TypeOffer, o, CancellationToken.None).GetAwaiter().GetResult();
            Frame fr = Wire.ReadFrameAsync(s, c.Client, 8000, CancellationToken.None).GetAwaiter().GetResult();
            if (fr == null || fr.Type != Wire.TypeResponse) return null;
            Response r = Wire.Deserialize<Response>(fr.Payload);
            if (!r.Accept) return "DECLINED " + r.Reason;
            s.Write(data, 0, data.Length);
            s.Flush();
            Completion comp = new Completion { BatchId = o.BatchId };
            comp.Hashes.Add(new FileDigest { Path = "corrupt.bin", Sha256 = new string('0', 64) });
            Wire.WriteFrameAsync(s, Wire.TypeComplete, comp, CancellationToken.None).GetAwaiter().GetResult();
            Frame rf = Wire.ReadFrameAsync(s, c.Client, 8000, CancellationToken.None).GetAwaiter().GetResult();
            if (rf == null || rf.Type != Wire.TypeResult) return null;
            Result res = Wire.Deserialize<Result>(rf.Payload);
            return res.Ok ? "OKTRUE" : "OKFALSE " + res.Error;
            }
            finally { try { c.Close(); } catch { } }
        }
    }

    /// <summary>Minimal HTTP server that mimics a UPnP IGD's description document and WANIPConnection SOAP control endpoint.</summary>
    private sealed class FakeUpnpGateway : IDisposable
    {
        private readonly TcpListener _listener;
        private readonly Thread _thread;
        private volatile bool _stop;
        private readonly object _sync = new object();
        private string _lastRequest = "";
        public int Port { get; private set; }
        public volatile bool RequirePermanentLease;
        public volatile bool OtherError;
        public volatile bool FailDescription;
        public volatile bool PlainDevice;
        public readonly HashSet<int> ConflictPorts = new HashSet<int>();
        public string LastRequest { get { lock (_sync) return _lastRequest; } }
        public string DescriptionUrl { get { return "http://127.0.0.1:" + Port + "/desc.xml"; } }

        public FakeUpnpGateway()
        {
            _listener = new TcpListener(IPAddress.Loopback, 0);
            _listener.Start();
            Port = ((IPEndPoint)_listener.LocalEndpoint).Port;
            _thread = new Thread(Loop);
            _thread.IsBackground = true;
            _thread.Start();
        }

        private void Loop()
        {
            while (!_stop)
            {
                TcpClient client;
                try { client = _listener.AcceptTcpClient(); }
                catch { break; }
                try
                {
                    using (client)
                    {
                        client.ReceiveTimeout = 3000;
                        client.SendTimeout = 3000;
                        Handle(client);
                    }
                }
                catch { }
            }
        }

        private static int FindHeaderEnd(byte[] data)
        {
            for (int i = 0; i + 3 < data.Length; i++)
            {
                if (data[i] == 13 && data[i + 1] == 10 && data[i + 2] == 13 && data[i + 3] == 10) return i;
            }
            return -1;
        }

        private void Handle(TcpClient client)
        {
            NetworkStream s = client.GetStream();
            MemoryStream ms = new MemoryStream();
            byte[] buf = new byte[4096];
            int headerEnd = -1;
            while (headerEnd < 0)
            {
                int n = s.Read(buf, 0, buf.Length);
                if (n <= 0) return;
                ms.Write(buf, 0, n);
                headerEnd = FindHeaderEnd(ms.ToArray());
            }
            byte[] data = ms.ToArray();
            string head = Encoding.ASCII.GetString(data, 0, headerEnd);
            int contentLength = 0;
            Match cl = Regex.Match(head, "(?im)^Content-Length:\\s*(\\d+)");
            if (cl.Success) contentLength = int.Parse(cl.Groups[1].Value);
            int bodyStart = headerEnd + 4;
            while (data.Length - bodyStart < contentLength)
            {
                int n = s.Read(buf, 0, buf.Length);
                if (n <= 0) break;
                ms.Write(buf, 0, n);
                data = ms.ToArray();
            }
            string body = contentLength > 0 && data.Length >= bodyStart + contentLength ? Encoding.UTF8.GetString(data, bodyStart, contentLength) : "";
            string[] firstLine = head.Split('\n')[0].Trim().Split(' ');
            string method = firstLine.Length > 0 ? firstLine[0] : "";
            string path = firstLine.Length > 1 ? firstLine[1] : "";
            string status;
            string response;
            if (method == "GET" && path == "/desc.xml")
            {
                if (FailDescription) { status = "500 Internal Server Error"; response = UpnpError(501, "Action Failed"); }
                else { status = "200 OK"; response = DescriptionXml(); }
            }
            else if (method == "POST" && path == "/control")
            {
                Match am = Regex.Match(body, "<u:(\\w+)[\\s>]");
                string action = am.Success ? am.Groups[1].Value : "";
                if (action == "GetExternalIPAddress")
                {
                    status = "200 OK";
                    response = "<?xml version=\"1.0\"?><s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\"><s:Body><u:GetExternalIPAddressResponse xmlns:u=\"urn:schemas-upnp-org:service:WANIPConnection:1\"><NewExternalIPAddress>203.0.113.10</NewExternalIPAddress></u:GetExternalIPAddressResponse></s:Body></s:Envelope>";
                }
                else if (action == "AddPortMapping")
                {
                    int ext = FieldInt(body, "NewExternalPort");
                    int lease = FieldInt(body, "NewLeaseDuration");
                    int internalPort = FieldInt(body, "NewInternalPort");
                    string internalClient = Regex.Match(body, "<NewInternalClient>([^<]*)</NewInternalClient>").Groups[1].Value;
                    lock (_sync) _lastRequest = "AddPortMapping:" + ext + ":" + lease + ":" + internalPort + ":" + internalClient;
                    if (ConflictPorts.Contains(ext)) { status = "500 Internal Server Error"; response = UpnpError(718, "ConflictInMappingEntry"); }
                    else if (OtherError) { status = "500 Internal Server Error"; response = UpnpError(501, "Action Failed"); }
                    else if (RequirePermanentLease && lease != 0) { status = "500 Internal Server Error"; response = UpnpError(725, "OnlyPermanentLeasesSupported"); }
                    else { status = "200 OK"; response = "<?xml version=\"1.0\"?><s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\"><s:Body><u:AddPortMappingResponse xmlns:u=\"urn:schemas-upnp-org:service:WANIPConnection:1\"/></s:Body></s:Envelope>"; }
                }
                else if (action == "DeletePortMapping")
                {
                    int ext = FieldInt(body, "NewExternalPort");
                    lock (_sync) _lastRequest = "DeletePortMapping:" + ext;
                    status = "200 OK";
                    response = "<?xml version=\"1.0\"?><s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\"><s:Body><u:DeletePortMappingResponse xmlns:u=\"urn:schemas-upnp-org:service:WANIPConnection:1\"/></s:Body></s:Envelope>";
                }
                else { status = "500 Internal Server Error"; response = UpnpError(401, "Invalid Action"); }
            }
            else { status = "404 Not Found"; response = "<html>not found</html>"; }
            byte[] outBytes = Encoding.UTF8.GetBytes(response);
            string header = "HTTP/1.1 " + status + "\r\nContent-Type: text/xml; charset=utf-8\r\nContent-Length: " + outBytes.Length + "\r\nConnection: close\r\n\r\n";
            byte[] hb = Encoding.ASCII.GetBytes(header);
            s.Write(hb, 0, hb.Length);
            s.Write(outBytes, 0, outBytes.Length);
            s.Flush();
        }

        private static int FieldInt(string body, string name)
        {
            Match m = Regex.Match(body, "<" + name + ">(-?\\d+)</" + name + ">");
            int v;
            return m.Success && int.TryParse(m.Groups[1].Value, out v) ? v : 0;
        }

        private string DescriptionXml()
        {
            string wanType = PlainDevice ? "urn:schemas-upnp-org:service:Layer3Forwarding:1" : "urn:schemas-upnp-org:service:WANIPConnection:1";
            return "<?xml version=\"1.0\"?><root xmlns=\"urn:schemas-upnp-org:device-1-0\"><specVersion><major>1</major><minor>0</minor></specVersion><device><deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType><friendlyName>FakeRouter</friendlyName><serviceList><service><serviceType>" + wanType + "</serviceType><serviceId>urn:upnp-org:serviceId:WANIPConn1</serviceId><controlURL>/control</controlURL><eventSubURL>/event</eventSubURL><SCPDURL>/scpd.xml</SCPDURL></service></serviceList></device></root>";
        }

        private static string UpnpError(int code, string description)
        {
            return "<?xml version=\"1.0\"?><s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\"><s:Body><s:Fault><faultcode>s:Client</faultcode><faultstring>UPnPError</faultstring><detail><UPnPError xmlns=\"urn:schemas-upnp-org:control-1-0\"><errorCode>" + code + "</errorCode><errorDescription>" + description + "</errorDescription></UPnPError></detail></s:Fault></s:Body></s:Envelope>";
        }

        public void Dispose()
        {
            _stop = true;
            try { _listener.Stop(); } catch { }
            try { _thread.Join(1500); } catch { }
        }
    }
}
