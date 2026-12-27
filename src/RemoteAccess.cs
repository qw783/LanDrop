using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Xml;

namespace LanDrop
{
    /// <summary>Password rules and local/remote classification for access control.</summary>
    public static class RemoteSecurity
    {
        // 32 unambiguous characters: no I, O, 0 or 1.
        public const string PasswordAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
        public const int PasswordLength = 10;

        /// <summary>Creates a cryptographically random access password such as "K7M2-QX9P-AB".</summary>
        public static string GeneratePassword()
        {
            char[] chars = new char[PasswordLength];
            byte[] buffer = new byte[PasswordLength];
            using (RNGCryptoServiceProvider rng = new RNGCryptoServiceProvider())
            {
                rng.GetBytes(buffer);
            }
            for (int i = 0; i < chars.Length; i++) chars[i] = PasswordAlphabet[buffer[i] % PasswordAlphabet.Length];
            // Group as XXXXX-XXXXX for easier reading. NormalizePassword strips the dash.
            return new string(chars, 0, 5) + "-" + new string(chars, 5, 5);
        }

        /// <summary>Removes spaces and dashes and upper-cases the text. Returns an empty string for null.</summary>
        public static string CleanPassword(string value)
        {
            if (string.IsNullOrEmpty(value)) return "";
            StringBuilder sb = new StringBuilder(value.Length);
            foreach (char c in value)
            {
                if (char.IsWhiteSpace(c) || c == '-' || c == '\u2010' || c == '\u2011' || c == '\u2012' || c == '\u2013' || c == '\u2014') continue;
                sb.Append(c);
            }
            return sb.ToString().ToUpperInvariant();
        }

        public static bool IsValidPassword(string value)
        {
            if (string.IsNullOrEmpty(value) || value.Length != PasswordLength) return false;
            foreach (char c in value)
            {
                if (PasswordAlphabet.IndexOf(c) < 0) return false;
            }
            return true;
        }

        /// <summary>Normalizes a configured password; empty or malformed values are replaced by a fresh random password.</summary>
        public static string NormalizePassword(string value)
        {
            string cleaned = CleanPassword(value);
            if (cleaned.Length == PasswordLength && IsValidPassword(cleaned)) return cleaned;
            // Stored form is always the canonical 10-character password (no dash); FormatPassword adds the dash for display.
            return CleanPassword(GeneratePassword());
        }

        /// <summary>Formats a canonical password for display (XXXXX-XXXXX).</summary>
        public static string FormatPassword(string normalized)
        {
            if (string.IsNullOrEmpty(normalized)) return "";
            if (normalized.Length == 10) return normalized.Substring(0, 5) + "-" + normalized.Substring(5);
            return normalized;
        }

        /// <summary>Constant-time comparison for secrets (compares SHA-256 digests so length is not leaked by timing).</summary>
        public static bool FixedTimeEquals(string a, string b)
        {
            if (a == null || b == null) return false;
            byte[] ha, hb;
            using (SHA256 sha = SHA256.Create())
            {
                ha = sha.ComputeHash(Encoding.UTF8.GetBytes(a));
                hb = sha.ComputeHash(Encoding.UTF8.GetBytes(b));
            }
            int diff = a.Length ^ b.Length;
            for (int i = 0; i < ha.Length; i++) diff |= ha[i] ^ hb[i];
            return diff == 0;
        }

        public static bool IsPrivateAddress(IPAddress address)
        {
            if (address == null) return false;
            if (address.IsIPv4MappedToIPv6) address = address.MapToIPv4();
            if (address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)
            {
                byte[] b = address.GetAddressBytes();
                if (b.Length != 4) return false;
                if (b[0] == 10) return true;                                  // 10.0.0.0/8
                if (b[0] == 172 && b[1] >= 16 && b[1] <= 31) return true;     // 172.16.0.0/12
                if (b[0] == 192 && b[1] == 168) return true;                  // 192.168.0.0/16
                if (b[0] == 169 && b[1] == 254) return true;                  // 169.254.0.0/16 link-local
                if (b[0] == 127) return true;                                 // 127.0.0.0/8 loopback
                return false;
            }
            if (address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6)
            {
                if (address.Equals(IPAddress.IPv6Loopback)) return true;       // ::1
                byte[] b = address.GetAddressBytes();
                if (b.Length != 16) return false;
                if ((b[0] & 0xFE) == 0xFC) return true;                       // fc00::/7 unique local
                if (b[0] == 0xFE && (b[1] & 0xC0) == 0x80) return true;       // fe80::/10 link-local
                return false;
            }
            return false;
        }

        public static bool IsPrivateHost(string host)
        {
            if (string.IsNullOrWhiteSpace(host)) return false;
            string h = host.Trim();
            if (h.Length >= 2 && h[0] == '[' && h[h.Length - 1] == ']') h = h.Substring(1, h.Length - 2);
            if (string.Equals(h, "localhost", StringComparison.OrdinalIgnoreCase)) return true;
            IPAddress ip;
            if (!IPAddress.TryParse(h, out ip)) return false;
            return IsPrivateAddress(ip);
        }

        /// <summary>
        /// True when the host is a public address or a domain name (i.e. traffic leaves the local network).
        /// Empty/unknown hosts are treated as remote so callers fail closed.
        /// </summary>
        public static bool IsRemoteHost(string host)
        {
            if (string.IsNullOrWhiteSpace(host)) return true;
            return !IsPrivateHost(host);
        }
    }

    /// <summary>Counts failed access-password attempts per IP address and locks an address after too many failures.</summary>
    public class AuthThrottle
    {
        public const int MaxFailures = 5;
        public static readonly TimeSpan LockDuration = TimeSpan.FromMinutes(10);

        private class Entry
        {
            public int Failures;
            public DateTime LockedUntilUtc;
            public DateTime LastFailureUtc;
        }

        private readonly Dictionary<string, Entry> _entries = new Dictionary<string, Entry>(StringComparer.OrdinalIgnoreCase);
        private readonly object _lock = new object();
        private readonly Func<DateTime> _clock;

        public AuthThrottle() : this(null) { }

        public AuthThrottle(Func<DateTime> clock)
        {
            _clock = clock ?? delegate { return DateTime.UtcNow; };
        }

        private static string Key(string key) { return key ?? ""; }

        public bool IsLocked(string key)
        {
            string k = Key(key);
            lock (_lock)
            {
                DateTime now = _clock();
                PruneLocked(now);
                Entry e;
                if (!_entries.TryGetValue(k, out e)) return false;
                if (now < e.LockedUntilUtc) return true;
                if (e.LockedUntilUtc != DateTime.MinValue)
                {
                    // Lock expired: start with a clean slate.
                    _entries.Remove(k);
                }
                return false;
            }
        }

        public void RecordFailure(string key)
        {
            string k = Key(key);
            lock (_lock)
            {
                DateTime now = _clock();
                Entry e;
                if (!_entries.TryGetValue(k, out e))
                {
                    e = new Entry();
                    _entries[k] = e;
                }
                if (now < e.LockedUntilUtc) return; // already locked; do not extend indefinitely
                if (e.LockedUntilUtc != DateTime.MinValue && now >= e.LockedUntilUtc)
                {
                    e.Failures = 0;
                    e.LockedUntilUtc = DateTime.MinValue;
                }
                e.Failures++;
                e.LastFailureUtc = now;
                if (e.Failures >= MaxFailures)
                {
                    e.LockedUntilUtc = now + LockDuration;
                    e.Failures = 0;
                }
            }
        }

        public void Reset(string key)
        {
            string k = Key(key);
            lock (_lock) { _entries.Remove(k); }
        }

        private void PruneLocked(DateTime now)
        {
            if (_entries.Count < 256) return;
            List<string> remove = new List<string>();
            foreach (KeyValuePair<string, Entry> kv in _entries)
            {
                bool locked = now < kv.Value.LockedUntilUtc;
                if (!locked && (now - kv.Value.LastFailureUtc).TotalHours > 24) remove.Add(kv.Key);
            }
            foreach (string k in remove) _entries.Remove(k);
        }
    }

    public class UpnpException : Exception
    {
        public int Code { get; private set; }

        public UpnpException(int code, string message) : base(message)
        {
            Code = code;
        }
    }

    public class UpnpDevice
    {
        public string FriendlyName { get; set; }
        public string DescriptionUrl { get; set; }
        public string ControlUrl { get; set; }
        public string ServiceType { get; set; }
    }

    /// <summary>Minimal UPnP IGD client: SSDP discovery, WANIPConnection/WANPPPConnection SOAP calls.</summary>
    public static class UpnpClient
    {
        private const string WanIp = "urn:schemas-upnp-org:service:WANIPConnection";
        private const string WanPpp = "urn:schemas-upnp-org:service:WANPPPConnection";

        /// <summary>Collects description-document URLs from IGDs answering an SSDP M-SEARCH.</summary>
        public static List<string> Discover(int timeoutMs)
        {
            List<string> locations = new List<string>();
            if (timeoutMs <= 0) timeoutMs = 2000;
            try
            {
                using (System.Net.Sockets.UdpClient udp = new System.Net.Sockets.UdpClient(System.Net.Sockets.AddressFamily.InterNetwork))
                {
                    udp.Client.Bind(new IPEndPoint(IPAddress.Any, 0));
                    udp.Client.ReceiveTimeout = 300;
                    string request =
                        "M-SEARCH * HTTP/1.1\r\n" +
                        "HOST: 239.255.255.250:1900\r\n" +
                        "MAN: \"ssdp:discover\"\r\n" +
                        "MX: 2\r\n" +
                        "ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n" +
                        "\r\n";
                    byte[] data = Encoding.ASCII.GetBytes(request);
                    IPEndPoint multicast = new IPEndPoint(IPAddress.Parse("239.255.255.250"), 1900);
                    try { udp.Send(data, data.Length, multicast); } catch { }
                    Stopwatch sw = Stopwatch.StartNew();
                    while (sw.ElapsedMilliseconds < timeoutMs)
                    {
                        try
                        {
                            IPEndPoint remote = null;
                            byte[] response = udp.Receive(ref remote);
                            string text = Encoding.ASCII.GetString(response);
                            string location = FindHeader(text, "LOCATION");
                            if (!string.IsNullOrEmpty(location))
                            {
                                location = location.Trim();
                                Uri uri;
                                if ((location.StartsWith("http://", StringComparison.OrdinalIgnoreCase) || location.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
                                    && Uri.TryCreate(location, UriKind.Absolute, out uri) && !locations.Contains(location))
                                {
                                    locations.Add(location);
                                }
                            }
                        }
                        catch (System.Net.Sockets.SocketException ex)
                        {
                            // TimedOut is expected between responses; ConnectionReset may occur when no gateway answers.
                            if (ex.SocketErrorCode != System.Net.Sockets.SocketError.TimedOut) Thread.Sleep(40);
                        }
                    }
                }
            }
            catch { }
            return locations;
        }

        private static string FindHeader(string httpText, string name)
        {
            if (string.IsNullOrEmpty(httpText)) return null;
            string[] lines = httpText.Replace("\r\n", "\n").Split('\n');
            foreach (string line in lines)
            {
                int idx = line.IndexOf(':');
                if (idx <= 0) continue;
                if (string.Equals(line.Substring(0, idx).Trim(), name, StringComparison.OrdinalIgnoreCase))
                    return line.Substring(idx + 1).Trim();
            }
            return null;
        }

        /// <summary>Loads an IGD description document and locates its WAN connection service.</summary>
        public static UpnpDevice LoadDevice(string descriptionUrl)
        {
            Uri descUri;
            if (string.IsNullOrWhiteSpace(descriptionUrl) || !Uri.TryCreate(descriptionUrl.Trim(), UriKind.Absolute, out descUri))
                throw new UpnpException(-1, "UPnP 描述地址无效。");
            if (!IsHttpUri(descUri)) throw new UpnpException(-1, "UPnP 描述地址无效（仅支持 http/https）。");
            string xml = HttpRequest(descUri.ToString(), "GET", null, null, 4000, "text/xml");
            XmlDocument doc = LoadXml(xml);
            string friendly = FirstText(doc, "friendlyName");
            Uri baseUri = descUri;
            string urlBase = FirstText(doc, "URLBase");
            Uri parsedBase;
            if (!string.IsNullOrWhiteSpace(urlBase) && Uri.TryCreate(urlBase.Trim(), UriKind.Absolute, out parsedBase)) baseUri = parsedBase;

            XmlNodeList services = doc.SelectNodes("//*[local-name()='service']");
            if (services != null)
            {
                foreach (XmlNode service in services)
                {
                    string serviceType = ChildText(service, "serviceType");
                    string controlUrl = ChildText(service, "controlURL");
                    if (string.IsNullOrEmpty(serviceType) || string.IsNullOrEmpty(controlUrl)) continue;
                    if (serviceType.IndexOf(WanIp, StringComparison.OrdinalIgnoreCase) < 0 && serviceType.IndexOf(WanPpp, StringComparison.OrdinalIgnoreCase) < 0) continue;
                    Uri controlUri;
                    if (!Uri.TryCreate(baseUri, controlUrl.Trim(), out controlUri)) continue;
                    return new UpnpDevice
                    {
                        FriendlyName = string.IsNullOrWhiteSpace(friendly) ? "UPnP 路由器" : friendly.Trim(),
                        DescriptionUrl = descUri.ToString(),
                        ControlUrl = controlUri.ToString(),
                        ServiceType = serviceType.Trim()
                    };
                }
            }
            throw new UpnpException(-1, "路由器未提供 WAN 连接管理接口（WANIPConnection/WANPPPConnection）。");
        }

        public static string GetExternalIPAddress(UpnpDevice device)
        {
            RequireDevice(device);
            string body = Envelope(device.ServiceType, "GetExternalIPAddress", "");
            string response = SoapCall(device, "GetExternalIPAddress", body);
            XmlDocument doc = LoadXml(response);
            string ipText = FirstText(doc, "NewExternalIPAddress");
            IPAddress ip;
            if (string.IsNullOrWhiteSpace(ipText) || !IPAddress.TryParse(ipText.Trim(), out ip) || ip.Equals(IPAddress.Any))
                throw new UpnpException(-1, "路由器没有返回有效的公网 IP 地址。");
            return ip.ToString();
        }

        /// <summary>Adds a TCP port mapping. Retries once with an unlimited lease when the router only supports permanent leases (error 725).</summary>
        public static void AddPortMapping(UpnpDevice device, int internalPort, string localIp, int externalPort, int leaseSeconds, string description)
        {
            RequireDevice(device);
            if (internalPort < 1 || internalPort > 65535) throw new ArgumentOutOfRangeException("internalPort");
            if (externalPort < 1 || externalPort > 65535) throw new ArgumentOutOfRangeException("externalPort");
            if (string.IsNullOrWhiteSpace(localIp)) throw new ArgumentException("localIp");
            string desc = string.IsNullOrEmpty(description) ? "LanDrop" : description;
            if (desc.Length > 60) desc = desc.Substring(0, 60);
            try
            {
                AddPortMappingOnce(device, internalPort, localIp, externalPort, Math.Max(0, leaseSeconds), desc);
            }
            catch (UpnpException ex)
            {
                if (ex.Code == 725 && leaseSeconds != 0)
                    AddPortMappingOnce(device, internalPort, localIp, externalPort, 0, desc);
                else
                    throw;
            }
        }

        private static void AddPortMappingOnce(UpnpDevice device, int internalPort, string localIp, int externalPort, int leaseSeconds, string desc)
        {
            StringBuilder args = new StringBuilder();
            args.Append("<NewRemoteHost></NewRemoteHost>");
            args.Append("<NewExternalPort>").Append(externalPort).Append("</NewExternalPort>");
            args.Append("<NewProtocol>TCP</NewProtocol>");
            args.Append("<NewInternalPort>").Append(internalPort).Append("</NewInternalPort>");
            args.Append("<NewInternalClient>").Append(SecurityElementEscape(localIp)).Append("</NewInternalClient>");
            args.Append("<NewEnabled>1</NewEnabled>");
            args.Append("<NewPortMappingDescription>").Append(SecurityElementEscape(desc)).Append("</NewPortMappingDescription>");
            args.Append("<NewLeaseDuration>").Append(leaseSeconds).Append("</NewLeaseDuration>");
            string body = Envelope(device.ServiceType, "AddPortMapping", args.ToString());
            SoapCall(device, "AddPortMapping", body);
        }

        public static void DeletePortMapping(UpnpDevice device, int externalPort)
        {
            RequireDevice(device);
            if (externalPort < 1 || externalPort > 65535) throw new ArgumentOutOfRangeException("externalPort");
            string args = "<NewRemoteHost></NewRemoteHost><NewExternalPort>" + externalPort + "</NewExternalPort><NewProtocol>TCP</NewProtocol>";
            string body = Envelope(device.ServiceType, "DeletePortMapping", args);
            SoapCall(device, "DeletePortMapping", body);
        }

        private static string SoapCall(UpnpDevice device, string action, string body)
        {
            string soapAction = "\"" + device.ServiceType + "#" + action + "\"";
            return HttpRequest(device.ControlUrl, "POST", soapAction, body, 5000, "text/xml; charset=\"utf-8\"");
        }

        private static string Envelope(string serviceType, string action, string args)
        {
            return "<?xml version=\"1.0\"?>" +
                "<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\">" +
                "<s:Body><u:" + action + " xmlns:u=\"" + SecurityElementEscape(serviceType) + "\">" + args + "</u:" + action + "></s:Body></s:Envelope>";
        }

        private static bool IsHttpUri(Uri uri)
        {
            return uri != null && uri.IsAbsoluteUri && (uri.Scheme == Uri.UriSchemeHttp || uri.Scheme == Uri.UriSchemeHttps);
        }

        /// <summary>Upper bound for UPnP description / SOAP replies so a hostile LAN device can not balloon memory.</summary>
        public const int MaxResponseChars = 256 * 1024;

        private static string ReadLimited(StreamReader reader)
        {
            StringBuilder sb = new StringBuilder();
            char[] buf = new char[8192];
            int n;
            while ((n = reader.Read(buf, 0, buf.Length)) > 0)
            {
                sb.Append(buf, 0, n);
                if (sb.Length >= MaxResponseChars) { sb.Length = MaxResponseChars; break; }
            }
            return sb.ToString();
        }

        private static string HttpRequest(string url, string method, string soapAction, string body, int timeoutMs, string contentType)
        {
            Uri requestUri;
            // Only plain HTTP(S) requests are allowed; anything else (ftp://, file://, relative) is refused before a request object exists.
            if (!Uri.TryCreate(url, UriKind.Absolute, out requestUri) || !IsHttpUri(requestUri))
                throw new UpnpException(-1, "路由器管理地址无效。");
            HttpWebRequest req = (HttpWebRequest)WebRequest.Create(requestUri);
            req.Method = method;
            req.Timeout = timeoutMs;
            req.ReadWriteTimeout = timeoutMs;
            req.Proxy = null;
            req.KeepAlive = false;
            // No redirects: a gateway (or LAN device) must not be able to bounce the SOAP call or description request elsewhere.
            req.AllowAutoRedirect = false;
            req.UserAgent = "LanDrop/1.1 UPnP/1.0";
            try
            {
                if (method == "POST")
                {
                    req.ContentType = contentType;
                    if (!string.IsNullOrEmpty(soapAction)) req.Headers["SOAPACTION"] = soapAction;
                    byte[] data = Encoding.UTF8.GetBytes(body ?? "");
                    req.ContentLength = data.Length;
                    using (Stream rs = req.GetRequestStream()) rs.Write(data, 0, data.Length);
                }
                else
                {
                    req.Accept = contentType;
                }
                using (HttpWebResponse resp = (HttpWebResponse)req.GetResponse())
                using (Stream stream = resp.GetResponseStream())
                using (StreamReader reader = new StreamReader(stream, Encoding.UTF8))
                {
                    return ReadLimited(reader);
                }
            }
            catch (WebException ex)
            {
                HttpWebResponse errorResp = ex.Response as HttpWebResponse;
                if (errorResp != null)
                {
                    try
                    {
                        using (errorResp)
                        using (Stream stream = errorResp.GetResponseStream())
                        using (StreamReader reader = new StreamReader(stream, Encoding.UTF8))
                        {
                            string errorBody = ReadLimited(reader);
                            int code; string desc;
                            if (TryParseUpnpError(errorBody, out code, out desc))
                                throw new UpnpException(code, "路由器返回错误 " + code + "：" + desc);
                        }
                    }
                    catch (UpnpException) { throw; }
                    catch { }
                }
                throw new UpnpException(-1, "无法连接路由器管理接口：" + ex.Message);
            }
            catch (UpnpException) { throw; }
            catch (Exception ex)
            {
                throw new UpnpException(-1, "无法连接路由器管理接口：" + ex.Message);
            }
        }

        private static bool TryParseUpnpError(string xml, out int code, out string description)
        {
            code = -1; description = "未知错误";
            try
            {
                XmlDocument doc = LoadXml(xml);
                XmlNode codeNode = doc.SelectSingleNode("//*[local-name()='errorCode']");
                if (codeNode == null) return false;
                if (!int.TryParse(codeNode.InnerText.Trim(), out code)) { code = -1; return false; }
                XmlNode descNode = doc.SelectSingleNode("//*[local-name()='errorDescription']");
                if (descNode != null && !string.IsNullOrWhiteSpace(descNode.InnerText)) description = descNode.InnerText.Trim();
                return true;
            }
            catch { return false; }
        }

        private static XmlDocument LoadXml(string xml)
        {
            if (string.IsNullOrWhiteSpace(xml)) throw new UpnpException(-1, "路由器返回了空响应。");
            XmlDocument doc = new XmlDocument();
            doc.XmlResolver = null;
            try { doc.LoadXml(xml); }
            catch (XmlException) { throw new UpnpException(-1, "路由器返回了无法解析的数据。"); }
            return doc;
        }

        private static string FirstText(XmlDocument doc, string localName)
        {
            XmlNode node = doc.SelectSingleNode("//*[local-name()='" + localName + "']");
            return node == null ? null : node.InnerText;
        }

        private static string ChildText(XmlNode parent, string localName)
        {
            foreach (XmlNode child in parent.ChildNodes)
            {
                if (child.NodeType == XmlNodeType.Element && string.Equals(child.LocalName, localName, StringComparison.OrdinalIgnoreCase))
                    return child.InnerText;
            }
            return null;
        }

        private static void RequireDevice(UpnpDevice device)
        {
            if (device == null) throw new ArgumentNullException("device");
            if (string.IsNullOrWhiteSpace(device.ControlUrl) || string.IsNullOrWhiteSpace(device.ServiceType))
                throw new UpnpException(-1, "UPnP 设备信息不完整。");
        }

        private static string SecurityElementEscape(string value)
        {
            return System.Security.SecurityElement.Escape(value ?? "");
        }
    }

    /// <summary>Fallback public-IP lookup over HTTPS when the router does not expose a usable WAN address.</summary>
    public static class PublicIpLookup
    {
        private static readonly string[] Urls = { "https://ipv4.icanhazip.com", "https://api.ipify.org" };

        public static string Fetch(int timeoutMs)
        {
            try { ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12; } catch { }
            foreach (string url in Urls)
            {
                try
                {
                    HttpWebRequest req = (HttpWebRequest)WebRequest.Create(url);
                    req.Method = "GET";
                    req.Timeout = timeoutMs;
                    req.ReadWriteTimeout = timeoutMs;
                    req.Proxy = null;
                    req.KeepAlive = false;
                    req.AllowAutoRedirect = false;
                    req.UserAgent = "LanDrop/1.1";
                    using (HttpWebResponse resp = (HttpWebResponse)req.GetResponse())
                    using (Stream stream = resp.GetResponseStream())
                    using (StreamReader reader = new StreamReader(stream, Encoding.UTF8))
                    {
                        char[] small = new char[512];
                        int total = 0, read;
                        while (total < small.Length && (read = reader.Read(small, total, small.Length - total)) > 0) total += read;
                        string text = new string(small, 0, total).Trim();
                        IPAddress ip;
                        if (IPAddress.TryParse(text, out ip) && ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)
                        {
                            byte[] b = ip.GetAddressBytes();
                            if (b[0] != 0 && b[0] < 224 && !RemoteSecurity.IsPrivateAddress(ip)) return ip.ToString();
                        }
                    }
                }
                catch { }
            }
            return null;
        }
    }

    public class RemoteAccessStatus
    {
        public bool Enabled { get; set; }
        public bool Mapped { get; set; }
        public string ExternalAddress { get; set; }
        public string LocalTarget { get; set; }
        public string Message { get; set; }
        public string GatewayName { get; set; }
    }

    /// <summary>Owns the UPnP port mapping and remembers the shareable external address.</summary>
    public class RemoteAccessManager
    {
        private readonly object _sync = new object();
        private UpnpDevice _device;
        private int _externalPort;
        private string _externalAddress;
        private string _localTarget;
        private string _gatewayName;
        private string _lastMessage;

        public bool IsMapped
        {
            get { lock (_sync) return _device != null && _externalPort > 0; }
        }

        public string ExternalAddress
        {
            get { lock (_sync) return _externalAddress; }
        }

        public RemoteAccessStatus GetStatus()
        {
            lock (_sync)
            {
                bool mapped = _device != null && _externalPort > 0;
                return new RemoteAccessStatus
                {
                    Enabled = mapped,
                    Mapped = mapped,
                    ExternalAddress = _externalAddress,
                    LocalTarget = _localTarget,
                    GatewayName = _gatewayName,
                    Message = _lastMessage
                };
            }
        }

        /// <summary>Discovers a gateway, creates the TCP mapping, and looks up the public address. Blocking; call from a worker thread.</summary>
        public RemoteAccessStatus Enable(int internalPort, string localIp)
        {
            if (internalPort < 1 || internalPort > 65535) throw new ArgumentOutOfRangeException("internalPort");
            if (string.IsNullOrWhiteSpace(localIp)) throw new ArgumentException("localIp");
            lock (_sync)
            {
                // Remove any previous mapping so repeated clicks do not leave stale entries.
                if (_device != null && _externalPort > 0)
                {
                    try { UpnpClient.DeletePortMapping(_device, _externalPort); } catch { }
                }
                _device = null;
                _externalPort = 0;
                _externalAddress = null;
                _gatewayName = null;

                int preferred = AppInfo.DefaultTransferPort;
                string target = PeerAddress.Format(localIp.Trim(), internalPort);
                _localTarget = target;
                AppLog.Info("remote access enable requested internalPort=" + internalPort + " target=" + target);

                UpnpDevice device = null;
                string loadError = null;
                try
                {
                    List<string> locations = UpnpClient.Discover(2500);
                    foreach (string location in locations)
                    {
                        try
                        {
                            device = UpnpClient.LoadDevice(location);
                            if (device != null) break;
                        }
                        catch (UpnpException ex) { loadError = ex.Message; }
                        catch (Exception ex) { loadError = ex.Message; }
                    }
                }
                catch (Exception ex) { loadError = ex.Message; }

                if (device == null)
                {
                    string publicIp = PublicIpLookup.Fetch(3000);
                    _externalAddress = publicIp == null ? null : PeerAddress.Format(publicIp, preferred);
                    string why = string.IsNullOrEmpty(loadError) ? "未发现支持 UPnP 的路由器" : "未能加载路由器信息：" + loadError;
                    AppLog.Warn("remote access: no usable UPnP gateway (" + why + ") external=" + (_externalAddress ?? "-"));
                    _lastMessage = why + "。请在路由器管理页面手动添加端口转发：外部端口 " + preferred + "（TCP）→ " + target + "；或改用支持 UPnP 的路由器。";
                    return GetStatus();
                }

                _gatewayName = device.FriendlyName;
                UpnpException last = null;
                int chosen = 0;
                foreach (int candidate in CandidatePorts(preferred))
                {
                    try
                    {
                        UpnpClient.AddPortMapping(device, internalPort, localIp.Trim(), candidate, AppInfo.UpnpLeaseSeconds, "LanDrop");
                        chosen = candidate;
                        break;
                    }
                    catch (UpnpException ex)
                    {
                        last = ex;
                        if (ex.Code != 718) break; // 718 = ConflictInMappingEntry: only then try another external port
                    }
                }

                if (chosen == 0)
                {
                    string publicIp = PublicIpLookup.Fetch(3000);
                    _externalAddress = publicIp == null ? null : PeerAddress.Format(publicIp, preferred);
                    string reason = last == null ? "未知错误" : last.Message;
                    AppLog.Warn("remote access: port mapping failed gateway=" + device.FriendlyName + " reason=" + reason + " code=" + (last == null ? -1 : last.Code));
                    _lastMessage = "路由器端口映射失败（" + reason + "）。请在路由器管理页面手动添加端口转发：外部端口 " + preferred + "（TCP）→ " + target + "。";
                    return GetStatus();
                }

                string externalIp = null;
                try { externalIp = UpnpClient.GetExternalIPAddress(device); }
                catch { externalIp = null; }
                if (string.IsNullOrEmpty(externalIp) || RemoteSecurity.IsPrivateAddress(IPAddress.Parse(externalIp)))
                    externalIp = PublicIpLookup.Fetch(3500);
                if (string.IsNullOrEmpty(externalIp))
                {
                    // Last resort: some routers return a private WAN address on a double-NAT network; keep it as-is rather than showing nothing.
                    string wan;
                    try { wan = UpnpClient.GetExternalIPAddress(device); } catch { wan = null; }
                    externalIp = wan;
                }

                _device = device;
                _externalPort = chosen;
                _externalAddress = string.IsNullOrEmpty(externalIp) ? null : PeerAddress.Format(externalIp, chosen);
                if (string.IsNullOrEmpty(_externalAddress))
                    _lastMessage = "已通过 UPnP 在路由器上建立端口映射（外部端口 " + chosen + " → " + target + "），但暂时无法获取公网 IP。请到路由器管理页面查看 WAN 地址。";
                else
                    _lastMessage = "已通过 UPnP 在路由器上建立端口映射（外部端口 " + chosen + " → " + target + "）。把下面的地址和访问口令告诉对方即可。";
                AppLog.Info("remote access mapped gateway=" + device.FriendlyName + " externalPort=" + chosen + " target=" + target + " external=" + (_externalAddress ?? "-"));
                return GetStatus();
            }
        }

        /// <summary>Removes the UPnP mapping if one is active. Blocking; call from a worker thread.</summary>
        public void Disable()
        {
            lock (_sync)
            {
                UpnpDevice device = _device;
                int port = _externalPort;
                _device = null;
                _externalPort = 0;
                _externalAddress = null;
                _lastMessage = "外网访问已关闭，端口映射已清除。";
                AppLog.Info("remote access disabled hadMapping=" + (device != null && port > 0));
                if (device != null && port > 0)
                {
                    try { UpnpClient.DeletePortMapping(device, port); } catch { }
                }
            }
        }

        private static IEnumerable<int> CandidatePorts(int preferred)
        {
            List<int> ports = new List<int>();
            if (preferred >= 1024 && preferred <= 65535) ports.Add(preferred);
            for (int i = 1; i <= 9; i++)
            {
                int p = preferred + i;
                if (p <= 65535 && !ports.Contains(p)) ports.Add(p);
            }
            Random rnd = new Random();
            for (int i = 0; i < 6; i++)
            {
                int p = rnd.Next(49152, 65536);
                if (!ports.Contains(p)) ports.Add(p);
            }
            return ports;
        }
    }
}
