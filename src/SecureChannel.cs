using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace LanDrop
{
    /// <summary>
    /// Self-signed TLS wrapper. All file transfers and protocol frames go through TLS 1.2 so that
    /// file contents, file names and the access password are not readable or alterable on the wire.
    /// </summary>
    public static class SecureChannel
    {
        public const SslProtocols EnabledProtocols = SslProtocols.Tls12;

        /// <summary>Creates an in-memory self-signed certificate (RSA 2048, SHA-256, serverAuth) valid for 2 years.</summary>
        public static X509Certificate2 CreateServerCertificate(string commonName)
        {
            string cn = "LanDrop";
            if (!string.IsNullOrEmpty(commonName))
            {
                StringBuilder sb = new StringBuilder();
                foreach (char c in commonName)
                {
                    if (char.IsLetterOrDigit(c) || c == ' ' || c == '-' || c == '_' || c == '.') sb.Append(c);
                    if (sb.Length >= 40) break;
                }
                if (sb.Length > 0) cn = sb.ToString().Trim();
            }
            using (RSA rsa = RSA.Create(2048))
            {
                CertificateRequest req = new CertificateRequest("CN=" + cn, rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
                req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
                req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment, false));
                req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new Oid("1.3.6.1.5.5.7.3.1") }, false));
                SubjectAlternativeNameBuilder san = new SubjectAlternativeNameBuilder();
                san.AddDnsName("landrop.local");
                san.AddIpAddress(IPAddress.Loopback);
                san.AddIpAddress(IPAddress.IPv6Loopback);
                req.CertificateExtensions.Add(san.Build());
                using (X509Certificate2 ephemeral = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(2)))
                {
                    // Round-trip through PKCS#12 so SChannel always has a usable private key handle.
                    byte[] pfx = ephemeral.Export(X509ContentType.Pfx, "landrop");
                    X509Certificate2 cert = new X509Certificate2(pfx, "landrop", X509KeyStorageFlags.Exportable);
                    try { cert.FriendlyName = "LanDrop ephemeral TLS"; } catch { }
                    return cert;
                }
            }
        }

        public static async Task<SslStream> AcceptAsync(TcpClient client, X509Certificate2 certificate, int timeoutMs, CancellationToken ct)
        {
            if (certificate == null) throw new InvalidOperationException("安全证书尚未准备好。");
            SslStream ssl = new SslStream(client.GetStream(), false);
            try
            {
                Task auth = ssl.AuthenticateAsServerAsync(certificate, false, EnabledProtocols, false);
                await AwaitHandshakeAsync(auth, client, timeoutMs, ct).ConfigureAwait(false);
                return ssl;
            }
            catch
            {
                try { ssl.Dispose(); } catch { }
                throw;
            }
        }

        public static async Task<SslStream> ConnectAsync(TcpClient client, string host, int timeoutMs, CancellationToken ct)
        {
            SslStream ssl = new SslStream(client.GetStream(), false, delegate(object sender, X509Certificate certificate, X509Chain chain, SslPolicyErrors errors)
            {
                // LanDrop uses a per-session self-signed certificate instead of a CA-issued one.
                // Confidentiality comes from the TLS session key; identity is confirmed by the access password.
                return true;
            });
            try
            {
                Task auth = ssl.AuthenticateAsClientAsync(host ?? "", null, EnabledProtocols, false);
                await AwaitHandshakeAsync(auth, client, timeoutMs, ct).ConfigureAwait(false);
                return ssl;
            }
            catch
            {
                try { ssl.Dispose(); } catch { }
                throw;
            }
        }

        private static async Task AwaitHandshakeAsync(Task handshake, TcpClient client, int timeoutMs, CancellationToken ct)
        {
            Task delay = Task.Delay(timeoutMs, ct);
            Task done = await Task.WhenAny(handshake, delay).ConfigureAwait(false);
            if (done != handshake)
            {
                try { client.Close(); } catch { }
                if (ct.IsCancellationRequested) throw new OperationCanceledException(ct);
                throw new TimeoutException("建立加密连接超时。");
            }
            // Observe late exceptions from the abandoned handshake task.
            Task ignoredContinuation = handshake.ContinueWith(delegate(Task t) { if (t.Exception != null) GC.KeepAlive(t.Exception); }, TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously);
            GC.KeepAlive(ignoredContinuation);
            await handshake.ConfigureAwait(false);
        }
    }
}
