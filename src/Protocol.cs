using System;
using System.IO;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Web.Script.Serialization;

namespace LanDrop
{
    public class Frame
    {
        public byte Type;
        public byte[] Payload;
    }

    public static class Wire
    {
        public const byte Version = 2;
        public const byte TypeOffer = 1;
        public const byte TypeResponse = 2;
        public const byte TypeComplete = 3;
        public const byte TypeResult = 4;
        public const byte TypeAuth = 5;
        public const byte TypeAuthResult = 6;
        // 2.0: raw file data carried inside acknowledged frames. Only used when both sides advertise FeatureFramedData.
        public const byte TypeData = 7;
        public const byte TypeAbort = 8;
        public const int FeatureFramedData = 1;
        public const int DataChunkSize = 256 * 1024;
        public const int MaxFrameSize = 2 * 1024 * 1024;

        public static readonly JavaScriptSerializer Json = CreateSerializer();

        private static JavaScriptSerializer CreateSerializer()
        {
            JavaScriptSerializer s = new JavaScriptSerializer();
            s.MaxJsonLength = 8 * 1024 * 1024;
            s.RecursionLimit = 64;
            return s;
        }

        public static T Deserialize<T>(byte[] utf8)
        {
            string json = Encoding.UTF8.GetString(utf8);
            return Json.Deserialize<T>(json);
        }

        public static byte[] Serialize(object value)
        {
            return Encoding.UTF8.GetBytes(Json.Serialize(value));
        }

        private static byte[] BuildHeader(byte type, int length)
        {
            byte[] header = new byte[10];
            header[0] = (byte)'L'; header[1] = (byte)'D'; header[2] = (byte)'R'; header[3] = (byte)'P';
            header[4] = Version;
            header[5] = type;
            header[6] = (byte)((length >> 24) & 0xFF);
            header[7] = (byte)((length >> 16) & 0xFF);
            header[8] = (byte)((length >> 8) & 0xFF);
            header[9] = (byte)(length & 0xFF);
            return header;
        }

        public static async Task WriteFrameAsync(Stream stream, byte type, object payload, CancellationToken ct)
        {
            byte[] body = payload as byte[];
            if (body == null) body = Serialize(payload);
            if (body.Length > MaxFrameSize) throw new InvalidDataException("消息内容过大。");
            await WriteFrameAsync(stream, type, body, 0, body.Length, ct).ConfigureAwait(false);
        }

        /// <summary>Writes one frame whose body is a slice of an existing buffer (used for data chunks without copying).</summary>
        public static async Task WriteFrameAsync(Stream stream, byte type, byte[] body, int offset, int count, CancellationToken ct)
        {
            if (body == null) throw new ArgumentNullException("body");
            if (offset < 0 || count < 0 || offset + count > body.Length) throw new ArgumentOutOfRangeException("count");
            if (count > MaxFrameSize) throw new InvalidDataException("消息内容过大。");
            byte[] header = BuildHeader(type, count);
            await stream.WriteAsync(header, 0, header.Length, ct).ConfigureAwait(false);
            if (count > 0) await stream.WriteAsync(body, offset, count, ct).ConfigureAwait(false);
            await stream.FlushAsync(ct).ConfigureAwait(false);
        }

        /// <summary>Reads one framed message. Returns null when the peer closed the connection cleanly before a frame.</summary>
        public static async Task<Frame> ReadFrameAsync(Stream stream, Socket socket, int timeoutMs, CancellationToken ct)
        {
            byte[] header = new byte[10];
            int first = await ReadExactAsync(stream, header, 0, 1, socket, timeoutMs, ct, true).ConfigureAwait(false);
            if (first == 0) return null;
            await ReadExactAsync(stream, header, 1, 9, socket, timeoutMs, ct, false).ConfigureAwait(false);
            if (header[0] != (byte)'L' || header[1] != (byte)'D' || header[2] != (byte)'R' || header[3] != (byte)'P')
                throw new InvalidDataException("不是有效的闪传连接。");
            if (header[4] != Version) throw new InvalidDataException("对方程序版本不兼容。");
            int length = (header[6] << 24) | (header[7] << 16) | (header[8] << 8) | header[9];
            if (length < 0 || length > MaxFrameSize) throw new InvalidDataException("消息长度无效。");
            byte[] payload = new byte[length];
            if (length > 0) await ReadExactAsync(stream, payload, 0, length, socket, timeoutMs, ct, false).ConfigureAwait(false);
            return new Frame { Type = header[5], Payload = payload };
        }

        public static async Task<int> ReadExactAsync(Stream stream, byte[] buffer, int offset, int count, Socket socket, int timeoutMs, CancellationToken ct)
        {
            return await ReadExactAsync(stream, buffer, offset, count, socket, timeoutMs, ct, false).ConfigureAwait(false);
        }

        private static async Task<int> ReadExactAsync(Stream stream, byte[] buffer, int offset, int count, Socket socket, int timeoutMs, CancellationToken ct, bool allowCleanEof)
        {
            int total = 0;
            while (total < count)
            {
                int n;
                using (CancellationTokenSource linked = CancellationTokenSource.CreateLinkedTokenSource(ct))
                {
                    if (timeoutMs > 0) linked.CancelAfter(timeoutMs);
                    using (linked.Token.Register(delegate { try { socket.Close(); } catch { } }))
                    {
                        try
                        {
                            n = await stream.ReadAsync(buffer, offset + total, count - total, linked.Token).ConfigureAwait(false);
                        }
                        catch (Exception ex)
                        {
                            if (ct.IsCancellationRequested) throw new OperationCanceledException(ct);
                            if (ex is OperationCanceledException || ex is ObjectDisposedException || ex is IOException)
                            {
                                if (timeoutMs > 0 && linked.IsCancellationRequested) throw new TimeoutException("网络响应超时。");
                                if (ex is IOException) throw;
                                throw new IOException("连接已中断。", ex);
                            }
                            throw;
                        }
                    }
                }
                if (n == 0)
                {
                    if (allowCleanEof && total == 0) return 0;
                    throw new IOException("对方已断开连接。");
                }
                total += n;
            }
            return total;
        }
    }
}