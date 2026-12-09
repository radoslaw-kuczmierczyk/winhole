using System.Buffers.Binary;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Sockets;
using Microsoft.Extensions.Options;

namespace WinHole.Dns;

public sealed record Upstream(string Display, IPEndPoint? EndPoint, Uri? DohUri)
{
    public static Upstream Parse(string value)
    {
        value = value.Trim();
        if (value.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
            return new Upstream(value, null, new Uri(value));
        if (IPAddress.TryParse(value, out var ip))
            return new Upstream(value, new IPEndPoint(ip, 53), null);
        if (IPEndPoint.TryParse(value, out var ep))
            return new Upstream(value, ep, null);
        throw new FormatException($"Invalid upstream '{value}'. Use an IP, IP:port, [IPv6]:port or https:// DoH URL.");
    }
}

/// <summary>Forwards raw DNS queries to the configured upstreams (UDP with TCP fallback, or DNS-over-HTTPS).</summary>
public sealed class UpstreamResolver
{
    private readonly IReadOnlyList<Upstream> _upstreams;
    private readonly TimeSpan _timeout;
    private readonly HttpClient _http;
    private readonly ILogger<UpstreamResolver> _log;
    private int _next;

    public UpstreamResolver(IOptions<WinHoleOptions> options, IHttpClientFactory httpFactory, ILogger<UpstreamResolver> log)
    {
        var o = options.Value;
        var list = o.Upstreams.Count > 0 ? o.Upstreams : new List<string> { "1.1.1.1", "9.9.9.9" };
        _upstreams = list.Select(Upstream.Parse).ToList();
        _timeout = TimeSpan.FromMilliseconds(Math.Max(200, o.UpstreamTimeoutMs));
        _http = httpFactory.CreateClient("doh");
        _log = log;
    }

    public IReadOnlyList<Upstream> Upstreams => _upstreams;

    /// <summary>Tries each upstream in turn (starting round-robin) until one answers.</summary>
    public async Task<(byte[] Response, Upstream Upstream)?> ResolveAsync(byte[] query, CancellationToken ct)
    {
        int start = (int)((uint)Interlocked.Increment(ref _next) % (uint)_upstreams.Count);
        for (int i = 0; i < _upstreams.Count; i++)
        {
            var up = _upstreams[(start + i) % _upstreams.Count];
            try
            {
                using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                cts.CancelAfter(_timeout);
                byte[]? resp = up.DohUri != null
                    ? await QueryDohAsync(up.DohUri, query, cts.Token)
                    : await QueryUdpAsync(up.EndPoint!, query, cts.Token);
                if (resp != null) return (resp, up);
            }
            catch (OperationCanceledException) when (!ct.IsCancellationRequested)
            {
                _log.LogDebug("Upstream {Upstream} timed out", up.Display);
            }
            catch (Exception ex) when (ex is SocketException or HttpRequestException or IOException)
            {
                _log.LogDebug("Upstream {Upstream} failed: {Error}", up.Display, ex.Message);
            }
        }
        return null;
    }

    private async Task<byte[]?> QueryUdpAsync(IPEndPoint ep, byte[] query, CancellationToken ct)
    {
        using var socket = new Socket(ep.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
        socket.Connect(ep); // ephemeral random source port, only accept datagrams from the upstream
        await socket.SendAsync(query, SocketFlags.None, ct);
        var buf = new byte[4096];
        ushort id = DnsMessage.GetId(query);
        while (true)
        {
            int n = await socket.ReceiveAsync(buf, SocketFlags.None, ct);
            if (n < DnsMessage.HeaderSize || DnsMessage.GetId(buf) != id || !DnsMessage.IsResponse(buf)) continue;
            bool truncated = (buf[2] & 0x02) != 0;
            if (truncated) return await QueryTcpAsync(ep, query, ct) ?? buf[..n];
            return buf[..n];
        }
    }

    public static async Task<byte[]?> QueryTcpAsync(IPEndPoint ep, byte[] query, CancellationToken ct)
    {
        using var client = new TcpClient(ep.AddressFamily);
        await client.ConnectAsync(ep, ct);
        var stream = client.GetStream();
        var prefix = new byte[2];
        BinaryPrimitives.WriteUInt16BigEndian(prefix, (ushort)query.Length);
        await stream.WriteAsync(prefix, ct);
        await stream.WriteAsync(query, ct);
        await stream.ReadExactlyAsync(prefix, ct);
        var resp = new byte[BinaryPrimitives.ReadUInt16BigEndian(prefix)];
        await stream.ReadExactlyAsync(resp, ct);
        return resp.Length >= DnsMessage.HeaderSize ? resp : null;
    }

    private async Task<byte[]?> QueryDohAsync(Uri uri, byte[] query, CancellationToken ct)
    {
        // RFC 8484: use ID 0 on the wire, restore the client's ID afterwards.
        ushort id = DnsMessage.GetId(query);
        var body = (byte[])query.Clone();
        DnsMessage.SetId(body, 0);
        using var content = new ByteArrayContent(body);
        content.Headers.ContentType = new MediaTypeHeaderValue("application/dns-message");
        using var req = new HttpRequestMessage(HttpMethod.Post, uri) { Content = content };
        req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/dns-message"));
        using var resp = await _http.SendAsync(req, ct);
        if (!resp.IsSuccessStatusCode) return null;
        var bytes = await resp.Content.ReadAsByteArrayAsync(ct);
        if (bytes.Length < DnsMessage.HeaderSize) return null;
        DnsMessage.SetId(bytes, id);
        return bytes;
    }
}
