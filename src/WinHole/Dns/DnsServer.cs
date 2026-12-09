using System.Buffers.Binary;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using Microsoft.Extensions.Options;
using WinHole.Filtering;
using WinHole.Stats;

namespace WinHole.Dns;

/// <summary>Decides what to do with one query: local record, block, or forward upstream.</summary>
public sealed class QueryHandler
{
    private readonly WinHoleOptions _opt;
    private readonly FilterManager _filters;
    private readonly UpstreamResolver _upstream;
    private readonly QueryStats _stats;
    private readonly Dictionary<string, IPAddress[]> _local;

    public QueryHandler(IOptions<WinHoleOptions> options, FilterManager filters, UpstreamResolver upstream, QueryStats stats)
    {
        _opt = options.Value;
        _filters = filters;
        _upstream = upstream;
        _stats = stats;
        _local = new(StringComparer.OrdinalIgnoreCase);
        foreach (var (name, value) in _opt.LocalRecords)
        {
            var addresses = value.Split(new[] { ',', ';', ' ' }, StringSplitOptions.RemoveEmptyEntries)
                .Select(IPAddress.Parse).ToArray();
            _local[name.Trim().TrimEnd('.').ToLowerInvariant()] = addresses;
        }
    }

    public async Task<byte[]?> HandleAsync(byte[] query, IPAddress client, CancellationToken ct)
    {
        var sw = Stopwatch.StartNew();
        if (query.Length < DnsMessage.HeaderSize || DnsMessage.IsResponse(query)) return null;
        if (!DnsMessage.TryParseQuestion(query, out var q))
            return DnsMessage.BuildError(query, DnsMessage.RcodeFormErr);

        string clientText = client.IsIPv4MappedToIPv6 ? client.MapToIPv4().ToString() : client.ToString();
        string type = DnsType.Name(q.Type);
        void Log(QueryStatus s, string? detail, string? upstream = null) =>
            _stats.Record(new QueryEntry(DateTimeOffset.UtcNow, clientText, q.Name, type, s, detail, upstream, sw.Elapsed.TotalMilliseconds));

        // 1. Local records (and their reverse lookups are left to upstream).
        if (_local.TryGetValue(q.Name, out var addrs) && q.Type is DnsType.A or DnsType.AAAA)
        {
            var match = addrs.FirstOrDefault(a => (a.AddressFamily == AddressFamily.InterNetwork) == (q.Type == DnsType.A));
            var resp = match != null ? DnsMessage.BuildAddressResponse(query, q, match, 300) : DnsMessage.BuildResponse(query, q, DnsMessage.RcodeNoError);
            Log(QueryStatus.Local, match?.ToString());
            return resp;
        }

        // 2. Blocking.
        var verdict = _filters.Filter.Check(q.Name);
        bool enabled = _filters.BlockingEnabled;
        if (verdict.Verdict == FilterVerdict.Blocked && enabled)
        {
            Log(QueryStatus.Blocked, verdict.Reason);
            return DnsMessage.BuildBlockedResponse(query, q, _opt.BlockingMode, (uint)Math.Max(0, _opt.BlockedTtl));
        }

        // 3. Forward.
        var result = await _upstream.ResolveAsync(query, ct);
        var status = verdict.Verdict switch
        {
            FilterVerdict.AllowListed => QueryStatus.AllowListed,
            FilterVerdict.Blocked => QueryStatus.BlockingDisabled,
            _ => QueryStatus.Forwarded,
        };
        if (result is not { } r)
        {
            Log(QueryStatus.Failed, "no upstream answered");
            return DnsMessage.BuildError(query, DnsMessage.RcodeServFail, q);
        }
        Log(status, verdict.Reason ?? RcodeText(DnsMessage.GetRcode(r.Response)), r.Upstream.Display);
        return r.Response;
    }

    private static string? RcodeText(byte rcode) => rcode switch
    {
        0 => null, 2 => "SERVFAIL", 3 => "NXDOMAIN", 5 => "REFUSED", _ => "RCODE " + rcode,
    };
}

/// <summary>UDP + TCP listeners on port 53 (or whatever is configured).</summary>
public sealed class DnsServer : BackgroundService
{
    private readonly WinHoleOptions _opt;
    private readonly QueryHandler _handler;
    private readonly ILogger<DnsServer> _log;

    public DnsServer(IOptions<WinHoleOptions> options, QueryHandler handler, ILogger<DnsServer> log)
    {
        _opt = options.Value;
        _handler = handler;
        _log = log;
    }

    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        var listen = _opt.Listen.Count > 0 ? _opt.Listen : new List<string> { "127.0.0.1:53", "[::1]:53" };
        var tasks = new List<Task>();
        foreach (var item in listen)
        {
            if (!IPEndPoint.TryParse(item.Trim(), out var ep))
            {
                _log.LogError("Invalid listen address '{Address}' (expected e.g. 127.0.0.1:53 or [::1]:53)", item);
                continue;
            }
            if (ep.Port == 0) ep.Port = 53;
            try
            {
                var udp = BindUdp(ep);
                var tcp = new TcpListener(ep);
                if (ep.AddressFamily == AddressFamily.InterNetworkV6) tcp.Server.DualMode = false;
                tcp.Start(64);
                _log.LogInformation("DNS listening on {Endpoint} (UDP+TCP)", ep);
                tasks.Add(UdpLoopAsync(udp, ct));
                tasks.Add(TcpLoopAsync(tcp, ct));
            }
            catch (SocketException ex)
            {
                _log.LogError("Cannot listen on {Endpoint}: {Error}. Is another DNS server (e.g. Internet Connection Sharing, Docker, Hyper-V) using port 53?", ep, ex.Message);
            }
        }
        if (tasks.Count == 0)
            throw new InvalidOperationException("WinHole could not bind any DNS endpoint.");
        await Task.WhenAll(tasks);
    }

    private static Socket BindUdp(IPEndPoint ep)
    {
        var s = new Socket(ep.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
        if (ep.AddressFamily == AddressFamily.InterNetworkV6) s.DualMode = false;
        if (OperatingSystem.IsWindows())
        {
            // SIO_UDP_CONNRESET: stop ICMP "port unreachable" from a client killing ReceiveFrom with WSAECONNRESET.
            const int SIO_UDP_CONNRESET = -1744830452;
            s.IOControl(SIO_UDP_CONNRESET, new byte[] { 0, 0, 0, 0 }, null);
        }
        s.Bind(ep);
        return s;
    }

    private async Task UdpLoopAsync(Socket socket, CancellationToken ct)
    {
        using var sock = socket;
        EndPoint any = new IPEndPoint(socket.AddressFamily == AddressFamily.InterNetworkV6 ? IPAddress.IPv6Any : IPAddress.Any, 0);
        while (!ct.IsCancellationRequested)
        {
            var buf = new byte[4096];
            SocketReceiveFromResult r;
            try { r = await socket.ReceiveFromAsync(buf, SocketFlags.None, any, ct); }
            catch (OperationCanceledException) { break; }
            catch (SocketException ex) { _log.LogDebug("UDP receive error: {Error}", ex.Message); continue; }

            var query = buf[..r.ReceivedBytes];
            var remote = (IPEndPoint)r.RemoteEndPoint;
            _ = Task.Run(async () =>
            {
                try
                {
                    var resp = await _handler.HandleAsync(query, remote.Address, ct);
                    if (resp == null) return;
                    if (resp.Length > MaxUdpSize(query)) resp = Truncate(resp, query);
                    await socket.SendToAsync(resp, SocketFlags.None, remote, ct);
                }
                catch (OperationCanceledException) { }
                catch (Exception ex) { _log.LogWarning(ex, "Failed to answer UDP query from {Client}", remote); }
            }, ct);
        }
    }

    private async Task TcpLoopAsync(TcpListener listener, CancellationToken ct)
    {
        try
        {
            while (!ct.IsCancellationRequested)
            {
                TcpClient client;
                try { client = await listener.AcceptTcpClientAsync(ct); }
                catch (OperationCanceledException) { break; }
                catch (SocketException ex) { _log.LogDebug("TCP accept error: {Error}", ex.Message); continue; }
                _ = Task.Run(() => ServeTcpAsync(client, ct), ct);
            }
        }
        finally { listener.Stop(); }
    }

    private async Task ServeTcpAsync(TcpClient client, CancellationToken ct)
    {
        using var tcpClient = client;
        var remote = ((IPEndPoint)client.Client.RemoteEndPoint!).Address;
        var stream = client.GetStream();
        var prefix = new byte[2];
        try
        {
            while (!ct.IsCancellationRequested)
            {
                using var idle = CancellationTokenSource.CreateLinkedTokenSource(ct);
                idle.CancelAfter(TimeSpan.FromSeconds(10));
                await stream.ReadExactlyAsync(prefix, idle.Token);
                var query = new byte[BinaryPrimitives.ReadUInt16BigEndian(prefix)];
                await stream.ReadExactlyAsync(query, idle.Token);
                var resp = await _handler.HandleAsync(query, remote, ct);
                if (resp == null) return;
                BinaryPrimitives.WriteUInt16BigEndian(prefix, (ushort)resp.Length);
                await stream.WriteAsync(prefix, ct);
                await stream.WriteAsync(resp, ct);
            }
        }
        catch (Exception ex) when (ex is OperationCanceledException or IOException or EndOfStreamException or SocketException) { }
    }

    /// <summary>Max UDP payload the client accepts: 512, or the EDNS0 OPT size if present.</summary>
    internal static int MaxUdpSize(byte[] query)
    {
        if (!DnsMessage.TryParseQuestion(query, out var q)) return 512;
        int o = q.EndOffset;
        // Only look at the additional section when there are no answer/authority records (normal for queries).
        if (BinaryPrimitives.ReadUInt16BigEndian(query.AsSpan(6)) != 0 || BinaryPrimitives.ReadUInt16BigEndian(query.AsSpan(8)) != 0) return 512;
        int ar = BinaryPrimitives.ReadUInt16BigEndian(query.AsSpan(10));
        for (int i = 0; i < ar && o + 11 <= query.Length; i++)
        {
            if (query[o] != 0) return 512; // OPT has root name
            ushort type = BinaryPrimitives.ReadUInt16BigEndian(query.AsSpan(o + 1));
            ushort cls = BinaryPrimitives.ReadUInt16BigEndian(query.AsSpan(o + 3));
            ushort rdlen = BinaryPrimitives.ReadUInt16BigEndian(query.AsSpan(o + 9));
            if (type == 41) return Math.Clamp((int)cls, 512, 4096);
            o += 11 + rdlen;
        }
        return 512;
    }

    /// <summary>Header + question with TC=1 so the client retries over TCP.</summary>
    private static byte[] Truncate(byte[] resp, byte[] query)
    {
        if (!DnsMessage.TryParseQuestion(query, out var q)) return resp[..DnsMessage.HeaderSize];
        var t = DnsMessage.BuildResponse(query, q, DnsMessage.GetRcode(resp));
        t[2] = (byte)(resp[2] | 0x02);
        t[3] = resp[3];
        return t;
    }
}
