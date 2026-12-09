using System.Collections.Concurrent;
using Microsoft.Extensions.Options;

namespace WinHole.Stats;

public enum QueryStatus { Forwarded, Blocked, AllowListed, Local, Failed, BlockingDisabled }

public sealed record QueryEntry(
    DateTimeOffset Time, string Client, string Domain, string Type, QueryStatus Status,
    string? Detail, string? Upstream, double ElapsedMs);

/// <summary>In-memory counters and a ring buffer of recent queries (like Pi-hole's query log, but not persisted).</summary>
public sealed class QueryStats
{
    private const int MaxTracked = 20000;
    private readonly QueryEntry[] _ring;
    private long _written;
    private readonly object _ringLock = new();
    private long _total, _blocked, _forwarded, _local, _failed;
    private readonly ConcurrentDictionary<string, long> _topDomains = new();
    private readonly ConcurrentDictionary<string, long> _topBlocked = new();
    private readonly ConcurrentDictionary<string, long> _topClients = new();
    private readonly long[] _hourTotal = new long[24];
    private readonly long[] _hourBlocked = new long[24];
    private readonly long[] _hourStamp = new long[24];

    public QueryStats(IOptions<WinHoleOptions> options)
    {
        _ring = new QueryEntry[Math.Clamp(options.Value.QueryLogSize, 100, 1_000_000)];
        Started = DateTimeOffset.UtcNow;
    }

    public DateTimeOffset Started { get; }

    public void Record(QueryEntry e)
    {
        Interlocked.Increment(ref _total);
        bool blocked = e.Status == QueryStatus.Blocked;
        switch (e.Status)
        {
            case QueryStatus.Blocked: Interlocked.Increment(ref _blocked); break;
            case QueryStatus.Local: Interlocked.Increment(ref _local); break;
            case QueryStatus.Failed: Interlocked.Increment(ref _failed); break;
            default: Interlocked.Increment(ref _forwarded); break;
        }
        Bump(blocked ? _topBlocked : _topDomains, e.Domain);
        Bump(_topClients, e.Client);

        long hour = e.Time.ToUnixTimeSeconds() / 3600;
        int slot = (int)(hour % 24);
        lock (_ringLock)
        {
            if (_hourStamp[slot] != hour) { _hourStamp[slot] = hour; _hourTotal[slot] = 0; _hourBlocked[slot] = 0; }
            _hourTotal[slot]++;
            if (blocked) _hourBlocked[slot]++;
            _ring[_written % _ring.Length] = e;
            _written++;
        }
    }

    private static void Bump(ConcurrentDictionary<string, long> d, string key)
    {
        if (d.Count > MaxTracked) d.Clear(); // crude bound on memory for long-running services
        d.AddOrUpdate(key, 1, (_, v) => v + 1);
    }

    public object Summary(int top = 10)
    {
        long nowHour = DateTimeOffset.UtcNow.ToUnixTimeSeconds() / 3600;
        var hours = new List<object>();
        lock (_ringLock)
        {
            for (long h = nowHour - 23; h <= nowHour; h++)
            {
                int slot = (int)(h % 24);
                bool valid = _hourStamp[slot] == h;
                hours.Add(new { hour = DateTimeOffset.FromUnixTimeSeconds(h * 3600), total = valid ? _hourTotal[slot] : 0, blocked = valid ? _hourBlocked[slot] : 0 });
            }
        }
        long total = Interlocked.Read(ref _total), blocked = Interlocked.Read(ref _blocked);
        return new
        {
            since = Started,
            total,
            blocked,
            forwarded = Interlocked.Read(ref _forwarded),
            local = Interlocked.Read(ref _local),
            failed = Interlocked.Read(ref _failed),
            percentBlocked = total == 0 ? 0 : Math.Round(100.0 * blocked / total, 1),
            topDomains = Top(_topDomains, top),
            topBlocked = Top(_topBlocked, top),
            topClients = Top(_topClients, top),
            last24h = hours,
        };
    }

    private static IEnumerable<object> Top(ConcurrentDictionary<string, long> d, int n) =>
        d.ToArray().OrderByDescending(kv => kv.Value).Take(n).Select(kv => new { name = kv.Key, count = kv.Value });

    public IReadOnlyList<QueryEntry> Recent(int limit, Func<QueryEntry, bool>? filter = null)
    {
        var result = new List<QueryEntry>(Math.Min(limit, 1000));
        lock (_ringLock)
        {
            long count = Math.Min(_written, _ring.Length);
            for (long i = 0; i < count && result.Count < limit; i++)
            {
                var e = _ring[(_written - 1 - i) % _ring.Length];
                if (filter == null || filter(e)) result.Add(e);
            }
        }
        return result;
    }
}
