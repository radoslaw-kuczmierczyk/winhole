using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.Extensions.Options;

namespace WinHole.Filtering;

public sealed record BlocklistStatus(string Source, int Domains, DateTimeOffset? Updated, string? Error);

/// <summary>
/// Owns the current <see cref="DomainFilter"/>: downloads blocklists ("gravity"), reads the local
/// allowlist / denylist / regex files, watches them for edits and refreshes lists periodically.
/// </summary>
public sealed class FilterManager : BackgroundService
{
    public const string AllowFile = "allowlist.txt";
    public const string DenyFile = "denylist.txt";
    public const string RegexFile = "regex-denylist.txt";

    private readonly WinHoleOptions _opt;
    private readonly HttpClient _http;
    private readonly ILogger<FilterManager> _log;
    private readonly string _dataDir;
    private readonly string _listDir;
    private readonly SemaphoreSlim _gate = new(1, 1);
    private readonly object _fileLock = new();
    private HashSet<string> _gravity = new();
    private volatile DomainFilter _filter = DomainFilter.Empty;
    private volatile IReadOnlyList<BlocklistStatus> _status = Array.Empty<BlocklistStatus>();
    private FileSystemWatcher? _watcher;
    private Timer? _debounce;
    private DateTimeOffset _disabledUntil = DateTimeOffset.MinValue;

    public FilterManager(IOptions<WinHoleOptions> options, IHttpClientFactory httpFactory, ILogger<FilterManager> log)
    {
        _opt = options.Value;
        _http = httpFactory.CreateClient("lists");
        _log = log;
        _dataDir = _opt.ResolveDataDirectory();
        _listDir = Path.Combine(_dataDir, "lists");
    }

    public DomainFilter Filter => _filter;
    public IReadOnlyList<BlocklistStatus> Status => _status;
    public string DataDirectory => _dataDir;
    public DateTimeOffset? LastGravityUpdate { get; private set; }

    public bool BlockingEnabled => DateTimeOffset.UtcNow >= _disabledUntil;
    public DateTimeOffset? DisabledUntil => BlockingEnabled ? null : _disabledUntil;

    /// <summary>Pause blocking; null minutes = until re-enabled.</summary>
    public void Disable(double? minutes) =>
        _disabledUntil = minutes is > 0 ? DateTimeOffset.UtcNow.AddMinutes(minutes.Value) : DateTimeOffset.MaxValue;

    public void Enable() => _disabledUntil = DateTimeOffset.MinValue;

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        Directory.CreateDirectory(_listDir);
        EnsureLocalFiles();
        WatchLocalFiles();

        // Start blocking immediately from cached copies, then refresh from the network.
        await UpdateGravityAsync(useCacheOnly: true, stoppingToken);
        var refresh = TimeSpan.FromHours(Math.Max(0.25, _opt.BlocklistRefreshHours));
        bool cacheFresh = LastGravityUpdate is { } t && DateTimeOffset.UtcNow - t < refresh;
        if (!cacheFresh) await UpdateGravityAsync(useCacheOnly: false, stoppingToken);

        using var timer = new PeriodicTimer(refresh);
        try
        {
            while (await timer.WaitForNextTickAsync(stoppingToken))
                await UpdateGravityAsync(useCacheOnly: false, stoppingToken);
        }
        catch (OperationCanceledException) { }
    }

    /// <summary>Re-downloads all blocklists (or loads cached copies) and rebuilds the filter.</summary>
    public async Task UpdateGravityAsync(bool useCacheOnly, CancellationToken ct)
    {
        await _gate.WaitAsync(ct);
        try
        {
            var all = new HashSet<string>(StringComparer.Ordinal);
            var status = new List<BlocklistStatus>();
            DateTimeOffset? oldest = null;
            foreach (var source in _opt.Blocklists.Where(s => !string.IsNullOrWhiteSpace(s)))
            {
                var cache = Path.Combine(_listDir, CacheName(source));
                string? error = null;
                if (!useCacheOnly)
                {
                    try { await DownloadAsync(source, cache, ct); }
                    catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
                    {
                        error = ex.Message;
                        _log.LogWarning("Blocklist {Source} could not be refreshed: {Error}", source, ex.Message);
                    }
                }
                if (!File.Exists(cache))
                {
                    status.Add(new(source, 0, null, error ?? (useCacheOnly ? "not downloaded yet" : "missing")));
                    continue;
                }
                int before = all.Count, count = 0;
                foreach (var d in ListParser.ParseLines(File.ReadLines(cache))) { all.Add(d); count++; }
                var updated = new DateTimeOffset(File.GetLastWriteTimeUtc(cache), TimeSpan.Zero);
                oldest = oldest is null || updated < oldest ? updated : oldest;
                status.Add(new(source, count, updated, error));
            }
            _gravity = all;
            _status = status;
            LastGravityUpdate = oldest;
            Rebuild();
            _log.LogInformation("Gravity: {Count} unique domains from {Lists} list(s){Mode}", all.Count, status.Count, useCacheOnly ? " (cache)" : "");
        }
        finally { _gate.Release(); }
    }

    private async Task DownloadAsync(string source, string target, CancellationToken ct)
    {
        var tmp = target + ".tmp";
        if (Uri.TryCreate(source, UriKind.Absolute, out var uri) && uri.Scheme is "http" or "https")
        {
            using var resp = await _http.GetAsync(uri, HttpCompletionOption.ResponseHeadersRead, ct);
            resp.EnsureSuccessStatusCode();
            await using (var fs = File.Create(tmp))
                await resp.Content.CopyToAsync(fs, ct);
        }
        else
        {
            File.Copy(Environment.ExpandEnvironmentVariables(source), tmp, overwrite: true);
        }
        File.Move(tmp, target, overwrite: true);
    }

    private static string CacheName(string source) =>
        Convert.ToHexString(SHA1.HashData(Encoding.UTF8.GetBytes(source)))[..16].ToLowerInvariant() + ".list";

    /// <summary>Rebuilds the filter from gravity + local files. Cheap enough to call on every edit.</summary>
    public void Rebuild()
    {
        HashSet<string> allow, deny;
        var regexes = new List<Regex>();
        lock (_fileLock)
        {
            allow = ReadDomainFile(AllowFile);
            deny = ReadDomainFile(DenyFile);
            foreach (var line in ReadLines(RegexFile))
            {
                try { regexes.Add(new Regex(line, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled, TimeSpan.FromMilliseconds(50))); }
                catch (ArgumentException ex) { _log.LogWarning("Invalid regex '{Regex}' ignored: {Error}", line, ex.Message); }
            }
        }
        _filter = new DomainFilter(_gravity, deny, allow, regexes, _opt.BlockSubdomains);
    }

    public IReadOnlyList<string> GetEntries(string file)
    {
        lock (_fileLock) return ReadLines(file).ToList();
    }

    /// <summary>Adds or removes a line in one of the local list files and rebuilds the filter.</summary>
    public bool Edit(string file, string entry, bool add)
    {
        entry = entry.Trim();
        if (file != RegexFile)
        {
            if (ListParser.Normalize(entry) is not { } d) return false;
            entry = d;
        }
        else
        {
            try { _ = new Regex(entry); } catch (ArgumentException) { return false; }
        }
        lock (_fileLock)
        {
            var path = Path.Combine(_dataDir, file);
            var lines = File.Exists(path) ? File.ReadAllLines(path).ToList() : new List<string>();
            bool exists = lines.Any(l => l.Trim().Equals(entry, StringComparison.OrdinalIgnoreCase));
            if (add && !exists) lines.Add(entry);
            else if (!add) lines.RemoveAll(l => l.Trim().Equals(entry, StringComparison.OrdinalIgnoreCase));
            else return true;
            File.WriteAllLines(path, lines);
        }
        Rebuild();
        return true;
    }

    private HashSet<string> ReadDomainFile(string file) =>
        new(ReadLines(file).Select(ListParser.Normalize).Where(d => d != null)!, StringComparer.Ordinal);

    private IEnumerable<string> ReadLines(string file)
    {
        var path = Path.Combine(_dataDir, file);
        if (!File.Exists(path)) return Array.Empty<string>();
        return File.ReadAllLines(path).Select(l => l.Trim()).Where(l => l.Length > 0 && !l.StartsWith('#')).ToList();
    }

    private void EnsureLocalFiles()
    {
        void Create(string file, string header)
        {
            var path = Path.Combine(_dataDir, file);
            if (!File.Exists(path)) File.WriteAllText(path, header);
        }
        Create(AllowFile, "# Allowlist: one domain per line. Allowed domains (and their subdomains) are never blocked.\n");
        Create(DenyFile, "# Denylist: one domain per line. Blocked together with all subdomains.\n");
        Create(RegexFile, "# Regex denylist: one .NET regular expression per line, matched against the full query name.\n# Example: ^ads?[0-9]*\\.\n");
    }

    private void WatchLocalFiles()
    {
        _debounce = new Timer(_ =>
        {
            try { Rebuild(); _log.LogInformation("Local lists reloaded"); }
            catch (Exception ex) { _log.LogWarning(ex, "Reloading local lists failed"); }
        });
        _watcher = new FileSystemWatcher(_dataDir, "*.txt") { NotifyFilter = NotifyFilters.LastWrite | NotifyFilters.FileName | NotifyFilters.Size };
        FileSystemEventHandler onChange = (_, _) => _debounce.Change(500, Timeout.Infinite);
        _watcher.Changed += onChange;
        _watcher.Created += onChange;
        _watcher.Deleted += onChange;
        _watcher.Renamed += (_, _) => _debounce.Change(500, Timeout.Infinite);
        _watcher.EnableRaisingEvents = true;
    }

    public override void Dispose()
    {
        _watcher?.Dispose();
        _debounce?.Dispose();
        base.Dispose();
    }
}
