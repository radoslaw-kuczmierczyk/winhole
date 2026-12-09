namespace WinHole;

public enum BlockingMode
{
    /// <summary>A → 0.0.0.0, AAAA → ::, other types → NODATA (Pi-hole default "NULL").</summary>
    NullIp,
    /// <summary>NXDOMAIN for every blocked name.</summary>
    NxDomain,
}

public sealed class WinHoleOptions
{
    public const string Section = "WinHole";

    /// <summary>Endpoints the DNS server listens on (UDP and TCP), e.g. "127.0.0.1:53", "[::1]:53", "0.0.0.0:53".</summary>
    public List<string> Listen { get; set; } = new();

    /// <summary>Upstream resolvers: "1.1.1.1", "9.9.9.9:53", "[2606:4700:4700::1111]:53" or DoH "https://cloudflare-dns.com/dns-query".</summary>
    public List<string> Upstreams { get; set; } = new();

    public int UpstreamTimeoutMs { get; set; } = 2000;

    /// <summary>Blocklist URLs (hosts format, plain domains or AdBlock "||domain^"). Local file paths also work.</summary>
    public List<string> Blocklists { get; set; } = new();

    public double BlocklistRefreshHours { get; set; } = 24;

    /// <summary>Block a listed domain together with all of its subdomains.</summary>
    public bool BlockSubdomains { get; set; } = true;

    public BlockingMode BlockingMode { get; set; } = BlockingMode.NullIp;

    /// <summary>TTL (seconds) of blocked answers.</summary>
    public int BlockedTtl { get; set; } = 2;

    /// <summary>Local DNS records: name → IPv4/IPv6 address (like Pi-hole "Local DNS").</summary>
    public Dictionary<string, string> LocalRecords { get; set; } = new();

    /// <summary>Where lists, allowlist and caches live. Empty → %ProgramData%\WinHole.</summary>
    public string DataDirectory { get; set; } = "";

    /// <summary>URLs of the dashboard / API. Keep it on localhost unless you set ApiToken.</summary>
    public string WebUrls { get; set; } = "http://127.0.0.1:8053";

    /// <summary>Optional token required in the X-Api-Token header for every /api call.</summary>
    public string ApiToken { get; set; } = "";

    /// <summary>How many recent queries the in-memory log keeps.</summary>
    public int QueryLogSize { get; set; } = 5000;

    public string ResolveDataDirectory()
    {
        if (!string.IsNullOrWhiteSpace(DataDirectory))
            return Environment.ExpandEnvironmentVariables(DataDirectory);
        if (OperatingSystem.IsWindows())
            return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "WinHole");
        return Path.Combine(AppContext.BaseDirectory, "data");
    }
}
