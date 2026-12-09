namespace WinHole.Filtering;

/// <summary>Parses hosts files, plain domain lists and simple AdBlock rules ("||example.com^").</summary>
public static class ListParser
{
    private static readonly HashSet<string> Ignored = new(StringComparer.OrdinalIgnoreCase)
    {
        "localhost", "localhost.localdomain", "local", "broadcasthost", "ip6-localhost", "ip6-loopback",
        "ip6-localnet", "ip6-mcastprefix", "ip6-allnodes", "ip6-allrouters", "ip6-allhosts", "0.0.0.0",
    };

    public static IEnumerable<string> ParseLines(IEnumerable<string> lines)
    {
        foreach (var raw in lines)
        {
            var line = raw.AsSpan().Trim();
            if (line.IsEmpty || line[0] is '#' or '!' or '[') continue;
            int hash = line.IndexOf('#');
            if (hash >= 0) line = line[..hash].TrimEnd();
            if (line.IsEmpty) continue;

            // AdBlock: ||domain^  (only pure domain rules, no paths/options/exceptions)
            if (line.StartsWith("||"))
            {
                var rest = line[2..];
                int caret = rest.IndexOf('^');
                if (caret <= 0 || caret != rest.Length - 1) continue;
                if (Normalize(rest[..caret].ToString()) is { } d) yield return d;
                continue;
            }
            if (line.StartsWith("@@")) continue;

            // hosts format: "0.0.0.0 a.com b.com" or plain "a.com"
            var parts = line.ToString().Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
            IEnumerable<string> names = parts.Length > 1 && LooksLikeIp(parts[0]) ? parts.Skip(1) : parts.Length == 1 ? parts : Array.Empty<string>();
            foreach (var n in names)
                if (Normalize(n) is { } d) yield return d;
        }
    }

    /// <summary>Lower-cases and validates a domain. Returns null for anything that isn't a plausible hostname.</summary>
    public static string? Normalize(string value)
    {
        var d = value.Trim().TrimEnd('.').ToLowerInvariant();
        if (d.Length is 0 or > 253 || Ignored.Contains(d) || !d.Contains('.')) return null;
        if (System.Net.IPAddress.TryParse(d, out _)) return null;
        foreach (var c in d)
            if (!(c is >= 'a' and <= 'z' or >= '0' and <= '9' or '-' or '.' or '_')) return null;
        if (d.StartsWith('.') || d.Contains("..")) return null;
        return d;
    }

    private static bool LooksLikeIp(string s) => System.Net.IPAddress.TryParse(s, out _);
}
