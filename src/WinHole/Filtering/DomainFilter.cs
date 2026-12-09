using System.Text.RegularExpressions;

namespace WinHole.Filtering;

public enum FilterVerdict { Allowed, Blocked, AllowListed }

public readonly record struct FilterResult(FilterVerdict Verdict, string? Reason);

/// <summary>Immutable snapshot of all lists. Swapped atomically when lists change.</summary>
public sealed class DomainFilter
{
    private readonly HashSet<string> _gravity;
    private readonly HashSet<string> _deny;
    private readonly HashSet<string> _allow;
    private readonly Regex[] _regexDeny;
    private readonly bool _subdomains;

    public DomainFilter(HashSet<string> gravity, HashSet<string> deny, HashSet<string> allow, IEnumerable<Regex> regexDeny, bool blockSubdomains)
    {
        _gravity = gravity;
        _deny = deny;
        _allow = allow;
        _regexDeny = regexDeny.ToArray();
        _subdomains = blockSubdomains;
    }

    public static DomainFilter Empty { get; } = new(new(), new(), new(), Array.Empty<Regex>(), true);

    public int GravityCount => _gravity.Count;
    public int DenyCount => _deny.Count;
    public int AllowCount => _allow.Count;
    public int RegexCount => _regexDeny.Length;

    /// <param name="name">Lower-case query name without trailing dot.</param>
    public FilterResult Check(string name)
    {
        // Allowlist always wins; an allowlisted domain also covers its subdomains.
        if (MatchSelfOrParent(_allow, name, true) is { } allowed) return new(FilterVerdict.AllowListed, allowed);
        if (MatchSelfOrParent(_deny, name, true) is { } denied) return new(FilterVerdict.Blocked, "denylist: " + denied);
        if (MatchSelfOrParent(_gravity, name, _subdomains) is { } listed) return new(FilterVerdict.Blocked, "blocklist: " + listed);
        foreach (var rx in _regexDeny)
            if (rx.IsMatch(name)) return new(FilterVerdict.Blocked, "regex: " + rx);
        return new(FilterVerdict.Allowed, null);
    }

    private static string? MatchSelfOrParent(HashSet<string> set, string name, bool parents)
    {
        if (set.Count == 0) return null;
        if (set.Contains(name)) return name;
        if (!parents) return null;
        var span = name.AsSpan();
        int dot;
        while ((dot = span.IndexOf('.')) >= 0)
        {
            span = span[(dot + 1)..];
            if (span.IndexOf('.') < 0) break; // never match a bare TLD via parent walk
            var candidate = span.ToString();
            if (set.Contains(candidate)) return candidate;
        }
        return null;
    }
}
