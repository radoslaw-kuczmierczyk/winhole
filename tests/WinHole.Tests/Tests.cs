using System.Net;
using System.Text.RegularExpressions;
using WinHole;
using WinHole.Dns;
using WinHole.Filtering;

namespace WinHole.Tests;

public class ListParserTests
{
    [Fact]
    public void ParsesHostsPlainAndAdblock()
    {
        var lines = new[]
        {
            "# comment", "! adblock comment", "127.0.0.1 localhost", "0.0.0.0 0.0.0.0",
            "0.0.0.0 Ads.Example.com  # trailing", "127.0.0.1 a.test b.test", "plain.example.org",
            "||adblock.example^", "||path.example/ad^", "@@||allowed.example^", "||opt.example^$third-party",
            "not_a domain!", "1.2.3.4", "*.wild.example",
        };
        var result = ListParser.ParseLines(lines).ToList();
        Assert.Equal(new[] { "ads.example.com", "a.test", "b.test", "plain.example.org", "adblock.example" }, result);
    }
}

public class DomainFilterTests
{
    private static DomainFilter Make(bool sub = true) => new(
        new HashSet<string> { "ads.example.com", "tracker.net" },
        new HashSet<string> { "evil.com" },
        new HashSet<string> { "ok.tracker.net" },
        new[] { new Regex("^ad[0-9]+\\.") }, sub);

    [Theory]
    [InlineData("ads.example.com", FilterVerdict.Blocked)]
    [InlineData("x.y.ads.example.com", FilterVerdict.Blocked)]
    [InlineData("example.com", FilterVerdict.Allowed)]
    [InlineData("tracker.net", FilterVerdict.Blocked)]
    [InlineData("ok.tracker.net", FilterVerdict.AllowListed)]
    [InlineData("a.ok.tracker.net", FilterVerdict.AllowListed)]
    [InlineData("www.evil.com", FilterVerdict.Blocked)]
    [InlineData("ad12.anything.org", FilterVerdict.Blocked)]
    [InlineData("com", FilterVerdict.Allowed)]
    public void Checks(string name, FilterVerdict expected) => Assert.Equal(expected, Make().Check(name).Verdict);

    [Fact]
    public void ExactModeDoesNotBlockSubdomainsOfGravity()
    {
        var f = Make(sub: false);
        Assert.Equal(FilterVerdict.Allowed, f.Check("x.ads.example.com").Verdict);
        Assert.Equal(FilterVerdict.Blocked, f.Check("x.evil.com").Verdict); // denylist always covers subdomains
    }
}

public class DnsMessageTests
{
    private static byte[] Query(string name, ushort type, ushort id = 0x1234)
    {
        var ms = new MemoryStream();
        ms.Write(new byte[] { (byte)(id >> 8), (byte)id, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0 });
        foreach (var label in name.Split('.')) { ms.WriteByte((byte)label.Length); ms.Write(System.Text.Encoding.ASCII.GetBytes(label)); }
        ms.WriteByte(0);
        ms.Write(new byte[] { (byte)(type >> 8), (byte)type, 0, 1 });
        return ms.ToArray();
    }

    [Fact]
    public void ParsesQuestionLowercased()
    {
        var q = Query("WWW.Example.COM", DnsType.AAAA);
        Assert.True(DnsMessage.TryParseQuestion(q, out var question));
        Assert.Equal("www.example.com", question.Name);
        Assert.Equal(DnsType.AAAA, question.Type);
        Assert.Equal(q.Length, question.EndOffset);
    }

    [Fact]
    public void RejectsGarbage()
    {
        Assert.False(DnsMessage.TryParseQuestion(new byte[5], out _));
        var bad = Query("a.b", 1); bad[12] = 60; // label length beyond buffer
        Assert.False(DnsMessage.TryParseQuestion(bad, out _));
    }

    [Theory]
    [InlineData(DnsType.A, BlockingMode.NullIp, 0, 1, 4)]
    [InlineData(DnsType.AAAA, BlockingMode.NullIp, 0, 1, 16)]
    [InlineData((ushort)16, BlockingMode.NullIp, 0, 0, 0)]
    [InlineData(DnsType.A, BlockingMode.NxDomain, 3, 0, 0)]
    public void BlockedResponses(ushort type, BlockingMode mode, int rcode, int answers, int rdlen)
    {
        var q = Query("ads.example.com", type);
        DnsMessage.TryParseQuestion(q, out var question);
        var r = DnsMessage.BuildBlockedResponse(q, question, mode, 2);
        Assert.Equal(0x1234, DnsMessage.GetId(r));
        Assert.True(DnsMessage.IsResponse(r));
        Assert.Equal(rcode, DnsMessage.GetRcode(r));
        Assert.Equal(answers, r[7]);
        Assert.Equal(q.Length + (answers > 0 ? 12 + rdlen : 0), r.Length);
        if (answers > 0) Assert.All(r[^rdlen..], b => Assert.Equal(0, b));
    }

    [Fact]
    public void LocalRecordAnswer()
    {
        var q = Query("nas.lan", DnsType.A);
        DnsMessage.TryParseQuestion(q, out var question);
        var r = DnsMessage.BuildAddressResponse(q, question, IPAddress.Parse("192.168.1.10"), 300);
        Assert.Equal(new byte[] { 192, 168, 1, 10 }, r[^4..]);
    }

    [Fact]
    public void EdnsSizeIsRead()
    {
        var q = Query("x.com", 1).ToList();
        q[11] = 1; // ARCOUNT = 1
        q.AddRange(new byte[] { 0, 0, 41, 0x10, 0x00, 0, 0, 0, 0, 0, 0 }); // OPT, 4096
        Assert.Equal(4096, DnsServer.MaxUdpSize(q.ToArray()));
        Assert.Equal(512, DnsServer.MaxUdpSize(Query("x.com", 1)));
    }
}
