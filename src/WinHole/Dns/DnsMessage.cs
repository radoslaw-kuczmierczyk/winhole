using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Text;

namespace WinHole.Dns;

public static class DnsType
{
    public const ushort A = 1;
    public const ushort CNAME = 5;
    public const ushort PTR = 12;
    public const ushort AAAA = 28;
    public const ushort HTTPS = 65;

    public static string Name(ushort type) => type switch
    {
        1 => "A", 2 => "NS", 5 => "CNAME", 6 => "SOA", 12 => "PTR", 15 => "MX", 16 => "TXT",
        28 => "AAAA", 33 => "SRV", 64 => "SVCB", 65 => "HTTPS", 255 => "ANY",
        _ => "TYPE" + type,
    };
}

public readonly record struct DnsQuestion(string Name, ushort Type, ushort Class, int EndOffset);

/// <summary>Minimal DNS wire-format helpers: we only need the question and a few synthetic answers.</summary>
public static class DnsMessage
{
    public const int HeaderSize = 12;
    public const byte RcodeNoError = 0, RcodeFormErr = 1, RcodeServFail = 2, RcodeNxDomain = 3;

    public static ushort GetId(ReadOnlySpan<byte> msg) => BinaryPrimitives.ReadUInt16BigEndian(msg);

    public static void SetId(Span<byte> msg, ushort id) => BinaryPrimitives.WriteUInt16BigEndian(msg, id);

    public static bool IsResponse(ReadOnlySpan<byte> msg) => msg.Length >= HeaderSize && (msg[2] & 0x80) != 0;

    public static byte GetRcode(ReadOnlySpan<byte> msg) => (byte)(msg[3] & 0x0F);

    /// <summary>Parses the first question of a query. Returns false for anything we can't understand.</summary>
    public static bool TryParseQuestion(ReadOnlySpan<byte> msg, out DnsQuestion question)
    {
        question = default;
        if (msg.Length < HeaderSize) return false;
        ushort qdCount = BinaryPrimitives.ReadUInt16BigEndian(msg[4..]);
        if (qdCount < 1) return false;

        int offset = HeaderSize;
        if (!TryReadName(msg, ref offset, out var name)) return false;
        if (offset + 4 > msg.Length) return false;
        ushort type = BinaryPrimitives.ReadUInt16BigEndian(msg[offset..]);
        ushort cls = BinaryPrimitives.ReadUInt16BigEndian(msg[(offset + 2)..]);
        question = new DnsQuestion(name, type, cls, offset + 4);
        return true;
    }

    internal static bool TryReadName(ReadOnlySpan<byte> msg, ref int offset, out string name)
    {
        var sb = new StringBuilder();
        int pos = offset;
        int jumps = 0;
        int endAfterFirstPointer = -1;
        name = "";
        while (true)
        {
            if (pos >= msg.Length) return false;
            byte len = msg[pos];
            if (len == 0) { pos++; break; }
            if ((len & 0xC0) == 0xC0)
            {
                if (pos + 1 >= msg.Length || ++jumps > 16) return false;
                if (endAfterFirstPointer < 0) endAfterFirstPointer = pos + 2;
                pos = ((len & 0x3F) << 8) | msg[pos + 1];
                continue;
            }
            if ((len & 0xC0) != 0 || pos + 1 + len > msg.Length) return false;
            if (sb.Length > 0) sb.Append('.');
            foreach (var b in msg.Slice(pos + 1, len))
                sb.Append(b is >= (byte)'A' and <= (byte)'Z' ? (char)(b + 32) : (char)b);
            if (sb.Length > 255) return false;
            pos += 1 + len;
        }
        offset = endAfterFirstPointer >= 0 ? endAfterFirstPointer : pos;
        name = sb.ToString();
        return true;
    }

    /// <summary>Builds a response that echoes the query's question, with an optional single answer record.</summary>
    public static byte[] BuildResponse(ReadOnlySpan<byte> query, in DnsQuestion q, byte rcode, ushort answerType = 0, byte[]? rdata = null, uint ttl = 0)
    {
        bool hasAnswer = rdata != null;
        int questionLen = q.EndOffset - HeaderSize;
        var buf = new byte[HeaderSize + questionLen + (hasAnswer ? 12 + rdata!.Length : 0)];
        var span = buf.AsSpan();

        query[..2].CopyTo(span);                             // ID
        span[2] = (byte)(0x80 | (query[2] & 0x79));          // QR=1, keep opcode + RD, AA=0, TC=0
        span[3] = (byte)(0x80 | (rcode & 0x0F));             // RA=1
        BinaryPrimitives.WriteUInt16BigEndian(span[4..], 1); // QDCOUNT
        BinaryPrimitives.WriteUInt16BigEndian(span[6..], (ushort)(hasAnswer ? 1 : 0));
        query.Slice(HeaderSize, questionLen).CopyTo(span[HeaderSize..]);

        if (hasAnswer)
        {
            int o = HeaderSize + questionLen;
            span[o] = 0xC0; span[o + 1] = HeaderSize;        // pointer to the question name
            BinaryPrimitives.WriteUInt16BigEndian(span[(o + 2)..], answerType);
            BinaryPrimitives.WriteUInt16BigEndian(span[(o + 4)..], 1); // IN
            BinaryPrimitives.WriteUInt32BigEndian(span[(o + 6)..], ttl);
            BinaryPrimitives.WriteUInt16BigEndian(span[(o + 10)..], (ushort)rdata!.Length);
            rdata.CopyTo(span[(o + 12)..]);
        }
        return buf;
    }

    /// <summary>Answer for an address: A/AAAA record when the family matches the query type, NODATA otherwise.</summary>
    public static byte[] BuildAddressResponse(ReadOnlySpan<byte> query, in DnsQuestion q, IPAddress address, uint ttl)
    {
        bool matches = (q.Type == DnsType.A && address.AddressFamily == AddressFamily.InterNetwork)
                    || (q.Type == DnsType.AAAA && address.AddressFamily == AddressFamily.InterNetworkV6);
        return matches
            ? BuildResponse(query, q, RcodeNoError, q.Type, address.GetAddressBytes(), ttl)
            : BuildResponse(query, q, RcodeNoError);
    }

    public static byte[] BuildBlockedResponse(ReadOnlySpan<byte> query, in DnsQuestion q, BlockingMode mode, uint ttl) => mode switch
    {
        BlockingMode.NxDomain => BuildResponse(query, q, RcodeNxDomain),
        _ when q.Type == DnsType.A => BuildResponse(query, q, RcodeNoError, DnsType.A, new byte[4], ttl),
        _ when q.Type == DnsType.AAAA => BuildResponse(query, q, RcodeNoError, DnsType.AAAA, new byte[16], ttl),
        _ => BuildResponse(query, q, RcodeNoError),
    };

    /// <summary>Header-only error reply (used when even the question can't be parsed).</summary>
    public static byte[] BuildError(ReadOnlySpan<byte> query, byte rcode, in DnsQuestion? q = null)
    {
        if (q is { } question) return BuildResponse(query, question, rcode);
        var buf = new byte[HeaderSize];
        query[..2].CopyTo(buf);
        buf[2] = (byte)(0x80 | (query.Length > 2 ? query[2] & 0x79 : 0));
        buf[3] = (byte)(0x80 | rcode);
        return buf;
    }
}
