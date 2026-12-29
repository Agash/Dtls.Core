using System.Security.Cryptography;

namespace Dtls.Core.Protocol;

// A session a client can resume with the ticket the server gave it.
internal sealed record CachedSession(
    string Host,
    Session Session,
    byte[] Ticket,
    uint AgeAdd,
    DateTimeOffset Received,
    DateTimeOffset Expires
)
{
    // What a DTLS 1.2 ClientHello names the session by: a server that resumes it answers with the same (RFC 5077
    // section 3.4).
    public byte[] SessionId { get; } = SHA256.HashData(Ticket);

    // RFC 9846 section 4.3.11.1: the ticket's age in milliseconds, hidden from who watches.
    public uint ObfuscatedAge(DateTimeOffset now) =>
        unchecked((uint)(long)(now - Received).TotalMilliseconds + AgeAdd);
}
