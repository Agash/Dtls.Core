using System.Buffers.Binary;
using System.Security.Cryptography;
using Dtls.Core.Crypto;
using Dtls.Core.Handshake;

namespace Dtls.Core.Protocol;

// Makes and checks the cookies that prove a client receives at its address (RFC 6347 section 4.2.1, RFC 9147 section
// 5.1). A cookie holds everything the server needs back, so the server keeps nothing for a client until it returns
// one; an HMAC keeps anyone else from making them. It covers the client's address where one server has many clients, so
// a cookie proves nothing for another address.
internal sealed class CookieProtector(CookieSecrets secrets, ReadOnlyMemory<byte> address)
{
    private const int MacLength = 32;
    private const byte Format = 1;

    // What the MAC covers first, so a cookie of one version is never taken for the other's.
    private const byte Verify = 0;
    private const byte Retry = 1;

    // The cookie of a DTLS 1.2 HelloVerifyRequest, over what identifies the ClientHello: its random, session id and
    // cipher suites.
    public byte[] ForVerifyRequest(ClientHello hello) =>
        Mac(secrets.Current, Verify, Suites(hello), hello);

    public bool IsValid(ClientHello hello) => Matches(hello.Cookie, Verify, Suites(hello), hello);

    // The cookie of a DTLS 1.3 HelloRetryRequest: a format byte, the first ClientHello's hash, the suite and the group
    // asked for, then the MAC. The second ClientHello keeps the first one's random and session id (RFC 9846 section
    // 4.2.2), so the MAC over them ties the cookie to that client.
    public byte[] ForRetryRequest(RetryCookie content, CipherSuiteInfo suite, ClientHello hello)
    {
        int hashLength = content.FirstHelloHash.Length;
        byte[] body = new byte[BodyLength(hashLength)];
        body[0] = Format;
        body[1] = (byte)hashLength;
        content.FirstHelloHash.CopyTo(body.AsSpan(2));
        BinaryPrimitives.WriteUInt16BigEndian(body.AsSpan(2 + hashLength), (ushort)suite.Suite);
        BinaryPrimitives.WriteUInt16BigEndian(body.AsSpan(4 + hashLength), (ushort)content.Group);
        return [.. body, .. Mac(secrets.Current, Retry, body, hello)];
    }

    public bool TryOpen(
        ReadOnlySpan<byte> cookie,
        CipherSuiteInfo suite,
        ClientHello hello,
        out RetryCookie content
    )
    {
        content = default;
        int hashLength = Prf.HashSize(suite.PrfHash);
        int bodyLength = BodyLength(hashLength);
        if (cookie.Length != bodyLength + MacLength)
        {
            return false;
        }

        ReadOnlySpan<byte> body = cookie[..bodyLength];
        if (
            !Matches(cookie[bodyLength..], Retry, body, hello)
            || body[0] != Format
            || body[1] != hashLength
            || BinaryPrimitives.ReadUInt16BigEndian(body[(2 + hashLength)..]) != (ushort)suite.Suite
        )
        {
            return false;
        }

        content = new RetryCookie(
            body.Slice(2, hashLength).ToArray(),
            (DtlsNamedGroup)BinaryPrimitives.ReadUInt16BigEndian(body[(4 + hashLength)..])
        );
        return true;
    }

    private static int BodyLength(int hashLength) => 2 + hashLength + 4;

    private static byte[] Suites(ClientHello hello)
    {
        byte[] suites = new byte[2 * hello.CipherSuites.Length];
        for (int i = 0; i < hello.CipherSuites.Length; i++)
        {
            BinaryPrimitives.WriteUInt16BigEndian(suites.AsSpan(2 * i), hello.CipherSuites[i]);
        }

        return suites;
    }

    private bool Matches(
        ReadOnlySpan<byte> mac,
        byte kind,
        ReadOnlySpan<byte> content,
        ClientHello hello
    )
    {
        (byte[] current, byte[]? previous) = secrets.Read();
        return CryptographicOperations.FixedTimeEquals(Mac(current, kind, content, hello), mac)
            || (
                previous is not null
                && CryptographicOperations.FixedTimeEquals(Mac(previous, kind, content, hello), mac)
            );
    }

    private byte[] Mac(byte[] secret, byte kind, ReadOnlySpan<byte> content, ClientHello hello)
    {
        using var hmac = IncrementalHash.CreateHMAC(HashAlgorithmName.SHA256, secret);
        hmac.AppendData([kind, (byte)hello.SessionId.Length, (byte)address.Length]);
        hmac.AppendData(address.Span);
        hmac.AppendData(hello.Random);
        hmac.AppendData(hello.SessionId);
        hmac.AppendData(content);
        return hmac.GetHashAndReset();
    }
}
