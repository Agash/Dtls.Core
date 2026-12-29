using System.Collections.Immutable;
using System.Net.Security;
using Dtls.Core.Wire;

namespace Dtls.Core.Protocol;

// What resuming a session takes: the version and suite it ran on, its secret (the master secret in DTLS 1.2, a
// pre-shared key made for one ticket in DTLS 1.3), the peer's certificates, which are not sent again, and when the full
// handshake was.
internal sealed record Session(
    DtlsProtocols Protocol,
    TlsCipherSuite Suite,
    byte[] Secret,
    ImmutableArray<byte[]> PeerChain,
    DateTimeOffset Authenticated
)
{
    public static Session Decode(ReadOnlySpan<byte> state)
    {
        WireReader reader = new(state);
        var protocol = (DtlsProtocols)reader.ReadUInt16();
        var suite = (TlsCipherSuite)reader.ReadUInt16();
        var authenticated = DateTimeOffset.FromUnixTimeMilliseconds((long)reader.ReadUInt48());
        byte[] secret = reader.ReadVector8().ToArray();
        ImmutableArray<byte[]>.Builder chain = ImmutableArray.CreateBuilder<byte[]>();
        while (!reader.IsEmpty)
        {
            chain.Add(reader.ReadVector24().ToArray());
        }

        return new Session(protocol, suite, secret, chain.ToImmutable(), authenticated);
    }

    public byte[] ToArray()
    {
        WireWriter writer = new();
        writer.WriteUInt16((ushort)Protocol);
        writer.WriteUInt16((ushort)Suite);
        writer.WriteUInt48((ulong)Authenticated.ToUnixTimeMilliseconds());
        writer.WriteVector8(Secret);
        foreach (byte[] certificate in PeerChain)
        {
            writer.WriteVector24(certificate);
        }

        return writer.ToArray();
    }
}
