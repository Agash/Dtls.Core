using Dtls.Core.Wire;

namespace Dtls.Core.Handshake;

// The server's key exchange with a pre-shared key: a hint about the identity (RFC 4279 section 2), then the ECDHE
// parameters of a suite that has them (RFC 5489 section 2). Nothing is signed: the key authenticates both sides. The hint
// is for application profiles that define one; without a profile a server sends none and a client ignores it (RFC 4279
// section 5.2).
internal sealed record ServerKeyExchangePsk(EcdhParameters? Parameters)
{
    public static ServerKeyExchangePsk Decode(ReadOnlySpan<byte> body, bool ephemeral)
    {
        WireReader reader = new(body);
        _ = reader.ReadVector16();
        EcdhParameters? parameters = ephemeral ? EcdhParameters.Decode(ref reader) : null;
        reader.ExpectEnd();
        return new ServerKeyExchangePsk(parameters);
    }

    public void Encode(WireWriter writer)
    {
        writer.WriteVector16([]);
        Parameters?.Encode(writer);
    }
}
