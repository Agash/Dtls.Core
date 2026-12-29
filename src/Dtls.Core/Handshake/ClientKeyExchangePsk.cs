using Dtls.Core.Wire;

namespace Dtls.Core.Handshake;

// The client's key exchange with a pre-shared key: the key's identity (RFC 4279 section 2), then the client's ECDHE
// public key for a suite that has one (RFC 5489 section 2).
internal sealed record ClientKeyExchangePsk(byte[] Identity, byte[] PublicKey)
{
    public static ClientKeyExchangePsk Decode(ReadOnlySpan<byte> body, bool ephemeral)
    {
        WireReader reader = new(body);
        byte[] identity = reader.ReadVector16().ToArray();
        byte[] publicKey = ephemeral ? reader.ReadVector8().ToArray() : [];
        reader.ExpectEnd();
        return !ephemeral || publicKey.Length > 0
            ? new ClientKeyExchangePsk(identity, publicKey)
            : throw DtlsException.Decode("an empty public key");
    }

    public void Encode(WireWriter writer)
    {
        writer.WriteVector16(Identity);
        if (PublicKey.Length > 0)
        {
            writer.WriteVector8(PublicKey);
        }
    }
}
