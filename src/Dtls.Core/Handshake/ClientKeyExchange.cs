using Dtls.Core.Wire;

namespace Dtls.Core.Handshake;

// The client's ECDHE public key (RFC 8422 section 5.7).
internal sealed record ClientKeyExchange(byte[] PublicKey)
{
    public static ClientKeyExchange Decode(ReadOnlySpan<byte> body)
    {
        WireReader reader = new(body);
        byte[] publicKey = reader.ReadVector8().ToArray();
        reader.ExpectEnd();
        return publicKey.Length > 0
            ? new ClientKeyExchange(publicKey)
            : throw DtlsException.Decode("an empty public key");
    }

    public void Encode(WireWriter writer) => writer.WriteVector8(PublicKey);
}
