using Dtls.Core.Wire;

namespace Dtls.Core.Handshake;

// The ECDHE parameters and their signature (RFC 8422 section 5.4), made with the server's certificate key over both
// randoms and the parameters.
internal sealed record ServerKeyExchange(
    EcdhParameters Parameters,
    SignatureScheme Scheme,
    byte[] Signature
)
{
    public static ServerKeyExchange Decode(ReadOnlySpan<byte> body)
    {
        WireReader reader = new(body);
        var parameters = EcdhParameters.Decode(ref reader);
        var scheme = (SignatureScheme)reader.ReadUInt16();
        byte[] signature = reader.ReadVector16().ToArray();
        reader.ExpectEnd();
        return new ServerKeyExchange(parameters, scheme, signature);
    }

    public void Encode(WireWriter writer)
    {
        Parameters.Encode(writer);
        writer.WriteUInt16((ushort)Scheme);
        writer.WriteVector16(Signature);
    }
}
