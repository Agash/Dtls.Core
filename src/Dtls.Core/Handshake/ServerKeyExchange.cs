using Dtls.Core.Wire;

namespace Dtls.Core.Handshake;

// The ECDHE parameters and their signature (RFC 8422 section 5.4): named curve and point, signed with the
// server's certificate key over both randoms and the parameters.
internal sealed record ServerKeyExchange(
    DtlsNamedGroup Group,
    byte[] PublicKey,
    SignatureScheme Scheme,
    byte[] Signature
)
{
    private const byte NamedCurve = 3;

    public static ServerKeyExchange Decode(ReadOnlySpan<byte> body)
    {
        WireReader reader = new(body);
        if (reader.ReadUInt8() != NamedCurve)
        {
            throw DtlsException.IllegalParameter("the key exchange does not use a named curve");
        }

        var group = (DtlsNamedGroup)reader.ReadUInt16();
        byte[] publicKey = reader.ReadVector8().ToArray();
        var scheme = (SignatureScheme)reader.ReadUInt16();
        byte[] signature = reader.ReadVector16().ToArray();
        reader.ExpectEnd();
        return new ServerKeyExchange(group, publicKey, scheme, signature);
    }

    // The part of the message the signature covers, after the randoms.
    public byte[] SignedParameters()
    {
        WireWriter writer = new(4 + PublicKey.Length);
        writer.WriteUInt8(NamedCurve);
        writer.WriteUInt16((ushort)Group);
        writer.WriteVector8(PublicKey);
        return writer.ToArray();
    }

    public void Encode(WireWriter writer)
    {
        writer.WriteBytes(SignedParameters());
        writer.WriteUInt16((ushort)Scheme);
        writer.WriteVector16(Signature);
    }
}
