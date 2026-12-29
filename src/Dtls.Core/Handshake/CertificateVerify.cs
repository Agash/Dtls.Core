using Dtls.Core.Wire;

namespace Dtls.Core.Handshake;

internal sealed record CertificateVerify(SignatureScheme Scheme, byte[] Signature)
{
    public static CertificateVerify Decode(ReadOnlySpan<byte> body)
    {
        WireReader reader = new(body);
        var scheme = (SignatureScheme)reader.ReadUInt16();
        byte[] signature = reader.ReadVector16().ToArray();
        reader.ExpectEnd();
        return new CertificateVerify(scheme, signature);
    }

    public void Encode(WireWriter writer)
    {
        writer.WriteUInt16((ushort)Scheme);
        writer.WriteVector16(Signature);
    }
}
