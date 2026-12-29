using Dtls.Core.Crypto;
using Dtls.Core.Wire;

namespace Dtls.Core.Handshake;

// CertificateRequest in TLS 1.3 (RFC 9846 section 4.4.2): a context and extensions, signature_algorithms among
// them.
internal sealed record CertificateRequest13(byte[] Context, Extensions Extensions)
{
    public static CertificateRequest13 Create(byte[] context) =>
        new(
            context,
            new Extensions().Add(
                ExtensionType.SignatureAlgorithms,
                HelloExtensions.SignatureAlgorithms(Signatures.Accepted13)
            )
        );

    public static CertificateRequest13 Decode(ReadOnlySpan<byte> body)
    {
        WireReader reader = new(body);
        byte[] context = reader.ReadVector8().ToArray();
        var extensions = Extensions.Decode(ref reader);
        reader.ExpectEnd();
        return new CertificateRequest13(context, extensions);
    }

    public void Encode(WireWriter writer)
    {
        writer.WriteVector8(Context);
        Extensions.Encode(writer);
    }
}
