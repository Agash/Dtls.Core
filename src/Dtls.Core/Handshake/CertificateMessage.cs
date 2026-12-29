using System.Collections.Immutable;
using Dtls.Core.Wire;

namespace Dtls.Core.Handshake;

// A certificate chain, leaf first (RFC 5246 section 7.4.2), or a raw public key, which stands alone instead of in a list
// (RFC 7250 section 3).
internal sealed record CertificateMessage(CertificateType Type, ImmutableArray<byte[]> Chain)
{
    // An upper bound on a peer's chain: WebRTC peers send one self-signed certificate.
    private const int MaximumCertificates = 10;

    public static CertificateMessage Decode(CertificateType type, ReadOnlySpan<byte> body)
    {
        WireReader reader = new(body);
        ReadOnlySpan<byte> content = reader.ReadVector24();
        reader.ExpectEnd();
        if (type == CertificateType.RawPublicKey)
        {
            return new CertificateMessage(type, content.IsEmpty ? [] : [content.ToArray()]);
        }

        WireReader list = new(content);
        ImmutableArray<byte[]>.Builder chain = ImmutableArray.CreateBuilder<byte[]>();
        while (!list.IsEmpty)
        {
            if (chain.Count == MaximumCertificates)
            {
                throw DtlsException.BadCertificate(
                    $"the chain is longer than {MaximumCertificates} certificates"
                );
            }

            ReadOnlySpan<byte> certificate = list.ReadVector24();
            if (certificate.Length == 0)
            {
                throw DtlsException.Decode("an empty certificate");
            }

            chain.Add(certificate.ToArray());
        }

        return new CertificateMessage(type, chain.ToImmutable());
    }

    public void Encode(WireWriter writer)
    {
        if (Type == CertificateType.RawPublicKey)
        {
            writer.WriteVector24(Chain.IsEmpty ? [] : Chain[0]);
            return;
        }

        WireWriter.Vector all = writer.BeginVector24();
        foreach (byte[] certificate in Chain)
        {
            writer.WriteVector24(certificate);
        }

        all.End();
    }
}
