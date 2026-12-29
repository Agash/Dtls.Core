using System.Collections.Immutable;
using Dtls.Core.Wire;

namespace Dtls.Core.Handshake;

// Certificate in TLS 1.3 (RFC 9846 section 4.5.1): a request context and entries of a certificate with its
// own extensions (none are sent; those received are not used).
internal sealed record Certificate13(byte[] Context, ImmutableArray<byte[]> Chain)
{
    private const int MaximumCertificates = 10;

    public static Certificate13 Decode(ReadOnlySpan<byte> body)
    {
        WireReader reader = new(body);
        byte[] context = reader.ReadVector8().ToArray();
        WireReader list = new(reader.ReadVector24());
        reader.ExpectEnd();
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

            _ = list.ReadVector16();
            chain.Add(certificate.ToArray());
        }

        return new Certificate13(context, chain.ToImmutable());
    }

    public void Encode(WireWriter writer)
    {
        writer.WriteVector8(Context);
        WireWriter.Vector list = writer.BeginVector24();
        foreach (byte[] certificate in Chain)
        {
            writer.WriteVector24(certificate);
            writer.WriteUInt16(0);
        }

        list.End();
    }
}
