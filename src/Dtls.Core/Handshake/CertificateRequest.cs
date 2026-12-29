using System.Collections.Immutable;
using Dtls.Core.Wire;

namespace Dtls.Core.Handshake;

internal sealed record CertificateRequest(
    byte[] CertificateTypes,
    ImmutableArray<SignatureScheme> SignatureSchemes
)
{
    public static CertificateRequest Decode(ReadOnlySpan<byte> body)
    {
        WireReader reader = new(body);
        byte[] types = reader.ReadVector8().ToArray();
        ImmutableArray<SignatureScheme> schemes = SchemeList(reader.ReadVector16());
        _ = reader.ReadVector16();
        reader.ExpectEnd();
        return new CertificateRequest(types, schemes);
    }

    public static ImmutableArray<SignatureScheme> SchemeList(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length % 2 != 0)
        {
            throw DtlsException.Decode("the signature algorithm list");
        }

        ImmutableArray<SignatureScheme>.Builder schemes =
            ImmutableArray.CreateBuilder<SignatureScheme>(bytes.Length / 2);
        WireReader reader = new(bytes);
        while (!reader.IsEmpty)
        {
            schemes.Add((SignatureScheme)reader.ReadUInt16());
        }

        return schemes.MoveToImmutable();
    }

    public void Encode(WireWriter writer)
    {
        writer.WriteVector8(CertificateTypes);
        WireWriter.Vector schemes = writer.BeginVector16();
        foreach (SignatureScheme scheme in SignatureSchemes)
        {
            writer.WriteUInt16((ushort)scheme);
        }

        schemes.End();

        // No certificate authorities: any certificate, authenticated by its fingerprint.
        writer.WriteVector16([]);
    }
}
