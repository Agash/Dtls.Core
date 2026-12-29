using System.Collections.Immutable;
using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Dtls.Core.Handshake;

namespace Dtls.Core.Crypto;

// What this side authenticates with: a certificate chain and its private key, taken from the authentication options (an
// SslStreamCertificateContext or a certificate with its key), or a key alone, whose public half is sent raw.
internal sealed class LocalCredential : IDisposable
{
    private LocalCredential(
        CertificateType type,
        ImmutableArray<byte[]> chain,
        ECDsa? ecdsa,
        RSA? rsa
    )
    {
        Type = type;
        Chain = chain;
        Ecdsa = ecdsa;
        Rsa = rsa;
    }

    public CertificateType Type { get; }

    // What to send: the DER certificates, leaf first, or one SubjectPublicKeyInfo.
    public ImmutableArray<byte[]> Chain { get; }

    public ECDsa? Ecdsa { get; }

    public RSA? Rsa { get; }

    public int EcdsaKeySize => Ecdsa?.KeySize ?? 0;

    public AuthenticationKind Authentication =>
        Ecdsa is not null ? AuthenticationKind.Ecdsa : AuthenticationKind.Rsa;

    public static LocalCredential? From(
        SslStreamCertificateContext? context,
        X509Certificate? certificate
    )
    {
        if (context is not null)
        {
            return From(context.TargetCertificate, context.IntermediateCertificates);
        }

        return certificate switch
        {
            null => null,
            X509Certificate2 withKey => From(withKey, []),
            _ => throw new ArgumentException(
                "The certificate must be an X509Certificate2 with its private key.",
                nameof(certificate)
            ),
        };
    }

    // The key stays the caller's.
    public static LocalCredential From(AsymmetricAlgorithm key) =>
        key switch
        {
            ECDsa { KeySize: 256 or 384 } ecdsa => new LocalCredential(
                CertificateType.RawPublicKey,
                [ecdsa.ExportSubjectPublicKeyInfo()],
                ecdsa,
                rsa: null
            ),
            RSA rsa => new LocalCredential(
                CertificateType.RawPublicKey,
                [rsa.ExportSubjectPublicKeyInfo()],
                ecdsa: null,
                rsa
            ),
            _ => throw new ArgumentException(
                "The authentication key must be an ECDSA P-256, ECDSA P-384 or RSA key.",
                nameof(key)
            ),
        };

    public void Dispose()
    {
        if (Type == CertificateType.RawPublicKey)
        {
            return;
        }

        Ecdsa?.Dispose();
        Rsa?.Dispose();
    }

    private static LocalCredential From(
        X509Certificate2 leaf,
        IEnumerable<X509Certificate2> intermediates
    )
    {
        ImmutableArray<byte[]> chain =
        [
            leaf.RawData,
            .. intermediates.Select(static c => c.RawData),
        ];
        ECDsa? ecdsa = leaf.GetECDsaPrivateKey();
        if (ecdsa is { KeySize: 256 or 384 })
        {
            return new LocalCredential(CertificateType.X509, chain, ecdsa, rsa: null);
        }

        ecdsa?.Dispose();
        RSA? rsa = leaf.GetRSAPrivateKey();
        return rsa is not null
            ? new LocalCredential(CertificateType.X509, chain, ecdsa: null, rsa)
            : throw new ArgumentException(
                "The certificate has no ECDSA P-256, ECDSA P-384 or RSA private key.",
                nameof(leaf)
            );
    }
}
