using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Dtls.Core;

/// <summary>
/// Certificates for DTLS peers that authenticate each other by fingerprint rather than by a PKI, as
/// WebRTC peers do: each makes a self-signed certificate and signals its
/// <see cref="DtlsFingerprint"/> out of band.
/// </summary>
public static class DtlsCertificates
{
    /// <summary>Makes a self-signed certificate with a new key.</summary>
    /// <param name="keyType">The key type; ECDSA on P-256 by default.</param>
    /// <param name="validity">How long it is valid from now; 30 days by default.</param>
    /// <param name="timeProvider">The clock "now" is read from; the system's when null.</param>
    /// <returns>The certificate with its private key.</returns>
    public static X509Certificate2 CreateSelfSigned(
        DtlsKeyType keyType = DtlsKeyType.EcdsaP256,
        TimeSpan? validity = null,
        TimeProvider? timeProvider = null
    )
    {
        TimeSpan lifetime = validity ?? TimeSpan.FromDays(30);
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(
            lifetime,
            TimeSpan.Zero,
            nameof(validity)
        );

        // A random subject, as WebRTC implementations use: the name identifies nothing.
        X500DistinguishedName subject = new(
            $"CN={Convert.ToHexString(RandomNumberGenerator.GetBytes(8))}"
        );
        DateTimeOffset now = (timeProvider ?? TimeProvider.System).GetUtcNow();
        if (keyType == DtlsKeyType.Rsa2048)
        {
            using var rsa = RSA.Create(2048);
            return new CertificateRequest(
                subject,
                rsa,
                HashAlgorithmName.SHA256,
                RSASignaturePadding.Pkcs1
            ).CreateSelfSigned(now.AddDays(-1), now + lifetime);
        }

        using var ecdsa = ECDsa.Create(
            keyType == DtlsKeyType.EcdsaP384
                ? ECCurve.NamedCurves.nistP384
                : ECCurve.NamedCurves.nistP256
        );
        return new CertificateRequest(
            subject,
            ecdsa,
            keyType == DtlsKeyType.EcdsaP384 ? HashAlgorithmName.SHA384 : HashAlgorithmName.SHA256
        ).CreateSelfSigned(now.AddDays(-1), now + lifetime);
    }
}
