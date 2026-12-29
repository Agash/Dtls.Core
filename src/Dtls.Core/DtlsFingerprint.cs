using System.Collections.Immutable;
using System.Globalization;
using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Dtls.Core;

/// <summary>
/// A certificate fingerprint, as SDP's <c>a=fingerprint</c> carries it (RFC 8122 section 5): a hash of the
/// DER certificate. It binds a signalled identity to the certificate the peer presents in the
/// handshake.
/// </summary>
/// <param name="Algorithm">
/// The hash algorithm: SHA-1, SHA-224, SHA-256, SHA-384 or SHA-512, the functions RFC 8122 section 5 defines
/// apart from MD5 and MD2, which it forbids for verification.
/// </param>
/// <param name="Hash">The hash of the DER-encoded certificate.</param>
public readonly record struct DtlsFingerprint(
    HashAlgorithmName Algorithm,
    ImmutableArray<byte> Hash
)
{
    /// <summary>The fingerprint of a certificate.</summary>
    /// <param name="certificate">The certificate.</param>
    /// <param name="algorithm">The hash algorithm; SHA-256, which WebRTC requires, by default.</param>
    /// <returns>The fingerprint.</returns>
    public static DtlsFingerprint Compute(
        X509Certificate2 certificate,
        HashAlgorithmName? algorithm = null
    )
    {
        ArgumentNullException.ThrowIfNull(certificate);
        HashAlgorithmName hash = algorithm ?? HashAlgorithmName.SHA256;
        return new DtlsFingerprint(
            hash,
            [.. FingerprintHash.Of(hash).Compute(certificate.RawData)]
        );
    }

    /// <summary>
    /// A certificate validation callback for a peer that signalled several fingerprints (RFC 8122 section 5.1):
    /// of those using the most preferred hash function (SHA-512, then SHA-384, SHA-256, SHA-224, SHA-1),
    /// the presented certificate has to match one. As with <see cref="CreateValidationCallback()"/>, chain
    /// errors are not considered.
    /// </summary>
    /// <param name="fingerprints">The peer's fingerprints.</param>
    /// <returns>The callback; it accepts nothing when <paramref name="fingerprints"/> is empty.</returns>
    public static RemoteCertificateValidationCallback CreateValidationCallback(
        IEnumerable<DtlsFingerprint> fingerprints
    )
    {
        ArgumentNullException.ThrowIfNull(fingerprints);
        DtlsFingerprint[] all = [.. fingerprints];
        int best =
            all.Length == 0 ? -1 : all.Max(static f => FingerprintHash.Preference(f.Algorithm));
        DtlsFingerprint[] preferred =
        [
            .. all.Where(f => FingerprintHash.Preference(f.Algorithm) == best),
        ];
        return (_, certificate, _, _) =>
            certificate is X509Certificate2 presented
            && preferred.Any(fingerprint => fingerprint.Matches(presented));
    }

    /// <summary>Reads SDP's form: the algorithm name and colon-separated hex, <c>sha-256 AB:CD:...</c>.</summary>
    /// <param name="value">The attribute value.</param>
    /// <param name="fingerprint">The fingerprint.</param>
    /// <returns>Whether it could be read.</returns>
    public static bool TryParse(string? value, out DtlsFingerprint fingerprint)
    {
        fingerprint = default;
        string[] parts = value?.Trim().Split(' ', 2, StringSplitOptions.RemoveEmptyEntries) ?? [];
        if (parts.Length != 2 || FingerprintHash.Named(parts[0]) is not { } function)
        {
            return false;
        }

        string[] octets = parts[1].Trim().Split(':');
        if (octets.Length != function.Size)
        {
            return false;
        }

        byte[] hash = new byte[octets.Length];
        for (int i = 0; i < octets.Length; i++)
        {
            if (
                octets[i].Length != 2
                || !byte.TryParse(octets[i], NumberStyles.HexNumber, provider: null, out hash[i])
            )
            {
                return false;
            }
        }

        fingerprint = new DtlsFingerprint(function.Algorithm, [.. hash]);
        return true;
    }

    /// <summary>Reads SDP's form.</summary>
    /// <param name="value">The attribute value.</param>
    /// <returns>The fingerprint.</returns>
    /// <exception cref="FormatException">It is not a fingerprint.</exception>
    public static DtlsFingerprint Parse(string value) =>
        TryParse(value, out DtlsFingerprint fingerprint)
            ? fingerprint
            : throw new FormatException($"\"{value}\" is not a certificate fingerprint.");

    /// <summary>Whether a certificate has this fingerprint, compared in constant time.</summary>
    /// <param name="certificate">The certificate.</param>
    /// <returns>Whether it matches.</returns>
    public bool Matches(X509Certificate2 certificate)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        return !Hash.IsDefaultOrEmpty
            && CryptographicOperations.FixedTimeEquals(
                FingerprintHash.Of(Algorithm).Compute(certificate.RawData),
                Hash.AsSpan()
            );
    }

    /// <summary>
    /// A certificate validation callback for <see cref="SslClientAuthenticationOptions"/> or
    /// <see cref="SslServerAuthenticationOptions"/> that accepts exactly the certificate
    /// with this fingerprint, as WebRTC authenticates its peers (RFC 8827 section 6.5): the peer's certificate is
    /// self-signed, and the fingerprint signalled out of band is what makes it trusted. Chain errors are
    /// therefore not considered.
    /// </summary>
    /// <returns>The callback.</returns>
    public RemoteCertificateValidationCallback CreateValidationCallback()
    {
        DtlsFingerprint expected = this;
        return (_, certificate, _, _) =>
            certificate is X509Certificate2 presented && expected.Matches(presented);
    }

    /// <summary>Whether two fingerprints name the same algorithm and hash bytes.</summary>
    /// <param name="other">The other fingerprint.</param>
    /// <returns>Whether they are equal.</returns>
    public bool Equals(DtlsFingerprint other) =>
        Algorithm == other.Algorithm && Hash.AsSpan().SequenceEqual(other.Hash.AsSpan());

    /// <inheritdoc/>
    public override int GetHashCode()
    {
        HashCode hash = default;
        hash.Add(Algorithm);
        hash.AddBytes(Hash.AsSpan());
        return hash.ToHashCode();
    }

    /// <summary>SDP's form: <c>sha-256 AB:CD:...</c>.</summary>
    /// <returns>The attribute value.</returns>
    public override string ToString() =>
        $"{FingerprintHash.Of(Algorithm).Name} {string.Join(':', Hash.Select(static b => b.ToString("X2", CultureInfo.InvariantCulture)))}";
}
