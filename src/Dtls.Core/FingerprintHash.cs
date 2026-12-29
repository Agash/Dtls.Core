using System.Collections.Immutable;
using System.Security.Cryptography;

namespace Dtls.Core;

// A hash function certificate fingerprints use, and its name in SDP (RFC 8122 section 5). MD5 and MD2 are missing:
// the RFC forbids them.
internal sealed record FingerprintHash(HashAlgorithmName Algorithm, string Name, int Size)
{
    // Strongest first, which is the order a peer's fingerprints are chosen in (RFC 8122 section 5.1).
    private static readonly ImmutableArray<FingerprintHash> _all =
    [
        new(HashAlgorithmName.SHA512, "sha-512", SHA512.HashSizeInBytes),
        new(HashAlgorithmName.SHA384, "sha-384", SHA384.HashSizeInBytes),
        new(HashAlgorithmName.SHA256, "sha-256", SHA256.HashSizeInBytes),
        // The platform has no SHA-224.
        new(new HashAlgorithmName("SHA224"), "sha-224", Sha224.HashSize),
        new(HashAlgorithmName.SHA1, "sha-1", SHA1.HashSizeInBytes),
    ];

    public static FingerprintHash Of(HashAlgorithmName algorithm) =>
        _all.FirstOrDefault(hash => hash.Algorithm == algorithm)
        ?? throw new ArgumentException(
            $"{algorithm} is not a hash function for certificate fingerprints.",
            nameof(algorithm)
        );

    public static FingerprintHash? Named(string name) =>
        _all.FirstOrDefault(hash => hash.Name.Equals(name, StringComparison.OrdinalIgnoreCase));

    // Higher is stronger; 0 for a function that is not one of these.
    public static int Preference(HashAlgorithmName algorithm)
    {
        for (int i = 0; i < _all.Length; i++)
        {
            if (_all[i].Algorithm == algorithm)
            {
                return _all.Length - i;
            }
        }

        return 0;
    }

    public byte[] Compute(ReadOnlySpan<byte> data) =>
        Size == Sha224.HashSize
            ? Sha224.HashData(data)
            : CryptographicOperations.HashData(Algorithm, data);
}
