using System.Security.Cryptography;
using System.Text;

namespace Dtls.Core;

/// <summary>
/// A key both sides hold already, which authenticates them to each other in place of certificates (RFC 4279 for DTLS
/// 1.2, RFC 9846 section 4.3.11 for DTLS 1.3), as CoAP and LwM2M devices use.
/// </summary>
public sealed class DtlsPreSharedKey
{
    /// <summary>Initializes a new instance of the <see cref="DtlsPreSharedKey"/> class.</summary>
    /// <param name="identity">The name both sides know the key by, 1 to 16,384 bytes. It is sent in the clear.</param>
    /// <param name="key">
    /// The key: random bytes, at least 16 of them (RFC 9257 section 6). Whoever records a handshake can try guesses
    /// against it, so a password is no key.
    /// </param>
    /// <exception cref="ArgumentException">The identity is empty or too long, or the key is empty or too long.</exception>
    public DtlsPreSharedKey(ReadOnlyMemory<byte> identity, ReadOnlyMemory<byte> key)
    {
        // Leaves the ClientHello that carries it room for the rest.
        if (identity.Length is 0 or > 16_384)
        {
            throw new ArgumentException(
                "An identity must be between 1 and 16,384 bytes long.",
                nameof(identity)
            );
        }

        // RFC 4279 section 2 gives the key a 16-bit length, in a premaster secret that holds it twice over.
        if (key.Length is 0 or > ushort.MaxValue)
        {
            throw new ArgumentException(
                "A key must be between 1 and 65,535 bytes long.",
                nameof(key)
            );
        }

        Identity = identity;
        Key = key;
    }

    /// <summary>Initializes a new instance of the <see cref="DtlsPreSharedKey"/> class with an identity that is text.</summary>
    /// <param name="identity">The name both sides know the key by, sent as UTF-8 (RFC 4279 section 5.1).</param>
    /// <param name="key">The key: random bytes, at least 16 of them.</param>
    /// <exception cref="ArgumentException">The identity is empty or too long, or the key is empty or too long.</exception>
    public DtlsPreSharedKey(string identity, ReadOnlyMemory<byte> key)
        : this(Encoding.UTF8.GetBytes(identity), key) { }

    /// <summary>Gets the name both sides know the key by.</summary>
    public ReadOnlyMemory<byte> Identity { get; }

    /// <summary>Gets the key.</summary>
    public ReadOnlyMemory<byte> Key { get; }

    /// <summary>
    /// Gets the hash the key is used with in DTLS 1.3, which only cipher suites of the same hash can: SHA-256, the
    /// default, or SHA-384 (RFC 9846 section 4.3.11). DTLS 1.2 takes the cipher suite's.
    /// </summary>
    /// <exception cref="ArgumentException">The hash is neither SHA-256 nor SHA-384.</exception>
    public HashAlgorithmName HashAlgorithm
    {
        get;
        init =>
            field =
                value == HashAlgorithmName.SHA256 || value == HashAlgorithmName.SHA384
                    ? value
                    : throw new ArgumentException(
                        "DTLS 1.3 uses SHA-256 or SHA-384.",
                        nameof(value)
                    );
    } = HashAlgorithmName.SHA256;
}
