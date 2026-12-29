using System.Security.Cryptography;

namespace Dtls.Core.Crypto;

// An ephemeral key pair on a named group, for one key exchange. The shared secret is the DTLS 1.2 premaster secret
// (RFC 8422 section 5.10) and the DTLS 1.3 ECDHE secret (RFC 9846 section 7.4.2).
internal abstract class KeyShare(DtlsNamedGroup group, byte[] publicKey) : IDisposable
{
    // The groups this platform can run, most preferred first: X25519 where the platform has it, as RFC 9325 section
    // 4.2.1 and RFC 9846 section 9.1 prefer, then the NIST curves.
    public static IEnumerable<DtlsNamedGroup> SupportedGroups
    {
        get
        {
            if (X25519DiffieHellman.IsSupported)
            {
                yield return DtlsNamedGroup.X25519;
            }

            yield return DtlsNamedGroup.Secp256r1;
            yield return DtlsNamedGroup.Secp384r1;
        }
    }

    public DtlsNamedGroup Group { get; } = group;

    // As it goes on the wire.
    public byte[] PublicKey { get; } = publicKey;

    public static bool IsSupported(DtlsNamedGroup group) =>
        group is DtlsNamedGroup.Secp256r1 or DtlsNamedGroup.Secp384r1
        || (group == DtlsNamedGroup.X25519 && X25519DiffieHellman.IsSupported);

    public static KeyShare Create(DtlsNamedGroup group) =>
        group switch
        {
            DtlsNamedGroup.X25519 when X25519DiffieHellman.IsSupported => X25519KeyShare.Create(),
            DtlsNamedGroup.Secp256r1 => EcdhKeyShare.Create(
                group,
                ECCurve.NamedCurves.nistP256,
                coordinateSize: 32
            ),
            DtlsNamedGroup.Secp384r1 => EcdhKeyShare.Create(
                group,
                ECCurve.NamedCurves.nistP384,
                coordinateSize: 48
            ),
            _ => throw DtlsException.IllegalParameter($"the group {group} is not supported"),
        };

    // The shared secret with a peer's public key; one that is not valid for the group ends the handshake.
    public abstract byte[] DeriveSecret(ReadOnlySpan<byte> peerPublicKey);

    public abstract void Dispose();
}
