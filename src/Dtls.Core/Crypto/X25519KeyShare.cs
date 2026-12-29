using System.Security.Cryptography;

namespace Dtls.Core.Crypto;

// X25519 (RFC 7748): the 32-byte public key goes on the wire as it is.
internal sealed class X25519KeyShare : KeyShare
{
    private readonly X25519DiffieHellman _key;

    private X25519KeyShare(X25519DiffieHellman key)
        : base(DtlsNamedGroup.X25519, key.ExportPublicKey()) => _key = key;

    public static X25519KeyShare Create() => new(X25519DiffieHellman.GenerateKey());

    public override byte[] DeriveSecret(ReadOnlySpan<byte> peerPublicKey)
    {
        if (peerPublicKey.Length != X25519DiffieHellman.PublicKeySizeInBytes)
        {
            throw DtlsException.IllegalParameter("the peer's X25519 key share is not 32 bytes");
        }

        byte[] secret = new byte[X25519DiffieHellman.SecretAgreementSizeInBytes];
        try
        {
            _key.DeriveRawSecretAgreement(peerPublicKey, secret);
        }
        catch (CryptographicException error)
        {
            throw new DtlsException(
                DtlsAlert.IllegalParameter,
                isRemote: false,
                $"The peer's X25519 key share is not usable: {error.Message}"
            );
        }

        // RFC 9846 section 7.4.2, RFC 8422 section 5.11: an all-zero secret means the peer sent a low-order point.
        return CryptographicOperations.FixedTimeEquals(secret, 0)
            ? throw DtlsException.IllegalParameter("the X25519 shared secret is all zeros")
            : secret;
    }

    public override void Dispose() => _key.Dispose();
}
