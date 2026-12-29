using System.Security.Cryptography;

namespace Dtls.Core.Crypto;

// The client's side of one DTLS 1.3 key exchange, and the server's answer to it. The ECDHE groups send the
// same kind of share both ways (RFC 9846 section 4.3.8). X25519MLKEM768 (RFC 10024) does not: the client
// sends an ML-KEM-768 encapsulation key and an X25519 share, the server answers with a ciphertext for that
// key and its own X25519 share, and the secret is the ML-KEM secret followed by the X25519 secret.
internal sealed class KeyExchange13 : IDisposable
{
    private static readonly MLKemAlgorithm _parameters = MLKemAlgorithm.MLKem768;

    private readonly KeyShare _ecdhe;
    private readonly MLKem? _mlKem;

    private KeyExchange13(DtlsNamedGroup group, KeyShare ecdhe, MLKem? mlKem)
    {
        Group = group;
        _ecdhe = ecdhe;
        _mlKem = mlKem;
        ClientShare = mlKem is null
            ? ecdhe.PublicKey
            : [.. mlKem.ExportEncapsulationKey(), .. ecdhe.PublicKey];
    }

    // The groups this platform can run in DTLS 1.3, most preferred first.
    public static IEnumerable<DtlsNamedGroup> SupportedGroups =>
        IsHybridSupported
            ? KeyShare.SupportedGroups.Prepend(DtlsNamedGroup.X25519MLKem768)
            : KeyShare.SupportedGroups;

    public DtlsNamedGroup Group { get; }

    public byte[] ClientShare { get; }

    private static bool IsHybridSupported =>
        MLKem.IsSupported && KeyShare.IsSupported(DtlsNamedGroup.X25519);

    public static bool IsSupported(DtlsNamedGroup group) =>
        group == DtlsNamedGroup.X25519MLKem768 ? IsHybridSupported : KeyShare.IsSupported(group);

    public static KeyExchange13 Offer(DtlsNamedGroup group) =>
        group == DtlsNamedGroup.X25519MLKem768
            ? new(group, KeyShare.Create(DtlsNamedGroup.X25519), MLKem.GenerateKey(_parameters))
            : new(group, KeyShare.Create(group), mlKem: null);

    // The server's share for the client's, and the secret both sides now have.
    public static (byte[] ServerShare, byte[] Secret) Answer(
        DtlsNamedGroup group,
        ReadOnlySpan<byte> clientShare
    )
    {
        if (group != DtlsNamedGroup.X25519MLKem768)
        {
            using var share = KeyShare.Create(group);
            return (share.PublicKey, share.DeriveSecret(clientShare));
        }

        int keySize = _parameters.EncapsulationKeySizeInBytes;
        RequireLength(clientShare, keySize);
        (byte[] ciphertext, byte[] mlKemSecret) = Encapsulate(clientShare[..keySize]);
        using var ecdhe = KeyShare.Create(DtlsNamedGroup.X25519);
        return (
            [.. ciphertext, .. ecdhe.PublicKey],
            Combine(mlKemSecret, ecdhe.DeriveSecret(clientShare[keySize..]))
        );
    }

    // The client's secret, from the server's answer.
    public byte[] Complete(ReadOnlySpan<byte> serverShare)
    {
        if (_mlKem is null)
        {
            return _ecdhe.DeriveSecret(serverShare);
        }

        int ciphertextSize = _parameters.CiphertextSizeInBytes;
        RequireLength(serverShare, ciphertextSize);
        byte[] x25519Secret = _ecdhe.DeriveSecret(serverShare[ciphertextSize..]);
        byte[] mlKemSecret = new byte[_parameters.SharedSecretSizeInBytes];
        try
        {
            _mlKem.Decapsulate(serverShare[..ciphertextSize], mlKemSecret);
        }
        catch (CryptographicException error)
        {
            // RFC 10024 section 4.2: with a ciphertext of the right length, any failure is internal.
            throw new DtlsException(
                DtlsAlert.InternalError,
                isRemote: false,
                $"The ML-KEM ciphertext could not be decapsulated: {error.Message}"
            );
        }

        return Combine(mlKemSecret, x25519Secret);
    }

    public void Dispose()
    {
        _ecdhe.Dispose();
        _mlKem?.Dispose();
    }

    // The platform makes the encapsulation key check of FIPS 203 section 7.2; a key that fails it ends the
    // handshake with illegal_parameter (RFC 10024 section 4.2).
    private static (byte[] Ciphertext, byte[] Secret) Encapsulate(ReadOnlySpan<byte> key)
    {
        try
        {
            using var peer = MLKem.ImportEncapsulationKey(_parameters, key);
            peer.Encapsulate(out byte[] ciphertext, out byte[] secret);
            return (ciphertext, secret);
        }
        catch (CryptographicException error)
        {
            throw new DtlsException(
                DtlsAlert.IllegalParameter,
                isRemote: false,
                $"The peer's ML-KEM encapsulation key is not valid: {error.Message}"
            );
        }
    }

    private static void RequireLength(ReadOnlySpan<byte> share, int mlKemSize)
    {
        if (share.Length != mlKemSize + X25519DiffieHellman.PublicKeySizeInBytes)
        {
            throw DtlsException.IllegalParameter(
                "the peer's X25519MLKEM768 key share has the wrong length"
            );
        }
    }

    private static byte[] Combine(byte[] mlKemSecret, byte[] x25519Secret)
    {
        byte[] secret = [.. mlKemSecret, .. x25519Secret];
        CryptographicOperations.ZeroMemory(mlKemSecret);
        CryptographicOperations.ZeroMemory(x25519Secret);
        return secret;
    }
}
