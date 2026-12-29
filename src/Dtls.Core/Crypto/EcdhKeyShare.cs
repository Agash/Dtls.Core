using System.Security.Cryptography;

namespace Dtls.Core.Crypto;

// ECDH on a NIST curve: an uncompressed point on the wire, 0x04 || X || Y (RFC 8422 section 5.4.1), and the shared
// point's x coordinate as the secret.
internal sealed class EcdhKeyShare : KeyShare
{
    private const byte Uncompressed = 0x04;

    private readonly ECDiffieHellman _key;
    private readonly ECCurve _curve;
    private readonly int _coordinateSize;

    private EcdhKeyShare(
        DtlsNamedGroup group,
        ECDiffieHellman key,
        ECCurve curve,
        int coordinateSize
    )
        : base(group, Point(key, coordinateSize))
    {
        _key = key;
        _curve = curve;
        _coordinateSize = coordinateSize;
    }

    public static EcdhKeyShare Create(DtlsNamedGroup group, ECCurve curve, int coordinateSize) =>
        new(group, ECDiffieHellman.Create(curve), curve, coordinateSize);

    // The platform checks on import that the point lies on the curve (RFC 8422 section 5.11).
    public override byte[] DeriveSecret(ReadOnlySpan<byte> peerPublicKey)
    {
        if (peerPublicKey.Length != 1 + (2 * _coordinateSize) || peerPublicKey[0] != Uncompressed)
        {
            throw DtlsException.IllegalParameter(
                "the peer's key share is not an uncompressed point of the group"
            );
        }

        ECParameters parameters = new()
        {
            Curve = _curve,
            Q = new ECPoint
            {
                X = peerPublicKey.Slice(1, _coordinateSize).ToArray(),
                Y = peerPublicKey.Slice(1 + _coordinateSize, _coordinateSize).ToArray(),
            },
        };
        try
        {
            using var peer = ECDiffieHellman.Create(parameters);
            return _key.DeriveRawSecretAgreement(peer.PublicKey);
        }
        // Windows reports a point off the curve as PlatformNotSupportedException, the others as
        // CryptographicException.
        catch (Exception error)
            when (error is CryptographicException or PlatformNotSupportedException)
        {
            throw new DtlsException(
                DtlsAlert.IllegalParameter,
                isRemote: false,
                $"The peer's key share is not a valid point: {error.Message}"
            );
        }
    }

    public override void Dispose() => _key.Dispose();

    // The coordinates are padded to the field's size: a platform may leave out leading zeros.
    private static byte[] Point(ECDiffieHellman key, int coordinateSize)
    {
        ECPoint q = key.ExportParameters(includePrivateParameters: false).Q;
        ReadOnlySpan<byte> x = q.X;
        ReadOnlySpan<byte> y = q.Y;
        byte[] point = new byte[1 + (2 * coordinateSize)];
        point[0] = Uncompressed;
        x.CopyTo(point.AsSpan(1 + coordinateSize - x.Length));
        y.CopyTo(point.AsSpan(1 + (2 * coordinateSize) - y.Length));
        return point;
    }
}
