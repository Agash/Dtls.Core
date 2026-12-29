using System.Buffers.Binary;
using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;

namespace Dtls.Core.Tests;

// SRTP's authentication (RFC 3711), to check with the exported keys what a browser protected with its own.
internal static class SrtpPacket
{
    private const int TagLength = 10;

    // Whether the tag of AES_CM_128_HMAC_SHA1_80 is right, for a packet before the sequence number first wraps.
    [SuppressMessage(
        "Security",
        "CA5350:Do Not Use Weak Cryptographic Algorithms",
        Justification = "RFC 3711 section 4.2.1: the profile's authentication is HMAC-SHA1."
    )]
    public static bool IsAuthentic(
        byte[] packet,
        ReadOnlyMemory<byte> masterKey,
        ReadOnlyMemory<byte> masterSalt
    )
    {
        // Section 4.2: the packet and the rollover counter.
        byte[] authenticated = new byte[packet.Length - TagLength + sizeof(uint)];
        packet.AsSpan(0, packet.Length - TagLength).CopyTo(authenticated);
        byte[] mac = HMACSHA1.HashData(
            AuthenticationKey(masterKey.Span, masterSalt.Span),
            authenticated
        );
        return mac.AsSpan(0, TagLength).SequenceEqual(packet.AsSpan(packet.Length - TagLength));
    }

    // Section 4.3.1: AES in counter mode over the salt with the label of the authentication key, 1.
    private static byte[] AuthenticationKey(ReadOnlySpan<byte> masterKey, ReadOnlySpan<byte> salt)
    {
        Span<byte> counter = stackalloc byte[32];
        salt.CopyTo(counter);
        counter[7] ^= 1;
        counter[..16].CopyTo(counter[16..]);
        BinaryPrimitives.WriteUInt16BigEndian(counter[30..], 1);

        using var aes = Aes.Create();
        aes.SetKey(masterKey);
        return aes.EncryptEcb(counter, PaddingMode.None)[..20];
    }
}
