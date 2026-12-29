using System.Buffers.Binary;
using System.Diagnostics.CodeAnalysis;
using System.Net;
using System.Security.Cryptography;

namespace Dtls.Core.Tests;

// The answer to an ICE connectivity check (RFC 8489, RFC 8445 section 7.3).
internal static class StunMessage
{
    private const int HeaderLength = 20;
    private const uint MagicCookie = 0x2112A442;
    private const ushort BindingRequest = 0x0001;
    private const ushort BindingSuccess = 0x0101;
    private const ushort MessageIntegrity = 0x0008;
    private const ushort XorMappedAddress = 0x0020;
    private const ushort Fingerprint = 0x8028;

    public static bool IsBindingRequest(ReadOnlySpan<byte> datagram) =>
        datagram.Length >= HeaderLength
        && BinaryPrimitives.ReadUInt16BigEndian(datagram) == BindingRequest
        && BinaryPrimitives.ReadUInt32BigEndian(datagram[4..]) == MagicCookie;

    // Tells the peer the IPv4 address it was seen at, under the password of this side.
    [SuppressMessage(
        "Security",
        "CA5350:Do Not Use Weak Cryptographic Algorithms",
        Justification = "RFC 8489 section 14.5: MESSAGE-INTEGRITY is HMAC-SHA1."
    )]
    public static byte[] Success(ReadOnlySpan<byte> request, IPEndPoint peer, byte[] password)
    {
        // Sections 14.2, 14.5 and 14.7: XOR-MAPPED-ADDRESS, MESSAGE-INTEGRITY and FINGERPRINT.
        byte[] response = new byte[HeaderLength + 12 + 24 + 8];
        Span<byte> message = response;
        BinaryPrimitives.WriteUInt16BigEndian(message, BindingSuccess);
        request[4..HeaderLength].CopyTo(message[4..]);

        Span<byte> address = Attribute(message, HeaderLength, XorMappedAddress, 8);
        address[1] = 1;
        BinaryPrimitives.WriteUInt16BigEndian(
            address[2..],
            (ushort)(peer.Port ^ (int)(MagicCookie >> 16))
        );
        uint mapped = BinaryPrimitives.ReadUInt32BigEndian(peer.Address.GetAddressBytes());
        BinaryPrimitives.WriteUInt32BigEndian(address[4..], mapped ^ MagicCookie);

        // Each covers what comes before it, with the header's length counting it already.
        const int Integrity = HeaderLength + 12;
        Span<byte> mac = Attribute(message, Integrity, MessageIntegrity, 20);
        _ = HMACSHA1.HashData(password, message[..Integrity], mac);
        const int Check = Integrity + 24;
        Span<byte> check = Attribute(message, Check, Fingerprint, 4);
        BinaryPrimitives.WriteUInt32BigEndian(check, Crc32(message[..Check]) ^ 0x5354554E);
        return response;
    }

    private static Span<byte> Attribute(Span<byte> message, int at, ushort type, int length)
    {
        BinaryPrimitives.WriteUInt16BigEndian(message[at..], type);
        BinaryPrimitives.WriteUInt16BigEndian(message[(at + 2)..], (ushort)length);
        BinaryPrimitives.WriteUInt16BigEndian(
            message[2..],
            (ushort)(at + 4 + length - HeaderLength)
        );
        return message.Slice(at + 4, length);
    }

    private static uint Crc32(ReadOnlySpan<byte> bytes)
    {
        uint crc = uint.MaxValue;
        foreach (byte value in bytes)
        {
            crc ^= value;
            for (int bit = 0; bit < 8; bit++)
            {
                crc = (crc >> 1) ^ ((crc & 1) * 0xEDB88320);
            }
        }

        return ~crc;
    }
}
