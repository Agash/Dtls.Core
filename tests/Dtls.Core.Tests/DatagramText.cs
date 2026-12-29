using System.Buffers.Binary;
using System.Globalization;
using System.Text;

namespace Dtls.Core.Tests;

// A datagram's records in words, to follow a failed test by.
internal static class DatagramText
{
    private const int RecordHeader = 13;
    private const int HandshakeHeader = 12;
    private const byte Handshake = 22;

    public static string Describe(ReadOnlySpan<byte> datagram)
    {
        StringBuilder text = new();
        _ = text.Append(CultureInfo.InvariantCulture, $"{datagram.Length} bytes");
        ReadOnlySpan<byte> rest = datagram;

        // A DTLS 1.3 ciphertext record starts with 001 (RFC 9147 section 4) and tells no more.
        while (rest.Length >= RecordHeader && (rest[0] & 0xE0) != 0x20)
        {
            int length = BinaryPrimitives.ReadUInt16BigEndian(rest[11..]);
            _ = text.Append(
                CultureInfo.InvariantCulture,
                $" [type {rest[0]} epoch {BinaryPrimitives.ReadUInt16BigEndian(rest[3..])} record {rest[10]} length {length}"
            );
            if (rest[0] == Handshake && rest.Length >= RecordHeader + HandshakeHeader)
            {
                ReadOnlySpan<byte> message = rest[RecordHeader..];
                _ = text.Append(
                    CultureInfo.InvariantCulture,
                    $" message {message[0]} number {BinaryPrimitives.ReadUInt16BigEndian(message[4..])} offset {UInt24(message[6..])} of {UInt24(message[1..])}"
                );
            }

            _ = text.Append(']');
            rest = rest[Math.Min(RecordHeader + length, rest.Length)..];
        }

        if (!rest.IsEmpty)
        {
            _ = text.Append(
                CultureInfo.InvariantCulture,
                $" [{rest.Length} more from 0x{rest[0]:X2}]"
            );
        }

        return text.ToString();
    }

    private static int UInt24(ReadOnlySpan<byte> bytes) =>
        (bytes[0] << 16) | (bytes[1] << 8) | bytes[2];
}
