using System.Buffers.Binary;
using Dtls.Core.Handshake;
using Dtls.Core.Records;

namespace Dtls.Core.Listening;

// What a listener reads of a datagram to know whose it is, before anything in it is authenticated.
internal static class DatagramPeek
{
    private const int RecordHeader = 13;
    private const int RandomLength = 32;

    // Where a tls12_cid record's connection ID starts (RFC 9146 section 4): behind type, version, epoch and sequence.
    private const int ConnectionIdOffset12 = 11;

    // A handshake message's fragment offset, and where a ClientHello's random starts: behind the version.
    private const int FragmentOffset = 6;
    private const int RandomOffset = HandshakeFragment.HeaderSize + 2;

    // The connection ID the datagram's first record carries; empty when it carries none.
    public static ReadOnlySpan<byte> ConnectionId(ReadOnlySpan<byte> datagram, int length)
    {
        if (length == 0 || datagram.IsEmpty)
        {
            return [];
        }

        int offset;
        if (UnifiedHeader.Starts(datagram[0]))
        {
            if (!UnifiedHeader.TryRead(datagram[0], length, out _))
            {
                return [];
            }

            offset = 1;
        }
        else if (datagram[0] == (byte)ContentType.Tls12Cid)
        {
            offset = ConnectionIdOffset12;
        }
        else
        {
            return [];
        }

        return datagram.Length >= offset + length ? datagram.Slice(offset, length) : [];
    }

    // Whether the datagram starts with an unencrypted ClientHello or a part of one, and the client's random when it is
    // the first part.
    public static bool IsClientHello(ReadOnlySpan<byte> datagram, out ReadOnlySpan<byte> random)
    {
        random = [];
        if (
            datagram.Length < RecordHeader + HandshakeFragment.HeaderSize
            || datagram[0] != (byte)ContentType.Handshake
            || BinaryPrimitives.ReadUInt16BigEndian(datagram[3..]) != 0
            || datagram[RecordHeader] != (byte)HandshakeType.ClientHello
        )
        {
            return false;
        }

        ReadOnlySpan<byte> message = datagram[RecordHeader..];
        if (
            message.Slice(FragmentOffset, 3) is [0, 0, 0]
            && message.Length >= RandomOffset + RandomLength
        )
        {
            random = message.Slice(RandomOffset, RandomLength);
        }

        return true;
    }
}
