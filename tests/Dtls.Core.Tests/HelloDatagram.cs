using System.Buffers.Binary;
using Dtls.Core.Handshake;
using Dtls.Core.Wire;

namespace Dtls.Core.Tests;

// Reads and rewrites the hellos of a handshake on their way: datagrams that start with an unencrypted record holding
// one whole handshake message.
internal static class HelloDatagram
{
    private const int RecordHeader = 13;
    private const int MessageHeader = 12;
    private const int Headers = RecordHeader + MessageHeader;
    private const byte HandshakeRecord = 22;

    public static bool TryRead(byte[] datagram, HandshakeType type, out ReadOnlySpan<byte> body)
    {
        body = default;
        if (
            datagram.Length < Headers
            || datagram[0] != HandshakeRecord
            || BinaryPrimitives.ReadUInt16BigEndian(datagram.AsSpan(3)) != 0
        )
        {
            return false;
        }

        ReadOnlySpan<byte> record = datagram.AsSpan(RecordHeader);
        if (
            !HandshakeFragment.TryReadNext(ref record, out HandshakeFragment fragment)
            || fragment.Type != type
            || !fragment.IsWhole
        )
        {
            return false;
        }

        body = datagram.AsSpan(Headers, fragment.Body.Length);
        return true;
    }

    // A ClientHello changed as an attacker on the path would change it; any other datagram as it is.
    public static byte[] Rewrite(byte[] datagram, Func<ClientHello, ClientHello> change)
    {
        if (!TryRead(datagram, HandshakeType.ClientHello, out ReadOnlySpan<byte> body))
        {
            return datagram;
        }

        WireWriter writer = new();
        change(ClientHello.Decode(body)).Encode(writer);
        ReadOnlySpan<byte> changed = writer.Written;

        // The record's type, version and number and the message's type stay; the lengths are the new body's.
        byte[] rewritten = new byte[Headers + changed.Length];
        datagram.AsSpan(0, Headers).CopyTo(rewritten);
        BinaryPrimitives.WriteUInt16BigEndian(
            rewritten.AsSpan(11),
            (ushort)(MessageHeader + changed.Length)
        );
        WriteUInt24(rewritten.AsSpan(14), changed.Length);
        WriteUInt24(rewritten.AsSpan(22), changed.Length);
        changed.CopyTo(rewritten.AsSpan(Headers));
        return rewritten;
    }

    private static void WriteUInt24(Span<byte> destination, int value)
    {
        destination[0] = (byte)(value >> 16);
        destination[1] = (byte)(value >> 8);
        destination[2] = (byte)value;
    }
}
