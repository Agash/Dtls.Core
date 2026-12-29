using System.Buffers.Binary;
using Dtls.Core.Wire;

namespace Dtls.Core.Handshake;

// A handshake message fragment as a record carries it (RFC 6347 section 4.2.2): type, total length,
// message_seq, and which bytes of the body this fragment holds. The body is a view of the record.
internal readonly ref struct HandshakeFragment(
    HandshakeType type,
    int length,
    ushort messageSeq,
    int offset,
    ReadOnlySpan<byte> body
)
{
    public const int HeaderSize = 12;

    public HandshakeType Type { get; } = type;

    public int Length { get; } = length;

    public ushort MessageSeq { get; } = messageSeq;

    public int Offset { get; } = offset;

    public ReadOnlySpan<byte> Body { get; } = body;

    // Whether this fragment is the whole message.
    public bool IsWhole => Offset == 0 && Body.Length == Length;

    // Reads the next fragment of a handshake record. A fragment that is truncated or runs past its
    // message ends the record: it is ignored with the rest of it, not treated as fatal, because
    // unencrypted handshake records are not authenticated and a forged one must not end the handshake.
    public static bool TryReadNext(ref ReadOnlySpan<byte> record, out HandshakeFragment fragment)
    {
        fragment = default;
        if (record.Length < HeaderSize)
        {
            return false;
        }

        int length = ReadUInt24(record[1..]);
        ushort sequence = BinaryPrimitives.ReadUInt16BigEndian(record[4..]);
        int offset = ReadUInt24(record[6..]);
        int count = ReadUInt24(record[9..]);
        if (count > record.Length - HeaderSize || offset + count > length)
        {
            return false;
        }

        fragment = new HandshakeFragment(
            (HandshakeType)record[0],
            length,
            sequence,
            offset,
            record.Slice(HeaderSize, count)
        );
        record = record[(HeaderSize + count)..];
        return true;
    }

    public static void WriteHeader(
        WireWriter writer,
        HandshakeType type,
        int length,
        ushort sequence,
        int offset,
        int count
    )
    {
        writer.WriteUInt8((byte)type);
        writer.WriteUInt24(length);
        writer.WriteUInt16(sequence);
        writer.WriteUInt24(offset);
        writer.WriteUInt24(count);
    }

    private static int ReadUInt24(ReadOnlySpan<byte> bytes) =>
        (bytes[0] << 16) | (bytes[1] << 8) | bytes[2];
}
