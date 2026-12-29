using System.Buffers.Binary;
using System.Runtime.InteropServices;

namespace Dtls.Core.Records;

// The header of an unprotected record and of every DTLS 1.2 record (RFC 6347 section 4.1): type, version, epoch,
// 48-bit sequence number and length. A tls12_cid record has the connection ID before the length (RFC 9146
// section 4).
[StructLayout(LayoutKind.Auto)]
internal readonly record struct RecordHeader(
    ContentType Type,
    ushort Version,
    RecordNumber Number,
    int Length
)
{
    public const int Size = 13;

    // The largest record fragment DTLS allows (RFC 6347 section 4.1): 2^14 plus expansion.
    public const int MaximumFragment = (1 << 14) + 2048;

    private const int ConnectionIdAt = 11;

    // RFC 9146 section 5: the bytes of the additional data besides the connection ID.
    private const int AdditionalDataFixed = 23;

    // Reads the header at the start of the bytes; false when they are too few for it.
    public static bool TryRead(
        ReadOnlySpan<byte> bytes,
        int connectionIdLength,
        out RecordHeader header
    )
    {
        if (bytes.Length < Size + connectionIdLength)
        {
            header = default;
            return false;
        }

        ulong sequence =
            ((ulong)BinaryPrimitives.ReadUInt16BigEndian(bytes[5..]) << 32)
            | BinaryPrimitives.ReadUInt32BigEndian(bytes[7..]);
        header = new RecordHeader(
            (ContentType)bytes[0],
            BinaryPrimitives.ReadUInt16BigEndian(bytes[1..]),
            new RecordNumber(BinaryPrimitives.ReadUInt16BigEndian(bytes[3..]), sequence),
            BinaryPrimitives.ReadUInt16BigEndian(bytes[(ConnectionIdAt + connectionIdLength)..])
        );
        return true;
    }

    public static ReadOnlySpan<byte> ConnectionId(ReadOnlySpan<byte> record, int length) =>
        record.Slice(ConnectionIdAt, length);

    public static int AdditionalDataLength(int connectionIdLength) =>
        AdditionalDataFixed + connectionIdLength;

    // The additional data of a tls12_cid record: seq_num_placeholder, tls12_cid, cid_length, tls12_cid, version,
    // epoch, sequence_number, cid and length_of_DTLSInnerPlaintext (RFC 9146 section 5.3).
    public static void WriteAdditionalData(
        RecordNumber number,
        ReadOnlySpan<byte> connectionId,
        int innerLength,
        Span<byte> destination
    )
    {
        destination[..8].Fill(0xFF);
        destination[8] = (byte)ContentType.Tls12Cid;
        destination[9] = (byte)connectionId.Length;
        destination[10] = (byte)ContentType.Tls12Cid;
        BinaryPrimitives.WriteUInt16BigEndian(destination[11..], ProtocolVersion.Dtls12);
        BinaryPrimitives.WriteUInt64BigEndian(destination[13..], number.Combined);
        connectionId.CopyTo(destination[21..]);
        BinaryPrimitives.WriteUInt16BigEndian(
            destination[(21 + connectionId.Length)..],
            (ushort)innerLength
        );
    }

    public void Write(Span<byte> destination, ReadOnlySpan<byte> connectionId)
    {
        destination[0] = (byte)Type;
        BinaryPrimitives.WriteUInt16BigEndian(destination[1..], Version);
        BinaryPrimitives.WriteUInt64BigEndian(destination[3..], Number.Combined);
        connectionId.CopyTo(destination[ConnectionIdAt..]);
        BinaryPrimitives.WriteUInt16BigEndian(
            destination[(ConnectionIdAt + connectionId.Length)..],
            (ushort)Length
        );
    }
}
