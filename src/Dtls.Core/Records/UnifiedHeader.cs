using System.Buffers.Binary;

namespace Dtls.Core.Records;

// The header of a protected DTLS 1.3 record (RFC 9147 section 4): fixed bits 001, whether a connection ID, a 16-bit
// sequence number and a length are present, and the epoch's low two bits.
internal readonly record struct UnifiedHeader(
    int ConnectionIdLength,
    int SequenceLength,
    bool HasLength,
    int EpochBits
)
{
    // The bytes of ciphertext the sequence number's mask is made from (RFC 9147 section 4.2.3).
    public const int MaskSource = 16;

    private const byte FixedBits = 0x20;
    private const byte ConnectionIdBit = 0x10;
    private const byte LongSequenceBit = 0x08;
    private const byte LengthBit = 0x04;
    private const int EpochMask = 0x03;

    public int Size => 1 + ConnectionIdLength + SequenceLength + (HasLength ? 2 : 0);

    public static bool Starts(byte first) => (first & 0xE0) == FixedBits;

    public static int EpochBitsOf(ushort epoch) => epoch & EpochMask;

    // What this side sends: a 16-bit sequence number and a length, so records can share a datagram.
    public static UnifiedHeader ForSending(ushort epoch, int connectionIdLength) =>
        new(connectionIdLength, 2, HasLength: true, EpochBitsOf(epoch));

    // Reads what the first byte says; false when it does not match the connection IDs agreed. A connection ID that
    // was not agreed cannot be delimited, and one that was agreed must be there (RFC 9147 section 4).
    public static bool TryRead(byte first, int connectionIdLength, out UnifiedHeader header)
    {
        header = new UnifiedHeader(
            connectionIdLength,
            (first & LongSequenceBit) != 0 ? 2 : 1,
            (first & LengthBit) != 0,
            first & EpochMask
        );
        return (first & ConnectionIdBit) != 0 == (connectionIdLength > 0);
    }

    public ReadOnlySpan<byte> ConnectionId(ReadOnlySpan<byte> record) =>
        record.Slice(1, ConnectionIdLength);

    // The body's length: the header's, or what is left of the datagram.
    public int BodyLength(ReadOnlySpan<byte> record) =>
        HasLength
            ? BinaryPrimitives.ReadUInt16BigEndian(record[(Size - 2)..])
            : record.Length - Size;

    public void Write(
        Span<byte> record,
        ReadOnlySpan<byte> connectionId,
        ulong sequence,
        int bodyLength
    )
    {
        record[0] = (byte)(
            FixedBits
            | (ConnectionIdLength > 0 ? ConnectionIdBit : 0)
            | LongSequenceBit
            | LengthBit
            | EpochBits
        );
        connectionId.CopyTo(record[1..]);
        BinaryPrimitives.WriteUInt16BigEndian(record[(1 + ConnectionIdLength)..], (ushort)sequence);
        BinaryPrimitives.WriteUInt16BigEndian(record[(Size - 2)..], (ushort)bodyLength);
    }

    // Masks or unmasks the sequence number in place; both are the same operation.
    public void Mask(Span<byte> record, ReadOnlySpan<byte> mask)
    {
        Span<byte> sequence = record.Slice(1 + ConnectionIdLength, SequenceLength);
        for (int i = 0; i < sequence.Length; i++)
        {
            sequence[i] ^= mask[i];
        }
    }

    // The full sequence number closest to the one expected whose low bits are those in the header (RFC 9147
    // section 4.2.2).
    public ulong Sequence(ReadOnlySpan<byte> record, ulong expected)
    {
        ReadOnlySpan<byte> sequence = record.Slice(1 + ConnectionIdLength, SequenceLength);
        ulong low =
            SequenceLength == 2 ? BinaryPrimitives.ReadUInt16BigEndian(sequence) : sequence[0];
        return Reconstruct(expected, low, 8 * SequenceLength);
    }

    internal static ulong Reconstruct(ulong expected, ulong low, int bits)
    {
        ulong range = 1UL << bits;
        ulong candidate = (expected & ~(range - 1)) | low;
        if (candidate > expected + (range / 2) && candidate >= range)
        {
            candidate -= range;
        }
        else if (candidate + (range / 2) < expected)
        {
            candidate += range;
        }

        return candidate;
    }
}
