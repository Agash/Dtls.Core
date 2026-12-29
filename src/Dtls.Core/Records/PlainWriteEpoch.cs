namespace Dtls.Core.Records;

// Epoch 0: records in the clear.
internal sealed class PlainWriteEpoch() : WriteEpoch(0)
{
    public override bool IsProtected => false;

    public override int Overhead(int connectionIdLength) => RecordHeader.Size;

    public override bool HidesType(int connectionIdLength) => false;

    public override int Write(
        ContentType type,
        ulong sequence,
        ReadOnlySpan<byte> connectionId,
        ReadOnlySpan<byte> payload,
        Span<byte> record
    )
    {
        new RecordHeader(
            type,
            ProtocolVersion.Dtls12,
            new RecordNumber(Epoch, sequence),
            payload.Length
        ).Write(record, []);
        payload.CopyTo(record[RecordHeader.Size..]);
        return RecordHeader.Size + payload.Length;
    }
}
