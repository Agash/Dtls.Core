namespace Dtls.Core.Records;

// A protected DTLS 1.2 epoch. With a connection ID its records are tls12_cid ones, with the real type inside the
// encryption (RFC 9146 section 4).
internal sealed class WriteEpoch12(ushort epoch, RecordCipher cipher) : WriteEpoch(epoch)
{
    public override bool IsProtected => true;

    public override int Overhead(int connectionIdLength) =>
        RecordHeader.Size + cipher.Overhead + (connectionIdLength > 0 ? connectionIdLength + 1 : 0);

    public override bool HidesType(int connectionIdLength) => connectionIdLength > 0;

    public override int Write(
        ContentType type,
        ulong sequence,
        ReadOnlySpan<byte> connectionId,
        ReadOnlySpan<byte> payload,
        Span<byte> record
    )
    {
        RecordNumber number = new(Epoch, sequence);
        int headerSize = RecordHeader.Size + connectionId.Length;
        Span<byte> fragment = record[headerSize..];
        int length;
        if (connectionId.IsEmpty)
        {
            length = cipher.Seal(number, type, payload, fragment);
        }
        else
        {
            Span<byte> inner = fragment.Slice(cipher.PlaintextOffset, payload.Length + 1);
            payload.CopyTo(inner);
            inner[^1] = (byte)type;
            Span<byte> additional =
                stackalloc byte[RecordHeader.AdditionalDataLength(connectionId.Length)];
            RecordHeader.WriteAdditionalData(number, connectionId, inner.Length, additional);
            length = cipher.Seal(number, additional, inner, fragment);
            type = ContentType.Tls12Cid;
        }

        new RecordHeader(type, ProtocolVersion.Dtls12, number, length).Write(record, connectionId);
        return headerSize + length;
    }

    public override void Dispose()
    {
        cipher.Dispose();
        base.Dispose();
    }
}
