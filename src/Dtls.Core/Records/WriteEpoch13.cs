namespace Dtls.Core.Records;

// A protected DTLS 1.3 epoch: DTLSInnerPlaintext (content and type) sealed behind a unified header whose sequence
// number is then masked. The additional data is the header, connection ID included, with the sequence number in the
// clear (RFC 9147 section 4).
internal sealed class WriteEpoch13(ushort epoch, RecordCipher13 cipher) : WriteEpoch(epoch)
{
    public override bool IsProtected => true;

    public override int Overhead(int connectionIdLength) =>
        UnifiedHeader.ForSending(Epoch, connectionIdLength).Size + 1 + cipher.TagLength;

    public override bool HidesType(int connectionIdLength) => true;

    public override int Write(
        ContentType type,
        ulong sequence,
        ReadOnlySpan<byte> connectionId,
        ReadOnlySpan<byte> payload,
        Span<byte> record
    )
    {
        UnifiedHeader header = UnifiedHeader.ForSending(Epoch, connectionId.Length);
        header.Write(record, connectionId, sequence, payload.Length + 1 + cipher.TagLength);
        Span<byte> body = record[header.Size..];
        payload.CopyTo(body);
        body[payload.Length] = (byte)type;
        int length = cipher.Seal(sequence, record[..header.Size], body, payload.Length + 1);
        Span<byte> mask = stackalloc byte[2];
        cipher.Mask(body[..UnifiedHeader.MaskSource], mask);
        header.Mask(record, mask);
        return header.Size + length;
    }

    public override void Dispose()
    {
        cipher.Dispose();
        base.Dispose();
    }
}
