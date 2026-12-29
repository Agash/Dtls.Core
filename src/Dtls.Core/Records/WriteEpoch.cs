namespace Dtls.Core.Records;

// What one epoch does to the records sent in it.
internal abstract class WriteEpoch(ushort epoch) : IDisposable
{
    // The sequence number is 48 bits; a connection that would wrap it must end (RFC 6347 section 4.1).
    private const ulong SequenceLimit = (1UL << 48) - 1;

    public ushort Epoch { get; } = epoch;

    // Also how many records the epoch's keys have protected.
    public ulong NextSequence { get; private set; }

    public abstract bool IsProtected { get; }

    // The bytes a record has besides its payload, header included.
    public abstract int Overhead(int connectionIdLength);

    // Whether the content type travels inside the encryption, where it counts towards the peer's record size
    // limit (RFC 8449 section 4).
    public abstract bool HidesType(int connectionIdLength);

    // Writes a record of the payload's size plus the overhead; returns its length.
    public abstract int Write(
        ContentType type,
        ulong sequence,
        ReadOnlySpan<byte> connectionId,
        ReadOnlySpan<byte> payload,
        Span<byte> record
    );

    public ulong TakeSequence() =>
        NextSequence <= SequenceLimit
            ? NextSequence++
            : throw new DtlsException(
                DtlsAlert.InternalError,
                isRemote: false,
                "The epoch's 48-bit sequence number is exhausted."
            );

    // The next record uses at least this sequence number.
    public void AdvanceTo(ulong sequence) => NextSequence = Math.Max(NextSequence, sequence);

    public virtual void Dispose() { }
}
