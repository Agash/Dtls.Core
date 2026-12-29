using System.Globalization;

namespace Dtls.Core.Records;

// The records this side sends: protected with their epoch's keys, carrying the peer's connection ID once agreed, and
// packed into datagrams of at most the path's size. Nothing here allocates for a record.
//
// An epoch stays usable after the next one is installed because a retransmitted flight can span the change: the
// client's last DTLS 1.2 flight is epoch 0 up to its ChangeCipherSpec and epoch 1 after it.
internal sealed class RecordWriter(int maximumDatagram) : IDisposable
{
    // The largest plaintext of a protected record (RFC 8449 section 4): 2^14 in DTLS 1.2, one more with DTLS 1.3's
    // inner content type.
    public const int ProtocolRecordLimit = 1 << 14;

    // Epochs up to here belong to the handshake and are kept; later ones are retired as they are replaced.
    private const ushort LastHandshakeEpoch = 3;

    private readonly List<WriteEpoch> _epochs = [new PlainWriteEpoch()];
    private byte[] _connectionId = [];

    public DatagramBuilder Datagrams { get; } = new(maximumDatagram);

    // The most plaintext, inner content type included, the peer takes in a protected record (RFC 8449 section 4).
    public int PeerRecordLimit { get; set; } = ProtocolRecordLimit + 1;

    // The connection ID the peer chose to receive, which protected records carry; empty for none.
    public ReadOnlySpan<byte> ConnectionId => _connectionId;

    public ushort Epoch => Current.Epoch;

    // Records protected under the current keys.
    public ulong WrittenUnderCurrentKeys => Current.NextSequence;

    private WriteEpoch Current => _epochs[^1];

    // Epochs never wrap (RFC 6347 section 4.1, RFC 9147 section 4.2.1). They are counted in 16 bits, the width
    // DTLS 1.2 records carry, which allows 65,532 DTLS 1.3 key updates: a new association is needed after that.
    public static ushort NextEpoch(ushort epoch) =>
        epoch < ushort.MaxValue
            ? (ushort)(epoch + 1)
            : throw new DtlsException(
                DtlsAlert.InternalError,
                isRemote: false,
                "The epoch is exhausted: the association must be replaced."
            );

    public void UseConnectionId(byte[] connectionId)
    {
        Datagrams.Flush();
        _connectionId = connectionId;
    }

    // DTLS 1.2: the next epoch's keys.
    public void Install(RecordCipher cipher) =>
        _epochs.Add(new WriteEpoch12(NextEpoch(Epoch), cipher));

    // DTLS 1.3: an epoch's keys. Nothing is sent any more in epochs from two updates back.
    public void Install(ushort epoch, RecordCipher13 cipher)
    {
        _epochs.Add(new WriteEpoch13(epoch, cipher));
        for (int i = _epochs.Count - 1; i >= 0; i--)
        {
            if (_epochs[i].Epoch > LastHandshakeEpoch && _epochs[i].Epoch + 2 <= epoch)
            {
                _epochs[i].Dispose();
                _epochs.RemoveAt(i);
            }
        }
    }

    // Makes the epoch's next record use at least this sequence number.
    public void AdvanceSequence(ushort epoch, ulong sequence) => Find(epoch).AdvanceTo(sequence);

    // The most a record in an epoch can carry: what the datagram limit leaves after the protection, and for a
    // protected record no more than the peer's record size limit.
    public int MaximumPlaintext(ushort epoch)
    {
        WriteEpoch state = Find(epoch);
        int fits = Datagrams.MaximumSize - state.Overhead(_connectionId.Length);
        return state.IsProtected ? Math.Min(fits, PeerLimit(state)) : fits;
    }

    // The size of a record under the current keys with this much plaintext.
    public int SizeOf(int plaintext) => Current.Overhead(_connectionId.Length) + plaintext;

    // Writes a record into the datagram being built, sending that datagram first when the record does not fit behind
    // what it holds. Returns the record's number.
    public RecordNumber Write(ContentType type, ushort epoch, ReadOnlySpan<byte> payload)
    {
        WriteEpoch state = Find(epoch);
        if (state.IsProtected && payload.Length > PeerLimit(state))
        {
            throw new InvalidOperationException(
                string.Create(
                    CultureInfo.InvariantCulture,
                    $"A {payload.Length}-byte record exceeds the peer's {PeerRecordLimit}-byte record size limit."
                )
            );
        }

        Span<byte> record = Datagrams.Reserve(
            state.Overhead(_connectionId.Length) + payload.Length
        );
        ulong sequence = state.TakeSequence();
        Datagrams.Commit(state.Write(type, sequence, _connectionId, payload, record));
        return new RecordNumber(epoch, sequence);
    }

    public void Dispose()
    {
        foreach (WriteEpoch epoch in _epochs)
        {
            epoch.Dispose();
        }

        Datagrams.Dispose();
    }

    private int PeerLimit(WriteEpoch epoch) =>
        epoch.HidesType(_connectionId.Length) ? PeerRecordLimit - 1 : PeerRecordLimit;

    private WriteEpoch Find(ushort epoch) =>
        _epochs.FindLast(e => e.Epoch == epoch)
        ?? throw new InvalidOperationException($"Epoch {epoch} has no write keys.");
}
