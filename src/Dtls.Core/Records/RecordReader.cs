namespace Dtls.Core.Records;

// The records the peer sends, opened in place in the received datagram and handed on as spans. What does not parse,
// authenticate, belong to a readable epoch or is a replay is dropped silently (RFC 6347 section 4.1.2.7, RFC 9147
// section 4.5.2) and counted: whoever can inject datagrams must not be able to end the connection that way.
//
// Once connection IDs are agreed every protected record carries this side's, and one without it is dropped. Earlier
// epochs stay readable so a peer's retransmission of a flight from before the switch is still recognised.
internal sealed class RecordReader : IDisposable
{
    private const ushort LastHandshakeEpoch = 3;

    private readonly List<ReadEpoch> _epochs = [new(0, cipher: null, cipher13: null)];

    // Every connection ID given to the peer and still accepted. They share one length, which is how a record's is
    // delimited (RFC 9147 section 9).
    private readonly List<byte[]> _connectionIds = [];
    private RecordNumber _newest;

    public ushort Epoch => Current.Epoch;

    // Records dropped because they failed to parse or authenticate, or were replays.
    public long Dropped { get; private set; }

    // Protected records that failed to authenticate, in any epoch.
    public long AuthenticationFailures { get; private set; }

    public long FailedUnderCurrentKeys => Current.AuthenticationFailures;

    // How many records may fail under the current keys. Past it an attacker's chance of a forgery is no longer
    // negligible, and the connection must end (RFC 9147 section 4.5.3).
    public long IntegrityLimit => LimitOf(Current);

    // A lower limit than the AEAD's.
    public long? LowerIntegrityLimit { get; init; }

    public bool IntegrityLimitReached { get; private set; }

    // Whether the last datagram held a protected record newer than any before it, which RFC 9146 section 6 asks for
    // before a peer is followed to a new address.
    public bool AdvancedNewest { get; private set; }

    private ReadEpoch Current => _epochs[^1];

    private int ConnectionIdLength => _connectionIds is [{ } first, ..] ? first.Length : 0;

    // DTLS 1.2: the next epoch's keys.
    public void Install(RecordCipher cipher)
    {
        _epochs.Add(new ReadEpoch(RecordWriter.NextEpoch(Epoch), cipher, cipher13: null));
        if (_epochs.Count > 2)
        {
            Remove(0);
        }
    }

    // DTLS 1.3: an epoch's keys.
    public void Install(ushort epoch, RecordCipher13 cipher)
    {
        _epochs.Add(new ReadEpoch(epoch, cipher: null, cipher));
        for (int i = _epochs.Count - 1; i >= 0; i--)
        {
            if (_epochs[i].Epoch > LastHandshakeEpoch && _epochs[i].Epoch + 2 <= epoch)
            {
                Remove(i);
            }
        }
    }

    // The connection ID the peer puts in its protected records; empty for none.
    public void UseConnectionId(byte[] connectionId)
    {
        _connectionIds.Clear();
        _connectionIds.Add(connectionId);
    }

    // DTLS 1.3: another one the peer may use, of the same length.
    public void AcceptConnectionId(byte[] connectionId)
    {
        ArgumentOutOfRangeException.ThrowIfNotEqual(connectionId.Length, ConnectionIdLength);
        _connectionIds.Add(connectionId);
    }

    // Opens the records of a datagram in place and hands each to the handler.
    public void Read<THandler>(Span<byte> datagram, ref THandler handler)
        where THandler : IRecordHandler, allows ref struct
    {
        AdvancedNewest = false;
        int at = 0;
        while (at < datagram.Length)
        {
            int next = (ContentType)datagram[at] switch
            {
                _ when UnifiedHeader.Starts(datagram[at]) => ReadUnified(datagram, at, ref handler),
                ContentType.Tls12Cid => ReadWithConnectionId(datagram, at, ref handler),
                _ => ReadPlainHeader(datagram, at, ref handler),
            };
            if (next < 0)
            {
                // Nothing after a record that cannot be delimited can be found.
                Dropped++;
                return;
            }

            at = next;
        }
    }

    public void Dispose()
    {
        foreach (ReadEpoch epoch in _epochs)
        {
            epoch.Dispose();
        }
    }

    // A record with the 13-byte header; returns where the next record starts, or -1.
    private int ReadPlainHeader<THandler>(Span<byte> datagram, int at, ref THandler handler)
        where THandler : IRecordHandler, allows ref struct
    {
        int bodyAt = at + RecordHeader.Size;
        if (
            !RecordHeader.TryRead(datagram[at..], 0, out RecordHeader header)
            || header.Length > datagram.Length - bodyAt
            || header.Length > RecordHeader.MaximumFragment
        )
        {
            return -1;
        }

        Span<byte> fragment = datagram.Slice(bodyAt, header.Length);
        int length = Open(header, fragment, out int offset);
        if (length < 0)
        {
            Dropped++;
        }
        else
        {
            handler.OnRecord(
                header.Type,
                header.Number,
                fragment.Slice(offset, length),
                bodyAt + offset
            );
        }

        return bodyAt + header.Length;
    }

    // Opens a record in place; returns the payload's length, or -1 to drop it.
    private int Open(RecordHeader header, Span<byte> fragment, out int offset)
    {
        offset = 0;
        if (
            !Enum.IsDefined(header.Type)
            || header.Version is not (ProtocolVersion.Dtls12 or ProtocolVersion.Dtls10)
            || Find(header.Number.Epoch) is not { Cipher13: null } epoch
        )
        {
            return -1;
        }

        if (epoch.Cipher is not { } cipher)
        {
            // An unprotected record proves nothing about its sequence number, so it is not checked for replay:
            // duplicate handshake messages are recognised by their message_seq.
            return fragment.Length;
        }

        // A protected record must carry this side's connection ID once one was agreed (RFC 9146 section 3).
        if (ConnectionIdLength > 0 || !epoch.IsFresh(header.Number.Sequence))
        {
            return -1;
        }

        int length = cipher.Open(header.Number, header.Type, fragment, out offset);
        return Settle(epoch, header.Number.Sequence, length);
    }

    // A tls12_cid record (RFC 9146 section 4); returns where the next record starts, or -1 when it cannot be
    // delimited: without an agreed connection ID its length is unknown.
    private int ReadWithConnectionId<THandler>(Span<byte> datagram, int at, ref THandler handler)
        where THandler : IRecordHandler, allows ref struct
    {
        int idLength = ConnectionIdLength;
        int bodyAt = at + RecordHeader.Size + idLength;
        if (
            idLength == 0
            || !RecordHeader.TryRead(datagram[at..], idLength, out RecordHeader header)
            || header.Length > datagram.Length - bodyAt
            || header.Length > RecordHeader.MaximumFragment
        )
        {
            return -1;
        }

        int next = bodyAt + header.Length;
        ReadOnlySpan<byte> connectionId = RecordHeader.ConnectionId(datagram[at..], idLength);
        ReadEpoch? epoch = Find(header.Number.Epoch);
        if (
            !IsOwnConnectionId(connectionId)
            || header.Version != ProtocolVersion.Dtls12
            || epoch?.Cipher is not { } cipher
            || !epoch.IsFresh(header.Number.Sequence)
        )
        {
            Dropped++;
            return next;
        }

        Span<byte> fragment = datagram.Slice(bodyAt, header.Length);
        Span<byte> additional = stackalloc byte[RecordHeader.AdditionalDataLength(idLength)];
        RecordHeader.WriteAdditionalData(
            header.Number,
            connectionId,
            header.Length - cipher.Overhead,
            additional
        );
        int opened = cipher.Open(header.Number, additional, fragment, out int offset);
        if (Settle(epoch, header.Number.Sequence, opened) < 0)
        {
            Dropped++;
            return next;
        }

        Deliver(header.Number, fragment.Slice(offset, opened), bodyAt + offset, ref handler);
        return next;
    }

    // A record with a unified header (RFC 9147 section 4); returns where the next record starts, or -1.
    private int ReadUnified<THandler>(Span<byte> datagram, int at, ref THandler handler)
        where THandler : IRecordHandler, allows ref struct
    {
        Span<byte> record = datagram[at..];
        if (
            !UnifiedHeader.TryRead(record[0], ConnectionIdLength, out UnifiedHeader header)
            || record.Length < header.Size
            || !IsOwnConnectionId(header.ConnectionId(record))
        )
        {
            return -1;
        }

        int length = header.BodyLength(record);
        if (length > record.Length - header.Size)
        {
            return -1;
        }

        int bodyAt = at + header.Size;
        int next = bodyAt + length;
        Span<byte> body = datagram.Slice(bodyAt, length);
        ReadEpoch? epoch = _epochs.FindLast(e =>
            e.Cipher13 is not null && UnifiedHeader.EpochBitsOf(e.Epoch) == header.EpochBits
        );
        if (epoch?.Cipher13 is not { } cipher || body.Length < UnifiedHeader.MaskSource)
        {
            Dropped++;
            return next;
        }

        Span<byte> mask = stackalloc byte[2];
        cipher.Mask(body[..UnifiedHeader.MaskSource], mask);
        header.Mask(record, mask);
        ulong sequence = header.Sequence(record, epoch.NextExpected);
        int opened = epoch.IsFresh(sequence)
            ? Settle(epoch, sequence, cipher.Open(sequence, record[..header.Size], body))
            : -1;
        if (opened < 0)
        {
            Dropped++;
            return next;
        }

        Deliver(new RecordNumber(epoch.Epoch, sequence), body[..opened], bodyAt, ref handler);
        return next;
    }

    // Hands on a record whose type is inside the encryption: the last byte that is not zero, before the padding.
    private void Deliver<THandler>(
        RecordNumber number,
        ReadOnlySpan<byte> inner,
        int offset,
        ref THandler handler
    )
        where THandler : IRecordHandler, allows ref struct
    {
        int typeAt = inner.LastIndexOfAnyExcept((byte)0);
        if (typeAt < 0)
        {
            Dropped++;
            return;
        }

        handler.OnRecord((ContentType)inner[typeAt], number, inner[..typeAt], offset);
    }

    // Counts a record that failed to authenticate, or takes one that did into the replay window.
    private int Settle(ReadEpoch epoch, ulong sequence, int opened)
    {
        if (opened < 0)
        {
            AuthenticationFailures++;
            epoch.CountFailure();
            IntegrityLimitReached |= epoch.AuthenticationFailures >= LimitOf(epoch);
            return opened;
        }

        epoch.MarkSeen(sequence);
        RecordNumber number = new(epoch.Epoch, sequence);
        if (number > _newest)
        {
            _newest = number;
            AdvancedNewest = true;
        }

        return opened;
    }

    private long LimitOf(ReadEpoch epoch) => LowerIntegrityLimit ?? epoch.IntegrityLimit;

    private bool IsOwnConnectionId(ReadOnlySpan<byte> connectionId)
    {
        if (connectionId.IsEmpty)
        {
            return ConnectionIdLength == 0;
        }

        foreach (byte[] accepted in _connectionIds)
        {
            if (connectionId.SequenceEqual(accepted))
            {
                return true;
            }
        }

        return false;
    }

    private ReadEpoch? Find(ushort epoch) => _epochs.FindLast(e => e.Epoch == epoch);

    private void Remove(int index)
    {
        _epochs[index].Dispose();
        _epochs.RemoveAt(index);
    }
}
