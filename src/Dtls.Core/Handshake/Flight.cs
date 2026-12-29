using Dtls.Core.Records;
using Dtls.Core.Wire;

namespace Dtls.Core.Handshake;

// One flight of this side's handshake (RFC 6347 section 4.2.4, RFC 9147 section 5.8): its messages, and in DTLS 1.2
// its ChangeCipherSpec, kept so it can be sent again. Every transmission is fragmented to what a datagram carries in
// the message's epoch and uses new record sequence numbers. In DTLS 1.3 the peer acknowledges records (RFC 9147
// section 7), and the parts of messages they carried are not sent again.
internal sealed class Flight
{
    private readonly List<Entry> _entries = [];

    // What each record of any transmission carried: a record counts as acknowledged whichever ACK names it (RFC 9147
    // section 7.2).
    private readonly Dictionary<RecordNumber, (Entry Entry, int Offset, int Count)> _sent = [];

    public bool IsAcknowledged => _entries.TrueForAll(static e => e.IsAcknowledged);

    public void AddMessage(ushort epoch, HandshakeMessage message) =>
        _entries.Add(new Entry(epoch, message));

    public void AddChangeCipherSpec(ushort epoch) => _entries.Add(new Entry(epoch, message: null));

    // Whether the records acknowledged something not acknowledged before.
    public bool Acknowledge(IEnumerable<RecordNumber> records)
    {
        bool any = false;
        foreach (RecordNumber record in records)
        {
            if (_sent.Remove(record, out (Entry Entry, int Offset, int Count) part))
            {
                part.Entry.Acknowledge(part.Offset, part.Count);
                any = true;
            }
        }

        return any;
    }

    public void Transmit(RecordWriter records, WireWriter scratch)
    {
        foreach (Entry entry in _entries)
        {
            if (entry.IsAcknowledged)
            {
                continue;
            }

            if (entry.Message is not { } message)
            {
                _ = records.Write(ContentType.ChangeCipherSpec, entry.Epoch, [1]);
                continue;
            }

            int room = records.MaximumPlaintext(entry.Epoch) - HandshakeFragment.HeaderSize;
            if (room <= 0)
            {
                throw new InvalidOperationException(
                    "The datagram limit leaves no room for a handshake fragment."
                );
            }

            int at = 0;
            do
            {
                (int offset, int count) = entry.NextGap(at);
                count = Math.Min(count, room);
                scratch.Clear();
                HandshakeFragment.WriteHeader(
                    scratch,
                    message.Type,
                    message.Body.Length,
                    message.MessageSeq,
                    offset,
                    count
                );
                scratch.WriteBytes(message.Body.AsSpan(offset, count));
                RecordNumber record = records.Write(
                    ContentType.Handshake,
                    entry.Epoch,
                    scratch.Written
                );
                _sent[record] = (entry, offset, count);
                at = offset + count;
            } while (entry.NextGap(at).Count > 0);
        }

        records.Datagrams.Flush();
    }

    // A message, or a ChangeCipherSpec, and what of it the peer has acknowledged.
    private sealed class Entry(ushort epoch, HandshakeMessage? message)
    {
        private readonly Coverage _acknowledged = new(
            message?.Type ?? default,
            message?.Body.Length ?? 0
        );

        public ushort Epoch { get; } = epoch;

        public HandshakeMessage? Message { get; } = message;

        public bool IsAcknowledged { get; private set; }

        public void Acknowledge(int offset, int count)
        {
            _acknowledged.Cover(offset, count);
            IsAcknowledged = _acknowledged.IsComplete;
        }

        public (int Offset, int Count) NextGap(int from) => _acknowledged.NextGap(from);
    }
}
