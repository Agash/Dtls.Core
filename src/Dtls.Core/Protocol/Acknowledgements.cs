using Dtls.Core.Handshake;
using Dtls.Core.Records;
using Microsoft.Extensions.Logging;

namespace Dtls.Core.Protocol;

// The DTLS 1.3 handshake records received, and when to acknowledge them (RFC 9147 section 7). A flight that arrives
// whole and in order is answered by the next one instead.
internal sealed class Acknowledgements(
    RecordWriter records,
    HandshakeReassembler reassembler,
    TimeProvider time,
    ILogger logger
)
{
    // The record numbers kept: far more than a flight has records.
    private const int Maximum = 64;

    private readonly List<RecordNumber> _received = [];

    // When to acknowledge a flight that has arrived only in part.
    public long Deadline { get; private set; } = long.MaxValue;

    public void Add(RecordNumber record)
    {
        if (_received.Contains(record))
        {
            return;
        }

        if (_received.Count == Maximum)
        {
            _received.RemoveAt(0);
        }

        _received.Add(record);
    }

    // This side's flight answers what was received.
    public void Clear()
    {
        _received.Clear();
        Deadline = long.MaxValue;
    }

    // RFC 9147 section 7.1: a flight that arrives out of order is acknowledged at once, and one that arrives in part a
    // quarter of the retransmission timeout after its first record, so the peer resends only what is missing.
    public void AcknowledgeDisruption(TimeSpan retransmissionTimeout)
    {
        if (reassembler.TakeOutOfOrder())
        {
            logger.OutOfOrderAcknowledged();
            Send();
        }

        if (!reassembler.HasPartial)
        {
            Deadline = long.MaxValue;
        }
        else if (Deadline == long.MaxValue)
        {
            Deadline = time.TimestampAfter(retransmissionTimeout / 4);
        }
    }

    public void OnTimer(long now)
    {
        if (now >= Deadline)
        {
            Deadline = long.MaxValue;
            logger.PartialFlightAcknowledged();
            Send();
        }
    }

    // Acknowledges as many of the records as one ACK holds, the most recent first.
    public void Send()
    {
        if (_received.Count == 0)
        {
            return;
        }

        int room = (records.MaximumPlaintext(records.Epoch) - 2) / AckMessage.EntrySize;
        List<RecordNumber> acknowledged = _received.Count <= room ? _received : _received[^room..];
        _ = records.Write(ContentType.Ack, records.Epoch, AckMessage.Encode(acknowledged));
        records.Datagrams.Flush();
    }
}
