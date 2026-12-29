using Dtls.Core.Handshake;
using Dtls.Core.Records;
using Dtls.Core.Wire;
using Microsoft.Extensions.Logging;

namespace Dtls.Core.Protocol;

// Sends this side's handshake flights and sends them again until they are answered or acknowledged (RFC 6347 section
// 4.2.4, RFC 9147 section 5.8). One flight is out at a time: RFC 9147 section 8 allows no second KeyUpdate before the
// first is acknowledged, and what comes up after the handshake waits for the flight before it.
internal sealed class FlightSender(RecordWriter records, ProtocolSettings settings, ILogger logger)
{
    // RFC 9147 section 4.4 suggests two or three retransmissions before smaller records are tried.
    private const int TimeoutsAtFullSize = 2;

    private static readonly TimeSpan _maximumTimeout = TimeSpan.FromSeconds(60);

    private readonly WireWriter _scratch = new(512);
    private readonly Queue<(Func<Flight> Build, Action? Acknowledged)> _waiting = [];
    private Flight? _last;
    private Action? _acknowledged;
    private int _timeouts;
    private long _sentAt;
    private bool _sentAgain;

    // The largest datagram a flight is sent in, once full ones went unanswered. Only flights keep to it: a datagram
    // that was merely lost says nothing about the path the application's data takes.
    private int _sizeLimit = int.MaxValue;

    // The message_seq of the next handshake message.
    public ushort NextSequence { get; set; }

    // How long the flight that is out waits for its answer.
    public TimeSpan Timeout { get; private set; } = settings.InitialRetransmissionTimeout;

    public long Retransmissions { get; private set; }

    // The shortest time a flight sent once took to be answered; null while none has been. One sent again tells nothing,
    // as its answer may be to either (RFC 6298 section 3).
    public TimeSpan? RoundTrip { get; private set; }

    // When the flight that is out is sent again; long.MaxValue when none is.
    public long Deadline { get; private set; } = long.MaxValue;

    // A flight is out that has not been answered.
    public bool IsWaiting => Deadline != long.MaxValue;

    public HandshakeMessage Message(HandshakeType type, Action<WireWriter> encode)
    {
        // message_seq is 16 bits and must not repeat within the association (RFC 9147 section 5.2).
        if (NextSequence == ushort.MaxValue)
        {
            throw new DtlsException(
                DtlsAlert.InternalError,
                isRemote: false,
                "The handshake message sequence number is exhausted."
            );
        }

        return new HandshakeMessage(type, NextSequence++, Encode(encode));
    }

    // A message's body, encoded into the shared buffer.
    public byte[] Encode(Action<WireWriter> encode)
    {
        _scratch.Clear();
        encode(_scratch);
        return _scratch.ToArray();
    }

    // Sends a flight of the handshake and keeps it. One that expects an answer is sent again when none comes; the last
    // DTLS 1.2 flight only when the peer asks by retransmitting.
    public void Send(Flight flight, bool expectsAnswer)
    {
        _last = flight;
        _acknowledged = null;
        _timeouts = 0;
        _sentAt = settings.TimeProvider.GetTimestamp();
        _sentAgain = false;
        Transmit(flight);
        Timeout = settings.InitialRetransmissionTimeout;
        Deadline = expectsAnswer ? In(Timeout) : long.MaxValue;
    }

    // Sends a message without keeping it, as a server does before a client has proven its address.
    public void SendOnce(HandshakeMessage message)
    {
        Flight flight = new();
        flight.AddMessage(0, message);
        Transmit(flight);
    }

    // Sends a message after the handshake, once the flight that is out has been acknowledged. It is made when its turn
    // comes, as its epoch and message_seq are only known then.
    public void Queue(HandshakeType type, Action<WireWriter> encode, Action? acknowledged = null) =>
        Queue(
            () =>
            {
                Flight flight = new();
                flight.AddMessage(records.Epoch, Message(type, encode));
                return flight;
            },
            acknowledged
        );

    public void Queue(Func<Flight> build, Action? acknowledged)
    {
        _waiting.Enqueue((build, acknowledged));
        SendWaiting();
    }

    // The peer's next flight answers this one (RFC 9147 section 7.1).
    public void Answered()
    {
        if (IsWaiting && !_sentAgain)
        {
            TimeSpan took = settings.TimeProvider.GetElapsedTime(_sentAt);
            RoundTrip = RoundTrip is { } shortest && shortest < took ? shortest : took;
        }

        Deadline = long.MaxValue;
        Action? then = _acknowledged;
        _acknowledged = null;
        then?.Invoke();
        SendWaiting();
    }

    // The peer acknowledged records (RFC 9147 section 7.2): what they carried is not sent again, and what is still
    // missing goes at once.
    public void Acknowledge(IReadOnlyList<RecordNumber> acknowledged)
    {
        if (!IsWaiting || _last is not { } flight || !flight.Acknowledge(acknowledged))
        {
            return;
        }

        if (!flight.IsAcknowledged)
        {
            Resend();
            Deadline = In(Timeout);
            return;
        }

        Answered();
    }

    // The path refused a datagram as too large, and the size has been lowered: the flight that is out goes again in
    // fragments that fit (RFC 9147 section 4.4).
    public void SizeLowered()
    {
        if (IsWaiting)
        {
            Resend();
        }
    }

    // Sends the last flight again.
    public void Resend()
    {
        if (_last is not { } flight)
        {
            return;
        }

        _sentAgain = true;
        Retransmissions++;
        DtlsMetrics.Retransmissions.Add(1);
        Transmit(flight);
    }

    public void OnTimer(long now)
    {
        if (now < Deadline)
        {
            return;
        }

        // RFC 6347 section 4.2.4.1: the timer doubles on each retransmission, up to 60 seconds.
        Timeout = TimeSpan.FromTicks(Math.Min(Timeout.Ticks * 2, _maximumTimeout.Ticks));
        logger.Retransmitting(Timeout);
        if (++_timeouts > TimeoutsAtFullSize)
        {
            _sizeLimit = PathSizes.Below(Math.Min(_sizeLimit, records.Datagrams.MaximumSize));
        }

        Resend();
        Deadline = In(Timeout);
    }

    private void Transmit(Flight flight)
    {
        int size = records.Datagrams.MaximumSize;
        records.Datagrams.Resize(Math.Min(size, _sizeLimit));
        flight.Transmit(records, _scratch);
        records.Datagrams.Resize(size);
    }

    private void SendWaiting()
    {
        while (
            !IsWaiting && _waiting.TryDequeue(out (Func<Flight> Build, Action? Acknowledged) next)
        )
        {
            Send(next.Build(), expectsAnswer: true);
            _acknowledged = next.Acknowledged;
        }
    }

    private long In(TimeSpan span) => settings.TimeProvider.TimestampAfter(span);
}
