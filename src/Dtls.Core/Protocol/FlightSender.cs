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
    private static readonly TimeSpan s_maximumTimeout = TimeSpan.FromSeconds(60);

    private readonly WireWriter _scratch = new(512);
    private readonly Queue<(Func<Flight> Build, Action? Acknowledged)> _waiting = [];
    private Flight? _last;
    private Action? _acknowledged;
    private long _resendAt = long.MaxValue;

    // The message_seq of the next handshake message.
    public ushort NextSequence { get; set; }

    // How long the flight that is out waits for its answer.
    public TimeSpan Timeout { get; private set; } = settings.InitialRetransmissionTimeout;

    public long Retransmissions { get; private set; }

    // When the flight that is out is sent again; long.MaxValue when none is.
    public long Deadline => _resendAt;

    private bool IsWaiting => _resendAt != long.MaxValue;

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
        flight.Transmit(records, _scratch);
        Timeout = settings.InitialRetransmissionTimeout;
        _resendAt = expectsAnswer ? In(Timeout) : long.MaxValue;
    }

    // Sends a message without keeping it, as a server does before a client has proven its address.
    public void SendOnce(HandshakeMessage message)
    {
        Flight flight = new();
        flight.AddMessage(0, message);
        flight.Transmit(records, _scratch);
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
    public void Answered() => _resendAt = long.MaxValue;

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
            _resendAt = In(Timeout);
            return;
        }

        Answered();
        Action? then = _acknowledged;
        _acknowledged = null;
        then?.Invoke();
        SendWaiting();
    }

    // Sends the last flight again.
    public void Resend()
    {
        if (_last is not { } flight)
        {
            return;
        }

        Retransmissions++;
        DtlsMetrics.Retransmissions.Add(1);
        flight.Transmit(records, _scratch);
    }

    public void OnTimer(long now)
    {
        if (now < _resendAt)
        {
            return;
        }

        // RFC 6347 section 4.2.4.1: the timer doubles on each retransmission, up to 60 seconds.
        Timeout = TimeSpan.FromTicks(Math.Min(Timeout.Ticks * 2, s_maximumTimeout.Ticks));
        logger.Retransmitting(Timeout);
        Resend();
        _resendAt = In(Timeout);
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
