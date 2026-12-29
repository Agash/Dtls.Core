using System.Globalization;

namespace Dtls.Core.Handshake;

// Puts received fragments back together and hands out whole messages in message_seq order (RFC 6347
// section 4.2.3). Fragments may arrive in any order, overlap or repeat. Messages beyond a small window ahead
// are ignored rather than buffered, and none may exceed the size limit, so a peer cannot make this
// hold unbounded memory.
//
// Unauthenticated fragments that contradict each other cannot be told apart, and either may be forged. A few
// versions of such a message are kept side by side, each fragment joins every version it agrees with, and the
// oldest version to complete is the message. A forgery that arrives between the fragments of a message then
// does not undo them.
//
// It also recognises the peer retransmitting: when this side has answered a flight and the whole of
// that flight arrives again, the peer lost the answer and it is sent again. Only a complete
// retransmission counts, never a stray fragment, so a forged or duplicated datagram cannot make this
// side resend (the rule BouncyCastle's DTLS implementation uses).
internal sealed class HandshakeReassembler(int maximumMessage)
{
    private const int Window = 8;
    private const int MaximumVersions = 4;

    private readonly Dictionary<ushort, List<MessageAssembly>> _partial = [];
    private readonly Queue<HandshakeMessage> _complete = [];
    private readonly List<(ushort Sequence, HandshakeType Type, int Length)> _delivered = [];
    private readonly Dictionary<ushort, Coverage> _previousFlight = [];
    private bool _previousFlightSeen;

    // RFC 9147 section 7.1: whether a fragment arrived out of order since the last look, a later message
    // or not the next piece of the current one.
    private bool _outOfOrder;

    public ushort Next { get; private set; }

    // Whether part of a flight is held: a message started but not complete, or a later one waiting.
    public bool HasPartial => _partial.Count > 0;

    public bool TakeOutOfOrder()
    {
        bool outOfOrder = _outOfOrder;
        _outOfOrder = false;
        return outOfOrder;
    }

    // Starts reading at a message_seq, as a server does from the ClientHello that carried its cookie.
    public void Restart(ushort next)
    {
        _partial.Clear();
        _complete.Clear();
        _delivered.Clear();
        _previousFlight.Clear();
        Next = next;
    }

    // Adds a fragment; false when it is not one the handshake can use (ahead of the window, or not
    // matching what earlier fragments of its message said).
    // A fragment from an authenticated record that breaks the rules is a protocol error; one from an
    // unauthenticated record is ignored, so a forged datagram cannot end the handshake.
    public bool Add(in HandshakeFragment fragment, bool authenticated)
    {
        if (fragment.MessageSeq < Next)
        {
            if (
                _previousFlight.TryGetValue(fragment.MessageSeq, out Coverage? previous)
                && previous.Matches(fragment)
            )
            {
                previous.Cover(fragment.Offset, fragment.Body.Length);
                _previousFlightSeen = true;
            }

            return true;
        }

        if (fragment.MessageSeq >= Next + Window)
        {
            return false;
        }

        if (fragment.Length > maximumMessage)
        {
            if (!authenticated)
            {
                return false;
            }

            throw new DtlsException(
                DtlsAlert.HandshakeFailure,
                isRemote: false,
                string.Create(
                    CultureInfo.InvariantCulture,
                    $"A {fragment.Length}-byte handshake message exceeds the {maximumMessage}-byte limit."
                )
            );
        }

        if (!_partial.TryGetValue(fragment.MessageSeq, out List<MessageAssembly>? versions))
        {
            versions = [];
            _partial.Add(fragment.MessageSeq, versions);
        }

        int contiguous = versions is [MessageAssembly oldest, ..] ? oldest.Contiguous : 0;
        if (authenticated)
        {
            if (!AddAuthenticated(versions, fragment))
            {
                return false;
            }
        }
        else if (!AddUnauthenticated(versions, fragment))
        {
            return false;
        }

        _outOfOrder |= fragment.MessageSeq != Next || fragment.Offset > contiguous;
        while (
            _partial.TryGetValue(Next, out List<MessageAssembly>? candidates)
            && candidates.Find(static v => v.IsComplete) is { } next
        )
        {
            _ = _partial.Remove(Next);
            _complete.Enqueue(new HandshakeMessage(next.Type, Next, next.Body));
            _delivered.Add((Next, next.Type, next.Length));
            Next++;
        }

        return true;
    }

    public bool TryDequeue(out HandshakeMessage message) => _complete.TryDequeue(out message);

    // This side answered the flight delivered so far: from now on, a complete retransmission of that
    // flight means the answer was lost.
    public void FlightAnswered()
    {
        _previousFlight.Clear();
        foreach ((ushort sequence, HandshakeType type, int length) in _delivered)
        {
            _previousFlight[sequence] = new Coverage(type, length);
        }

        _delivered.Clear();
        _previousFlightSeen = false;
    }

    // Whether the peer has sent the whole answered flight again since the last call; the coverage
    // starts over, so the next complete retransmission is recognised too.
    public bool TakePreviousFlightRetransmitted()
    {
        if (!_previousFlightSeen)
        {
            return false;
        }

        _previousFlightSeen = false;
        foreach (Coverage message in _previousFlight.Values)
        {
            if (!message.IsComplete)
            {
                return false;
            }
        }

        foreach (Coverage message in _previousFlight.Values)
        {
            message.Reset();
        }

        return _previousFlight.Count > 0;
    }

    // An authenticated fragment is the peer's, so it displaces whatever unauthenticated ones left here.
    private static bool AddAuthenticated(
        List<MessageAssembly> versions,
        in HandshakeFragment fragment
    )
    {
        _ = versions.RemoveAll(static v => !v.IsAuthenticated);
        if (versions.Count == 0)
        {
            versions.Add(new MessageAssembly(fragment.Type, fragment.Length, authenticated: true));
        }

        MessageAssembly message = versions[0];
        if (!message.Matches(fragment))
        {
            return false;
        }

        // RFC 9147 section 5.5: a retransmission may split a message differently but must not change it.
        return message.Fill(fragment.Offset, fragment.Body)
            ? true
            : throw DtlsException.IllegalParameter(
                "a handshake fragment contradicts an earlier one"
            );
    }

    private static bool AddUnauthenticated(
        List<MessageAssembly> versions,
        in HandshakeFragment fragment
    )
    {
        if (versions is [{ IsAuthenticated: true }, ..])
        {
            return false;
        }

        bool joined = false;
        foreach (MessageAssembly version in versions)
        {
            joined |= version.Matches(fragment) && version.Fill(fragment.Offset, fragment.Body);
        }

        if (joined)
        {
            return true;
        }

        // The oldest incomplete one makes room, so forgeries cannot hold the message for good: the genuine
        // one is complete once the peer retransmits it.
        if (versions.Count == MaximumVersions)
        {
            int incomplete = versions.FindIndex(static v => !v.IsComplete);
            if (incomplete < 0)
            {
                return false;
            }

            versions.RemoveAt(incomplete);
        }

        MessageAssembly added = new(fragment.Type, fragment.Length, authenticated: false);
        _ = added.Fill(fragment.Offset, fragment.Body);
        versions.Add(added);
        return true;
    }
}
