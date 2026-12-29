using System.Net;
using System.Security.Cryptography;
using Dtls.Core.Records;

namespace Dtls.Core.Protocol;

// The return routability check (RFC 9853). With connection IDs the peer's records are recognised from any address, and
// RFC 9146 section 6 lets this side send to a new one only once something shows that the peer receives there: a
// path_challenge sent there, answered from there by a path_response with its cookie.
//
// The enhanced check (section 5.2) asks the old address first. A peer that still answers there has not moved: its
// record was copied by someone faster, who wants the traffic to pass through them (section 8.1.2). The new address is
// asked once the old one is silent, as after a NAT rebinding, or answers with path_drop. The basic check (section 5.1)
// asks only the new address. In both, a newer record from the old address ends the check: the peer is there.
internal sealed class PathValidation(HandshakeContext context)
{
    private const byte Challenge = 0;
    private const byte Response = 1;
    private const byte Drop = 2;
    private const int CookieLength = 8;
    private const int MessageLength = 1 + CookieLength;

    // Section 5.3: a challenge may be lost, so one goes out in each round trip that T has.
    private const int ChallengesPerTimeout = 3;

    // An address that has not answered is sent at most three times what came from it (section 5, RFC 9000 section 8).
    private const int AmplificationLimit = 3;

    // Section 5.5: one second when nothing tells the round trip of the path in use.
    private static readonly TimeSpan _unknownRoundTripTimeout = TimeSpan.FromSeconds(1);

    // Three round trips of a local network are less than a busy peer takes to answer, and the measured round trip can
    // hold the peer's own time, such as that of validating a certificate.
    private static readonly TimeSpan _shortestTimeout = TimeSpan.FromMilliseconds(200);
    private static readonly TimeSpan _longestTimeout = TimeSpan.FromSeconds(6);

    // The cookies of the peer's challenges in the datagram being read, to answer.
    private readonly Queue<byte[]> _received = [];

    // The challenges of the check under way; any of them may be answered, the old address's also late.
    private readonly List<(byte[] Cookie, bool OldAddress)> _sent = [];

    // How the datagram being read answered a challenge of this side's.
    private (byte Type, bool OldAddress)? _answer;

    // The new address, while a check is under way.
    private EndPoint? _candidate;
    private bool _asksOldAddress;
    private long _allowance;
    private int _challenges;

    // The spare connection ID for the new address, kept for another check of the same one (section 9).
    private EndPoint? _spareFor;
    private byte[]? _spare;
    private TimeSpan _timeout;
    private long _expires = long.MaxValue;
    private long _next = long.MaxValue;

    // When a challenge goes out again or the check moves on.
    public long Deadline => Math.Min(_expires, _next);

    // The datagram held a message of the check, which Arrived deals with.
    public bool HasMessage => _received.Count > 0 || HasAnswer;

    public bool HasAnswer => _answer is not null;

    public void Receive(ReadOnlySpan<byte> payload)
    {
        // Section 4: every message carries an 8-byte cookie; an unknown type is ignored.
        if (payload.Length != MessageLength)
        {
            return;
        }

        ReadOnlySpan<byte> cookie = payload[1..];
        if (payload[0] == Challenge)
        {
            _received.Enqueue(cookie.ToArray());
        }
        else if (payload[0] is Response or Drop && FindSent(cookie) is { } sent)
        {
            _answer = (payload[0], sent.OldAddress);
        }
    }

    // The peer's newest record came from the address it had. Section 8.1.2: that takes the connection back there, which
    // someone who sends copies from elsewhere cannot stop.
    public void PeerReturned()
    {
        if (_candidate is not null)
        {
            context.Logger.PeerStayed();
            Stop();
        }
    }

    // Answers the challenges of the datagram just read, and takes its answer to this side's. The sender is null on a
    // path with one address; onFormerPath says the datagram came over a path this side has left. Returns whether the
    // peer is to be followed to the sender.
    public bool Arrived(EndPoint? sender, bool onFormerPath)
    {
        // Section 5.4: each at once, exactly once, to the address it came from. One that came over a path this side
        // has left is answered with path_drop (section 5.2).
        while (_received.TryDequeue(out byte[]? cookie))
        {
            Send(onFormerPath ? Drop : Response, cookie, sender);
        }

        if (_answer is not { } answer || _candidate is not { } candidate)
        {
            _answer = null;
            return false;
        }

        _answer = null;
        if (answer.OldAddress)
        {
            // The peer had the question at its old address, wherever the answer came from: one that is copied and
            // delivered from elsewhere says the same.
            if (answer.Type == Response)
            {
                PeerReturned();
            }
            else if (_asksOldAddress)
            {
                Ask(oldAddress: false);
            }

            return false;
        }

        // Section 5: the peer has moved again when the answer comes from a third address, or someone else has sent a
        // copy of it. That address has shown nothing, so the answer is dropped.
        if (answer.Type != Response || !candidate.Equals(sender))
        {
            return false;
        }

        context.Logger.PathValidated();
        if (_spare is { } spare)
        {
            context.ConnectionIds.Use(spare);
            _spare = null;
            _spareFor = null;
        }

        Stop();
        return true;
    }

    // Starts checking the address a datagram of this length came from. Another address waits for the check under way to
    // end, as section 5 does not handle a rebinding during one.
    public void Start(EndPoint candidate, int length)
    {
        if (_candidate is not null)
        {
            if (candidate.Equals(_candidate))
            {
                _allowance += AmplificationLimit * length;
                if (!_asksOldAddress && _challenges == 0)
                {
                    SendChallenge();
                }
            }

            return;
        }

        _candidate = candidate;
        _allowance = AmplificationLimit * length;
        _timeout = context.Flights.RoundTrip is { } roundTrip
            ? TimeSpan.FromTicks(
                Math.Clamp(3 * roundTrip.Ticks, _shortestTimeout.Ticks, _longestTimeout.Ticks)
            )
            : _unknownRoundTripTimeout;
        Ask(
            oldAddress: context.Settings.PeerAddressValidation
                == DtlsPeerAddressValidation.ReturnRoutabilityCheck
        );
    }

    public void OnTimer(long now)
    {
        if (now >= _expires)
        {
            if (_asksOldAddress)
            {
                // Section 5.2 step 5: the old path is dead.
                Ask(oldAddress: false);
            }
            else
            {
                // Section 5.1 step 5: the peer stays where it was. Its next record starts a new check.
                context.Logger.PathNotValidated(_timeout);
                Stop();
            }
        }
        else if (now >= _next)
        {
            SendChallenge();
        }
    }

    // Ends the check: the peer stays where it is.
    public void Stop()
    {
        _candidate = null;
        _sent.Clear();
        _expires = long.MaxValue;
        _next = long.MaxValue;
    }

    private void Ask(bool oldAddress)
    {
        _asksOldAddress = oldAddress;
        _challenges = 0;
        if (!oldAddress && _candidate?.Equals(_spareFor) is not true)
        {
            // Section 9: the same ID on both paths would tell an observer that they belong together.
            _spare = context.ConnectionIds.TakeSpare();
            _spareFor = _candidate;
        }

        _expires = context.Settings.TimeProvider.TimestampAfter(_timeout);
        context.Logger.PathChallenged(oldAddress ? "old" : "new");
        SendChallenge();
    }

    // Each challenge has a cookie of its own (section 5.3).
    private void SendChallenge()
    {
        _next = long.MaxValue;
        byte[] cookie = RandomNumberGenerator.GetBytes(CookieLength);
        if (_asksOldAddress)
        {
            Send(Challenge, cookie, destination: null);
        }
        else
        {
            context.ConnectionIds.WriteWith(_spare);
            int size = context.Writer.SizeOf(MessageLength);
            bool allowed = size <= _allowance;
            if (allowed)
            {
                _allowance -= size;
                Send(Challenge, cookie, _candidate);
            }

            context.ConnectionIds.WriteWith(connectionId: null);
            if (!allowed)
            {
                return;
            }
        }

        _sent.Add((cookie, _asksOldAddress));
        if (++_challenges < ChallengesPerTimeout)
        {
            _next = context.Settings.TimeProvider.TimestampAfter(_timeout / ChallengesPerTimeout);
        }
    }

    private (byte[] Cookie, bool OldAddress)? FindSent(ReadOnlySpan<byte> cookie)
    {
        foreach ((byte[] Cookie, bool OldAddress) sent in _sent)
        {
            if (CryptographicOperations.FixedTimeEquals(sent.Cookie, cookie))
            {
                return sent;
            }
        }

        return null;
    }

    // Section 4: protected with the current keys, in a datagram of its own; to the peer's address without a destination.
    private void Send(byte type, ReadOnlySpan<byte> cookie, EndPoint? destination)
    {
        RecordWriter writer = context.Writer;
        writer.Datagrams.Flush();
        _ = writer.Write(ContentType.ReturnRoutabilityCheck, writer.Epoch, [type, .. cookie]);
        writer.Datagrams.FlushTo(destination);
    }
}
