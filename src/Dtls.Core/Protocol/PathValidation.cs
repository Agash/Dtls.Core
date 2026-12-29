using System.Security.Cryptography;
using Dtls.Core.Records;

namespace Dtls.Core.Protocol;

// The return routability check (draft-ietf-tls-dtls-rrc-20). With connection IDs the peer's records are recognised
// from any address, and RFC 9146 section 6 lets this side send to a new one only once something shows that address
// receives: a path_challenge sent there, answered by a path_response with its cookie. This side runs the basic check
// of section 5.1; it never moves voluntarily, so it answers every challenge with path_response.
internal sealed class PathValidation(HandshakeContext context)
{
    private const byte Challenge = 0;
    private const byte Response = 1;
    private const int CookieLength = 8;

    // Section 5.5: T is one second when nothing tells the RTT of the path in use.
    private static readonly TimeSpan s_timeout = TimeSpan.FromSeconds(1);

    private byte[]? _cookie;
    private bool _validated;

    // When an unanswered challenge expires.
    public long Deadline { get; private set; } = long.MaxValue;

    // Starts validating the address the last datagram came from; nothing while a check is under way, as section 5 does
    // not handle a rebinding during one.
    public void Start()
    {
        if (_cookie is not null)
        {
            return;
        }

        _cookie = RandomNumberGenerator.GetBytes(CookieLength);
        Deadline = context.Settings.TimeProvider.TimestampAfter(s_timeout);
        Send(Challenge, _cookie);
        context.Logger.PathChallenged();
    }

    // Whether the last datagram answered the challenge: the peer may be followed to where it came from.
    public bool TakeValidated()
    {
        bool validated = _validated;
        _validated = false;
        return validated;
    }

    public void Receive(ReadOnlySpan<byte> payload)
    {
        // Section 4: path_challenge, path_response and path_drop carry an 8-byte cookie; an unknown type is ignored.
        if (payload.Length != 1 + CookieLength)
        {
            return;
        }

        ReadOnlySpan<byte> cookie = payload[1..];
        switch (payload[0])
        {
            case Challenge:
                // Section 5.4: answered at once, exactly once, to the address the challenge came from.
                Send(Response, cookie);
                break;
            case Response
                when _cookie is { } sent && CryptographicOperations.FixedTimeEquals(sent, cookie):
                _cookie = null;
                Deadline = long.MaxValue;
                _validated = true;
                context.Logger.PathValidated();
                break;
            default:
                // A response to no challenge of this side's, a path_drop (the basic check never challenges the old
                // path) or an unknown type: discarded silently (section 5.4).
                break;
        }
    }

    // Section 5.1 step 5: an unanswered challenge leaves the peer where it was.
    public void OnTimer(long now)
    {
        if (now >= Deadline)
        {
            _cookie = null;
            Deadline = long.MaxValue;
            context.Logger.PathNotValidated(s_timeout);
        }
    }

    // Section 4: protected with the current keys, in a datagram of its own for the sender.
    private void Send(byte type, ReadOnlySpan<byte> cookie)
    {
        RecordWriter writer = context.Writer;
        writer.Datagrams.Flush();
        _ = writer.Write(ContentType.ReturnRoutabilityCheck, writer.Epoch, [type, .. cookie]);
        writer.Datagrams.FlushToSender();
    }
}
