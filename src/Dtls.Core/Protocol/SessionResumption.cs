using Dtls.Core.Handshake;

namespace Dtls.Core.Protocol;

// The sessions of one association: the one it resumes, and the tickets for later ones. The rules are the same in both
// versions; only the messages differ.
internal sealed class SessionResumption(HandshakeContext context)
{
    // A ticket goes back in a ClientHello, which should not take many datagrams for a long certificate chain.
    private const int MaximumTicket = 4096;

    // For a DTLS 1.2 server that states no lifetime (RFC 5077 section 3.3).
    private static readonly TimeSpan _unstatedLifetime = TimeSpan.FromDays(1);

    private readonly ProtocolSettings _settings = context.Settings;

    // When the full handshake was that authenticated the peer; null when it is this one.
    private DateTimeOffset? _authenticated;

    // Whether this side takes part: a server that issues tickets, or a client that keeps sessions.
    public bool IsEnabled =>
        _settings.SessionTickets is not null || _settings.SessionCache is not null;

    private DateTimeOffset Now => _settings.TimeProvider.GetUtcNow();

    // Client: the session to offer.
    public CachedSession? Take() =>
        _settings.SessionCache?.Take(_settings.TargetHost, Now, session =>
            (
                session.Protocol == DtlsProtocols.Dtls13
                    ? _settings.CipherSuites13
                    : _settings.CipherSuites
            ).Any(suite => suite.Suite == session.Suite)
            && _settings.Protocols.HasFlag(session.Protocol)
            && Accepts(session)
        );

    // Server: the session of a ticket, when it may be resumed in this version.
    public Session? Open(ReadOnlySpan<byte> ticket, DtlsProtocols version) =>
        _settings.SessionTickets?.Open(ticket, Now) is { } session
        && session.Protocol == version
        && (!_settings.ClientCertificateRequired || !session.PeerChain.IsEmpty)
        && Accepts(session)
            ? session
            : null;

    // Either side resumes: the peer is who the full handshake authenticated. Its certificate is validated again, so what
    // was revoked, has expired or is no longer trusted since is refused.
    public void Resume(Session session)
    {
        _authenticated = session.Authenticated;
        context.Negotiated.IsResumed = true;
        if (!session.PeerChain.IsEmpty)
        {
            context.Negotiated.Peer = context.Identify(session.PeerType, session.PeerChain);
        }
    }

    // Server: a ticket for this session with its lifetime; null when there can be none.
    public (byte[] Ticket, uint LifetimeSeconds)? Issue(byte[] secret)
    {
        DateTimeOffset now = Now;
        if (
            _settings.SessionTickets is not { } tickets
            || tickets.Seal(Describe(secret, now), now) is not { Length: <= MaximumTicket } ticket
        )
        {
            return null;
        }

        TimeSpan left = tickets.Lifetime - (now - (_authenticated ?? now));
        return left >= TimeSpan.FromSeconds(1) ? (ticket, (uint)left.TotalSeconds) : null;
    }

    // Client: keeps the session of a ticket.
    public void Store(NewSessionTicket ticket, byte[] secret)
    {
        DateTimeOffset now = Now;
        TimeSpan lifetime =
            ticket.LifetimeSeconds == 0
                ? _unstatedLifetime
                : TimeSpan.FromSeconds(ticket.LifetimeSeconds);
        if (lifetime > DtlsSessionTickets.MaximumLifetime)
        {
            lifetime = DtlsSessionTickets.MaximumLifetime;
        }

        _settings.SessionCache?.Add(
            new CachedSession(
                _settings.TargetHost,
                Describe(secret, now),
                ticket.Ticket,
                ticket.AgeAdd,
                now,
                now + lifetime
            )
        );
    }

    // Client: a DTLS 1.2 session resumed without a new ticket can be resumed again.
    public void Return(CachedSession session) => _settings.SessionCache?.Add(session);

    // Whether the peer would still be asked for what it authenticated with then.
    private bool Accepts(Session session) =>
        session.PeerChain.IsEmpty || _settings.AcceptedCertificateTypes.Contains(session.PeerType);

    private Session Describe(byte[] secret, DateTimeOffset now) =>
        new(
            context.Negotiated.Version,
            context.Negotiated.CipherSuite.Suite,
            secret,
            context.Negotiated.Peer?.Type ?? CertificateType.X509,
            context.Negotiated.Peer?.Chain ?? [],
            _authenticated ?? now
        );
}
