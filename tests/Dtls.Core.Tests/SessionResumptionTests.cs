using System.Net.Security;
using System.Security.Cryptography;
using Dtls.Core.Handshake;
using Dtls.Core.Protocol;

namespace Dtls.Core.Tests;

// Connections one after another between the same client and server, the later ones resuming the session of the first.
[TestClass]
public sealed class SessionResumptionTests : IDisposable
{
    private readonly CertificatePair _certificates = new();
    private readonly ManualTimeProvider _time = new();
    private readonly DtlsSessionTickets _tickets = new(TimeSpan.FromHours(1));
    private readonly DtlsSessionCache _cache = new();

    [TestCleanup]
    public void Dispose()
    {
        _certificates.Dispose();
        _tickets.Dispose();
    }

    [TestMethod]
    [DataRow(DtlsProtocols.Dtls12, true)]
    [DataRow(DtlsProtocols.Dtls12, false)]
    [DataRow(DtlsProtocols.Dtls13, true)]
    [DataRow(DtlsProtocols.Dtls13, false)]
    [DataRow(DtlsProtocols.Dtls12 | DtlsProtocols.Dtls13, true)]
    public void Handshake_AgainWithTheSameServer_ResumesTheSession(
        DtlsProtocols version,
        bool cookieExchange
    )
    {
        Connect(version, resumed: false, server: Server);

        // Each resumed connection leaves a ticket for the next.
        Connect(version, resumed: true, server: Server);
        Connect(version, resumed: true, server: Server);

        Assert.AreEqual(1, _cache.Count, "each session is used once");

        void Server(DtlsServerConnectionOptions options) => options.CookieExchange = cookieExchange;
    }

    // A client that offers both versions resumes a DTLS 1.2 session with a server that has only that.
    [TestMethod]
    public void Handshake_Dtls12ServerAndNewerClient_ResumesTheSession()
    {
        const DtlsProtocols Both = DtlsProtocols.Dtls12 | DtlsProtocols.Dtls13;
        Connect(Both, resumed: false, server: Older);
        Connect(Both, resumed: true, server: Older);

        // Upgraded since, it cannot use the DTLS 1.2 ticket and starts afresh, without echoing its session ID.
        Connect(Both, resumed: false);
        Connect(Both, resumed: true);

        static void Older(DtlsServerConnectionOptions options) =>
            options.EnabledProtocols = DtlsProtocols.Dtls12;
    }

    [TestMethod]
    [DataRow(DtlsProtocols.Dtls12)]
    [DataRow(DtlsProtocols.Dtls13)]
    public void Handshake_AnonymousClient_ResumesTheSession(DtlsProtocols version)
    {
        Connect(version, resumed: false, Client, Server);
        Connect(version, resumed: true, Client, Server);

        // A server that has come to require a certificate cannot take that session.
        Connect(version, resumed: false);

        static void Client(DtlsClientConnectionOptions options) =>
            options.ClientAuthenticationOptions.ClientCertificates = null;

        static void Server(DtlsServerConnectionOptions options) =>
            options.ServerAuthenticationOptions.ClientCertificateRequired = false;
    }

    [TestMethod]
    public void Handshake_KeyAloneAgreed_ResumesWithoutAKeyExchange()
    {
        Connect(
            DtlsProtocols.Dtls13,
            resumed: false,
            static o => o.UsePreSharedKeyAlone = true,
            static o => o.UsePreSharedKeyAlone = true
        );
        using AssociationPair pair = Pair(
            DtlsProtocols.Dtls13,
            static o => o.UsePreSharedKeyAlone = true,
            static o => o.UsePreSharedKeyAlone = true
        );
        pair.Connect();

        Assert.IsTrue(pair.Client.Association.Negotiated.IsResumed);
        Assert.AreEqual(default, pair.Client.Association.Negotiated.Group);
        pair.Talk();
    }

    // Resuming does not extend a session: what authenticated the peer would otherwise count forever.
    [TestMethod]
    [DataRow(DtlsProtocols.Dtls12)]
    [DataRow(DtlsProtocols.Dtls13)]
    public void Handshake_SessionTooOld_StartsAfresh(DtlsProtocols version)
    {
        Connect(version, resumed: false);
        _time.Advance(TimeSpan.FromMinutes(40));
        Connect(version, resumed: true);
        _time.Advance(TimeSpan.FromMinutes(40));
        Connect(version, resumed: false);
    }

    [TestMethod]
    [DataRow(DtlsProtocols.Dtls12)]
    [DataRow(DtlsProtocols.Dtls13)]
    public void Handshake_TicketOfAnotherKey_StartsAfresh(DtlsProtocols version)
    {
        using DtlsSessionTickets others = new();
        Connect(version, resumed: false);
        Connect(version, resumed: false, server: o => o.SessionTickets = others);
        Connect(version, resumed: true, server: o => o.SessionTickets = others);
        Connect(version, resumed: false);
    }

    // The peer's certificate is validated with this connection's options: one trusted then may not be now.
    [TestMethod]
    [DataRow(DtlsProtocols.Dtls12, true)]
    [DataRow(DtlsProtocols.Dtls12, false)]
    [DataRow(DtlsProtocols.Dtls13, true)]
    [DataRow(DtlsProtocols.Dtls13, false)]
    public void Handshake_PeerNoLongerTrusted_IsRefused(DtlsProtocols version, bool byClient)
    {
        Connect(version, resumed: false);
        using AssociationPair pair = Pair(
            version,
            o =>
                o.ClientAuthenticationOptions.RemoteCertificateValidationCallback = Answer(
                    !byClient
                ),
            o =>
                o.ServerAuthenticationOptions.RemoteCertificateValidationCallback = Answer(byClient)
        );
        pair.Client.Association.Start();
        pair.Server.Association.Start();
        pair.Pump();

        Association refuses = (byClient ? pair.Client : pair.Server).Association;
        Assert.AreEqual(
            DtlsAlert.BadCertificate,
            Assert.IsInstanceOfType<DtlsException>(refuses.Error).Alert,
            pair.Log.ToString()
        );

        static RemoteCertificateValidationCallback Answer(bool trusts) => (_, _, _, _) => trusts;
    }

    [TestMethod]
    [DataRow(true)]
    [DataRow(false)]
    public void Handshake_ResumptionTurnedOff_StartsAfresh(bool byClient)
    {
        Connect(DtlsProtocols.Dtls13, resumed: false);
        Connect(
            DtlsProtocols.Dtls13,
            resumed: false,
            o => o.ClientAuthenticationOptions.AllowTlsResume = !byClient,
            o => o.ServerAuthenticationOptions.AllowTlsResume = byClient
        );
    }

    // The client's Finished ends a resumed DTLS 1.2 handshake: when it is lost, the server's flight comes again and the
    // client answers again.
    [TestMethod]
    [DataRow(DtlsProtocols.Dtls12)]
    [DataRow(DtlsProtocols.Dtls13)]
    public void Handshake_LastFlightLost_IsSentAgain(DtlsProtocols version)
    {
        Connect(version, resumed: false);
        using AssociationPair pair = Pair(version, server: static o => o.CookieExchange = false);
        pair.Client.Association.Start();
        pair.Server.Association.Start();
        int sent = 0;
        pair.Client.Arrives = _ => ++sent != 2;
        pair.Pump();
        Assert.AreEqual(AssociationState.Connected, pair.Client.Association.State);
        Assert.AreEqual(AssociationState.Handshaking, pair.Server.Association.State);

        pair.Advance(TimeSpan.FromSeconds(1));

        Assert.AreEqual(
            AssociationState.Connected,
            pair.Server.Association.State,
            pair.Log.ToString()
        );
        Assert.IsTrue(pair.Server.Association.Negotiated.IsResumed);
        pair.Talk();
    }

    // Its handshake is short already.
    [TestMethod]
    [DataRow(DtlsProtocols.Dtls12)]
    [DataRow(DtlsProtocols.Dtls13)]
    public void Handshake_PreSharedKey_GetsNoTicket(DtlsProtocols version)
    {
        DtlsPreSharedKey key = new("sensor-7", RandomNumberGenerator.GetBytes(32));
        using AssociationPair pair = Pair(
            version,
            o => o.PreSharedKeys = [key],
            o => o.PreSharedKeySelector = _ => key
        );
        pair.Connect();

        Assert.IsNotNull(pair.Client.Association.Negotiated.PreSharedKeyIdentity);
        Assert.AreEqual(0, _cache.Count);
    }

    // RFC 9846 section 4.7.1: a ticket of no lifetime is discarded, and none counts for more than seven days.
    [TestMethod]
    [DataRow(0U, 0, false)]
    [DataRow(uint.MaxValue, 6, true)]
    [DataRow(uint.MaxValue, 8, false)]
    public void Receive_TicketLifetime_IsKeptTo(uint lifetimeSeconds, int days, bool usable)
    {
        using AssociationPair pair = Pair(DtlsProtocols.Dtls13, server: static o =>
            o.SessionTickets = null
        );
        pair.Connect();
        pair.Server.Context.Flights.Queue(
            HandshakeType.NewSessionTicket,
            new NewSessionTicket(lifetimeSeconds, 1, [7], [1, 2, 3]).Encode13
        );
        pair.Pump();

        _time.Advance(TimeSpan.FromDays(days));

        Assert.AreEqual(usable, _cache.Take("", _time.GetUtcNow(), static _ => true) is not null);
    }

    [TestMethod]
    public void Take_SessionsOfSeveralHosts_GivesTheNewestOfTheHost()
    {
        DtlsSessionCache cache = new(capacity: 3);
        cache.Add(Session("a", 1));
        cache.Add(Session("a", 2));
        cache.Add(Session("b", 3));
        cache.Add(Session("a", 4));

        Assert.AreEqual(3, cache.Count);
        Assert.AreSequenceEqual<byte>([4], Take("A"));
        Assert.AreSequenceEqual<byte>([2], Take("a"));
        Assert.IsEmpty(Take("a"), "the oldest made room");
        cache.Clear();
        Assert.IsEmpty(Take("b"));

        byte[] Take(string host) =>
            cache.Take(host, _time.GetUtcNow(), static _ => true)?.Ticket ?? [];
    }

    [TestMethod]
    public void Open_ChangedTicket_IsNull()
    {
        Session session = Session("a", 1).Session;
        DateTimeOffset now = _time.GetUtcNow();
        byte[]? ticket = _tickets.Seal(session, now);
        Assert.IsNotNull(ticket);

        Session? opened = _tickets.Open(ticket, now);
        Assert.IsNotNull(opened);
        Assert.AreSequenceEqual(session.Secret, opened.Secret);
        Assert.AreEqual(session.Suite, opened.Suite);
        for (int i = 0; i < ticket.Length; i++)
        {
            ticket[i] ^= 1;
            Assert.IsNull(_tickets.Open(ticket, now));
            ticket[i] ^= 1;
        }

        Assert.IsNull(_tickets.Open(ticket.AsSpan(..^1), now));
        Assert.IsNull(_tickets.Open([], now));

        // The key is replaced, and the one before it still opens its tickets.
        _time.Advance(TimeSpan.FromMinutes(59));
        Assert.IsNotNull(_tickets.Open(ticket, _time.GetUtcNow()));
        _time.Advance(TimeSpan.FromMinutes(2));
        Assert.IsNotNull(_tickets.Seal(session, _time.GetUtcNow()));
        Assert.IsNull(_tickets.Open(ticket, _time.GetUtcNow()), "expired");
    }

    [TestMethod]
    public void Constructor_LifetimeOutOfRange_IsRefused()
    {
        _ = Assert.ThrowsExactly<ArgumentOutOfRangeException>(static () =>
            new DtlsSessionTickets(TimeSpan.FromDays(8))
        );
        _ = Assert.ThrowsExactly<ArgumentOutOfRangeException>(static () =>
            new DtlsSessionTickets(TimeSpan.Zero)
        );
    }

    private CachedSession Session(string host, byte ticket)
    {
        DateTimeOffset now = _time.GetUtcNow();
        return new CachedSession(
            host,
            new Session(
                DtlsProtocols.Dtls13,
                TlsCipherSuite.TLS_AES_128_GCM_SHA256,
                RandomNumberGenerator.GetBytes(32),
                CertificateType.X509,
                [],
                now
            ),
            [ticket],
            AgeAdd: 0,
            now,
            now + TimeSpan.FromDays(1)
        );
    }

    private AssociationPair Pair(
        DtlsProtocols version,
        Action<DtlsClientConnectionOptions>? client = null,
        Action<DtlsServerConnectionOptions>? server = null
    ) =>
        new(
            version,
            o =>
            {
                var options = (DtlsClientConnectionOptions)o;
                options.SessionCache = _cache;
                client?.Invoke(options);
            },
            o =>
            {
                var options = (DtlsServerConnectionOptions)o;
                options.SessionTickets = _tickets;
                server?.Invoke(options);
            },
            certificates: _certificates,
            time: _time
        );

    private void Connect(
        DtlsProtocols version,
        bool resumed,
        Action<DtlsClientConnectionOptions>? client = null,
        Action<DtlsServerConnectionOptions>? server = null
    )
    {
        using AssociationPair pair = Pair(version, client, server);
        pair.Connect();
        (Negotiated ours, Negotiated theirs) = (
            pair.Client.Association.Negotiated,
            pair.Server.Association.Negotiated
        );
        Assert.AreEqual(resumed, ours.IsResumed, pair.Log.ToString());
        Assert.AreEqual(resumed, theirs.IsResumed);
        Assert.AreEqual(ours.CipherSuite, theirs.CipherSuite);
        Assert.AreEqual(resumed && !ours.Is13, ours.Group == default);
        Assert.IsNotNull(ours.RemoteCertificate);
        Assert.AreEqual(_certificates.Server.Thumbprint, ours.RemoteCertificate.Thumbprint);
        if (pair.Server.Context.Settings.ClientCertificateRequired)
        {
            Assert.IsNotNull(theirs.RemoteCertificate);
            Assert.AreEqual(_certificates.Client.Thumbprint, theirs.RemoteCertificate.Thumbprint);
        }

        pair.Talk();
        pair.Client.Association.Close();
        pair.Pump();
    }
}
