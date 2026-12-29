using Dtls.Core.Crypto;
using Dtls.Core.Handshake;
using Dtls.Core.Records;

namespace Dtls.Core.Protocol;

// The client's side until the server has chosen the version: the ClientHello, sent again with the cookie or key share
// the server asks for (RFC 6347 section 4.2.1, RFC 9147 section 5.1). It offers every version this side allows: DTLS
// 1.3 through supported_versions and a key share, DTLS 1.2 through the legacy fields and its extensions.
internal sealed class ClientStart(HandshakeContext context) : HandshakeFlow(context)
{
    // The hellos as DTLS 1.3 hashes them: DTLS 1.2's transcript starts with the last ClientHello alone.
    private readonly Transcript _hellos = new();
    private readonly List<KeyExchange13> _offers = [];
    private HandshakeMessage _clientHello;
    private byte[] _cookie12 = [];
    private byte[] _cookie13 = [];

    // The suite of the HelloRetryRequest that was answered.
    private CipherSuiteInfo? _retried;

    public void Send()
    {
        if (Settings.Allows13 && _offers.Count == 0)
        {
            OfferKeyExchanges();
        }

        ClientHello hello = new(
            Context.LocalRandom,
            [],
            _cookie12,
            [
                .. (Settings.Allows13 ? Settings.CipherSuites13 : []).Select(static s =>
                    (ushort)s.Suite
                ),
                .. (Settings.Allows12 ? Settings.CipherSuites : []).Select(static s =>
                    (ushort)s.Suite
                ),
            ],
            Offers()
        );
        _clientHello = Context.Flights.Message(HandshakeType.ClientHello, hello.Encode);
        _hellos.Add13(_clientHello.Type, _clientHello.Body);
        Flight flight = new();
        flight.AddMessage(0, _clientHello);
        Context.SendFlight(flight);
    }

    public override HandshakeFlow Receive(HandshakeMessage message)
    {
        switch (message.Type)
        {
            // Only a DTLS 1.2 server sends a HelloVerifyRequest (RFC 9147 section 5.3).
            case HandshakeType.HelloVerifyRequest when _cookie12.Length == 0 && _retried is null:
                ReceiveHelloVerifyRequest(HelloVerifyRequest.Decode(message.Body));
                return this;
            case HandshakeType.ServerHello:
                return ReceiveServerHello(message, ServerHello.Decode(message.Body));
            default:
                throw DtlsException.Unexpected(
                    $"{message.Type} where the client expected a ServerHello"
                );
        }
    }

    public override void Dispose()
    {
        _hellos.Dispose();
        ForgetOffers();
    }

    private Extensions Offers()
    {
        Extensions extensions = new();
        if (_cookie13.Length > 0)
        {
            // First, so that it is in the first datagram of a fragmented ClientHello: a server can then verify the
            // client before it keeps any of the rest.
            _ = extensions.Add(ExtensionType.Cookie, Messages13.Cookie(_cookie13));
        }

        _ = extensions
            .Add(
                ExtensionType.SupportedGroups,
                HelloExtensions.SupportedGroups(
                    Settings.Allows13 ? KeyExchange13.SupportedGroups : KeyShare.SupportedGroups
                )
            )
            .Add(
                ExtensionType.SignatureAlgorithms,
                HelloExtensions.SignatureAlgorithms(
                    Settings.Allows12 ? Signatures.Accepted : Signatures.Accepted13
                )
            );
        if (Settings.Allows12)
        {
            _ = extensions
                .Add(ExtensionType.EcPointFormats, HelloExtensions.PointFormats())
                .Add(ExtensionType.ExtendedMasterSecret, [])
                .Add(ExtensionType.RenegotiationInfo, HelloExtensions.EmptyRenegotiationInfo());
        }

        Context.Extensions.Offer(extensions);
        if (Settings.Allows13)
        {
            _ = extensions
                .Add(
                    ExtensionType.SupportedVersions,
                    Messages13.SupportedVersions(
                        Settings.Allows12
                            ? [ProtocolVersion.Dtls13, ProtocolVersion.Dtls12]
                            : [ProtocolVersion.Dtls13]
                    )
                )
                .Add(
                    ExtensionType.KeyShare,
                    Messages13.ClientKeyShares(
                        _offers.Select(static offer => (offer.Group, offer.ClientShare))
                    )
                );
        }

        return extensions;
    }

    // The shares of the first ClientHello: the most preferred ECDHE group. A share for X25519MLKEM768 is 1216 bytes and
    // takes the ClientHello into a second datagram, so without the setting the group is only named, and a server that
    // wants it asks (RFC 9846 section 4.3.8).
    private void OfferKeyExchanges()
    {
        if (
            Settings.SendPostQuantumKeyShare
            && KeyExchange13.IsSupported(DtlsNamedGroup.X25519MLKem768)
        )
        {
            _offers.Add(KeyExchange13.Offer(DtlsNamedGroup.X25519MLKem768));
        }

        _offers.Add(KeyExchange13.Offer(KeyShare.SupportedGroups.First()));
    }

    private void ForgetOffers()
    {
        foreach (KeyExchange13 offer in _offers)
        {
            offer.Dispose();
        }

        _offers.Clear();
    }

    // The server asks the client to prove its address (RFC 6347 section 4.2.1): the ClientHello is sent again with the
    // cookie, and neither it nor the HelloVerifyRequest counts in the transcript.
    private void ReceiveHelloVerifyRequest(HelloVerifyRequest request)
    {
        if (!Settings.Allows12)
        {
            throw DtlsException.Unexpected("a HelloVerifyRequest where DTLS 1.2 is not offered");
        }

        if (request.Cookie.Length == 0)
        {
            throw DtlsException.IllegalParameter("a HelloVerifyRequest without a cookie");
        }

        Context.Logger.CookieReceived(request.Cookie.Length);
        _cookie12 = request.Cookie;
        _hellos.Clear();
        Send();
    }

    private HandshakeFlow ReceiveServerHello(HandshakeMessage message, ServerHello hello)
    {
        bool selects13 = hello.Extensions.TryGet(
            ExtensionType.SupportedVersions,
            out ReadOnlySpan<byte> selected
        );
        if (selects13 && Messages13.ReadSelectedVersion(selected) != ProtocolVersion.Dtls13)
        {
            throw DtlsException.IllegalParameter(
                "the server selected a version that was not offered"
            );
        }

        if (_retried is { } suite && !(selects13 && hello.CipherSuite == (ushort)suite.Suite))
        {
            throw DtlsException.IllegalParameter(
                "the ServerHello does not follow its HelloRetryRequest"
            );
        }

        if (!selects13)
        {
            return Continue(
                DtlsProtocols.Dtls12,
                () => new ClientHandshake12(Context, _clientHello),
                message
            );
        }

        CipherSuiteInfo chosen = CheckServerHello13(hello);
        if (hello.Random.AsSpan().SequenceEqual(Messages13.HelloRetryRequestRandom))
        {
            Context.SelectVersion(DtlsProtocols.Dtls13);
            Negotiated.Version = DtlsProtocols.None;
            ReceiveHelloRetryRequest(message, hello, chosen);
            return this;
        }

        return Continue(
            DtlsProtocols.Dtls13,
            () => new ClientHandshake13(Context, chosen, _hellos.Copy(), _offers),
            message
        );
    }

    // Goes on in the version the server chose. When its ServerHello turns out unusable the client is still here, ready
    // for a genuine one.
    private HandshakeFlow Continue(
        DtlsProtocols version,
        Func<HandshakeFlow> handshake,
        HandshakeMessage serverHello
    )
    {
        Context.SelectVersion(version);
        HandshakeFlow next = handshake();
        try
        {
            return next.Receive(serverHello);
        }
        catch
        {
            Negotiated.Version = DtlsProtocols.None;
            next.Dispose();
            throw;
        }
    }

    private CipherSuiteInfo CheckServerHello13(ServerHello hello)
    {
        CipherSuiteInfo suite = Settings.CipherSuites13.FirstOrDefault(s =>
            (ushort)s.Suite == hello.CipherSuite
        );
        if (suite.Suite == default)
        {
            throw DtlsException.IllegalParameter(
                $"the server chose cipher suite 0x{hello.CipherSuite:X4}, which was not offered"
            );
        }

        if (hello.Version != ProtocolVersion.Dtls12 || hello.SessionId.Length != 0)
        {
            throw DtlsException.IllegalParameter("the ServerHello's legacy fields");
        }

        foreach (ushort type in hello.Extensions.Types)
        {
            bool allowed = type switch
            {
                ExtensionType.SupportedVersions or ExtensionType.KeyShare or ExtensionType.Cookie =>
                    true,
                ExtensionType.ConnectionId or ExtensionType.ReturnRoutabilityCheck =>
                    Context.Extensions.WasOffered(type),
                _ => false,
            };
            if (!allowed)
            {
                throw new DtlsException(
                    DtlsAlert.UnsupportedExtension,
                    isRemote: false,
                    $"The server answered with extension {type}, which a ServerHello does not carry."
                );
            }
        }

        return suite;
    }

    // The server wants a different key share, a cookie, or both (RFC 9846 section 4.2.4, RFC 9147 section 5.1): the
    // ClientHello is sent again with them, and the transcript keeps the first one as its hash. Nothing changes until
    // the whole request has proven usable.
    private void ReceiveHelloRetryRequest(
        HandshakeMessage message,
        ServerHello request,
        CipherSuiteInfo suite
    )
    {
        if (_retried is not null)
        {
            throw DtlsException.Unexpected("a second HelloRetryRequest");
        }

        DtlsNamedGroup group = default;
        if (request.Extensions.TryGet(ExtensionType.KeyShare, out ReadOnlySpan<byte> selected))
        {
            group = Messages13.ReadSelectedGroup(selected);
            if (!KeyExchange13.IsSupported(group) || _offers.Exists(offer => offer.Group == group))
            {
                throw DtlsException.IllegalParameter(
                    $"the HelloRetryRequest asks for the group {group}"
                );
            }
        }

        byte[] cookie = request.Extensions.TryGet(
            ExtensionType.Cookie,
            out ReadOnlySpan<byte> cookieData
        )
            ? Messages13.ReadCookie(cookieData)
            : [];
        if (group == default && cookie.Length == 0)
        {
            throw DtlsException.IllegalParameter("a HelloRetryRequest that changes nothing");
        }

        if (group != default)
        {
            ForgetOffers();
            _offers.Add(KeyExchange13.Offer(group));
        }

        _retried = suite;
        _cookie13 = cookie;
        _hellos.ReplaceWithMessageHash(suite.PrfHash);
        _hellos.Add13(message.Type, message.Body);
        Context.Logger.RetryRequested();
        Send();
    }
}
