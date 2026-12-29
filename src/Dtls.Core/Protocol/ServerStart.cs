using Dtls.Core.Crypto;
using Dtls.Core.Handshake;
using Dtls.Core.Records;

namespace Dtls.Core.Protocol;

// The server's side until it answers a ClientHello with a handshake. With the cookie exchange on it keeps nothing for a
// client but the ClientHello being reassembled until the client has returned a cookie (RFC 6347 section 4.2.1, RFC
// 9147 section 5.1). What it cannot read before then is dropped, and an offer it cannot take is answered with the alert
// and forgotten: the hello may come from a forged address, and the genuine client's may follow.
internal sealed class ServerStart(HandshakeContext context) : HandshakeFlow(context)
{
    private readonly CookieProtector _cookies = new();

    // The ClientHello being read carries a cookie this server made for its address.
    private bool _addressProven;

    // A handshake record from a client that has not proven its address.
    public HandshakeFlow Receive(RecordNumber number, ReadOnlySpan<byte> record)
    {
        while (HandshakeFragment.TryReadNext(ref record, out HandshakeFragment fragment))
        {
            if (fragment.Type != HandshakeType.ClientHello)
            {
                continue;
            }

            // A ClientHello with another message_seq starts over: it is a new or retransmitted one.
            HandshakeReassembler reassembler = Context.Reassembler;
            if (fragment.MessageSeq != reassembler.Next)
            {
                reassembler.Restart(fragment.MessageSeq);
            }

            _ = reassembler.Add(fragment, authenticated: false);
            if (reassembler.TryDequeue(out HandshakeMessage message))
            {
                return Screen(message, number);
            }
        }

        return this;
    }

    // A ClientHello from a client whose address is known to be its own.
    public override HandshakeFlow Receive(HandshakeMessage message)
    {
        if (message.Type != HandshakeType.ClientHello)
        {
            throw DtlsException.Unexpected(
                $"{message.Type} where the server expected a ClientHello"
            );
        }

        var hello = ClientHello.Decode(message.Body);
        return Chooses13(hello) ? Start13(message, hello) : Start12(message);
    }

    public override void Dispose() { }

    // The HelloRetryRequest for the suite, a group and a cookie; the same when it is sent and when the transcript is
    // rebuilt from the cookie.
    private static ServerHello RetryRequest(
        ClientHello hello,
        CipherSuiteInfo suite,
        DtlsNamedGroup group,
        byte[] cookie
    )
    {
        Extensions extensions = new Extensions().Add(
            ExtensionType.SupportedVersions,
            Messages13.SelectedVersion(ProtocolVersion.Dtls13)
        );
        if (group != default)
        {
            _ = extensions.Add(ExtensionType.KeyShare, Messages13.SelectedGroup(group));
        }

        _ = extensions.Add(ExtensionType.Cookie, Messages13.Cookie(cookie));
        return new ServerHello(
            Messages13.HelloRetryRequestRandom.ToArray(),
            hello.SessionId,
            (ushort)suite.Suite,
            extensions
        );
    }

    private HandshakeFlow Screen(HandshakeMessage message, RecordNumber number)
    {
        _addressProven = false;
        ClientHello hello;
        try
        {
            hello = ClientHello.Decode(message.Body);
            if (Chooses13(hello))
            {
                // A DTLS 1.3 handshake exchanges its cookie in a HelloRetryRequest.
                return Start13(message, hello);
            }
        }
        catch (DtlsException error) when (!_addressProven)
        {
            Context.Logger.ClientHelloRefused(error.Message);
            if (!error.MayBeForged)
            {
                Context.SendAlert(error.Alert, fatal: true);
            }

            Context.Reassembler.Restart(checked((ushort)(message.MessageSeq + 1)));
            return this;
        }

        if (_cookies.IsValid(hello))
        {
            return Start12(message);
        }

        // The HelloVerifyRequest reuses the ClientHello's message and record sequence numbers, so answering needs no
        // state (RFC 6347 sections 4.2.1 and 4.2.2).
        Context.Writer.AdvanceSequence(0, number.Sequence);
        AnswerAndForget(
            message,
            HandshakeType.HelloVerifyRequest,
            new HelloVerifyRequest(_cookies.ForVerifyRequest(hello)).Encode
        );
        return this;
    }

    // Whether the handshake is a DTLS 1.3 one. A client that sends supported_versions is taken at its word there, and
    // one that does not speaks DTLS 1.2 at most (RFC 9846 section 4.3.1).
    private bool Chooses13(ClientHello hello)
    {
        bool lists = hello.Extensions.TryGet(
            ExtensionType.SupportedVersions,
            out ReadOnlySpan<byte> versions
        );
        if (
            lists
            && Settings.Allows13
            && Messages13.OffersVersion(versions, ProtocolVersion.Dtls13)
        )
        {
            return true;
        }

        if (
            Settings.Allows12
            && (!lists || Messages13.OffersVersion(versions, ProtocolVersion.Dtls12))
        )
        {
            return false;
        }

        throw new DtlsException(
            DtlsAlert.ProtocolVersion,
            isRemote: false,
            "The client offers no DTLS version this server allows."
        );
    }

    private HandshakeFlow Start12(HandshakeMessage message)
    {
        if (Settings.Allows13)
        {
            // A server that speaks DTLS 1.3 marks a DTLS 1.2 ServerHello (RFC 9846 section 4.2.3).
            Messages13.DowngradeSentinel.CopyTo(Context.LocalRandom.AsSpan(24));
        }

        return Continue(
            DtlsProtocols.Dtls12,
            () => new ServerHandshake12(Context),
            handshake => handshake.Receive(message)
        );
    }

    private HandshakeFlow Start13(HandshakeMessage message, ClientHello hello)
    {
        CipherSuiteInfo suite = Settings.CipherSuites13.FirstOrDefault(s =>
            hello.CipherSuites.Contains((ushort)s.Suite)
        );
        if (suite.Suite == default)
        {
            throw DtlsException.HandshakeFailure(
                "the client offers no DTLS 1.3 cipher suite this server uses"
            );
        }

        Extensions extensions = hello.Extensions;
        if (
            !extensions.Contains(ExtensionType.SignatureAlgorithms)
            || !extensions.TryGet(ExtensionType.SupportedGroups, out ReadOnlySpan<byte> groupData)
            || !extensions.TryGet(ExtensionType.KeyShare, out ReadOnlySpan<byte> shareData)
        )
        {
            throw new DtlsException(
                DtlsAlert.MissingExtension,
                isRemote: false,
                "A DTLS 1.3 ClientHello needs signature_algorithms, supported_groups and key_share."
            );
        }

        // RFC 9846 section 4.3.8: of the shares the client sent, the one this server prefers. A client that sent none
        // this server uses gets a HelloRetryRequest; one whose share is usable but not preferred is not asked again,
        // which would cost a round trip.
        List<(DtlsNamedGroup Group, byte[] Key)> shares = Messages13.ReadClientKeyShares(shareData);
        (DtlsNamedGroup group, byte[]? share) = KeyExchange13
            .SupportedGroups.Select(g => shares.Find(s => s.Group == g))
            .FirstOrDefault(static s => s.Key is not null);

        if (extensions.TryGet(ExtensionType.Cookie, out ReadOnlySpan<byte> cookie))
        {
            return AcceptRetried(message, hello, suite, group, share, cookie);
        }

        if (share is not null && !Settings.CookieExchange)
        {
            Transcript transcript = new();
            transcript.Add13(message.Type, message.Body);
            return Answer13(hello, suite, transcript, group, share);
        }

        // The cookie costs a round trip already, so the preferred group is asked for along with it where the client
        // names it without a share.
        List<DtlsNamedGroup> groups = HelloExtensions.ReadSupportedGroups(groupData);
        DtlsNamedGroup wanted = KeyExchange13.SupportedGroups.FirstOrDefault(groups.Contains);
        if (share is null && wanted == default)
        {
            throw DtlsException.HandshakeFailure(
                "the client offers no elliptic curve group this server uses"
            );
        }

        Retry(message, hello, suite, wanted == group ? default : wanted);
        return this;
    }

    // Asks for the ClientHello again with a cookie and, when needed, a key share for a group this server uses.
    private void Retry(
        HandshakeMessage message,
        ClientHello hello,
        CipherSuiteInfo suite,
        DtlsNamedGroup group
    )
    {
        using Transcript first = new();
        first.Add13(message.Type, message.Body);
        byte[] cookie = _cookies.ForRetryRequest(
            new RetryCookie(first.Hash(suite.PrfHash), group),
            suite,
            hello
        );
        AnswerAndForget(
            message,
            HandshakeType.ServerHello,
            RetryRequest(hello, suite, group, cookie).Encode
        );
    }

    // The second ClientHello: it must answer the HelloRetryRequest that carried its cookie, from which the transcript
    // is rebuilt.
    private HandshakeFlow AcceptRetried(
        HandshakeMessage message,
        ClientHello hello,
        CipherSuiteInfo suite,
        DtlsNamedGroup group,
        byte[]? share,
        ReadOnlySpan<byte> cookieData
    )
    {
        byte[] cookie = Messages13.ReadCookie(cookieData);
        if (
            !_cookies.TryOpen(cookie, suite, hello, out RetryCookie content)
            || (content.Group != default && group != content.Group)
            || share is null
        )
        {
            // RFC 9147 section 5.1. The server keeps no state for the client, so it answers and forgets.
            Context.Logger.CookieRefused();
            Context.SendAlert(DtlsAlert.IllegalParameter, fatal: true);
            Context.Reassembler.Restart(checked((ushort)(message.MessageSeq + 1)));
            return this;
        }

        _addressProven = true;
        Transcript transcript = new();
        transcript.Add13(HandshakeType.MessageHash, content.FirstHelloHash);
        transcript.Add13(
            HandshakeType.ServerHello,
            Context.Flights.Encode(RetryRequest(hello, suite, content.Group, cookie).Encode)
        );
        transcript.Add13(message.Type, message.Body);

        // The HelloRetryRequest was this server's message 0; the ServerHello is 1.
        Context.Flights.NextSequence = 1;
        return Answer13(hello, suite, transcript, group, share);
    }

    private HandshakeFlow Answer13(
        ClientHello hello,
        CipherSuiteInfo suite,
        Transcript transcript,
        DtlsNamedGroup group,
        byte[] share
    ) =>
        Continue(
            DtlsProtocols.Dtls13,
            () => new ServerHandshake13(Context, suite, transcript),
            handshake =>
            {
                handshake.Answer(hello, group, share);
                return handshake;
            }
        );

    // Goes on in the version chosen. When the ClientHello turns out unusable the server is still here, ready for
    // another.
    private HandshakeFlow Continue<THandshake>(
        DtlsProtocols version,
        Func<THandshake> create,
        Func<THandshake, HandshakeFlow> start
    )
        where THandshake : HandshakeFlow
    {
        Context.SelectVersion(version);
        THandshake handshake = create();
        try
        {
            return start(handshake);
        }
        catch
        {
            Negotiated.Version = DtlsProtocols.None;
            handshake.Dispose();
            throw;
        }
    }

    // Answers a ClientHello and forgets it, ready for the next one: it is answered again whenever it is sent again.
    private void AnswerAndForget(
        HandshakeMessage message,
        HandshakeType type,
        Action<Wire.WireWriter> encode
    )
    {
        Context.Reassembler.Restart(checked((ushort)(message.MessageSeq + 1)));
        Context.Flights.SendOnce(
            new HandshakeMessage(type, message.MessageSeq, Context.Flights.Encode(encode))
        );
        Context.Logger.CookieSent();
    }
}
