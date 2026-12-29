using System.Security.Cryptography;
using Dtls.Core.Crypto;
using Dtls.Core.Handshake;
using Dtls.Core.Records;

namespace Dtls.Core.Protocol;

// The server's side until it answers a ClientHello with a handshake. With the cookie exchange on it keeps nothing for a
// client but the ClientHello being reassembled until the client has returned a cookie (RFC 6347 section 4.2.1, RFC
// 9147 section 5.1). What it cannot read before then is dropped, and an offer it cannot take is answered with the alert
// and forgotten: the hello may come from a forged address, and the genuine client's may follow. A listener has it only
// screen its clients, and starts a connection for those that have returned a cookie.
internal sealed class ServerStart(HandshakeContext context, bool screensOnly = false)
    : HandshakeFlow(context)
{
    // More identities than a client has use for; each costs the application a lookup.
    private const int MaximumIdentities = 8;

    // The last ClientHello carried a cookie this server made for its address.
    public bool AddressProven { get; private set; }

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
            // RFC 9147 section 5: the client's legacy_session_id is not echoed.
            [],
            (ushort)suite.Suite,
            extensions
        );
    }

    private HandshakeFlow Screen(HandshakeMessage message, RecordNumber number)
    {
        AddressProven = false;

        // An answer reuses the ClientHello's record sequence number, so the server needs no state to number its records
        // (RFC 6347 sections 4.2.1 and 4.2.2).
        Context.Writer.AdvanceSequence(0, number.Sequence);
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
        catch (DtlsException error) when (!AddressProven)
        {
            Context.Logger.ClientHelloRefused(error.Message);
            if (!error.MayBeForged)
            {
                Context.SendAlert(error.Alert, fatal: true);
            }

            Context.Reassembler.Restart(checked((ushort)(message.MessageSeq + 1)));
            return this;
        }

        if (Context.Cookies.IsValid(hello))
        {
            AddressProven = true;
            return screensOnly ? this : Start12(message);
        }

        // The HelloVerifyRequest reuses the ClientHello's message sequence number too.
        AnswerAndForget(
            message,
            HandshakeType.HelloVerifyRequest,
            new HelloVerifyRequest(Context.Cookies.ForVerifyRequest(hello)).Encode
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
        Choice13 choice = Choose13(hello);
        if (hello.Extensions.TryGet(ExtensionType.Cookie, out ReadOnlySpan<byte> cookie))
        {
            return AcceptRetried(message, hello, choice, cookie);
        }

        bool complete = choice.Share is not null || !choice.UsesKeyExchange;
        if (complete && !Settings.CookieExchange)
        {
            return Answer13(message, hello, choice, new Transcript());
        }

        if (!complete && choice.WantedGroup == default)
        {
            throw DtlsException.HandshakeFailure(
                "the client offers no elliptic curve group this server uses"
            );
        }

        // The cookie costs a round trip already, so the preferred group is asked for along with it where the client
        // names it without a share.
        Retry(
            message,
            hello,
            choice.Suite,
            choice.WantedGroup == choice.Group ? default : choice.WantedGroup
        );
        return this;
    }

    // The suite, the pre-shared key if there is one to use, and the key exchange.
    private Choice13 Choose13(ClientHello hello)
    {
        Extensions extensions = hello.Extensions;
        var offered = OfferedPsks.From(extensions);
        bool namesGroups = extensions.TryGet(
            ExtensionType.SupportedGroups,
            out ReadOnlySpan<byte> groupData
        );
        bool hasShares = extensions.TryGet(
            ExtensionType.KeyShare,
            out ReadOnlySpan<byte> shareData
        );
        ReadOnlySpan<byte> modes = default;

        // RFC 9846 sections 4.3.9 and 9.2.
        if (
            namesGroups != hasShares
            || (
                offered is null
                    ? !namesGroups || !extensions.Contains(ExtensionType.SignatureAlgorithms)
                    : !extensions.TryGet(ExtensionType.PskKeyExchangeModes, out modes)
            )
        )
        {
            throw new DtlsException(
                DtlsAlert.MissingExtension,
                isRemote: false,
                "The DTLS 1.3 ClientHello lacks an extension that its others need."
            );
        }

        // RFC 9846 section 4.3.8: of the shares the client sent, the one this server prefers. A client that sent none
        // this server uses gets a HelloRetryRequest; one whose share is usable but not preferred is not asked again,
        // which would cost a round trip.
        List<(DtlsNamedGroup Group, byte[] Key)> shares = hasShares
            ? Messages13.ReadClientKeyShares(shareData)
            : [];
        List<DtlsNamedGroup> groups = namesGroups
            ? HelloExtensions.ReadSupportedGroups(groupData)
            : [];
        (DtlsNamedGroup group, byte[]? share) = KeyExchange13
            .SupportedGroups.Select(g => shares.Find(s => s.Group == g))
            .FirstOrDefault(static s => s.Key is not null);
        DtlsNamedGroup wanted = KeyExchange13.SupportedGroups.FirstOrDefault(groups.Contains);

        if (offered is not null)
        {
            bool alone =
                Settings.UsePskAlone && Messages13.OffersPskMode(modes, PskKeyExchangeMode.KeyOnly);
            bool exchanges =
                Messages13.OffersPskMode(modes, PskKeyExchangeMode.KeyExchange)
                && (share is not null || wanted != default);
            if ((alone || exchanges) && SelectPsk(hello, offered) is var (suite, psk))
            {
                return alone
                    ? new Choice13(suite, psk, Group: default, Share: null, WantedGroup: default)
                    : new Choice13(suite, psk, group, share, wanted);
            }
        }

        if (Settings.Credentials.IsEmpty)
        {
            throw DtlsException.UnknownPreSharedKey();
        }

        CipherSuiteInfo chosen = SuitesOffered(hello).FirstOrDefault();
        return chosen.Suite != default
            ? new Choice13(chosen, Psk: null, group, share, wanted)
            : throw DtlsException.HandshakeFailure(
                "the client offers no DTLS 1.3 cipher suite this server uses"
            );
    }

    private IEnumerable<CipherSuiteInfo> SuitesOffered(ClientHello hello) =>
        Settings.CipherSuites13.Where(s => hello.CipherSuites.Contains((ushort)s.Suite));

    // The first key the client names that this server knows, with a cipher suite for its hash. An unknown one is ignored
    // (RFC 9846 section 4.3.11).
    private (CipherSuiteInfo Suite, SelectedPsk Psk)? SelectPsk(
        ClientHello hello,
        OfferedPsks offered
    )
    {
        for (int i = 0; i < Math.Min(offered.Identities.Length, MaximumIdentities); i++)
        {
            byte[] identity = offered.Identities[i].Identity;
            Psk13 psk;
            if (Context.Sessions.Open(identity, DtlsProtocols.Dtls13) is { } session)
            {
                psk = Psk13.From(identity, session);
            }
            else if (Settings.PreSharedKeySelector?.Invoke(identity) is { } key)
            {
                psk = Psk13.From(key);
            }
            else
            {
                continue;
            }

            CipherSuiteInfo suite = SuitesOffered(hello).FirstOrDefault(s => s.PrfHash == psk.Hash);
            if (suite.Suite != default)
            {
                return (suite, new SelectedPsk(psk, i));
            }
        }

        return null;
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
        byte[] cookie = Context.Cookies.ForRetryRequest(
            new RetryCookie(first.Hash(suite.PrfHash), group),
            suite,
            hello
        );
        AnswerAndForget(
            message,
            HandshakeType.ServerHello,
            RetryRequest(suite, group, cookie).Encode
        );
    }

    // The second ClientHello: it must answer the HelloRetryRequest that carried its cookie, from which the transcript
    // is rebuilt.
    private HandshakeFlow AcceptRetried(
        HandshakeMessage message,
        ClientHello hello,
        Choice13 choice,
        ReadOnlySpan<byte> cookieData
    )
    {
        byte[] cookie = Messages13.ReadCookie(cookieData);
        if (
            !Context.Cookies.TryOpen(cookie, choice.Suite, hello, out RetryCookie content)
            || (content.Group != default && choice.Group != content.Group)
            || (choice.UsesKeyExchange && choice.Share is null)
        )
        {
            // RFC 9147 section 5.1. The server keeps no state for the client, so it answers and forgets.
            Context.Logger.CookieRefused();
            Context.SendAlert(DtlsAlert.IllegalParameter, fatal: true);
            Context.Reassembler.Restart(checked((ushort)(message.MessageSeq + 1)));
            return this;
        }

        AddressProven = true;
        if (screensOnly)
        {
            return this;
        }

        Transcript transcript = new();
        transcript.Add13(HandshakeType.MessageHash, content.FirstHelloHash);
        transcript.Add13(
            HandshakeType.ServerHello,
            Context.Flights.Encode(RetryRequest(choice.Suite, content.Group, cookie).Encode)
        );

        // The HelloRetryRequest was this server's message 0; the ServerHello is 1.
        Context.Flights.NextSequence = 1;
        return Answer13(message, hello, choice, transcript);
    }

    // Answers a ClientHello that follows the messages in the transcript. The one pre-shared key chosen has to be proven
    // before it is used, and only that one (RFC 9846 section 4.3.11).
    private HandshakeFlow Answer13(
        HandshakeMessage message,
        ClientHello hello,
        Choice13 choice,
        Transcript transcript
    )
    {
        if (
            choice.Psk is { } selected
            && OfferedPsks.From(hello.Extensions) is { } offered
            && !CryptographicOperations.FixedTimeEquals(
                selected.Psk.Binder(transcript, message.Body, offered.BindersLength),
                offered.Binders[selected.Index]
            )
        )
        {
            transcript.Dispose();
            throw DtlsException.WrongPreSharedKey();
        }

        transcript.Add13(message.Type, message.Body);
        return Continue(
            DtlsProtocols.Dtls13,
            () => new ServerHandshake13(Context, choice.Suite, transcript, choice.Psk),
            handshake =>
            {
                handshake.Answer(hello, choice.Group, choice.Share);
                return handshake;
            }
        );
    }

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
