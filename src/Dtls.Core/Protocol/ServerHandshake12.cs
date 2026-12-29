using System.Security.Cryptography;
using Dtls.Core.Crypto;
using Dtls.Core.Handshake;
using Dtls.Core.Records;

namespace Dtls.Core.Protocol;

// The server's side of a DTLS 1.2 handshake from the ClientHello it answers on (RFC 6347 section 4.2.4 flights 4 to
// 6).
internal sealed class ServerHandshake12 : Handshake12
{
    // TLS_EMPTY_RENEGOTIATION_INFO_SCSV (RFC 5746 section 3.3).
    private const ushort EmptyRenegotiationInfoScsv = 0x00FF;

    private bool _secureRenegotiation;
    private bool _pointFormatsOffered;
    private List<SignatureScheme> _signatureSchemes = [];
    private KeyShare? _keyShare;

    // Whose ticket the client sent, when the session is resumed.
    private Session? _resumed;
    private byte[] _sessionId = [];

    // The ServerHello announced a ticket.
    private bool _issuesTicket;

    public ServerHandshake12(HandshakeContext context)
        : base(context) => Step = HandshakeStep.ClientHello;

    private bool RequestsCertificate => Settings.ClientCertificateRequired && !UsesPsk;

    public override HandshakeFlow Receive(HandshakeMessage message)
    {
        switch (Step, message.Type)
        {
            case (HandshakeStep.ClientHello, HandshakeType.ClientHello):
                DtlsNamedGroup group = ReceiveClientHello(ClientHello.Decode(message.Body));
                Transcript.Add(message);
                Context.Flights.NextSequence = message.MessageSeq;
                if (_resumed is { } session)
                {
                    SendResumptionFlight(session);
                    Step = HandshakeStep.Finished;
                    break;
                }

                SendServerHelloFlight(group);
                Step = RequestsCertificate
                    ? HandshakeStep.ClientCertificate
                    : HandshakeStep.ClientKeyExchange;
                break;
            case (HandshakeStep.ClientCertificate, HandshakeType.Certificate):
                var certificate = CertificateMessage.Decode(
                    Context.Certificates.RemoteType,
                    message.Body
                );
                if (certificate.Chain.IsEmpty)
                {
                    throw DtlsException.HandshakeFailure(
                        "the client sent no certificate, and one is required"
                    );
                }

                Negotiated.Peer = Context.Identify(certificate.Type, certificate.Chain);
                Transcript.Add(message);
                Step = HandshakeStep.ClientKeyExchange;
                break;
            case (HandshakeStep.ClientKeyExchange, HandshakeType.ClientKeyExchange):
                byte[] premasterSecret = UsesPsk
                    ? ReceivePskKeyExchange(message.Body)
                    : AgreeOnSecret(ClientKeyExchange.Decode(message.Body).PublicKey);
                Transcript.Add(message);
                DeriveKeys(premasterSecret);
                Step = Negotiated.RemoteKey is not null
                    ? HandshakeStep.ClientCertificateVerify
                    : HandshakeStep.Finished;
                break;
            case (HandshakeStep.ClientCertificateVerify, HandshakeType.CertificateVerify):
                var verify = CertificateVerify.Decode(message.Body);
                // ! This step follows only a certificate.
                if (
                    !Signatures.Verify(
                        Negotiated.RemoteKey!,
                        verify.Scheme,
                        Transcript.Bytes,
                        verify.Signature
                    )
                )
                {
                    throw DtlsException.DecryptError("the client's CertificateVerify");
                }

                Transcript.Add(message);
                Step = HandshakeStep.Finished;
                break;
            case (HandshakeStep.Finished, HandshakeType.Finished):
                ReceiveFinished(message);
                if (_resumed is not null)
                {
                    Context.Flights.Answered();
                }
                else
                {
                    Flight last = new();
                    AddTicket(last);
                    SendFinished(last, expectsAnswer: false);
                }

                Step = HandshakeStep.Done;
                Result = Secrets;
                break;
            default:
                throw Unexpected(message);
        }

        return this;
    }

    public override void Dispose()
    {
        base.Dispose();
        _keyShare?.Dispose();
    }

    private byte[] AgreeOnSecret(byte[] publicKey)
    {
        // ! This side sent its share before.
        Negotiated.Group = _keyShare!.Group;
        return _keyShare.DeriveSecret(publicKey);
    }

    private byte[] ReceivePskKeyExchange(ReadOnlySpan<byte> body)
    {
        bool ephemeral = Negotiated.CipherSuite.Ephemeral;
        var exchange = ClientKeyExchangePsk.Decode(body, ephemeral);
        DtlsPreSharedKey key = Settings.PreSharedKeySelector?.Invoke(exchange.Identity)
            ?? throw DtlsException.UnknownPreSharedKey();
        byte[] ecdheSecret = ephemeral ? AgreeOnSecret(exchange.PublicKey) : [];
        byte[] premasterSecret = KeySchedule.PremasterSecret(ecdheSecret, key.Key.Span);
        CryptographicOperations.ZeroMemory(ecdheSecret);
        Negotiated.PreSharedKeyIdentity = key.Identity;
        return premasterSecret;
    }

    // Takes what this server uses of the client's offers; returns the group for the key exchange, default for a suite
    // without one.
    private DtlsNamedGroup ReceiveClientHello(ClientHello hello)
    {
        // DTLS versions count down: a client whose highest version is above 0xFEFD offers only DTLS 1.0.
        if (hello.Version > ProtocolVersion.Dtls12)
        {
            throw new DtlsException(
                DtlsAlert.ProtocolVersion,
                isRemote: false,
                $"The client offers version 0x{hello.Version:X4}; Dtls.Core speaks DTLS 1.2."
            );
        }

        // A client that names no groups accepts any (RFC 8422 section 4); the server's preference decides.
        Extensions extensions = hello.Extensions;
        List<DtlsNamedGroup>? groups = extensions.TryGet(
            ExtensionType.SupportedGroups,
            out ReadOnlySpan<byte> groupData
        )
            ? HelloExtensions.ReadSupportedGroups(groupData)
            : null;
        DtlsNamedGroup group = KeyShare.SupportedGroups.FirstOrDefault(g =>
            groups is null || groups.Contains(g)
        );
        LocalCredential? credential = Context.Certificates.SelectLocal(extensions);
        CipherSuiteInfo suite = Settings.CipherSuites.FirstOrDefault(s =>
            hello.CipherSuites.Contains((ushort)s.Suite)
            && (group != default || !s.Ephemeral)
            && (
                s.Authentication == AuthenticationKind.PreSharedKey
                || s.Authentication == credential?.Authentication
            )
        );
        if (suite.Suite == default)
        {
            if (credential is null && !Settings.Credentials.IsEmpty)
            {
                throw DtlsException.UnsupportedCertificate(
                    "the client takes no certificate type this server has"
                );
            }

            throw DtlsException.HandshakeFailure(
                group == default
                    ? "the client offers no elliptic curve group this server uses"
                    : "the client offers no cipher suite this server uses"
            );
        }

        Context.PeerRandom = hello.Random;
        CheckSecurityExtensions(hello);
        if (TakeSession(hello) is { } session)
        {
            suite = Settings.CipherSuites.First(s => s.Suite == session.Suite);
        }

        Negotiated.CipherSuite = suite;
        _issuesTicket =
            Settings.SessionTickets is not null
            && ExtendedMasterSecret
            && !UsesPsk
            && extensions.Contains(ExtensionType.SessionTicket);
        if (extensions.TryGet(ExtensionType.SignatureAlgorithms, out ReadOnlySpan<byte> schemes))
        {
            _signatureSchemes = HelloExtensions.ReadSignatureAlgorithms(schemes);
        }

        if (RequestsCertificate && _resumed is null)
        {
            Context.Certificates.SelectRemote(extensions);
        }

        Context.Extensions.Select(extensions);
        return suite.Ephemeral ? group : default;
    }

    // The session of the client's ticket. One this server does not take leads to a full handshake (RFC 5077 section 3.2),
    // as does one whose cipher suite is no longer on offer or that the client would resume without the extended master
    // secret.
    private Session? TakeSession(ClientHello hello)
    {
        if (
            !ExtendedMasterSecret
            || !hello.Extensions.TryGet(ExtensionType.SessionTicket, out ReadOnlySpan<byte> ticket)
            || Context.Sessions.Open(ticket, DtlsProtocols.Dtls12) is not { } session
            || !hello.CipherSuites.Contains((ushort)session.Suite)
            || !Settings.CipherSuites.Any(s => s.Suite == session.Suite)
        )
        {
            return null;
        }

        _resumed = session;
        _sessionId = hello.SessionId;
        return session;
    }

    private void CheckSecurityExtensions(ClientHello hello)
    {
        Extensions extensions = hello.Extensions;
        ExtendedMasterSecret = extensions.Contains(ExtensionType.ExtendedMasterSecret);
        if (!ExtendedMasterSecret && Settings.RequireExtendedMasterSecret)
        {
            throw DtlsException.HandshakeFailure(
                "the client does not offer the extended master secret"
            );
        }

        // RFC 5746 section 3.6: the empty extension or the SCSV says the client supports secure renegotiation, and only
        // then is the extension answered. ec_point_formats is answered only when the client sent it (RFC 8422 section
        // 5.2); no extension goes back unasked (RFC 5246 section 7.4.1.4).
        bool renegotiationInfo = extensions.TryGet(
            ExtensionType.RenegotiationInfo,
            out ReadOnlySpan<byte> renegotiation
        );
        if (renegotiationInfo && !HelloExtensions.IsEmptyRenegotiationInfo(renegotiation))
        {
            throw DtlsException.HandshakeFailure("the client's renegotiation_info is not empty");
        }

        _secureRenegotiation =
            renegotiationInfo || hello.CipherSuites.Contains(EmptyRenegotiationInfoScsv);
        _pointFormatsOffered = extensions.TryGet(
            ExtensionType.EcPointFormats,
            out ReadOnlySpan<byte> formats
        );
        if (_pointFormatsOffered && !HelloExtensions.OffersUncompressedPoints(formats))
        {
            throw DtlsException.IllegalParameter("the client does not accept uncompressed points");
        }
    }

    private HandshakeMessage Hello()
    {
        Extensions extensions = new();
        if (_secureRenegotiation)
        {
            _ = extensions.Add(
                ExtensionType.RenegotiationInfo,
                HelloExtensions.EmptyRenegotiationInfo()
            );
        }

        if (_pointFormatsOffered)
        {
            _ = extensions.Add(ExtensionType.EcPointFormats, HelloExtensions.PointFormats());
        }

        if (ExtendedMasterSecret)
        {
            _ = extensions.Add(ExtensionType.ExtendedMasterSecret, []);
        }

        if (_issuesTicket)
        {
            _ = extensions.Add(ExtensionType.SessionTicket, []);
        }

        Context.Extensions.AnswerConnectionIds(extensions);
        Context.Extensions.Answer(extensions);
        if (!UsesPsk && !Negotiated.IsResumed)
        {
            Context.Certificates.Answer(extensions);
        }

        return Context.Flights.Message(
            HandshakeType.ServerHello,
            new ServerHello(
                Context.LocalRandom,
                _sessionId,
                (ushort)Negotiated.CipherSuite.Suite,
                extensions
            ).Encode
        );
    }

    // The ticket the ServerHello announced; an empty one when there can be none after all (RFC 5077 section 3.3).
    private void AddTicket(Flight flight)
    {
        if (!_issuesTicket)
        {
            return;
        }

        // ! The secrets are derived before a ticket is due.
        (byte[] ticket, uint lifetime) = Context.Sessions.Issue(Secrets!.MasterSecret) ?? ([], 0);
        Add(
            flight,
            Context.Flights.Message(
                HandshakeType.NewSessionTicket,
                new NewSessionTicket(lifetime, 0, [], ticket).Encode12
            )
        );
    }

    // The server's only flight when a session is resumed: ServerHello, a new ticket and its Finished (RFC 5077 section
    // 3.1).
    private void SendResumptionFlight(Session session)
    {
        Resume(session);
        Flight flight = new();
        Add(flight, Hello());
        AddTicket(flight);
        SendFinished(flight, expectsAnswer: true);
    }

    // Flight 4: ServerHello, Certificate, ServerKeyExchange, CertificateRequest when the client must authenticate, and
    // ServerHelloDone. With a pre-shared key no certificate is sent or asked for (RFC 4279 section 2).
    private void SendServerHelloFlight(DtlsNamedGroup group)
    {
        Flight flight = new();
        Add(flight, Hello());
        if (!UsesPsk)
        {
            // ! A suite authenticated by certificate is chosen only with one.
            LocalCredential credential = Context.Certificates.Local!;
            Add(
                flight,
                Context.Flights.Message(
                    HandshakeType.Certificate,
                    new CertificateMessage(credential.Type, credential.Chain).Encode
                )
            );
            Add(flight, SignedKeyExchange(credential, Offer(group)));
        }
        else if (Negotiated.CipherSuite.Ephemeral)
        {
            Add(
                flight,
                Context.Flights.Message(
                    HandshakeType.ServerKeyExchange,
                    new ServerKeyExchangePsk(Offer(group)).Encode
                )
            );
        }

        if (RequestsCertificate)
        {
            CertificateRequest request = new(
                [ClientCertificateType.EcdsaSign, ClientCertificateType.RsaSign],
                Signatures.Accepted
            );
            Add(flight, Context.Flights.Message(HandshakeType.CertificateRequest, request.Encode));
        }

        Add(flight, Context.Flights.Message(HandshakeType.ServerHelloDone, static _ => { }));
        Context.SendFlight(flight);
    }

    private EcdhParameters Offer(DtlsNamedGroup group)
    {
        _keyShare?.Dispose();
        _keyShare = KeyShare.Create(group);
        return new EcdhParameters(group, _keyShare.PublicKey);
    }

    private HandshakeMessage SignedKeyExchange(
        LocalCredential credential,
        EcdhParameters parameters
    )
    {
        SignatureScheme scheme = Signatures.Choose(credential, _signatureSchemes);
        byte[] signature = Signatures.Sign(
            credential,
            scheme,
            [.. Context.ClientRandom, .. Context.ServerRandom, .. parameters.ToArray()]
        );
        return Context.Flights.Message(
            HandshakeType.ServerKeyExchange,
            new ServerKeyExchange(parameters, scheme, signature).Encode
        );
    }
}
