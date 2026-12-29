using System.Security.Cryptography;
using Dtls.Core.Crypto;
using Dtls.Core.Handshake;
using Dtls.Core.Records;
using Dtls.Core.Wire;

namespace Dtls.Core.Protocol;

// The client's side of a DTLS 1.2 handshake from the ServerHello on (RFC 6347 section 4.2.4 flights 4 to 6).
internal sealed class ClientHandshake12 : Handshake12
{
    // The session the ClientHello offers to resume.
    private readonly CachedSession? _offered;
    private CertificateRequest? _certificateRequest;
    private NewSessionTicket? _ticket;
    private KeyShare? _keyShare;
    private byte[] _ecdheSecret = [];
    private bool _ticketAnnounced;

    // The ClientHello the server answers starts the transcript.
    public ClientHandshake12(
        HandshakeContext context,
        HandshakeMessage clientHello,
        CachedSession? offered
    )
        : base(context)
    {
        _offered = offered;
        Transcript.Add(clientHello);
        Step = HandshakeStep.ServerHello;
    }

    public override HandshakeFlow Receive(HandshakeMessage message)
    {
        switch (Step, message.Type)
        {
            case (HandshakeStep.ServerHello, HandshakeType.ServerHello):
                ReceiveServerHello(ServerHello.Decode(message.Body));
                Transcript.Add(message);
                Step = (Negotiated.IsResumed, UsesPsk) switch
                {
                    (true, _) => LastStep(),
                    (_, true) => HandshakeStep.ServerKeyExchange,
                    _ => HandshakeStep.ServerCertificate,
                };
                break;
            case (HandshakeStep.ServerCertificate, HandshakeType.Certificate):
                var certificate = CertificateMessage.Decode(
                    Context.Certificates.RemoteType,
                    message.Body
                );
                if (certificate.Chain.IsEmpty)
                {
                    throw DtlsException.HandshakeFailure("the server sent no certificate");
                }

                Negotiated.Peer = Context.Identify(certificate.Type, certificate.Chain);
                Transcript.Add(message);
                Step = HandshakeStep.ServerKeyExchange;
                break;
            case (HandshakeStep.ServerKeyExchange, HandshakeType.ServerKeyExchange) when UsesPsk:
                var exchange = ServerKeyExchangePsk.Decode(
                    message.Body,
                    Negotiated.CipherSuite.Ephemeral
                );
                if (exchange.Parameters is { } parameters)
                {
                    AgreeOnSecret(parameters);
                }

                // No CertificateRequest follows: the key authenticates the client too (RFC 4279 section 2).
                Transcript.Add(message);
                Step = HandshakeStep.ServerHelloDone;
                break;
            case (HandshakeStep.ServerKeyExchange, HandshakeType.ServerKeyExchange):
                ReceiveServerKeyExchange(ServerKeyExchange.Decode(message.Body));
                Transcript.Add(message);
                Step = HandshakeStep.CertificateRequestOrDone;
                break;
            case (HandshakeStep.CertificateRequestOrDone, HandshakeType.CertificateRequest):
                _certificateRequest = CertificateRequest.Decode(message.Body);
                Transcript.Add(message);
                Step = HandshakeStep.ServerHelloDone;
                break;
            case (
                HandshakeStep.CertificateRequestOrDone
                    or HandshakeStep.ServerHelloDone,
                HandshakeType.ServerHelloDone
            ):
            case (HandshakeStep.ServerKeyExchange, HandshakeType.ServerHelloDone)
                // A server without a hint sends no key exchange when there is no ECDHE either.
                when UsesPsk && !Negotiated.CipherSuite.Ephemeral:
                if (message.Body.Length != 0)
                {
                    throw DtlsException.Decode("a ServerHelloDone with a body");
                }

                Transcript.Add(message);
                SendKeyExchangeFlight();
                Step = LastStep();
                break;
            case (HandshakeStep.NewSessionTicket, HandshakeType.NewSessionTicket):
                _ticket = NewSessionTicket.Decode12(message.Body);
                Transcript.Add(message);
                Step = HandshakeStep.Finished;
                break;
            case (HandshakeStep.Finished, HandshakeType.Finished):
                ReceiveFinished(message);
                if (Negotiated.IsResumed)
                {
                    // The server's Finished comes first, and this side's ends the handshake (RFC 5077 section 3.1).
                    SendFinished(new Flight(), expectsAnswer: false);
                }
                else
                {
                    // It answers this side's last flight; nothing is resent from here.
                    Context.Flights.Answered();
                }

                // ! The Finished messages took the secrets.
                KeepSession(Secrets!);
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

    private void ReceiveServerHello(ServerHello hello)
    {
        if (hello.Version != ProtocolVersion.Dtls12)
        {
            throw new DtlsException(
                DtlsAlert.ProtocolVersion,
                isRemote: false,
                $"The server chose version 0x{hello.Version:X4}; Dtls.Core speaks DTLS 1.2."
            );
        }

        // A server that speaks DTLS 1.3 marks a DTLS 1.2 ServerHello (RFC 9846 section 4.2.3): seeing the mark after
        // offering 1.3 means an attacker removed the offer.
        if (
            Settings.Allows13 && hello.Random.AsSpan(24).SequenceEqual(Messages13.DowngradeSentinel)
        )
        {
            throw DtlsException.IllegalParameter("the server marked a downgrade from DTLS 1.3");
        }

        CipherSuiteInfo suite = Settings.CipherSuites.FirstOrDefault(s =>
            (ushort)s.Suite == hello.CipherSuite
        );
        if (suite.Suite == default)
        {
            throw DtlsException.IllegalParameter(
                $"the server chose cipher suite 0x{hello.CipherSuite:X4}, which was not offered"
            );
        }

        _ticketAnnounced = hello.Extensions.Contains(ExtensionType.SessionTicket);
        foreach (ushort type in hello.Extensions.Types)
        {
            bool expected =
                type
                    is ExtensionType.EcPointFormats
                        or ExtensionType.ExtendedMasterSecret
                        or ExtensionType.RenegotiationInfo
                || (type == ExtensionType.SessionTicket && Settings.SessionCache is not null)
                || Context.Extensions.WasOffered(type)
                || Context.Certificates.WasOffered(type);
            if (!expected)
            {
                throw new DtlsException(
                    DtlsAlert.UnsupportedExtension,
                    isRemote: false,
                    $"The server answered with extension {type}, which was not offered."
                );
            }
        }

        Context.PeerRandom = hello.Random;
        Negotiated.CipherSuite = suite;
        CheckSecurityExtensions(hello.Extensions);
        Context.Extensions.AcceptConnectionIds(hello.Extensions);
        Context.Extensions.AcceptAnswer(hello.Extensions);
        Context.Certificates.AcceptAnswer(hello.Extensions);

        // A server that resumes the session answers with the session ID that came with its ticket (RFC 5077 section
        // 3.4), and with its cipher suite (RFC 5246 section 7.4.1.3).
        if (_offered is { } cached && hello.SessionId.AsSpan().SequenceEqual(cached.SessionId))
        {
            if (cached.Session.Suite != suite.Suite)
            {
                throw DtlsException.IllegalParameter(
                    "the server resumes the session with another cipher suite"
                );
            }

            Resume(cached.Session);
        }
    }

    // What the server sends last: its Finished, after a ticket when the ServerHello announced one.
    private HandshakeStep LastStep() =>
        _ticketAnnounced ? HandshakeStep.NewSessionTicket : HandshakeStep.Finished;

    // A ticket counts only once the server's Finished has proven it (RFC 5077 section 3.3).
    private void KeepSession(Secrets12 secrets)
    {
        if (_ticket is { Ticket.Length: > 0 } ticket)
        {
            if (ExtendedMasterSecret)
            {
                Context.Sessions.Store(ticket, secrets.MasterSecret);
            }
        }
        else if (Negotiated.IsResumed && _offered is { } session)
        {
            Context.Sessions.Return(session);
        }
    }

    private void CheckSecurityExtensions(Extensions extensions)
    {
        ExtendedMasterSecret = extensions.Contains(ExtensionType.ExtendedMasterSecret);
        if (!ExtendedMasterSecret && Settings.RequireExtendedMasterSecret)
        {
            throw DtlsException.HandshakeFailure(
                "the server does not use the extended master secret"
            );
        }

        // RFC 9325 section 3.5: a DTLS 1.2 server that does not acknowledge renegotiation_info is not safe to connect
        // to, whether or not either side renegotiates (RFC 5746 section 4.1).
        if (
            !extensions.TryGet(
                ExtensionType.RenegotiationInfo,
                out ReadOnlySpan<byte> renegotiation
            )
        )
        {
            throw DtlsException.HandshakeFailure(
                "the server does not acknowledge renegotiation_info"
            );
        }

        if (!HelloExtensions.IsEmptyRenegotiationInfo(renegotiation))
        {
            throw DtlsException.HandshakeFailure("the server's renegotiation_info is not empty");
        }

        if (
            extensions.TryGet(ExtensionType.EcPointFormats, out ReadOnlySpan<byte> formats)
            && !HelloExtensions.OffersUncompressedPoints(formats)
        )
        {
            throw DtlsException.IllegalParameter("the server does not accept uncompressed points");
        }
    }

    private void ReceiveServerKeyExchange(ServerKeyExchange exchange)
    {
        if (!Signatures.Authenticates(exchange.Scheme, Negotiated.CipherSuite.Authentication))
        {
            throw DtlsException.IllegalParameter(
                $"the server signed with {exchange.Scheme}, which does not suit the cipher suite"
            );
        }

        byte[] signed =
        [
            .. Context.ClientRandom,
            .. Context.ServerRandom,
            .. exchange.Parameters.ToArray(),
        ];
        // ! The certificate came before the key exchange.
        if (!Signatures.Verify(Negotiated.RemoteKey!, exchange.Scheme, signed, exchange.Signature))
        {
            throw DtlsException.DecryptError("the server's key exchange signature");
        }

        AgreeOnSecret(exchange.Parameters);
    }

    private void AgreeOnSecret(EcdhParameters parameters)
    {
        if (!KeyShare.IsSupported(parameters.Group))
        {
            throw DtlsException.IllegalParameter(
                $"the server chose the group {parameters.Group}, which was not offered"
            );
        }

        _keyShare?.Dispose();
        _keyShare = KeyShare.Create(parameters.Group);
        _ecdheSecret = _keyShare.DeriveSecret(parameters.PublicKey);
        Negotiated.Group = parameters.Group;
    }

    // The client's key exchange and the premaster secret it leads to.
    private (Action<WireWriter> Encode, byte[] PremasterSecret) KeyExchange()
    {
        byte[] publicKey = _keyShare?.PublicKey ?? [];
        if (!UsesPsk)
        {
            return (new ClientKeyExchange(publicKey).Encode, _ecdheSecret);
        }

        // The suites with a pre-shared key are offered only with one.
        DtlsPreSharedKey key = Settings.PreSharedKeys[0];
        Negotiated.PreSharedKeyIdentity = key.Identity;
        byte[] premasterSecret = KeySchedule.PremasterSecret(_ecdheSecret, key.Key.Span);
        CryptographicOperations.ZeroMemory(_ecdheSecret);
        return (
            new ClientKeyExchangePsk(key.Identity.ToArray(), publicKey).Encode,
            premasterSecret
        );
    }

    // Flight 5: the client's certificate when asked for, its key share, the proof it holds the certificate's key, and
    // its Finished under the new keys.
    private void SendKeyExchangeFlight()
    {
        Flight flight = new();
        LocalCredential? credential = null;
        if (_certificateRequest is { } request)
        {
            credential = Context.Certificates.Local;
            if (
                credential is not null
                && !Signatures.CanSignAny(credential, request.SignatureSchemes)
            )
            {
                // A certificate the server cannot verify is not sent; the server decides whether to go on without one.
                Context.Logger.ClientCertificateUnusable();
                credential = null;
            }

            Add(
                flight,
                Context.Flights.Message(
                    HandshakeType.Certificate,
                    new CertificateMessage(
                        credential?.Type ?? CertificateType.X509,
                        credential?.Chain ?? []
                    ).Encode
                )
            );
        }

        (Action<WireWriter> encode, byte[] premasterSecret) = KeyExchange();
        Add(flight, Context.Flights.Message(HandshakeType.ClientKeyExchange, encode));
        DeriveKeys(premasterSecret);
        if (credential is not null)
        {
            // ! There is a credential to send only for a request.
            SignatureScheme scheme = Signatures.Choose(
                credential,
                _certificateRequest!.SignatureSchemes
            );
            byte[] signature = Signatures.Sign(credential, scheme, Transcript.Bytes);
            Add(
                flight,
                Context.Flights.Message(
                    HandshakeType.CertificateVerify,
                    new CertificateVerify(scheme, signature).Encode
                )
            );
        }

        SendFinished(flight, expectsAnswer: true);
    }
}
