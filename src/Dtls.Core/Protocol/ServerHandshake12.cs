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
    private RecordCipher? _write;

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
                SendServerHelloFlight(group);
                Step = RequestsCertificate
                    ? HandshakeStep.ClientCertificate
                    : HandshakeStep.ClientKeyExchange;
                break;
            case (HandshakeStep.ClientCertificate, HandshakeType.Certificate):
                var certificate = CertificateMessage.Decode(message.Body);
                if (certificate.Chain.IsEmpty)
                {
                    throw DtlsException.HandshakeFailure(
                        "the client sent no certificate, and one is required"
                    );
                }

                Context.AcceptCertificate(certificate.Chain);
                Transcript.Add(message);
                Step = HandshakeStep.ClientKeyExchange;
                break;
            case (HandshakeStep.ClientKeyExchange, HandshakeType.ClientKeyExchange):
                byte[] premasterSecret = UsesPsk
                    ? ReceivePskKeyExchange(message.Body)
                    : AgreeOnSecret(ClientKeyExchange.Decode(message.Body).PublicKey);
                Transcript.Add(message);
                _write?.Dispose();
                _write = DeriveKeys(premasterSecret);
                Step = Negotiated.RemoteCertificate is not null
                    ? HandshakeStep.ClientCertificateVerify
                    : HandshakeStep.Finished;
                break;
            case (HandshakeStep.ClientCertificateVerify, HandshakeType.CertificateVerify):
                var verify = CertificateVerify.Decode(message.Body);
                // ! This step follows only a certificate.
                if (
                    !Signatures.Verify(
                        Negotiated.RemoteCertificate!,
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
                SendFinishedFlight();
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
        _write?.Dispose();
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
        CipherSuiteInfo suite = Settings.CipherSuites.FirstOrDefault(s =>
            hello.CipherSuites.Contains((ushort)s.Suite) && (group != default || !s.Ephemeral)
        );
        if (suite.Suite == default)
        {
            throw DtlsException.HandshakeFailure(
                group == default
                    ? "the client offers no elliptic curve group this server uses"
                    : "the client offers no cipher suite this server uses"
            );
        }

        Context.PeerRandom = hello.Random;
        Negotiated.CipherSuite = suite;
        CheckSecurityExtensions(hello);
        if (extensions.TryGet(ExtensionType.SignatureAlgorithms, out ReadOnlySpan<byte> schemes))
        {
            _signatureSchemes = HelloExtensions.ReadSignatureAlgorithms(schemes);
        }

        Context.Extensions.Select(extensions);
        return suite.Ephemeral ? group : default;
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

    // Flight 4: ServerHello, Certificate, ServerKeyExchange, CertificateRequest when the client must authenticate, and
    // ServerHelloDone. With a pre-shared key no certificate is sent or asked for (RFC 4279 section 2).
    private void SendServerHelloFlight(DtlsNamedGroup group)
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

        Context.Extensions.AnswerConnectionIds(extensions);
        Context.Extensions.Answer(extensions);

        Flight flight = new();
        Add(
            flight,
            Context.Flights.Message(
                HandshakeType.ServerHello,
                new ServerHello(
                    Context.LocalRandom,
                    [],
                    (ushort)Negotiated.CipherSuite.Suite,
                    extensions
                ).Encode
            )
        );
        if (!UsesPsk)
        {
            // ! A suite authenticated by certificate is chosen only with one.
            LocalCredential credential = Settings.Credential!;
            Add(
                flight,
                Context.Flights.Message(
                    HandshakeType.Certificate,
                    new CertificateMessage(credential.Chain).Encode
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

    // Flight 6: ChangeCipherSpec and the server's Finished, the last of the handshake. It is sent again only when the
    // client's whole flight 5 arrives again.
    private void SendFinishedFlight()
    {
        // ! The client's key exchange, which makes the keys, came before.
        Context.Writer.Install(_write!);
        _write = null;
        Flight flight = new();
        flight.AddChangeCipherSpec(0);
        flight.AddMessage(1, Finished());
        Context.SendFlight(flight, expectsAnswer: false);
    }
}
