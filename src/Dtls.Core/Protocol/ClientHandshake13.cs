using System.Collections.Immutable;
using System.Security.Cryptography;
using Dtls.Core.Crypto;
using Dtls.Core.Handshake;

namespace Dtls.Core.Protocol;

// The client's side of a DTLS 1.3 handshake from the ServerHello on (RFC 9147 section 5.7): the server's flight, then
// the client's Certificate, CertificateVerify and Finished, sent until the server acknowledges them.
internal sealed class ClientHandshake13 : Handshake13
{
    private readonly IReadOnlyList<KeyExchange13> _offers;
    private CertificateRequest13? _certificateRequest;

    // The key exchanges offered stay the caller's.
    public ClientHandshake13(
        HandshakeContext context,
        CipherSuiteInfo suite,
        Transcript transcript,
        IReadOnlyList<KeyExchange13> offers
    )
        : base(context, suite, transcript)
    {
        _offers = offers;
        Step = HandshakeStep.ServerHello;
    }

    public override HandshakeFlow Receive(HandshakeMessage message)
    {
        switch (Step, message.Type)
        {
            case (HandshakeStep.ServerHello, HandshakeType.ServerHello):
                ReceiveServerHello(message);
                Step = HandshakeStep.EncryptedExtensions;
                break;
            case (HandshakeStep.EncryptedExtensions, HandshakeType.EncryptedExtensions):
                ReceiveEncryptedExtensions(EncryptedExtensions.Decode(message.Body).Extensions);
                Record(message);
                Step = HandshakeStep.CertificateRequestOrCertificate;
                break;
            case (HandshakeStep.CertificateRequestOrCertificate, HandshakeType.CertificateRequest)
                when _certificateRequest is null:
                _certificateRequest = CertificateRequest13.Decode(message.Body);
                Record(message);
                break;
            case (HandshakeStep.CertificateRequestOrCertificate, HandshakeType.Certificate):
                ReceiveCertificate(message, missing: DtlsAlert.DecodeError);
                Step = HandshakeStep.ServerCertificateVerify;
                break;
            case (HandshakeStep.ServerCertificateVerify, HandshakeType.CertificateVerify):
                ReceiveCertificateVerify(message);
                Step = HandshakeStep.Finished;
                break;
            case (HandshakeStep.Finished, HandshakeType.Finished):
                ReceiveFinished(message);
                Secrets.DeriveApplicationSecrets(TranscriptHash());
                SendFinishedFlight();
                Secrets.InstallApplicationWriteKeys();
                Complete();
                break;
            default:
                throw Unexpected(message);
        }

        return this;
    }

    private void ReceiveServerHello(HandshakeMessage message)
    {
        ServerHello hello = ServerHello.Decode(message.Body);
        if (!hello.Extensions.TryGet(ExtensionType.KeyShare, out ReadOnlySpan<byte> share))
        {
            throw new DtlsException(
                DtlsAlert.MissingExtension,
                isRemote: false,
                "The ServerHello has no key share."
            );
        }

        (DtlsNamedGroup group, byte[] key) = Messages13.ReadServerKeyShare(share);
        KeyExchange13 exchange = _offers.FirstOrDefault(offer => offer.Group == group)
            ?? throw DtlsException.IllegalParameter(
                "the server's key share is not for a group offered"
            );
        byte[] shared = exchange.Complete(key);
        Context.PeerRandom = hello.Random;
        Context.Extensions.AcceptConnectionIds(hello.Extensions);
        Negotiated.Group = group;
        Record(message);
        Secrets.DeriveHandshakeSecrets(shared, TranscriptHash());
        CryptographicOperations.ZeroMemory(shared);
    }

    // What the server agreed to that is not about keys.
    private void ReceiveEncryptedExtensions(Extensions extensions)
    {
        foreach (ushort type in extensions.Types)
        {
            // supported_groups may come unasked, for the client's next connection (RFC 9846 section 4.3.7).
            bool allowed =
                type is not (ExtensionType.ConnectionId or ExtensionType.ReturnRoutabilityCheck)
                && (type == ExtensionType.SupportedGroups || Context.Extensions.WasOffered(type));
            if (!allowed)
            {
                throw new DtlsException(
                    DtlsAlert.UnsupportedExtension,
                    isRemote: false,
                    $"The server's EncryptedExtensions carry extension {type}, which it may not."
                );
            }
        }

        Context.Extensions.AcceptAnswer(extensions);
    }

    // The client's last flight, in epoch 2: its certificate when asked for, the proof it holds the key, and its
    // Finished. It is sent until the server acknowledges it (RFC 9147 section 5.8.1).
    private void SendFinishedFlight()
    {
        Flight flight = new();
        if (_certificateRequest is { } request)
        {
            ImmutableArray<SignatureScheme> schemes = SignatureSchemes(request.Extensions);
            LocalCredential? credential = Settings.Credential;
            if (credential is not null && !schemes.Any(s => Signatures.CanSign13(credential, s)))
            {
                Context.Logger.ClientCertificateUnusable();
                credential = null;
            }

            Add(
                flight,
                Context.Flights.Message(
                    HandshakeType.Certificate,
                    new Certificate13(request.Context, credential?.Chain ?? []).Encode
                )
            );
            if (credential is not null)
            {
                Add(
                    flight,
                    CertificateVerify(credential, Signatures.Choose13(credential, schemes))
                );
            }
        }

        Add(flight, Finished());
        Context.SendFlight(flight);
    }
}
