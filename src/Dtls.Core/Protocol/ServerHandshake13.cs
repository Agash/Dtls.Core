using System.Security.Cryptography;
using Dtls.Core.Crypto;
using Dtls.Core.Handshake;
using Dtls.Core.Records;

namespace Dtls.Core.Protocol;

// The server's side of a DTLS 1.3 handshake from the ClientHello it answers on (RFC 9147 section 5.7): ServerHello,
// EncryptedExtensions, CertificateRequest, Certificate, CertificateVerify and Finished, then the client's flight,
// which is acknowledged. With a pre-shared key no certificate is sent or asked for (RFC 9846 sections 4.4.2 and 4.5.1).
internal sealed class ServerHandshake13(
    HandshakeContext context,
    CipherSuiteInfo suite,
    Transcript transcript,
    SelectedPsk? selected
) : Handshake13(context, suite, transcript, selected?.Psk)
{
    private bool _takesTicket;

    private bool RequestsCertificate => selected is null && Settings.ClientCertificateRequired;

    // Answers the ClientHello, which is in the transcript, with this server's flight. There is no group and no share
    // when a pre-shared key is used without a key exchange.
    public void Answer(ClientHello hello, DtlsNamedGroup group, byte[]? clientShare)
    {
        Context.Extensions.Select(hello.Extensions);
        if (selected?.Psk.Session is { } session)
        {
            Context.Sessions.Resume(session);
        }

        if (selected is null && Context.Certificates.SelectLocal(hello.Extensions) is null)
        {
            throw DtlsException.UnsupportedCertificate(
                "the client takes no certificate type this server has"
            );
        }

        if (RequestsCertificate)
        {
            Context.Certificates.SelectRemote(hello.Extensions);
        }

        _takesTicket = TakesTicket(hello.Extensions);
        Context.PeerRandom = hello.Random;
        SendServerFlight(hello, group, clientShare);
        Step = RequestsCertificate ? HandshakeStep.ClientCertificate : HandshakeStep.Finished;
    }

    public override HandshakeFlow Receive(HandshakeMessage message)
    {
        switch (Step, message.Type)
        {
            case (HandshakeStep.ClientCertificate, HandshakeType.Certificate):
                ReceiveCertificate(message, missing: DtlsAlert.CertificateRequired);
                Step = HandshakeStep.ClientCertificateVerify;
                break;
            case (HandshakeStep.ClientCertificateVerify, HandshakeType.CertificateVerify):
                ReceiveCertificateVerify(message);
                Step = HandshakeStep.Finished;
                break;
            case (HandshakeStep.Finished, HandshakeType.Finished):
                ReceiveFinished(message);
                Context.Flights.Answered();
                Complete();
                SendTicket();
                break;
            default:
                throw Unexpected(message);
        }

        return this;
    }

    // Whether the client can resume a session the way this server would (RFC 9846 section 4.3.9). One with an external
    // pre-shared key has nothing to gain: its handshake is as short already.
    private bool TakesTicket(Extensions extensions) =>
        Settings.SessionTickets is not null
        && selected is null or { Psk.Session: not null }
        && extensions.TryGet(ExtensionType.PskKeyExchangeModes, out ReadOnlySpan<byte> modes)
        && (
            Messages13.OffersPskMode(modes, PskKeyExchangeMode.KeyExchange)
            || (Settings.UsePskAlone && Messages13.OffersPskMode(modes, PskKeyExchangeMode.KeyOnly))
        );

    // One ticket for the next connection; its nonce is unique as the only one of this connection.
    private void SendTicket()
    {
        if (
            _takesTicket
            && Context.Sessions.Issue(Secrets.TicketSecret([])) is var (ticket, lifetime)
        )
        {
            uint ageAdd = BitConverter.ToUInt32(RandomNumberGenerator.GetBytes(sizeof(uint)));
            Context.Flights.Queue(
                HandshakeType.NewSessionTicket,
                new NewSessionTicket(lifetime, ageAdd, [], ticket).Encode13
            );
        }
    }

    // ServerHello in epoch 0, the rest in epoch 2. Sent until the client's flight arrives.
    private void SendServerFlight(ClientHello hello, DtlsNamedGroup group, byte[]? clientShare)
    {
        Extensions extensions = new Extensions().Add(
            ExtensionType.SupportedVersions,
            Messages13.SelectedVersion(ProtocolVersion.Dtls13)
        );
        byte[] shared = [];
        if (clientShare is not null)
        {
            (byte[] serverShare, shared) = KeyExchange13.Answer(group, clientShare);
            _ = extensions.Add(
                ExtensionType.KeyShare,
                Messages13.ServerKeyShare(group, serverShare)
            );
        }

        if (selected is not null)
        {
            _ = extensions.Add(
                ExtensionType.PreSharedKey,
                Messages13.SelectedIdentity(selected.Index)
            );
        }

        Negotiated.Group = group;
        Context.Extensions.AnswerConnectionIds(extensions);
        HandshakeMessage serverHello = Context.Flights.Message(
            HandshakeType.ServerHello,
            new ServerHello(
                Context.LocalRandom,
                // RFC 9147 section 5: the client's legacy_session_id is not echoed.
                [],
                (ushort)Negotiated.CipherSuite.Suite,
                extensions
            ).Encode
        );
        Record(serverHello);
        Secrets.DeriveHandshakeSecrets(shared, TranscriptHash());
        CryptographicOperations.ZeroMemory(shared);

        Flight flight = new();
        flight.AddMessage(0, serverHello);
        Extensions encrypted = new();
        Context.Extensions.Answer(encrypted);
        Context.Certificates.Answer(encrypted);
        Add(
            flight,
            Context.Flights.Message(
                HandshakeType.EncryptedExtensions,
                new EncryptedExtensions(encrypted).Encode
            )
        );
        if (RequestsCertificate)
        {
            Extensions requested = new Extensions().Add(
                ExtensionType.SignatureAlgorithms,
                HelloExtensions.SignatureAlgorithms(Signatures.Accepted13)
            );
            Add(
                flight,
                Context.Flights.Message(
                    HandshakeType.CertificateRequest,
                    new CertificateRequest13([], requested).Encode
                )
            );
        }

        if (selected is null)
        {
            // ! A handshake without a pre-shared key starts only with a certificate.
            LocalCredential credential = Context.Certificates.Local!;
            Add(
                flight,
                Context.Flights.Message(
                    HandshakeType.Certificate,
                    new Certificate13([], credential.Chain).Encode
                )
            );
            Add(
                flight,
                CertificateVerify(
                    credential,
                    Signatures.Choose13(credential, SignatureSchemes(hello.Extensions))
                )
            );
        }

        Add(flight, Finished());
        Secrets.DeriveApplicationSecrets(TranscriptHash());
        Secrets.InstallApplicationWriteKeys();
        Context.SendFlight(flight);
    }
}
