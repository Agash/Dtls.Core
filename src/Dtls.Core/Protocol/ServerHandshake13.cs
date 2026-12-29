using System.Collections.Immutable;
using System.Security.Cryptography;
using Dtls.Core.Crypto;
using Dtls.Core.Handshake;
using Dtls.Core.Records;

namespace Dtls.Core.Protocol;

// The server's side of a DTLS 1.3 handshake from the ClientHello it answers on (RFC 9147 section 5.7): ServerHello,
// EncryptedExtensions, CertificateRequest, Certificate, CertificateVerify and Finished, then the client's flight,
// which is acknowledged.
internal sealed class ServerHandshake13(
    HandshakeContext context,
    CipherSuiteInfo suite,
    Transcript transcript
) : Handshake13(context, suite, transcript)
{
    // Answers the ClientHello, which is in the transcript, with this server's flight.
    public void Answer(ClientHello hello, DtlsNamedGroup group, byte[] clientShare)
    {
        ImmutableArray<SignatureScheme> schemes = SignatureSchemes(hello.Extensions);
        Context.Extensions.Select(hello.Extensions);
        Context.PeerRandom = hello.Random;
        SendServerFlight(hello, schemes, group, clientShare);
        Step = Settings.ClientCertificateRequired
            ? HandshakeStep.ClientCertificate
            : HandshakeStep.Finished;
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
                break;
            default:
                throw Unexpected(message);
        }

        return this;
    }

    // ServerHello in epoch 0, the rest in epoch 2. Sent until the client's flight arrives.
    private void SendServerFlight(
        ClientHello hello,
        ImmutableArray<SignatureScheme> schemes,
        DtlsNamedGroup group,
        byte[] clientShare
    )
    {
        // ! A server always has a credential.
        LocalCredential credential = Settings.Credential!;
        SignatureScheme scheme = Signatures.Choose13(credential, schemes);
        (byte[] serverShare, byte[] shared) = KeyExchange13.Answer(group, clientShare);
        Negotiated.Group = group;
        Extensions extensions = new Extensions()
            .Add(
                ExtensionType.SupportedVersions,
                Messages13.SelectedVersion(ProtocolVersion.Dtls13)
            )
            .Add(ExtensionType.KeyShare, Messages13.ServerKeyShare(group, serverShare));
        Context.Extensions.AnswerConnectionIds(extensions);
        HandshakeMessage serverHello = Context.Flights.Message(
            HandshakeType.ServerHello,
            new ServerHello(
                Context.LocalRandom,
                hello.SessionId,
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
        Add(
            flight,
            Context.Flights.Message(
                HandshakeType.EncryptedExtensions,
                new EncryptedExtensions(encrypted).Encode
            )
        );
        if (Settings.ClientCertificateRequired)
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

        Add(
            flight,
            Context.Flights.Message(
                HandshakeType.Certificate,
                new Certificate13([], credential.Chain).Encode
            )
        );
        Add(flight, CertificateVerify(credential, scheme));
        Add(flight, Finished());
        Secrets.DeriveApplicationSecrets(TranscriptHash());
        Secrets.InstallApplicationWriteKeys();
        Context.SendFlight(flight);
    }
}
