using System.Collections.Immutable;
using System.Security.Cryptography;
using Dtls.Core.Crypto;
using Dtls.Core.Handshake;

namespace Dtls.Core.Protocol;

// What both sides of a DTLS 1.3 handshake do alike (RFC 9147 section 5): the transcript, the secrets, and the
// Certificate, CertificateVerify and Finished messages.
internal abstract class Handshake13 : HandshakeFlow
{
    // Takes the transcript of the hellos so far, for its own.
    protected Handshake13(
        HandshakeContext context,
        CipherSuiteInfo suite,
        Transcript transcript,
        Psk13? psk
    )
        : base(context)
    {
        Transcript = transcript;
        Negotiated.CipherSuite = suite;
        Negotiated.PreSharedKeyIdentity = psk is { Session: null }
            ? psk.Identity
            : default(ReadOnlyMemory<byte>?);
        Secrets = new Secrets13(context, psk is null ? [] : psk.Key.Span);
    }

    public override HandshakePosition Position
    {
        get => new(Step, Transcript.Length);
        set
        {
            Step = value.Step;
            Transcript.Truncate(value.TranscriptLength);
        }
    }

    protected HandshakeStep Step { get; set; }

    protected Transcript Transcript { get; }

    protected Secrets13 Secrets { get; }

    public override void Dispose()
    {
        Transcript.Dispose();
        if (Result is null)
        {
            Secrets.Dispose();
        }
    }

    protected static ImmutableArray<SignatureScheme> SignatureSchemes(Extensions extensions) =>
        extensions.TryGet(ExtensionType.SignatureAlgorithms, out ReadOnlySpan<byte> schemes)
            ? [.. HelloExtensions.ReadSignatureAlgorithms(schemes)]
            : throw new DtlsException(
                DtlsAlert.MissingExtension,
                isRemote: false,
                "The peer's message has no signature_algorithms."
            );

    protected byte[] TranscriptHash() => Transcript.Hash(Negotiated.CipherSuite.PrfHash);

    protected void Record(HandshakeMessage message) => Transcript.Add13(message.Type, message.Body);

    // Adds a message to the transcript and to a flight in the handshake epoch.
    protected void Add(Flight flight, HandshakeMessage message)
    {
        Record(message);
        flight.AddMessage(Epochs13.Handshake, message);
    }

    // CertificateVerify over the transcript through the Certificate.
    protected HandshakeMessage CertificateVerify(LocalCredential credential, SignatureScheme scheme)
    {
        byte[] content = Messages13.SignedContent(
            Context.Role == DtlsRole.Server,
            TranscriptHash()
        );
        return Context.Flights.Message(
            HandshakeType.CertificateVerify,
            new CertificateVerify(scheme, Signatures.Sign(credential, scheme, content)).Encode
        );
    }

    protected HandshakeMessage Finished()
    {
        byte[] verifyData = Secrets.VerifyData(Context.Role == DtlsRole.Client, TranscriptHash());
        return Context.Flights.Message(HandshakeType.Finished, writer =>
            writer.WriteBytes(verifyData)
        );
    }

    // The peer's certificate in the handshake answers no request by context.
    protected void ReceiveCertificate(HandshakeMessage message, DtlsAlert missing)
    {
        var certificate = Certificate13.Decode(message.Body);
        if (certificate.Context.Length != 0)
        {
            throw DtlsException.IllegalParameter("the certificate answers another request");
        }

        if (certificate.Chain.IsEmpty)
        {
            throw new DtlsException(
                missing,
                isRemote: false,
                "The peer sent no certificate, and one is required."
            );
        }

        Context.AcceptCertificate(certificate.Chain);
        Record(message);
    }

    protected void ReceiveCertificateVerify(HandshakeMessage message)
    {
        var verify = Dtls.Core.Handshake.CertificateVerify.Decode(message.Body);
        byte[] content = Messages13.SignedContent(
            Context.Role == DtlsRole.Client,
            TranscriptHash()
        );
        // ! The certificate came before.
        if (
            !Signatures.Verify13(
                Negotiated.RemoteCertificate!,
                verify.Scheme,
                content,
                verify.Signature
            )
        )
        {
            throw DtlsException.DecryptError("the peer's CertificateVerify");
        }

        Record(message);
    }

    protected void ReceiveFinished(HandshakeMessage message)
    {
        byte[] expected = Secrets.VerifyData(Context.Role != DtlsRole.Client, TranscriptHash());
        if (!CryptographicOperations.FixedTimeEquals(expected, message.Body))
        {
            throw DtlsException.DecryptError("the peer's Finished does not match the handshake");
        }

        Record(message);
    }

    protected void Complete()
    {
        Step = HandshakeStep.Done;
        Secrets.ForgetHandshakeSecrets();
        if (Context.Sessions.IsEnabled)
        {
            Secrets.DeriveResumptionSecret(TranscriptHash());
        }

        Result = Secrets;
    }

    protected DtlsException Unexpected(HandshakeMessage message) =>
        DtlsException.Unexpected($"{message.Type} where the {Context.Role} expected {Step}");
}
