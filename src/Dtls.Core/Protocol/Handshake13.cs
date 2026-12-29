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
        Messages = new Authentication13(context, transcript);
        Negotiated.CipherSuite = suite;
        Negotiated.PreSharedKeyIdentity = psk is { Session: null }
            ? psk.Identity
            : default(ReadOnlyMemory<byte>?);
        Secrets = new Secrets13(context, psk is null ? [] : psk.Key.Span);
    }

    public override HandshakePosition Position
    {
        get => new(Step, Messages.Transcript.Length);
        set
        {
            Step = value.Step;
            Messages.Transcript.Truncate(value.TranscriptLength);
        }
    }

    // The handshake's messages, which authentication after it goes on from.
    public Transcript Transcript => Messages.Transcript;

    protected HandshakeStep Step { get; set; }

    protected Authentication13 Messages { get; }

    protected Secrets13 Secrets { get; }

    public override void Dispose()
    {
        Messages.Dispose();
        if (Result is null)
        {
            Secrets.Dispose();
        }
    }

    // Adds a message to the transcript and to a flight in the handshake epoch.
    protected void Add(Flight flight, HandshakeMessage message) =>
        Messages.Add(flight, Epochs13.Handshake, message);

    protected void AddFinished(Flight flight) =>
        Messages.AddFinished(
            flight,
            Epochs13.Handshake,
            Secrets.VerifyData(Context.Role == DtlsRole.Client, Messages.Hash())
        );

    // The peer's certificate in the handshake answers no request by context.
    protected void ReceiveCertificate(HandshakeMessage message, DtlsAlert missing)
    {
        if (!Messages.ReceiveCertificate(message, requestContext: []))
        {
            throw new DtlsException(
                missing,
                isRemote: false,
                "The peer sent no certificate, and one is required."
            );
        }
    }

    protected void ReceiveFinished(HandshakeMessage message)
    {
        Messages.ReceiveFinished(
            message,
            Secrets.VerifyData(Context.Role != DtlsRole.Client, Messages.Hash())
        );
        if (Messages.TakePeer() is { } peer)
        {
            Negotiated.Peer = peer;
        }
    }

    protected void Complete()
    {
        Step = HandshakeStep.Done;
        Secrets.ForgetHandshakeSecrets();
        if (Context.Sessions.IsEnabled)
        {
            Secrets.DeriveResumptionSecret(Messages.Hash());
        }

        Result = Secrets;
    }

    protected DtlsException Unexpected(HandshakeMessage message) =>
        DtlsException.Unexpected($"{message.Type} where the {Context.Role} expected {Step}");
}
