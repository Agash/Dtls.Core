using System.Collections.Immutable;
using System.Security.Cryptography;
using Dtls.Core.Crypto;
using Dtls.Core.Handshake;

namespace Dtls.Core.Protocol;

// The messages with which one side proves who it is in DTLS 1.3, in the handshake and after it (RFC 9846 section 4.5):
// Certificate, CertificateVerify and Finished, each over the transcript up to it, which this owns.
internal sealed class Authentication13(HandshakeContext context, Transcript transcript)
    : IDisposable
{
    // Validated, but not known to hold its key until its CertificateVerify.
    private PeerIdentity? _claimed;
    private PeerIdentity? _proven;

    public Transcript Transcript { get; } = transcript;

    public static ImmutableArray<SignatureScheme> SignatureSchemes(Extensions extensions) =>
        extensions.TryGet(ExtensionType.SignatureAlgorithms, out ReadOnlySpan<byte> schemes)
            ? [.. HelloExtensions.ReadSignatureAlgorithms(schemes)]
            : throw new DtlsException(
                DtlsAlert.MissingExtension,
                isRemote: false,
                "The peer's message has no signature_algorithms."
            );

    public byte[] Hash() => Transcript.Hash(context.Negotiated.CipherSuite.PrfHash);

    public void Record(HandshakeMessage message) => Transcript.Add13(message.Type, message.Body);

    public void Add(Flight flight, ushort epoch, HandshakeMessage message)
    {
        Record(message);
        flight.AddMessage(epoch, message);
    }

    // This side's Certificate and the proof it holds the key; an empty Certificate without a credential.
    public void AddCertificate(
        Flight flight,
        ushort epoch,
        byte[] requestContext,
        LocalCredential? credential,
        ImmutableArray<SignatureScheme> schemes
    )
    {
        Add(
            flight,
            epoch,
            context.Flights.Message(
                HandshakeType.Certificate,
                new Certificate13(requestContext, credential?.Chain ?? []).Encode
            )
        );
        if (credential is null)
        {
            return;
        }

        SignatureScheme scheme = Signatures.Choose13(credential, schemes);
        byte[] content = Messages13.SignedContent(context.Role == DtlsRole.Server, Hash());
        byte[] signature = Signatures.Sign(credential, scheme, content);
        Add(
            flight,
            epoch,
            context.Flights.Message(
                HandshakeType.CertificateVerify,
                new CertificateVerify(scheme, signature).Encode
            )
        );
    }

    // The client's answer to a request, which is to go without a certificate when it has none the server can verify.
    public void AddAnswer(Flight flight, ushort epoch, CertificateRequest13 request)
    {
        ImmutableArray<SignatureScheme> schemes = SignatureSchemes(request.Extensions);
        LocalCredential? credential = context.Certificates.Local;
        if (credential is not null && !schemes.Any(s => Signatures.CanSign13(credential, s)))
        {
            context.Logger.ClientCertificateUnusable();
            credential = null;
        }

        AddCertificate(flight, epoch, request.Context, credential, schemes);
    }

    public void AddFinished(Flight flight, ushort epoch, byte[] verifyData) =>
        Add(
            flight,
            epoch,
            context.Flights.Message(HandshakeType.Finished, writer => writer.WriteBytes(verifyData))
        );

    // The peer's Certificate for a request, empty for a server's own; false when it holds none.
    public bool ReceiveCertificate(HandshakeMessage message, ReadOnlySpan<byte> requestContext)
    {
        var certificate = Certificate13.Decode(message.Body);
        if (!certificate.Context.AsSpan().SequenceEqual(requestContext))
        {
            throw DtlsException.IllegalParameter("the certificate answers another request");
        }

        if (!certificate.Chain.IsEmpty)
        {
            _claimed?.Dispose();
            _claimed = context.Identify(context.Certificates.RemoteType, certificate.Chain);
        }

        Record(message);
        return !certificate.Chain.IsEmpty;
    }

    public void ReceiveCertificateVerify(HandshakeMessage message)
    {
        var verify = CertificateVerify.Decode(message.Body);
        byte[] content = Messages13.SignedContent(context.Role == DtlsRole.Client, Hash());
        // ! The certificate came before.
        if (!Signatures.Verify13(_claimed!.Key, verify.Scheme, content, verify.Signature))
        {
            throw DtlsException.DecryptError("the peer's CertificateVerify");
        }

        _proven = _claimed;
        _claimed = null;
        Record(message);
    }

    public void ReceiveFinished(HandshakeMessage message, ReadOnlySpan<byte> verifyData)
    {
        if (!CryptographicOperations.FixedTimeEquals(verifyData, message.Body))
        {
            throw DtlsException.DecryptError("the peer's Finished does not match the handshake");
        }

        Record(message);
    }

    // The peer whose certificate and Finished have verified, which is the caller's from here; null when it sent none.
    public PeerIdentity? TakePeer()
    {
        PeerIdentity? peer = _proven;
        _proven = null;
        return peer;
    }

    public void Dispose()
    {
        _claimed?.Dispose();
        _proven?.Dispose();
        Transcript.Dispose();
    }
}
