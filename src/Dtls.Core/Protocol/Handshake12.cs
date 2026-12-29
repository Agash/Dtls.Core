using System.Security.Cryptography;
using Dtls.Core.Crypto;
using Dtls.Core.Handshake;
using Dtls.Core.Records;

namespace Dtls.Core.Protocol;

// What both sides of a DTLS 1.2 handshake do alike: the transcript, the keys and the Finished messages.
internal abstract class Handshake12(HandshakeContext context) : HandshakeFlow(context)
{
    private RecordCipher? _read;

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

    protected bool IsClient => Context.Role == DtlsRole.Client;

    // A pre-shared key authenticates both sides, and no certificate is sent or asked for (RFC 4279 section 2).
    protected bool UsesPsk =>
        Negotiated.CipherSuite.Authentication == AuthenticationKind.PreSharedKey;

    protected Transcript Transcript { get; } = new();

    protected Secrets12? Secrets { get; private set; }

    protected bool ExtendedMasterSecret { get; set; }

    // The peer's flight is complete up to its ChangeCipherSpec: its next records are protected. One that arrives
    // earlier, out of order, is dropped and comes again with the retransmitted flight.
    public void ReceiveChangeCipherSpec()
    {
        if (_read is null || Step != HandshakeStep.Finished)
        {
            return;
        }

        Context.Reader.Install(_read);
        _read = null;
        Context.Logger.ReadEpoch(Context.Reader.Epoch);
    }

    public override void Dispose()
    {
        Transcript.Dispose();
        _read?.Dispose();
        if (Result is null)
        {
            Secrets?.Dispose();
        }
    }

    // Epoch 1's keys, once the client's key exchange is in the transcript. The read keys wait for the peer's
    // ChangeCipherSpec; the caller installs the write keys when this side sends its own.
    protected RecordCipher DeriveKeys(byte[] premasterSecret)
    {
        Secrets?.Dispose();
        _read?.Dispose();
        Secrets = new Secrets12(
            Context,
            premasterSecret,
            ExtendedMasterSecret ? TranscriptHash() : []
        );
        _read = Secrets.RecordCipher(fromClient: !IsClient);
        return Secrets.RecordCipher(fromClient: IsClient);
    }

    protected HandshakeMessage Finished()
    {
        byte[] verifyData = VerifyData(fromClient: IsClient);
        HandshakeMessage finished = Context.Flights.Message(HandshakeType.Finished, writer =>
            writer.WriteBytes(verifyData)
        );
        Transcript.Add(finished);
        return finished;
    }

    protected void ReceiveFinished(HandshakeMessage message)
    {
        byte[] expected = VerifyData(fromClient: !IsClient);
        if (!CryptographicOperations.FixedTimeEquals(expected, message.Body))
        {
            throw DtlsException.DecryptError("the peer's Finished does not match the handshake");
        }

        Transcript.Add(message);
    }

    // Adds a message to the transcript and to a flight in the clear.
    protected void Add(Flight flight, HandshakeMessage message)
    {
        Transcript.Add(message);
        flight.AddMessage(0, message);
    }

    protected DtlsException Unexpected(HandshakeMessage message) =>
        DtlsException.Unexpected($"{message.Type} where the {Context.Role} expected {Step}");

    // ! The client's key exchange, which makes the secrets, comes before either Finished.
    private byte[] VerifyData(bool fromClient) => Secrets!.VerifyData(fromClient, TranscriptHash());

    private byte[] TranscriptHash() => Transcript.Hash(Negotiated.CipherSuite.PrfHash);
}
