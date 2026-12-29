using System.Collections.Immutable;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Dtls.Core.Handshake;
using Dtls.Core.Records;
using Microsoft.Extensions.Logging;

namespace Dtls.Core.Protocol;

// What the parts of one association share: its settings, its records in both directions, its handshake messages and
// what has been negotiated.
internal sealed class HandshakeContext : IDisposable
{
    private const byte WarningLevel = 1;
    private const byte FatalLevel = 2;

    // Given to the application's certificate validation callback as its sender.
    private readonly object _owner;

    public HandshakeContext(
        ProtocolSettings settings,
        object owner,
        ILogger logger,
        KeyUsageLimits? keyUsageLimits = null,
        CookieProtector? cookies = null,
        Func<int, byte[]>? newConnectionId = null
    )
    {
        _owner = owner;
        Settings = settings;
        Logger = logger;
        KeyUsageLimits = keyUsageLimits;
        Reader = new RecordReader { LowerIntegrityLimit = keyUsageLimits?.Failures };
        Writer = new RecordWriter(settings.MaximumDatagramSize);
        Reassembler = new HandshakeReassembler(settings.MaximumHandshakeMessageSize);
        Flights = new FlightSender(Writer, settings, logger);
        Acknowledgements = new Acknowledgements(Writer, Reassembler, settings.TimeProvider, logger);
        Cookies = cookies
            ?? new CookieProtector(new CookieSecrets(settings.TimeProvider), address: default);
        ConnectionIds = new ConnectionIds(this, newConnectionId ?? RandomNumberGenerator.GetBytes);
        Extensions = new ExtensionNegotiation(this);
        Certificates = new CertificateNegotiation(this);
        Sessions = new SessionResumption(this);
    }

    public ProtocolSettings Settings { get; }

    public DtlsRole Role => Settings.Role;

    public ILogger Logger { get; }

    // Lower limits than the AEAD's on what one key does; null for the AEAD's.
    public KeyUsageLimits? KeyUsageLimits { get; }

    public RecordReader Reader { get; }

    public RecordWriter Writer { get; }

    public HandshakeReassembler Reassembler { get; }

    public FlightSender Flights { get; }

    public Acknowledgements Acknowledgements { get; }

    // The cookies this server makes for this client.
    public CookieProtector Cookies { get; }

    public ConnectionIds ConnectionIds { get; }

    public ExtensionNegotiation Extensions { get; }

    public CertificateNegotiation Certificates { get; }

    public SessionResumption Sessions { get; }

    public Negotiated Negotiated { get; } = new();

    public byte[] LocalRandom { get; } = RandomNumberGenerator.GetBytes(32);

    public byte[] PeerRandom { get; set; } = [];

    public byte[] ClientRandom => Role == DtlsRole.Client ? LocalRandom : PeerRandom;

    public byte[] ServerRandom => Role == DtlsRole.Client ? PeerRandom : LocalRandom;

    // Sends this side's answer to the peer's flight.
    public void SendFlight(Flight flight, bool expectsAnswer = true)
    {
        Reassembler.FlightAnswered();
        Acknowledgements.Clear();
        Flights.Send(flight, expectsAnswer);
    }

    public void SendAlert(DtlsAlert alert, bool fatal)
    {
        _ = Writer.Write(
            ContentType.Alert,
            Writer.Epoch,
            [fatal ? FatalLevel : WarningLevel, (byte)alert]
        );
        Writer.Datagrams.Flush();
    }

    // Validates the peer's certificate chain or raw public key.
    public PeerIdentity Identify(CertificateType type, ImmutableArray<byte[]> chain)
    {
        if (!Settings.AcceptedCertificateTypes.Contains(type))
        {
            throw DtlsException.UnsupportedCertificate(
                "the peer authenticates with a certificate, and only a raw public key is accepted"
            );
        }

        if (type == CertificateType.RawPublicKey)
        {
            return new PeerIdentity(
                type,
                chain,
                Certificate: null,
                Settings.Validator.ValidateKey(chain)
            );
        }

        X509Certificate2 certificate = Settings.Validator.Validate(_owner, chain);
        return new PeerIdentity(type, chain, certificate, certificate.PublicKey);
    }

    // Takes the version the hellos chose.
    public void SelectVersion(DtlsProtocols version)
    {
        if ((Settings.Protocols & version) == DtlsProtocols.None)
        {
            throw new DtlsException(
                DtlsAlert.ProtocolVersion,
                isRemote: false,
                $"The peer chose {version}, which this side does not allow."
            );
        }

        Negotiated.Version = version;
    }

    public void Dispose()
    {
        Reader.Dispose();
        Writer.Dispose();
        Negotiated.Dispose();
    }
}
