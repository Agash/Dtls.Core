using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;
using Dtls.Core.Crypto;
using Dtls.Core.Records;

namespace Dtls.Core.Protocol;

// A DTLS 1.3 connection's secrets (RFC 9846 section 7.1): the handshake traffic secrets while the handshake runs, then
// the application traffic secrets, which each KeyUpdate replaces, and the exporter's.
[SuppressMessage(
    "Reliability",
    "CA2000:Dispose objects before losing scope",
    Justification = "The record layer owns the ciphers installed in it."
)]
internal sealed class Secrets13(HandshakeContext context, ReadOnlySpan<byte> preSharedKey)
    : ConnectionSecrets
{
    private const string Prefix = KeySchedule13.DtlsPrefix;

    private readonly CipherSuiteInfo _suite = context.Negotiated.CipherSuite;
    private readonly bool _isClient = context.Role == DtlsRole.Client;
    private readonly KeySchedule13 _schedule = new(
        context.Negotiated.CipherSuite.PrfHash,
        preSharedKey: preSharedKey
    );
    private byte[] _clientHandshake = [];
    private byte[] _serverHandshake = [];
    private byte[] _read = [];
    private byte[] _write = [];
    private byte[] _exporter = [];
    private byte[] _resumption = [];

    // The handshake secrets from the transcript through the ServerHello; epoch 2 opens in both directions. The shared
    // secret is empty when a pre-shared key is used without a key exchange.
    public void DeriveHandshakeSecrets(
        ReadOnlySpan<byte> sharedSecret,
        ReadOnlySpan<byte> transcriptHash
    )
    {
        _schedule.Advance(sharedSecret);
        _clientHandshake = _schedule.DeriveSecret("c hs traffic", transcriptHash);
        _serverHandshake = _schedule.DeriveSecret("s hs traffic", transcriptHash);
        context.Reader.Install(
            Epochs13.Handshake,
            Cipher(_isClient ? _serverHandshake : _clientHandshake)
        );
        context.Writer.Install(
            Epochs13.Handshake,
            Cipher(_isClient ? _clientHandshake : _serverHandshake)
        );
    }

    // The application secrets from the transcript through the server's Finished. The read keys of epoch 3 open now;
    // the write keys wait until this side may send application data.
    public void DeriveApplicationSecrets(ReadOnlySpan<byte> transcriptHash)
    {
        _schedule.Advance([]);
        byte[] client = _schedule.DeriveSecret("c ap traffic", transcriptHash);
        byte[] server = _schedule.DeriveSecret("s ap traffic", transcriptHash);
        _exporter = _schedule.DeriveSecret("exp master", transcriptHash);
        _read = _isClient ? server : client;
        _write = _isClient ? client : server;
        context.Reader.Install(Epochs13.Application, Cipher(_read));
    }

    // The secret of tickets, from the transcript through the client's Finished.
    public void DeriveResumptionSecret(ReadOnlySpan<byte> transcriptHash) =>
        _resumption = _schedule.DeriveSecret("res master", transcriptHash);

    // The pre-shared key of the ticket with this nonce (RFC 9846 section 4.7.1).
    public byte[] TicketSecret(ReadOnlySpan<byte> nonce) =>
        KeySchedule13.ExpandLabel(
            _suite.PrfHash,
            Prefix,
            _resumption,
            "resumption",
            nonce,
            _resumption.Length
        );

    public void InstallApplicationWriteKeys() =>
        context.Writer.Install(Epochs13.Application, Cipher(_write));

    // The verify_data of a handshake Finished.
    public byte[] VerifyData(bool fromClient, ReadOnlySpan<byte> transcriptHash) =>
        KeySchedule13.VerifyData(
            _suite.PrfHash,
            Prefix,
            fromClient ? _clientHandshake : _serverHandshake,
            transcriptHash
        );

    // The verify_data of the client's Finished in authentication after the handshake, under its present keys (RFC 9846
    // section 4.5).
    public byte[] ClientVerifyData(ReadOnlySpan<byte> transcriptHash) =>
        KeySchedule13.VerifyData(
            _suite.PrfHash,
            Prefix,
            _isClient ? _write : _read,
            transcriptHash
        );

    // The handshake traffic secrets only compute the Finished messages; the epoch-2 keys that retransmission still
    // needs live in the record layer.
    public void ForgetHandshakeSecrets()
    {
        CryptographicOperations.ZeroMemory(_clientHandshake);
        CryptographicOperations.ZeroMemory(_serverHandshake);
    }

    // The peer moved to its next keys (RFC 9147 section 8).
    public ushort UpdateReadKeys()
    {
        Advance(ref _read);
        ushort epoch = RecordWriter.NextEpoch(context.Reader.Epoch);
        context.Reader.Install(epoch, Cipher(_read));
        return epoch;
    }

    // This side moves to its next keys.
    public void UpdateWriteKeys()
    {
        Advance(ref _write);
        context.Writer.Install(RecordWriter.NextEpoch(context.Writer.Epoch), Cipher(_write));
    }

    // TLS 1.3 does not tell an empty context from none (RFC 9846 section 7.5).
    public override void Export(
        string label,
        ReadOnlySpan<byte> contextValue,
        bool useContext,
        Span<byte> destination
    ) => KeySchedule13.Export(_suite.PrfHash, Prefix, _exporter, label, contextValue, destination);

    public override void Dispose()
    {
        ForgetHandshakeSecrets();
        CryptographicOperations.ZeroMemory(_read);
        CryptographicOperations.ZeroMemory(_write);
        CryptographicOperations.ZeroMemory(_exporter);
        CryptographicOperations.ZeroMemory(_resumption);
        _schedule.Dispose();
    }

    private void Advance(ref byte[] secret)
    {
        byte[] next = KeySchedule13.NextTrafficSecret(_suite.PrfHash, Prefix, secret);
        CryptographicOperations.ZeroMemory(secret);
        secret = next;
    }

    private RecordCipher13 Cipher(ReadOnlySpan<byte> trafficSecret) =>
        KeySchedule13.RecordCipher(_suite, Prefix, trafficSecret);
}
