using System.Security.Cryptography;
using Dtls.Core.Crypto;
using Dtls.Core.Records;

namespace Dtls.Core.Protocol;

// A DTLS 1.2 connection's master secret and what comes from it: the record keys, the Finished messages and exported
// keying material.
internal sealed class Secrets12 : ConnectionSecrets
{
    private readonly CipherSuiteInfo _suite;
    private readonly byte[] _clientRandom;
    private readonly byte[] _serverRandom;
    private readonly byte[] _masterSecret;

    // Takes the premaster secret and clears it. The session hash binds the master secret to the handshake up to the
    // client's key exchange (RFC 7627); it is empty when the extended master secret was not agreed.
    public Secrets12(
        HandshakeContext context,
        byte[] premasterSecret,
        ReadOnlySpan<byte> sessionHash
    )
    {
        _suite = context.Negotiated.CipherSuite;
        _clientRandom = context.ClientRandom;
        _serverRandom = context.ServerRandom;
        _masterSecret = KeySchedule.MasterSecret(
            _suite,
            premasterSecret,
            extended: !sessionHash.IsEmpty,
            sessionHash,
            _clientRandom,
            _serverRandom
        );
        CryptographicOperations.ZeroMemory(premasterSecret);
    }

    // The secrets of a resumed session: its master secret with this handshake's randoms (RFC 5246 section 8.1).
    public Secrets12(HandshakeContext context, Session session)
    {
        _suite = context.Negotiated.CipherSuite;
        _clientRandom = context.ClientRandom;
        _serverRandom = context.ServerRandom;
        _masterSecret = [.. session.Secret];
    }

    // A copy, which goes into a session.
    public byte[] MasterSecret => [.. _masterSecret];

    public RecordCipher RecordCipher(bool fromClient) =>
        KeySchedule.RecordCipher(_suite, _masterSecret, fromClient, _clientRandom, _serverRandom);

    public byte[] VerifyData(bool fromClient, ReadOnlySpan<byte> transcriptHash) =>
        KeySchedule.VerifyData(_suite, _masterSecret, fromClient, transcriptHash);

    public override void Export(
        string label,
        ReadOnlySpan<byte> contextValue,
        bool useContext,
        Span<byte> destination
    ) =>
        KeySchedule.Export(
            _suite,
            _masterSecret,
            label,
            _clientRandom,
            _serverRandom,
            contextValue,
            useContext,
            destination
        );

    public override void Dispose() => CryptographicOperations.ZeroMemory(_masterSecret);
}
