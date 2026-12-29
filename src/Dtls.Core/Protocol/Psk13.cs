using System.Security.Cryptography;
using Dtls.Core.Crypto;
using Dtls.Core.Handshake;

namespace Dtls.Core.Protocol;

// A pre-shared key as DTLS 1.3 uses it (RFC 9846 section 4.3.11).
internal sealed record Psk13(
    ReadOnlyMemory<byte> Identity,
    ReadOnlyMemory<byte> Key,
    HashAlgorithmName Hash
)
{
    // The session the key resumes; null for a key from elsewhere.
    public Session? Session { get; private init; }

    // The label that keeps the two kinds apart (RFC 9846 section 7.1).
    private string Label => Session is null ? "ext binder" : "res binder";

    public static Psk13 From(DtlsPreSharedKey key) => new(key.Identity, key.Key, key.HashAlgorithm);

    // A session's key goes with cipher suites of its own suite's hash.
    public static Psk13 From(ReadOnlyMemory<byte> ticket, Session session) =>
        new(
            ticket,
            session.Secret,
            CipherSuiteInfo.TryGet(session.Suite, out CipherSuiteInfo suite)
                ? suite.PrfHash
                : default
        )
        {
            Session = session,
        };

    // The binder for a ClientHello that follows the messages in the transcript.
    public byte[] Binder(Transcript before, ReadOnlySpan<byte> clientHello, int bindersLength) =>
        KeySchedule13.Binder(
            Hash,
            KeySchedule13.DtlsPrefix,
            Key.Span,
            Label,
            before.HashWithPartial(
                Hash,
                HandshakeType.ClientHello,
                clientHello,
                without: bindersLength
            )
        );
}
