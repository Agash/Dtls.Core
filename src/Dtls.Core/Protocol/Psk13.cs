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
    private const string ExternalLabel = "ext binder";

    public static Psk13 From(DtlsPreSharedKey key) => new(key.Identity, key.Key, key.HashAlgorithm);

    // The binder for a ClientHello that follows the messages in the transcript.
    public byte[] Binder(Transcript before, ReadOnlySpan<byte> clientHello, int bindersLength) =>
        KeySchedule13.Binder(
            Hash,
            KeySchedule13.DtlsPrefix,
            Key.Span,
            ExternalLabel,
            before.HashWithPartial(
                Hash,
                HandshakeType.ClientHello,
                clientHello,
                without: bindersLength
            )
        );
}
