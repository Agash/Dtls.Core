using System.Collections.Immutable;
using System.Security.Cryptography.X509Certificates;
using Dtls.Core.Handshake;

namespace Dtls.Core.Protocol;

// Who the peer is, once validated: its certificate and those above it, or its raw public key, as they were sent, and the
// key it signs with.
internal sealed record PeerIdentity(
    CertificateType Type,
    ImmutableArray<byte[]> Chain,
    X509Certificate2? Certificate,
    PublicKey Key
) : IDisposable
{
    public void Dispose() => Certificate?.Dispose();
}
