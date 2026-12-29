using System.Collections.Immutable;
using System.Net.Security;
using System.Security.Cryptography.X509Certificates;
using Dtls.Core.Crypto;
using Dtls.Core.Handshake;

namespace Dtls.Core.Protocol;

// What the handshake settled.
internal sealed class Negotiated : IDisposable
{
    // None until the hellos have chosen.
    public DtlsProtocols Version { get; set; }

    public CipherSuiteInfo CipherSuite { get; set; }

    // The group the key exchange ran on, once it has; default without one, with
    // nothing but a pre-shared key or a resumed DTLS 1.2 session.
    public DtlsNamedGroup Group { get; set; }

    public SrtpProtectionProfile? SrtpProfile { get; set; }

    public SslApplicationProtocol ApplicationProtocol { get; set; }

    // The peer was authenticated in an earlier handshake, whose session this one resumed.
    public bool IsResumed { get; set; }

    public CertificateType RemoteCertificateType { get; set; }

    // The peer's certificate and those above it, or its raw public key, as they were sent.
    public ImmutableArray<byte[]> RemoteChain { get; set; } = [];

    // The identity of the pre-shared key that authenticated both sides; null when certificates did.
    public ReadOnlyMemory<byte>? PreSharedKeyIdentity { get; set; }

    // The key the peer signs with, its certificate's or a raw one.
    public PublicKey? RemoteKey { get; set; }

    public X509Certificate2? RemoteCertificate
    {
        get;
        set
        {
            field?.Dispose();
            field = value;
        }
    }

    public bool Is13 => Version == DtlsProtocols.Dtls13;

    public void Dispose() => RemoteCertificate = null;
}
