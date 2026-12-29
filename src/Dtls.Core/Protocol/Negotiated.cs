using System.Net.Security;
using System.Security.Cryptography.X509Certificates;
using Dtls.Core.Crypto;

namespace Dtls.Core.Protocol;

// What the handshake settled.
internal sealed class Negotiated : IDisposable
{
    // None until the hellos have chosen.
    public DtlsProtocols Version { get; set; }

    public CipherSuiteInfo CipherSuite { get; set; }

    // The group the key exchange ran on, once it has; default for one with nothing but a pre-shared key.
    public DtlsNamedGroup Group { get; set; }

    public SrtpProtectionProfile? SrtpProfile { get; set; }

    public SslApplicationProtocol ApplicationProtocol { get; set; }

    // The identity of the pre-shared key that authenticated both sides; null when certificates did.
    public ReadOnlyMemory<byte>? PreSharedKeyIdentity { get; set; }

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
