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

    // The group the key exchange ran on, once it has; default without one, with
    // nothing but a pre-shared key or a resumed DTLS 1.2 session.
    public DtlsNamedGroup Group { get; set; }

    public SrtpProtectionProfile? SrtpProfile { get; set; }

    public SslApplicationProtocol ApplicationProtocol { get; set; }

    // The peer was authenticated in an earlier handshake, whose session this one resumed.
    public bool IsResumed { get; set; }

    // The client answers certificate requests after a DTLS 1.3 handshake (RFC 9846 section 4.3.6).
    public bool PostHandshakeAuthentication { get; set; }

    // Null when a pre-shared key authenticated the peer, and for a client without a certificate.
    public PeerIdentity? Peer
    {
        get;
        set
        {
            field?.Dispose();
            field = value;
        }
    }

    public X509Certificate2? RemoteCertificate => Peer?.Certificate;

    public PublicKey? RemoteKey => Peer?.Key;

    // The identity of the pre-shared key that authenticated both sides; null when certificates did.
    public ReadOnlyMemory<byte>? PreSharedKeyIdentity { get; set; }

    public bool Is13 => Version == DtlsProtocols.Dtls13;

    public void Dispose() => Peer = null;
}
