using System.Net.Security;

namespace Dtls.Core;

/// <summary>Options for a DTLS client connection (<see cref="DtlsConnection.ConnectAsync"/>).</summary>
public sealed class DtlsClientConnectionOptions : DtlsConnectionOptions
{
    /// <summary>
    /// Gets or sets the client's authentication, as for <see cref="SslStream"/>: its certificate (<see
    /// cref="SslClientAuthenticationOptions.ClientCertificates"/> or <see
    /// cref="SslClientAuthenticationOptions.ClientCertificateContext"/>), how the server's certificate is validated
    /// (<see cref="SslClientAuthenticationOptions.RemoteCertificateValidationCallback"/>, <see
    /// cref="SslClientAuthenticationOptions.CertificateChainPolicy"/>) and its name (<see
    /// cref="SslClientAuthenticationOptions.TargetHost"/>).
    /// </summary>
    public SslClientAuthenticationOptions ClientAuthenticationOptions { get; set; } = new();

    /// <summary>
    /// Gets or sets the pre-shared keys offered to the server, most preferred first; none by default. A server that
    /// takes one is authenticated by it, without certificates. DTLS 1.3 offers every key at once, DTLS 1.2 can use only
    /// the first. A server that takes none is authenticated by its certificate as ever, where <see cref="DtlsConnectionOptions.CipherSuites"/> allows it.
    /// </summary>
    public IReadOnlyList<DtlsPreSharedKey> PreSharedKeys { get; set; } = [];

    /// <summary>
    /// Gets or sets where the client keeps the sessions its servers let it resume, which makes the next handshake shorter;
    /// null by default, which resumes none. The server's certificate is validated again each time. <see
    /// cref="SslClientAuthenticationOptions.AllowTlsResume"/> turned off leaves it unused.
    /// </summary>
    public DtlsSessionCache? SessionCache { get; set; }

    /// <summary>
    /// Gets or sets a value indicating whether the first DTLS 1.3 message already carries a key share for the
    /// post-quantum group X25519MLKEM768 (RFC 10024), next to the X25519 one. The share takes that message into a
    /// second datagram, which some DTLS servers do not accept. False by default: the group is then only named, and a
    /// server that wants it asks for the share, which can cost a round trip. Has no effect where the platform has no
    /// ML-KEM.
    /// </summary>
    public bool SendPostQuantumKeyShare { get; set; }

    /// <summary>
    /// Gets or sets a value indicating whether a DTLS 1.3 server may ask for the client's certificate later in the
    /// connection (<see cref="DtlsConnection.RequestClientCertificateAsync"/>). The client answers with the certificate
    /// of its authentication options, or that it has none. False by default: a server that asks anyway ends the
    /// connection.
    /// </summary>
    public bool AllowPostHandshakeAuthentication { get; set; }

    internal void Validate()
    {
        ValidateCommon();
        ArgumentNullException.ThrowIfNull(ClientAuthenticationOptions);
        ArgumentNullException.ThrowIfNull(PreSharedKeys);
    }
}
