using System.Net.Security;

namespace Dtls.Core;

/// <summary>Options for a DTLS server connection (<see cref="DtlsConnection.AcceptAsync"/>).</summary>
public sealed class DtlsServerConnectionOptions : DtlsConnectionOptions
{
    /// <summary>
    /// Gets or sets the server's authentication, as for <see cref="SslStream"/>: its certificate (<see
    /// cref="SslServerAuthenticationOptions.ServerCertificate"/> or <see
    /// cref="SslServerAuthenticationOptions.ServerCertificateContext"/>), whether the client must present one (<see
    /// cref="SslServerAuthenticationOptions.ClientCertificateRequired"/>, which WebRTC needs) and how it is
    /// validated.
    /// </summary>
    public SslServerAuthenticationOptions ServerAuthenticationOptions { get; set; } = new();

    /// <summary>
    /// Gets or sets the lookup of the pre-shared key a client names by its identity; null when the server knows none by
    /// that name. A client that offers a known key and proves to hold it is authenticated by it: neither side sends a
    /// certificate, and <see cref="SslServerAuthenticationOptions.ClientCertificateRequired"/> does not apply. It is
    /// called while the handshake waits, possibly more than once, so it should answer from memory. Null by default,
    /// which takes no pre-shared keys. A server that has it needs no certificate.
    /// </summary>
    public Func<ReadOnlyMemory<byte>, DtlsPreSharedKey?>? PreSharedKeySelector { get; set; }

    /// <summary>
    /// Gets or sets what the server makes session tickets with, which let a client resume its session with a shorter
    /// handshake; null by default, which issues and accepts none. The client's certificate is validated again each
    /// time. Clients with a pre-shared key get no tickets. <see
    /// cref="SslServerAuthenticationOptions.AllowTlsResume"/> turned off leaves it unused.
    /// </summary>
    public DtlsSessionTickets? SessionTickets { get; set; }

    /// <summary>
    /// Gets or sets a value indicating whether the client must prove its address with a cookie before the server does
    /// any expensive work (RFC 6347 section 4.2.1), which keeps the server from being used to amplify traffic at a
    /// forged address. Costs one round trip; a path already verified (by ICE, in WebRTC) may turn it off. True by
    /// default.
    /// </summary>
    public bool CookieExchange { get; set; } = true;

    internal void Validate()
    {
        ValidateCommon();
        ArgumentNullException.ThrowIfNull(ServerAuthenticationOptions);
        if (
            PreSharedKeySelector is null
            && AuthenticationKey is null
            && ServerAuthenticationOptions.ServerCertificate is null
            && ServerAuthenticationOptions.ServerCertificateContext is null
        )
        {
            throw new ArgumentException(
                "A DTLS server needs something to authenticate with: set ServerCertificate, ServerCertificateContext, AuthenticationKey or PreSharedKeySelector.",
                nameof(ServerAuthenticationOptions)
            );
        }
    }
}
