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
            ServerAuthenticationOptions.ServerCertificate is null
            && ServerAuthenticationOptions.ServerCertificateContext is null
        )
        {
            throw new ArgumentException(
                "A DTLS server needs a certificate: set ServerCertificate or ServerCertificateContext.",
                nameof(ServerAuthenticationOptions)
            );
        }
    }
}
