using System.Net;

namespace Dtls.Core;

/// <summary>Options for a <see cref="DtlsListener"/>.</summary>
public sealed class DtlsListenerOptions
{
    /// <summary>
    /// Gets or sets the address and UDP port to listen on. Port 0 takes a free one, which <see
    /// cref="DtlsListener.LocalEndPoint"/> tells. <see cref="IPAddress.IPv6Any"/> listens on IPv4 as well.
    /// </summary>
    public required IPEndPoint ListenEndPoint { get; set; }

    /// <summary>Gets or sets the options of the connections; see <see cref="DtlsListener.ConnectionOptions"/>.</summary>
    public required DtlsServerConnectionOptions ConnectionOptions { get; set; }

    /// <summary>
    /// Gets or sets how many connections may be in their handshake or wait for <see
    /// cref="DtlsListener.AcceptConnectionAsync"/>; clients beyond that are not answered until there is room, and try
    /// again. 512 by default.
    /// </summary>
    public int Backlog { get; set; } = 512;
}
