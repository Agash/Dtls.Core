using System.Net;
using System.Net.Sockets;

namespace Dtls.Core;

// Datagrams over a UDP socket. A send the peer's host refused, which an ICMP port unreachable reports on an earlier
// datagram, is a lost datagram: DTLS retransmits, and a peer that is not listening yet may be soon.
internal static class UdpSocketExtensions
{
    // Sends to the destination, or to the peer of a connected socket.
    public static async ValueTask SendDatagramAsync(
        this Socket socket,
        ReadOnlyMemory<byte> datagram,
        SocketAddress? destination,
        CancellationToken cancellationToken
    )
    {
        try
        {
            _ = destination is null
                ? await socket
                    .SendAsync(datagram, SocketFlags.None, cancellationToken)
                    .ConfigureAwait(false)
                : await socket
                    .SendToAsync(datagram, SocketFlags.None, destination, cancellationToken)
                    .ConfigureAwait(false);
        }
        catch (SocketException error) when (IsRefusal(error))
        {
            // Deliberately not logged: a refused datagram is a lost datagram, which DTLS recovers from.
        }
    }

    // Receives the next datagram, and into sender where it came from, which a connected socket knows.
    public static async ValueTask<int> ReceiveDatagramAsync(
        this Socket socket,
        Memory<byte> buffer,
        SocketAddress? sender,
        CancellationToken cancellationToken
    )
    {
        while (true)
        {
            try
            {
                return sender is null
                    ? await socket
                        .ReceiveAsync(buffer, SocketFlags.None, cancellationToken)
                        .ConfigureAwait(false)
                    : await socket
                        .ReceiveFromAsync(buffer, SocketFlags.None, sender, cancellationToken)
                        .ConfigureAwait(false);
            }
            catch (SocketException error) when (IsRefusal(error))
            {
                // Deliberately not logged: it reports a datagram sent earlier, which counts as lost.
            }
        }
    }

    // A copy that a later receive does not overwrite.
    public static SocketAddress Copy(this SocketAddress address)
    {
        SocketAddress copy = new(address.Family, address.Size);
        address.Buffer.Span[..address.Size].CopyTo(copy.Buffer.Span);
        return copy;
    }

    public static IPEndPoint ToEndPoint(this SocketAddress address) =>
        (IPEndPoint)
            new IPEndPoint(
                address.Family == AddressFamily.InterNetworkV6 ? IPAddress.IPv6Any : IPAddress.Any,
                0
            ).Create(address);

    private static bool IsRefusal(SocketException error) =>
        error.SocketErrorCode is SocketError.ConnectionReset or SocketError.ConnectionRefused;
}
