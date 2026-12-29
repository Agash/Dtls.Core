using System.Net;

namespace Dtls.Core;

/// <summary>
/// The datagram path a <see cref="DtlsConnection"/> runs over: to and from one peer, unreliable and
/// unordered, keeping datagram boundaries. A connected UDP socket
/// (<see cref="UdpDatagramTransport"/>) is one; an ICE transport, which demultiplexes DTLS from SRTP
/// and STUN on one socket, is another.
/// </summary>
/// <remarks>
/// A connection calls <see cref="ReceiveAsync"/> from one loop at a time, and <see cref="SendAsync"/>
/// from its loop, its retransmission timer and the application, possibly at once; an implementation
/// must allow concurrent sends, as a UDP socket does. The connection does not dispose the transport.
/// </remarks>
public interface IDatagramTransport
{
    /// <summary>
    /// Gets the peer's address, for <see cref="DtlsConnection.RemoteEndPoint"/>; null when the path has none to name,
    /// which is the default.
    /// </summary>
    EndPoint? RemoteEndPoint => null;

    /// <summary>
    /// Gets a value indicating whether the datagram most recently returned by <see cref="ReceiveAsync"/> came over a
    /// path this side has left, for a transport that changes networks on purpose and still hears the old one. The
    /// peer's question whether the old path is still in use is then answered with no, and the peer follows (RFC 9853
    /// section 5.2). False by default.
    /// </summary>
    bool LastReceivedOnFormerPath => false;

    /// <summary>Sends one datagram to the peer.</summary>
    /// <param name="datagram">The datagram; valid only until the returned task completes.</param>
    /// <param name="cancellationToken">Cancels the send.</param>
    /// <returns>A task that completes when the datagram has been handed to the path.</returns>
    /// <exception cref="System.Net.Sockets.SocketException">
    /// The path does not carry a datagram this large (<see cref="System.Net.Sockets.SocketError.MessageSize"/>): the
    /// connection goes on with smaller ones. Any other exception ends it.
    /// </exception>
    ValueTask SendAsync(ReadOnlyMemory<byte> datagram, CancellationToken cancellationToken);

    /// <summary>Receives the next datagram from the peer.</summary>
    /// <param name="buffer">Where to put it: 65,535 bytes, so no datagram is truncated.</param>
    /// <param name="cancellationToken">Cancels the receive.</param>
    /// <returns>The datagram's length.</returns>
    ValueTask<int> ReceiveAsync(Memory<byte> buffer, CancellationToken cancellationToken);
}
