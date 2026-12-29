using System.Net;
using System.Net.Sockets;

namespace Dtls.Core.Tests;

// A server's UDP socket that learns its peer from the first datagram, as a listener does.
internal sealed class ListeningTransport(int port = 0) : IDatagramTransport, IDisposable
{
    private readonly Socket _socket = Loopback.Bind(port);
    private EndPoint? _peer;

    public int Port => Loopback.Address(_socket).Port;

    public async ValueTask SendAsync(
        ReadOnlyMemory<byte> datagram,
        CancellationToken cancellationToken
    )
    {
        EndPoint peer = _peer
            ?? throw new InvalidOperationException("No datagram has arrived to answer.");
        _ = await _socket.SendToAsync(datagram, SocketFlags.None, peer, cancellationToken);
    }

    public async ValueTask<int> ReceiveAsync(
        Memory<byte> buffer,
        CancellationToken cancellationToken
    )
    {
        SocketReceiveFromResult result = await _socket.ReceiveFromAsync(
            buffer,
            SocketFlags.None,
            Loopback.At(0),
            cancellationToken
        );
        _peer ??= result.RemoteEndPoint;
        return result.ReceivedBytes;
    }

    public void Dispose() => _socket.Dispose();
}
