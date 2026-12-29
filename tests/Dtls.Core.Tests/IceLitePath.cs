using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Channels;

namespace Dtls.Core.Tests;

// The least a browser connects to: an ICE lite agent (RFC 8445 section 2.5), which answers the browser's checks, and
// one socket for STUN, DTLS and SRTP told apart by the first byte (RFC 7983 section 7).
internal sealed class IceLitePath : IDatagramTransport, IAsyncDisposable
{
    private readonly Socket _socket;
    private readonly CancellationTokenSource _stop = new();
    private readonly Channel<byte[]> _dtls = Channel.CreateUnbounded<byte[]>();
    private readonly Channel<byte[]> _rtp = Channel.CreateUnbounded<byte[]>();
    private readonly TaskCompletionSource<EndPoint> _peer = new(
        TaskCreationOptions.RunContinuationsAsynchronously
    );
    private readonly Task _receiving;

    public IceLitePath(IPAddress address)
    {
        _socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        _socket.Bind(new IPEndPoint(address, 0));
        LocalEndPoint = Loopback.Address(_socket);
        _receiving = ReceiveAsync();
    }

    public IPEndPoint LocalEndPoint { get; }

    public string Fragment { get; } = RandomNumberGenerator.GetHexString(8);

    public string Password { get; } = RandomNumberGenerator.GetHexString(32);

    // Completes when the browser has chosen this path.
    public Task Nominated => _peer.Task;

    public ValueTask<byte[]> ReceiveRtpAsync(CancellationToken cancellationToken) =>
        _rtp.Reader.ReadAsync(cancellationToken);

    public async ValueTask SendAsync(
        ReadOnlyMemory<byte> datagram,
        CancellationToken cancellationToken
    )
    {
        EndPoint peer = await _peer.Task.WaitAsync(cancellationToken);
        _ = await _socket.SendToAsync(datagram, peer, cancellationToken);
    }

    public async ValueTask<int> ReceiveAsync(
        Memory<byte> buffer,
        CancellationToken cancellationToken
    )
    {
        byte[] datagram = await _dtls.Reader.ReadAsync(cancellationToken);
        datagram.CopyTo(buffer);
        return datagram.Length;
    }

    public async ValueTask DisposeAsync()
    {
        await _stop.CancelAsync();
        try
        {
            await _receiving;
        }
        catch (Exception error) when (error is OperationCanceledException or SocketException)
        {
            // Deliberately not logged: this is how the loop ends.
        }

        _socket.Dispose();
        _stop.Dispose();
    }

    private async Task ReceiveAsync()
    {
        byte[] buffer = new byte[65535];
        byte[] password = Encoding.ASCII.GetBytes(Password);
        while (true)
        {
            SocketReceiveFromResult received = await _socket.ReceiveFromAsync(
                buffer,
                new IPEndPoint(IPAddress.Any, 0),
                _stop.Token
            );
            byte[] datagram = buffer[..received.ReceivedBytes];
            if (
                StunMessage.IsBindingRequest(datagram) && received.RemoteEndPoint is IPEndPoint peer
            )
            {
                byte[] answer = StunMessage.Success(datagram, peer, password);
                _ = await _socket.SendToAsync(answer, peer, _stop.Token);
                _ = _peer.TrySetResult(peer);
            }
            else if (datagram is [>= 20 and <= 63, ..])
            {
                _ = _dtls.Writer.TryWrite(datagram);
            }
            else if (datagram is [>= 128 and <= 191, ..])
            {
                _ = _rtp.Writer.TryWrite(datagram);
            }
        }
    }
}
