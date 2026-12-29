using System.Net;
using System.Net.Sockets;

namespace Dtls.Core.Tests;

// A one-client NAT: datagrams from the inside leave from the current outside port; answers to that
// port come back in. Rebind moves to a new outside port and closes the old one, as a NAT whose mapping
// expired does.
internal sealed class Nat : IAsyncDisposable
{
    private readonly IPEndPoint _server;
    private readonly Socket _inside = Loopback.Bind();
    private readonly CancellationTokenSource _stop = new();
    private readonly List<Task> _loops = [];
    private Socket _outside = Loopback.Bind();
    private EndPoint? _client;
    private TaskCompletionSource<byte[]>? _divert;

    public Nat(IPEndPoint server)
    {
        _server = server;
        _loops.Add(ForwardOutAsync());
        _loops.Add(ForwardInAsync(_outside));
    }

    public IPEndPoint Inside => Loopback.Address(_inside);

    public IPEndPoint Outside => Loopback.Address(Volatile.Read(ref _outside));

    // The last datagram that went out.
    public byte[] Captured { get; private set; } = [];

    // The next datagram from the inside goes to the caller instead of out to the server.
    public Task<byte[]> DivertNextAsync()
    {
        TaskCompletionSource<byte[]> divert = new(
            TaskCreationOptions.RunContinuationsAsynchronously
        );
        Volatile.Write(ref _divert, divert);
        return divert.Task;
    }

    public void Rebind()
    {
        Socket old = Interlocked.Exchange(ref _outside, Loopback.Bind());
        old.Dispose();
        _loops.Add(ForwardInAsync(_outside));
    }

    public async ValueTask DisposeAsync()
    {
        await _stop.CancelAsync();
        _inside.Dispose();
        _outside.Dispose();
        try
        {
            await Task.WhenAll(_loops);
        }
        catch (Exception error)
            when (error is OperationCanceledException or SocketException or ObjectDisposedException)
        {
            // Deliberately not logged: the sockets were closed under the loops.
        }

        _stop.Dispose();
    }

    private async Task ForwardOutAsync()
    {
        byte[] buffer = new byte[65535];
        while (!_stop.IsCancellationRequested)
        {
            SocketReceiveFromResult received = await _inside.ReceiveFromAsync(
                buffer,
                Loopback.At(0),
                _stop.Token
            );
            _client = received.RemoteEndPoint;
            Captured = buffer[..received.ReceivedBytes];
            if (Interlocked.Exchange(ref _divert, value: null) is { } divert)
            {
                _ = divert.TrySetResult(Captured);
                continue;
            }

            _ = await Volatile.Read(ref _outside).SendToAsync(Captured, _server, _stop.Token);
        }
    }

    private async Task ForwardInAsync(Socket outside)
    {
        byte[] buffer = new byte[65535];
        try
        {
            while (!_stop.IsCancellationRequested)
            {
                int length = await outside.ReceiveAsync(buffer, _stop.Token);
                if (_client is { } client)
                {
                    _ = await _inside.SendToAsync(buffer.AsMemory(0, length), client, _stop.Token);
                }
            }
        }
        catch (Exception error) when (error is SocketException or ObjectDisposedException)
        {
            // Deliberately not logged: a rebind closed this port; answers to it are lost, as intended.
        }
    }
}
