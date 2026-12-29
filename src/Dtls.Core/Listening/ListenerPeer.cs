using System.Buffers;
using System.Net;
using System.Net.Sockets;
using System.Threading.Channels;
using Dtls.Core.Protocol;

namespace Dtls.Core.Listening;

// One client of a listener, which is the datagram path of its connection: the listener hands it the client's datagrams,
// and it sends over the listener's socket.
internal sealed class ListenerPeer(
    Socket socket,
    PeerTable table,
    ClientScreen screen,
    Action removed
) : IMobileDatagramTransport, IDisposable
{
    // Datagrams that arrive faster than the connection reads them are lost, as in a socket's buffer.
    private const int Capacity = 256;

    private readonly Channel<Arrival> _arrivals = Channel.CreateBounded<Arrival>(
        new BoundedChannelOptions(Capacity) { SingleReader = true, SingleWriter = true }
    );

    private readonly byte[] _clientRandom = screen.ClientRandom;
    private SocketAddress _address = screen.Address;
    private SocketAddress? _lastSender;
    private int _disposed;

    // Where datagrams to the client go.
    public SocketAddress Address => Volatile.Read(ref _address);

    // Knows the cookies the client was screened with.
    public CookieProtector Cookies { get; } = screen.Cookies;

    // The client that had this one's address before, until this one's handshake has completed.
    public ListenerPeer? Before { get; set; }

    // The connection's handshake as a listener runs it.
    public Task Handshake { get; set; } = Task.CompletedTask;

    // The IDs given to the client; the table's to change.
    public List<byte[]> ConnectionIds { get; } = [];

    public EndPoint RemoteEndPoint => Address.ToEndPoint();

    public EndPoint? LastSender => _lastSender?.ToEndPoint();

    public bool LastSenderMoved => _lastSender is { } sender && !sender.Equals(Address);

    // Whether a ClientHello with this random belongs to the client's handshake.
    public bool StartedWith(ReadOnlySpan<byte> random) => random.SequenceEqual(_clientRandom);

    // Hands the client's datagram to its connection; false when it was lost.
    public bool Deliver(ReadOnlySpan<byte> datagram, SocketAddress sender)
    {
        byte[] buffer = ArrayPool<byte>.Shared.Rent(datagram.Length);
        datagram.CopyTo(buffer);
        SocketAddress here = Address;
        SocketAddress from = sender.Equals(here) ? here : sender.Copy();
        if (_arrivals.Writer.TryWrite(new Arrival(buffer, datagram.Length, from)))
        {
            return true;
        }

        ArrayPool<byte>.Shared.Return(buffer);
        return false;
    }

    // Ends the connection: the client has made another one from its address (RFC 9147 section 5.11). A client that sends
    // connection IDs is known by them and may be elsewhere, so its connection stays.
    public void Supersede()
    {
        if (ConnectionIds.Count == 0)
        {
            _ = _arrivals.Writer.TryComplete(
                new IOException("The client made a new connection from the same address.")
            );
        }
    }

    // The listener's socket failed.
    public void Fail(Exception error) => _ = _arrivals.Writer.TryComplete(error);

    public byte[] NewConnectionId(int length) => table.NewConnectionId(this, length);

    public async ValueTask<int> ReceiveAsync(
        Memory<byte> buffer,
        CancellationToken cancellationToken
    )
    {
        Arrival arrival;
        while (!_arrivals.Reader.TryRead(out arrival))
        {
            ObjectDisposedException.ThrowIf(
                !await _arrivals.Reader.WaitToReadAsync(cancellationToken).ConfigureAwait(false),
                this
            );
        }

        arrival.Buffer.AsMemory(0, arrival.Length).CopyTo(buffer);
        ArrayPool<byte>.Shared.Return(arrival.Buffer);
        _lastSender = arrival.Sender;
        return arrival.Length;
    }

    public ValueTask SendAsync(
        ReadOnlyMemory<byte> datagram,
        CancellationToken cancellationToken
    ) => socket.SendDatagramAsync(datagram, Address, cancellationToken);

    public ValueTask SendToAsync(
        ReadOnlyMemory<byte> datagram,
        EndPoint destination,
        CancellationToken cancellationToken
    ) => socket.SendDatagramAsync(datagram, destination.Serialize(), cancellationToken);

    public bool FollowLastSender()
    {
        SocketAddress from = Address;
        if (_lastSender is not { } to || to.Equals(from))
        {
            return false;
        }

        Volatile.Write(ref _address, to);
        table.Move(this, from, to);
        return true;
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        table.Remove(this);
        _ = _arrivals.Writer.TryComplete();
        while (_arrivals.Reader.TryRead(out Arrival arrival))
        {
            ArrayPool<byte>.Shared.Return(arrival.Buffer);
        }

        removed();
    }

    private readonly record struct Arrival(byte[] Buffer, int Length, SocketAddress Sender);
}
