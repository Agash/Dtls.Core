using System.Net.Sockets;
using System.Threading.Channels;

namespace Dtls.Core.Tests;

// Two ends of an in-memory datagram path. Each direction can lose datagrams on purpose: the filter
// sees every datagram with its index in that direction and says whether it arrives.
internal sealed class DatagramPair
{
    public DatagramPair(
        Func<int, byte[], bool>? toServer = null,
        Func<int, byte[], bool>? toClient = null
    )
    {
        Direction clientToServer = new();
        Direction serverToClient = new();
        Client = new End(clientToServer, serverToClient, toServer);
        Server = new End(serverToClient, clientToServer, toClient);
    }

    public End Client { get; }

    public End Server { get; }

    public sealed class End(Direction outgoing, Direction incoming, Func<int, byte[], bool>? filter)
        : IDatagramTransport
    {
        private int _sent;

        public int Sent => Volatile.Read(ref _sent);

        // The largest datagram the path takes; a larger one is refused as a socket refuses it.
        public int Carries { get; set; } = int.MaxValue;

        // What the datagrams sent from now on wait for before they leave.
        public Task Hold { get; set; } = Task.CompletedTask;

        public async ValueTask SendAsync(
            ReadOnlyMemory<byte> datagram,
            CancellationToken cancellationToken
        )
        {
            if (datagram.Length > Carries)
            {
                throw new SocketException((int)SocketError.MessageSize);
            }

            byte[] copy = datagram.ToArray();
            await Hold.WaitAsync(cancellationToken);
            int index = Interlocked.Increment(ref _sent) - 1;
            if (filter is null || filter(index, copy))
            {
                outgoing.Write(copy);
            }
        }

        public async ValueTask<int> ReceiveAsync(
            Memory<byte> buffer,
            CancellationToken cancellationToken
        )
        {
            byte[] datagram = await incoming.ReadAsync(cancellationToken);
            datagram.CopyTo(buffer);
            return datagram.Length;
        }

        // Sends a datagram to the peer as this end, past the filter.
        public void Inject(byte[] datagram) => outgoing.Write(datagram);

        // Completes once this end's connection has dealt with every datagram that has been sent to it so far.
        public Task CaughtUpAsync(CancellationToken cancellationToken) =>
            incoming.CaughtUpAsync(cancellationToken);
    }

    public sealed class Direction
    {
        private readonly Lock _lock = new();
        private readonly Channel<byte[]> _datagrams = Channel.CreateUnbounded<byte[]>();
        private long _written;
        private long _read;
        private long _dealtWith;
        private (long Count, TaskCompletionSource Reached)? _waiter;

        public void Write(byte[] datagram)
        {
            lock (_lock)
            {
                _written++;
                _ = _datagrams.Writer.TryWrite(datagram);
            }
        }

        // A connection reads the next datagram when it is done with the last.
        public async ValueTask<byte[]> ReadAsync(CancellationToken cancellationToken)
        {
            lock (_lock)
            {
                _dealtWith = _read;
                if (_waiter is { } waiter && _dealtWith >= waiter.Count)
                {
                    waiter.Reached.SetResult();
                    _waiter = null;
                }
            }

            byte[] datagram = await _datagrams.Reader.ReadAsync(cancellationToken);
            lock (_lock)
            {
                _read++;
            }

            return datagram;
        }

        public Task CaughtUpAsync(CancellationToken cancellationToken)
        {
            lock (_lock)
            {
                if (_dealtWith >= _written)
                {
                    return Task.CompletedTask;
                }

                TaskCompletionSource reached = new(
                    TaskCreationOptions.RunContinuationsAsynchronously
                );
                _waiter = (_written, reached);
                return reached.Task.WaitAsync(cancellationToken);
            }
        }
    }
}
