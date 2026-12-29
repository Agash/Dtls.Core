using System.Buffers;
using System.Globalization;
using System.Net;

namespace Dtls.Core.Records;

// Packs records into datagrams of at most the path's size, in pooled buffers, and queues them in the order
// they are to go out.
internal sealed class DatagramBuilder(int maximumSize) : IDisposable
{
    private readonly Queue<OutgoingDatagram> _ready = [];
    private byte[]? _building;
    private int _length;

    public int MaximumSize { get; private set; } = maximumSize;

    // A new path MTU: what is being built goes out at the old size, what follows at the new.
    public void Resize(int size)
    {
        Flush();
        MaximumSize = size;
    }

    // Room for a record behind what the datagram holds; one that does not fit starts the next datagram.
    // Commit says how much of it the record took.
    public Span<byte> Reserve(int size)
    {
        if (size > MaximumSize)
        {
            throw new InvalidOperationException(
                string.Create(
                    CultureInfo.InvariantCulture,
                    $"A {size}-byte record does not fit the {MaximumSize}-byte datagram limit."
                )
            );
        }

        if (_length + size > MaximumSize)
        {
            Flush();
        }

        _building ??= ArrayPool<byte>.Shared.Rent(MaximumSize);
        return _building.AsSpan(_length, size);
    }

    public void Commit(int length) => _length += length;

    // Ends the datagram being built.
    public void Flush() => FlushTo(destination: null);

    // Ends the datagram being built as one for another address than the peer's; null for the peer's.
    public void FlushTo(EndPoint? destination)
    {
        if (_building is { } buffer && _length > 0)
        {
            _ready.Enqueue(new OutgoingDatagram(buffer, _length, destination));
            _building = null;
            _length = 0;
        }
    }

    // The next datagram; the caller returns its buffer to the pool once sent.
    public bool TryDequeue(out OutgoingDatagram datagram)
    {
        Flush();
        return _ready.TryDequeue(out datagram);
    }

    public void Dispose()
    {
        Flush();
        while (_ready.TryDequeue(out OutgoingDatagram datagram))
        {
            datagram.Return();
        }
    }
}
