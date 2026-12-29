using System.Buffers;
using System.Globalization;

namespace Dtls.Core.Records;

// Packs records into datagrams of at most the path's size, in pooled buffers, and queues them: most for the
// peer's address, those of a return routability check for where the last datagram came from.
internal sealed class DatagramBuilder(int maximumSize) : IDisposable
{
    private readonly Queue<OutgoingDatagram> _toPeer = [];
    private readonly Queue<OutgoingDatagram> _toSender = [];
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
    public void Flush() => End(_toPeer);

    // Ends the datagram being built as one for where the last received datagram came from.
    public void FlushToSender() => End(_toSender);

    // The next datagram for the peer; the caller returns its buffer to the pool once sent.
    public bool TryDequeue(out OutgoingDatagram datagram)
    {
        Flush();
        return _toPeer.TryDequeue(out datagram);
    }

    public bool TryDequeueToSender(out OutgoingDatagram datagram) =>
        _toSender.TryDequeue(out datagram);

    public void Dispose()
    {
        Flush();
        Return(_toPeer);
        Return(_toSender);
    }

    private static void Return(Queue<OutgoingDatagram> datagrams)
    {
        while (datagrams.TryDequeue(out OutgoingDatagram datagram))
        {
            datagram.Return();
        }
    }

    private void End(Queue<OutgoingDatagram> queue)
    {
        if (_building is { } buffer && _length > 0)
        {
            queue.Enqueue(new OutgoingDatagram(buffer, _length));
            _building = null;
            _length = 0;
        }
    }
}
