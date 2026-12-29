using System.Buffers;
using System.Net;

namespace Dtls.Core.Records;

// A finished datagram in a buffer rented from the shared pool; Return gives the buffer back. It goes to the peer's
// address, unless it names another destination.
internal readonly record struct OutgoingDatagram(byte[] Buffer, int Length, EndPoint? Destination)
{
    public ReadOnlyMemory<byte> Memory => Buffer.AsMemory(0, Length);

    public void Return() => ArrayPool<byte>.Shared.Return(Buffer);
}
