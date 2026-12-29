using System.Buffers;

namespace Dtls.Core.Records;

// A finished datagram in a buffer rented from the shared pool; Return gives the buffer back.
internal readonly record struct OutgoingDatagram(byte[] Buffer, int Length)
{
    public ReadOnlyMemory<byte> Memory => Buffer.AsMemory(0, Length);

    public void Return() => ArrayPool<byte>.Shared.Return(Buffer);
}
