namespace Dtls.Core.Handshake;

// One version of a message still to be delivered, with its bytes.
internal sealed class MessageAssembly(HandshakeType type, int length, bool authenticated)
    : Coverage(type, length)
{
    public bool IsAuthenticated { get; } = authenticated;

    public byte[] Body { get; } = new byte[length];

    // Adds bytes; false, adding nothing, when they differ from bytes already received there.
    public bool Fill(int offset, ReadOnlySpan<byte> bytes)
    {
        ReadOnlySpan<bool> have = Have.Slice(offset, bytes.Length);
        Span<byte> body = Body.AsSpan(offset, bytes.Length);
        for (int i = 0; i < have.Length; i++)
        {
            if (have[i] && body[i] != bytes[i])
            {
                return false;
            }
        }

        bytes.CopyTo(body);
        Cover(offset, bytes.Length);
        return true;
    }
}
