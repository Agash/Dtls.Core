namespace Dtls.Core.Handshake;

// Which bytes of a handshake message have arrived, or have been acknowledged.
internal class Coverage(HandshakeType type, int length)
{
    private readonly bool[] _have = new bool[length];
    private int _missing = length;

    public HandshakeType Type { get; } = type;

    public int Length { get; } = length;

    public bool IsComplete => _missing == 0;

    // How far the message is covered without a gap.
    public int Contiguous => _have.AsSpan().IndexOf(false) is int gap and >= 0 ? gap : Length;

    protected ReadOnlySpan<bool> Have => _have;

    public bool Matches(in HandshakeFragment fragment) =>
        fragment.Type == Type && fragment.Length == Length;

    public void Cover(int offset, int count)
    {
        Span<bool> have = _have.AsSpan(offset, count);
        _missing -= count - have.Count(value: true);
        have.Fill(value: true);
    }

    // The first gap at or after a position; its length is 0 when there is none.
    public (int Offset, int Count) NextGap(int from)
    {
        int start = _have.AsSpan(from).IndexOf(false);
        if (start < 0)
        {
            return (Length, 0);
        }

        start += from;
        int count = _have.AsSpan(start).IndexOf(true);
        return (start, count < 0 ? Length - start : count);
    }

    public void Reset()
    {
        Array.Clear(_have);
        _missing = Length;
    }
}
