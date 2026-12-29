using Dtls.Core.Wire;

namespace Dtls.Core.Handshake;

// A message's extensions, by type. A type may appear once (RFC 5246 section 7.4.1.4).
internal sealed class Extensions
{
    private readonly Dictionary<ushort, byte[]> _byType = [];
    private readonly List<ushort> _order = [];

    public IEnumerable<ushort> Types => _order;

    // A hello may end without extensions (RFC 5246 section 7.4.1.2).
    public static Extensions DecodeHello(ref WireReader reader) =>
        reader.IsEmpty ? new Extensions() : Decode(ref reader);

    public static Extensions Decode(ref WireReader reader)
    {
        Extensions extensions = new();
        WireReader block = new(reader.ReadVector16());
        while (!block.IsEmpty)
        {
            ushort type = block.ReadUInt16();
            _ = extensions.Add(type, block.ReadVector16());
        }

        return extensions;
    }

    public bool Contains(ushort type) => _byType.ContainsKey(type);

    public bool TryGet(ushort type, out ReadOnlySpan<byte> data)
    {
        if (_byType.TryGetValue(type, out byte[]? bytes))
        {
            data = bytes;
            return true;
        }

        data = default;
        return false;
    }

    public Extensions Add(ushort type, ReadOnlySpan<byte> data)
    {
        if (!_byType.TryAdd(type, data.ToArray()))
        {
            throw DtlsException.Decode($"extension {type} appears twice");
        }

        _order.Add(type);
        return this;
    }

    public void EncodeHello(WireWriter writer)
    {
        if (_order.Count > 0)
        {
            Encode(writer);
        }
    }

    public void Encode(WireWriter writer)
    {
        WireWriter.Vector all = writer.BeginVector16();
        foreach (ushort type in _order)
        {
            writer.WriteUInt16(type);
            writer.WriteVector16(_byType[type]);
        }

        all.End();
    }
}
