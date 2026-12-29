using Dtls.Core.Records;
using Dtls.Core.Wire;

namespace Dtls.Core.Handshake;

// The record numbers an ACK acknowledges (RFC 9147 section 7): epoch and sequence number, 64 bits each.
internal static class AckMessage
{
    public const int EntrySize = 16;

    public static byte[] Encode(IReadOnlyList<RecordNumber> records)
    {
        WireWriter writer = new(2 + (EntrySize * records.Count));
        WireWriter.Vector list = writer.BeginVector16();
        foreach (RecordNumber record in records.Order())
        {
            writer.WriteUInt32(0);
            writer.WriteUInt32(record.Epoch);
            writer.WriteUInt32((uint)(record.Sequence >> 32));
            writer.WriteUInt32((uint)record.Sequence);
        }

        list.End();
        return writer.ToArray();
    }

    public static List<RecordNumber> Decode(ReadOnlySpan<byte> payload)
    {
        WireReader reader = new(payload);
        ReadOnlySpan<byte> bytes = reader.ReadVector16();
        reader.ExpectEnd();
        if (bytes.Length % EntrySize != 0)
        {
            throw DtlsException.Decode("an ACK's record numbers");
        }

        List<RecordNumber> records = [];
        WireReader list = new(bytes);
        while (!list.IsEmpty)
        {
            ulong epoch = ((ulong)list.ReadUInt32() << 32) | list.ReadUInt32();
            ulong sequence = ((ulong)list.ReadUInt32() << 32) | list.ReadUInt32();
            if (epoch <= ushort.MaxValue)
            {
                records.Add(new RecordNumber((ushort)epoch, sequence));
            }
        }

        return records;
    }
}
