using System.Runtime.InteropServices;

namespace Dtls.Core.Records;

// A record's epoch and sequence number, which name it for ACKs (RFC 9147 section 4) and order it.
[StructLayout(LayoutKind.Auto)]
internal readonly record struct RecordNumber(ushort Epoch, ulong Sequence)
    : IComparable<RecordNumber>
{
    // The 64 bits DTLS 1.2 authenticates: the epoch above the 48-bit sequence number.
    public ulong Combined => ((ulong)Epoch << 48) | Sequence;

    public static bool operator <(RecordNumber left, RecordNumber right) =>
        left.CompareTo(right) < 0;

    public static bool operator >(RecordNumber left, RecordNumber right) =>
        left.CompareTo(right) > 0;

    public static bool operator <=(RecordNumber left, RecordNumber right) =>
        left.CompareTo(right) <= 0;

    public static bool operator >=(RecordNumber left, RecordNumber right) =>
        left.CompareTo(right) >= 0;

    public int CompareTo(RecordNumber other) =>
        (Epoch, Sequence).CompareTo((other.Epoch, other.Sequence));
}
