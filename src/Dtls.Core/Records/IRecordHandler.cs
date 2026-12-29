namespace Dtls.Core.Records;

// Receives the records of a datagram as they are opened. A record is opened in place: its payload is the slice of
// the datagram at offset, and stays there as long as the datagram's buffer does.
internal interface IRecordHandler
{
    void OnRecord(ContentType type, RecordNumber number, ReadOnlySpan<byte> payload, int offset);
}
