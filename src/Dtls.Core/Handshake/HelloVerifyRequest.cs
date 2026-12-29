using Dtls.Core.Records;
using Dtls.Core.Wire;

namespace Dtls.Core.Handshake;

internal sealed record HelloVerifyRequest(byte[] Cookie)
{
    public static HelloVerifyRequest Decode(ReadOnlySpan<byte> body)
    {
        WireReader reader = new(body);
        _ = reader.ReadUInt16();
        byte[] cookie = reader.ReadVector8().ToArray();
        reader.ExpectEnd();
        return new HelloVerifyRequest(cookie);
    }

    public void Encode(WireWriter writer)
    {
        // RFC 6347 section 4.2.1: DTLS 1.0's version, so any client can read it.
        writer.WriteUInt16(ProtocolVersion.Dtls10);
        writer.WriteVector8(Cookie);
    }
}
