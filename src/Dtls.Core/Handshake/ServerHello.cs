using Dtls.Core.Records;
using Dtls.Core.Wire;

namespace Dtls.Core.Handshake;

internal sealed record ServerHello(
    byte[] Random,
    byte[] SessionId,
    ushort CipherSuite,
    Extensions Extensions
)
{
    public ushort Version { get; init; } = ProtocolVersion.Dtls12;

    public static ServerHello Decode(ReadOnlySpan<byte> body)
    {
        WireReader reader = new(body);
        ushort version = reader.ReadUInt16();
        byte[] random = reader.ReadBytes(32).ToArray();
        ReadOnlySpan<byte> sessionId = reader.ReadVector8();
        if (sessionId.Length > 32)
        {
            throw DtlsException.Decode("the session id is too long");
        }

        ushort suite = reader.ReadUInt16();
        if (reader.ReadUInt8() != 0)
        {
            throw DtlsException.IllegalParameter("the server chose a compression method");
        }

        var extensions = Extensions.DecodeHello(ref reader);
        reader.ExpectEnd();
        return new ServerHello(random, sessionId.ToArray(), suite, extensions)
        {
            Version = version,
        };
    }

    public void Encode(WireWriter writer)
    {
        writer.WriteUInt16(Version);
        writer.WriteBytes(Random);
        writer.WriteVector8(SessionId);
        writer.WriteUInt16(CipherSuite);
        writer.WriteUInt8(0);
        Extensions.EncodeHello(writer);
    }
}
