using System.Collections.Immutable;
using Dtls.Core.Records;
using Dtls.Core.Wire;

namespace Dtls.Core.Handshake;

internal sealed record ClientHello(
    byte[] Random,
    byte[] SessionId,
    byte[] Cookie,
    ImmutableArray<ushort> CipherSuites,
    Extensions Extensions
)
{
    // The highest version the client offers. DTLS versions count down: 1.2 (0xFEFD) is below 1.0
    // (0xFEFF), and a later version below 1.2.
    public ushort Version { get; init; } = ProtocolVersion.Dtls12;

    public static ClientHello Decode(ReadOnlySpan<byte> body)
    {
        WireReader reader = new(body);
        ushort version = reader.ReadUInt16();
        byte[] random = reader.ReadBytes(32).ToArray();
        byte[] sessionId = Limited(reader.ReadVector8(), 32, "session id");
        byte[] cookie = Limited(reader.ReadVector8(), 255, "cookie");
        ReadOnlySpan<byte> suiteBytes = reader.ReadVector16();
        if (suiteBytes.Length == 0 || suiteBytes.Length % 2 != 0)
        {
            throw DtlsException.Decode("the cipher suite list");
        }

        ImmutableArray<ushort>.Builder suites = ImmutableArray.CreateBuilder<ushort>(
            suiteBytes.Length / 2
        );
        WireReader suitesReader = new(suiteBytes);
        while (!suitesReader.IsEmpty)
        {
            suites.Add(suitesReader.ReadUInt16());
        }

        ReadOnlySpan<byte> compression = reader.ReadVector8();
        if (compression.IndexOf((byte)0) < 0)
        {
            throw DtlsException.IllegalParameter("the ClientHello does not offer null compression");
        }

        var extensions = Extensions.DecodeHello(ref reader);
        reader.ExpectEnd();
        return new ClientHello(random, sessionId, cookie, suites.MoveToImmutable(), extensions)
        {
            Version = version,
        };
    }

    public void Encode(WireWriter writer)
    {
        writer.WriteUInt16(ProtocolVersion.Dtls12);
        writer.WriteBytes(Random);
        writer.WriteVector8(SessionId);
        writer.WriteVector8(Cookie);
        WireWriter.Vector suites = writer.BeginVector16();
        foreach (ushort suite in CipherSuites)
        {
            writer.WriteUInt16(suite);
        }

        suites.End();

        // Only the null compression method (RFC 5246 section 7.4.1.2).
        writer.WriteVector8([0]);
        Extensions.EncodeHello(writer);
    }

    private static byte[] Limited(ReadOnlySpan<byte> value, int maximum, string what) =>
        value.Length <= maximum
            ? value.ToArray()
            : throw DtlsException.Decode($"the {what} is too long");
}
