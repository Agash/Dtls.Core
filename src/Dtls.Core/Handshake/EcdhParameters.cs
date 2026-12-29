using Dtls.Core.Wire;

namespace Dtls.Core.Handshake;

// The server's named curve and point in a DTLS 1.2 key exchange (RFC 8422 section 5.4).
internal readonly record struct EcdhParameters(DtlsNamedGroup Group, byte[] PublicKey)
{
    private const byte NamedCurve = 3;

    public static EcdhParameters Decode(ref WireReader reader)
    {
        if (reader.ReadUInt8() != NamedCurve)
        {
            throw DtlsException.IllegalParameter("the key exchange does not use a named curve");
        }

        var group = (DtlsNamedGroup)reader.ReadUInt16();
        return new EcdhParameters(group, reader.ReadVector8().ToArray());
    }

    public void Encode(WireWriter writer)
    {
        writer.WriteUInt8(NamedCurve);
        writer.WriteUInt16((ushort)Group);
        writer.WriteVector8(PublicKey);
    }

    public byte[] ToArray()
    {
        WireWriter writer = new(4 + PublicKey.Length);
        Encode(writer);
        return writer.ToArray();
    }
}
