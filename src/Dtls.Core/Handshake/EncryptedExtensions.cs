using Dtls.Core.Wire;

namespace Dtls.Core.Handshake;

// EncryptedExtensions: the server's extensions that need no key exchange (RFC 9846 section 4.4.1).
internal sealed record EncryptedExtensions(Extensions Extensions)
{
    public static EncryptedExtensions Decode(ReadOnlySpan<byte> body)
    {
        WireReader reader = new(body);
        var extensions = Extensions.Decode(ref reader);
        reader.ExpectEnd();
        return new EncryptedExtensions(extensions);
    }

    public void Encode(WireWriter writer)
    {
        if (Extensions.Types.Any())
        {
            Extensions.Encode(writer);
        }
        else
        {
            writer.WriteUInt16(0);
        }
    }
}
