using Dtls.Core.Wire;

namespace Dtls.Core.Handshake;

// The handshake messages DTLS 1.3 adds or reshapes (RFC 9846 section 4, RFC 9147 section 5 and section 7). ClientHello,
// ServerHello and CertificateVerify keep their DTLS 1.2 encodings.
internal static class Messages13
{
    // The prefix of the content CertificateVerify signs (RFC 9846 section 4.5.2): 64 spaces.
    public const int SignaturePadding = 64;
    public const string ServerSignatureContext = "TLS 1.3, server CertificateVerify";
    public const string ClientSignatureContext = "TLS 1.3, client CertificateVerify";

    // A ServerHello with this random is a HelloRetryRequest (RFC 9846 section 4.2.3): SHA-256("HelloRetryRequest").
    public static ReadOnlySpan<byte> HelloRetryRequestRandom =>
        [
            0xCF,
            0x21,
            0xAD,
            0x74,
            0xE5,
            0x9A,
            0x61,
            0x11,
            0xBE,
            0x1D,
            0x8C,
            0x02,
            0x1E,
            0x65,
            0xB8,
            0x91,
            0xC2,
            0xA2,
            0x11,
            0x16,
            0x7A,
            0xBB,
            0x8C,
            0x5E,
            0x07,
            0x9E,
            0x09,
            0xE2,
            0xC8,
            0xA8,
            0x33,
            0x9C,
        ];

    // The last 8 bytes of a DTLS 1.2 ServerHello's random from a server that also speaks DTLS 1.3
    // (RFC 9846 section 4.2.3): "DOWNGRD" and 1. A client that offered 1.3 and sees it aborts.
    public static ReadOnlySpan<byte> DowngradeSentinel =>
        [0x44, 0x4F, 0x57, 0x4E, 0x47, 0x52, 0x44, 0x01];

    // supported_versions in a ClientHello: the versions, most preferred first.
    public static byte[] SupportedVersions(IEnumerable<ushort> versions)
    {
        WireWriter writer = new(8);
        WireWriter.Vector list = writer.BeginVector8();
        foreach (ushort version in versions)
        {
            writer.WriteUInt16(version);
        }

        list.End();
        return writer.ToArray();
    }

    public static bool OffersVersion(ReadOnlySpan<byte> data, ushort version)
    {
        WireReader reader = new(data);
        ReadOnlySpan<byte> list = reader.ReadVector8();
        reader.ExpectEnd();
        if (list.Length % 2 != 0)
        {
            throw DtlsException.Decode("the supported versions");
        }

        for (int i = 0; i < list.Length; i += 2)
        {
            if (((list[i] << 8) | list[i + 1]) == version)
            {
                return true;
            }
        }

        return false;
    }

    // supported_versions in a ServerHello: the one chosen.
    public static byte[] SelectedVersion(ushort version) => [(byte)(version >> 8), (byte)version];

    public static ushort ReadSelectedVersion(ReadOnlySpan<byte> data)
    {
        WireReader reader = new(data);
        ushort version = reader.ReadUInt16();
        reader.ExpectEnd();
        return version;
    }

    // key_share in a ClientHello: KeyShareEntry client_shares<0..2^16-1>.
    public static byte[] ClientKeyShares(IEnumerable<(DtlsNamedGroup Group, byte[] Key)> shares)
    {
        WireWriter writer = new(128);
        WireWriter.Vector list = writer.BeginVector16();
        foreach ((DtlsNamedGroup group, byte[] key) in shares)
        {
            writer.WriteUInt16((ushort)group);
            writer.WriteVector16(key);
        }

        list.End();
        return writer.ToArray();
    }

    public static List<(DtlsNamedGroup Group, byte[] Key)> ReadClientKeyShares(
        ReadOnlySpan<byte> data
    )
    {
        WireReader reader = new(data);
        WireReader list = new(reader.ReadVector16());
        reader.ExpectEnd();
        List<(DtlsNamedGroup, byte[])> shares = [];
        while (!list.IsEmpty)
        {
            var group = (DtlsNamedGroup)list.ReadUInt16();
            byte[] key = list.ReadVector16().ToArray();
            if (shares.Exists(s => s.Item1 == group))
            {
                throw DtlsException.IllegalParameter(
                    "the client sent two key shares for one group"
                );
            }

            shares.Add((group, key));
        }

        return shares;
    }

    // key_share in a ServerHello: one KeyShareEntry.
    public static byte[] ServerKeyShare(DtlsNamedGroup group, ReadOnlySpan<byte> key)
    {
        WireWriter writer = new(4 + key.Length);
        writer.WriteUInt16((ushort)group);
        writer.WriteVector16(key);
        return writer.ToArray();
    }

    public static (DtlsNamedGroup Group, byte[] Key) ReadServerKeyShare(ReadOnlySpan<byte> data)
    {
        WireReader reader = new(data);
        var group = (DtlsNamedGroup)reader.ReadUInt16();
        byte[] key = reader.ReadVector16().ToArray();
        reader.ExpectEnd();
        return (group, key);
    }

    // key_share in a HelloRetryRequest: the group the server wants a share for.
    public static byte[] SelectedGroup(DtlsNamedGroup group) =>
        [(byte)((ushort)group >> 8), (byte)group];

    public static DtlsNamedGroup ReadSelectedGroup(ReadOnlySpan<byte> data)
    {
        WireReader reader = new(data);
        var group = (DtlsNamedGroup)reader.ReadUInt16();
        reader.ExpectEnd();
        return group;
    }

    // cookie: opaque cookie<1..2^16-1>.
    public static byte[] Cookie(ReadOnlySpan<byte> cookie)
    {
        WireWriter writer = new(2 + cookie.Length);
        writer.WriteVector16(cookie);
        return writer.ToArray();
    }

    public static byte[] ReadCookie(ReadOnlySpan<byte> data)
    {
        WireReader reader = new(data);
        byte[] cookie = reader.ReadVector16().ToArray();
        reader.ExpectEnd();
        return cookie.Length > 0 ? cookie : throw DtlsException.Decode("an empty cookie");
    }

    // psk_key_exchange_modes: PskKeyExchangeMode ke_modes<1..255>.
    public static byte[] PskModes(params ReadOnlySpan<PskKeyExchangeMode> modes)
    {
        byte[] data = new byte[1 + modes.Length];
        data[0] = (byte)modes.Length;
        for (int i = 0; i < modes.Length; i++)
        {
            data[1 + i] = (byte)modes[i];
        }

        return data;
    }

    public static bool OffersPskMode(ReadOnlySpan<byte> data, PskKeyExchangeMode mode)
    {
        WireReader reader = new(data);
        ReadOnlySpan<byte> modes = reader.ReadVector8();
        reader.ExpectEnd();
        return modes.Contains((byte)mode);
    }

    // pre_shared_key in a ServerHello: the index of the identity chosen.
    public static byte[] SelectedIdentity(int index) => [(byte)(index >> 8), (byte)index];

    public static int ReadSelectedIdentity(ReadOnlySpan<byte> data)
    {
        WireReader reader = new(data);
        int index = reader.ReadUInt16();
        reader.ExpectEnd();
        return index;
    }

    // The content CertificateVerify signs: 64 spaces, the context string, a zero and the transcript hash.
    public static byte[] SignedContent(bool server, ReadOnlySpan<byte> transcriptHash)
    {
        string context = server ? ServerSignatureContext : ClientSignatureContext;
        byte[] content = new byte[SignaturePadding + context.Length + 1 + transcriptHash.Length];
        content.AsSpan(0, SignaturePadding).Fill(0x20);
        _ = System.Text.Encoding.ASCII.GetBytes(context, content.AsSpan(SignaturePadding));
        transcriptHash.CopyTo(content.AsSpan(SignaturePadding + context.Length + 1));
        return content;
    }
}
