namespace Dtls.Core;

/// <summary>
/// The SRTP master keys and salts a DTLS-SRTP handshake exports for its negotiated profile (RFC 5764
/// section 4.2), one pair per direction.
/// </summary>
/// <remarks>These are secrets: keep them only as long as the SRTP session needs them.</remarks>
/// <param name="Profile">The negotiated protection profile.</param>
/// <param name="ClientMasterKey">The master key for what the DTLS client sends.</param>
/// <param name="ClientMasterSalt">The master salt for what the DTLS client sends.</param>
/// <param name="ServerMasterKey">The master key for what the DTLS server sends.</param>
/// <param name="ServerMasterSalt">The master salt for what the DTLS server sends.</param>
public sealed record SrtpKeyingMaterial(
    SrtpProtectionProfile Profile,
    ReadOnlyMemory<byte> ClientMasterKey,
    ReadOnlyMemory<byte> ClientMasterSalt,
    ReadOnlyMemory<byte> ServerMasterKey,
    ReadOnlyMemory<byte> ServerMasterSalt
)
{
    // The exporter label for DTLS-SRTP (RFC 5764 section 4.2).
    internal const string ExporterLabel = "EXTRACTOR-dtls_srtp";

    // The master key and salt lengths of a profile (RFC 3711, RFC 7714).
    internal static (int Key, int Salt) Lengths(SrtpProtectionProfile profile) =>
        profile switch
        {
            SrtpProtectionProfile.Aes128CmHmacSha180 or SrtpProtectionProfile.Aes128CmHmacSha132 =>
                (16, 14),
            SrtpProtectionProfile.AeadAes128Gcm => (16, 12),
            SrtpProtectionProfile.AeadAes256Gcm => (32, 12),
            _ => throw new ArgumentOutOfRangeException(
                nameof(profile),
                profile,
                "Not an SRTP profile Dtls.Core knows."
            ),
        };

    // Splits exported keying material, laid out client key, server key, client salt, server salt.
    internal static SrtpKeyingMaterial Split(
        SrtpProtectionProfile profile,
        ReadOnlySpan<byte> material
    )
    {
        (int key, int salt) = Lengths(profile);
        return new SrtpKeyingMaterial(
            profile,
            material[..key].ToArray(),
            material.Slice(2 * key, salt).ToArray(),
            material.Slice(key, key).ToArray(),
            material.Slice((2 * key) + salt, salt).ToArray()
        );
    }
}
