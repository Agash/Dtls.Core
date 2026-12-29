using System.Diagnostics.CodeAnalysis;

namespace Dtls.Core;

/// <summary>
/// An SRTP protection profile negotiated with DTLS-SRTP's <c>use_srtp</c> extension (RFC 5764 section 4.1.2,
/// RFC 7714 section 14.2). The values are the IANA code points.
/// </summary>
[SuppressMessage(
    "Design",
    "CA1008",
    Justification = "The values are code points, and none is assigned to zero."
)]
public enum SrtpProtectionProfile
{
    /// <summary><c>SRTP_AES128_CM_HMAC_SHA1_80</c>: AES counter mode with an 80-bit HMAC-SHA1 tag.</summary>
    Aes128CmHmacSha180 = 0x0001,

    /// <summary><c>SRTP_AES128_CM_HMAC_SHA1_32</c>: AES counter mode with a 32-bit HMAC-SHA1 tag.</summary>
    Aes128CmHmacSha132 = 0x0002,

    /// <summary><c>SRTP_AEAD_AES_128_GCM</c>.</summary>
    AeadAes128Gcm = 0x0007,

    /// <summary><c>SRTP_AEAD_AES_256_GCM</c>.</summary>
    AeadAes256Gcm = 0x0008,
}
