namespace Dtls.Core.Handshake;

// Signature schemes (RFC 9846 section 4.3.3); in TLS 1.2 their two bytes are the hash and signature
// algorithm pairs of RFC 5246 section 7.4.1.4.1.
internal enum SignatureScheme : ushort
{
    RsaPkcs1Sha256 = 0x0401,
    EcdsaSecp256r1Sha256 = 0x0403,
    RsaPkcs1Sha384 = 0x0501,
    EcdsaSecp384r1Sha384 = 0x0503,
    RsaPssRsaeSha256 = 0x0804,
    RsaPssRsaeSha384 = 0x0805,
}
