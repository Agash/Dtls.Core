namespace Dtls.Core.Handshake;

// Client certificate types a CertificateRequest names (RFC 5246 section 7.4.4, RFC 8422 section 5.5).
internal static class ClientCertificateType
{
    public const byte RsaSign = 1;
    public const byte EcdsaSign = 64;
}
