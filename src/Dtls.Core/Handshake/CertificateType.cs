namespace Dtls.Core.Handshake;

// What a Certificate message holds (RFC 7250 section 3, RFC 9846 section 4.5.1).
internal enum CertificateType : byte
{
    X509 = 0,

    // A SubjectPublicKeyInfo without a certificate around it.
    RawPublicKey = 2,
}
