namespace Dtls.Core.Handshake;

// Handshake message types (RFC 5246 section 7.4, RFC 6347 section 4.2.2, RFC 9846 section 4).
internal enum HandshakeType : byte
{
    HelloRequest = 0,
    ClientHello = 1,
    ServerHello = 2,
    HelloVerifyRequest = 3,
    NewSessionTicket = 4,
    EncryptedExtensions = 8,

    // DTLS 1.3 connection ID management (RFC 9147 section 9).
    RequestConnectionId = 9,
    NewConnectionId = 10,
    Certificate = 11,
    ServerKeyExchange = 12,
    CertificateRequest = 13,
    ServerHelloDone = 14,
    CertificateVerify = 15,
    ClientKeyExchange = 16,
    Finished = 20,
    KeyUpdate = 24,

    // The stand-in for a ClientHello in the transcript after a HelloRetryRequest (RFC 9846 section 4.1).
    MessageHash = 254,
}
