namespace Dtls.Core.Protocol;

// The message a handshake expects next.
internal enum HandshakeStep
{
    ClientHello,
    ServerHello,
    EncryptedExtensions,
    ServerCertificate,
    ServerKeyExchange,
    CertificateRequestOrCertificate,
    CertificateRequestOrDone,
    ServerHelloDone,
    ServerCertificateVerify,
    ClientCertificate,
    ClientKeyExchange,
    ClientCertificateVerify,
    NewSessionTicket,
    Finished,
    Done,
}
