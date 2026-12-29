namespace Dtls.Core;

/// <summary>A TLS alert: why a connection was closed or refused (RFC 5246 section 7.2, RFC 9846 section 6).</summary>
public enum DtlsAlert
{
    /// <summary>The sender is closing the connection in an orderly way.</summary>
    CloseNotify = 0,

    /// <summary>A message arrived that is not appropriate at this point.</summary>
    UnexpectedMessage = 10,

    /// <summary>A record failed authentication.</summary>
    BadRecordMac = 20,

    /// <summary>A record was too long.</summary>
    RecordOverflow = 22,

    /// <summary>No set of parameters both sides accept.</summary>
    HandshakeFailure = 40,

    /// <summary>A certificate was corrupt or failed its checks.</summary>
    BadCertificate = 42,

    /// <summary>A certificate of an unsupported type.</summary>
    UnsupportedCertificate = 43,

    /// <summary>A certificate was revoked.</summary>
    CertificateRevoked = 44,

    /// <summary>A certificate has expired or is not yet valid.</summary>
    CertificateExpired = 45,

    /// <summary>A certificate was refused for another reason.</summary>
    CertificateUnknown = 46,

    /// <summary>A field was out of range or inconsistent with the others.</summary>
    IllegalParameter = 47,

    /// <summary>A certificate chain did not lead to an accepted issuer.</summary>
    UnknownCa = 48,

    /// <summary>The peer is not allowed to proceed.</summary>
    AccessDenied = 49,

    /// <summary>A message could not be decoded.</summary>
    DecodeError = 50,

    /// <summary>A cryptographic operation failed, including a Finished that did not verify.</summary>
    DecryptError = 51,

    /// <summary>The peer asked for more connection IDs than this side gives (RFC 9147 section 9).</summary>
    TooManyCidsRequested = 52,

    /// <summary>The peer's protocol version is not supported.</summary>
    ProtocolVersion = 70,

    /// <summary>The peer's parameters are weaker than required.</summary>
    InsufficientSecurity = 71,

    /// <summary>An error unrelated to the peer or the protocol.</summary>
    InternalError = 80,

    /// <summary>The handshake was cancelled.</summary>
    UserCanceled = 90,

    /// <summary>The sender does not renegotiate (a warning).</summary>
    NoRenegotiation = 100,

    /// <summary>A DTLS 1.3 message lacks an extension it must carry.</summary>
    MissingExtension = 109,

    /// <summary>An extension the peer should not have sent.</summary>
    UnsupportedExtension = 110,

    /// <summary>The server knows none of the pre-shared keys the client named, and needs one.</summary>
    UnknownPskIdentity = 115,

    /// <summary>A DTLS 1.3 server requires a certificate and the client sent none.</summary>
    CertificateRequired = 116,

    /// <summary>An error no other alert describes (RFC 9846 section 6.2).</summary>
    GeneralError = 117,

    /// <summary>No application protocol both sides accept.</summary>
    NoApplicationProtocol = 120,
}
