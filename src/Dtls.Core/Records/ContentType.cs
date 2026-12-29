namespace Dtls.Core.Records;

// A record's content type (RFC 9147 section 4).
internal enum ContentType : byte
{
    ChangeCipherSpec = 20,
    Alert = 21,
    Handshake = 22,
    ApplicationData = 23,

    // A DTLS 1.2 record carrying a connection ID (RFC 9146 section 4); its real type is inside the encryption.
    Tls12Cid = 25,

    // DTLS 1.3 (RFC 9147 section 7).
    Ack = 26,

    // The return routability check's messages (draft-ietf-tls-dtls-rrc), IANA's early allocation.
    ReturnRoutabilityCheck = 27,
}
