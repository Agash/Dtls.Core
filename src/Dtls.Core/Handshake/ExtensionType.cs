namespace Dtls.Core.Handshake;

// Extension types Dtls.Core sends or reads.
internal static class ExtensionType
{
    public const ushort SupportedGroups = 10;
    public const ushort EcPointFormats = 11;
    public const ushort SignatureAlgorithms = 13;
    public const ushort UseSrtp = 14;

    // RFC 7250.
    public const ushort ClientCertificateType = 19;
    public const ushort ServerCertificateType = 20;
    public const ushort ExtendedMasterSecret = 23;

    // RFC 5077.
    public const ushort SessionTicket = 35;
    public const ushort PreSharedKey = 41;
    public const ushort SupportedVersions = 43;
    public const ushort Cookie = 44;
    public const ushort PskKeyExchangeModes = 45;
    public const ushort PostHandshakeAuthentication = 49;
    public const ushort KeyShare = 51;

    // RFC 8449.
    public const ushort RecordSizeLimit = 28;

    // RFC 9146.
    public const ushort ConnectionId = 54;

    // rrc (draft-ietf-tls-dtls-rrc section 3), IANA's early allocation.
    public const ushort ReturnRoutabilityCheck = 61;
    public const ushort ApplicationLayerProtocolNegotiation = 16;
    public const ushort RenegotiationInfo = 0xFF01;
}
