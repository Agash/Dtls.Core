namespace Dtls.Core;

/// <summary>
/// A DTLS connection failed: this side found a fault and sent <see cref="Alert"/> to the peer, or the
/// peer sent it (<see cref="IsRemote"/>). A peer that could not be authenticated is reported as an
/// <see cref="System.Security.Authentication.AuthenticationException"/> with this as its inner exception.
/// </summary>
public sealed class DtlsException : IOException
{
    /// <summary>Initializes a new instance of the <see cref="DtlsException"/> class for an internal error.</summary>
    public DtlsException()
        : this(DtlsAlert.InternalError, isRemote: false, "The DTLS connection failed.") { }

    /// <summary>Initializes a new instance of the <see cref="DtlsException"/> class for an internal error.</summary>
    /// <param name="message">What happened.</param>
    public DtlsException(string message)
        : this(DtlsAlert.InternalError, isRemote: false, message) { }

    /// <summary>Initializes a new instance of the <see cref="DtlsException"/> class for an internal error.</summary>
    /// <param name="message">What happened.</param>
    /// <param name="innerException">What caused it.</param>
    public DtlsException(string message, Exception innerException)
        : base(message, innerException) => Alert = DtlsAlert.InternalError;

    /// <summary>Initializes a new instance of the <see cref="DtlsException"/> class for an alert.</summary>
    /// <param name="alert">The alert.</param>
    /// <param name="isRemote">Whether the peer sent it.</param>
    /// <param name="message">What happened.</param>
    public DtlsException(DtlsAlert alert, bool isRemote, string message)
        : base(message)
    {
        Alert = alert;
        IsRemote = isRemote;
    }

    /// <summary>Gets the alert the connection failed with.</summary>
    public DtlsAlert Alert { get; }

    /// <summary>Gets a value indicating whether the peer sent the alert, rather than this side.</summary>
    public bool IsRemote { get; }

    // Whether a forged or corrupted copy of a message can cause this fault. The outcomes of a well-formed negotiation
    // (no shared version, suite, group or application protocol, or a certificate refused) still end the handshake at
    // once, as the peer needs to hear.
    internal bool MayBeForged =>
        IsMalformed
        || (
            !IsFinal
            && Alert
                is DtlsAlert.DecodeError
                    or DtlsAlert.UnexpectedMessage
                    or DtlsAlert.IllegalParameter
                    or DtlsAlert.DecryptError
                    or DtlsAlert.UnsupportedExtension
                    or DtlsAlert.MissingExtension
        );

    // The message was malformed rather than refused on its merits.
    private bool IsMalformed { get; init; }

    // The message is what the peer meant to send, whatever the alert suggests.
    private bool IsFinal { get; init; }

    internal static DtlsException Decode(string what) =>
        new(DtlsAlert.DecodeError, isRemote: false, $"A message could not be decoded: {what}.");

    internal static DtlsException Unexpected(string what) =>
        new(DtlsAlert.UnexpectedMessage, isRemote: false, $"An unexpected message: {what}.");

    internal static DtlsException IllegalParameter(string what) =>
        new(DtlsAlert.IllegalParameter, isRemote: false, $"An illegal parameter: {what}.");

    internal static DtlsException HandshakeFailure(string what) =>
        new(DtlsAlert.HandshakeFailure, isRemote: false, $"The handshake failed: {what}.");

    internal static DtlsException DecryptError(string what) =>
        new(DtlsAlert.DecryptError, isRemote: false, $"Verification failed: {what}.");

    // A ClientHello whose binder does not verify (RFC 9846 section 4.3.11). Either side has another key under that
    // identity, which no retransmission mends, so the client has to hear of it.
    internal static DtlsException WrongPreSharedKey() =>
        new(
            DtlsAlert.DecryptError,
            isRemote: false,
            "The client does not hold the pre-shared key it names."
        )
        {
            IsFinal = true,
        };

    internal static DtlsException UnknownPreSharedKey() =>
        new(
            DtlsAlert.UnknownPskIdentity,
            isRemote: false,
            "The client names no pre-shared key this server knows, and the server has no certificate."
        );

    // A certificate that does not even parse: bad_certificate on the wire (RFC 5246 section 7.2.2), but
    // a fault any corrupted or forged copy of the message causes.
    internal static DtlsException CorruptCertificate(string what) =>
        new(
            DtlsAlert.BadCertificate,
            isRemote: false,
            $"The peer's certificate was refused: {what}."
        )
        {
            IsMalformed = true,
        };

    internal static DtlsException BadCertificate(string what) =>
        new(
            DtlsAlert.BadCertificate,
            isRemote: false,
            $"The peer's certificate was refused: {what}."
        );

    // RFC 7250 section 4.2: the two sides have no certificate type in common.
    internal static DtlsException UnsupportedCertificate(string what) =>
        new(DtlsAlert.UnsupportedCertificate, isRemote: false, $"The handshake failed: {what}.");

    internal static DtlsException FromPeer(DtlsAlert alert) =>
        new(alert, isRemote: true, $"The peer sent the {alert} alert.");
}
