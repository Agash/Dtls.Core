using System.Net.Security;
using Dtls.Core.Handshake;
using Microsoft.Extensions.Logging;

namespace Dtls.Core.Protocol;

// What an association logs; DtlsConnection's category carries it.
internal static partial class AssociationLog
{
    [LoggerMessage(1, LogLevel.Debug, "DTLS handshake starting as the {Role}")]
    public static partial void Starting(this ILogger logger, DtlsRole role);

    [LoggerMessage(
        2,
        LogLevel.Information,
        "DTLS connected with {CipherSuite}, SRTP profile {SrtpProfile}, peer {Subject}"
    )]
    public static partial void Connected(
        this ILogger logger,
        TlsCipherSuite cipherSuite,
        SrtpProtectionProfile? srtpProfile,
        string? subject
    );

    [LoggerMessage(
        3,
        LogLevel.Debug,
        "No answer to the last flight; sending it again and waiting {Timeout}"
    )]
    public static partial void Retransmitting(this ILogger logger, TimeSpan timeout);

    [LoggerMessage(4, LogLevel.Debug, "The peer sent its last flight again; answering it again")]
    public static partial void AnsweringRetransmission(this ILogger logger);

    [LoggerMessage(5, LogLevel.Information, "DTLS connection closed (by the peer: {ByPeer})")]
    public static partial void Closed(this ILogger logger, bool byPeer);

    [LoggerMessage(
        6,
        LogLevel.Warning,
        "DTLS connection failed with the {Alert} alert (sent by the peer: {Remote})"
    )]
    public static partial void Failed(
        this ILogger logger,
        Exception error,
        DtlsAlert alert,
        bool remote
    );

    [LoggerMessage(7, LogLevel.Warning, "DTLS handshake did not complete within {Timeout}")]
    public static partial void HandshakeTimedOut(this ILogger logger, TimeSpan timeout);

    [LoggerMessage(8, LogLevel.Information, "Refused a renegotiation the peer started with {Type}")]
    public static partial void RenegotiationRefused(this ILogger logger, HandshakeType type);

    [LoggerMessage(9, LogLevel.Information, "The peer sent the {Alert} warning alert")]
    public static partial void WarningAlert(this ILogger logger, DtlsAlert alert);

    [LoggerMessage(10, LogLevel.Debug, "Reading epoch {Epoch}")]
    public static partial void ReadEpoch(this ILogger logger, ushort epoch);

    [LoggerMessage(11, LogLevel.Debug, "Asked the client to prove its address with a cookie first")]
    public static partial void CookieSent(this ILogger logger);

    [LoggerMessage(
        12,
        LogLevel.Debug,
        "The server asked for a {Length}-byte cookie; sending the ClientHello again"
    )]
    public static partial void CookieReceived(this ILogger logger, int length);

    [LoggerMessage(13, LogLevel.Debug, "Refused a ClientHello: {Reason}")]
    public static partial void ClientHelloRefused(this ILogger logger, string reason);

    [LoggerMessage(
        15,
        LogLevel.Debug,
        "The server sent a HelloRetryRequest; sending the ClientHello again"
    )]
    public static partial void RetryRequested(this ILogger logger);

    [LoggerMessage(
        14,
        LogLevel.Warning,
        "The server accepts no signature this side's certificate makes; answering its request without one"
    )]
    public static partial void ClientCertificateUnusable(this ILogger logger);

    [LoggerMessage(
        16,
        LogLevel.Debug,
        "Dropped an unauthenticated {Type} that could not be read: {Reason}"
    )]
    public static partial void MessageDropped(
        this ILogger logger,
        HandshakeType type,
        string reason
    );

    [LoggerMessage(
        17,
        LogLevel.Debug,
        "Refused a ClientHello whose cookie this server did not make"
    )]
    public static partial void CookieRefused(this ILogger logger);

    [LoggerMessage(
        18,
        LogLevel.Information,
        "The peer moved to {Address}; following it by its connection ID"
    )]
    public static partial void PeerMoved(this ILogger logger, string address);

    [LoggerMessage(
        19,
        LogLevel.Information,
        "The peer shut down its sending; this side may still send"
    )]
    public static partial void PeerShutDown(this ILogger logger);

    [LoggerMessage(
        20,
        LogLevel.Debug,
        "Records came from a new address; asking the {Address} one with a path_challenge"
    )]
    public static partial void PathChallenged(this ILogger logger, string address);

    [LoggerMessage(21, LogLevel.Debug, "The new address answered the path_challenge")]
    public static partial void PathValidated(this ILogger logger);

    [LoggerMessage(
        22,
        LogLevel.Information,
        "The new address did not answer the path_challenge within {Timeout}; the peer stays where it was"
    )]
    public static partial void PathNotValidated(this ILogger logger, TimeSpan timeout);

    [LoggerMessage(
        23,
        LogLevel.Information,
        "Records came from a new address, but the peer takes no return routability check; it is not followed (RFC 9146 section 6)"
    )]
    public static partial void PeerNotFollowed(this ILogger logger);

    [LoggerMessage(
        24,
        LogLevel.Information,
        "The write keys protected {Written} of the {Limit} records their AEAD allows; moving to new keys (RFC 9147 section 4.5.3)"
    )]
    public static partial void RecordLimitNear(this ILogger logger, ulong written, ulong limit);

    [LoggerMessage(
        25,
        LogLevel.Warning,
        "{Failed} records failed to authenticate under the peer's keys, of {Limit} allowed; asking it for new keys (RFC 9147 section 4.5.3)"
    )]
    public static partial void IntegrityLimitNear(this ILogger logger, long failed, long limit);

    [LoggerMessage(
        26,
        LogLevel.Debug,
        "A handshake fragment arrived out of order; acknowledging what arrived (RFC 9147 section 7.1)"
    )]
    public static partial void OutOfOrderAcknowledged(this ILogger logger);

    [LoggerMessage(
        27,
        LogLevel.Debug,
        "The peer's flight is still partial a quarter timeout on; acknowledging what arrived (RFC 9147 section 7.1)"
    )]
    public static partial void PartialFlightAcknowledged(this ILogger logger);

    [LoggerMessage(
        28,
        LogLevel.Warning,
        "The write keys are at their AEAD's limit after {Written} records and the KeyUpdate is not yet acknowledged; the record is held back (RFC 9147 section 4.5.3)"
    )]
    public static partial void RecordHeldBack(this ILogger logger, ulong written);

    [LoggerMessage(29, LogLevel.Debug, "Dropped an ACK that could not be read: {Reason}")]
    public static partial void AckDropped(this ILogger logger, string reason);

    [LoggerMessage(
        30,
        LogLevel.Information,
        "The path does not carry a datagram of {Length} bytes; sending at most {Size} (RFC 9147 section 4.4)"
    )]
    public static partial void DatagramTooLarge(this ILogger logger, int length, int size);

    [LoggerMessage(31, LogLevel.Error, "A handler of MaximumApplicationDataSizeChanged failed")]
    public static partial void SizeHandlerFailed(this ILogger logger, Exception error);

    [LoggerMessage(
        32,
        LogLevel.Debug,
        "The peer is still at its old address; it is not followed to the new one"
    )]
    public static partial void PeerStayed(this ILogger logger);
}
