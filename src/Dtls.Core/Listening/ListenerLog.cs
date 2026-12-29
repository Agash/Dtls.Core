using System.Net;
using Microsoft.Extensions.Logging;

namespace Dtls.Core.Listening;

internal static partial class ListenerLog
{
    [LoggerMessage(
        40,
        LogLevel.Error,
        "The listener's socket failed; no more connections are accepted"
    )]
    public static partial void ListenerFailed(this ILogger logger, Exception error);

    [LoggerMessage(
        41,
        LogLevel.Trace,
        "Dropped {Length} bytes that belong to no connection and start none"
    )]
    public static partial void UnknownSender(this ILogger logger, int length);

    [LoggerMessage(
        42,
        LogLevel.Debug,
        "Lost a datagram from {Client}: its connection does not keep up"
    )]
    public static partial void PeerFellBehind(this ILogger logger, string client);

    [LoggerMessage(
        43,
        LogLevel.Debug,
        "Did not answer {Client}: too many connections are waiting, or the listener is closing"
    )]
    public static partial void BacklogFull(this ILogger logger, string client);

    [LoggerMessage(44, LogLevel.Debug, "An answer to a ClientHello was not sent: {Reason}")]
    public static partial void AnswerNotSent(this ILogger logger, string reason);

    [LoggerMessage(45, LogLevel.Information, "The handshake with {Client} failed: {Reason}")]
    public static partial void HandshakeNotAccepted(
        this ILogger logger,
        EndPoint client,
        string reason
    );
}
