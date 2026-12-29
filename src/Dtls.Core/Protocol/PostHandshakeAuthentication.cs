using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;
using Dtls.Core.Handshake;

namespace Dtls.Core.Protocol;

// Client authentication after a DTLS 1.3 handshake (RFC 9846 section 4.7.2): the server asks, and the client answers with
// its certificate or without one. Each request goes on from the handshake's transcript alone, so requests are independent.
internal sealed class PostHandshakeAuthentication(
    HandshakeContext context,
    Secrets13 secrets,
    Transcript handshake
) : IDisposable
{
    // Requests a server sends faster than it takes the answers are not collected without end.
    private const int MaximumAnswersWaiting = 8;

    private const int RequestContextLength = 16;

    // Server: the request that is out.
    private Authentication13? _request;
    private byte[] _requestContext = [];
    private HandshakeStep _step;
    private bool _awaitsAcknowledgement;

    // Client: the answers not acknowledged yet.
    private int _answersWaiting;

    // Server: a request is waiting to go or to be answered.
    public bool IsRequesting { get; private set; }

    // Server: whether the client answered the last request with a certificate.
    public bool HasAuthenticated { get; private set; }

    // Server: asks the client for its certificate, unless it is being asked already.
    public void Request()
    {
        if (IsRequesting)
        {
            return;
        }

        IsRequesting = true;
        HasAuthenticated = false;
        _requestContext = RandomNumberGenerator.GetBytes(RequestContextLength);
        context.Flights.Queue(SendRequest, () => _awaitsAcknowledgement = false);
    }

    // Client: answers the server's request, once what is on its way has been acknowledged. Returns whether that was at
    // once: the answer then acknowledges the request (RFC 9147 section 7.1).
    public bool ReceiveRequest(HandshakeMessage message)
    {
        if (!context.Settings.AllowPostHandshakeAuthentication)
        {
            throw DtlsException.Unexpected("a certificate request that was not allowed for");
        }

        if (_answersWaiting == MaximumAnswersWaiting)
        {
            throw DtlsException.Unexpected("more certificate requests than are answered at once");
        }

        var request = CertificateRequest13.Decode(message.Body);
        if (request.Context.Length == 0)
        {
            throw DtlsException.IllegalParameter("a certificate request without a context");
        }

        bool atOnce = !context.Flights.IsWaiting;
        _answersWaiting++;
        context.Flights.Queue(
            () =>
            {
                using Authentication13 answer = new(context, handshake.Copy());
                answer.Record(message);
                Flight flight = new();
                ushort epoch = context.Writer.Epoch;
                answer.AddAnswer(flight, epoch, request);
                answer.AddFinished(flight, epoch, secrets.ClientVerifyData(answer.Hash()));
                return flight;
            },
            () => _answersWaiting--
        );
        return atOnce;
    }

    // Server: the client's answer, message by message. It counts once its Finished has verified.
    public void ReceiveAnswer(HandshakeMessage message)
    {
        switch (_request, _step, message.Type)
        {
            case ({ } request, HandshakeStep.ClientCertificate, HandshakeType.Certificate):
                bool authenticates = request.ReceiveCertificate(message, _requestContext);
                if (_awaitsAcknowledgement)
                {
                    // The answer acknowledges the request (RFC 9147 section 7.1).
                    context.Flights.Answered();
                }

                _step = authenticates
                    ? HandshakeStep.ClientCertificateVerify
                    : HandshakeStep.Finished;
                break;
            case (
                { } request,
                HandshakeStep.ClientCertificateVerify,
                HandshakeType.CertificateVerify
            ):
                request.ReceiveCertificateVerify(message);
                _step = HandshakeStep.Finished;
                break;
            case ({ } request, HandshakeStep.Finished, HandshakeType.Finished):
                request.ReceiveFinished(message, secrets.ClientVerifyData(request.Hash()));
                if (request.TakePeer() is { } peer)
                {
                    context.Negotiated.Peer = peer;
                    HasAuthenticated = true;
                }

                request.Dispose();
                _request = null;
                IsRequesting = false;
                break;
            default:
                throw DtlsException.Unexpected($"{message.Type} after the handshake");
        }
    }

    public void Dispose() => _request?.Dispose();

    [SuppressMessage(
        "Reliability",
        "CA2000:Dispose objects before losing scope",
        Justification = "The authentication owns the copy of the transcript."
    )]
    private Flight SendRequest()
    {
        HandshakeMessage message = context.Flights.Message(
            HandshakeType.CertificateRequest,
            CertificateRequest13.Create(_requestContext).Encode
        );
        _request = new Authentication13(context, handshake.Copy());
        _step = HandshakeStep.ClientCertificate;
        _awaitsAcknowledgement = true;
        Flight flight = new();
        _request.Add(flight, context.Writer.Epoch, message);
        return flight;
    }
}
