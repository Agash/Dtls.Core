using Dtls.Core.Handshake;

namespace Dtls.Core.Protocol;

// The handshake messages of a connected DTLS 1.3 association: KeyUpdate (RFC 9147 section 8), connection ID management
// (section 9), the server's NewSessionTicket, and client authentication.
internal sealed class PostHandshake13(
    HandshakeContext context,
    Secrets13 secrets,
    Transcript handshake
) : IDisposable
{
    private const byte UpdateNotRequested = 0;
    private const byte UpdateRequested = 1;

    // The peer asked for new keys while a KeyUpdate of this side's was already on its way.
    private bool _updateOwed;

    // The read epoch whose failed records last asked the peer for new keys.
    private ushort _askedForEpoch;

    // New write keys are on the way: a KeyUpdate is out, or waits to go.
    public bool IsUpdatingKeys { get; private set; }

    public PostHandshakeAuthentication Authentication { get; } = new(context, secrets, handshake);

    // Returns whether this side has answered the message already, which then needs no acknowledgement.
    public bool Receive(HandshakeMessage message)
    {
        switch (message.Type)
        {
            case HandshakeType.KeyUpdate:
                ReceiveKeyUpdate(message.Body);
                break;
            case HandshakeType.NewConnectionId:
                context.ConnectionIds.ReceiveNew(message.Body);
                break;
            case HandshakeType.RequestConnectionId:
                context.ConnectionIds.ReceiveRequest(message.Body);
                break;
            case HandshakeType.NewSessionTicket when context.Role == DtlsRole.Client:
                ReceiveTicket(message.Body);
                break;
            case HandshakeType.CertificateRequest when context.Role == DtlsRole.Client:
                return Authentication.ReceiveRequest(message);
            case HandshakeType.Certificate
            or HandshakeType.CertificateVerify
            or HandshakeType.Finished when context.Role == DtlsRole.Server:
                Authentication.ReceiveAnswer(message);
                break;
            default:
                throw DtlsException.Unexpected($"{message.Type} after the handshake");
        }

        return false;
    }

    // Moves this side to new write keys, which are used once the peer has acknowledged the KeyUpdate; it may ask the
    // peer to move too.
    public void UpdateKeys(bool requestUpdate)
    {
        // Epochs are counted in 16 bits here: at the last one this side stops updating, which RFC 9147 section 8
        // allows in answer to update_requested.
        if (IsUpdatingKeys || context.Writer.Epoch == ushort.MaxValue)
        {
            return;
        }

        IsUpdatingKeys = true;
        context.Flights.Queue(
            HandshakeType.KeyUpdate,
            writer => writer.WriteUInt8(requestUpdate ? UpdateRequested : UpdateNotRequested),
            KeyUpdateAcknowledged
        );
    }

    // RFC 9147 section 4.5.3: before the records failing under the peer's keys reach the limit, asks the peer to move
    // to new ones, once for each of its epochs.
    public void AskForNewKeysNearIntegrityLimit()
    {
        long failed = context.Reader.FailedUnderCurrentKeys;
        long limit = context.Reader.IntegrityLimit;
        if (failed >= limit / 2 && _askedForEpoch != context.Reader.Epoch)
        {
            _askedForEpoch = context.Reader.Epoch;
            context.Logger.IntegrityLimitNear(failed, limit);
            UpdateKeys(requestUpdate: true);
        }
    }

    public void Dispose()
    {
        Authentication.Dispose();
        secrets.Dispose();
    }

    // A client that does not resume ignores tickets, and one of no lifetime is discarded (RFC 9846 section 4.7.1).
    private void ReceiveTicket(byte[] body)
    {
        if (context.Settings.SessionCache is null)
        {
            return;
        }

        var ticket = NewSessionTicket.Decode13(body);
        if (ticket.LifetimeSeconds > 0)
        {
            context.Sessions.Store(ticket, secrets.TicketSecret(ticket.Nonce));
        }
    }

    private void ReceiveKeyUpdate(byte[] body)
    {
        if (body is not [UpdateNotRequested or UpdateRequested])
        {
            throw body.Length == 1
                ? DtlsException.IllegalParameter("a KeyUpdate")
                : DtlsException.Decode("a KeyUpdate");
        }

        context.Logger.ReadEpoch(secrets.UpdateReadKeys());
        if (body[0] == UpdateRequested)
        {
            // RFC 9846 section 4.7.3: updates that cross are each answered.
            _updateOwed = IsUpdatingKeys;
            UpdateKeys(requestUpdate: false);
        }
    }

    private void KeyUpdateAcknowledged()
    {
        IsUpdatingKeys = false;
        secrets.UpdateWriteKeys();
        if (_updateOwed)
        {
            _updateOwed = false;
            UpdateKeys(requestUpdate: false);
        }
    }
}
