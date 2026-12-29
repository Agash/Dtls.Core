using System.Globalization;
using System.Net;
using System.Security.Cryptography;
using Dtls.Core.Handshake;
using Dtls.Core.Records;
using Microsoft.Extensions.Logging;

namespace Dtls.Core.Protocol;

// One DTLS association, 1.2 (RFC 6347) or 1.3 (RFC 9147), with no I/O of its own: it is handed the datagrams that
// arrive from the peer and the time, and queues the datagrams to send. DtlsConnection drives it over a datagram
// transport. Not thread-safe: the driver serialises every call.
//
// It hands the peer's records to the parts they are for: the handshake while it runs, what follows it once connected,
// and the application.
internal sealed class Association : IDisposable
{
    private const byte FatalLevel = 2;

    private readonly HandshakeContext _context;
    private readonly PathValidation _path;
    private bool _warnedPeerNotFollowed;
    private HandshakeFlow _handshake;
    private ConnectionSecrets? _secrets;
    private PostHandshake13? _postHandshake;
    private long _handshakeDeadline = long.MaxValue;
    private long _handshakeStarted;
    private TimeSpan? _handshakeDuration;
    private int _refusedRenegotiation = -1;

    // The last unauthenticated message refused, reported if the handshake then runs out of time.
    private DtlsException? _refused;

    // The latest handshake record of the datagram being read that this side's own flight has not answered.
    private RecordNumber? _unacknowledged;

    private long _datagramsSent;
    private long _datagramsReceived;
    private long _applicationSent;
    private long _applicationReceived;
    private long _applicationHeldBack;
    private long _dropsReported;

    // A listener's association with a client that has not proven its address only screens it.
    public Association(HandshakeContext context, bool screensOnly = false)
    {
        _context = context;
        _path = new PathValidation(_context);
        _handshake =
            context.Role == DtlsRole.Client
                ? new ClientStart(_context)
                : new ServerStart(_context, screensOnly);
    }

    public AssociationState State { get; private set; }

    // Why the association failed: a DtlsException, a TimeoutException for a handshake that ran out of time, or what
    // the driver aborted it with.
    public Exception? Error { get; private set; }

    // Whether the peer closed the connection with close_notify. In DTLS 1.3 that closes only the peer's writing (RFC
    // 9846 section 6.1): nothing more arrives, and this side may go on sending.
    public bool ClosedByPeer { get; private set; }

    // Whether this side sent close_notify and so sends nothing more.
    public bool HasShutDown { get; private set; }

    public Negotiated Negotiated => _context.Negotiated;

    // The client that is being screened has returned a cookie made for its address.
    public bool AddressProven => _handshake is ServerStart { AddressProven: true };

    // Part of a handshake message is held.
    public bool HoldsPart => _context.Reassembler.HasPartial;

    // The client's answer to RequestClientCertificate: whether it authenticated, null while there is none.
    public bool? ClientAuthenticated =>
        _postHandshake is { Authentication: { IsRequesting: false } authentication }
            ? authentication.HasAuthenticated
            : null;

    public ConnectionIds ConnectionIds => _context.ConnectionIds;

    public SrtpKeyingMaterial? SrtpKeyingMaterial { get; private set; }

    public int PeerRecordSizeLimit => _context.Writer.PeerRecordLimit;

    public int MaximumApplicationDataSize =>
        State == AssociationState.Connected
            ? _context.Writer.MaximumPlaintext(_context.Writer.Epoch)
            : 0;

    // The path MTU, which changes as when ICE moves to another candidate pair.
    public int MaximumDatagramSize
    {
        get => _context.Writer.Datagrams.MaximumSize;
        set => _context.Writer.Datagrams.Resize(value);
    }

    // When OnTimer should next run, as a TimeProvider timestamp; long.MaxValue when nothing waits.
    public long Deadline =>
        State is AssociationState.Closed or AssociationState.Failed
            ? long.MaxValue
            : Math.Min(
                Math.Min(_context.Flights.Deadline, _handshakeDeadline),
                Math.Min(_path.Deadline, _context.Acknowledgements.Deadline)
            );

    // The last datagram held a message of the return routability check, which FollowsSender deals with.
    public bool HoldsPathMessage => _path.HasMessage;

    // RFC 9146 section 6: the last datagram held a record that authenticated, carried this side's connection ID, and
    // was newer than any before it, so the peer may be followed to the address it came from.
    public bool PeerMayHaveMoved =>
        _context.ConnectionIds.Local.Length > 0 && _context.Reader.AdvancedNewest;

    public DtlsConnectionStatistics Statistics =>
        new(
            _datagramsSent,
            _datagramsReceived,
            _context.Reader.Dropped,
            _context.Reader.AuthenticationFailures,
            _context.Flights.Retransmissions,
            _applicationSent,
            _applicationReceived,
            ApplicationRecordsDropped: 0,
            _handshakeDuration
        )
        {
            ApplicationRecordsHeldBack = _applicationHeldBack,
        };

    private ILogger Logger => _context.Logger;

    private TimeProvider Time => _context.Settings.TimeProvider;

    private bool IsOver => State is AssociationState.Closed or AssociationState.Failed;

    // Starts the handshake: a client sends its ClientHello; a server waits for one.
    public void Start()
    {
        _handshakeStarted = Time.GetTimestamp();
        _handshakeDeadline = Time.TimestampAfter(_context.Settings.HandshakeTimeout);
        Logger.Starting(_context.Role);
        if (_handshake is ClientStart client)
        {
            client.Send();
        }
    }

    // Opens a datagram from the peer in place and runs the protocol on its records. The application data it carries is
    // left in the datagram; its ranges are added to applicationData.
    public void Receive(Span<byte> datagram, List<Range> applicationData)
    {
        if (IsOver)
        {
            return;
        }

        try
        {
            _datagramsReceived++;
            Dispatcher dispatcher = new(this, applicationData);
            _context.Reader.Read(datagram, ref dispatcher);
            ReportDrops();
            if (IsOver)
            {
                return;
            }

            if (_context.Reader.IntegrityLimitReached)
            {
                Fail(
                    new DtlsException(
                        DtlsAlert.InternalError,
                        isRemote: false,
                        "Too many records failed to authenticate under one key (RFC 9147 section 4.5.3)."
                    ),
                    sendAlert: false
                );
                return;
            }

            AcknowledgeDatagram();
            _postHandshake?.AskForNewKeysNearIntegrityLimit();
            if (_context.Reassembler.TakePreviousFlightRetransmitted())
            {
                // The peer sent its last flight again whole: it has not seen this side's answer.
                Logger.AnsweringRetransmission();
                _context.Flights.Resend();
            }
        }
        catch (DtlsException error)
        {
            Fail(error, sendAlert: !error.IsRemote);
        }
    }

    // Does what is due: sends a flight or an ACK again, expires a path check, and fails a handshake that has run out of
    // time.
    public void OnTimer()
    {
        if (IsOver)
        {
            return;
        }

        long now = Time.GetTimestamp();
        if (now >= _handshakeDeadline)
        {
            TimeSpan timeout = _context.Settings.HandshakeTimeout;
            Logger.HandshakeTimedOut(timeout);

            // What the handshake last refused explains the timeout better than the timeout does.
            Fail(
                _refused
                    ?? (Exception)
                        new TimeoutException(
                            $"The DTLS handshake did not complete within {timeout}."
                        ),
                sendAlert: _refused is not null
            );
            return;
        }

        _path.OnTimer(now);
        _context.Acknowledgements.OnTimer(now);
        _context.Flights.OnTimer(now);
    }

    // Sends application data as one record in one datagram. DTLS keeps datagram boundaries: what is sent here arrives
    // whole or not at all.
    public void Send(ReadOnlySpan<byte> data)
    {
        if (State != AssociationState.Connected || HasShutDown)
        {
            throw new InvalidOperationException(
                "Application data is sent while the connection is open.",
                Error
            );
        }

        if (data.Length > MaximumApplicationDataSize)
        {
            throw new ArgumentException(
                string.Create(
                    CultureInfo.InvariantCulture,
                    $"{data.Length} bytes do not fit one record; at most {MaximumApplicationDataSize} are sent in one datagram."
                ),
                nameof(data)
            );
        }

        RecordWriter writer = _context.Writer;
        ulong limit = _context.KeyUsageLimits?.Records
            ?? Negotiated.CipherSuite.ConfidentialityLimit;
        if (writer.WrittenUnderCurrentKeys >= limit)
        {
            HoldBack();
            return;
        }

        _ = writer.Write(ContentType.ApplicationData, writer.Epoch, data);
        writer.Datagrams.Flush();
        _applicationSent++;

        // RFC 9147 section 4.5.3 and RFC 9846 section 5.5: a key protects at most its AEAD's limit of records. DTLS 1.3
        // moves to new keys an eighth of the limit early, so the KeyUpdate is acknowledged well before it.
        if (
            _postHandshake is { IsUpdatingKeys: false }
            && writer.WrittenUnderCurrentKeys >= limit - (limit / 8)
        )
        {
            Logger.RecordLimitNear(writer.WrittenUnderCurrentKeys, limit);
            _postHandshake.UpdateKeys(requestUpdate: false);
        }
    }

    // DTLS 1.3: moves this side to new keys and asks the peer to move too.
    public void UpdateKeys()
    {
        if (State != AssociationState.Connected || _postHandshake is null)
        {
            throw new InvalidOperationException("Keys are updated on an open DTLS 1.3 connection.");
        }

        _postHandshake.UpdateKeys(requestUpdate: true);
    }

    // A DTLS 1.3 server asks the client for its certificate.
    public void RequestClientCertificate()
    {
        if (
            State != AssociationState.Connected
            || HasShutDown
            || _context.Role != DtlsRole.Server
            || _postHandshake is null
            || !Negotiated.PostHandshakeAuthentication
        )
        {
            throw new InvalidOperationException(
                "Only a DTLS 1.3 server can ask for the client's certificate after the handshake, and only a client that allows it."
            );
        }

        _postHandshake.Authentication.Request();
    }

    // The next datagram.
    public bool TryDequeue(out OutgoingDatagram datagram)
    {
        bool any = _context.Writer.Datagrams.TryDequeue(out datagram);
        _datagramsSent += any ? 1 : 0;
        return any;
    }

    // The path refused a datagram as too large (RFC 9147 section 4.4). It is lost; what follows is sent smaller, a
    // handshake flight at once. One larger than the size now is of a flight that has gone again already.
    public void DatagramRefused(int length)
    {
        if (IsOver || length > MaximumDatagramSize)
        {
            return;
        }

        int size = PathSizes.Below(length);
        Logger.DatagramTooLarge(length, Math.Min(size, MaximumDatagramSize));
        if (size < length)
        {
            MaximumDatagramSize = size;
            _context.Flights.SizeLowered();
        }
    }

    // Whether the peer is to be followed to where the last datagram came from, which is another address than its own
    // when it has moved. RFC 9146 section 6: a record that authenticated, carried this side's connection ID and was
    // newer than any before it. It is followed at once when the application validates addresses, and after a return
    // routability check otherwise; a peer that takes no check is not followed. The sender is null when it is not known,
    // and is needed only for a record that moves the peer and for a message of the check.
    public bool FollowsSender(EndPoint? sender, bool moved, bool onFormerPath, int length)
    {
        bool answers = _path.HasAnswer;
        bool validated = _path.Arrived(sender, onFormerPath);
        if (!PeerMayHaveMoved || validated)
        {
            return validated;
        }

        if (
            moved
            && _context.Settings.PeerAddressValidation == DtlsPeerAddressValidation.Application
        )
        {
            return true;
        }

        if (answers || State != AssociationState.Connected || HasShutDown)
        {
            return false;
        }

        if (!moved)
        {
            _path.PeerReturned();
        }
        else if (sender is not null && _context.ConnectionIds.ChecksReturnRoutability)
        {
            _path.Start(sender, length);
        }
        else if (!_warnedPeerNotFollowed)
        {
            _warnedPeerNotFollowed = true;
            Logger.PeerNotFollowed();
        }

        return false;
    }

    // Closes this side's writing with close_notify. DTLS 1.3 keeps reading until the peer's close_notify (RFC 9846
    // section 6.1); DTLS 1.2 has no half-close, so there it closes.
    public void Shutdown()
    {
        if (State == AssociationState.Connected && Negotiated.Is13 && !ClosedByPeer)
        {
            SendCloseNotify();
        }
        else
        {
            Close();
        }
    }

    // Closes the association, telling the peer with close_notify.
    public void Close() => Close(byPeer: false);

    // Fails the association with an error from outside the protocol: the transport failed, or an application callback
    // threw.
    public void Abort(Exception error) =>
        Fail(error, sendAlert: error is DtlsException or not IOException);

    // Keying material for the application (RFC 5705).
    public void ExportKeyingMaterial(
        string label,
        ReadOnlySpan<byte> context,
        bool useContext,
        Span<byte> destination
    )
    {
        if (State != AssociationState.Connected || _secrets is null)
        {
            throw new InvalidOperationException("Keying material is exported once connected.");
        }

        _secrets.Export(label, context, useContext, destination);
    }

    public void Dispose()
    {
        _handshake.Dispose();
        _secrets?.Dispose();
        _context.Dispose();
    }

    private void OnRecord(
        ContentType type,
        RecordNumber number,
        ReadOnlySpan<byte> payload,
        int offset,
        List<Range> applicationData
    )
    {
        if (IsOver)
        {
            return;
        }

        // Once connected, only DTLS 1.2's current epoch or DTLS 1.3's encrypted epochs are authenticated; what arrives
        // in epoch 0 is read only to recognise the peer retransmitting its last flight.
        bool is13 = Negotiated.Is13;
        bool current = number.Epoch == _context.Reader.Epoch;
        bool authenticated = is13 ? number.Epoch >= Epochs13.Handshake : current;
        bool application =
            State == AssociationState.Connected
            && (is13 ? number.Epoch >= Epochs13.Application : current && number.Epoch > 0);
        switch (type)
        {
            case ContentType.Handshake:
                ReceiveHandshake(number, payload);
                break;
            case ContentType.ChangeCipherSpec when current && payload is [1]:
                (_handshake as Handshake12)?.ReceiveChangeCipherSpec();
                break;
            case ContentType.Alert when authenticated || State == AssociationState.Handshaking:
                ReceiveAlert(payload);
                break;
            case ContentType.Ack when is13:
                ReceiveAck(number, payload);
                break;
            case ContentType.ReturnRoutabilityCheck
                when application && _context.ConnectionIds.ChecksReturnRoutability:
                _path.Receive(payload);
                break;

            // Data after the peer's close_notify is ignored (RFC 9846 section 6.1).
            case ContentType.ApplicationData when application && !ClosedByPeer && !payload.IsEmpty:
                applicationData.Add(new Range(offset, offset + payload.Length));
                _applicationReceived++;
                break;
            default:
                // Application data before the handshake completes cannot yet be authenticated as the peer's, and
                // records of a stale epoch are dropped (RFC 6347 section 4.1).
                break;
        }
    }

    private void ReceiveHandshake(RecordNumber number, ReadOnlySpan<byte> record)
    {
        if (_handshake is ServerStart start && _context.Settings.CookieExchange)
        {
            if (number.Epoch == 0)
            {
                MoveTo(start.Receive(number, record));
            }

            return;
        }

        bool encrypted = number.Epoch > 0;
        bool used = false;
        while (
            HandshakeFragment.TryReadNext(ref record, out HandshakeFragment fragment)
            && Belongs(fragment, number.Epoch)
        )
        {
            used |= _context.Reassembler.Add(fragment, authenticated: encrypted);
        }

        // Null while the record has completed no message.
        bool? answered = null;
        while (_context.Reassembler.TryDequeue(out HandshakeMessage message))
        {
            if (_postHandshake is not null)
            {
                bool atOnce = _postHandshake.Receive(message);
                answered = answered is not false && atOnce;
            }
            else if (State == AssociationState.Handshaking)
            {
                ReceiveHandshakeMessage(message, encrypted);
            }
        }

        if (used && encrypted && Negotiated.Is13)
        {
            _context.Acknowledgements.Add(number);
            if (answered is not true && number.Epoch >= (_unacknowledged?.Epoch ?? 0))
            {
                _unacknowledged = number;
            }
        }
    }

    // Whether a message belongs in the epoch it came in. If not, it and the rest of its record are ignored.
    private bool Belongs(in HandshakeFragment fragment, ushort epoch)
    {
        bool encrypted = epoch > 0;
        if (Negotiated.Is13)
        {
            // Only the hellos travel unencrypted in DTLS 1.3 (RFC 9147 section 6.1). After the handshake epoch 2
            // carries only retransmissions of it: a new message must come under the application keys.
            bool hello = fragment.Type is HandshakeType.ClientHello or HandshakeType.ServerHello;
            bool late =
                State == AssociationState.Connected
                && epoch < Epochs13.Application
                && fragment.MessageSeq >= _context.Reassembler.Next;
            return hello != encrypted && !late;
        }

        // The initial DTLS 1.2 handshake sends its Finished messages, and nothing else, encrypted.
        if (encrypted == (fragment.Type == HandshakeType.Finished))
        {
            return true;
        }

        if (encrypted && State == AssociationState.Connected)
        {
            RefuseRenegotiation(fragment);
        }

        return false;
    }

    // A message from unauthenticated records that is not usable is dropped rather than ending the handshake: anyone can
    // send one. The handshake goes back to where it was, and the peer's retransmission of the genuine message is read
    // again (RFC 6347 section 4.1.2.7 applied to messages).
    private void ReceiveHandshakeMessage(HandshakeMessage message, bool encrypted)
    {
        HandshakePosition position = _handshake.Position;
        (ushort Read, ushort Write) epochs = (_context.Reader.Epoch, _context.Writer.Epoch);
        try
        {
            MoveTo(_handshake.Receive(message));
        }
        catch (DtlsException error)
            when (!encrypted
                && error.MayBeForged
                && epochs == (_context.Reader.Epoch, _context.Writer.Epoch)
            )
        {
            _handshake.Position = position;
            _context.Reassembler.Restart(message.MessageSeq);
            _refused = error;
            Logger.MessageDropped(message.Type, error.Message);
        }
    }

    private void MoveTo(HandshakeFlow handshake)
    {
        if (!ReferenceEquals(handshake, _handshake))
        {
            _handshake.Dispose();
            _handshake = handshake;
        }

        if (handshake.Result is { } secrets)
        {
            Connect(secrets);
        }
    }

    private void Connect(ConnectionSecrets secrets)
    {
        State = AssociationState.Connected;
        _secrets = secrets;
        _postHandshake = secrets is Secrets13 secrets13
            ? new PostHandshake13(_context, secrets13, ((Handshake13)_handshake).Transcript)
            : null;
        _handshakeDeadline = long.MaxValue;
        _handshakeDuration = RecordHandshake("connected");
        if (Negotiated.SrtpProfile is { } profile)
        {
            (int key, int salt) = SrtpKeyingMaterial.Lengths(profile);
            Span<byte> material = stackalloc byte[(2 * key) + (2 * salt)];
            secrets.Export(SrtpKeyingMaterial.ExporterLabel, [], useContext: false, material);
            SrtpKeyingMaterial = SrtpKeyingMaterial.Split(profile, material);
            CryptographicOperations.ZeroMemory(material);
        }

        Logger.Connected(
            Negotiated.CipherSuite.Suite,
            Negotiated.SrtpProfile,
            Negotiated.RemoteCertificate?.Subject
        );
    }

    // A datagram with DTLS 1.3 handshake records was processed. What has no other answer is acknowledged at once, in one
    // ACK: the client's last flight and the messages after the handshake (RFC 9147 section 7.1).
    private void AcknowledgeDatagram()
    {
        if (_unacknowledged is not { } number)
        {
            return;
        }

        _unacknowledged = null;
        if (State == AssociationState.Handshaking)
        {
            _context.Acknowledgements.AcknowledgeDisruption(_context.Flights.Timeout);
        }
        else if (_context.Role == DtlsRole.Server || number.Epoch >= Epochs13.Application)
        {
            _context.Acknowledgements.Send();
        }
    }

    private void ReceiveAck(RecordNumber number, ReadOnlySpan<byte> payload)
    {
        List<RecordNumber> records;
        try
        {
            records = AckMessage.Decode(payload);
        }
        catch (DtlsException error)
        {
            // Not fatal: the flight is sent again on its timer.
            Logger.AckDropped(error.Message);
            return;
        }

        // Anyone can send an ACK in the clear, so it acknowledges only records that were sent in the clear. (RFC 9147
        // section 7: during the handshake an ACK is sent in an epoch at least as high as the records it names.)
        if (number.Epoch == 0)
        {
            _ = records.RemoveAll(static record => record.Epoch > 0);
        }

        _context.Flights.Acknowledge(records);
    }

    // A new handshake on a connected association is a renegotiation, which Dtls.Core does not do; the peer is told once
    // per message with a no_renegotiation warning (RFC 5746 section 4.2).
    private void RefuseRenegotiation(in HandshakeFragment fragment)
    {
        if (
            fragment.Type is not (HandshakeType.ClientHello or HandshakeType.HelloRequest)
            || fragment.MessageSeq < _context.Reassembler.Next
            || fragment.MessageSeq == _refusedRenegotiation
        )
        {
            return;
        }

        _refusedRenegotiation = fragment.MessageSeq;
        Logger.RenegotiationRefused(fragment.Type);
        _context.SendAlert(DtlsAlert.NoRenegotiation, fatal: false);
    }

    private void ReceiveAlert(ReadOnlySpan<byte> payload)
    {
        if (payload is not [var level, var description])
        {
            return;
        }

        var alert = (DtlsAlert)description;
        if (alert == DtlsAlert.CloseNotify)
        {
            ClosedByPeer = true;
            if (Negotiated.Is13 && State == AssociationState.Connected && !HasShutDown)
            {
                // RFC 9846 section 6.1: close_notify closes the peer's writing only. This side answers with its own
                // when it shuts down.
                Logger.PeerShutDown();
                return;
            }

            // RFC 5246 section 7.2.1: answer with a close_notify of this side's own and close.
            Close(byPeer: true);
            return;
        }

        // RFC 9846 section 6: in (D)TLS 1.3 the closure alerts are close_notify and user_canceled; every other alert,
        // unknown ones included, is an error whatever level it was sent at (section 6.2). user_canceled is followed by
        // a close_notify, which closes.
        if (level == FatalLevel || (Negotiated.Is13 && alert != DtlsAlert.UserCanceled))
        {
            Fail(DtlsException.FromPeer(alert), sendAlert: false);
            return;
        }

        Logger.WarningAlert(alert);
    }

    // At the limit nothing more is protected under the keys. DTLS 1.3 holds records back until its KeyUpdate is
    // acknowledged and the new keys are in (RFC 9147 section 8); like a datagram the network loses, a held-back record
    // is not sent. DTLS 1.2 has no way to change keys and ends the connection.
    private void HoldBack()
    {
        ulong written = _context.Writer.WrittenUnderCurrentKeys;
        if (_postHandshake is { IsUpdatingKeys: true })
        {
            _applicationHeldBack++;
            Logger.RecordHeldBack(written);
            return;
        }

        DtlsException limit = new(
            DtlsAlert.InternalError,
            isRemote: false,
            $"The keys protected {written} records, their AEAD's limit (RFC 9147 section 4.5.3)."
        );
        Fail(limit, sendAlert: true);
        throw new InvalidOperationException("The DTLS connection failed.", limit);
    }

    private void SendCloseNotify()
    {
        if (!HasShutDown)
        {
            HasShutDown = true;

            // Nothing follows close_notify (RFC 9846 section 6.1), challenges included.
            _path.Stop();
            _context.SendAlert(DtlsAlert.CloseNotify, fatal: false);
        }
    }

    private void Close(bool byPeer)
    {
        if (IsOver)
        {
            return;
        }

        SendCloseNotify();
        State = AssociationState.Closed;
        Logger.Closed(byPeer);
    }

    private void Fail(Exception error, bool sendAlert)
    {
        if (IsOver)
        {
            return;
        }

        DtlsAlert alert = (error as DtlsException)?.Alert ?? DtlsAlert.InternalError;
        if (sendAlert)
        {
            _context.SendAlert(alert, fatal: true);
        }

        if (State == AssociationState.Handshaking)
        {
            _ = RecordHandshake(error is TimeoutException ? "timeout" : "failed");
        }

        Error = error;
        State = AssociationState.Failed;
        Logger.Failed(error, alert, error is DtlsException { IsRemote: true });
    }

    private void ReportDrops()
    {
        long dropped = _context.Reader.Dropped - _dropsReported;
        if (dropped > 0)
        {
            _dropsReported = _context.Reader.Dropped;
            DtlsMetrics.RecordsDropped.Add(dropped);
        }
    }

    private TimeSpan RecordHandshake(string outcome)
    {
        TimeSpan duration = Time.GetElapsedTime(_handshakeStarted);
        DtlsMetrics.RecordHandshake(duration, Negotiated.Version, _context.Role, outcome);
        return duration;
    }

    // Hands the records of a datagram to the association without a closure.
    private readonly ref struct Dispatcher(Association association, List<Range> applicationData)
        : IRecordHandler
    {
        public void OnRecord(
            ContentType type,
            RecordNumber number,
            ReadOnlySpan<byte> payload,
            int offset
        ) => association.OnRecord(type, number, payload, offset, applicationData);
    }
}
