using System.Buffers;
using System.Diagnostics.CodeAnalysis;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Runtime.ExceptionServices;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Threading.Channels;
using Dtls.Core.Listening;
using Dtls.Core.Protocol;
using Dtls.Core.Records;
using Microsoft.Extensions.Logging;

namespace Dtls.Core;

/// <summary>
/// A DTLS 1.3 (RFC 9147) or DTLS 1.2 (RFC 6347) connection over a datagram transport: an authenticated, encrypted datagram
/// channel to one peer, and with DTLS-SRTP the keys for its media.
/// </summary>
/// <remarks>
/// <para>
/// A connection is made with <see cref="ConnectAsync"/> or <see cref="AcceptAsync"/>, which return once
/// the handshake has completed and the peer is authenticated. From then on it reads the transport in
/// the background: it answers the peer's retransmissions and alerts whether or not the application
/// reads, and queues the application data that arrives for <see cref="ReceiveAsync"/>.
/// </para>
/// <para>
/// DTLS keeps datagram boundaries: each <see cref="SendAsync"/> arrives as one
/// <see cref="ReceiveAsync"/>, whole, or not at all, in any order. <see cref="SendAsync"/> and
/// <see cref="ReceiveAsync"/> may run at the same time; each may run once at a time.
/// </para>
/// </remarks>
public sealed class DtlsConnection : IAsyncDisposable
{
    private const int ReceiveBufferSize = 65535;

    // Labels RFC 5705 section 4 keeps from exporters: TLS's own uses of the PRF.
    private static readonly string[] _reservedLabels =
    [
        "client finished",
        "server finished",
        "master secret",
        "key expansion",
        "extended master secret",
    ];

    private readonly Lock _lock = new();
    private readonly ProtocolSettings _settings;
    private readonly Association _association;
    private readonly ILogger _logger;
    private readonly IDatagramTransport _transport;
    private readonly ITimer _timer;
    private readonly CancellationTokenSource _stop = new();
    private readonly TaskCompletionSource _handshake = new(
        TaskCreationOptions.RunContinuationsAsynchronously
    );

    // Held by the one who sends what is queued, so that datagrams go out in their order. Without it, the application's
    // first data could overtake the end of the handshake, and the peer drops data that comes before that.
    [SuppressMessage(
        "Usage",
        "CA2213:Disposable fields should be disposed",
        Justification = "The timer may still send while the connection is disposed; it holds nothing to release."
    )]
    private readonly SemaphoreSlim _sending = new(1, 1);

    private readonly Channel<ReceivedRecord> _received;
    private readonly List<Range> _applicationData = [];
    private bool _warnedPeerNotFollowed;

    // Waits for the client's answer to RequestClientCertificateAsync; null when none is due.
    private TaskCompletionSource<bool>? _clientCertificate;
    private TaskCompletionSource<int>? _requestedIds;
    private Task _receiveLoop = Task.CompletedTask;
    private bool _disposed;
    private long _applicationDropped;

    // The MaximumApplicationDataSize the application was last told of.
    private int _announcedSize;

    private DtlsConnection(IDatagramTransport transport, ProtocolSettings settings)
    {
        _transport = transport;
        _settings = settings;
        _logger = settings.LoggerFactory.CreateLogger<DtlsConnection>();
        var listened = transport as ListenerPeer;
        _association = new Association(
            new HandshakeContext(
                settings,
                this,
                _logger,
                cookies: listened?.Cookies,
                newConnectionId: listened is null ? null : listened.NewConnectionId
            )
        );
        _received = Channel.CreateBounded<ReceivedRecord>(
            new BoundedChannelOptions(settings.ReceiveQueueCapacity)
            {
                FullMode = settings.ReceiveQueueFullMode,
            },
            DropReceived
        );
        _timer = settings.TimeProvider.CreateTimer(
            _ => OnTimer(),
            state: null,
            Timeout.InfiniteTimeSpan,
            Timeout.InfiniteTimeSpan
        );
    }

    /// <summary>
    /// Occurs when <see cref="MaximumApplicationDataSize"/> has changed: the datagram size was set, the path refused a
    /// datagram as too large, or the records' connection ID changed length. A protocol that makes its own packets, as
    /// SCTP does over DTLS (RFC 8261), takes its path MTU from it.
    /// </summary>
    /// <remarks>It is raised on the thread that made the change, which a handler must not hold up.</remarks>
    public event EventHandler? MaximumApplicationDataSizeChanged;

    /// <summary>
    /// Gets the peer's address, where this side's datagrams go; null when the transport does not know it.
    /// </summary>
    public EndPoint? RemoteEndPoint => _transport.RemoteEndPoint;

    /// <summary>
    /// Gets a value indicating whether the handshake resumed an earlier session, which authenticated the peer; see <see
    /// cref="DtlsClientConnectionOptions.SessionCache"/> and <see cref="DtlsServerConnectionOptions.SessionTickets"/>.
    /// </summary>
    public bool IsResumed => _association.Negotiated.IsResumed;

    /// <summary>
    /// Gets the identity of the pre-shared key that authenticated both sides, by which a server knows its client; null
    /// when they were authenticated by certificate.
    /// </summary>
    public ReadOnlyMemory<byte>? PreSharedKeyIdentity =>
        _association.Negotiated.PreSharedKeyIdentity;

    /// <summary>
    /// Gets the peer's certificate, which the handshake validated; null when a raw public key or a pre-shared key
    /// authenticated the peer.
    /// </summary>
    public X509Certificate2? RemoteCertificate => _association.Negotiated.RemoteCertificate;

    /// <summary>
    /// Gets the public key the peer proved to hold: its certificate's, or the raw one it authenticated with (RFC 7250);
    /// null when it had neither.
    /// </summary>
    public PublicKey? RemotePublicKey => _association.Negotiated.RemoteKey;

    /// <summary>Gets the DTLS version the handshake settled on.</summary>
    public DtlsProtocols NegotiatedProtocol => _association.Negotiated.Version;

    /// <summary>Gets the cipher suite the handshake chose.</summary>
    public TlsCipherSuite NegotiatedCipherSuite => _association.Negotiated.CipherSuite.Suite;

    /// <summary>Gets the group the key exchange ran on; 0 when there was none, with a pre-shared key used alone or a resumed DTLS 1.2 session.</summary>
    public DtlsNamedGroup NegotiatedGroup => _association.Negotiated.Group;

    /// <summary>Gets the application protocol ALPN chose; default when none was negotiated.</summary>
    public SslApplicationProtocol NegotiatedApplicationProtocol =>
        _association.Negotiated.ApplicationProtocol;

    /// <summary>
    /// Gets the SRTP master keys and salts (RFC 5764 section 4.2) when the options asked for DTLS-SRTP; null
    /// otherwise.
    /// </summary>
    public SrtpKeyingMaterial? SrtpKeyingMaterial => _association.SrtpKeyingMaterial;

    /// <summary>
    /// Gets the most application data one <see cref="SendAsync"/> carries: the datagram limit less the record's
    /// overhead, and no more than the peer's record size limit.
    /// </summary>
    public int MaximumApplicationDataSize
    {
        get
        {
            lock (_lock)
            {
                return _association.MaximumApplicationDataSize;
            }
        }
    }

    /// <summary>
    /// Gets the connection ID this side's protected records carry, as the peer asked for (RFC 9146); empty when the
    /// peer asked for none or the IDs were not agreed.
    /// </summary>
    public ReadOnlyMemory<byte> RemoteConnectionId
    {
        get
        {
            lock (_lock)
            {
                return _association.ConnectionIds.Remote;
            }
        }
    }

    /// <summary>
    /// Gets the connection ID the peer's protected records carry, as this side asked for; empty when this side asked
    /// for none or the IDs were not agreed.
    /// </summary>
    public ReadOnlyMemory<byte> LocalConnectionId
    {
        get
        {
            lock (_lock)
            {
                return _association.ConnectionIds.Local;
            }
        }
    }

    /// <summary>
    /// Gets the most plaintext the peer takes in a protected record (RFC 8449): what it advertised, or the protocol's
    /// limit when it advertised nothing. <see cref="MaximumApplicationDataSize"/> keeps to it.
    /// </summary>
    public int PeerRecordSizeLimit
    {
        get
        {
            lock (_lock)
            {
                return _association.PeerRecordSizeLimit;
            }
        }
    }

    /// <summary>Gets what the connection has sent, received and refused so far.</summary>
    public DtlsConnectionStatistics Statistics
    {
        get
        {
            lock (_lock)
            {
                return _association.Statistics with
                {
                    ApplicationRecordsDropped = Interlocked.Read(ref _applicationDropped),
                };
            }
        }
    }

    /// <summary>
    /// Gets or sets the largest datagram sent. It starts at <see cref="DtlsConnectionOptions.MaximumDatagramSize"/>; setting
    /// it tells the connection the path MTU changed, as when ICE moves to another candidate pair. The connection lowers
    /// it to 1200 or 548 bytes when the transport reports a datagram as too large (RFC 9147 section 4.4).
    /// </summary>
    /// <exception cref="ArgumentOutOfRangeException">The size is under 256 or over 65,507 bytes.</exception>
    public int MaximumDatagramSize
    {
        get
        {
            lock (_lock)
            {
                return _association.MaximumDatagramSize;
            }
        }
        set
        {
            ArgumentOutOfRangeException.ThrowIfLessThan(value, 256);
            ArgumentOutOfRangeException.ThrowIfGreaterThan(value, 65507);
            lock (_lock)
            {
                _association.MaximumDatagramSize = value;
            }

            AnnounceSize();
        }
    }

    /// <summary>
    /// Gets the peer's spare connection IDs this side can switch to with <see cref="TryUseNextConnectionId"/> (DTLS
    /// 1.3, RFC 9147 section 9).
    /// </summary>
    public int SpareConnectionIds
    {
        get
        {
            lock (_lock)
            {
                return _association.ConnectionIds.Spares;
            }
        }
    }

    /// <summary>Connects to a DTLS server: runs the handshake as the client.</summary>
    /// <param name="transport">The datagram path to the server; it stays the caller's to dispose.</param>
    /// <param name="options">The client's options.</param>
    /// <param name="cancellationToken">Cancels the handshake.</param>
    /// <returns>The connection, once the handshake has completed.</returns>
    /// <exception cref="AuthenticationException">
    /// The handshake failed; the inner <see cref="DtlsException"/> says how.
    /// </exception>
    /// <exception cref="TimeoutException">The handshake did not complete within <see cref="DtlsConnectionOptions.HandshakeTimeout"/>.</exception>
    /// <exception cref="ArgumentException">The options are incomplete or out of range.</exception>
    public static ValueTask<DtlsConnection> ConnectAsync(
        IDatagramTransport transport,
        DtlsClientConnectionOptions options,
        CancellationToken cancellationToken = default
    )
    {
        ArgumentNullException.ThrowIfNull(transport);
        ArgumentNullException.ThrowIfNull(options);
        return StartAsync(
            transport,
            ProtocolSettings.ForClient(options, options.LoggerFactory, options.TimeProvider),
            cancellationToken
        );
    }

    /// <summary>Accepts a DTLS client: runs the handshake as the server.</summary>
    /// <param name="transport">The datagram path to the client; it stays the caller's to dispose.</param>
    /// <param name="options">The server's options.</param>
    /// <param name="cancellationToken">Cancels the handshake.</param>
    /// <returns>The connection, once the handshake has completed.</returns>
    /// <exception cref="AuthenticationException">
    /// The handshake failed; the inner <see cref="DtlsException"/> says how.
    /// </exception>
    /// <exception cref="TimeoutException">The handshake did not complete within <see cref="DtlsConnectionOptions.HandshakeTimeout"/>.</exception>
    /// <exception cref="ArgumentException">The options are incomplete or out of range.</exception>
    public static ValueTask<DtlsConnection> AcceptAsync(
        IDatagramTransport transport,
        DtlsServerConnectionOptions options,
        CancellationToken cancellationToken = default
    )
    {
        ArgumentNullException.ThrowIfNull(transport);
        ArgumentNullException.ThrowIfNull(options);
        return StartAsync(
            transport,
            ProtocolSettings.ForServer(options, options.LoggerFactory, options.TimeProvider),
            cancellationToken
        );
    }

    /// <summary>Sends application data as one datagram.</summary>
    /// <param name="data">The data, at most <see cref="MaximumApplicationDataSize"/> bytes.</param>
    /// <param name="cancellationToken">Cancels the send.</param>
    /// <returns>A task that completes when the datagram has been handed to the transport.</returns>
    /// <exception cref="ArgumentException">The data does not fit one datagram.</exception>
    /// <exception cref="DtlsException">The connection has closed or failed, or this side has shut down.</exception>
    /// <exception cref="ObjectDisposedException">The connection is disposed.</exception>
    public async ValueTask SendAsync(
        ReadOnlyMemory<byte> data,
        CancellationToken cancellationToken = default
    )
    {
        lock (_lock)
        {
            ThrowIfUnusable();
            _association.Send(data.Span);
        }

        await FlushAsync(cancellationToken).ConfigureAwait(false);
        lock (_lock)
        {
            // The record went out before anything that happened during the flush. A close_notify
            // that arrived meanwhile does not unsend it; a failure does say the transport broke.
            if (_association.State == AssociationState.Failed)
            {
                // ! A failed association has its error.
                ExceptionDispatchInfo.Throw(_association.Error!);
            }
        }
    }

    /// <summary>Receives the next application data the peer sent.</summary>
    /// <param name="buffer">Where to put it; large enough for the peer's largest datagram.</param>
    /// <param name="cancellationToken">Cancels the wait.</param>
    /// <returns>The data's length; 0 once the peer has closed the connection and everything it sent before has been read.</returns>
    /// <exception cref="ArgumentException">
    /// The next data does not fit the buffer; it stays queued for a call with a larger one.
    /// </exception>
    /// <exception cref="DtlsException">The connection failed.</exception>
    public async ValueTask<int> ReceiveAsync(
        Memory<byte> buffer,
        CancellationToken cancellationToken = default
    )
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        ChannelReader<ReceivedRecord> reader = _received.Reader;
        while (true)
        {
            if (reader.TryPeek(out ReceivedRecord next))
            {
                if (next.Length > buffer.Length)
                {
                    throw new ArgumentException(
                        $"The next datagram holds {next.Length} bytes, more than the {buffer.Length}-byte buffer.",
                        nameof(buffer)
                    );
                }

                if (reader.TryRead(out ReceivedRecord record))
                {
                    record.Buffer.AsSpan(0, record.Length).CopyTo(buffer.Span);
                    record.Return();
                    return record.Length;
                }
            }

            if (!await reader.WaitToReadAsync(cancellationToken).ConfigureAwait(false))
            {
                return 0;
            }
        }
    }

    /// <summary>
    /// Exports keying material bound to this connection (RFC 5705), as DTLS-SRTP does for its keys.
    /// </summary>
    /// <param name="label">The exporter label, registered with IANA for its use.</param>
    /// <param name="destination">Where to write the keying material; its length is how much.</param>
    /// <exception cref="ArgumentException">The label is empty or one TLS keeps for itself.</exception>
    public void ExportKeyingMaterial(string label, Span<byte> destination) =>
        Export(label, [], useContext: false, destination);

    /// <summary>
    /// Exports keying material bound to this connection and a context value (RFC 5705). An empty
    /// context differs from none.
    /// </summary>
    /// <param name="label">The exporter label, registered with IANA for its use.</param>
    /// <param name="context">The context value, at most 65,535 bytes.</param>
    /// <param name="destination">Where to write the keying material; its length is how much.</param>
    /// <exception cref="ArgumentException">The label is empty or one TLS keeps for itself, or the context is too long.</exception>
    public void ExportKeyingMaterial(
        string label,
        ReadOnlySpan<byte> context,
        Span<byte> destination
    )
    {
        ArgumentOutOfRangeException.ThrowIfGreaterThan(
            context.Length,
            ushort.MaxValue,
            nameof(context)
        );
        Export(label, context, useContext: true, destination);
    }

    /// <summary>
    /// Gives the peer more connection IDs to put in the records it sends (DTLS 1.3 NewConnectionId, RFC
    /// 9147 section 9): spares it can switch to on a new path, or, with
    /// <paramref name="useImmediately"/>, one it must use at once. The message is sent and retransmitted
    /// until the peer acknowledges it.
    /// </summary>
    /// <param name="count">How many, 1 to 8.</param>
    /// <param name="useImmediately">Whether the peer must switch to the first at once.</param>
    /// <param name="cancellationToken">Cancels sending.</param>
    /// <returns>A task that completes once the message is handed to the transport.</returns>
    /// <exception cref="InvalidOperationException">
    /// The association is not DTLS 1.3 with connection IDs agreed, or this side receives an empty one.
    /// </exception>
    public async ValueTask IssueConnectionIdsAsync(
        int count,
        bool useImmediately = false,
        CancellationToken cancellationToken = default
    )
    {
        lock (_lock)
        {
            _association.ConnectionIds.Issue(count, useImmediately);
            Observe();
        }

        await FlushAsync(cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Asks the peer for spare connection IDs (DTLS 1.3 RequestConnectionId, RFC 9147 section 9), so this
    /// side has one to switch to when its path changes, and one for a peer's new address. One request is outstanding
    /// at a time.
    /// </summary>
    /// <param name="count">How many, 1 to 255.</param>
    /// <param name="cancellationToken">Cancels the wait; the peer may still answer.</param>
    /// <returns>How many spares the answer added. A peer may give fewer than asked for, or none.</returns>
    /// <exception cref="InvalidOperationException">
    /// The association is not DTLS 1.3 with connection IDs agreed, this side sends an empty one, or an
    /// earlier request is unanswered.
    /// </exception>
    /// <exception cref="DtlsException">The connection has closed or failed.</exception>
    public async ValueTask<int> RequestConnectionIdsAsync(
        int count,
        CancellationToken cancellationToken = default
    )
    {
        Task<int> answer;
        lock (_lock)
        {
            ThrowIfUnusable();
            _association.ConnectionIds.Request(count);
            _requestedIds = new TaskCompletionSource<int>(
                TaskCreationOptions.RunContinuationsAsynchronously
            );
            answer = _requestedIds.Task;
            Observe();
        }

        await FlushAsync(cancellationToken).ConfigureAwait(false);
        return await answer.WaitAsync(cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Switches the connection ID this side's records carry to the peer's next spare, which RFC 9147
    /// section 9 asks for when sending on a new path, so the paths cannot be linked by their CID.
    /// </summary>
    /// <returns>False when the peer gave no spare.</returns>
    public bool TryUseNextConnectionId()
    {
        bool switched;
        lock (_lock)
        {
            switched = _association.ConnectionIds.TryUseNext();
        }

        AnnounceSize();
        return switched;
    }

    /// <summary>
    /// Moves both directions to new keys (DTLS 1.3 KeyUpdate, RFC 9147 section 8). The connection does this by itself
    /// before a key has protected as many records as it may; calling it bounds what one key protects further. Nothing
    /// is sent when an update is already under way.
    /// </summary>
    /// <param name="cancellationToken">Cancels sending.</param>
    /// <returns>A task that completes once the message is handed to the transport.</returns>
    /// <exception cref="InvalidOperationException">The connection is not an open DTLS 1.3 one.</exception>
    public async ValueTask UpdateKeysAsync(CancellationToken cancellationToken = default)
    {
        lock (_lock)
        {
            _association.UpdateKeys();
            Observe();
        }

        await FlushAsync(cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Asks the client for its certificate, on the server's side of a DTLS 1.3 connection whose client allows it (<see
    /// cref="DtlsClientConnectionOptions.AllowPostHandshakeAuthentication"/>, RFC 9846 section 4.7.2), as when it
    /// reaches for something that needs one. The certificate is validated as in the handshake, and one that is refused
    /// ends the connection. Asking again before the client has answered waits for the same answer.
    /// </summary>
    /// <param name="cancellationToken">Cancels the wait; the client may still answer.</param>
    /// <returns>
    /// True when the client has authenticated, and <see cref="RemoteCertificate"/> is its certificate, which replaces and
    /// disposes an earlier one; false when it has none to give.
    /// </returns>
    /// <exception cref="InvalidOperationException">
    /// This side is not a DTLS 1.3 server, or the client did not allow it.
    /// </exception>
    /// <exception cref="DtlsException">The connection has closed or failed.</exception>
    public async ValueTask<bool> RequestClientCertificateAsync(
        CancellationToken cancellationToken = default
    )
    {
        Task<bool> answer;
        lock (_lock)
        {
            ThrowIfUnusable();
            _association.RequestClientCertificate();
            _clientCertificate ??= new TaskCompletionSource<bool>(
                TaskCreationOptions.RunContinuationsAsynchronously
            );
            answer = _clientCertificate.Task;
            Observe();
        }

        await FlushAsync(cancellationToken).ConfigureAwait(false);
        return await answer.WaitAsync(cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Shuts down this side's sending with a close_notify alert. In DTLS 1.3 the peer may go on
    /// sending, and <see cref="ReceiveAsync"/> delivers it until the peer shuts down too
    /// (RFC 9846 section 6.1). DTLS 1.2 has no half-close, so there this closes the connection.
    /// </summary>
    /// <param name="cancellationToken">Cancels sending the alert.</param>
    /// <returns>A task that completes when the alert has been sent.</returns>
    public async ValueTask ShutdownAsync(CancellationToken cancellationToken = default)
    {
        lock (_lock)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            _association.Shutdown();
            Observe();
        }

        await FlushAsync(cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Closes the connection, telling the peer with a close_notify alert.</summary>
    /// <param name="cancellationToken">Cancels sending the alert.</param>
    /// <returns>A task that completes when the alert has been sent.</returns>
    public async ValueTask CloseAsync(CancellationToken cancellationToken = default)
    {
        lock (_lock)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            _association.Close();
            Observe();
        }

        await FlushAsync(cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Closes the connection if it is open, then releases it.</summary>
    /// <returns>A task that completes when the connection is released.</returns>
    public async ValueTask DisposeAsync()
    {
        lock (_lock)
        {
            if (_disposed)
            {
                return;
            }

            _association.Close();
            Observe();
        }

        await FlushAsync(CancellationToken.None).ConfigureAwait(false);
        await _stop.CancelAsync().ConfigureAwait(false);
        await _receiveLoop.ConfigureAwait(false);
        await _timer.DisposeAsync().ConfigureAwait(false);
        lock (_lock)
        {
            _disposed = true;
            _ = _received.Writer.TryComplete(new ObjectDisposedException(nameof(DtlsConnection)));
            while (_received.Reader.TryRead(out ReceivedRecord record))
            {
                record.Return();
            }

            _association.Dispose();
        }

        _stop.Dispose();
        _settings.Dispose();
        (_transport as ListenerPeer)?.Dispose();
    }

    internal static async ValueTask<DtlsConnection> StartAsync(
        IDatagramTransport transport,
        ProtocolSettings settings,
        CancellationToken cancellationToken
    )
    {
        DtlsConnection connection = new(transport, settings);
        try
        {
            lock (connection._lock)
            {
                connection._association.Start();
                connection.Observe();
            }

            connection._receiveLoop = connection.ReceiveLoopAsync();
            await connection.FlushAsync(cancellationToken).ConfigureAwait(false);
            await connection._handshake.Task.WaitAsync(cancellationToken).ConfigureAwait(false);
            return connection;
        }
        catch
        {
            await connection.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    // What ConnectAsync and AcceptAsync throw for a failed handshake, as SslStream does: a protocol
    // failure is an AuthenticationException with the DTLS detail inside.
    private static Exception HandshakeError(Exception error) =>
        error is DtlsException dtls
            ? new AuthenticationException($"The DTLS handshake failed: {dtls.Message}", dtls)
            : error;

    // Reads the transport for the connection's lifetime: the handshake, the peer's retransmissions and
    // alerts, and application data for ReceiveAsync.
    private async Task ReceiveLoopAsync()
    {
        byte[] buffer = ArrayPool<byte>.Shared.Rent(ReceiveBufferSize);
        CancellationToken stop = _stop.Token;
        try
        {
            while (true)
            {
                int length = await _transport.ReceiveAsync(buffer, stop).ConfigureAwait(false);
                bool open;
                EndPoint? sender;
                lock (_lock)
                {
                    _applicationData.Clear();
                    _association.Receive(buffer.AsSpan(0, length), _applicationData);
                    sender = FollowPeer();
                    foreach (Range range in _applicationData)
                    {
                        var record = ReceivedRecord.Copy(buffer.AsSpan(range));
                        if (!_received.Writer.TryWrite(record))
                        {
                            DropReceived(record);
                        }
                    }

                    Observe();
                    open =
                        _association.State
                            is AssociationState.Handshaking
                                or AssociationState.Connected;
                }

                await ReplyToSenderAsync(sender, stop).ConfigureAwait(false);
                await FlushAsync(stop).ConfigureAwait(false);
                if (!open)
                {
                    return;
                }
            }
        }
        catch (OperationCanceledException) when (stop.IsCancellationRequested)
        {
            // Deliberately not logged: the connection is being disposed.
        }
        catch (Exception error) when (error is not OutOfMemoryException)
        {
            // The transport failed, or an application callback the handshake ran threw: either ends the
            // connection, which records and logs the error and hands it to the application.
            lock (_lock)
            {
                _association.Abort(error);
                Observe();
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }

    // RFC 9146 section 6: a record that authenticated, carried this side's CID and was newer than any
    // before it came from a new address. The peer is followed there at once when the application
    // validates addresses, and after a return routability check otherwise; a peer that takes no check
    // is not followed. Returns where the datagram came from, for the check's messages. Runs under the
    // lock, right after the receive that returned the datagram.
    private EndPoint? FollowPeer()
    {
        if (_transport is not IMobileDatagramTransport mobile)
        {
            return null;
        }

        if (_association.PeerMayHaveMoved && mobile.LastSenderMoved)
        {
            if (_settings.PeerAddressValidation == DtlsPeerAddressValidation.Application)
            {
                Follow(mobile);
            }
            else if (!_association.TryChallengePath() && !_warnedPeerNotFollowed)
            {
                _warnedPeerNotFollowed = true;
                _logger.PeerNotFollowed();
            }
        }

        if (_association.TakePathValidated())
        {
            Follow(mobile);
        }

        return mobile.LastSender;

        void Follow(IMobileDatagramTransport mobile)
        {
            if (mobile.FollowLastSender())
            {
                _logger.PeerMoved(mobile.LastSender?.ToString() ?? mobile.GetType().Name);
            }
        }
    }

    // Sends the return routability check's messages to where the datagram that called for them came from
    // (draft-ietf-tls-dtls-rrc section 5.4), before the next receive moves that on.
    private async ValueTask ReplyToSenderAsync(
        EndPoint? sender,
        CancellationToken cancellationToken
    )
    {
        while (true)
        {
            OutgoingDatagram datagram;
            lock (_lock)
            {
                if (_disposed || !_association.TryDequeueToSender(out datagram))
                {
                    return;
                }
            }

            try
            {
                if (sender is not null && _transport is IMobileDatagramTransport mobile)
                {
                    await mobile
                        .SendToAsync(datagram.Memory, sender, cancellationToken)
                        .ConfigureAwait(false);
                }
                else
                {
                    await _transport
                        .SendAsync(datagram.Memory, cancellationToken)
                        .ConfigureAwait(false);
                }
            }
            finally
            {
                datagram.Return();
            }
        }
    }

    private void OnTimer()
    {
        lock (_lock)
        {
            if (_disposed)
            {
                return;
            }

            _association.OnTimer();
            Observe();
        }

        _ = FlushInBackgroundAsync();
    }

    private async Task FlushInBackgroundAsync()
    {
        try
        {
            await FlushAsync(_stop.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            // Deliberately not logged: the connection is being disposed.
        }
    }

    // Sends what the protocol has queued. A transport failure ends the connection rather than being
    // thrown here; the caller finds it in the connection's state.
    private async ValueTask FlushAsync(CancellationToken cancellationToken)
    {
        await _sending.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            await SendQueuedAsync(cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            _ = _sending.Release();
        }

        AnnounceSize();
    }

    private async ValueTask SendQueuedAsync(CancellationToken cancellationToken)
    {
        while (true)
        {
            OutgoingDatagram datagram;
            lock (_lock)
            {
                if (_disposed || !_association.TryDequeue(out datagram))
                {
                    break;
                }
            }

            try
            {
                await _transport
                    .SendAsync(datagram.Memory, cancellationToken)
                    .ConfigureAwait(false);
            }
            catch (SocketException error) when (error.SocketErrorCode == SocketError.MessageSize)
            {
                lock (_lock)
                {
                    _association.DatagramRefused(datagram.Memory.Length);
                    Observe();
                }
            }
            catch (Exception error)
                when (error is not (OperationCanceledException or OutOfMemoryException))
            {
                lock (_lock)
                {
                    _association.Abort(error);
                    Observe();
                }

                return;
            }
            finally
            {
                datagram.Return();
            }
        }
    }

    // Tells the application of a new MaximumApplicationDataSize, outside the lock.
    private void AnnounceSize()
    {
        lock (_lock)
        {
            int size = _association.MaximumApplicationDataSize;
            if (size == _announcedSize || _association.State != AssociationState.Connected)
            {
                return;
            }

            _announcedSize = size;
        }

        try
        {
            MaximumApplicationDataSizeChanged?.Invoke(this, EventArgs.Empty);
        }
        catch (Exception error) when (error is not OutOfMemoryException)
        {
            _logger.SizeHandlerFailed(error);
        }
    }

    // Brings the handshake task, the receive queue and the timer up to date with the protocol. Runs
    // under the lock.
    private void Observe()
    {
        switch (_association.State)
        {
            case AssociationState.Connected:
                _ = _handshake.TrySetResult();
                if (_association.ClientAuthenticated is { } authenticated)
                {
                    _ = _clientCertificate?.TrySetResult(authenticated);
                    _clientCertificate = null;
                }

                if (_association.ConnectionIds.Requested is { } added)
                {
                    _ = _requestedIds?.TrySetResult(added);
                    _requestedIds = null;
                }

                if (_association.ClosedByPeer)
                {
                    // DTLS 1.3 half-close: the peer sends nothing more.
                    _ = _received.Writer.TryComplete();
                    _ = _clientCertificate?.TrySetException(ClosedError());
                    _ = _requestedIds?.TrySetException(ClosedError());
                }

                break;
            case AssociationState.Failed:
                // ! A failed association has its error.
                Exception error = _association.Error!;
                _ = _handshake.TrySetException(HandshakeError(error));
                _ = _clientCertificate?.TrySetException(error);
                _ = _requestedIds?.TrySetException(error);
                _ = _received.Writer.TryComplete(error);
                break;
            case AssociationState.Closed:
                _ = _handshake.TrySetException(
                    HandshakeError(
                        new DtlsException(
                            DtlsAlert.CloseNotify,
                            _association.ClosedByPeer,
                            "The connection was closed during the handshake."
                        )
                    )
                );
                _ = _clientCertificate?.TrySetException(ClosedError());
                _ = _requestedIds?.TrySetException(ClosedError());
                _ = _received.Writer.TryComplete();
                break;
        }

        long deadline = _association.Deadline;
        if (deadline == long.MaxValue || _disposed)
        {
            _ = _timer.Change(Timeout.InfiniteTimeSpan, Timeout.InfiniteTimeSpan);
            return;
        }

        TimeProvider time = _settings.TimeProvider;
        long now = time.GetTimestamp();
        TimeSpan due = deadline > now ? time.GetElapsedTime(now, deadline) : TimeSpan.Zero;
        _ = _timer.Change(due, Timeout.InfiniteTimeSpan);
    }

    private DtlsException ClosedError() =>
        new(DtlsAlert.CloseNotify, _association.ClosedByPeer, "The DTLS connection is closed.");

    private void ThrowIfUnusable()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        switch (_association.State)
        {
            case AssociationState.Failed:
                // ! A failed association has its error.
                ExceptionDispatchInfo.Throw(_association.Error!);
                break;
            case AssociationState.Closed:
                throw ClosedError();
            case AssociationState.Connected when _association.HasShutDown:
                throw new DtlsException(
                    DtlsAlert.CloseNotify,
                    isRemote: false,
                    "This side of the DTLS connection has shut down."
                );
        }
    }

    private void Export(
        string label,
        ReadOnlySpan<byte> context,
        bool useContext,
        Span<byte> destination
    )
    {
        ArgumentException.ThrowIfNullOrEmpty(label);
        if (_reservedLabels.Contains(label, StringComparer.Ordinal))
        {
            throw new ArgumentException(
                $"\"{label}\" is a label TLS keeps for itself.",
                nameof(label)
            );
        }

        lock (_lock)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            _association.ExportKeyingMaterial(label, context, useContext, destination);
        }
    }

    private void DropReceived(ReceivedRecord record)
    {
        record.Return();
        _ = Interlocked.Increment(ref _applicationDropped);
        DtlsMetrics.ApplicationRecordsDropped.Add(1);
    }

    // Application data received, in a buffer rented from the shared pool.
    private readonly record struct ReceivedRecord(byte[] Buffer, int Length)
    {
        public static ReceivedRecord Copy(ReadOnlySpan<byte> data)
        {
            byte[] buffer = ArrayPool<byte>.Shared.Rent(data.Length);
            data.CopyTo(buffer);
            return new ReceivedRecord(buffer, data.Length);
        }

        public void Return() => ArrayPool<byte>.Shared.Return(Buffer);
    }
}
