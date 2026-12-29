using System.Diagnostics.CodeAnalysis;
using System.Net;
using System.Net.Sockets;
using System.Threading.Channels;
using Dtls.Core.Listening;
using Dtls.Core.Protocol;
using Dtls.Core.Records;
using Microsoft.Extensions.Logging;

namespace Dtls.Core;

/// <summary>
/// Accepts DTLS connections from many clients on one UDP socket, as <see cref="TcpListener"/> does for TCP.
/// </summary>
/// <remarks>
/// <para>
/// A client first proves that it receives at its address: it is sent a cookie, and the listener keeps nothing for it
/// until the cookie comes back (RFC 6347 section 4.2.1, RFC 9147 section 5.1), except the parts of a ClientHello that
/// needs more than one datagram, for a limited number of clients. <see cref="DtlsServerConnectionOptions.CookieExchange"/>
/// turned off starts a handshake for every ClientHello.
/// </para>
/// <para>
/// Clients are told apart by address, and with <see cref="DtlsConnectionOptions.ConnectionIdLength"/> set by
/// connection ID too, so that a connection survives a change of the client's address. A client that starts over from
/// the same address, as after a restart, replaces its connection once the new handshake has completed (RFC 9147
/// section 5.11).
/// </para>
/// </remarks>
public sealed class DtlsListener : IAsyncDisposable
{
    // Clients with an incomplete ClientHello; the oldest makes room.
    private const int MaximumIncomplete = 64;

    // One socket takes the datagrams of all clients; the system may allow less.
    private const int SocketBufferSize = 1 << 20;

    private readonly Socket _socket;
    private readonly int _backlog;
    private readonly PeerTable _peers = new();
    private readonly OrderedDictionary<SocketAddress, ClientScreen> _incomplete = [];
    private readonly Channel<DtlsConnection> _accepted = Channel.CreateUnbounded<DtlsConnection>();
    private readonly CancellationTokenSource _stopAccepting = new();
    private readonly CancellationToken _stopping;

    [SuppressMessage(
        "Usage",
        "CA2213:Disposable fields should be disposed",
        Justification = "The last connection cancels it, which may outlive the listener; it holds nothing to release."
    )]
    private readonly CancellationTokenSource _close = new();

    private volatile Configuration _configuration;

    // Connections in their handshake or not accepted yet.
    private int _waiting;
    private int _disposed;

    private DtlsListener(
        Socket socket,
        DtlsListenerOptions options,
        ILoggerFactory? loggerFactory,
        TimeProvider? timeProvider
    )
    {
        _socket = socket;
        _backlog = options.Backlog;
        LocalEndPoint =
            socket.LocalEndPoint as IPEndPoint
            ?? throw new InvalidOperationException("The socket is not bound to an IP address.");
        _configuration = Configuration.For(options.ConnectionOptions, loggerFactory, timeProvider);
        _stopping = _stopAccepting.Token;
        Completion = Task.Run(ReceiveLoopAsync);
    }

    /// <summary>Gets the address and port the listener is bound to.</summary>
    public IPEndPoint LocalEndPoint { get; }

    /// <summary>
    /// Gets or sets the options for connections that start from now on; earlier ones keep theirs. Setting them is how a
    /// renewed certificate comes into use. The options must not be changed after they are set.
    /// </summary>
    /// <exception cref="ArgumentException">The options are incomplete or out of range.</exception>
    public DtlsServerConnectionOptions ConnectionOptions
    {
        get => _configuration.Options;
        set
        {
            ArgumentNullException.ThrowIfNull(value);
            Configuration present = _configuration;
            _configuration = Configuration.For(
                value,
                present.LoggerFactory,
                present.TimeProvider,
                present.Secrets
            );
        }
    }

    // Completes when the listener and all its connections are gone and the port is free.
    internal Task Completion { get; }

    private ILogger Logger => _configuration.Logger;

    private bool IsDisposed => Volatile.Read(ref _disposed) != 0;

    /// <summary>Binds a UDP socket and starts to answer clients.</summary>
    /// <param name="options">The options.</param>
    /// <returns>The listener.</returns>
    /// <exception cref="ArgumentException">The options are incomplete or out of range.</exception>
    /// <exception cref="SocketException">The address cannot be listened on.</exception>
    public static DtlsListener Listen(DtlsListenerOptions options) =>
        Listen(options, loggerFactory: null, timeProvider: null);

    /// <summary>
    /// Waits for the next client that has completed its handshake. Clients whose handshake fails are logged and not
    /// reported here.
    /// </summary>
    /// <param name="cancellationToken">Cancels the wait.</param>
    /// <returns>The connection, which is the caller's to dispose.</returns>
    /// <exception cref="ObjectDisposedException">The listener is disposed.</exception>
    /// <exception cref="SocketException">The socket failed.</exception>
    public async ValueTask<DtlsConnection> AcceptConnectionAsync(
        CancellationToken cancellationToken = default
    )
    {
        DtlsConnection? connection;
        while (!_accepted.Reader.TryRead(out connection))
        {
            ObjectDisposedException.ThrowIf(
                !await _accepted.Reader.WaitToReadAsync(cancellationToken).ConfigureAwait(false),
                this
            );
        }

        _ = Interlocked.Decrement(ref _waiting);
        return connection;
    }

    /// <summary>
    /// Stops accepting: ends the handshakes that run and the connections nobody has accepted. Accepted connections go
    /// on, and the port is free once the last of them is disposed.
    /// </summary>
    /// <returns>A task that completes when no more connections are accepted.</returns>
    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        _ = _accepted.Writer.TryComplete();
        await _stopAccepting.CancelAsync().ConfigureAwait(false);
        foreach (ListenerPeer peer in _peers.Snapshot())
        {
            await peer.Handshake.ConfigureAwait(false);
        }

        while (_accepted.Reader.TryRead(out DtlsConnection? connection))
        {
            await connection.DisposeAsync().ConfigureAwait(false);
        }

        if (_peers.IsEmpty)
        {
            await _close.CancelAsync().ConfigureAwait(false);
            await Completion.ConfigureAwait(false);
        }

        _stopAccepting.Dispose();
    }

    // The defaults are the application's services, for what the options leave unset.
    internal static DtlsListener Listen(
        DtlsListenerOptions options,
        ILoggerFactory? loggerFactory,
        TimeProvider? timeProvider
    )
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(options.ListenEndPoint);
        ArgumentNullException.ThrowIfNull(options.ConnectionOptions);
        ArgumentOutOfRangeException.ThrowIfLessThan(options.Backlog, 1);
        Socket socket = new(
            options.ListenEndPoint.AddressFamily,
            SocketType.Dgram,
            ProtocolType.Udp
        );
        try
        {
            if (options.ListenEndPoint.Address.Equals(IPAddress.IPv6Any))
            {
                socket.DualMode = true;
            }

            socket.ReceiveBufferSize = SocketBufferSize;
            socket.Bind(options.ListenEndPoint);
            return new DtlsListener(socket, options, loggerFactory, timeProvider);
        }
        catch
        {
            socket.Dispose();
            throw;
        }
    }

    // Reads the socket until the listener and its connections are gone, and owns it.
    private async Task ReceiveLoopAsync()
    {
        byte[] buffer = new byte[65535];
        SocketAddress sender = new(_socket.AddressFamily);
        try
        {
            while (true)
            {
                int length = await _socket
                    .ReceiveDatagramAsync(buffer, sender, _close.Token)
                    .ConfigureAwait(false);
                await DispatchAsync(buffer.AsMemory(0, length), sender).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException) when (_close.IsCancellationRequested)
        {
            // Deliberately not logged: the listener is disposed.
        }
        catch (Exception error) when (error is not OutOfMemoryException)
        {
            Logger.ListenerFailed(error);
            _ = _accepted.Writer.TryComplete(error);
            foreach (ListenerPeer peer in _peers.Snapshot())
            {
                peer.Fail(error);
            }
        }
        finally
        {
            foreach (ClientScreen screen in _incomplete.Values)
            {
                screen.Dispose();
            }

            _socket.Dispose();
        }
    }

    // Hands a datagram to the client it is from, or screens a client that is not known.
    private ValueTask DispatchAsync(ReadOnlyMemory<byte> datagram, SocketAddress sender)
    {
        ReadOnlySpan<byte> bytes = datagram.Span;
        ReadOnlySpan<byte> connectionId = DatagramPeek.ConnectionId(
            bytes,
            _configuration.Options.ConnectionIdLength ?? 0
        );
        if (!connectionId.IsEmpty)
        {
            Deliver(_peers.Find(connectionId), bytes, sender);
            return ValueTask.CompletedTask;
        }

        ListenerPeer? peer = _peers.Find(sender);
        bool hello = DatagramPeek.IsClientHello(bytes, out ReadOnlySpan<byte> random);
        bool belongsToPeer =
            peer is not null
            && (
                !hello
                || (random.IsEmpty ? !_incomplete.ContainsKey(sender) : peer.StartedWith(random))
            );
        if (!hello || belongsToPeer)
        {
            Deliver(peer, bytes, sender);
            return ValueTask.CompletedTask;
        }

        return ScreenAsync(datagram, random.ToArray(), sender);
    }

    private void Deliver(ListenerPeer? peer, ReadOnlySpan<byte> datagram, SocketAddress sender)
    {
        if (peer is null)
        {
            Logger.UnknownSender(datagram.Length);
        }
        else if (!peer.Deliver(datagram, sender))
        {
            Logger.PeerFellBehind(sender.ToString());
        }
    }

    // A ClientHello, or a part of one, from a client without a connection.
    [SuppressMessage(
        "Reliability",
        "CA2000:Dispose objects before losing scope",
        Justification = "An incomplete screen is kept, and disposed when it is complete or makes room."
    )]
    private async ValueTask ScreenAsync(
        ReadOnlyMemory<byte> datagram,
        byte[] random,
        SocketAddress sender
    )
    {
        if (IsDisposed || Volatile.Read(ref _waiting) >= _backlog)
        {
            Logger.BacklogFull(sender.ToString());
            return;
        }

        Configuration configuration = _configuration;
        if (!_incomplete.Remove(sender, out ClientScreen? screen))
        {
            screen = new ClientScreen(
                configuration.Settings,
                configuration.Secrets,
                sender.Copy(),
                configuration.Logger
            );
        }

        screen.Receive(datagram.Span, random);
        while (screen.TryDequeue(out OutgoingDatagram answer))
        {
            try
            {
                await _socket
                    .SendDatagramAsync(answer.Memory, sender, _close.Token)
                    .ConfigureAwait(false);
            }
            catch (SocketException error)
            {
                // The client asks again.
                Logger.AnswerNotSent(error.Message);
            }
            finally
            {
                answer.Return();
            }
        }

        if (screen.IsIncomplete)
        {
            if (_incomplete.Count == MaximumIncomplete)
            {
                _incomplete.GetAt(0).Value.Dispose();
                _incomplete.RemoveAt(0);
            }

            _incomplete.Add(sender.Copy(), screen);
            return;
        }

        if (screen.IsProven)
        {
            Start(configuration, screen);
        }

        screen.Dispose();
    }

    // Starts the connection of a client that has proven its address. It reads the ClientHello again itself, and does the
    // expensive work away from the receive loop.
    [SuppressMessage(
        "Reliability",
        "CA2000:Dispose objects before losing scope",
        Justification = "The connection owns the peer."
    )]
    private void Start(Configuration configuration, ClientScreen screen)
    {
        ListenerPeer peer = new(_socket, _peers, screen, Released);
        _ = Interlocked.Increment(ref _waiting);
        peer.Before = _peers.Add(peer);
        foreach (byte[] datagram in screen.Datagrams)
        {
            _ = peer.Deliver(datagram, peer.Address);
        }

        peer.Handshake = Task.Run(() => HandshakeAsync(configuration, peer));
    }

    private async Task HandshakeAsync(Configuration configuration, ListenerPeer peer)
    {
        DtlsConnection? connection = null;
        try
        {
            connection = await DtlsConnection
                .StartAsync(peer, configuration.NewSettings(), _stopAccepting.Token)
                .ConfigureAwait(false);
            peer.Before?.Supersede();
            peer.Before = null;
            if (_accepted.Writer.TryWrite(connection))
            {
                return;
            }
        }
        catch (OperationCanceledException) when (_stopping.IsCancellationRequested)
        {
            // Deliberately not logged: the listener is being disposed.
        }
        catch (Exception error) when (error is not OutOfMemoryException)
        {
            Logger.HandshakeNotAccepted(peer.RemoteEndPoint, error.Message);
        }

        _ = Interlocked.Decrement(ref _waiting);
        if (connection is null)
        {
            peer.Dispose();
        }
        else
        {
            await connection.DisposeAsync().ConfigureAwait(false);
        }
    }

    // A connection is gone; the last one of a disposed listener closes the socket.
    private void Released()
    {
        if (IsDisposed && _peers.IsEmpty)
        {
            _close.Cancel();
        }
    }

    // The options of new connections and what screening needs of them. The logger factory and the clock are the
    // application's, for what the options leave unset.
    private sealed record Configuration(
        DtlsServerConnectionOptions Options,
        ProtocolSettings Settings,
        CookieSecrets Secrets,
        ILogger Logger,
        ILoggerFactory? LoggerFactory,
        TimeProvider? TimeProvider
    )
    {
        // Shorter IDs would run out, and tell too few clients apart.
        private const int MinimumConnectionIdLength = 4;

        public static Configuration For(
            DtlsServerConnectionOptions options,
            ILoggerFactory? loggerFactory,
            TimeProvider? timeProvider,
            CookieSecrets? secrets = null
        )
        {
            if (options.ConnectionIdLength is > 0 and < MinimumConnectionIdLength)
            {
                throw new ArgumentException(
                    "A listener tells its clients apart by connection IDs of at least 4 bytes.",
                    nameof(options)
                );
            }

            var settings = ProtocolSettings.ForServer(options, loggerFactory, timeProvider);

            // Screening signs nothing.
            settings.Dispose();
            return new Configuration(
                options,
                settings,
                secrets ?? new CookieSecrets(settings.TimeProvider),
                settings.LoggerFactory.CreateLogger<DtlsListener>(),
                loggerFactory,
                timeProvider
            );
        }

        // A connection has settings of its own, which hold its certificate's key.
        public ProtocolSettings NewSettings() =>
            ProtocolSettings.ForServer(Options, LoggerFactory, TimeProvider);
    }
}
