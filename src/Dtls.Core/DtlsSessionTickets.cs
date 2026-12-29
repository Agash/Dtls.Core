using System.Security.Cryptography;
using Dtls.Core.Protocol;

namespace Dtls.Core;

/// <summary>
/// What a server encrypts its session tickets with, so that a client can resume a session with a shorter handshake
/// (RFC 5077 for DTLS 1.2, RFC 9846 section 4.7.1 for DTLS 1.3). The client keeps the session, the server keeps nothing.
/// Share one instance between all connections of a service through <see
/// cref="DtlsServerConnectionOptions.SessionTickets"/>. Its keys are made at random, replaced as time passes, and never
/// leave it.
/// </summary>
public sealed class DtlsSessionTickets : IDisposable
{
    /// <summary>The longest a ticket may be valid, seven days (RFC 9846 section 4.7.1).</summary>
    public static readonly TimeSpan MaximumLifetime = TimeSpan.FromDays(7);

    private readonly Lock _lock = new();
    private TicketKey? _current;
    private TicketKey? _previous;
    private bool _disposed;

    /// <summary>Initializes a new instance of the <see cref="DtlsSessionTickets"/> class.</summary>
    /// <param name="lifetime">
    /// How long after its full handshake a session can be resumed; one day when null. Resuming does not extend it.
    /// </param>
    /// <exception cref="ArgumentOutOfRangeException">The lifetime is below a second or above seven days.</exception>
    public DtlsSessionTickets(TimeSpan? lifetime = null)
    {
        Lifetime = lifetime ?? TimeSpan.FromDays(1);
        ArgumentOutOfRangeException.ThrowIfLessThan(
            Lifetime,
            TimeSpan.FromSeconds(1),
            nameof(lifetime)
        );
        ArgumentOutOfRangeException.ThrowIfGreaterThan(Lifetime, MaximumLifetime, nameof(lifetime));
    }

    /// <summary>Gets how long after its full handshake a session can be resumed.</summary>
    public TimeSpan Lifetime { get; }

    /// <summary>Clears the keys. No ticket is issued or accepted from then on; open connections go on.</summary>
    public void Dispose()
    {
        lock (_lock)
        {
            _disposed = true;
            _current?.Dispose();
            _previous?.Dispose();
            _current = _previous = null;
        }
    }

    // A ticket for the session; null when none can be made.
    internal byte[]? Seal(Session session, DateTimeOffset now)
    {
        byte[] state = session.ToArray();
        try
        {
            lock (_lock)
            {
                if (_disposed)
                {
                    return null;
                }

                // A key issues tickets for one lifetime and opens them for another.
                if (_current is null || now - _current.Created >= Lifetime)
                {
                    _previous?.Dispose();
                    _previous = _current;
                    _current = new TicketKey(now);
                }

                return _current.Seal(state);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(state);
        }
    }

    // The session of a ticket; null for one that is not from here, was changed or has expired.
    internal Session? Open(ReadOnlySpan<byte> ticket, DateTimeOffset now)
    {
        byte[]? state;
        lock (_lock)
        {
            state = _current?.Open(ticket) ?? _previous?.Open(ticket);
        }

        if (state is null)
        {
            return null;
        }

        try
        {
            var session = Session.Decode(state);
            return now - session.Authenticated < Lifetime ? session : null;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(state);
        }
    }
}
