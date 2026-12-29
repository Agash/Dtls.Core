using System.Security.Cryptography;
using Dtls.Core.Protocol;

namespace Dtls.Core;

/// <summary>
/// The sessions a client can resume with a shorter handshake, as its servers allow (RFC 5077 for DTLS 1.2, RFC 9846
/// section 4.7.1 for DTLS 1.3). Share one instance between connections through <see
/// cref="DtlsClientConnectionOptions.SessionCache"/>. Sessions are kept by <see
/// cref="System.Net.Security.SslClientAuthenticationOptions.TargetHost"/>: a client that sets none uses one cache for
/// each server. They live in memory only.
/// </summary>
public sealed class DtlsSessionCache
{
    private readonly Lock _lock = new();

    // The oldest first.
    private readonly List<CachedSession> _sessions = [];

    /// <summary>Initializes a new instance of the <see cref="DtlsSessionCache"/> class.</summary>
    /// <param name="capacity">How many sessions are kept; the oldest is dropped for a new one.</param>
    /// <exception cref="ArgumentOutOfRangeException">The capacity is not positive.</exception>
    public DtlsSessionCache(int capacity = 256)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(capacity);
        Capacity = capacity;
    }

    /// <summary>Gets how many sessions are kept.</summary>
    public int Capacity { get; }

    /// <summary>Gets how many sessions there are, expired ones included until they are looked for.</summary>
    public int Count
    {
        get
        {
            lock (_lock)
            {
                return _sessions.Count;
            }
        }
    }

    /// <summary>Forgets every session, as when the client's identity changes.</summary>
    public void Clear()
    {
        lock (_lock)
        {
            foreach (CachedSession session in _sessions)
            {
                CryptographicOperations.ZeroMemory(session.Session.Secret);
            }

            _sessions.Clear();
        }
    }

    internal void Add(CachedSession session)
    {
        lock (_lock)
        {
            if (_sessions.Count == Capacity)
            {
                _sessions.RemoveAt(0);
            }

            _sessions.Add(session);
        }
    }

    // Takes the newest session with a host that is usable. It is taken out: a ticket is used once, so that connections
    // cannot be linked by it (RFC 9846 appendix C.4), and one that fails is not tried again (RFC 5077 section 3.2).
    internal CachedSession? Take(string host, DateTimeOffset now, Func<Session, bool> isUsable)
    {
        lock (_lock)
        {
            _ = _sessions.RemoveAll(session => session.Expires <= now);
            int index = _sessions.FindLastIndex(session =>
                string.Equals(session.Host, host, StringComparison.OrdinalIgnoreCase)
                && isUsable(session.Session)
            );
            if (index < 0)
            {
                return null;
            }

            CachedSession found = _sessions[index];
            _sessions.RemoveAt(index);
            return found;
        }
    }
}
