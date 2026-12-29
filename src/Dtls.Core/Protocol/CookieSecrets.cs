using System.Security.Cryptography;

namespace Dtls.Core.Protocol;

// The keys of a server's cookies. They are replaced every few minutes, so cookies collected at many addresses are soon
// worth nothing, and the one before still opens what it made (RFC 6347 section 4.2.1).
internal sealed class CookieSecrets(TimeProvider time)
{
    private static readonly TimeSpan _lifetime = TimeSpan.FromMinutes(2);

    private readonly Lock _lock = new();
    private byte[] _current = RandomNumberGenerator.GetBytes(32);
    private byte[]? _previous;
    private long _since = time.GetTimestamp();

    public byte[] Current => Read().Current;

    // The current key, and the one before it while its cookies are still good.
    public (byte[] Current, byte[]? Previous) Read()
    {
        lock (_lock)
        {
            TimeSpan age = time.GetElapsedTime(_since);
            if (age >= _lifetime)
            {
                _previous = age < 2 * _lifetime ? _current : null;
                _current = RandomNumberGenerator.GetBytes(32);
                _since = time.GetTimestamp();
            }

            return (_current, _previous);
        }
    }
}
