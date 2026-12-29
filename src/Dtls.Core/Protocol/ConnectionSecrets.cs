namespace Dtls.Core.Protocol;

// The secrets a finished handshake leaves the connection.
internal abstract class ConnectionSecrets : IDisposable
{
    // Keying material for the application (RFC 5705).
    public abstract void Export(
        string label,
        ReadOnlySpan<byte> context,
        bool useContext,
        Span<byte> destination
    );

    public abstract void Dispose();
}
